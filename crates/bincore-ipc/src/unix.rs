use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{timeout, Duration};

use crate::PipeReply;

const MAX_REQUEST: usize = 128;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SOCKET_PATH_BYTES: usize = 100;

#[derive(Clone, Copy)]
struct SocketIdentity {
    dev: u64,
    ino: u64,
}

pub(super) struct SocketListener {
    path: PathBuf,
    listener: UnixListener,
    identity: SocketIdentity,
}

impl SocketListener {
    pub(super) fn bind(path: &str) -> io::Result<Self> {
        let path = validate_socket_path(path)?;
        remove_stale_socket(&path)?;
        let listener = UnixListener::bind(&path)?;
        if let Err(error) = std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(0o600),
        ) {
            drop(listener);
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o777 != 0o600
        {
            drop(listener);
            let _ = std::fs::remove_file(&path);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "control socket did not retain private ownership and mode 0600",
            ));
        }
        Ok(Self {
            path,
            listener,
            identity: SocketIdentity {
                dev: metadata.dev(),
                ino: metadata.ino(),
            },
        })
    }
}

impl Drop for SocketListener {
    fn drop(&mut self) {
        let Ok(metadata) = std::fs::symlink_metadata(&self.path) else {
            return;
        };
        if metadata.file_type().is_socket()
            && metadata.dev() == self.identity.dev
            && metadata.ino() == self.identity.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn validate_socket_path(value: &str) -> io::Result<PathBuf> {
    if value.is_empty()
        || value.contains('\0')
        || value.len() > MAX_SOCKET_PATH_BYTES
        || !value.starts_with('/')
    {
        return Err(invalid_input(
            "control socket path must be an absolute path of at most 100 bytes",
        ));
    }
    let path = PathBuf::from(value);
    if path
        .components()
        .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid_input(
            "control socket path must not contain '.' or '..'",
        ));
    }
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(invalid_input(
            "control socket path must have a UTF-8 file name",
        ));
    };
    if !name.starts_with("bincore-")
        || !name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
        })
    {
        return Err(invalid_input(
            "control socket file name must start with bincore- and use ASCII letters, digits, '-', '_' or '.'",
        ));
    }
    Ok(path)
}

fn remove_stale_socket(path: &Path) -> io::Result<()> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "control socket path exists and is not a Unix socket",
        ));
    }
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to remove a control socket not owned by this user or writable by another user",
        ));
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "control socket is already served by another process",
            ))
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            std::fs::remove_file(path)
        }
        Err(error) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("cannot prove the existing control socket is stale: {error}"),
        )),
    }
}

pub(super) async fn serve<F, Fut>(
    listener: SocketListener,
    mut handler: F,
) -> io::Result<()>
where
    F: FnMut(String) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<PipeReply>> + Send + 'static,
{
    loop {
        let (stream, _) = listener.listener.accept().await?;
        match handle_connection(stream, &mut handler).await {
            Ok(ConnectionOutcome::Continue) => {}
            Ok(ConnectionOutcome::Close) => return Ok(()),
            Err(error) => {
                eprintln!("control socket connection failed: {error}");
            }
        }
    }
}

enum ConnectionOutcome {
    Continue,
    Close,
}

async fn handle_connection<F, Fut>(
    mut stream: UnixStream,
    handler: &mut F,
) -> io::Result<ConnectionOutcome>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = io::Result<PipeReply>>,
{
    let Some(line) = read_request_line(&mut stream).await? else {
        return Ok(ConnectionOutcome::Continue);
    };
    let reply = match handler(line).await {
        Ok(reply) => reply,
        Err(error) => {
            let message = error.to_string().replace(['\r', '\n'], " ");
            write_error(&mut stream, &message).await?;
            return Ok(ConnectionOutcome::Continue);
        }
    };
    match reply {
        PipeReply::Reply(payload) => {
            write_ok(&mut stream, &payload).await?;
            Ok(ConnectionOutcome::Continue)
        }
        PipeReply::Close {
            reply,
            after_write,
        } => {
            let write_result = write_ok(&mut stream, &reply).await;
            after_write();
            if let Err(error) = write_result {
                eprintln!("cannot write control close response: {error}");
            }
            Ok(ConnectionOutcome::Close)
        }
    }
}

async fn read_request_line(
    stream: &mut UnixStream,
) -> io::Result<Option<String>> {
    timeout(IO_TIMEOUT, async {
        let mut line = Vec::with_capacity(64);
        let mut chunk = [0u8; 64];
        loop {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                if line.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control request ended before newline",
                ));
            }
            for &byte in &chunk[..read] {
                if byte == b'\n' {
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    if line.is_empty() {
                        return Err(invalid_input("empty control request"));
                    }
                    return String::from_utf8(line)
                        .map(Some)
                        .map_err(|_| invalid_input("control request is not UTF-8"));
                }
                if line.len() >= MAX_REQUEST {
                    return Err(invalid_input("control request is too long"));
                }
                line.push(byte);
            }
        }
    })
    .await
    .map_err(|_| timeout_error("read"))?
}

async fn write_ok(stream: &mut UnixStream, payload: &[u8]) -> io::Result<()> {
    let mut response = Vec::with_capacity(payload.len() + 3);
    response.extend_from_slice(b"OK\n");
    response.extend_from_slice(payload);
    write_all(stream, &response).await
}

async fn write_error(stream: &mut UnixStream, message: &str) -> io::Result<()> {
    let mut response = Vec::with_capacity(message.len() + 6);
    response.extend_from_slice(b"ERR ");
    response.extend_from_slice(message.as_bytes());
    response.push(b'\n');
    write_all(stream, &response).await
}

async fn write_all(stream: &mut UnixStream, response: &[u8]) -> io::Result<()> {
    timeout(IO_TIMEOUT, async {
        stream.write_all(response).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| timeout_error("write"))?
}

pub(super) async fn request(path: &str, request: &str) -> io::Result<String> {
    let path = validate_socket_path(path)?;
    let mut line = request.as_bytes().to_vec();
    if !line.ends_with(b"\n") {
        line.push(b'\n');
    }
    if line.len() > MAX_REQUEST + 1 {
        return Err(invalid_input("control request is too long"));
    }
    let mut client = UnixStream::connect(&path).await?;
    timeout(IO_TIMEOUT, async {
        client.write_all(&line).await?;
        client.flush().await
    })
    .await
    .map_err(|_| timeout_error("write"))??;

    let mut response = Vec::new();
    timeout(IO_TIMEOUT, client.read_to_end(&mut response))
        .await
        .map_err(|_| timeout_error("read"))??;
    parse_response(response)
}

fn parse_response(response: Vec<u8>) -> io::Result<String> {
    let response = String::from_utf8(response)
        .map_err(|_| invalid_data("control response is not UTF-8"))?;
    if let Some(payload) = response.strip_prefix("OK\n") {
        return Ok(payload.to_string());
    }
    if let Some(message) = response.strip_prefix("ERR ") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            message.trim_end_matches('\n').to_string(),
        ));
    }
    Err(invalid_data("invalid control response"))
}

fn invalid_input(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn timeout_error(operation: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("control socket {operation} timed out"),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn unique_socket() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "bincore-ipc-test-{}-{nonce}.sock",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn serves_private_socket_and_closes_after_callback() {
        let path = unique_socket();
        let listener = SocketListener::bind(path.to_str().unwrap()).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap().mode() & 0o777,
            0o600
        );
        let closed = Arc::new(AtomicBool::new(false));
        let handler_closed = Arc::clone(&closed);
        let task = tokio::spawn(serve(listener, move |line| {
            let handler_closed = Arc::clone(&handler_closed);
            async move {
                match line.trim() {
                    "status" => Ok(PipeReply::ok(b"ready\n".to_vec())),
                    "close" => Ok(PipeReply::close("bye\n", move || {
                        handler_closed.store(true, Ordering::SeqCst);
                    })),
                    _ => Err(invalid_input("unsupported control command")),
                }
            }
        }));

        assert_eq!(
            request(path.to_str().unwrap(), "status").await.unwrap(),
            "ready\n"
        );
        assert_eq!(
            request(path.to_str().unwrap(), "unknown")
                .await
                .unwrap_err()
                .to_string(),
            "unsupported control command"
        );
        assert_eq!(
            request(path.to_str().unwrap(), "close").await.unwrap(),
            "bye\n"
        );
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(closed.load(Ordering::SeqCst));
        assert!(!path.exists());
    }

    #[test]
    fn rejects_non_socket_and_symlink_targets() {
        let path = unique_socket();
        std::fs::write(&path, b"keep").unwrap();
        assert_eq!(
            SocketListener::bind(path.to_str().unwrap())
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        std::fs::remove_file(&path).unwrap();

        let target = unique_socket();
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(
            SocketListener::bind(path.to_str().unwrap())
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&target).unwrap();
    }

    #[tokio::test]
    async fn replaces_an_unserved_private_socket() {
        let path = unique_socket();
        let stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        drop(stale);
        let listener = SocketListener::bind(path.to_str().unwrap()).unwrap();
        drop(listener);
        assert!(!path.exists());
    }
}
