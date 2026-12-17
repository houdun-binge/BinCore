use std::ffi::{c_void, OsStr};
use std::future::Future;
use std::io;
use std::mem::size_of;
use std::ptr::null_mut;
use std::slice;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeServer, PipeMode, ServerOptions,
};
use tokio::time::{timeout, Duration};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, HANDLE, HLOCAL,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken,
};

use crate::PipeReply;

const MAX_REQUEST: usize = 128;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct PipeListener {
    pipe_name: String,
    server: NamedPipeServer,
}

impl PipeListener {
    pub(super) fn bind(pipe_name: &str) -> io::Result<Self> {
        validate_pipe_name(pipe_name)?;
        let server = create_server(OsStr::new(pipe_name), true)?;
        Ok(Self {
            pipe_name: pipe_name.to_string(),
            server,
        })
    }

    fn create_next(&self) -> io::Result<NamedPipeServer> {
        create_server(OsStr::new(&self.pipe_name), false)
    }
}

fn validate_pipe_name(pipe_name: &str) -> io::Result<()> {
    let Some(name) = pipe_name.strip_prefix(r"\\.\pipe\bincore-") else {
        return Err(invalid_input(
            "control pipe must use \\\\.\\pipe\\bincore-* on the local computer",
        ));
    };
    if name.is_empty()
        || pipe_name.len() > 136
        || !name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
        })
    {
        return Err(invalid_input("invalid BinCore control pipe name"));
    }
    Ok(())
}

fn create_server(name: &OsStr, first: bool) -> io::Result<NamedPipeServer> {
    let sddl = restricted_pipe_sddl()?;
    let descriptor = security_descriptor(&sddl)?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let result = unsafe {
        ServerOptions::new()
            .pipe_mode(PipeMode::Byte)
            .reject_remote_clients(true)
            .first_pipe_instance(first)
            .create_with_security_attributes_raw(
                name,
                &mut attributes as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
    };
    unsafe {
        LocalFree(descriptor as HLOCAL);
    }
    result
}

fn restricted_pipe_sddl() -> io::Result<String> {
    let sid = current_user_sid()?;
    Ok(format!(
        "D:P(A;;GA;;;{sid})(A;;GA;;;SY)(A;;GA;;;BA)"
    ))
}

fn current_user_sid() -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    let result = current_user_sid_from_token(token);
    unsafe {
        CloseHandle(token);
    }
    result
}

fn current_user_sid_from_token(token: HANDLE) -> io::Result<String> {
    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let word_size = size_of::<usize>();
    let mut buffer = vec![0usize; (needed as usize).div_ceil(word_size)];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut c_void,
            (buffer.len() * word_size) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let mut raw_sid = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut raw_sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut len = 0usize;
    while unsafe { *raw_sid.add(len) } != 0 {
        len += 1;
    }
    let sid =
        String::from_utf16_lossy(unsafe { slice::from_raw_parts(raw_sid, len) });
    unsafe {
        LocalFree(raw_sid as HLOCAL);
    }
    Ok(sid)
}

fn security_descriptor(sddl: &str) -> io::Result<PSECURITY_DESCRIPTOR> {
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(descriptor)
}

pub(super) async fn serve<F, Fut>(
    mut listener: PipeListener,
    mut handler: F,
) -> io::Result<()>
where
    F: FnMut(String) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<PipeReply>> + Send + 'static,
{
    loop {
        listener.server.connect().await?;
        let next = listener.create_next()?;
        let connected = std::mem::replace(&mut listener.server, next);
        match handle_connection(connected, &mut handler).await {
            Ok(ConnectionOutcome::Continue) => {}
            Ok(ConnectionOutcome::Close) => return Ok(()),
            Err(error) => {
                eprintln!("control pipe connection failed: {error}");
            }
        }
    }
}

enum ConnectionOutcome {
    Continue,
    Close,
}

async fn handle_connection<F, Fut>(
    mut pipe: NamedPipeServer,
    handler: &mut F,
) -> io::Result<ConnectionOutcome>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = io::Result<PipeReply>>,
{
    let Some(line) = read_request_line(&mut pipe).await? else {
        return Ok(ConnectionOutcome::Continue);
    };
    let reply = match handler(line).await {
        Ok(reply) => reply,
        Err(error) => {
            let message = error.to_string().replace(['\r', '\n'], " ");
            write_error(&mut pipe, &message).await?;
            return Ok(ConnectionOutcome::Continue);
        }
    };
    match reply {
        PipeReply::Reply(payload) => {
            write_ok(&mut pipe, &payload).await?;
            Ok(ConnectionOutcome::Continue)
        }
        PipeReply::Close {
            reply,
            after_write,
        } => {
            let write_result = write_ok(&mut pipe, &reply).await;
            after_write();
            if let Err(error) = write_result {
                eprintln!("cannot write control close response: {error}");
            }
            Ok(ConnectionOutcome::Close)
        }
    }
}

async fn read_request_line(
    pipe: &mut NamedPipeServer,
) -> io::Result<Option<String>> {
    timeout(IO_TIMEOUT, async {
        let mut line = Vec::with_capacity(64);
        let mut chunk = [0u8; 64];
        loop {
            let read = pipe.read(&mut chunk).await?;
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

async fn write_ok(pipe: &mut NamedPipeServer, payload: &[u8]) -> io::Result<()> {
    let mut response = Vec::with_capacity(payload.len() + 3);
    response.extend_from_slice(b"OK\n");
    response.extend_from_slice(payload);
    write_all(pipe, &response).await
}

async fn write_error(pipe: &mut NamedPipeServer, message: &str) -> io::Result<()> {
    let mut response = Vec::with_capacity(message.len() + 6);
    response.extend_from_slice(b"ERR ");
    response.extend_from_slice(message.as_bytes());
    response.push(b'\n');
    write_all(pipe, &response).await
}

async fn write_all(pipe: &mut NamedPipeServer, response: &[u8]) -> io::Result<()> {
    timeout(IO_TIMEOUT, async {
        pipe.write_all(response).await?;
        pipe.flush().await
    })
    .await
    .map_err(|_| timeout_error("write"))?
}

pub(super) async fn request(pipe_name: &str, request: &str) -> io::Result<String> {
    validate_pipe_name(pipe_name)?;
    let mut line = request.as_bytes().to_vec();
    if !line.ends_with(b"\n") {
        line.push(b'\n');
    }
    if line.len() > MAX_REQUEST + 1 {
        return Err(invalid_input("control request is too long"));
    }
    let mut client = ClientOptions::new().open(pipe_name)?;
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
        format!("control pipe {operation} timed out"),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn unique_pipe() -> String {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(r"\\.\pipe\bincore-ipc-test-{}-{nonce}", std::process::id())
    }

    #[tokio::test]
    async fn serves_multiple_requests_and_closes_after_callback() {
        let pipe = unique_pipe();
        let listener = PipeListener::bind(&pipe).unwrap();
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

        assert_eq!(request(&pipe, "status").await.unwrap(), "ready\n");
        assert_eq!(request(&pipe, "status\n").await.unwrap(), "ready\n");
        let error = request(&pipe, "unknown").await.unwrap_err();
        assert_eq!(error.to_string(), "unsupported control command");
        assert_eq!(request(&pipe, "close").await.unwrap(), "bye\n");
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(closed.load(Ordering::SeqCst));
    }
}
