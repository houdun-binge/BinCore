use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bincore_crypto::{DATA_HEADER_LEN, TAG_LEN};
use bincore_proto::{FRAME_HEADER_LEN, MAX_FRAME_PAYLOAD};
use bincore_punch::tcp_punch;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const PUNCH_TIMEOUT: Duration = Duration::from_secs(2);
const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(400);
const RETRY_DELAY: Duration = Duration::from_millis(300);
const MAX_TCP_FRAME_LEN: usize =
    MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN + 4 + DATA_HEADER_LEN + TAG_LEN;
const EVENT_QUEUE: usize = 1_024;
const COMMAND_QUEUE: usize = 1_024;
const WRITE_QUEUE: usize = 256;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(900);

#[derive(Debug)]
pub enum TcpDirectEvent {
    Connected { from: SocketAddr },
    Frame { from: SocketAddr, data: Vec<u8> },
    Closed { from: SocketAddr },
}

#[derive(Clone)]
pub struct TcpDirectHandle {
    commands: mpsc::Sender<TcpDirectCommand>,
}

impl TcpDirectHandle {
    pub async fn update_targets(&self, targets: Vec<SocketAddr>) {
        let _ = self
            .commands
            .send(TcpDirectCommand::SetTargets(targets))
            .await;
    }

    pub async fn send(&self, to: SocketAddr, data: Vec<u8>) -> bool {
        self.commands
            .send(TcpDirectCommand::Send { to, data })
            .await
            .is_ok()
    }
}

pub struct TcpDirectShutdown {
    commands: mpsc::Sender<TcpDirectCommand>,
    task: JoinHandle<()>,
}

impl TcpDirectShutdown {
    pub async fn shutdown(mut self) {
        let _ = self.commands.send(TcpDirectCommand::Shutdown).await;
        if timeout(SHUTDOWN_TIMEOUT, &mut self.task).await.is_err() {
            self.task.abort();
        }
    }
}

enum TcpDirectCommand {
    SetTargets(Vec<SocketAddr>),
    Send { to: SocketAddr, data: Vec<u8> },
    Shutdown,
}

enum TargetEvent {
    Connected {
        from: SocketAddr,
        writer: mpsc::Sender<Vec<u8>>,
    },
    Frame { from: SocketAddr, data: Vec<u8> },
    Closed { from: SocketAddr },
}

pub fn start(
    enabled: bool,
    local_port: u16,
) -> Option<(
    mpsc::Receiver<TcpDirectEvent>,
    TcpDirectHandle,
    TcpDirectShutdown,
)> {
    if !enabled || local_port == 0 {
        return None;
    }
    let (event_tx, event_rx) = mpsc::channel(EVENT_QUEUE);
    let (command_tx, command_rx) = mpsc::channel(COMMAND_QUEUE);
    let (target_tx, target_rx) = mpsc::channel(EVENT_QUEUE);
    let commands = command_tx.clone();
    let task = tokio::spawn(run(
        local_port,
        command_rx,
        target_tx,
        target_rx,
        event_tx,
    ));
    Some((
        event_rx,
        TcpDirectHandle {
            commands: command_tx,
        },
        TcpDirectShutdown { commands, task },
    ))
}

async fn run(
    local_port: u16,
    mut commands: mpsc::Receiver<TcpDirectCommand>,
    target_tx: mpsc::Sender<TargetEvent>,
    mut target_rx: mpsc::Receiver<TargetEvent>,
    events: mpsc::Sender<TcpDirectEvent>,
) {
    let mut targets: HashMap<SocketAddr, JoinHandle<()>> = HashMap::new();
    let mut writers: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> =
        HashMap::new();
    let mut pending_events: VecDeque<TcpDirectEvent> = VecDeque::new();
    'run: loop {
        if !drain_events(&events, &mut pending_events) {
            break 'run;
        }
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else {
                    break 'run;
                };
                match command {
                    TcpDirectCommand::SetTargets(addresses) => {
                        let desired: HashSet<SocketAddr> =
                            addresses.into_iter().collect();
                        let removed: Vec<SocketAddr> = targets
                            .keys()
                            .filter(|address| !desired.contains(address))
                            .copied()
                            .collect();
                        for address in removed {
                            if let Some(task) = targets.remove(&address) {
                                task.abort();
                            }
                            if writers.remove(&address).is_some() {
                                if !queue_event(
                                    &events,
                                    &mut pending_events,
                                    TcpDirectEvent::Closed {
                                        from: address,
                                    },
                                ) {
                                    break 'run;
                                }
                            }
                        }
                        for address in desired {
                            if targets.contains_key(&address) {
                                continue;
                            }
                            let sender = target_tx.clone();
                            let task = tokio::spawn(run_target(
                                address,
                                local_port,
                                sender,
                            ));
                            targets.insert(address, task);
                        }
                    }
                    TcpDirectCommand::Send { to, data } => {
                        let failed = writers
                            .get(&to)
                            .is_some_and(|writer| {
                                writer.try_send(data).is_err()
                            });
                        if failed {
                            writers.remove(&to);
                            if let Some(task) = targets.remove(&to) {
                                task.abort();
                            }
                            if !queue_event(
                                &events,
                                &mut pending_events,
                                TcpDirectEvent::Closed { from: to },
                            ) {
                                break 'run;
                            }
                        }
                    }
                    TcpDirectCommand::Shutdown => break 'run,
                }
            }
            Some(event) = target_rx.recv(), if pending_events.len() < EVENT_QUEUE => {
                match event {
                    TargetEvent::Connected { from, writer } => {
                        writers.insert(from, writer);
                        if !queue_event(
                            &events,
                            &mut pending_events,
                            TcpDirectEvent::Connected { from },
                        ) {
                            break 'run;
                        }
                    }
                    TargetEvent::Frame { from, data } => {
                        if !queue_event(
                            &events,
                            &mut pending_events,
                            TcpDirectEvent::Frame { from, data },
                        ) {
                            break 'run;
                        }
                    }
                    TargetEvent::Closed { from } => {
                        writers.remove(&from);
                        if !queue_event(
                            &events,
                            &mut pending_events,
                            TcpDirectEvent::Closed { from },
                        ) {
                            break 'run;
                        }
                    }
                }
            }
            _ = sleep(Duration::from_millis(1)), if !pending_events.is_empty() => {}
        }
    }
    for task in targets.into_values() {
        task.abort();
    }
}

fn queue_event(
    events: &mpsc::Sender<TcpDirectEvent>,
    pending: &mut VecDeque<TcpDirectEvent>,
    event: TcpDirectEvent,
) -> bool {
    pending.push_back(event);
    drain_events(events, pending)
}

fn drain_events(
    events: &mpsc::Sender<TcpDirectEvent>,
    pending: &mut VecDeque<TcpDirectEvent>,
) -> bool {
    while let Some(event) = pending.pop_front() {
        match events.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(event)) => {
                pending.push_front(event);
                return true;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return false;
            }
        }
    }
    true
}

async fn run_target(
    remote: SocketAddr,
    local_port: u16,
    events: mpsc::Sender<TargetEvent>,
) {
    loop {
        match tcp_punch(
            local_port,
            &[remote],
            PUNCH_TIMEOUT,
            ATTEMPT_TIMEOUT,
        )
        .await
        {
            Ok(result) => {
                serve_connection(remote, result.stream, &events).await;
                sleep(RETRY_DELAY).await;
            }
            Err(_) => sleep(RETRY_DELAY).await,
        }
    }
}

async fn serve_connection(
    remote: SocketAddr,
    stream: TcpStream,
    events: &mpsc::Sender<TargetEvent>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let (write_tx, mut write_rx) = mpsc::channel(WRITE_QUEUE);
    if events
        .send(TargetEvent::Connected {
            from: remote,
            writer: write_tx,
        })
        .await
        .is_err()
    {
        return;
    }
    let mut writer_task = tokio::spawn(async move {
        while let Some(data) = write_rx.recv().await {
            if write_frame(&mut writer, &data).await.is_err() {
                break;
            }
        }
    });
    loop {
        tokio::select! {
            frame = read_frame(&mut reader) => {
                match frame {
                    Ok(Some(data)) => {
                        if events
                            .send(TargetEvent::Frame {
                                from: remote,
                                data,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            _ = &mut writer_task => break,
        }
    }
    writer_task.abort();
    let _ = events
        .send(TargetEvent::Closed { from: remote })
        .await;
}

async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match reader.read_exact(&mut length).await {
        Ok(_) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    }
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_TCP_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid BinCore TCP direct frame length",
        ));
    }
    let mut data = vec![0u8; length];
    reader.read_exact(&mut data).await?;
    Ok(Some(data))
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> io::Result<()> {
    if data.is_empty() || data.len() > MAX_TCP_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid BinCore TCP direct frame length",
        ));
    }
    let length = (data.len() as u32).to_be_bytes();
    let mut framed = Vec::with_capacity(4 + data.len());
    framed.extend_from_slice(&length);
    framed.extend_from_slice(data);
    writer.write_all(&framed).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn maximum_frame_roundtrips_and_invalid_lengths_are_rejected() {
        assert_eq!(
            MAX_TCP_FRAME_LEN,
            MAX_FRAME_PAYLOAD
                + FRAME_HEADER_LEN
                + 4
                + DATA_HEADER_LEN
                + TAG_LEN
        );
        let (mut writer, mut reader) =
            duplex(MAX_TCP_FRAME_LEN + 16);
        let data = vec![0x5a; MAX_TCP_FRAME_LEN];
        let expected = data.clone();
        let write_task = tokio::spawn(async move {
            write_frame(&mut writer, &data).await
        });
        let received = read_frame(&mut reader).await.unwrap().unwrap();
        assert_eq!(received, expected);
        write_task.await.unwrap().unwrap();

        let (mut writer, mut reader) = duplex(64);
        writer.write_all(&0u32.to_be_bytes()).await.unwrap();
        assert_eq!(
            read_frame(&mut reader).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let (mut writer, mut reader) = duplex(64);
        writer
            .write_all(&((MAX_TCP_FRAME_LEN as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut reader).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let (mut writer, mut reader) = duplex(64);
        writer.write_all(&8u32.to_be_bytes()).await.unwrap();
        writer.write_all(&[1, 2]).await.unwrap();
        drop(writer);
        assert_eq!(
            read_frame(&mut reader).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        let (mut writer, _reader) = duplex(64);
        assert_eq!(
            write_frame(&mut writer, &[]).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let oversized = vec![0u8; MAX_TCP_FRAME_LEN + 1];
        assert_eq!(
            write_frame(&mut writer, &oversized)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
