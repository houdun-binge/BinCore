use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bincore_wg::{
    WireGuardConfig, WireGuardDevice, WireGuardOutput, WireGuardSnapshot,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::error::ClientError;

const COMMAND_QUEUE: usize = 2_048;
const EVENT_QUEUE: usize = 2_048;
const MAX_PENDING_PER_PEER: usize = 64;
const MAX_PENDING_BYTES_PER_PEER: usize = 128 * 1024;
const TICK: Duration = Duration::from_millis(100);
const SNAPSHOT_INTERVAL: Duration = Duration::from_secs(1);

pub(crate) enum WireGuardEvent {
    Packet { peer: usize, packet: Vec<u8> },
    Snapshot(WireGuardSnapshot),
}

enum Command {
    SendPacket { peer: usize, packet: Vec<u8> },
}

#[derive(Clone)]
pub(crate) struct WireGuardHandle {
    commands: mpsc::Sender<Command>,
    snapshot: Arc<Mutex<WireGuardSnapshot>>,
}

impl WireGuardHandle {
    pub fn try_send_packet(&self, peer: usize, packet: Vec<u8>) -> bool {
        self.commands
            .try_send(Command::SendPacket { peer, packet })
            .is_ok()
    }

    pub fn snapshot(&self) -> WireGuardSnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

pub(crate) struct WireGuardLink {
    pub handle: WireGuardHandle,
    pub events: mpsc::Receiver<WireGuardEvent>,
}

pub(crate) fn start(
    config: &WireGuardConfig,
) -> Result<Option<WireGuardLink>, ClientError> {
    if !config.enabled() {
        return Ok(None);
    }
    config.validate().map_err(ClientError::WireGuard)?;
    let listen = config
        .listen
        .ok_or_else(|| ClientError::WireGuard("listen is missing".into()))?;
    let socket = std::net::UdpSocket::bind(listen)?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;
    let device = WireGuardDevice::new(config).map_err(ClientError::WireGuard)?;
    let initial = device.snapshot(Instant::now());
    let snapshot = Arc::new(Mutex::new(initial));
    let (commands_tx, commands_rx) = mpsc::channel(COMMAND_QUEUE);
    let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
    let actor_snapshot = snapshot.clone();
    tokio::spawn(run_actor(
        socket,
        device,
        commands_rx,
        events_tx,
        actor_snapshot,
    ));
    Ok(Some(WireGuardLink {
        handle: WireGuardHandle {
            commands: commands_tx,
            snapshot,
        },
        events: events_rx,
    }))
}

struct PendingQueue {
    packets: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl PendingQueue {
    fn new() -> Self {
        Self {
            packets: VecDeque::new(),
            bytes: 0,
        }
    }

    fn push(&mut self, packet: Vec<u8>) {
        self.bytes = self.bytes.saturating_add(packet.len());
        self.packets.push_back(packet);
        while self.packets.len() > MAX_PENDING_PER_PEER
            || self.bytes > MAX_PENDING_BYTES_PER_PEER
        {
            if let Some(dropped) = self.packets.pop_front() {
                self.bytes = self.bytes.saturating_sub(dropped.len());
            } else {
                break;
            }
        }
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let packet = self.packets.pop_front()?;
        self.bytes = self.bytes.saturating_sub(packet.len());
        Some(packet)
    }

    fn push_front(&mut self, packet: Vec<u8>) {
        self.bytes = self.bytes.saturating_add(packet.len());
        self.packets.push_front(packet);
    }
}

async fn send_output(
    socket: &UdpSocket,
    output: WireGuardOutput,
) {
    for send in output.sends {
        let _ = socket.send_to(&send.data, send.endpoint).await;
    }
}

async fn send_or_queue(
    socket: &UdpSocket,
    device: &mut WireGuardDevice,
    peer: usize,
    packet: Vec<u8>,
    pending: &mut [PendingQueue],
) {
    if pending[peer].packets.is_empty() {
        let mut output = WireGuardOutput::default();
        let egress =
            device.encrypt_packet(Instant::now(), peer, &packet, &mut output);
        send_output(socket, output).await;
        if let Some(send) = egress.datagram {
            let _ = socket.send_to(&send.data, send.endpoint).await;
        }
        if egress.packet_sent {
            return;
        }
    }
    pending[peer].push(packet);
}

async fn flush_peer(
    socket: &UdpSocket,
    device: &mut WireGuardDevice,
    peer: usize,
    pending: &mut [PendingQueue],
) {
    while let Some(packet) = pending[peer].pop() {
        let mut output = WireGuardOutput::default();
        let egress =
            device.encrypt_packet(Instant::now(), peer, &packet, &mut output);
        let sent = egress.packet_sent;
        send_output(socket, output).await;
        if let Some(send) = egress.datagram {
            let _ = socket.send_to(&send.data, send.endpoint).await;
        }
        if !sent {
            pending[peer].push_front(packet);
            break;
        }
    }
}

async fn run_actor(
    socket: UdpSocket,
    mut device: WireGuardDevice,
    mut commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<WireGuardEvent>,
    snapshot: Arc<Mutex<WireGuardSnapshot>>,
) {
    let mut buffer = vec![0u8; 65_536];
    let mut pending: Vec<PendingQueue> = (0..device
        .snapshot(Instant::now())
        .peers
        .len())
        .map(|_| PendingQueue::new())
        .collect();
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(
        tokio::time::MissedTickBehavior::Delay,
    );
    let mut next_snapshot = Instant::now();
    loop {
        tokio::select! {
            result = socket.recv_from(&mut buffer) => {
                let Ok((length, from)) = result else {
                    continue;
                };
                let now = Instant::now();
                let mut output = device.handle_datagram(
                    now,
                    &buffer[..length],
                    from,
                );
                let established = std::mem::take(&mut output.established);
                let packets = std::mem::take(&mut output.packets);
                send_output(&socket, output).await;
                for peer in established {
                    if peer < pending.len() {
                        flush_peer(
                            &socket,
                            &mut device,
                            peer,
                            &mut pending,
                        ).await;
                    }
                }
                for packet in packets {
                    let _ = events
                        .send(WireGuardEvent::Packet {
                            peer: packet.peer,
                            packet: packet.packet,
                        })
                        .await;
                }
            }
            Some(command) = commands.recv() => {
                let Command::SendPacket { peer, packet } = command;
                if peer < pending.len() {
                    send_or_queue(
                        &socket,
                        &mut device,
                        peer,
                        packet,
                        &mut pending,
                    ).await;
                }
            }
            _ = ticker.tick() => {
                let now = Instant::now();
                let output = device.on_timer(now);
                send_output(&socket, output).await;
                if now >= next_snapshot {
                    next_snapshot = now + SNAPSHOT_INTERVAL;
                    let current = device.snapshot(now);
                    *snapshot
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        current.clone();
                    let _ = events.try_send(WireGuardEvent::Snapshot(current));
                }
            }
        }
    }
}

