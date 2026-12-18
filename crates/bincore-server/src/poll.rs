use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bincore_proto::NodeId;
use bincore_relay::{
    decode_poll_tls_frames_owned, load_server_websocket_tls_config,
    read_poll_http_request, validate_poll_path, write_poll_http_response,
    PollErrorCode, PollMessage, PollOutbox, RelayWireMessage, TlsFrame,
};
use bytes::Bytes;
use rand::RngCore;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::tls::{RelayTransport, TlsHub, TlsServerEvent};

const POLL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const POLL_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_SESSION_IDLE: Duration = Duration::from_secs(120);
const POLL_MAX_SESSIONS: usize = 1024;
const POLL_OUTBOUND_CAPACITY: usize = 256;
const POLL_CLEANUP_INTERVAL: Duration = Duration::from_secs(15);
pub(crate) const POLL_LISTENER_ID: u64 = 4;

pub struct PollServerEndpoint {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    path: String,
    sessions: Arc<Mutex<HashMap<[u8; 16], PollSession>>>,
}

struct PollSession {
    challenge: [u8; 32],
    last_seen: Instant,
    principal: Option<PollPrincipal>,
    outbox: Arc<StdMutex<PollOutbox>>,
    last_send_sequence: u64,
    revoked: Arc<AtomicBool>,
}

struct PollPrincipal {
    network_id: [u8; 16],
    node_id: NodeId,
    outbound: mpsc::Sender<RelayWireMessage>,
    connection_id: u64,
}

impl PollServerEndpoint {
    pub async fn bind(
        listen: SocketAddr,
        certificate_path: &Path,
        private_key_path: &Path,
        path: &str,
    ) -> Result<Self, String> {
        validate_poll_path(path)?;
        let listener = TcpListener::bind(listen).await.map_err(|error| {
            format!("cannot bind HTTP polling endpoint {listen}: {error}")
        })?;
        let config = load_server_websocket_tls_config(
            certificate_path,
            private_key_path,
        )
        .map_err(|error| {
            format!(
                "cannot load HTTP polling TLS certificate or key: {error}"
            )
        })?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(config),
            path: path.to_string(),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) fn start(
        self,
        hub: TlsHub,
        signals: mpsc::Sender<TlsServerEvent>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let PollServerEndpoint {
                listener,
                acceptor,
                path,
                sessions,
            } = self;
            let mut cleanup =
                tokio::time::interval(POLL_CLEANUP_INTERVAL);
            cleanup
                .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (stream, peer) = match accepted {
                            Ok(accepted) => accepted,
                            Err(_) => {
                                tokio::task::yield_now().await;
                                continue;
                            }
                        };
                        if !hub.allow_connection(peer.ip()) {
                            drop(stream);
                            continue;
                        }
                        let acceptor = acceptor.clone();
                        let path = path.clone();
                        let hub = hub.clone();
                        let signals = signals.clone();
                        let sessions = Arc::clone(&sessions);
                        tokio::spawn(async move {
                            serve_poll_connection(
                                acceptor,
                                stream,
                                peer,
                                &path,
                                hub,
                                signals,
                                sessions,
                            )
                            .await;
                        });
                    }
                    _ = cleanup.tick() => {
                        cleanup_poll_sessions(&sessions, &hub).await;
                    }
                }
            }
        })
    }
}

async fn cleanup_poll_sessions(
    sessions: &Mutex<HashMap<[u8; 16], PollSession>>,
    hub: &TlsHub,
) {
    let mut expired = Vec::new();
    {
        let mut guard = sessions.lock().await;
        let keys: Vec<[u8; 16]> = guard
            .iter()
            .filter(|(_, session)| {
                session.last_seen.elapsed() > POLL_SESSION_IDLE
                    || session.revoked.load(Ordering::Relaxed)
            })
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            if let Some(session) = guard.remove(&key) {
                expired.push(session.principal);
            }
        }
    }
    for principal in expired.into_iter().flatten() {
        hub.unregister(
            (principal.network_id, principal.node_id),
            POLL_LISTENER_ID,
            principal.connection_id,
        )
        .await;
    }
}

async fn serve_poll_connection(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
    path: &str,
    hub: TlsHub,
    signals: mpsc::Sender<TlsServerEvent>,
    sessions: Arc<Mutex<HashMap<[u8; 16], PollSession>>>,
) {
    let _ = stream.set_nodelay(true);
    let mut stream = match timeout(
        POLL_HANDSHAKE_TIMEOUT,
        acceptor.accept(stream),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        _ => return,
    };
    loop {
        let request = match timeout(
            POLL_HTTP_TIMEOUT,
            read_poll_http_request(&mut stream),
        )
        .await
        {
            Ok(Ok(request)) => request,
            _ => return,
        };
        let close = request
            .header("connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"));
        if request.method != "POST" || request.path != path {
            let body = PollMessage::Error {
                code: PollErrorCode::NotFound,
            }
            .encode()
            .unwrap_or_default();
            let _ =
                write_poll_http_response(&mut stream, 404, &body).await;
            if close {
                return;
            }
            continue;
        }
        let message = match PollMessage::decode(&request.body) {
            Ok(message) => message,
            Err(_) => {
                let body = PollMessage::Error {
                    code: PollErrorCode::Malformed,
                }
                .encode()
                .unwrap_or_default();
                let _ = write_poll_http_response(
                    &mut stream,
                    200,
                    &body,
                )
                .await;
                if close {
                    return;
                }
                continue;
            }
        };
        let reply = match handle_poll_message(
            message,
            peer,
            &hub,
            &signals,
            &sessions,
        )
        .await
        {
            Ok(reply) => reply,
            Err(code) => PollMessage::Error { code },
        };
        let body = reply.encode().unwrap_or_else(|_| {
            PollMessage::Error {
                code: PollErrorCode::Malformed,
            }
            .encode()
            .unwrap_or_default()
        });
        let written = timeout(
            POLL_HTTP_TIMEOUT,
            write_poll_http_response(&mut stream, 200, &body),
        )
        .await;
        if written.is_err() || written.is_ok_and(|result| result.is_err()) {
            return;
        }
        if close {
            return;
        }
    }
}

async fn handle_poll_message(
    message: PollMessage,
    peer: SocketAddr,
    hub: &TlsHub,
    signals: &mpsc::Sender<TlsServerEvent>,
    sessions: &Mutex<HashMap<[u8; 16], PollSession>>,
) -> Result<PollMessage, PollErrorCode> {
    match message {
        PollMessage::Open => {
            cleanup_poll_sessions(sessions, hub).await;
            let mut guard = sessions.lock().await;
            if guard.len() >= POLL_MAX_SESSIONS {
                return Err(PollErrorCode::Busy);
            }
            let mut session_id = [0u8; 16];
            loop {
                rand::rngs::OsRng.fill_bytes(&mut session_id);
                if session_id != [0u8; 16]
                    && !guard.contains_key(&session_id)
                {
                    break;
                }
            }
            let mut challenge = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut challenge);
            guard.insert(
                session_id,
                PollSession {
                    challenge,
                    last_seen: Instant::now(),
                    principal: None,
                    outbox: Arc::new(StdMutex::new(PollOutbox::new())),
                    last_send_sequence: 0,
                    revoked: Arc::new(AtomicBool::new(false)),
                },
            );
            Ok(PollMessage::Challenge {
                session_id,
                challenge,
            })
        }
        PollMessage::Authenticate {
            session_id,
            authentication,
        } => {
            let mut guard = sessions.lock().await;
            let Some(session) = guard.get_mut(&session_id) else {
                return Err(PollErrorCode::NotFound);
            };
            if session.last_seen.elapsed() > POLL_SESSION_IDLE {
                guard.remove(&session_id);
                return Err(PollErrorCode::NotFound);
            }
            session.last_seen = Instant::now();
            if session.principal.is_some() {
                return Ok(PollMessage::AuthResult {
                    session_id,
                    accepted: true,
                });
            }
            if authentication.verify(&session.challenge).is_err()
                || hub.is_revoked(
                    authentication.network_id,
                    authentication.node_id,
                )
            {
                guard.remove(&session_id);
                return Ok(PollMessage::AuthResult {
                    session_id,
                    accepted: false,
                });
            }
            let (outbound, outbound_rx) = mpsc::channel::<
                RelayWireMessage,
            >(POLL_OUTBOUND_CAPACITY);
            let Some((connection_id, revoke_rx)) = hub
                .register(
                    authentication.network_id,
                    authentication.node_id,
                    POLL_LISTENER_ID,
                    RelayTransport::Poll,
                    peer,
                    outbound.clone(),
                )
                .await
            else {
                guard.remove(&session_id);
                return Ok(PollMessage::AuthResult {
                    session_id,
                    accepted: false,
                });
            };
            let outbox_session = guard.get(&session_id).unwrap();
            let outbox = Arc::clone(&outbox_session.outbox);
            let revoked = Arc::clone(&outbox_session.revoked);
            spawn_session_pump(
                outbound_rx,
                revoke_rx,
                Arc::clone(&outbox),
                Arc::clone(&revoked),
                hub.clone(),
                authentication.network_id,
                authentication.node_id,
                connection_id,
            );
            let session = guard.get_mut(&session_id).unwrap();
            session.principal = Some(PollPrincipal {
                network_id: authentication.network_id,
                node_id: authentication.node_id,
                outbound,
                connection_id,
            });
            Ok(PollMessage::AuthResult {
                session_id,
                accepted: true,
            })
        }
        PollMessage::Send {
            session_id,
            sequence,
            frames,
        } => {
            if sequence == 0 {
                return Err(PollErrorCode::Protocol);
            }
            let mut guard = sessions.lock().await;
            let Some(session) = guard.get_mut(&session_id) else {
                return Err(PollErrorCode::NotFound);
            };
            if session.last_seen.elapsed() > POLL_SESSION_IDLE {
                guard.remove(&session_id);
                return Err(PollErrorCode::NotFound);
            }
            session.last_seen = Instant::now();
            let Some(principal) = session.principal.as_ref() else {
                return Err(PollErrorCode::Unauthorized);
            };
            if session.revoked.load(Ordering::Relaxed)
                || hub.is_revoked(principal.network_id, principal.node_id)
            {
                session.revoked.store(true, Ordering::Relaxed);
                return Err(PollErrorCode::Unauthorized);
            }
            if sequence <= session.last_send_sequence {
                return Ok(PollMessage::SendAck {
                    session_id,
                    sequence,
                    accepted: true,
                });
            }
            let decoded =
                decode_poll_tls_frames_owned(Bytes::from(frames)).map_err(
                    |_| PollErrorCode::Malformed,
                )?;
            let network_id = principal.network_id;
            let node_id = principal.node_id;
            let outbound = principal.outbound.clone();
            for frame in decoded {
                match frame {
                    TlsFrame::Signal(payload) => {
                        if signals
                            .try_send(TlsServerEvent {
                                payload,
                                source: peer,
                                reply: outbound.clone(),
                            })
                            .is_err()
                        {
                            return Err(PollErrorCode::Busy);
                        }
                    }
                    TlsFrame::Relay(payload) => {
                        hub.forward_relay_payload(
                            network_id,
                            node_id,
                            payload,
                        )
                        .await;
                    }
                    TlsFrame::Ping(nonce) => {
                        session
                            .outbox
                            .lock()
                            .unwrap_or_else(|poisoned| {
                                poisoned.into_inner()
                            })
                            .push(TlsFrame::Pong(nonce))
                            .map_err(|_| PollErrorCode::TooLarge)?;
                    }
                    TlsFrame::Pong(_) => {}
                    _ => return Err(PollErrorCode::Protocol),
                }
            }
            session.last_send_sequence = sequence;
            Ok(PollMessage::SendAck {
                session_id,
                sequence,
                accepted: true,
            })
        }
        PollMessage::Poll {
            session_id,
            acknowledged_sequence,
        } => {
            let mut guard = sessions.lock().await;
            let Some(session) = guard.get_mut(&session_id) else {
                return Err(PollErrorCode::NotFound);
            };
            if session.last_seen.elapsed() > POLL_SESSION_IDLE {
                guard.remove(&session_id);
                return Err(PollErrorCode::NotFound);
            }
            session.last_seen = Instant::now();
            let Some(principal) = session.principal.as_ref() else {
                return Err(PollErrorCode::Unauthorized);
            };
            if session.revoked.load(Ordering::Relaxed)
                || hub.is_revoked(principal.network_id, principal.node_id)
            {
                session.revoked.store(true, Ordering::Relaxed);
                return Err(PollErrorCode::Unauthorized);
            }
            let batch = session
                .outbox
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .poll(acknowledged_sequence);
            Ok(PollMessage::PollData {
                session_id,
                sequence: batch.sequence,
                frames: batch.frames,
            })
        }
        PollMessage::Close { session_id } => {
            let removed = {
                let mut guard = sessions.lock().await;
                guard.remove(&session_id)
            };
            if let Some(session) = removed {
                session.revoked.store(true, Ordering::Relaxed);
                if let Some(principal) = session.principal {
                    hub.unregister(
                        (principal.network_id, principal.node_id),
                        POLL_LISTENER_ID,
                        principal.connection_id,
                    )
                    .await;
                }
            }
            Ok(PollMessage::PollData {
                session_id,
                sequence: 0,
                frames: Vec::new(),
            })
        }
        PollMessage::Challenge { .. }
        | PollMessage::AuthResult { .. }
        | PollMessage::SendAck { .. }
        | PollMessage::PollData { .. }
        | PollMessage::Error { .. } => Err(PollErrorCode::Protocol),
    }
}

fn spawn_session_pump(
    mut outbound_rx: mpsc::Receiver<RelayWireMessage>,
    mut revoke_rx: oneshot::Receiver<()>,
    outbox: Arc<StdMutex<PollOutbox>>,
    revoked: Arc<AtomicBool>,
    hub: TlsHub,
    network_id: [u8; 16],
    node_id: NodeId,
    connection_id: u64,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut revoke_rx => {
                    revoked.store(true, Ordering::Relaxed);
                    break;
                }
                message = outbound_rx.recv() => {
                    let Some(message) = message else {
                        revoked.store(true, Ordering::Relaxed);
                        break;
                    };
                    if let RelayWireMessage::Frame(frame) = message {
                        let _ = outbox
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push(frame);
                    }
                }
            }
        }
        hub.unregister(
            (network_id, node_id),
            POLL_LISTENER_ID,
            connection_id,
        )
        .await;
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bincore_crypto::{Identity, RevocationAuthority};
    use bincore_relay::{
        encode_poll_tls_frames, TlsAuthentication,
    };
    use tokio::sync::mpsc;

    use super::*;
    use crate::admission::{AdmissionLimiter, PreAuthConfig};
    use crate::relay_policy::RelayTraffic;
    use crate::revocation::ServerRevocationStore;

    fn test_hub(
        revocations: ServerRevocationStore,
    ) -> (TlsHub, mpsc::Receiver<TlsServerEvent>) {
        let hub = TlsHub::new(
            Arc::new(RelayTraffic::with_policy(
                Instant::now(),
                0,
                0,
                0,
                false,
            )),
            revocations,
            Arc::new(AdmissionLimiter::new(
                PreAuthConfig::default(),
                Instant::now(),
            )),
            None,
            None,
        );
        let (_signals, receiver) = mpsc::channel(16);
        (hub, receiver)
    }

    async fn open_session(
        sessions: &Mutex<HashMap<[u8; 16], PollSession>>,
        hub: &TlsHub,
        signals: &mpsc::Sender<TlsServerEvent>,
    ) -> ([u8; 16], [u8; 32]) {
        match handle_poll_message(
            PollMessage::Open,
            "198.51.100.10:40000".parse().unwrap(),
            hub,
            signals,
            sessions,
        )
        .await
        .expect("open")
        {
            PollMessage::Challenge {
                session_id,
                challenge,
            } => (session_id, challenge),
            other => panic!("unexpected open response: {other:?}"),
        }
    }

    async fn authenticate(
        sessions: &Mutex<HashMap<[u8; 16], PollSession>>,
        hub: &TlsHub,
        signals: &mpsc::Sender<TlsServerEvent>,
        identity: &Identity,
        network_id: [u8; 16],
    ) -> ([u8; 16], PollMessage) {
        let (session_id, challenge) =
            open_session(sessions, hub, signals).await;
        let authentication =
            TlsAuthentication::sign(identity, &challenge, network_id);
        let response = handle_poll_message(
            PollMessage::Authenticate {
                session_id,
                authentication,
            },
            "198.51.100.10:40000".parse().unwrap(),
            hub,
            signals,
            sessions,
        )
        .await
        .expect("authenticate");
        (session_id, response)
    }

    #[tokio::test]
    async fn polling_rejects_bad_signatures_and_pre_revoked_nodes() {
        let authority = RevocationAuthority::from_seed([121u8; 32]);
        let revocations =
            ServerRevocationStore::new(vec![authority.trust(1)]);
        let (hub, _signals_rx) = test_hub(revocations.clone());
        let (signals, mut signal_rx) = mpsc::channel(16);
        let sessions = Mutex::new(HashMap::new());
        let identity = Identity::from_seed([122u8; 32]);
        let network = [0x61u8; 16];
        let peer = "198.51.100.11:40000".parse().unwrap();

        let (session_id, challenge) =
            open_session(&sessions, &hub, &signals).await;
        let mut authentication =
            TlsAuthentication::sign(&identity, &challenge, network);
        authentication.signature[0] ^= 0x80;
        assert_eq!(
            handle_poll_message(
                PollMessage::Authenticate {
                    session_id,
                    authentication,
                },
                peer,
                &hub,
                &signals,
                &sessions,
            )
            .await
            .unwrap(),
            PollMessage::AuthResult {
                session_id,
                accepted: false,
            }
        );
        assert!(!sessions.lock().await.contains_key(&session_id));

        let list = authority
            .sign(
                network,
                1,
                1,
                1_700_000_000,
                vec![identity.node_id()],
            )
            .unwrap();
        assert!(revocations.apply_signed(&list).unwrap());
        let (revoked_session, response) = authenticate(
            &sessions,
            &hub,
            &signals,
            &identity,
            network,
        )
        .await;
        assert_eq!(
            response,
            PollMessage::AuthResult {
                session_id: revoked_session,
                accepted: false,
            }
        );
        assert_eq!(hub.active().await, 0);
        assert!(signal_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn polling_send_retry_is_idempotent_and_outbox_batches_retransmit() {
        let (hub, _signals_rx) = test_hub(ServerRevocationStore::disabled());
        let (signals, mut signal_rx) = mpsc::channel(16);
        let sessions = Mutex::new(HashMap::new());
        let identity = Identity::from_seed([123u8; 32]);
        let network = [0x62u8; 16];
        let peer = "198.51.100.12:40000".parse().unwrap();
        let (session_id, response) = authenticate(
            &sessions,
            &hub,
            &signals,
            &identity,
            network,
        )
        .await;
        assert_eq!(
            response,
            PollMessage::AuthResult {
                session_id,
                accepted: true,
            }
        );

        let frames = encode_poll_tls_frames(&[
            TlsFrame::Signal(b"one-signal".to_vec().into()),
        ])
        .unwrap();
        let send = PollMessage::Send {
            session_id,
            sequence: 1,
            frames: frames.clone(),
        };
        let expected_ack = PollMessage::SendAck {
            session_id,
            sequence: 1,
            accepted: true,
        };
        assert_eq!(
            handle_poll_message(
                send.clone(),
                peer,
                &hub,
                &signals,
                &sessions,
            )
            .await
            .unwrap(),
            expected_ack
        );
        assert_eq!(
            handle_poll_message(
                send,
                peer,
                &hub,
                &signals,
                &sessions,
            )
            .await
            .unwrap(),
            expected_ack
        );
        let event = signal_rx.try_recv().expect("single signal delivery");
        assert_eq!(event.payload.as_ref(), b"one-signal");
        assert!(signal_rx.try_recv().is_err());

        event
            .reply
            .send(RelayWireMessage::Frame(TlsFrame::Relay(
                b"server-frame".to_vec().into(),
            )))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let queued = sessions
                .lock()
                .await
                .get(&session_id)
                .unwrap()
                .outbox
                .lock()
                .unwrap()
                .queued_frames();
            if queued == 1 {
                break;
            }
            assert!(Instant::now() < deadline, "outbox pump stalled");
            tokio::task::yield_now().await;
        }

        let first = handle_poll_message(
            PollMessage::Poll {
                session_id,
                acknowledged_sequence: 0,
            },
            peer,
            &hub,
            &signals,
            &sessions,
        )
        .await
        .unwrap();
        let (sequence, first_frames) = match &first {
            PollMessage::PollData {
                sequence, frames, ..
            } => (*sequence, frames.clone()),
            other => panic!("unexpected poll response: {other:?}"),
        };
        assert_eq!(sequence, 1);
        let decoded =
            decode_poll_tls_frames_owned(Bytes::from(first_frames)).unwrap();
        assert!(matches!(
            decoded.as_slice(),
            [TlsFrame::Relay(payload)]
                if payload.as_ref() == b"server-frame"
        ));
        assert_eq!(
            handle_poll_message(
                PollMessage::Poll {
                    session_id,
                    acknowledged_sequence: 0,
                },
                peer,
                &hub,
                &signals,
                &sessions,
            )
            .await
            .unwrap(),
            first
        );
        assert_eq!(
            handle_poll_message(
                PollMessage::Poll {
                    session_id,
                    acknowledged_sequence: 1,
                },
                peer,
                &hub,
                &signals,
                &sessions,
            )
            .await
            .unwrap(),
            PollMessage::PollData {
                session_id,
                sequence: 1,
                frames: Vec::new(),
            }
        );
    }

    #[tokio::test]
    async fn polling_revocation_invalidates_authenticated_session() {
        let authority = RevocationAuthority::from_seed([124u8; 32]);
        let revocations =
            ServerRevocationStore::new(vec![authority.trust(1)]);
        let (hub, _signals_rx) = test_hub(revocations.clone());
        let (signals, _signal_rx) = mpsc::channel(16);
        let sessions = Mutex::new(HashMap::new());
        let identity = Identity::from_seed([125u8; 32]);
        let network = [0x63u8; 16];
        let peer = "198.51.100.13:40000".parse().unwrap();
        let (session_id, response) = authenticate(
            &sessions,
            &hub,
            &signals,
            &identity,
            network,
        )
        .await;
        assert_eq!(
            response,
            PollMessage::AuthResult {
                session_id,
                accepted: true,
            }
        );
        let list = authority
            .sign(
                network,
                1,
                1,
                1_700_000_010,
                vec![identity.node_id()],
            )
            .unwrap();
        revocations.apply_signed(&list).unwrap();
        hub.disconnect_revoked(
            network,
            &[identity.node_id()],
        )
        .await;
        assert_eq!(
            handle_poll_message(
                PollMessage::Send {
                    session_id,
                    sequence: 1,
                    frames: encode_poll_tls_frames(&[TlsFrame::Relay(
                        b"blocked".to_vec().into(),
                    )])
                    .unwrap(),
                },
                peer,
                &hub,
                &signals,
                &sessions,
            )
            .await,
            Err(PollErrorCode::Unauthorized)
        );
        assert_eq!(
            handle_poll_message(
                PollMessage::Poll {
                    session_id,
                    acknowledged_sequence: 0,
                },
                peer,
                &hub,
                &signals,
                &sessions,
            )
            .await,
            Err(PollErrorCode::Unauthorized)
        );
    }
}
