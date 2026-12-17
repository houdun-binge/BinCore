use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use bincore_punch::{
    discover_upnp_gateway, upnp_add_port_mapping,
    upnp_delete_port_mapping, upnp_get_external_address, UpnpGateway,
    UpnpPortProtocol, UPNP_DEFAULT_LEASE_SECS,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const UPNP_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);
const UPNP_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const UPNP_RETRY_INTERVAL: Duration = Duration::from_secs(10);
const UPNP_DELETE_TIMEOUT: Duration = Duration::from_millis(600);
const UPNP_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(1_600);
const UPNP_MAPPING_PORT_ATTEMPTS: u16 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpnpState {
    Disabled,
    Discovering,
    Requesting,
    Active,
    Retrying,
    Deleting,
    Closed,
}

impl fmt::Display for UpnpState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Disabled => "disabled",
            Self::Discovering => "discovering",
            Self::Requesting => "requesting",
            Self::Active => "active",
            Self::Retrying => "retrying",
            Self::Deleting => "deleting",
            Self::Closed => "closed",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpnpSnapshot {
    pub enabled: bool,
    pub state: UpnpState,
    pub gateway: Option<Ipv4Addr>,
    pub internal_address: Option<Ipv4Addr>,
    pub internal_port: u16,
    pub external_address: Option<Ipv4Addr>,
    pub external_port: Option<u16>,
    pub udp_mapped: bool,
    pub tcp_mapped: bool,
    pub lifetime_secs: u32,
    pub renewals: u64,
    pub failures: u64,
}

impl UpnpSnapshot {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            state: UpnpState::Disabled,
            gateway: None,
            internal_address: None,
            internal_port: 0,
            external_address: None,
            external_port: None,
            udp_mapped: false,
            tcp_mapped: false,
            lifetime_secs: 0,
            renewals: 0,
            failures: 0,
        }
    }

    pub fn pending(enabled: bool, internal_port: u16) -> Self {
        Self {
            enabled,
            state: if enabled {
                UpnpState::Discovering
            } else {
                UpnpState::Disabled
            },
            gateway: None,
            internal_address: None,
            internal_port,
            external_address: None,
            external_port: None,
            udp_mapped: false,
            tcp_mapped: false,
            lifetime_secs: 0,
            renewals: 0,
            failures: 0,
        }
    }
}

#[derive(Debug)]
pub enum UpnpEvent {
    Snapshot(UpnpSnapshot),
    Mapping(Option<SocketAddr>),
}

pub struct UpnpShutdown {
    stop: mpsc::Sender<()>,
    task: JoinHandle<()>,
}

impl UpnpShutdown {
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(()).await;
        if timeout(UPNP_SHUTDOWN_TIMEOUT, &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
        }
    }
}

pub fn start(
    enabled: bool,
    gateway_hint: Option<Ipv4Addr>,
    local_ipv4: Option<Ipv4Addr>,
    bound_port: u16,
    tcp_mapping: bool,
) -> Option<(mpsc::Receiver<UpnpEvent>, UpnpShutdown)> {
    if !enabled {
        return None;
    }
    let (event_tx, event_rx) = mpsc::channel(32);
    let (stop_tx, stop_rx) = mpsc::channel(1);
    let task = tokio::spawn(run(
        gateway_hint,
        local_ipv4,
        bound_port,
        tcp_mapping,
        event_tx,
        stop_rx,
    ));
    Some((
        event_rx,
        UpnpShutdown {
            stop: stop_tx,
            task,
        },
    ))
}

async fn run(
    gateway_hint: Option<Ipv4Addr>,
    local_ipv4: Option<Ipv4Addr>,
    bound_port: u16,
    tcp_mapping: bool,
    events: mpsc::Sender<UpnpEvent>,
    mut stop: mpsc::Receiver<()>,
) {
    let mut snapshot = UpnpSnapshot::pending(true, bound_port);
    snapshot.internal_address = local_ipv4;
    let mut gateway: Option<UpnpGateway> = None;
    let mut mapping_gateway: Option<UpnpGateway> = None;
    let mut active_port: Option<u16> = None;
    let mut active_udp = false;
    let mut active_tcp = false;
    let mut have_mapping = false;
    let mut renewals = 0u64;
    let mut failures = 0u64;
    'outer: loop {
        if gateway.is_none() {
            snapshot.state = UpnpState::Discovering;
            emit(&events, &snapshot);
            let discovered = tokio::select! {
                _ = stop.recv() => break 'outer,
                result = discover_upnp_gateway(
                    UPNP_DISCOVERY_TIMEOUT,
                    gateway_hint,
                ) => result,
            };
            match discovered {
                Ok(found) => {
                    snapshot.gateway = found.gateway_ip;
                    gateway = Some(found);
                }
                Err(_) => {
                    failures = failures.saturating_add(1);
                    snapshot.failures = failures;
                    snapshot.state = UpnpState::Retrying;
                    emit(&events, &snapshot);
                    if wait_or_stop(&mut stop, UPNP_RETRY_INTERVAL).await {
                        break 'outer;
                    }
                    continue;
                }
            }
        }
        let Some(local_ip) = local_ipv4 else {
            failures = failures.saturating_add(1);
            snapshot.failures = failures;
            snapshot.state = UpnpState::Retrying;
            emit(&events, &snapshot);
            if wait_or_stop(&mut stop, UPNP_RETRY_INTERVAL).await {
                break 'outer;
            }
            continue;
        };
        if bound_port == 0 {
            failures = failures.saturating_add(1);
            snapshot.failures = failures;
            snapshot.state = UpnpState::Retrying;
            emit(&events, &snapshot);
            if wait_or_stop(&mut stop, UPNP_RETRY_INTERVAL).await {
                break 'outer;
            }
            continue;
        }
        let Some(current_gateway) = gateway.clone() else {
            continue;
        };
        snapshot.state = UpnpState::Requesting;
        emit(&events, &snapshot);
        let external_ip = tokio::select! {
            _ = stop.recv() => break 'outer,
            result = upnp_get_external_address(
                &current_gateway,
                UPNP_REQUEST_TIMEOUT,
            ) => result.ok(),
        };
        snapshot.external_address = external_ip;
        let mut chosen = None;
        for offset in 0..UPNP_MAPPING_PORT_ATTEMPTS {
            let external_port = bound_port.wrapping_add(offset);
            if external_port == 0 {
                continue;
            }
            let udp_result = tokio::select! {
                _ = stop.recv() => break 'outer,
                result = upnp_add_port_mapping(
                    &current_gateway,
                    UpnpPortProtocol::Udp,
                    local_ip,
                    bound_port,
                    external_port,
                    UPNP_DEFAULT_LEASE_SECS,
                    UPNP_REQUEST_TIMEOUT,
                ) => result,
            };
            let udp_ok = udp_result.is_ok();
            if !udp_ok {
                failures = failures.saturating_add(1);
            }
            let tcp_ok = if tcp_mapping {
                let tcp_result = tokio::select! {
                    _ = stop.recv() => {
                        if udp_ok {
                            let _ = upnp_delete_port_mapping(
                                &current_gateway,
                                UpnpPortProtocol::Udp,
                                external_port,
                                UPNP_DELETE_TIMEOUT,
                            )
                            .await;
                        }
                        break 'outer;
                    }
                    result = upnp_add_port_mapping(
                        &current_gateway,
                        UpnpPortProtocol::Tcp,
                        local_ip,
                        bound_port,
                        external_port,
                        UPNP_DEFAULT_LEASE_SECS,
                        UPNP_REQUEST_TIMEOUT,
                    ) => result,
                };
                if tcp_result.is_err() {
                    failures = failures.saturating_add(1);
                }
                tcp_result.is_ok()
            } else {
                false
            };
            if udp_ok || tcp_ok {
                chosen = Some((external_port, udp_ok, tcp_ok));
                break;
            }
        }
        let Some((external_port, udp_ok, tcp_ok)) = chosen else {
            snapshot.failures = failures;
            snapshot.state = UpnpState::Retrying;
            snapshot.external_port = None;
            snapshot.external_address = None;
            snapshot.udp_mapped = false;
            snapshot.tcp_mapped = false;
            have_mapping = false;
            emit_mapping(&events, None);
            emit(&events, &snapshot);
            if failures % 3 == 0 {
                gateway = None;
            }
            if wait_or_stop(&mut stop, UPNP_RETRY_INTERVAL).await {
                break 'outer;
            }
            continue;
        };
        let gateway_changed = mapping_gateway
            .as_ref()
            .is_some_and(|previous| previous != &current_gateway);
        let port_changed =
            active_port.is_some_and(|previous| previous != external_port);
        if gateway_changed || port_changed {
            let cleanup_gateway = mapping_gateway
                .as_ref()
                .unwrap_or(&current_gateway);
            if let Some(previous_port) = active_port {
                if active_udp {
                    let _ = upnp_delete_port_mapping(
                        cleanup_gateway,
                        UpnpPortProtocol::Udp,
                        previous_port,
                        UPNP_DELETE_TIMEOUT,
                    )
                    .await;
                }
                if active_tcp {
                    let _ = upnp_delete_port_mapping(
                        cleanup_gateway,
                        UpnpPortProtocol::Tcp,
                        previous_port,
                        UPNP_DELETE_TIMEOUT,
                    )
                    .await;
                }
            }
            active_udp = false;
            active_tcp = false;
        }
        active_port = Some(external_port);
        active_udp |= udp_ok;
        active_tcp |= tcp_ok;
        mapping_gateway = Some(current_gateway.clone());
        if have_mapping {
            renewals = renewals.saturating_add(1);
        }
        have_mapping = true;
        snapshot.state = UpnpState::Active;
        snapshot.external_port = Some(external_port);
        snapshot.udp_mapped = active_udp;
        snapshot.tcp_mapped = active_tcp;
        snapshot.lifetime_secs = UPNP_DEFAULT_LEASE_SECS;
        snapshot.renewals = renewals;
        snapshot.failures = failures;
        emit(&events, &snapshot);
        emit_mapping(
            &events,
            active_udp.then(|| {
                external_ip.map(|address| {
                    SocketAddr::new(address.into(), external_port)
                })
            }).flatten(),
        );
        let renew_after = if external_ip.is_none() {
            UPNP_RETRY_INTERVAL
        } else {
            Duration::from_secs(
                u64::from(UPNP_DEFAULT_LEASE_SECS / 2).max(1),
            )
        };
        tokio::select! {
            _ = stop.recv() => break 'outer,
            _ = tokio::time::sleep(renew_after) => {}
        }
    }
    if let Some(current_gateway) =
        mapping_gateway.as_ref().or(gateway.as_ref())
    {
        if let Some(external_port) = active_port {
            snapshot.state = UpnpState::Deleting;
            emit(&events, &snapshot);
            if active_udp {
                let _ = upnp_delete_port_mapping(
                    current_gateway,
                    UpnpPortProtocol::Udp,
                    external_port,
                    UPNP_DELETE_TIMEOUT,
                )
                .await;
            }
            if active_tcp {
                let _ = upnp_delete_port_mapping(
                    current_gateway,
                    UpnpPortProtocol::Tcp,
                    external_port,
                    UPNP_DELETE_TIMEOUT,
                )
                .await;
            }
        }
    }
    emit_mapping(&events, None);
    snapshot.state = UpnpState::Closed;
    snapshot.external_address = None;
    snapshot.external_port = None;
    snapshot.udp_mapped = false;
    snapshot.tcp_mapped = false;
    emit(&events, &snapshot);
}

fn emit(events: &mpsc::Sender<UpnpEvent>, snapshot: &UpnpSnapshot) {
    let _ = events.try_send(UpnpEvent::Snapshot(snapshot.clone()));
}

fn emit_mapping(events: &mpsc::Sender<UpnpEvent>, mapping: Option<SocketAddr>) {
    let _ = events.try_send(UpnpEvent::Mapping(mapping));
}

async fn wait_or_stop(stop: &mut mpsc::Receiver<()>, duration: Duration) -> bool {
    tokio::select! {
        _ = stop.recv() => true,
        _ = tokio::time::sleep(duration) => false,
    }
}
