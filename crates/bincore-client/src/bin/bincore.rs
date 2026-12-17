#[cfg(windows)]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::io::Read;
#[cfg(windows)]
use std::ffi::OsString;
use std::sync::Arc;

use bincore_client::{
    derive_network_id, request_control, ControlRequest, Node, NodeConfig,
    H2RelayConfig, H3RelayConfig, PollRelayConfig, TlsRelayConfig,
    WireGuardPrivateKey, WssRelayConfig,
};
use bincore_crypto::{
    RevocationAuthority, SignedRevocationList, VerifiedRevocationList,
};
use bincore_config::{
    generate_secret_file, generate_wireguard_secret_file, load_client,
    read_secret, read_wireguard_secret_file, ClientFileConfig,
    FileNodeMode, ProxyProtocolFile,
};
use bincore_proxy::{
    EntryConfig as ProxyEntryConfig, ExitConfig as ProxyExitConfig,
    ProxyProtocol,
};
use bincore_proto::NodeId;

const MAX_REVOCATION_FILE_BYTES: usize = 128 * 1024;

fn usage() -> &'static str {
    "Usage:\n\
     bincore run --config PATH\n\
     bincore service --config PATH\n\
     bincore check --config PATH\n\
     bincore diag --config PATH\n\
     bincore control (--pipe NAME | --socket PATH) <status|peers|routes|traffic|revocations|apply-revocation PATH|shutdown>\n\
     bincore service-install --config PATH [--replace] [--name NAME] [--display-name TEXT] [--start auto|manual]\n\
     bincore service-uninstall [--name NAME]\n\
     bincore service-start [--name NAME]\n\
     bincore service-stop [--name NAME]\n\
     bincore service-status [--name NAME]\n\
     bincore keygen [--identity PATH] [--network PATH]\n\
     bincore network-keygen --output PATH\n\
     bincore network-id --network PATH\n\
     bincore wireguard-keygen --output PATH\n\
     bincore wireguard-pubkey --private-key PATH\n\
     bincore revocation-keygen --output PATH\n\
     bincore revocation-sign --authority-key PATH --network PATH --sequence N --revoke NODE_ID[,NODE_ID...]|none [--authority-epoch N] [--network-id HEX] [--issued-at UNIX] --output PATH"
}

fn option_value(
    args: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{option} requires a value"))
}

fn command_args(
    command: &str,
    args: &mut impl Iterator<Item = String>,
) -> Result<Vec<(String, Option<String>)>, String> {
    let mut parsed = Vec::new();
    while let Some(arg) = args.next() {
        if !arg.starts_with('-') {
            return Err(format!("unexpected argument {arg} for {command}"));
        }
        if arg == "--help" || arg == "-h" {
            return Err(usage().to_string());
        }
        if let Some((name, value)) = arg.split_once('=') {
            parsed.push((name.to_string(), Some(value.to_string())));
        } else {
            parsed.push((
                arg.clone(),
                Some(option_value(args, &arg)?),
            ));
        }
    }
    Ok(parsed)
}

fn get_only_path(
    options: &[(String, Option<String>)],
    allowed: &[&str],
    default: Option<&str>,
) -> Result<PathBuf, String> {
    let mut result = default.map(PathBuf::from);
    let mut seen = Vec::new();
    for (name, value) in options {
        if !allowed.contains(&name.as_str()) {
            return Err(format!("unknown option {name}\n{}", usage()));
        }
        if seen.contains(name) {
            return Err(format!("duplicate option {name}"));
        }
        seen.push(name.clone());
        result = Some(PathBuf::from(
            value.as_deref().ok_or_else(|| format!("{name} requires a value"))?,
        ));
    }
    result.ok_or_else(|| usage().to_string())
}

fn node_config(file: &ClientFileConfig) -> Result<NodeConfig, String> {
    let mut config = NodeConfig::new(
        file.identity.clone(),
        *file.network_key,
        file.virtual_ip,
    );
    config.previous_network_key = file.previous_network_key.clone();
    config.network_id = file.network_id;
    config.listen = file.listen;
    config.mtu = file.mtu;
    config.peers = file.peers.clone();
    config.rendezvous = file.rendezvous.first().copied();
    config.rendezvous_servers =
        file.rendezvous.iter().skip(1).copied().collect();
    config.rendezvous_regions = file.rendezvous_regions.clone();
    config.preferred_regions = file.preferred_regions.clone();
    config.tls_relay = TlsRelayConfig {
        servers: file.tls_relay.clone(),
        ca_certificates: match &file.tls_ca_file {
            Some(path) => bincore_relay::load_certificates(path).map_err(
                |error| {
                    format!(
                        "cannot load TLS CA file {}: {error}",
                        path.display()
                    )
                },
            )?,
            None => Vec::new(),
        },
        server_pin: file.tls_server_pin,
    };
    config.wss_relay = WssRelayConfig {
        servers: file.wss_relay.clone(),
        path: file.wss_path.clone(),
        server_name: file.wss_server_name.clone(),
        ca_certificates: match &file.wss_ca_file {
            Some(path) => bincore_relay::load_certificates(path).map_err(
                |error| {
                    format!(
                        "cannot load WSS CA file {}: {error}",
                        path.display()
                    )
                },
            )?,
            None => Vec::new(),
        },
        server_pin: file.wss_server_pin,
    };
    config.h2_relay = H2RelayConfig {
        servers: file.h2_relay.clone(),
        path: file.h2_path.clone(),
        server_name: file.h2_server_name.clone(),
        ca_certificates: match &file.h2_ca_file {
            Some(path) => bincore_relay::load_certificates(path).map_err(
                |error| {
                    format!(
                        "cannot load HTTP/2 CA file {}: {error}",
                        path.display()
                    )
                },
            )?,
            None => Vec::new(),
        },
        server_pin: file.h2_server_pin,
    };
    config.h3_relay = H3RelayConfig {
        servers: file.h3_relay.clone(),
        path: file.h3_path.clone(),
        server_name: file.h3_server_name.clone(),
        ca_certificates: match &file.h3_ca_file {
            Some(path) => bincore_relay::load_certificates(path).map_err(
                |error| {
                    format!(
                        "cannot load HTTP/3 CA file {}: {error}",
                        path.display()
                    )
                },
            )?,
            None => Vec::new(),
        },
        server_pin: file.h3_server_pin,
    };
    config.poll_relay = PollRelayConfig {
        servers: file.poll_relay.clone(),
        path: file.poll_path.clone(),
        server_name: file.poll_server_name.clone(),
        ca_certificates: match &file.poll_ca_file {
            Some(path) => bincore_relay::load_certificates(path).map_err(
                |error| {
                    format!(
                        "cannot load polling CA file {}: {error}",
                        path.display()
                    )
                },
            )?,
            None => Vec::new(),
        },
        server_pin: file.poll_server_pin,
    };
    config.advertised_addrs = file.advertised_addrs.clone();
    config.subnet_proxy = file.subnet_proxy;
    config.virtual_ipv6 = file.virtual_ipv6;
    config.ipv6_prefix_len = file.ipv6_prefix_len;
    config.subnet_proxy_v6 = file.subnet_proxy_v6;
    config.stun_servers = file.stun_servers.clone();
    config.nat_pmp = file.nat_pmp;
    config.nat_pmp_gateway = file.nat_pmp_gateway;
    config.upnp = file.upnp;
    config.upnp_gateway = file.upnp_gateway;
    config.tcp_punch = file.tcp_punch;
    config.control_pipe = file.control_pipe.clone();
    config.access_policy = file.access_policy.clone();
    config.overlay_e2e = file.overlay_e2e;
    config.p2p = file.p2p;
    config.relay_tx_rate_kbps = file.relay_tx_rate_kbps;
    config.relay_rx_rate_kbps = file.relay_rx_rate_kbps;
    config.multipath = file.multipath;
    config.multipath_max_paths = file.multipath_max_paths;
    config.virtual_netmask = file.netmask;
    config.broadcast = file.broadcast;
    config.multicast = file.multicast;
    config.flood_ttl = file.flood_ttl;
    config.l2_bridge = file.l2_bridge;
    config.discovery.lan_discovery = file.lan_discovery;
    config.discovery.peer_exchange = file.peer_exchange;
    let peer_quic_server_identity = match (
        &file.peer_quic_cert_file,
        &file.peer_quic_key_file,
    ) {
        (Some(certificate), Some(key)) => Some(
            bincore_quic::QuicServerIdentity::from_files(
                certificate, key,
            )
            .map_err(|error| {
                format!("cannot load peer QUIC TLS identity: {error}")
            })?,
        ),
        (None, None) => None,
        _ => {
            return Err(
                "peer QUIC requires both peer-quic-cert-file and peer-quic-key-file"
                    .to_string(),
            )
        }
    };
    let peer_quic_trust = if let Some(path) = &file.peer_quic_ca_file {
        Some(bincore_quic::QuicTrust::Ca(
            bincore_quic::load_certificates(path).map_err(|error| {
                format!(
                    "cannot load peer QUIC CA file {}: {error}",
                    path.display()
                )
            })?,
        ))
    } else {
        file.peer_quic_server_pin
            .map(bincore_quic::QuicTrust::Pin)
    };
    config.peer_quic = bincore_client::PeerQuicConfig {
        listen: file.peer_quic_listen,
        server_identity: peer_quic_server_identity,
        trust: peer_quic_trust,
        server_name: file.peer_quic_server_name.clone(),
        mappings: file.peer_quic_peers.clone(),
    };
    config.wireguard = file.wireguard.clone();
    config.rekey_interval =
        std::time::Duration::from_secs(file.rekey_interval_secs);
    config.revocation_authorities = file.revocation_authorities.clone();
    config.revocation_state_file = file.revocation_state_file.clone();
    config.revocation = verified_revocation(file)?;
    Ok(config)
}

fn validate_node_config(
    file: &ClientFileConfig,
    force_service: bool,
) -> Result<NodeConfig, String> {
    let service_mode =
        force_service || file.mode == FileNodeMode::Service;
    if service_mode && !file.proxy_entries.is_empty() {
        return Err(
            "service mode cannot start outbound proxy entries".to_string(),
        );
    }
    if service_mode && file.wireguard.enabled() {
        return Err(
            "service mode cannot accept WireGuard peers".to_string(),
        );
    }
    node_config(file)
}

fn verified_revocation(
    file: &ClientFileConfig,
) -> Result<Option<VerifiedRevocationList>, String> {
    let Some(path) = &file.revocation_file else {
        return Ok(None);
    };
    if file.revocation_authorities.is_empty() {
        return Err(
            "revocation-file and revocation-authority must be configured together"
                .to_string(),
        );
    }
    let network_id = file_network_id(file);
    let mut selected = load_verified_revocation(
        path,
        &file.revocation_authorities,
        &network_id,
        "revocation file",
    )?;
    if let Some(state_path) = &file.revocation_state_file {
        match std::fs::metadata(state_path) {
            Ok(_) => {
                let persisted = load_verified_revocation(
                    state_path,
                    &file.revocation_authorities,
                    &network_id,
                    "revocation state file",
                )?;
                let same_sequence =
                    persisted.authority_epoch() == selected.authority_epoch()
                        && persisted.sequence() == selected.sequence();
                if same_sequence
                    && persisted.signed().as_bytes() != selected.signed().as_bytes()
                {
                    return Err(format!(
                        "revocation file {} conflicts with persisted state {} at epoch {} sequence {}",
                        path.display(),
                        state_path.display(),
                        persisted.authority_epoch(),
                        persisted.sequence(),
                    ));
                }
                if persisted.supersedes(&selected) {
                    selected = persisted;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "cannot access revocation state file {}: {error}",
                    state_path.display()
                ));
            }
        }
    }
    Ok(Some(selected))
}

fn file_network_id(file: &ClientFileConfig) -> [u8; 16] {
    file.network_id
        .unwrap_or_else(|| derive_network_id(&file.network_key))
}

fn load_verified_revocation(
    path: &Path,
    authorities: &[bincore_crypto::RevocationAuthorityKey],
    network_id: &[u8; 16],
    label: &str,
) -> Result<VerifiedRevocationList, String> {
    let file = std::fs::File::open(path).map_err(|error| {
        format!("cannot read {label} {}: {error}", path.display())
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_REVOCATION_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            format!("cannot read {label} {}: {error}", path.display())
        })?;
    if bytes.len() > MAX_REVOCATION_FILE_BYTES {
        return Err(format!(
            "{label} {} exceeds the size limit",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        format!("{label} {} is not valid UTF-8", path.display())
    })?;
    let signed = SignedRevocationList::decode_hex(&text).map_err(|error| {
        format!("invalid {label} {}: {error}", path.display())
    })?;
    signed.verify_trusted(authorities, network_id).map_err(|error| {
        format!("cannot verify {label} {}: {error}", path.display())
    })
}

fn create_windows_tun(
    file: &ClientFileConfig,
) -> Result<Arc<dyn bincore_tun::Tun>, String> {
    #[cfg(windows)]
    {
        use bincore_tun::{WindowsTun, WindowsTunConfig};

        let prefix = netmask_prefix(file.netmask)?;
        let network = Ipv4Addr::from(
            u32::from(file.virtual_ip) & (u32::MAX << (32 - prefix)),
        );
        let routes_v6 = file
            .virtual_ipv6
            .map(|address| {
                let network = Ipv6Addr::from(
                    u128::from(address)
                        & bincore_route::PrefixV6::mask(
                            file.ipv6_prefix_len,
                        ),
                );
                (network, file.ipv6_prefix_len)
            })
            .into_iter()
            .collect();
        let tun = WindowsTun::create(&WindowsTunConfig {
            name: file.tun_name.clone(),
            tunnel_type: "BinCore".to_string(),
            address: file.virtual_ip,
            netmask: file.netmask,
            address_v6: file.virtual_ipv6,
            prefix_len_v6: file.ipv6_prefix_len,
            mtu: file.mtu,
            routes: vec![(network, prefix)],
            routes_v6,
            dll_path: file.wintun_dll.clone(),
        })
        .map_err(|error| format!("cannot create Wintun adapter: {error}"))?;
        Ok(Arc::new(tun))
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        Err("BinCore Core mode requires Windows Wintun".to_string())
    }
}

fn create_windows_tap(
    file: &ClientFileConfig,
) -> Result<Arc<dyn bincore_tun::L2Interface>, String> {
    #[cfg(windows)]
    {
        use bincore_tun::{WindowsTap, WindowsTapConfig};

        let device_path = file.tap_device.clone().ok_or_else(|| {
            "l2-bridge requires tap-device in [interface]".to_string()
        })?;
        let tap = WindowsTap::open(&WindowsTapConfig {
            device_path: std::path::PathBuf::from(device_path),
            name: file.tun_name.clone(),
            mtu: file.mtu.saturating_sub(22).max(576),
        })
        .map_err(|error| format!("cannot open TAP-Windows device: {error}"))?;
        Ok(Arc::new(tap))
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        Err("l2-bridge is currently available on Windows TAP-Windows6 only"
            .to_string())
    }
}

async fn run_node(path: &Path, force_service: bool) -> Result<(), String> {
    let file = load_client(path)
        .map_err(|error| format!("cannot load {}: {error}", path.display()))?;
    let service_mode =
        force_service || file.mode == FileNodeMode::Service;
    let config = validate_node_config(&file, force_service)?;
    let mut node = if service_mode {
        Node::start_service(config)
            .await
            .map_err(|error| {
                format!("cannot start BinCore service node: {error}")
            })?
    } else {
        if file.l2_bridge {
            let tap = create_windows_tap(&file)?;
            Node::start_l2(config, tap).await.map_err(|error| {
                format!("cannot start BinCore L2 node: {error}")
            })?
        } else {
            let tun = create_windows_tun(&file)?;
            Node::start(config, tun).await.map_err(|error| {
                format!("cannot start BinCore core node: {error}")
            })?
        }
    };
    if let Some(exit) = &file.proxy_exit {
        let quic_tls = match (&exit.quic_cert_file, &exit.quic_key_file) {
            (Some(certificate), Some(key)) => Some(
                bincore_quic::QuicServerIdentity::from_files(
                    certificate,
                    key,
                )
                .map_err(|error| {
                    format!("cannot load QUIC TLS identity: {error}")
                })?,
            ),
            (None, None) => None,
            _ => {
                return Err(
                    "QUIC exit requires both quic-cert-file and quic-key-file"
                        .to_string(),
                )
            }
        };
        node.with_proxy_exit(ProxyExitConfig {
            listen: exit.listen,
            kcp_listen: exit.kcp_listen,
            quic_listen: exit.quic_listen,
            quic_tls,
            allowed_targets: exit.allowed_targets.clone(),
            overlay_mtu: file.mtu,
        });
    }
    for (index, entry) in file.proxy_entries.iter().enumerate() {
        if entry.listen.port() == 0 {
            return Err(format!(
                "proxy entry #{} TCP port must not be zero",
                index + 1
            ));
        }
        let protocol = match entry.protocol {
            ProxyProtocolFile::Arq => ProxyProtocol::Arq,
            ProxyProtocolFile::Kcp => ProxyProtocol::Kcp,
            ProxyProtocolFile::Quic => ProxyProtocol::Quic,
        };
        let (quic_trust, quic_server_name) = match entry.protocol {
            ProxyProtocolFile::Quic => {
                let trust = if let Some(path) = &entry.quic_ca_file {
                    bincore_quic::QuicTrust::Ca(
                        bincore_quic::load_certificates(path).map_err(
                            |error| {
                                format!(
                                    "cannot load QUIC CA file {}: {error}",
                                    path.display()
                                )
                            },
                        )?,
                    )
                } else if let Some(pin) = entry.quic_server_pin {
                    bincore_quic::QuicTrust::Pin(pin)
                } else {
                    return Err(format!(
                        "proxy entry #{} requires quic-ca-file or quic-server-pin",
                        index + 1
                    ));
                };
                (Some(trust), entry.quic_server_name.clone())
            }
            _ => (None, None),
        };
        node.with_proxy_entry(ProxyEntryConfig {
            listen: entry.listen,
            remote: entry.remote,
            target: entry.target,
            client_bind: entry.client_bind,
            protocol,
            quic_trust,
            quic_server_name,
            overlay_mtu: file.mtu,
        });
    }
    let local = node
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| file.listen.to_string());
    println!(
        "bincore {} started in {} mode on UDP {local}, virtual IP {}",
        bincore_proto::VERSION,
        if service_mode { "service" } else { "core" },
        file.virtual_ip
    );
    if let Some(pipe) = &file.control_pipe {
        println!("control-pipe: {pipe}");
    }
    node.run()
        .await
        .map_err(|error| format!("BinCore node stopped: {error}"))
}

#[cfg(windows)]
fn netmask_prefix(mask: Ipv4Addr) -> Result<u8, String> {
    let bits = u32::from(mask);
    let inverted = !bits;
    if inverted & inverted.wrapping_add(1) != 0 {
        return Err(format!("invalid netmask {mask}"));
    }
    Ok(bits.count_ones() as u8)
}

fn check(path: &Path) -> Result<(), String> {
    let file = load_client(path)
        .map_err(|error| format!("cannot load {}: {error}", path.display()))?;
    let _ = validate_node_config(&file, false)?;
    let revocation = verified_revocation(&file)?;
    let network_id = file_network_id(&file);
    let hex: String = network_id.iter().map(|byte| format!("{byte:02x}")).collect();
    println!("config: ok");
    println!(
        "mode: {}",
        match file.mode {
            FileNodeMode::Core => "core",
            FileNodeMode::Service => "service",
        }
    );
    println!("virtual-ip: {}", file.virtual_ip);
    if let Some(address) = file.virtual_ipv6 {
        println!(
            "virtual-ipv6: {}/{}",
            address, file.ipv6_prefix_len
        );
    } else {
        println!("virtual-ipv6: disabled");
    }
    println!("listen: {}", file.listen);
    if file.wireguard.enabled() {
        let public = file
            .wireguard
            .private_key
            .as_ref()
            .map(|key| key.public_key().encode())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "wireguard-listen: {}",
            file.wireguard
                .listen
                .map(|listen| listen.to_string())
                .unwrap_or_else(|| "disabled".to_string())
        );
        println!("wireguard-public-key: {public}");
        println!("wireguard-peers: {}", file.wireguard.peers.len());
    } else {
        println!("wireguard: disabled");
    }
    println!("network-id: {hex}");
    println!(
        "rendezvous: {}",
        if file.rendezvous.is_empty() {
            "disabled".to_string()
        } else {
            file.rendezvous
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!(
        "tls-relay: {}",
        if file.tls_relay.is_empty() {
            "disabled".to_string()
        } else {
            file.tls_relay
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!(
        "wss-relay: {}",
        if file.wss_relay.is_empty() {
            "disabled".to_string()
        } else {
            format!(
                "{} path={}",
                file.wss_relay
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                file.wss_path
            )
        }
    );
    println!(
        "h3-relay: {}",
        if file.h3_relay.is_empty() {
            "disabled".to_string()
        } else {
            format!(
                "{} path={}",
                file.h3_relay
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                file.h3_path
            )
        }
    );
    println!(
        "h2-relay: {}",
        if file.h2_relay.is_empty() {
            "disabled".to_string()
        } else {
            format!(
                "{} path={}",
                file.h2_relay
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                file.h2_path
            )
        }
    );
    println!(
        "poll-relay: {}",
        if file.poll_relay.is_empty() {
            "disabled".to_string()
        } else {
            format!(
                "{} path={}",
                file.poll_relay
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                file.poll_path
            )
        }
    );
    println!("static-peers: {}", file.peers.len());
    println!(
        "revocation-authority-epoch: {}",
        revocation
            .as_ref()
            .map(|list| list.authority_epoch().to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    println!(
        "revocation-sequence: {}",
        revocation
            .as_ref()
            .map(|list| list.sequence().to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    println!(
        "revoked-nodes: {}",
        revocation
            .as_ref()
            .map(|list| list.revoked().len())
            .unwrap_or(0)
    );
    println!("advertised-addrs: {}", file.advertised_addrs.len());
    println!(
        "p2p: {}",
        if file.p2p { "enabled" } else { "disabled" }
    );
    println!("relay-tx-rate-kbps: {}", file.relay_tx_rate_kbps);
    println!("relay-rx-rate-kbps: {}", file.relay_rx_rate_kbps);
    println!(
        "multipath: {}",
        if file.multipath { "enabled" } else { "disabled" }
    );
    println!("multipath-max-paths: {}", file.multipath_max_paths);
    println!(
        "broadcast: {}",
        if file.broadcast { "enabled" } else { "disabled" }
    );
    println!(
        "multicast: {}",
        if file.multicast { "enabled" } else { "disabled" }
    );
    println!("flood-ttl: {}", file.flood_ttl);
    println!(
        "l2-bridge: {}",
        if file.l2_bridge { "enabled" } else { "disabled" }
    );
    if let Some(tap_device) = &file.tap_device {
        println!("tap-device: {tap_device}");
    }
    println!(
        "lan-discovery: {}",
        if file.lan_discovery { "enabled" } else { "disabled" }
    );
    println!(
        "peer-exchange: {}",
        if file.peer_exchange { "enabled" } else { "disabled" }
    );
    println!(
        "peer-quic-listen: {}",
        file.peer_quic_listen
            .map(|address| address.to_string())
            .unwrap_or_else(|| "disabled".to_string())
    );
    println!("peer-quic-peers: {}", file.peer_quic_peers.len());
    println!("proxy-entries: {}", file.proxy_entries.len());
    println!("proxy-exit: {}", file.proxy_exit.is_some());
    println!(
        "diagnostic-stun-servers: {}",
        file.stun_servers.len()
    );
    println!(
        "nat-pmp: {}",
        if file.nat_pmp { "enabled" } else { "disabled" }
    );
    println!(
        "upnp: {}",
        if file.upnp { "enabled" } else { "disabled" }
    );
    println!(
        "tcp-punch: {}",
        if file.tcp_punch { "enabled" } else { "disabled" }
    );
    println!(
        "control-pipe: {}",
        file.control_pipe.as_deref().unwrap_or("disabled")
    );
    Ok(())
}

fn parse_control_args(
    args: &mut impl Iterator<Item = String>,
) -> Result<(String, ControlRequest), String> {
    let mut endpoint: Option<(&'static str, String)> = None;
    let mut request = None;
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Err(usage().to_string());
        }
        let endpoint_value = if arg == "--pipe" || arg == "--socket" {
            Some((
                if arg == "--pipe" { "--pipe" } else { "--socket" },
                option_value(args, &arg)?,
            ))
        } else if let Some(value) = arg.strip_prefix("--pipe=") {
            Some(("--pipe", value.to_string()))
        } else if let Some(value) = arg.strip_prefix("--socket=") {
            Some(("--socket", value.to_string()))
        } else {
            None
        };
        if let Some((kind, value)) = endpoint_value {
            if endpoint.is_some() {
                return Err("duplicate control endpoint option".to_string());
            }
            endpoint = Some((kind, value));
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown option {arg}\n{}", usage()));
        }
        if request.is_some() {
            return Err(format!("unexpected argument {arg} for control"));
        }
        let command = if arg == "apply-revocation" {
            let path = args.next().ok_or_else(|| {
                "apply-revocation requires a file path".to_string()
            })?;
            format!("{arg} {path}")
        } else {
            arg
        };
        request = Some(ControlRequest::parse(&command)?);
    }
    let (kind, value) = endpoint
        .ok_or_else(|| "--pipe or --socket is required".to_string())?;
    let endpoint = match kind {
        "--pipe" if cfg!(windows) => {
            bincore_config::normalize_control_pipe(&value)?
        }
        "--pipe" => {
            return Err(
                "--pipe requires Windows; use --socket on Unix".to_string(),
            )
        }
        "--socket" if cfg!(unix) => {
            bincore_config::normalize_control_socket(&value)?
        }
        "--socket" => {
            return Err(
                "--socket requires Unix; use --pipe on Windows".to_string(),
            )
        }
        _ => return Err("unsupported control endpoint option".to_string()),
    };
    let request = request.ok_or_else(|| {
        "control requires a supported command; see usage".to_string()
    })?;
    Ok((endpoint, request))
}

async fn control(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let (endpoint, request) = parse_control_args(args)?;
    let response = request_control(&endpoint, request)
        .await
        .map_err(|error| {
            format!("cannot reach control endpoint {endpoint}: {error}")
        })?;
    print!("{response}");
    if !response.ends_with('\n') {
        println!();
    }
    Ok(())
}

async fn diagnostics(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let options = command_args("diag", args)?;
    let path = get_only_path(&options, &["--config", "-c"], None)?;
    let file = load_client(&path)
        .map_err(|error| format!("cannot load {}: {error}", path.display()))?;
    let endpoint = file.control_pipe.ok_or_else(|| {
        "diagnostics require [control] socket or pipe in the client config"
            .to_string()
    })?;
    let response = request_control(&endpoint, ControlRequest::Status)
        .await
        .map_err(|error| {
            format!("cannot reach control endpoint {endpoint}: {error}")
        })?;
    print!("{response}");
    if !response.ends_with('\n') {
        println!();
    }
    Ok(())
}

#[cfg(windows)]
const DEFAULT_SERVICE_NAME: &str = "BinCore";

#[cfg(windows)]
fn parse_service_name_options(
    command: &str,
    args: &mut impl Iterator<Item = String>,
) -> Result<String, String> {
    let options = command_args(command, args)?;
    let mut name = None;
    for (option, value) in options {
        match option.as_str() {
            "--name" => {
                if name.is_some() {
                    return Err("duplicate option --name".to_string());
                }
                name = value;
            }
            _ => return Err(format!("unknown option {option}\n{}", usage())),
        }
    }
    let name = name.unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_string());
    bincore_service::validate_service_name(&name).map_err(|error| error.to_string())?;
    Ok(name)
}

#[cfg(windows)]
fn service_install(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let mut options = Vec::new();
    let mut replace = false;
    while let Some(arg) = args.next() {
        if arg == "--replace" {
            if replace {
                return Err("duplicate option --replace".to_string());
            }
            replace = true;
            continue;
        }
        if arg == "--help" || arg == "-h" {
            return Err(usage().to_string());
        }
        if !arg.starts_with('-') {
            return Err(format!("unexpected argument {arg} for service-install"));
        }
        if let Some((name, value)) = arg.split_once('=') {
            options.push((name.to_string(), value.to_string()));
        } else {
            let value = option_value(args, &arg)?;
            options.push((arg, value));
        }
    }
    let mut config = None;
    let mut name = None;
    let mut display_name = None;
    let mut start = None;
    for (option, value) in options {
        let target = match option.as_str() {
            "--config" | "-c" => &mut config,
            "--name" => &mut name,
            "--display-name" => &mut display_name,
            "--start" => &mut start,
            _ => return Err(format!("unknown option {option}\n{}", usage())),
        };
        if target.replace(value).is_some() {
            return Err(format!("duplicate option {option}"));
        }
    }
    let config = config.ok_or_else(|| "--config is required".to_string())?;
    let config = std::fs::canonicalize(&config)
        .map_err(|error| format!("cannot resolve config path {config}: {error}"))?;
    if !config.is_file() {
        return Err(format!("config file does not exist: {}", config.display()));
    }
    let file = load_client(&config)
        .map_err(|error| format!("cannot load {}: {error}", config.display()))?;
    let _ = validate_node_config(&file, false)?;
    let name = name.unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_string());
    bincore_service::validate_service_name(&name).map_err(|error| error.to_string())?;
    let preserve_existing_display_name = replace && display_name.is_none();
    let display_name = display_name
        .unwrap_or_else(|| format!("BinCore Mesh Network ({name})"));
    let preserve_existing_start = replace && start.is_none();
    let start =
        bincore_service::StartMode::parse(start.as_deref().unwrap_or("auto"))
            .map_err(|error| error.to_string())?;
    let executable = std::env::current_exe()
        .map_err(|error| format!("cannot locate bincore executable: {error}"))?;
    let arguments = vec![
        OsString::from("service-host"),
        OsString::from("--service-name"),
        OsString::from(&name),
        OsString::from("--config"),
        OsString::from(&config),
    ];
    let request = bincore_service::InstallRequest {
        name: name.clone(),
        display_name,
        description:
            "BinCore self-developed encrypted peer-to-peer mesh networking node"
                .to_string(),
        executable,
        arguments,
        start,
    };
    let outcome = if replace {
        bincore_service::install_or_replace(
            &request,
            std::time::Duration::from_secs(15),
            preserve_existing_start,
            preserve_existing_display_name,
        )
        .map_err(|error| error.to_string())?
    } else {
        bincore_service::install(&request)
            .map_err(|error| error.to_string())?;
        bincore_service::InstallOutcome::Installed
    };
    match outcome {
        bincore_service::InstallOutcome::Installed => {
            println!("service installed: {name}");
        }
        bincore_service::InstallOutcome::ReplacedStopped => {
            println!("service replaced (left stopped): {name}");
        }
        bincore_service::InstallOutcome::ReplacedRunning => {
            println!("service replaced and restarted: {name}");
        }
    }
    println!("config: {}", config.display());
    println!("start-mode: {}", match start {
        bincore_service::StartMode::Automatic => "auto",
        bincore_service::StartMode::Manual => "manual",
    });
    Ok(())
}

#[cfg(windows)]
fn service_uninstall(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let name = parse_service_name_options("service-uninstall", args)?;
    bincore_service::uninstall(&name, std::time::Duration::from_secs(15))
        .map_err(|error| error.to_string())?;
    println!("service uninstalled: {name}");
    Ok(())
}

#[cfg(windows)]
fn service_start(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let name = parse_service_name_options("service-start", args)?;
    bincore_service::start(&name, std::time::Duration::from_secs(15))
        .map_err(|error| error.to_string())?;
    println!("service running: {name}");
    Ok(())
}

#[cfg(windows)]
fn service_stop(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let name = parse_service_name_options("service-stop", args)?;
    bincore_service::stop(&name, std::time::Duration::from_secs(15))
        .map_err(|error| error.to_string())?;
    println!("service stopped: {name}");
    Ok(())
}

#[cfg(windows)]
fn service_status(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let name = parse_service_name_options("service-status", args)?;
    let status =
        bincore_service::status(&name).map_err(|error| error.to_string())?;
    let pid = status
        .process_id
        .map(|pid| pid.to_string())
        .unwrap_or_else(|| "-".to_string());
    println!("service: {name}");
    println!("state: {}", status.state.as_str());
    println!("pid: {pid}");
    Ok(())
}

#[cfg(not(windows))]
fn service_management_unavailable(
    _args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    Err("Windows service management requires Windows".to_string())
}

fn keygen(options: &[(String, Option<String>)]) -> Result<(), String> {
    let mut identity = PathBuf::from("identity.key");
    let mut network = PathBuf::from("network.key");
    let mut seen = Vec::new();
    for (name, value) in options {
        let target = match name.as_str() {
            "--identity" => &mut identity,
            "--network" => &mut network,
            _ => return Err(format!("unknown option {name}\n{}", usage())),
        };
        if seen.contains(name) {
            return Err(format!("duplicate option {name}"));
        }
        seen.push(name.clone());
        *target = PathBuf::from(
            value.as_deref().ok_or_else(|| format!("{name} requires a value"))?,
        );
    }
    generate_secret_file(&identity).map_err(|error| error.to_string())?;
    generate_secret_file(&network).map_err(|error| error.to_string())?;
    println!("identity: {}", identity.display());
    println!("network: {}", network.display());
    Ok(())
}

fn network_id(options: &[(String, Option<String>)]) -> Result<(), String> {
    let path = get_only_path(options, &["--network"], None)?;
    let key = read_secret(&path).map_err(|error| error.to_string())?;
    let id = derive_network_id(&key);
    for byte in id {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}

fn network_keygen(
    options: &[(String, Option<String>)],
) -> Result<(), String> {
    let path = get_only_path(options, &["--output", "-o"], None)?;
    generate_secret_file(&path).map_err(|error| error.to_string())?;
    println!("network: {}", path.display());
    Ok(())
}

fn wireguard_keygen(
    options: &[(String, Option<String>)],
) -> Result<(), String> {
    let path = get_only_path(options, &["--output", "-o"], None)?;
    let key = generate_wireguard_secret_file(&path)
        .map_err(|error| error.to_string())?;
    println!("private-key: {}", path.display());
    println!("public-key: {}", key.public_key().encode());
    Ok(())
}

fn wireguard_pubkey(
    options: &[(String, Option<String>)],
) -> Result<(), String> {
    let path = get_only_path(options, &["--private-key"], None)?;
    let bytes = read_wireguard_secret_file(&path)
        .map_err(|error| error.to_string())?;
    let key = WireGuardPrivateKey::from_bytes(*bytes)
        .ok_or_else(|| "WireGuard private key is all zero".to_string())?;
    println!("{}", key.public_key().encode());
    Ok(())
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_node_id(value: &str) -> Result<NodeId, String> {
    let value = value.trim();
    if value.len() != 32 {
        return Err("node ID must be 32 hexadecimal characters".to_string());
    }
    let mut id = [0u8; 16];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let high = digit(pair[0]).ok_or_else(|| "node ID is not hexadecimal".to_string())?;
        let low = digit(pair[1]).ok_or_else(|| "node ID is not hexadecimal".to_string())?;
        id[index] = (high << 4) | low;
    }
    Ok(NodeId(id))
}

fn parse_network_id(value: &str) -> Result<[u8; 16], String> {
    let value = value.trim();
    if value.len() != 32 {
        return Err("network ID must be 32 hexadecimal characters".to_string());
    }
    let mut id = [0u8; 16];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let high = digit(pair[0])
            .ok_or_else(|| "network ID is not hexadecimal".to_string())?;
        let low = digit(pair[1])
            .ok_or_else(|| "network ID is not hexadecimal".to_string())?;
        id[index] = (high << 4) | low;
    }
    Ok(id)
}

fn revocation_keygen(
    options: &[(String, Option<String>)],
) -> Result<(), String> {
    let path = get_only_path(options, &["--output", "-o"], None)?;
    generate_secret_file(&path).map_err(|error| error.to_string())?;
    let seed = read_secret(&path).map_err(|error| error.to_string())?;
    let authority = RevocationAuthority::from_seed(*seed);
    println!("private-key: {}", path.display());
    println!("public-key: {}", hex_bytes(&authority.public_key()));
    println!("pin public-key as [control] revocation-authority on every node");
    Ok(())
}

fn revocation_sign(
    options: &[(String, Option<String>)],
) -> Result<(), String> {
    let mut authority_key = None;
    let mut network = None;
    let mut sequence = None;
    let mut authority_epoch = None;
    let mut network_id = None;
    let mut issued_at = None;
    let mut revoke = None;
    let mut output = None;
    for (name, value) in options {
        let value = value
            .as_deref()
            .ok_or_else(|| format!("{name} requires a value"))?;
        let target = match name.as_str() {
            "--authority-key" => &mut authority_key,
            "--network" => &mut network,
            "--sequence" => &mut sequence,
            "--authority-epoch" => &mut authority_epoch,
            "--network-id" => &mut network_id,
            "--issued-at" => &mut issued_at,
            "--revoke" => &mut revoke,
            "--output" | "-o" => &mut output,
            _ => return Err(format!("unknown option {name}\n{}", usage())),
        };
        if target.replace(value.to_string()).is_some() {
            return Err(format!("duplicate option {name}"));
        }
    }
    let authority_key = authority_key
        .ok_or_else(|| "--authority-key is required".to_string())?;
    let network = network.ok_or_else(|| "--network is required".to_string())?;
    let sequence = sequence
        .ok_or_else(|| "--sequence is required".to_string())?
        .parse::<u64>()
        .map_err(|_| "--sequence must be an unsigned integer".to_string())?;
    let authority_epoch = authority_epoch
        .as_deref()
        .unwrap_or("1")
        .parse::<u64>()
        .map_err(|_| "--authority-epoch must be an unsigned integer".to_string())?;
    let revoke = revoke.ok_or_else(|| "--revoke is required".to_string())?;
    let output = output.ok_or_else(|| "--output is required".to_string())?;
    let revoked = if revoke == "none" {
        Vec::new()
    } else {
        revoke
            .split(',')
            .map(parse_node_id)
            .collect::<Result<Vec<_>, _>>()?
    };
    let revoked_count = revoked.len();
    let issued_at = match issued_at {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| "--issued-at must be a Unix timestamp".to_string())?,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "system clock is before the Unix epoch".to_string())?
            .as_secs(),
    };
    let seed = read_secret(Path::new(&authority_key))
        .map_err(|error| error.to_string())?;
    let authority = RevocationAuthority::from_seed(*seed);
    let network_key = read_secret(Path::new(&network))
        .map_err(|error| error.to_string())?;
    let network_id = match network_id {
        Some(value) => parse_network_id(&value)?,
        None => derive_network_id(&network_key),
    };
    let signed = authority
        .sign(
            network_id,
            authority_epoch,
            sequence,
            issued_at,
            revoked,
        )
        .map_err(|error| error.to_string())?;
    let mut encoded = signed.encode_hex();
    encoded.push('\n');
    std::fs::write(&output, encoded).map_err(|error| {
        format!("cannot write revocation list {output}: {error}")
    })?;
    println!("authority: {}", hex_bytes(&authority.public_key()));
    println!("authority-epoch: {authority_epoch}");
    println!("sequence: {sequence}");
    println!("issued-at: {issued_at}");
    println!("revoked: {revoked_count}");
    println!("revocation-file: {output}");
    Ok(())
}

#[cfg(windows)]
mod service_host {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::OnceLock;

    use super::{command_args, run_node, usage};

    struct Launch {
        service_name: String,
        config: PathBuf,
    }

    static LAUNCH: OnceLock<Launch> = OnceLock::new();

    bincore_service::define_windows_service!(ffi_service_main, service_main);

    fn service_main(_arguments: Vec<OsString>) {
        let Some(launch) = LAUNCH.get() else {
            eprintln!("BinCore service launch arguments are unavailable");
            return;
        };
        if let Err(error) =
            bincore_service::run_service(&launch.service_name, |_stop| {
                let config = launch.config.clone();
                async move { run_node(&config, false).await }
            })
        {
            eprintln!("BinCore Windows service failed: {error}");
        }
    }

    pub(super) fn main(
        args: &mut impl Iterator<Item = String>,
    ) -> ExitCode {
        let parsed = match command_args("service-host", args) {
            Ok(parsed) => parsed,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
        };
        let mut service_name = None;
        let mut config = None;
        for (option, value) in parsed {
            let value = value.unwrap_or_default();
            let target = match option.as_str() {
                "--service-name" => &mut service_name,
                "--config" | "-c" => &mut config,
                _ => {
                    eprintln!("unknown option {option}\n{}", usage());
                    return ExitCode::from(2);
                }
            };
            if target.replace(value).is_some() {
                eprintln!("duplicate option {option}");
                return ExitCode::from(2);
            }
        }
        let Some(service_name) = service_name else {
            eprintln!("--service-name is required");
            return ExitCode::from(2);
        };
        let Some(config) = config else {
            eprintln!("--config is required");
            return ExitCode::from(2);
        };
        if let Err(error) = bincore_service::validate_service_name(&service_name) {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
        let config = match std::fs::canonicalize(config) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("cannot resolve service config: {error}");
                return ExitCode::FAILURE;
            }
        };
        if LAUNCH
            .set(Launch {
                service_name: service_name.clone(),
                config,
            })
            .is_err()
        {
            eprintln!("service host launch arguments were initialized twice");
            return ExitCode::FAILURE;
        }
        match bincore_service::start_dispatcher(&service_name, ffi_service_main) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir()
            .join(format!("bincore-{label}-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn network_keygen_and_explicit_network_id_support_rotation() {
        let dir = temp_dir("network-rotation");
        let network_key = dir.join("network.key");
        network_keygen(&[(
            "--output".to_string(),
            Some(network_key.display().to_string()),
        )])
        .unwrap();
        assert!(read_secret(&network_key).is_ok());
        assert!(network_keygen(&[(
            "--output".to_string(),
            Some(network_key.display().to_string()),
        )])
        .is_err());

        let authority_key = dir.join("authority.key");
        generate_secret_file(&authority_key).unwrap();
        let identity_key = dir.join("identity.key");
        generate_secret_file(&identity_key).unwrap();
        let output = dir.join("revocations.txt");
        let stable_id = [0xab; 16];
        let options = vec![
            (
                "--authority-key".to_string(),
                Some(authority_key.display().to_string()),
            ),
            (
                "--network".to_string(),
                Some(network_key.display().to_string()),
            ),
            (
                "--network-id".to_string(),
                Some("ab".repeat(16)),
            ),
            ("--sequence".to_string(), Some("1".to_string())),
            ("--revoke".to_string(), Some("none".to_string())),
            ("--issued-at".to_string(), Some("1800000000".to_string())),
            ("--output".to_string(), Some(output.display().to_string())),
        ];
        revocation_sign(&options).unwrap();
        let authority = RevocationAuthority::from_seed(
            *read_secret(&authority_key).unwrap(),
        );
        let signed = SignedRevocationList::decode_hex(
            &std::fs::read_to_string(&output).unwrap(),
        )
        .unwrap();
        assert!(signed
            .verify(&authority.trust(1), &stable_id)
            .is_ok());

        let config_path = dir.join("client.conf");
        std::fs::write(
            &config_path,
            format!(
                "[bincore]\nformat = 1\n\
                 [interface]\nidentity-file = identity.key\n\
                 network-file = network.key\n\
                 network-id = {}\n\
                 virtual-ip = 10.144.0.9\n\
                 listen = 127.0.0.1:0\n\
                 [control]\nrevocation-file = revocations.txt\n\
                 revocation-authority = 1:{}\n",
                "ab".repeat(16),
                hex_bytes(&authority.public_key()),
            ),
        )
        .unwrap();
        let file = load_client(&config_path).unwrap();
        assert_eq!(file_network_id(&file), stable_id);
        let verified = verified_revocation(&file).unwrap().unwrap();
        assert_eq!(verified.network_id(), stable_id);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn revocation_sign_cli_embeds_the_requested_authority_epoch() {
        let dir = temp_dir("revocation-sign");
        let authority_key = dir.join("authority.key");
        let network_key = dir.join("network.key");
        generate_secret_file(&authority_key).unwrap();
        generate_secret_file(&network_key).unwrap();
        let output = dir.join("revocations.txt");
        let options = vec![
            (
                "--authority-key".to_string(),
                Some(authority_key.display().to_string()),
            ),
            (
                "--network".to_string(),
                Some(network_key.display().to_string()),
            ),
            ("--authority-epoch".to_string(), Some("5".to_string())),
            ("--sequence".to_string(), Some("9".to_string())),
            (
                "--revoke".to_string(),
                Some("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd".to_string()),
            ),
            ("--issued-at".to_string(), Some("1800000040".to_string())),
            ("--output".to_string(), Some(output.display().to_string())),
        ];
        revocation_sign(&options).unwrap();
        let seed = read_secret(&authority_key).unwrap();
        let authority = RevocationAuthority::from_seed(*seed);
        let network_seed = read_secret(&network_key).unwrap();
        let signed =
            SignedRevocationList::decode_hex(&std::fs::read_to_string(&output).unwrap())
                .unwrap();
        let verified = signed
            .verify(
                &authority.trust(5),
                &derive_network_id(&network_seed),
            )
            .unwrap();
        assert_eq!(verified.authority_epoch(), 5);
        assert_eq!(verified.sequence(), 9);
        assert_eq!(verified.revoked(), &[NodeId([0xcd; 16])]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn revocation_startup_selects_newest_epoch_and_rejects_equivocation() {
        let dir = temp_dir("revocation-startup");
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let config_path = dir.join("client.conf");
        std::fs::write(
            &config_path,
            format!(
                "[bincore]\nformat = 1\n\
                 [interface]\nidentity-file = identity.key\n\
                 network-file = network.key\n\
                 virtual-ip = 10.144.0.9\n\
                 listen = 127.0.0.1:0\n"
            ),
        )
        .unwrap();
        let mut file = load_client(&config_path).unwrap();
        let authority = RevocationAuthority::from_seed([120u8; 32]);
        let network_id = derive_network_id(&file.network_key);
        let configured_path = dir.join("revocations.txt");
        let state_path = dir.join("revocations.state");
        file.revocation_file = Some(configured_path.clone());
        file.revocation_state_file = Some(state_path.clone());
        file.revocation_authorities = vec![authority.trust(4)];

        let first = authority
            .sign(network_id, 4, 1, 1_800_000_030, vec![NodeId([1; 16])])
            .unwrap();
        let second = authority
            .sign(network_id, 4, 2, 1_800_000_031, vec![NodeId([2; 16])])
            .unwrap();
        std::fs::write(
            &configured_path,
            format!("{}\n", first.encode_hex()),
        )
        .unwrap();
        std::fs::write(&state_path, format!("{}\n", second.encode_hex()))
            .unwrap();
        let selected = verified_revocation(&file).unwrap().unwrap();
        assert_eq!(selected.authority_epoch(), 4);
        assert_eq!(selected.sequence(), 2);
        assert_eq!(selected.revoked(), &[NodeId([2; 16])]);

        let third = authority
            .sign(network_id, 4, 3, 1_800_000_032, vec![NodeId([3; 16])])
            .unwrap();
        std::fs::write(
            &configured_path,
            format!("{}\n", third.encode_hex()),
        )
        .unwrap();
        let selected = verified_revocation(&file).unwrap().unwrap();
        assert_eq!(selected.sequence(), 3);
        assert_eq!(selected.revoked(), &[NodeId([3; 16])]);

        let conflicting = authority
            .sign(network_id, 4, 3, 1_800_000_033, vec![NodeId([4; 16])])
            .unwrap();
        std::fs::write(
            &configured_path,
            format!("{}\n", conflicting.encode_hex()),
        )
        .unwrap();
        std::fs::write(&state_path, format!("{}\n", third.encode_hex()))
            .unwrap();
        let error = verified_revocation(&file).unwrap_err();
        assert!(error.contains("conflicts with persisted state"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn main() -> ExitCode {
    let all_args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if all_args.first().is_some_and(|arg| arg == "service-host") {
        return service_host::main(&mut all_args.into_iter().skip(1));
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("cannot start BinCore runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run_cli(all_args.into_iter()))
}

async fn run_cli(mut args: impl Iterator<Item = String>) -> ExitCode {
    let Some(command) = args.next() else {
        eprintln!("{}", usage());
        return ExitCode::from(2);
    };
    if command == "--version" || command == "-V" {
        println!("bincore {}", bincore_proto::VERSION);
        return ExitCode::SUCCESS;
    }
    if command == "--help" || command == "-h" {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }
    let result = match command.as_str() {
        "run" | "service" | "check" => {
            let parsed = match command_args(&command, &mut args) {
                Ok(parsed) => parsed,
                Err(message) => {
                    eprintln!("{message}");
                    return ExitCode::from(2);
                }
            };
            let path = match get_only_path(&parsed, &["--config", "-c"], None) {
                Ok(path) => path,
                Err(message) => {
                    eprintln!("{message}");
                    return ExitCode::from(2);
                }
            };
            if command == "check" {
                check(&path)
            } else {
                run_node(&path, command == "service").await
            }
        }
        "keygen" => command_args(&command, &mut args).and_then(|options| keygen(&options)),
        "network-keygen" => command_args(&command, &mut args)
            .and_then(|options| network_keygen(&options)),
        "network-id" => {
            command_args(&command, &mut args).and_then(|options| network_id(&options))
        }
        "wireguard-keygen" => command_args(&command, &mut args)
            .and_then(|options| wireguard_keygen(&options)),
        "wireguard-pubkey" => command_args(&command, &mut args)
            .and_then(|options| wireguard_pubkey(&options)),
        "revocation-keygen" => command_args(&command, &mut args)
            .and_then(|options| revocation_keygen(&options)),
        "revocation-sign" => command_args(&command, &mut args)
            .and_then(|options| revocation_sign(&options)),
        "control" => control(&mut args).await,
        "diag" => diagnostics(&mut args).await,
        "service-install" => {
            #[cfg(windows)]
            {
                service_install(&mut args)
            }
            #[cfg(not(windows))]
            {
                service_management_unavailable(&mut args)
            }
        }
        "service-uninstall" => {
            #[cfg(windows)]
            {
                service_uninstall(&mut args)
            }
            #[cfg(not(windows))]
            {
                service_management_unavailable(&mut args)
            }
        }
        "service-start" => {
            #[cfg(windows)]
            {
                service_start(&mut args)
            }
            #[cfg(not(windows))]
            {
                service_management_unavailable(&mut args)
            }
        }
        "service-stop" => {
            #[cfg(windows)]
            {
                service_stop(&mut args)
            }
            #[cfg(not(windows))]
            {
                service_management_unavailable(&mut args)
            }
        }
        "service-status" => {
            #[cfg(windows)]
            {
                service_status(&mut args)
            }
            #[cfg(not(windows))]
            {
                service_management_unavailable(&mut args)
            }
        }
        other => Err(format!("unknown command {other}\n{}", usage())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
