use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(windows)]
use std::ffi::OsString;

use bincore_config::{
    generate_secret_file, load_server, normalize_control_pipe,
    normalize_control_socket, read_secret,
    validate_secret_file_permissions, ServerFileConfig,
};
use bincore_ipc::PipeListener;
use bincore_server::{
    run_server_with_extended_relays,
    request_server_control, run_control_server,
    ClusterConsensusSettings,
    ClusterEndpoint, ClusterSettings, PlainWebSocketEndpoint,
    H3WebSocketEndpoint, PollServerEndpoint, RegistryState,
    RelayPolicyState,
    ServerConfig, ServerControl, ServerControlRequest, ServerRevocationStore,
    TlsServerEndpoint, validate_tls_server_identity,
    validate_unified_tls_server_identity,
    UdpSockets,
};
use tokio::sync::mpsc;

fn usage() -> &'static str {
    "Usage:\n\
     bincored [--config PATH]\n\
     bincored check --config PATH\n\
     bincored control --pipe NAME <status|clients|connections|traffic|traffic-nodes|traffic-networks|revocations|shutdown>\n\
     bincored control --socket PATH <status|clients|connections|traffic|traffic-nodes|traffic-networks|revocations|shutdown>\n\
     bincored control (--pipe NAME | --socket PATH) apply-revocation PATH\n\
     bincored control --pipe NAME set-relay-policy GLOBAL_KBPS PER_NODE_KBPS PER_NETWORK_KBPS on|off\n\
     bincored control --socket PATH set-relay-policy GLOBAL_KBPS PER_NODE_KBPS PER_NETWORK_KBPS on|off\n\
     bincored service-install --config PATH [--replace] [--name NAME] [--display-name TEXT] [--start auto|manual]\n\
     bincored service-uninstall [--name NAME]\n\
     bincored service-start [--name NAME]\n\
     bincored service-stop [--name NAME]\n\
     bincored service-status [--name NAME]\n\
     bincored cluster-keygen --file PATH\n\
     Default config path: bincored.conf"
}

fn option_value(
    args: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{option} requires a value"))
}

#[cfg(windows)]
fn command_args(
    command: &str,
    args: &mut impl Iterator<Item = String>,
) -> Result<Vec<(String, String)>, String> {
    let mut parsed = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Err(usage().to_string());
        }
        if !arg.starts_with('-') {
            return Err(format!("unexpected argument {arg} for {command}"));
        }
        if let Some((name, value)) = arg.split_once('=') {
            parsed.push((name.to_string(), value.to_string()));
        } else {
            let value = option_value(args, &arg)?;
            parsed.push((arg, value));
        }
    }
    Ok(parsed)
}

fn parse_config_path(
    args: impl Iterator<Item = String>,
) -> Result<PathBuf, String> {
    let mut args = args.peekable();
    let mut path = None;
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Err(usage().to_string());
        }
        if arg == "--version" || arg == "-V" {
            println!("bincored {}", bincore_proto::VERSION);
            std::process::exit(0);
        }
        if arg == "--config" || arg == "-c" {
            if path.is_some() {
                return Err("duplicate option --config".to_string());
            }
            path = Some(PathBuf::from(
                args.next().ok_or("--config requires a path")?,
            ));
        } else if let Some(value) = arg.strip_prefix("--config=") {
            if path.is_some() {
                return Err("duplicate option --config".to_string());
            }
            path = Some(PathBuf::from(value));
        } else if arg.starts_with('-') {
            return Err(format!("unknown option {arg}\n{}", usage()));
        } else if path.is_none() {
            path = Some(PathBuf::from(arg));
        } else {
            return Err(format!("unexpected argument {arg}\n{}", usage()));
        }
    }
    Ok(path.unwrap_or_else(|| PathBuf::from("bincored.conf")))
}

#[cfg(windows)]
const DEFAULT_SERVICE_NAME: &str = "BinCoreD";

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
                if name.replace(value).is_some() {
                    return Err("duplicate option --name".to_string());
                }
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
    let _ = validate_server_config_file(&config)?;
    let name = name.unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_string());
    bincore_service::validate_service_name(&name).map_err(|error| error.to_string())?;
    let preserve_existing_display_name = replace && display_name.is_none();
    let display_name =
        display_name.unwrap_or_else(|| format!("BinCore Server ({name})"));
    let preserve_existing_start = replace && start.is_none();
    let start =
        bincore_service::StartMode::parse(start.as_deref().unwrap_or("auto"))
            .map_err(|error| error.to_string())?;
    let executable = std::env::current_exe()
        .map_err(|error| format!("cannot locate bincored executable: {error}"))?;
    let request = bincore_service::InstallRequest {
        name: name.clone(),
        display_name,
        description:
            "BinCore self-developed rendezvous, STUN and encrypted relay server"
                .to_string(),
        executable,
        arguments: vec![
            OsString::from("service-host"),
            OsString::from("--service-name"),
            OsString::from(&name),
            OsString::from("--config"),
            OsString::from(&config),
        ],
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

fn parse_control_args(
    args: &mut impl Iterator<Item = String>,
) -> Result<(String, ServerControlRequest), String> {
    let mut endpoint: Option<(&'static str, String)> = None;
    let mut arguments = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Err(usage().to_string());
        }
        let endpoint_value = if arg == "--pipe" || arg == "--socket" {
            let kind = if arg == "--pipe" { "--pipe" } else { "--socket" };
            Some((kind, option_value(args, &arg)?))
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
        arguments.push(arg);
    }
    let (kind, value) =
        endpoint.ok_or_else(|| "--pipe or --socket is required".to_string())?;
    let endpoint = match kind {
        "--pipe" if cfg!(windows) => normalize_control_pipe(&value)?,
        "--pipe" => {
            return Err("--pipe requires Windows; use --socket on Unix".to_string())
        }
        "--socket" if cfg!(unix) => normalize_control_socket(&value)?,
        "--socket" => {
            return Err("--socket requires Unix; use --pipe on Windows".to_string())
        }
        _ => unreachable!("endpoint option was validated while parsing"),
    };
    if arguments.is_empty() {
        return Err(
            "control requires a command (use --help for supported commands)"
                .to_string(),
        );
    }
    let request = ServerControlRequest::parse(&arguments.join(" "))?;
    Ok((endpoint, request))
}

fn control(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let (pipe, request) = parse_control_args(args)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start control runtime: {error}"))?;
    let response = runtime
        .block_on(request_server_control(&pipe, request))
        .map_err(|error| format!("cannot reach control endpoint {pipe}: {error}"))?;
    print!("{response}");
    if !response.ends_with('\n') {
        println!();
    }
    Ok(())
}

async fn run_server_node(
    socket: UdpSockets,
    config: ServerConfig,
    tls: Option<(SocketAddr, PathBuf, PathBuf)>,
    wss: Option<(SocketAddr, PathBuf, PathBuf, String)>,
    ws: Option<(SocketAddr, String)>,
    poll: Option<(SocketAddr, PathBuf, PathBuf, String)>,
    h3: Option<(SocketAddr, PathBuf, PathBuf, String)>,
    cluster: Option<LoadedCluster>,
    revocations: ServerRevocationStore,
    registry_state: Option<RegistryState>,
    relay_policy_state: Option<RelayPolicyState>,
    control_pipe: Option<String>,
) -> Result<(), String> {
    if revocations.is_enabled() {
        let snapshot = revocations.snapshot();
        println!(
            "bincored revocation enforcement loaded ({} network lists)",
            snapshot.lists.len()
        );
    }
    if let Some(state) = registry_state.as_ref() {
        println!(
            "bincored registry state loaded from {} ({} live records)",
            state.path().display(),
            state.record_count()
        );
    }
    if let Some(state) = relay_policy_state.as_ref() {
        println!(
            "bincored relay policy state loaded from {} (override: {})",
            state.path().display(),
            state.policy().is_some()
        );
    }
    let (control_tx, control_rx) = mpsc::channel::<ServerControl>(16);
    let control_task = match control_pipe {
        Some(pipe) => {
            let listener = PipeListener::bind(&pipe)
                .map_err(|error| format!("cannot bind control endpoint {pipe}: {error}"))?;
            Some(tokio::spawn(run_control_server(listener, control_tx)))
        }
        None => {
            drop(control_tx);
            None
        }
    };
    let local = socket
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    println!("bincored {} listening on {local}", bincore_proto::VERSION);
    let (tls_endpoint, wss_endpoint) = match (tls, wss) {
        (Some((tls_address, tls_cert, tls_key)), Some((wss_address, wss_cert, wss_key, path)))
            if tls_address == wss_address =>
        {
            if tls_cert != wss_cert || tls_key != wss_key {
                return Err(
                    "TLS and WSS sharing one port require identical certificate and key files"
                        .to_string(),
                );
            }
            let endpoint = TlsServerEndpoint::bind_unified(
                tls_address,
                &tls_cert,
                &tls_key,
                &path,
            )
            .await?;
            if let Ok(address) = endpoint.local_addr() {
                println!(
                    "bincored unified TLS/WSS relay listening on {address}{path}"
                );
            }
            (Some(endpoint), None)
        }
        (tls, wss) => {
            let tls_endpoint = match tls {
                Some((listen, certificate_path, private_key_path)) => {
                    let endpoint = TlsServerEndpoint::bind(
                        listen,
                        &certificate_path,
                        &private_key_path,
                    )
                    .await?;
                    if let Ok(address) = endpoint.local_addr() {
                        println!("bincored TLS relay listening on {address}");
                    }
                    Some(endpoint)
                }
                None => None,
            };
            let wss_endpoint = match wss {
                Some((listen, certificate_path, private_key_path, path)) => {
                    let endpoint = TlsServerEndpoint::bind_websocket(
                        listen,
                        &certificate_path,
                        &private_key_path,
                        &path,
                    )
                    .await?;
                    if let Ok(address) = endpoint.local_addr() {
                        println!(
                            "bincored WSS relay listening on {address}{path}"
                        );
                    }
                    Some(endpoint)
                }
                None => None,
            };
            (tls_endpoint, wss_endpoint)
        }
    };
    let ws_endpoint = match ws {
        Some((listen, path)) => {
            let endpoint = PlainWebSocketEndpoint::bind(listen, &path).await?;
            if let Ok(address) = endpoint.local_addr() {
                println!(
                    "bincored plaintext WS reverse-proxy origin listening on {address}{path}"
                );
            }
            Some(endpoint)
        }
        None => None,
    };
    let poll_endpoint = match poll {
        Some((listen, certificate_path, private_key_path, path)) => {
            let endpoint = PollServerEndpoint::bind(
                listen,
                &certificate_path,
                &private_key_path,
                &path,
            )
            .await?;
            if let Ok(address) = endpoint.local_addr() {
                println!(
                    "bincored HTTP polling relay listening on {address}{path}"
                );
            }
            Some(endpoint)
        }
        None => None,
    };
    let h3_endpoint = match h3 {
        Some((listen, certificate_path, private_key_path, path)) => {
            let endpoint = H3WebSocketEndpoint::bind(
                listen,
                &certificate_path,
                &private_key_path,
                &path,
            )?;
            if let Ok(address) = endpoint.local_addr() {
                println!(
                    "bincored HTTP/3 WebSocket relay listening on {address}{path}"
                );
            }
            Some(endpoint)
        }
        None => None,
    };
    let cluster_endpoint = match cluster {
        Some(cluster) => {
            let endpoint = ClusterEndpoint::bind_with_consensus(
                cluster.settings,
                cluster.consensus,
            )
            .await?;
            if let Some(address) = endpoint.local_addr() {
                println!(
                    "bincored cluster sync listening on {address}"
                );
            }
            Some(endpoint)
        }
        None => None,
    };
    run_server_with_extended_relays(
        socket,
        config,
        tls_endpoint,
        wss_endpoint,
        ws_endpoint,
        poll_endpoint,
        h3_endpoint,
        cluster_endpoint,
        revocations,
        registry_state,
        relay_policy_state,
        control_rx,
    )
    .await;
    if let Some(task) = control_task {
        task.abort();
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn load_registry_state(
    file: &ServerFileConfig,
) -> Result<Option<RegistryState>, String> {
    file.state_file
        .as_ref()
        .map(|path| {
            RegistryState::open(path, unix_now()).map_err(|error| {
                format!(
                    "cannot load registry state {}: {error}",
                    path.display()
                )
            })
        })
        .transpose()
}

fn load_relay_policy_state(
    file: &ServerFileConfig,
) -> Result<Option<RelayPolicyState>, String> {
    file.relay_policy_state_file
        .as_ref()
        .map(|path| {
            RelayPolicyState::open(path).map_err(|error| {
                format!(
                    "cannot load server relay policy state {}: {error}",
                    path.display()
                )
            })
        })
        .transpose()
}

fn server_config_from_file(
    file: &ServerFileConfig,
) -> ServerConfig {
    ServerConfig {
        max_ttl_secs: file.max_ttl_secs,
        max_records: file.max_records,
        max_records_per_ip: file.max_records_per_ip,
        relay_rate_limit_kbps: file.relay_rate_limit_kbps,
        relay_rate_limit_per_node_kbps: file
            .relay_rate_limit_per_node_kbps,
        relay_rate_limit_per_network_kbps: file
            .relay_rate_limit_per_network_kbps,
        relay_queue: file.relay_queue,
        preauth_udp_packets_per_sec_per_ip: file
            .preauth_udp_packets_per_sec_per_ip,
        preauth_connections_per_sec_per_ip: file
            .preauth_connections_per_sec_per_ip,
    }
}

fn validate_server_config_file(
    path: &std::path::Path,
) -> Result<ServerFileConfig, String> {
    let file = load_server(path)
        .map_err(|error| format!("cannot load {}: {error}", path.display()))?;
    let _ = load_cluster_settings(&file)?;
    let _ = load_registry_state(&file)?;
    let _ = load_revocations(&file)?;
    let _ = load_relay_policy_state(&file)?;
    validate_server_tls_configuration(&file)?;
    Ok(file)
}

fn validate_server_tls_configuration(
    file: &ServerFileConfig,
) -> Result<(), String> {
    let tls = match (
        file.tls_listen,
        file.tls_cert_file.as_deref(),
        file.tls_key_file.as_deref(),
    ) {
        (Some(address), Some(certificate), Some(private_key)) => {
            Some((address, certificate, private_key))
        }
        _ => None,
    };
    let wss = match (
        file.wss_listen,
        file.wss_cert_file.as_deref(),
        file.wss_key_file.as_deref(),
    ) {
        (Some(address), Some(certificate), Some(private_key)) => {
            Some((address, certificate, private_key))
        }
        _ => None,
    };
    if let (Some((tls_address, tls_cert, tls_key)), Some((wss_address, wss_cert, wss_key))) =
        (tls, wss)
    {
        if tls_address == wss_address {
            if tls_cert != wss_cert || tls_key != wss_key {
                return Err(
                    "TLS and WSS sharing one port require identical certificate and key files"
                        .to_string(),
                );
            }
            validate_unified_tls_server_identity(tls_cert, tls_key)
                .map_err(|error| format!("cannot load shared TLS/WSS identity: {error}"))?;
            return validate_tls_private_key(tls_key);
        }
        validate_tls_server_identity(tls_cert, tls_key, false)
            .map_err(|error| format!("cannot load TLS identity: {error}"))?;
        validate_tls_private_key(tls_key)?;
        validate_tls_server_identity(wss_cert, wss_key, true)
            .map_err(|error| format!("cannot load WSS identity: {error}"))?;
        return validate_tls_private_key(wss_key);
    }
    if let Some((_, certificate, private_key)) = tls {
        validate_tls_server_identity(certificate, private_key, false)
            .map_err(|error| format!("cannot load TLS identity: {error}"))?;
        validate_tls_private_key(private_key)?;
    }
    if let Some((_, certificate, private_key)) = wss {
        validate_tls_server_identity(certificate, private_key, true)
            .map_err(|error| format!("cannot load WSS identity: {error}"))?;
        validate_tls_private_key(private_key)?;
    }
    if let (Some(_), Some(certificate), Some(private_key)) = (
        file.poll_listen,
        file.poll_cert_file.as_deref(),
        file.poll_key_file.as_deref(),
    ) {
        validate_tls_server_identity(certificate, private_key, true)
            .map_err(|error| format!("cannot load polling TLS identity: {error}"))?;
        validate_tls_private_key(private_key)?;
    }
    if let (Some(_), Some(certificate), Some(private_key)) = (
        file.h3_listen,
        file.h3_cert_file.as_deref(),
        file.h3_key_file.as_deref(),
    ) {
        validate_tls_server_identity(certificate, private_key, true)
            .map_err(|error| {
                format!("cannot load HTTP/3 WebSocket identity: {error}")
            })?;
        validate_tls_private_key(private_key)?;
    }
    Ok(())
}

fn validate_tls_private_key(path: &Path) -> Result<(), String> {
    validate_secret_file_permissions(path).map_err(|error| {
        format!("unsafe TLS private key {}: {error}", path.display())
    })
}

fn check_server(args: impl Iterator<Item = String>) -> Result<(), String> {
    let path = parse_config_path(args)?;
    let file = validate_server_config_file(&path)?;
    println!("config: ok");
    println!("listen: {}", file.listen);
    println!("max-ttl-secs: {}", file.max_ttl_secs);
    println!("max-records: {}", file.max_records);
    println!("max-records-per-ip: {}", file.max_records_per_ip);
    println!("tls-listen: {}", file.tls_listen.map(|value| value.to_string()).unwrap_or_else(|| "disabled".to_string()));
    println!("wss-listen: {}", file.wss_listen.map(|value| value.to_string()).unwrap_or_else(|| "disabled".to_string()));
    println!("ws-listen: {}", file.ws_listen.map(|value| value.to_string()).unwrap_or_else(|| "disabled".to_string()));
    println!("poll-listen: {}", file.poll_listen.map(|value| value.to_string()).unwrap_or_else(|| "disabled".to_string()));
    println!("h3-listen: {}", file.h3_listen.map(|value| value.to_string()).unwrap_or_else(|| "disabled".to_string()));
    println!("cluster-peers: {}", file.cluster.as_ref().map(|cluster| cluster.peers.len()).unwrap_or(0));
    println!(
        "cluster-consensus: {}",
        if file
            .cluster
            .as_ref()
            .and_then(|cluster| cluster.consensus_state_file.as_ref())
            .is_some()
        {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!("registry-state: {}", if file.state_file.is_some() { "enabled" } else { "disabled" });
    println!("revocation-state: {}", if file.revocation_state_file.is_some() { "enabled" } else { "disabled" });
    println!("relay-policy-state: {}", if file.relay_policy_state_file.is_some() { "enabled" } else { "disabled" });
    Ok(())
}

fn load_revocations(
    file: &ServerFileConfig,
) -> Result<ServerRevocationStore, String> {
    ServerRevocationStore::load(
        file.revocation_authorities.clone(),
        file.revocation_file.as_deref(),
        file.revocation_state_file.as_deref(),
    )
    .map_err(|error| format!("cannot load server revocations: {error}"))
}

struct LoadedCluster {
    settings: ClusterSettings,
    consensus: Option<ClusterConsensusSettings>,
}

fn load_cluster_settings(
    file: &ServerFileConfig,
) -> Result<Option<LoadedCluster>, String> {
    let Some(cluster) = &file.cluster else {
        return Ok(None);
    };
    let key = read_secret(&cluster.key_file).map_err(|error| {
        format!(
            "cannot read cluster key file {}: {error}",
            cluster.key_file.display()
        )
    })?;
    let consensus = match (
        cluster.advertise,
        cluster.consensus_state_file.as_ref(),
    ) {
        (Some(advertise), Some(state_file)) => {
            Some(ClusterConsensusSettings {
                advertise,
                state_file: state_file.clone(),
                election_timeout_min_ms: cluster.election_timeout_min_ms,
                election_timeout_max_ms: cluster.election_timeout_max_ms,
                heartbeat_interval_ms: cluster.heartbeat_interval_ms,
            })
        }
        (None, None) => None,
        _ => {
            return Err(
                "cluster consensus requires both advertise and consensus-state-file"
                    .to_string(),
            )
        }
    };
    Ok(Some(LoadedCluster {
        settings: ClusterSettings {
            listen: cluster.listen,
            peers: cluster.peers.clone(),
            key: *key,
            sync_interval: Duration::from_secs(cluster.sync_interval_secs),
            batch_records: cluster.batch_records,
            relay_hop_limit: cluster.relay_hop_limit,
        },
        consensus,
    }))
}

fn cluster_keygen(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let mut path = None;
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Err(usage().to_string());
        }
        let value = if arg == "--file" || arg == "-f" {
            Some(option_value(args, &arg)?)
        } else {
            arg.strip_prefix("--file=").map(ToString::to_string)
        };
        let Some(value) = value else {
            return Err(format!(
                "unknown option {arg}\n{}",
                usage()
            ));
        };
        if path.replace(PathBuf::from(value)).is_some() {
            return Err("duplicate option --file".to_string());
        }
    }
    let path = path.ok_or_else(|| "--file is required".to_string())?;
    generate_secret_file(&path).map_err(|error| {
        format!(
            "cannot create cluster key file {}: {error}",
            path.display()
        )
    })?;
    println!("cluster key created: {}", path.display());
    Ok(())
}

#[cfg(windows)]
mod service_host {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::OnceLock;

    use bincore_config::load_server;
    use bincore_server::UdpSockets;

    use super::{
        command_args, load_cluster_settings, load_registry_state,
        load_relay_policy_state, load_revocations, run_server_node,
        server_config_from_file, usage, validate_server_tls_configuration,
    };

    struct Launch {
        service_name: String,
        config: PathBuf,
    }

    static LAUNCH: OnceLock<Launch> = OnceLock::new();

    bincore_service::define_windows_service!(ffi_service_main, service_main);

    fn service_main(_arguments: Vec<OsString>) {
        let Some(launch) = LAUNCH.get() else {
            eprintln!("bincored service launch arguments are unavailable");
            return;
        };
        if let Err(error) =
            bincore_service::run_service(&launch.service_name, |_stop| {
                let config = launch.config.clone();
                async move {
                    let file = load_server(&config).map_err(|error| {
                        format!("cannot load {}: {error}", config.display())
                    })?;
                    validate_server_tls_configuration(&file)?;
                    let cluster = load_cluster_settings(&file)?;
                    let registry_state = load_registry_state(&file)?;
                    let revocations = load_revocations(&file)?;
                    let relay_policy_state =
                        load_relay_policy_state(&file)?;
                    let server_config = server_config_from_file(&file);
                    let socket = UdpSockets::bind(file.listen)
                        .await
                        .map_err(|error| {
                            format!("cannot bind UDP {}: {error}", file.listen)
                        })?;
                    let tls = match (
                        file.tls_listen,
                        file.tls_cert_file,
                        file.tls_key_file,
                    ) {
                        (Some(listen), Some(cert), Some(key)) => {
                            Some((listen, cert, key))
                        }
                        _ => None,
                    };
                    let wss = match (
                        file.wss_listen,
                        file.wss_cert_file,
                        file.wss_key_file,
                    ) {
                        (Some(listen), Some(cert), Some(key)) => {
                            Some((listen, cert, key, file.wss_path))
                        }
                        _ => None,
                    };
                    let ws = file
                        .ws_listen
                        .map(|listen| (listen, file.ws_path));
                    let poll = match (
                        file.poll_listen,
                        file.poll_cert_file,
                        file.poll_key_file,
                    ) {
                        (Some(listen), Some(cert), Some(key)) => {
                            Some((listen, cert, key, file.poll_path))
                        }
                        _ => None,
                    };
                    let h3 = match (
                        file.h3_listen,
                        file.h3_cert_file,
                        file.h3_key_file,
                    ) {
                        (Some(listen), Some(cert), Some(key)) => {
                            Some((listen, cert, key, file.h3_path))
                        }
                        _ => None,
                    };
                    run_server_node(
                        socket,
                        server_config,
                        tls,
                        wss,
                        ws,
                        poll,
                        h3,
                        cluster,
                        revocations,
                        registry_state,
                        relay_policy_state,
                        file.control_pipe,
                    )
                    .await
                }
            })
        {
            eprintln!("BinCore server Windows service failed: {error}");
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

fn run_foreground(args: impl Iterator<Item = String>) -> ExitCode {
    let path = match parse_config_path(args) {
        Ok(path) => path,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let file = match load_server(&path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("cannot load {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    if let Err(message) = validate_server_tls_configuration(&file) {
        eprintln!("{message}");
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("cannot start bincored runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let cluster = match load_cluster_settings(&file) {
        Ok(cluster) => cluster,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };
    let registry_state = match load_registry_state(&file) {
        Ok(state) => state,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };
    let revocations = match load_revocations(&file) {
        Ok(store) => store,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };
    let relay_policy_state = match load_relay_policy_state(&file) {
        Ok(state) => state,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };
    let server_config = server_config_from_file(&file);
    runtime.block_on(async move {
        let socket = match UdpSockets::bind(file.listen).await {
            Ok(socket) => socket,
            Err(error) => {
                eprintln!("cannot bind UDP {}: {error}", file.listen);
                return ExitCode::FAILURE;
            }
        };
        let tls = match (
            file.tls_listen,
            file.tls_cert_file,
            file.tls_key_file,
        ) {
            (Some(listen), Some(cert), Some(key)) => {
                Some((listen, cert, key))
            }
            _ => None,
        };
        let wss = match (
            file.wss_listen,
            file.wss_cert_file,
            file.wss_key_file,
        ) {
            (Some(listen), Some(cert), Some(key)) => {
                Some((listen, cert, key, file.wss_path))
            }
            _ => None,
        };
        let ws = file.ws_listen.map(|listen| (listen, file.ws_path));
        let poll = match (
            file.poll_listen,
            file.poll_cert_file,
            file.poll_key_file,
        ) {
            (Some(listen), Some(cert), Some(key)) => {
                Some((listen, cert, key, file.poll_path))
            }
            _ => None,
        };
        let h3 = match (
            file.h3_listen,
            file.h3_cert_file,
            file.h3_key_file,
        ) {
            (Some(listen), Some(cert), Some(key)) => {
                Some((listen, cert, key, file.h3_path))
            }
            _ => None,
        };
        run_server_node(
            socket,
            server_config,
            tls,
            wss,
            ws,
            poll,
            h3,
            cluster,
            revocations,
            registry_state,
            relay_policy_state,
            file.control_pipe,
        )
        .await
        .map_or_else(
            |message| {
                eprintln!("{message}");
                ExitCode::FAILURE
            },
            |()| ExitCode::SUCCESS,
        )
    })
}

fn main() -> ExitCode {
    let all_args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if all_args.first().is_some_and(|arg| arg == "service-host") {
        return service_host::main(&mut all_args.into_iter().skip(1));
    }
    let mut args = all_args.into_iter();
    let Some(command) = args.next() else {
        return run_foreground(std::iter::empty());
    };
    if command == "--version" || command == "-V" {
        println!("bincored {}", bincore_proto::VERSION);
        return ExitCode::SUCCESS;
    }
    if command == "--help" || command == "-h" {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }
    match command.as_str() {
        "check" => check_server(args),
        "control" => control(&mut args),
        "cluster-keygen" => cluster_keygen(&mut args),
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
        _ => return run_foreground(std::iter::once(command).chain(args)),
    }
    .map_or_else(
        |message| {
            eprintln!("{message}");
            ExitCode::FAILURE
        },
        |()| ExitCode::SUCCESS,
    )
}
