use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use bincore_route::IpPrefix;
use bincore_wg::{
    PrivateKey, PublicKey, WireGuardConfig, WireGuardDevice,
    WireGuardOutput, WireGuardPeer,
};

fn value(
    args: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{option} requires a value"))
}

fn parse_prefix(value: &str) -> Result<IpPrefix, String> {
    let (address, length) = value
        .split_once('/')
        .unwrap_or((value, "32"));
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("invalid IPv4 address {address}"))?;
    let length = length
        .parse::<u8>()
        .map_err(|_| format!("invalid prefix length {length}"))?;
    IpPrefix::new(IpAddr::V4(address), length)
        .map_err(|error| error.to_string())
}

fn echo_ipv4(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 20
        || packet[0] >> 4 != 4
        || packet[0] & 0x0f != 5
    {
        return None;
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total != packet.len() || total < header {
        return None;
    }
    let mut reply = packet.to_vec();
    let source: [u8; 4] = reply[12..16].try_into().ok()?;
    let destination: [u8; 4] = reply[16..20].try_into().ok()?;
    reply[12..16].copy_from_slice(&destination);
    reply[16..20].copy_from_slice(&source);
    reply[8] = 64;
    reply[10..12].fill(0);
    let mut sum = 0u32;
    for chunk in reply[..header].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    reply[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    Some(reply)
}

fn run() -> Result<(), String> {
    let mut listen = None;
    let mut private_key_file = None;
    let mut client_public_key = None;
    let mut allowed_ip = None;
    let mut args = std::env::args().skip(1);
    while let Some(option) = args.next() {
        match option.as_str() {
            "--listen" => listen = Some(value(&mut args, &option)?),
            "--private-key-file" => {
                private_key_file = Some(value(&mut args, &option)?)
            }
            "--client-public-key" => {
                client_public_key = Some(value(&mut args, &option)?)
            }
            "--allowed-ip" => {
                allowed_ip = Some(value(&mut args, &option)?)
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    let listen = listen
        .ok_or_else(|| "--listen is required".to_string())?
        .parse::<SocketAddr>()
        .map_err(|_| "invalid --listen address".to_string())?;
    let private_text = std::fs::read_to_string(
        private_key_file
            .ok_or_else(|| "--private-key-file is required".to_string())?,
    )
    .map_err(|error| format!("cannot read private key: {error}"))?;
    let private_key = PrivateKey::decode(&private_text)
        .map_err(|error| error.to_string())?;
    let client_public_key = PublicKey::decode(
        &client_public_key
            .ok_or_else(|| "--client-public-key is required".to_string())?,
    )
    .map_err(|error| error.to_string())?;
    let allowed_ip = parse_prefix(
        &allowed_ip
            .ok_or_else(|| "--allowed-ip is required".to_string())?,
    )?;
    let mut device = WireGuardDevice::new(&WireGuardConfig {
        listen: Some(listen),
        private_key: Some(private_key.clone()),
        peers: vec![WireGuardPeer {
            public_key: client_public_key,
            preshared_key: None,
            allowed_ips: vec![allowed_ip],
            endpoint: None,
            keepalive_secs: 0,
        }],
    })?;
    let socket = UdpSocket::bind(listen)
        .map_err(|error| format!("cannot bind {listen}: {error}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| error.to_string())?;
    println!(
        "READY listen={} public-key={}",
        socket
            .local_addr()
            .map_err(|error| error.to_string())?,
        private_key.public_key().encode()
    );
    let _ = std::io::stdout().flush();
    let trace = std::env::var_os("BINCORE_WG_TRACE").is_some();
    let mut buffer = [0u8; 65_535];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, from)) => {
                let output = device.handle_datagram(
                    Instant::now(),
                    &buffer[..length],
                    from,
                );
                if trace {
                    eprintln!(
                        "RECV from={from} type={} sends={} packets={} established={:?}",
                        u32::from_le_bytes(buffer[..4].try_into().unwrap_or([0; 4])),
                        output.sends.len(),
                        output.packets.len(),
                        output.established,
                    );
                }
                for send in output.sends {
                    let _ = socket.send_to(&send.data, send.endpoint);
                }
                for packet in output.packets {
                    if trace {
                        let prefix_len = packet.packet.len().min(20);
                        eprintln!(
                            "PACKET peer={} bytes={} prefix={:02x?}",
                            packet.peer,
                            packet.packet.len(),
                            &packet.packet[..prefix_len],
                        );
                    }
                    if packet.peer != 0 || packet.packet.len() < 20 {
                        continue;
                    }
                    let source = IpAddr::V4(Ipv4Addr::new(
                        packet.packet[12],
                        packet.packet[13],
                        packet.packet[14],
                        packet.packet[15],
                    ));
                    if !device
                        .peer_allowed_ips(0)
                        .is_some_and(|prefixes| {
                            prefixes.iter().any(|prefix| {
                                prefix.contains(source)
                            })
                        })
                    {
                        eprintln!(
                            "DROP spoofed source {source} bytes={}",
                            packet.packet.len()
                        );
                        continue;
                    }
                    if let Some(reply) = echo_ipv4(&packet.packet) {
                        let mut output = WireGuardOutput::default();
                        let egress = device.encrypt_packet(
                            Instant::now(),
                            0,
                            &reply,
                            &mut output,
                        );
                        if let Some(send) = egress.datagram {
                            let _ = socket.send_to(&send.data, send.endpoint);
                        }
                        eprintln!(
                            "ECHO source={source} bytes={}",
                            packet.packet.len()
                        );
                        for send in output.sends {
                            let _ = socket.send_to(&send.data, send.endpoint);
                        }
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                let output = device.on_timer(Instant::now());
                for send in output.sends {
                    let _ = socket.send_to(&send.data, send.endpoint);
                }
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
