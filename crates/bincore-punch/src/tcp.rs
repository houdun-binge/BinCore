use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout, Instant};

use crate::PunchError;

#[derive(Debug)]
pub struct TcpPunchResult {
    pub stream: TcpStream,
    pub peer_addr: SocketAddr,
    pub attempts: u32,
}

fn bind_tcp_socket(
    family: bool,
    local_port: u16,
) -> std::io::Result<Socket> {
    let domain = if family {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    if family {
        socket.set_only_v6(true)?;
    }
    let address = if family {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port)
    };
    socket.bind(&address.into())?;
    Ok(socket)
}

async fn attempt_connect(
    local_port: u16,
    remote: SocketAddr,
    attempt_timeout: Duration,
) -> Option<TcpStream> {
    let socket = bind_tcp_socket(remote.is_ipv6(), local_port).ok()?;
    match socket.connect(&remote.into()) {
        Ok(()) => {}
        Err(error) if connect_in_progress(&error) => {}
        Err(_) => return None,
    }
    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream).ok()?;
    if timeout(attempt_timeout, async {
        stream.writable().await.ok()?;
        if stream.take_error().ok().flatten().is_some() {
            return None;
        }
        let peer = stream.peer_addr().ok()?;
        (peer == remote).then_some(())
    })
    .await
    .ok()
    .flatten()
    .is_some()
    {
        let _ = stream.set_nodelay(true);
        Some(stream)
    } else {
        None
    }
}

fn connect_in_progress(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::WouldBlock)
        || matches!(
            error.raw_os_error(),
            Some(10036) | Some(115) | Some(36)
        )
}

/// 以固定本地端口同时向对端候选发起 TCP 连接（TCP simultaneous open）。
///
/// 双方都把本地 socket 绑定到各自对外可达的固定端口，并同时向对方的候选
/// 地址发起非阻塞 `connect`。当两端 SYN 在途中交叉时，同一 socket 直接
/// 进入已连接状态，不需要预先存在可入站监听。
pub async fn tcp_punch(
    local_port: u16,
    remote_candidates: &[SocketAddr],
    punch_timeout: Duration,
    attempt_timeout: Duration,
) -> Result<TcpPunchResult, PunchError> {
    if local_port == 0 {
        return Err(PunchError::Tcp("local TCP punch port is zero"));
    }
    let Some(first) = remote_candidates.first() else {
        return Err(PunchError::NoCandidates);
    };
    let ipv6 = first.is_ipv6();
    let candidates: Vec<SocketAddr> = remote_candidates
        .iter()
        .copied()
        .filter(|address| address.is_ipv6() == ipv6)
        .collect();
    if candidates.is_empty() {
        return Err(PunchError::NoCandidates);
    }
    let deadline = Instant::now() + punch_timeout;
    let mut attempts = 0u32;
    loop {
        for remote in &candidates {
            if Instant::now() >= deadline {
                return Err(PunchError::TcpTimeout { attempts });
            }
            attempts = attempts.saturating_add(1);
            let remaining = deadline.saturating_duration_since(Instant::now());
            let limit = attempt_timeout.min(remaining);
            if let Some(stream) =
                attempt_connect(local_port, *remote, limit).await
            {
                return Ok(TcpPunchResult {
                    stream,
                    peer_addr: *remote,
                    attempts,
                });
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(PunchError::TcpTimeout { attempts });
        }
        sleep(
            Duration::from_millis(20)
                .min(deadline.saturating_duration_since(now)),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn reserve_port() -> u16 {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn simultaneous_open_connects_two_bound_ports() {
        let port_a = reserve_port();
        let port_b = reserve_port();
        let addr_a: SocketAddr = format!("127.0.0.1:{port_a}").parse().unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{port_b}").parse().unwrap();
        let config_timeout = Duration::from_secs(3);
        let attempt_timeout = Duration::from_millis(250);
        let candidates_a = [addr_b];
        let candidates_b = [addr_a];
        let task_a = tcp_punch(
            port_a,
            &candidates_a,
            config_timeout,
            attempt_timeout,
        );
        let task_b = tcp_punch(
            port_b,
            &candidates_b,
            config_timeout,
            attempt_timeout,
        );
        let (result_a, result_b) = tokio::join!(task_a, task_b);
        let mut a = result_a.expect("side A");
        let mut b = result_b.expect("side B");
        a.stream.write_all(b"ping").await.unwrap();
        let mut buffer = [0u8; 4];
        b.stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ping");
        b.stream.write_all(b"pong").await.unwrap();
        a.stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"pong");
        assert_eq!(a.peer_addr, addr_b);
        assert_eq!(b.peer_addr, addr_a);
    }

    #[tokio::test]
    async fn simultaneous_open_connects_two_bound_ipv6_ports() {
        let Ok(first) = std::net::TcpListener::bind("[::1]:0") else {
            return;
        };
        let Ok(second) = std::net::TcpListener::bind("[::1]:0") else {
            return;
        };
        let port_a = first.local_addr().unwrap().port();
        let port_b = second.local_addr().unwrap().port();
        drop(first);
        drop(second);
        let addr_a: SocketAddr =
            format!("[::1]:{port_a}").parse().unwrap();
        let addr_b: SocketAddr =
            format!("[::1]:{port_b}").parse().unwrap();
        let candidates_a = [addr_b];
        let candidates_b = [addr_a];
        let task_a = tcp_punch(
            port_a,
            &candidates_a,
            Duration::from_secs(3),
            Duration::from_millis(250),
        );
        let task_b = tcp_punch(
            port_b,
            &candidates_b,
            Duration::from_secs(3),
            Duration::from_millis(250),
        );
        let (result_a, result_b) = tokio::join!(task_a, task_b);
        let mut a = result_a.expect("IPv6 side A");
        let mut b = result_b.expect("IPv6 side B");
        a.stream.write_all(b"v6").await.unwrap();
        let mut buffer = [0u8; 2];
        b.stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"v6");
        assert_eq!(a.peer_addr, addr_b);
        assert_eq!(b.peer_addr, addr_a);
    }
}
