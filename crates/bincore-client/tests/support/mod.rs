use std::time::{Duration, Instant};

use bincore_tun::MemoryTunPort;

pub async fn deliver_with_retry(
    sender: &MemoryTunPort,
    receiver: &MemoryTunPort,
    packet: &[u8],
    timeout: Duration,
) -> Vec<u8> {
    let started = Instant::now();
    let mut next_send = started;
    loop {
        let now = Instant::now();
        if now >= next_send {
            sender.inject(packet).unwrap();
            next_send = now + Duration::from_millis(100);
        }
        if let Some(received) = receiver.try_take_written().unwrap() {
            return received;
        }
        if started.elapsed() >= timeout {
            panic!("packet was not delivered within {timeout:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
