use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::Mutex;
use std::time::Duration;

use crate::{Tun, TunError};

/// 内存虚拟网卡：测试/回环用。OS 侧通过 `MemoryTunPort` 注入与收取 IP 包。
pub struct MemoryTun {
    name: String,
    mtu: usize,
    inbound: Mutex<Receiver<Vec<u8>>>,
    outbound: Mutex<Sender<Vec<u8>>>,
}

pub struct MemoryTunPort {
    to_kernel: Sender<Vec<u8>>,
    from_kernel: Receiver<Vec<u8>>,
}

pub fn memory_tun(name: &str, mtu: usize) -> (MemoryTun, MemoryTunPort) {
    let (inbound_tx, inbound_rx) = channel();
    let (outbound_tx, outbound_rx) = channel();
    (
        MemoryTun {
            name: name.to_string(),
            mtu,
            inbound: Mutex::new(inbound_rx),
            outbound: Mutex::new(outbound_tx),
        },
        MemoryTunPort {
            to_kernel: inbound_tx,
            from_kernel: outbound_rx,
        },
    )
}

impl Tun for MemoryTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet(&self) -> Result<Vec<u8>, TunError> {
        self.inbound
            .lock()
            .map_err(|_| TunError::Closed)?
            .recv()
            .map_err(|_| TunError::Closed)
    }

    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        self.outbound
            .lock()
            .map_err(|_| TunError::Closed)?
            .send(packet.to_vec())
            .map_err(|_| TunError::Closed)
    }
}

impl MemoryTunPort {
    /// 模拟系统协议栈把一个 IP 包交给内核读取。
    pub fn inject(&self, packet: &[u8]) -> Result<(), TunError> {
        self.to_kernel
            .send(packet.to_vec())
            .map_err(|_| TunError::Closed)
    }

    /// 模拟系统协议栈收取内核写入的 IP 包。
    pub fn take_written(&self, timeout: Duration) -> Result<Vec<u8>, TunError> {
        self.from_kernel.recv_timeout(timeout).map_err(|err| match err {
            std::sync::mpsc::RecvTimeoutError::Timeout => TunError::Backend("timeout".into()),
            std::sync::mpsc::RecvTimeoutError::Disconnected => TunError::Closed,
        })
    }

    pub fn try_take_written(&self) -> Result<Option<Vec<u8>>, TunError> {
        match self.from_kernel.try_recv() {
            Ok(packet) => Ok(Some(packet)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(TunError::Closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_tun_roundtrip() {
        let (tun, port) = memory_tun("mem0", 1280);
        assert_eq!(tun.name(), "mem0");
        assert_eq!(tun.mtu(), 1280);
        port.inject(&[0x45, 0, 0, 20]).unwrap();
        assert_eq!(tun.read_packet().unwrap(), vec![0x45, 0, 0, 20]);
        tun.write_packet(&[0x60, 1, 2, 3]).unwrap();
        assert_eq!(
            port.take_written(Duration::from_millis(100)).unwrap(),
            vec![0x60, 1, 2, 3]
        );
    }
}
