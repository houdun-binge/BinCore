use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::Mutex;
use std::time::Duration;

use crate::TunError;

/// 完整 Ethernet 帧接口。与 L3 `Tun` 分离，避免把 Ethernet/ARP 帧误当成 IP 包。
pub trait L2Interface: Send + Sync {
    fn name(&self) -> &str;
    fn mtu(&self) -> usize;
    /// 阻塞读取一帧来自本机协议栈/网桥的 Ethernet 帧。
    fn read_frame(&self) -> Result<Vec<u8>, TunError>;
    /// 写入一帧发给本机协议栈/网桥的 Ethernet 帧。
    fn write_frame(&self, frame: &[u8]) -> Result<(), TunError>;
}

pub struct MemoryL2 {
    name: String,
    mtu: usize,
    inbound: Mutex<Receiver<Vec<u8>>>,
    outbound: Mutex<Sender<Vec<u8>>>,
}

pub struct MemoryL2Port {
    to_kernel: Sender<Vec<u8>>,
    from_kernel: Receiver<Vec<u8>>,
}

pub fn memory_l2(name: &str, mtu: usize) -> (MemoryL2, MemoryL2Port) {
    let (inbound_tx, inbound_rx) = channel();
    let (outbound_tx, outbound_rx) = channel();
    (
        MemoryL2 {
            name: name.to_string(),
            mtu,
            inbound: Mutex::new(inbound_rx),
            outbound: Mutex::new(outbound_tx),
        },
        MemoryL2Port {
            to_kernel: inbound_tx,
            from_kernel: outbound_rx,
        },
    )
}

impl L2Interface for MemoryL2 {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_frame(&self) -> Result<Vec<u8>, TunError> {
        self.inbound
            .lock()
            .map_err(|_| TunError::Closed)?
            .recv()
            .map_err(|_| TunError::Closed)
    }

    fn write_frame(&self, frame: &[u8]) -> Result<(), TunError> {
        self.outbound
            .lock()
            .map_err(|_| TunError::Closed)?
            .send(frame.to_vec())
            .map_err(|_| TunError::Closed)
    }
}

impl MemoryL2Port {
    pub fn inject(&self, frame: &[u8]) -> Result<(), TunError> {
        self.to_kernel
            .send(frame.to_vec())
            .map_err(|_| TunError::Closed)
    }

    pub fn take_written(&self, timeout: Duration) -> Result<Vec<u8>, TunError> {
        self.from_kernel.recv_timeout(timeout).map_err(|err| match err {
            std::sync::mpsc::RecvTimeoutError::Timeout => {
                TunError::Backend("timeout".into())
            }
            std::sync::mpsc::RecvTimeoutError::Disconnected => TunError::Closed,
        })
    }

    pub fn try_take_written(&self) -> Result<Option<Vec<u8>>, TunError> {
        match self.from_kernel.try_recv() {
            Ok(frame) => Ok(Some(frame)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(TunError::Closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_l2_roundtrip() {
        let (interface, port) = memory_l2("tap0", 1500);
        let frame = [0xff; 6]
            .into_iter()
            .chain([2, 0, 0, 0, 0, 1])
            .chain([0x08, 0x06])
            .collect::<Vec<u8>>();
        port.inject(&frame).unwrap();
        assert_eq!(interface.read_frame().unwrap(), frame);
        interface.write_frame(&frame).unwrap();
        assert_eq!(
            port.take_written(Duration::from_millis(100)).unwrap(),
            frame
        );
    }
}
