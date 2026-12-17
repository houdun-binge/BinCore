//! 虚拟网卡抽象与后端：内存后端（测试）与 Windows Wintun 后端。

mod error;
mod l2;
mod memory;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_l2;

pub use error::TunError;
pub use l2::{memory_l2, L2Interface, MemoryL2, MemoryL2Port};
pub use memory::{memory_tun, MemoryTun, MemoryTunPort};

#[cfg(windows)]
pub use windows::{WindowsTun, WindowsTunConfig};
#[cfg(windows)]
pub use windows_l2::{WindowsTap, WindowsTapConfig};

/// 阻塞式虚拟网卡读写接口；上层用专用线程/`spawn_blocking` 驱动。
pub trait Tun: Send + Sync {
    fn name(&self) -> &str;
    fn mtu(&self) -> usize;
    /// 阻塞读取一个即将发出的 IP 包（来自系统协议栈）。
    fn read_packet(&self) -> Result<Vec<u8>, TunError>;
    /// 写入一个来自隧道的 IP 包（交给系统协议栈接收）。
    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError>;
}
