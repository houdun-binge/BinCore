use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use crate::{L2Interface, TunError};

#[derive(Clone, Debug)]
pub struct WindowsTapConfig {
    /// TAP-Windows6 设备路径，例如 `\\.\Global\{GUID}.tap`。
    pub device_path: PathBuf,
    pub name: String,
    pub mtu: usize,
}

impl Default for WindowsTapConfig {
    fn default() -> Self {
        Self {
            device_path: PathBuf::new(),
            name: "BinCore L2".to_string(),
            mtu: 1500,
        }
    }
}

/// TAP-Windows6 原生 Ethernet 后端。驱动需要由管理员预先安装；本类型仅负责
/// 数据面读写，不安装内核驱动，也不修改适配器 IP 配置。
pub struct WindowsTap {
    name: String,
    mtu: usize,
    reader: Mutex<File>,
    writer: Mutex<File>,
}

impl WindowsTap {
    pub fn open(config: &WindowsTapConfig) -> Result<Self, TunError> {
        if config.device_path.as_os_str().is_empty() {
            return Err(TunError::Backend(
                "TAP device path is empty".to_string(),
            ));
        }
        let reader = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&config.device_path)
            .map_err(|error| {
                TunError::Backend(format!(
                    "open TAP device {}: {error}",
                    config.device_path.display()
                ))
            })?;
        let writer = reader.try_clone().map_err(|error| {
            TunError::Backend(format!("clone TAP device handle: {error}"))
        })?;
        Ok(Self {
            name: config.name.clone(),
            mtu: config.mtu,
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        })
    }
}

impl L2Interface for WindowsTap {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_frame(&self) -> Result<Vec<u8>, TunError> {
        let mut buffer = vec![0u8; self.mtu.saturating_add(64)];
        let length = self
            .reader
            .lock()
            .map_err(|_| TunError::Closed)?
            .read(&mut buffer)?;
        if length == 0 {
            return Err(TunError::Closed);
        }
        buffer.truncate(length);
        Ok(buffer)
    }

    fn write_frame(&self, frame: &[u8]) -> Result<(), TunError> {
        if frame.len() > self.mtu.saturating_add(64) {
            return Err(TunError::InvalidPacket(frame.len()));
        }
        self.writer
            .lock()
            .map_err(|_| TunError::Closed)?
            .write_all(frame)?;
        Ok(())
    }
}
