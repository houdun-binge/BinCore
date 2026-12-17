//! BinCore 的 Windows 服务宿主与 SCM 管理封装。
//!
//! 数据面仍由 `bincore-client` 或 `bincore-server` 提供；本 crate 只处理服务注册、
//! 生命周期、停止信号和运维命令，不持有网络密钥或业务状态。

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::*;
