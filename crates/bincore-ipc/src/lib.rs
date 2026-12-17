//! BinCore 本机管理通道的行请求/应答传输。
//!
//! Windows 实现使用拒绝远程客户端的命名管道，并以受保护 DACL（访问控制列表）
//! 仅授权创建者当前用户、`SYSTEM` 和内置管理员组。Unix 实现使用绑定后权限为
//! `0600` 的本机 `Unix domain socket`，只允许同一有效用户访问。协议解析与业务命令
//! 由调用方负责。

use std::future::Future;
use std::io;

#[cfg(windows)]
mod windows;
#[cfg(unix)]
mod unix;

pub enum PipeReply {
    Reply(Vec<u8>),
    Close {
        reply: Vec<u8>,
        after_write: Box<dyn FnOnce() + Send>,
    },
}

impl PipeReply {
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self::Reply(body.into())
    }

    pub fn close(
        body: impl Into<Vec<u8>>,
        after_write: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self::Close {
            reply: body.into(),
            after_write: Box::new(after_write),
        }
    }
}

pub struct PipeListener {
    #[cfg(windows)]
    inner: windows::PipeListener,
    #[cfg(unix)]
    inner: unix::SocketListener,
}

impl PipeListener {
    pub fn bind(pipe_name: &str) -> io::Result<Self> {
        #[cfg(windows)]
        {
            return Ok(Self {
                inner: windows::PipeListener::bind(pipe_name)?,
            });
        }
        #[cfg(unix)]
        {
            return Ok(Self {
                inner: unix::SocketListener::bind(pipe_name)?,
            });
        }
    }
}

pub async fn serve<F, Fut>(
    listener: PipeListener,
    handler: F,
) -> io::Result<()>
where
    F: FnMut(String) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<PipeReply>> + Send + 'static,
{
    #[cfg(windows)]
    {
        return windows::serve(listener.inner, handler).await;
    }
    #[cfg(unix)]
    {
        return unix::serve(listener.inner, handler).await;
    }
}

pub async fn request(pipe_name: &str, request: &str) -> io::Result<String> {
    #[cfg(windows)]
    {
        return windows::request(pipe_name, request).await;
    }
    #[cfg(unix)]
    {
        return unix::request(pipe_name, request).await;
    }
}
