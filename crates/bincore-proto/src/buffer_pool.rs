use std::sync::{Arc, Mutex, Weak};

use bytes::Bytes;

/// 有界字节缓冲区池：冻结后的 `Bytes` 可零复制共享，最后一个引用释放后
/// 底层 Vec 自动归还池中，供下一条明文帧复用。
pub struct BufferPool {
    buffers: Mutex<Vec<Vec<u8>>>,
    limit: usize,
}

impl BufferPool {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            buffers: Mutex::new(Vec::new()),
            limit,
        })
    }

    pub fn take(&self) -> Vec<u8> {
        self.buffers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop()
            .unwrap_or_default()
    }

    pub fn freeze(self: &Arc<Self>, buffer: Vec<u8>) -> Bytes {
        Bytes::from_owner(PooledBuffer {
            buffer,
            pool: Arc::downgrade(self),
        })
    }

    pub fn recycle(&self, mut buffer: Vec<u8>) {
        if buffer.capacity() == 0 {
            return;
        }
        buffer.clear();
        let mut buffers = self
            .buffers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if buffers.len() < self.limit {
            buffers.push(buffer);
        }
    }
}

struct PooledBuffer {
    buffer: Vec<u8>,
    pool: Weak<BufferPool>,
}

impl AsRef<[u8]> for PooledBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.buffer
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        pool.recycle(std::mem::take(&mut self.buffer));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_buffer_returns_to_pool_after_last_reference() {
        let pool = BufferPool::new(2);
        let mut buffer = pool.take();
        buffer.extend_from_slice(b"hello");
        let pointer = buffer.as_ptr();
        let bytes = pool.freeze(buffer);
        let shared = bytes.clone();
        assert_eq!(bytes.as_ref(), b"hello");
        drop(bytes);
        assert!(pool.take().capacity() == 0);
        drop(shared);
        let reused = pool.take();
        assert_eq!(reused.as_ptr(), pointer);
        assert!(reused.capacity() >= 5);
    }
}
