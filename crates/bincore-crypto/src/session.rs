use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use zeroize::Zeroizing;

use crate::CryptoError;

pub const SESSION_ID_LEN: usize = 8;
pub const COUNTER_LEN: usize = 8;
pub const TAG_LEN: usize = 16;
/// `session_id(8) || counter(8)`，后接 AEAD 密文。
pub const DATA_HEADER_LEN: usize = SESSION_ID_LEN + COUNTER_LEN;

const SESSION_ID_CONTEXT: &str = "bincore session id v1";
const I2R_CONTEXT: &str = "bincore session i2r v1";
const R2I_CONTEXT: &str = "bincore session r2i v1";

/// 由 Noise handshake hash 派生的会话材料。
#[derive(Clone)]
pub struct SessionKeys {
    session_id: [u8; SESSION_ID_LEN],
    initiator_to_responder: Zeroizing<[u8; 32]>,
    responder_to_initiator: Zeroizing<[u8; 32]>,
}

impl SessionKeys {
    pub(crate) fn derive(handshake_hash: &[u8; 32], network_key: &[u8; 32]) -> Self {
        let mut material = Zeroizing::new([0u8; 64]);
        material[..32].copy_from_slice(handshake_hash);
        material[32..].copy_from_slice(network_key);
        let session_id_full =
            blake3::derive_key(SESSION_ID_CONTEXT, material.as_slice());
        let mut session_id = [0u8; SESSION_ID_LEN];
        session_id.copy_from_slice(&session_id_full[..SESSION_ID_LEN]);
        let keys = Self {
            session_id,
            initiator_to_responder: Zeroizing::new(
                blake3::derive_key(I2R_CONTEXT, material.as_slice()),
            ),
            responder_to_initiator: Zeroizing::new(
                blake3::derive_key(R2I_CONTEXT, material.as_slice()),
            ),
        };
        keys
    }

    pub fn session_id(&self) -> [u8; SESSION_ID_LEN] {
        self.session_id
    }

    pub fn initiator_channel(self) -> SecureChannel {
        SecureChannel {
            session_id: self.session_id,
            tx_key: self.initiator_to_responder,
            rx_key: self.responder_to_initiator,
            next_counter: 0,
            exhausted: false,
            replay: ReplayWindow::new(),
        }
    }

    pub fn responder_channel(self) -> SecureChannel {
        SecureChannel {
            session_id: self.session_id,
            tx_key: self.responder_to_initiator,
            rx_key: self.initiator_to_responder,
            next_counter: 0,
            exhausted: false,
            replay: ReplayWindow::new(),
        }
    }
}

/// 会话级 AEAD：方向独立密钥、显式计数器、防重放窗口。
/// 与会话绑定但不绑定底层路径，因此直连/中继切换无需重新握手。
pub struct SecureChannel {
    session_id: [u8; SESSION_ID_LEN],
    tx_key: Zeroizing<[u8; 32]>,
    rx_key: Zeroizing<[u8; 32]>,
    next_counter: u64,
    exhausted: bool,
    replay: ReplayWindow,
}

fn build_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn build_aad(session_id: &[u8; SESSION_ID_LEN], counter: u64) -> [u8; DATA_HEADER_LEN] {
    let mut aad = [0u8; DATA_HEADER_LEN];
    aad[..SESSION_ID_LEN].copy_from_slice(session_id);
    aad[SESSION_ID_LEN..].copy_from_slice(&counter.to_be_bytes());
    aad
}

impl SecureChannel {
    pub fn session_id(&self) -> [u8; SESSION_ID_LEN] {
        self.session_id
    }

    /// 加密明文并输出 `session_id || counter || ciphertext`。
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.seal_prefixed(&[], plaintext)
    }

    /// 加密明文并直接输出 `prefix || session_id || counter || ciphertext`，
    /// 避免调用方再分配一次缓冲区拼接协议魔数。
    pub fn seal_prefixed(
        &mut self,
        prefix: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.seal_prefixed_parts(prefix, &[plaintext])
    }

    /// 将多个明文字段直接写入同一输出缓冲区后原地加密，避免调用方先拼接
    /// 临时明文 Vec。
    pub fn seal_prefixed_parts(
        &mut self,
        prefix: &[u8],
        parts: &[&[u8]],
    ) -> Result<Vec<u8>, CryptoError> {
        let plaintext_len = parts
            .iter()
            .try_fold(0usize, |total, part| {
                total.checked_add(part.len())
            })
            .ok_or(CryptoError::MessageTooLarge)?;
        if self.exhausted {
            return Err(CryptoError::CounterExhausted);
        }
        let counter = self.next_counter;
        if counter == u64::MAX {
            self.exhausted = true;
        } else {
            self.next_counter += 1;
        }
        let cipher =
            ChaCha20Poly1305::new(Key::from_slice(self.tx_key.as_slice()));
        let nonce = build_nonce(counter);
        let aad = build_aad(&self.session_id, counter);
        let mut out = Vec::with_capacity(
            prefix.len() + DATA_HEADER_LEN + plaintext_len + TAG_LEN,
        );
        out.extend_from_slice(prefix);
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&counter.to_be_bytes());
        let payload_start = out.len();
        for part in parts {
            out.extend_from_slice(part);
        }
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &aad,
                &mut out[payload_start..],
            )
            .map_err(|_| CryptoError::Aead)?;
        out.extend_from_slice(tag.as_slice());
        Ok(out)
    }

    /// 认证并解密，先通过 AEAD 认证再更新防重放窗口。
    pub fn open(&mut self, datagram: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut plaintext = Vec::with_capacity(
            datagram.len().saturating_sub(DATA_HEADER_LEN + TAG_LEN),
        );
        self.open_into(datagram, &mut plaintext)?;
        Ok(plaintext)
    }

    /// 认证并解密到可复用的接收缓冲区。
    pub fn open_into(
        &mut self,
        datagram: &[u8],
        plaintext: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        plaintext.clear();
        if datagram.len() < DATA_HEADER_LEN + TAG_LEN {
            return Err(CryptoError::TooShort);
        }
        if datagram[..SESSION_ID_LEN] != self.session_id {
            return Err(CryptoError::WrongSession);
        }
        let mut counter_bytes = [0u8; COUNTER_LEN];
        counter_bytes.copy_from_slice(&datagram[SESSION_ID_LEN..DATA_HEADER_LEN]);
        let counter = u64::from_be_bytes(counter_bytes);
        let cipher =
            ChaCha20Poly1305::new(Key::from_slice(self.rx_key.as_slice()));
        let nonce = build_nonce(counter);
        let aad = build_aad(&self.session_id, counter);
        let tag_start = datagram.len() - TAG_LEN;
        plaintext.extend_from_slice(
            &datagram[DATA_HEADER_LEN..tag_start],
        );
        let tag = Tag::from_slice(&datagram[tag_start..]);
        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &aad,
                plaintext,
                tag,
            )
            .is_err()
        {
            plaintext.clear();
            return Err(CryptoError::Aead);
        }
        if !self.replay.check_and_update(counter) {
            plaintext.clear();
            return Err(CryptoError::Replay);
        }
        Ok(())
    }
}

const WINDOW_WORDS: usize = 32;
const WINDOW_BITS: u64 = (WINDOW_WORDS * 64) as u64;

/// 2048 位滑动防重放窗口；位 0 对应当前最大计数器。
pub struct ReplayWindow {
    initialized: bool,
    max: u64,
    bitmap: [u64; WINDOW_WORDS],
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            initialized: false,
            max: 0,
            bitmap: [0u64; WINDOW_WORDS],
        }
    }

    /// 计数器可接受时返回 true 并记录；重放或过旧返回 false。
    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max = counter;
            self.bitmap = [0u64; WINDOW_WORDS];
            self.bitmap[0] = 1;
            return true;
        }
        if counter > self.max {
            let shift = counter - self.max;
            self.shift_left(shift);
            self.max = counter;
            self.bitmap[0] |= 1;
            return true;
        }
        let offset = self.max - counter;
        if offset >= WINDOW_BITS {
            return false;
        }
        let word = (offset / 64) as usize;
        let bit = (offset % 64) as u32;
        if (self.bitmap[word] >> bit) & 1 == 1 {
            return false;
        }
        self.bitmap[word] |= 1u64 << bit;
        true
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= WINDOW_BITS {
            self.bitmap = [0u64; WINDOW_WORDS];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;
        let old = self.bitmap;
        if bit_shift == 0 {
            for i in (0..WINDOW_WORDS).rev() {
                self.bitmap[i] = if i >= word_shift { old[i - word_shift] } else { 0 };
            }
        } else {
            for i in (0..WINDOW_WORDS).rev() {
                let hi = if i >= word_shift {
                    old[i - word_shift] << bit_shift
                } else {
                    0
                };
                let lo = if i > word_shift {
                    old[i - word_shift - 1] >> (64 - bit_shift)
                } else {
                    0
                };
                self.bitmap[i] = hi | lo;
            }
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_accepts_out_of_order_and_rejects_replays() {
        let mut window = ReplayWindow::new();
        assert!(window.check_and_update(5));
        assert!(!window.check_and_update(5));
        assert!(window.check_and_update(7));
        assert!(window.check_and_update(6));
        assert!(!window.check_and_update(7));
        assert!(window.check_and_update(3));
        assert!(!window.check_and_update(3));
        assert!(window.check_and_update(10));
        assert!(window.check_and_update(4));
        assert!(!window.check_and_update(4));
        assert!(!window.check_and_update(3));
        assert!(window.check_and_update(9));
    }

    #[test]
    fn replay_window_rejects_too_old() {
        let mut window = ReplayWindow::new();
        assert!(window.check_and_update(0));
        assert!(window.check_and_update(10));
        assert!(window.check_and_update(5000));
        assert!(!window.check_and_update(0));
        assert!(!window.check_and_update(5000 - WINDOW_BITS));
        assert!(window.check_and_update(5000 - WINDOW_BITS + 1));
    }

    #[test]
    fn replay_window_handles_large_jumps() {
        let mut window = ReplayWindow::new();
        assert!(window.check_and_update(1));
        assert!(window.check_and_update(65));
        assert!(window.check_and_update(2));
        assert!(!window.check_and_update(1));
        assert!(window.check_and_update(100_000));
        assert!(!window.check_and_update(2));
        assert!(window.check_and_update(100_000 - 10));
    }

    #[test]
    fn channel_roundtrip_out_of_order_and_tamper() {
        let keys = SessionKeys::derive(&[7u8; 32], &[0u8; 32]);
        let mut initiator = keys.clone().initiator_channel();
        let mut responder = keys.responder_channel();

        let a = initiator.seal(b"hello").unwrap();
        let b = initiator.seal(b"world").unwrap();
        assert_eq!(responder.open(&b).unwrap(), b"world");
        assert_eq!(responder.open(&a).unwrap(), b"hello");
        assert!(matches!(responder.open(&a), Err(CryptoError::Replay)));

        let mut tampered = a.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(responder.open(&tampered), Err(CryptoError::Aead)));

        let reply = responder.seal(b"pong").unwrap();
        assert_eq!(initiator.open(&reply).unwrap(), b"pong");
    }

    #[test]
    fn prefixed_seal_preserves_prefix_and_wire_format() {
        let keys = SessionKeys::derive(&[9u8; 32], &[1u8; 32]);
        let mut initiator = keys.clone().initiator_channel();
        let mut responder = keys.responder_channel();

        let datagram = initiator
            .seal_prefixed(&[0xde, 0xad, 0xbe, 0xef], b"payload")
            .unwrap();
        assert!(datagram.starts_with(&[0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(
            responder.open(&datagram[4..]).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn open_into_reuses_buffer_and_does_not_accept_tampered_packet() {
        let keys = SessionKeys::derive(&[11u8; 32], &[3u8; 32]);
        let mut initiator = keys.clone().initiator_channel();
        let mut responder = keys.responder_channel();

        let first = initiator.seal(b"first").unwrap();
        let second = initiator.seal(b"second").unwrap();
        let mut buffer = Vec::new();
        responder.open_into(&first, &mut buffer).unwrap();
        assert_eq!(buffer, b"first");
        let capacity = buffer.capacity();

        let mut tampered = second.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(
            responder.open_into(&tampered, &mut buffer),
            Err(CryptoError::Aead)
        ));
        assert!(buffer.is_empty());
        assert_eq!(buffer.capacity(), capacity);

        responder.open_into(&second, &mut buffer).unwrap();
        assert_eq!(buffer, b"second");
    }
}
