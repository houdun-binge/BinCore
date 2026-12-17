use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::RngCore;

use crate::replay::ReplayWindow;

pub const TRANSPORT_HEADER_LEN: usize = 16;
pub const TAG_LEN: usize = 16;
pub const REKEY_AFTER_MESSAGES: u64 = u64::MAX - 8_192;

#[derive(Clone)]
pub(crate) struct TransportKeys {
    pub send: [u8; 32],
    pub recv: [u8; 32],
}

impl TransportKeys {
    pub fn initiator(send: [u8; 32], recv: [u8; 32]) -> Self {
        Self { send, recv }
    }

    pub fn responder(recv: [u8; 32], send: [u8; 32]) -> Self {
        Self { send, recv }
    }
}

pub(crate) struct TransportSession {
    pub local_index: u32,
    pub remote_index: u32,
    pub keys: TransportKeys,
    pub send_counter: u64,
    pub replay: ReplayWindow,
}

impl TransportSession {
    pub fn new(
        local_index: u32,
        remote_index: u32,
        keys: TransportKeys,
    ) -> Self {
        Self {
            local_index,
            remote_index,
            keys,
            send_counter: 0,
            replay: ReplayWindow::default(),
        }
    }

    pub fn seal(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if self.send_counter >= REKEY_AFTER_MESSAGES
            || packet.len() + TRANSPORT_HEADER_LEN + TAG_LEN > u16::MAX as usize
        {
            return None;
        }
        let counter = self.send_counter;
        self.send_counter = self.send_counter.saturating_add(1);
        let mut message = Vec::with_capacity(
            TRANSPORT_HEADER_LEN + packet.len() + TAG_LEN,
        );
        message.extend_from_slice(&4u32.to_le_bytes());
        message.extend_from_slice(&self.remote_index.to_le_bytes());
        message.extend_from_slice(&counter.to_le_bytes());
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.keys.send));
        let nonce = transport_nonce(counter);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: packet,
                    aad: &[],
                },
            )
            .ok()?;
        message.extend_from_slice(&ciphertext);
        Some(message)
    }

    pub fn open(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        if message.len() < TRANSPORT_HEADER_LEN + TAG_LEN
            || message[0..4] != 4u32.to_le_bytes()
            || u32::from_le_bytes(message[4..8].try_into().ok()?)
                != self.local_index
        {
            return None;
        }
        let counter = u64::from_le_bytes(message[8..16].try_into().ok()?);
        if self.replay.contains(counter) {
            return None;
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.keys.recv));
        let nonce = transport_nonce(counter);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &message[TRANSPORT_HEADER_LEN..],
                    aad: &[],
                },
            )
            .ok()?;
        self.replay.insert(counter);
        Some(plaintext)
    }
}

fn transport_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

pub fn random_index() -> u32 {
    loop {
        let mut bytes = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let value = u32::from_le_bytes(bytes);
        if value != 0 {
            return value;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_pair() -> (TransportSession, TransportSession) {
        let initiator = TransportKeys::initiator([1u8; 32], [2u8; 32]);
        let responder_recv = TransportKeys {
            send: [2u8; 32],
            recv: [1u8; 32],
        };
        (
            TransportSession::new(10, 20, initiator),
            TransportSession::new(20, 10, responder_recv),
        )
    }

    #[test]
    fn transport_round_trips_and_rejects_tamper_and_replay() {
        let (mut sender, mut receiver) = session_pair();
        let sealed = sender.seal(b"ip packet").unwrap();
        assert_eq!(receiver.open(&sealed).unwrap(), b"ip packet");
        assert!(receiver.open(&sealed).is_none());
        let mut tampered = sealed.clone();
        tampered[17] ^= 1;
        assert!(receiver.open(&tampered).is_none());
        assert!(sender.open(&sealed).is_none());
    }

    #[test]
    fn empty_transport_is_valid_keepalive() {
        let (mut sender, mut receiver) = session_pair();
        let sealed = sender.seal(&[]).unwrap();
        assert_eq!(sealed.len(), 32);
        assert!(receiver.open(&sealed).unwrap().is_empty());
    }
}
