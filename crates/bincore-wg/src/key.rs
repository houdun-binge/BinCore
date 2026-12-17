use std::fmt;

use base64::Engine;
use rand::RngCore;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    #[error("WireGuard key must encode exactly 32 bytes")]
    InvalidEncoding,
    #[error("WireGuard key is not valid Base64")]
    InvalidBase64,
}

pub fn decode_key_base64(value: &str) -> Result<[u8; KEY_LEN], KeyError> {
    let text = value.trim();
    if text.len() > 44 || text.is_empty() {
        return Err(KeyError::InvalidEncoding);
    }
    let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| KeyError::InvalidBase64)?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::InvalidEncoding)
}

fn encode_key(bytes: &[u8; KEY_LEN]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[derive(Clone)]
pub struct PrivateKey(Zeroizing<[u8; KEY_LEN]>);

impl PrivateKey {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        rand::rngs::OsRng.fill_bytes(bytes.as_mut());
        bytes[0] &= 248;
        bytes[31] = (bytes[31] & 127) | 64;
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Option<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            return None;
        }
        Some(Self(Zeroizing::new(bytes)))
    }

    pub fn decode(value: &str) -> Result<Self, KeyError> {
        let bytes = decode_key_base64(value)?;
        Self::from_bytes(bytes).ok_or(KeyError::InvalidEncoding)
    }

    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_key(&self.0))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn public_key(&self) -> PublicKey {
        let secret = StaticSecret::from(*self.0);
        PublicKey(X25519PublicKey::from(&secret).to_bytes())
    }

    pub(crate) fn diffie_hellman(
        &self,
        peer: &PublicKey,
    ) -> Option<[u8; KEY_LEN]> {
        let secret = StaticSecret::from(*self.0);
        let shared = secret
            .diffie_hellman(&X25519PublicKey::from(peer.0))
            .to_bytes();
        if shared.iter().all(|byte| *byte == 0) {
            None
        } else {
            Some(shared)
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PrivateKey([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey(pub(crate) [u8; KEY_LEN]);

impl PublicKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Option<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            return None;
        }
        Some(Self(bytes))
    }

    pub fn decode(value: &str) -> Result<Self, KeyError> {
        let bytes = decode_key_base64(value)?;
        Self::from_bytes(bytes).ok_or(KeyError::InvalidEncoding)
    }

    pub fn encode(&self) -> String {
        encode_key(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

#[derive(Clone)]
pub struct PresharedKey(Zeroizing<[u8; KEY_LEN]>);

impl PresharedKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Option<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            return None;
        }
        Some(Self(Zeroizing::new(bytes)))
    }

    pub fn decode(value: &str) -> Result<Option<Self>, KeyError> {
        let bytes = decode_key_base64(value)?;
        Ok(Self::from_bytes(bytes))
    }

    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_key(&self.0))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for PresharedKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PresharedKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_wireguard_base64_round_trips() {
        let key = PrivateKey::from_bytes([7u8; KEY_LEN]).unwrap();
        let encoded = key.encode();
        assert_eq!(encoded.len(), 44);
        assert!(encoded.ends_with('='));
        assert_eq!(
            PrivateKey::decode(&encoded).unwrap().public_key(),
            key.public_key()
        );
        assert_eq!(
            PrivateKey::decode(encoded.trim_end_matches('='))
                .unwrap()
                .public_key(),
            key.public_key()
        );
        assert!(PrivateKey::decode("not-a-key").is_err());
        assert!(PublicKey::decode(&encode_key(&[0u8; KEY_LEN])).is_err());
    }

    #[test]
    fn all_zero_preshared_key_means_no_preshared_key() {
        let encoded = encode_key(&[0u8; KEY_LEN]);
        assert!(PresharedKey::decode(&encoded).unwrap().is_none());
    }
}
