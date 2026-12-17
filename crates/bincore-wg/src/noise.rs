use std::time::{SystemTime, UNIX_EPOCH};

use blake2::{
    digest::{
        consts::U16, Digest, KeyInit as BlakeKeyInit, Mac,
    },
    Blake2s256, Blake2sMac,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use thiserror::Error;

use crate::key::{PrivateKey, PublicKey};
use crate::transport::TransportKeys;

pub const NOISE_CONSTRUCTION: &str =
    "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const WG_IDENTIFIER: &str = "WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const MAC1_LABEL: &[u8] = b"mac1----";
pub const COOKIE_LABEL: &[u8] = b"cookie--";

pub const INITIATION_TYPE: u32 = 1;
pub const RESPONSE_TYPE: u32 = 2;
pub const COOKIE_REPLY_TYPE: u32 = 3;
pub const TRANSPORT_TYPE: u32 = 4;

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const TIMESTAMP_LEN: usize = 12;
pub type Timestamp = [u8; TIMESTAMP_LEN];
pub type Cookie = [u8; 16];

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum NoiseError {
    #[error("invalid WireGuard message length or type")]
    InvalidMessage,
    #[error("WireGuard message authentication failed")]
    Authentication,
    #[error("invalid X25519 key or shared secret")]
    InvalidKey,
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut digest = Blake2s256::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

fn keyed128(key: &[u8], input: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as BlakeKeyInit>::new_from_slice(key)
        .expect("BLAKE2s key is at most 32 bytes");
    Mac::update(&mut mac, input);
    mac.finalize().into_bytes().into()
}

fn hmac(key: &[u8], input: &[u8]) -> [u8; 32] {
    let normalized = if key.len() > 64 {
        hash(&[key]).to_vec()
    } else {
        key.to_vec()
    };
    let mut inner = [0x36u8; 64];
    let mut outer = [0x5cu8; 64];
    for (index, byte) in normalized.iter().enumerate() {
        inner[index] ^= byte;
        outer[index] ^= byte;
    }
    let mut inner_hash = Blake2s256::new();
    inner_hash.update(inner);
    inner_hash.update(input);
    let inner_digest = inner_hash.finalize();
    let mut outer_hash = Blake2s256::new();
    outer_hash.update(outer);
    outer_hash.update(inner_digest);
    outer_hash.finalize().into()
}

fn kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    let prk = hmac(key, input);
    hmac(&prk, &[1])
}

fn kdf2(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac(key, input);
    let first = hmac(&prk, &[1]);
    let mut second_input = [0u8; 33];
    second_input[..32].copy_from_slice(&first);
    second_input[32] = 2;
    let second = hmac(&prk, &second_input);
    (first, second)
}

fn kdf3(
    key: &[u8],
    input: &[u8],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac(key, input);
    let first = hmac(&prk, &[1]);
    let mut second_input = [0u8; 33];
    second_input[..32].copy_from_slice(&first);
    second_input[32] = 2;
    let second = hmac(&prk, &second_input);
    let mut third_input = [0u8; 33];
    third_input[..32].copy_from_slice(&second);
    third_input[32] = 3;
    let third = hmac(&prk, &third_input);
    (first, second, third)
}

fn mix_hash(state: &mut [u8; 32], data: &[u8]) {
    *state = hash(&[state, data]);
}

fn mix_key(state: &mut [u8; 32], input: &[u8]) {
    *state = kdf1(state, input);
}

fn initial_state() -> ([u8; 32], [u8; 32]) {
    let chain = hash(&[NOISE_CONSTRUCTION.as_bytes()]);
    let mut transcript = chain;
    mix_hash(&mut transcript, WG_IDENTIFIER.as_bytes());
    (transcript, chain)
}

pub(crate) fn mac1_key(responder: &PublicKey) -> [u8; 32] {
    hash(&[MAC1_LABEL, responder.as_bytes()])
}

pub fn cookie_encryption_key(peer: &PublicKey) -> [u8; 32] {
    hash(&[COOKIE_LABEL, peer.as_bytes()])
}

pub fn cookie_for(secret: &[u8; 32], source: &[u8]) -> Cookie {
    keyed128(secret, source)
}

pub fn add_macs(
    message: &mut [u8],
    recipient: &PublicKey,
    cookie: Option<&Cookie>,
) -> Option<()> {
    if message.len() < 32 {
        return None;
    }
    let mac1_offset = message.len() - 32;
    let mac2_offset = message.len() - 16;
    let key = mac1_key(recipient);
    let mac1 = keyed128(&key, &message[..mac1_offset]);
    message[mac1_offset..mac2_offset].copy_from_slice(&mac1);
    if let Some(cookie) = cookie {
        let mac2 = keyed128(cookie, &message[..mac2_offset]);
        message[mac2_offset..].copy_from_slice(&mac2);
    } else {
        message[mac2_offset..].fill(0);
    }
    Some(())
}

pub fn verify_mac1(message: &[u8], owner: &PublicKey) -> bool {
    if message.len() < 32 {
        return false;
    }
    let mac1_offset = message.len() - 32;
    let mac2_offset = message.len() - 16;
    let expected = keyed128(
        &mac1_key(owner),
        &message[..mac1_offset],
    );
    constant_time_eq(&expected, &message[mac1_offset..mac2_offset])
}

pub fn verify_mac2(
    message: &[u8],
    source: &[u8],
    secret: &[u8; 32],
) -> bool {
    if message.len() < 32 {
        return false;
    }
    let mac2_offset = message.len() - 16;
    let cookie = cookie_for(secret, source);
    let expected = keyed128(&cookie, &message[..mac2_offset]);
    constant_time_eq(&expected, &message[mac2_offset..])
}

pub fn cookie_source(address: std::net::SocketAddr) -> Vec<u8> {
    let mut source = Vec::with_capacity(18);
    match address.ip() {
        std::net::IpAddr::V4(ip) => source.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(ip) => source.extend_from_slice(&ip.octets()),
    }
    source.extend_from_slice(&address.port().to_be_bytes());
    source
}

pub fn create_cookie_reply(
    owner: &PublicKey,
    receiver: u32,
    cookie: &Cookie,
    last_mac1: &[u8],
) -> Option<[u8; COOKIE_REPLY_LEN]> {
    if last_mac1.len() != 16 {
        return None;
    }
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let key = cookie_encryption_key(owner);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let sealed = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: cookie,
                aad: last_mac1,
            },
        )
        .ok()?;
    let mut reply = [0u8; COOKIE_REPLY_LEN];
    reply[..4].copy_from_slice(&COOKIE_REPLY_TYPE.to_le_bytes());
    reply[4..8].copy_from_slice(&receiver.to_le_bytes());
    reply[8..32].copy_from_slice(&nonce);
    reply[32..].copy_from_slice(&sealed);
    Some(reply)
}

pub fn consume_cookie_reply(
    peer: &PublicKey,
    local_index: u32,
    last_mac1: &[u8],
    message: &[u8],
) -> Option<Cookie> {
    if message.len() != COOKIE_REPLY_LEN
        || message[..4] != COOKIE_REPLY_TYPE.to_le_bytes()
        || u32::from_le_bytes(message[4..8].try_into().ok()?)
            != local_index
        || last_mac1.len() != 16
    {
        return None;
    }
    let key = cookie_encryption_key(peer);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&message[8..32]),
            Payload {
                msg: &message[32..],
                aad: last_mac1,
            },
        )
        .ok()?;
    plaintext.try_into().ok()
}

pub fn timestamp_now() -> Timestamp {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    timestamp_from_unix(duration.as_secs(), duration.subsec_nanos())
}

pub fn timestamp_from_unix(seconds: u64, nanos: u32) -> Timestamp {
    let mut timestamp = [0u8; TIMESTAMP_LEN];
    let tai = 0x4000_0000_0000_000au64.wrapping_add(seconds);
    timestamp[..8].copy_from_slice(&tai.to_be_bytes());
    timestamp[8..].copy_from_slice(&nanos.to_be_bytes());
    timestamp
}

pub fn timestamp_after(later: &Timestamp, earlier: &Timestamp) -> bool {
    later > earlier
}

fn seal_zero_nonce(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .ok()
}

fn open_zero_nonce(
    key: &[u8; 32],
    ciphertext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

pub struct InitiatorHandshake {
    transcript: [u8; 32],
    chain: [u8; 32],
    local_ephemeral: PrivateKey,
    remote_static: PublicKey,
    preshared: Option<[u8; 32]>,
    pub local_index: u32,
    pub message: Vec<u8>,
}

impl InitiatorHandshake {
    pub fn create(
        static_private: &PrivateKey,
        remote_static: &PublicKey,
        preshared: Option<&[u8; 32]>,
        local_index: u32,
        timestamp: Timestamp,
    ) -> Result<Self, NoiseError> {
        let (mut transcript, mut chain) = initial_state();
        mix_hash(&mut transcript, remote_static.as_bytes());
        let local_ephemeral = PrivateKey::generate();
        let local_public = local_ephemeral.public_key();
        mix_key(&mut chain, local_public.as_bytes());
        mix_hash(&mut transcript, local_public.as_bytes());
        let shared = local_ephemeral
            .diffie_hellman(remote_static)
            .ok_or(NoiseError::InvalidKey)?;
        let (key, next_chain) = {
            let (next_chain, key) = kdf2(&chain, &shared);
            (key, next_chain)
        };
        chain = next_chain;
        let static_public = static_private.public_key();
        let encrypted_static =
            seal_zero_nonce(&key, static_public.as_bytes(), &transcript)
                .ok_or(NoiseError::Authentication)?;
        mix_hash(&mut transcript, &encrypted_static);
        let precomputed = static_private
            .diffie_hellman(remote_static)
            .ok_or(NoiseError::InvalidKey)?;
        let (next_chain, key) = kdf2(&chain, &precomputed);
        chain = next_chain;
        let encrypted_timestamp =
            seal_zero_nonce(&key, &timestamp, &transcript)
                .ok_or(NoiseError::Authentication)?;
        mix_hash(&mut transcript, &encrypted_timestamp);
        let mut message = Vec::with_capacity(INITIATION_LEN);
        message.extend_from_slice(&INITIATION_TYPE.to_le_bytes());
        message.extend_from_slice(&local_index.to_le_bytes());
        message.extend_from_slice(local_public.as_bytes());
        message.extend_from_slice(&encrypted_static);
        message.extend_from_slice(&encrypted_timestamp);
        message.resize(INITIATION_LEN, 0);
        add_macs(&mut message, remote_static, None)
            .ok_or(NoiseError::InvalidMessage)?;
        Ok(Self {
            transcript,
            chain,
            local_ephemeral,
            remote_static: *remote_static,
            preshared: preshared.copied(),
            local_index,
            message,
        })
    }

    pub fn apply_cookie(&mut self, cookie: Option<&Cookie>) -> bool {
        add_macs(&mut self.message, &self.remote_static, cookie).is_some()
    }

    pub fn last_mac1(&self) -> &[u8] {
        &self.message[self.message.len() - 32..self.message.len() - 16]
    }

    pub fn consume_response(
        &mut self,
        static_private: &PrivateKey,
        message: &[u8],
    ) -> Result<TransportKeys, NoiseError> {
        if message.len() != RESPONSE_LEN
            || message[..4] != RESPONSE_TYPE.to_le_bytes()
            || u32::from_le_bytes(message[8..12].try_into().unwrap())
                != self.local_index
        {
            return Err(NoiseError::InvalidMessage);
        }
        let mut transcript = self.transcript;
        let mut chain = self.chain;
        let ephemeral: [u8; 32] =
            message[12..44].try_into().unwrap();
        let peer_ephemeral =
            PublicKey::from_bytes(ephemeral).ok_or(NoiseError::InvalidKey)?;
        mix_hash(&mut transcript, peer_ephemeral.as_bytes());
        mix_key(&mut chain, peer_ephemeral.as_bytes());
        let shared_ephemeral = self
            .local_ephemeral
            .diffie_hellman(&peer_ephemeral)
            .ok_or(NoiseError::InvalidKey)?;
        mix_key(&mut chain, &shared_ephemeral);
        let shared_static = static_private
            .diffie_hellman(&peer_ephemeral)
            .ok_or(NoiseError::InvalidKey)?;
        mix_key(&mut chain, &shared_static);
        let preshared = self.preshared.unwrap_or([0u8; 32]);
        let (next_chain, tau, key) = kdf3(&chain, &preshared);
        chain = next_chain;
        mix_hash(&mut transcript, &tau);
        open_zero_nonce(&key, &message[44..60], &transcript)
            .filter(|plaintext| plaintext.is_empty())
            .ok_or(NoiseError::Authentication)?;
        mix_hash(&mut transcript, &message[44..60]);
        let (send, recv) = kdf2(&chain, &[]);
        self.chain.fill(0);
        self.transcript.fill(0);
        Ok(TransportKeys::initiator(send, recv))
    }
}

pub struct ConsumedInitiation {
    pub peer_static: PublicKey,
    pub remote_index: u32,
    pub remote_ephemeral: PublicKey,
    pub timestamp: Timestamp,
    transcript: [u8; 32],
    chain: [u8; 32],
}

pub fn consume_initiation(
    static_private: &PrivateKey,
    message: &[u8],
) -> Result<ConsumedInitiation, NoiseError> {
    if message.len() != INITIATION_LEN
        || message[..4] != INITIATION_TYPE.to_le_bytes()
    {
        return Err(NoiseError::InvalidMessage);
    }
    let remote_index = u32::from_le_bytes(message[4..8].try_into().unwrap());
    if remote_index == 0 {
        return Err(NoiseError::InvalidMessage);
    }
    let ephemeral: [u8; 32] = message[8..40].try_into().unwrap();
    let remote_ephemeral =
        PublicKey::from_bytes(ephemeral).ok_or(NoiseError::InvalidKey)?;
    let static_public = static_private.public_key();
    let (mut transcript, mut chain) = initial_state();
    mix_hash(&mut transcript, static_public.as_bytes());
    mix_hash(&mut transcript, remote_ephemeral.as_bytes());
    mix_key(&mut chain, remote_ephemeral.as_bytes());
    let shared = static_private
        .diffie_hellman(&remote_ephemeral)
        .ok_or(NoiseError::InvalidKey)?;
    let (next_chain, key) = kdf2(&chain, &shared);
    chain = next_chain;
    let plaintext_static = open_zero_nonce(&key, &message[40..88], &transcript)
        .ok_or(NoiseError::Authentication)?;
    let static_bytes: [u8; 32] = plaintext_static
        .try_into()
        .map_err(|_| NoiseError::Authentication)?;
    let peer_static =
        PublicKey::from_bytes(static_bytes).ok_or(NoiseError::InvalidKey)?;
    mix_hash(&mut transcript, &message[40..88]);
    let shared_static = static_private
        .diffie_hellman(&peer_static)
        .ok_or(NoiseError::InvalidKey)?;
    let (next_chain, key) = kdf2(&chain, &shared_static);
    chain = next_chain;
    let plaintext_timestamp =
        open_zero_nonce(&key, &message[88..116], &transcript)
            .ok_or(NoiseError::Authentication)?;
    let timestamp: Timestamp = plaintext_timestamp
        .try_into()
        .map_err(|_| NoiseError::Authentication)?;
    mix_hash(&mut transcript, &message[88..116]);
    Ok(ConsumedInitiation {
        peer_static,
        remote_index,
        remote_ephemeral,
        timestamp,
        transcript,
        chain,
    })
}

pub fn create_response(
    static_private: &PrivateKey,
    peer_static: &PublicKey,
    preshared: Option<&[u8; 32]>,
    consumed: &ConsumedInitiation,
    local_index: u32,
) -> Result<(Vec<u8>, TransportKeys), NoiseError> {
    let mut transcript = consumed.transcript;
    let mut chain = consumed.chain;
    let local_ephemeral = PrivateKey::generate();
    let local_public = local_ephemeral.public_key();
    mix_hash(&mut transcript, local_public.as_bytes());
    mix_key(&mut chain, local_public.as_bytes());
    let shared_ephemeral = local_ephemeral
        .diffie_hellman(&consumed.remote_ephemeral)
        .ok_or(NoiseError::InvalidKey)?;
    mix_key(&mut chain, &shared_ephemeral);
    let shared_static = local_ephemeral
        .diffie_hellman(peer_static)
        .ok_or(NoiseError::InvalidKey)?;
    mix_key(&mut chain, &shared_static);
    let preshared = preshared.copied().unwrap_or([0u8; 32]);
    let (next_chain, tau, key) = kdf3(&chain, &preshared);
    chain = next_chain;
    mix_hash(&mut transcript, &tau);
    let encrypted_empty = seal_zero_nonce(&key, &[], &transcript)
        .ok_or(NoiseError::Authentication)?;
    if encrypted_empty.len() != 16 {
        return Err(NoiseError::Authentication);
    }
    mix_hash(&mut transcript, &encrypted_empty);
    let mut message = Vec::with_capacity(RESPONSE_LEN);
    message.extend_from_slice(&RESPONSE_TYPE.to_le_bytes());
    message.extend_from_slice(&local_index.to_le_bytes());
    message.extend_from_slice(&consumed.remote_index.to_le_bytes());
    message.extend_from_slice(local_public.as_bytes());
    message.extend_from_slice(&encrypted_empty);
    message.resize(RESPONSE_LEN, 0);
    let sender_public = public_from_static(static_private);
    add_macs(&mut message, &consumed.peer_static, None)
        .ok_or(NoiseError::InvalidMessage)?;
    debug_assert_eq!(sender_public, static_private.public_key());
    let (recv, send) = kdf2(&chain, &[]);
    chain.fill(0);
    transcript.fill(0);
    Ok((
        message,
        TransportKeys::responder(recv, send),
    ))
}

fn public_from_static(key: &PrivateKey) -> PublicKey {
    key.public_key()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid hex"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect()
    }

    fn encode_hex(value: &[u8]) -> String {
        value.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn kdf_matches_wireguard_go_vectors() {
        let vectors = [
            (
                "746573742d6b6579",
                "746573742d696e707574",
                "6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633",
                "df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a",
                "fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24",
            ),
            (
                "776972656775617264",
                "776972656775617264",
                "491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8",
                "1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f",
                "31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160",
            ),
            (
                "",
                "",
                "8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0",
                "58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e",
                "0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e",
            ),
        ];
        for (key, input, expected1, expected2, expected3) in vectors {
            let key = decode_hex(key);
            let input = decode_hex(input);
            assert_eq!(encode_hex(&kdf1(&key, &input)), expected1);
            let (first, second) = kdf2(&key, &input);
            assert_eq!(encode_hex(&first), expected1);
            assert_eq!(encode_hex(&second), expected2);
            let (first, second, third) = kdf3(&key, &input);
            assert_eq!(encode_hex(&first), expected1);
            assert_eq!(encode_hex(&second), expected2);
            assert_eq!(encode_hex(&third), expected3);
        }
    }

    #[test]
    fn handshake_and_transport_interoperate_between_roles() {
        let server_private = PrivateKey::from_bytes([3u8; 32]).unwrap();
        let client_private = PrivateKey::from_bytes([5u8; 32]).unwrap();
        let server_public = server_private.public_key();
        let client_public = client_private.public_key();
        let psk = [9u8; 32];
        let mut initiator = InitiatorHandshake::create(
            &client_private,
            &server_public,
            Some(&psk),
            44,
            timestamp_from_unix(1_700_000_000, 123),
        )
        .unwrap();
        assert!(verify_mac1(&initiator.message, &server_public));
        let consumed =
            consume_initiation(&server_private, &initiator.message).unwrap();
        assert_eq!(consumed.peer_static, client_public);
        assert_eq!(consumed.remote_index, 44);
        let (response, responder_keys) = create_response(
            &server_private,
            &client_public,
            Some(&psk),
            &consumed,
            77,
        )
        .unwrap();
        assert!(verify_mac1(&response, &client_public));
        let initiator_keys =
            initiator.consume_response(&client_private, &response).unwrap();
        let mut sender = crate::transport::TransportSession::new(
            44,
            77,
            initiator_keys,
        );
        let mut receiver = crate::transport::TransportSession::new(
            77,
            44,
            responder_keys,
        );
        let wire = sender.seal(b"packet").unwrap();
        assert_eq!(receiver.open(&wire).unwrap(), b"packet");
    }

    #[test]
    fn wrong_preshared_key_fails_response_authentication() {
        let server_private = PrivateKey::from_bytes([3u8; 32]).unwrap();
        let client_private = PrivateKey::from_bytes([5u8; 32]).unwrap();
        let server_public = server_private.public_key();
        let client_public = client_private.public_key();
        let mut initiator = InitiatorHandshake::create(
            &client_private,
            &server_public,
            Some(&[1u8; 32]),
            44,
            timestamp_from_unix(1_700_000_000, 0),
        )
        .unwrap();
        let consumed = consume_initiation(
            &server_private,
            &initiator.message,
        )
        .unwrap();
        let (response, _) = create_response(
            &server_private,
            &client_public,
            Some(&[2u8; 32]),
            &consumed,
            77,
        )
        .unwrap();
        assert!(matches!(
            initiator.consume_response(&client_private, &response),
            Err(NoiseError::Authentication)
        ));
    }

    #[test]
    fn cookie_reply_authenticates_last_mac1() {
        let server = PrivateKey::from_bytes([8u8; 32]).unwrap().public_key();
        let cookie = cookie_for(&[7u8; 32], b"endpoint");
        let mac1 = [4u8; 16];
        let reply =
            create_cookie_reply(&server, 55, &cookie, &mac1).unwrap();
        assert_eq!(
            consume_cookie_reply(&server, 55, &mac1, &reply),
            Some(cookie)
        );
        let mut wrong = mac1;
        wrong[0] ^= 1;
        assert!(consume_cookie_reply(&server, 55, &wrong, &reply).is_none());
    }
}
