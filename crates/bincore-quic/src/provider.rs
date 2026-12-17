use std::sync::{Arc, OnceLock};

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::ChaCha20Poly1305;
use rustls::crypto::cipher::{AeadKey, Iv, Nonce};
use rustls::crypto::CryptoProvider;
use rustls::quic::{
    Algorithm, HeaderProtectionKey, PacketKey, Tag as QuicTag,
};
use rustls::{
    CipherSuite, CipherSuiteCommon, Error as RustlsError,
    SupportedCipherSuite, Tls13CipherSuite,
};

use cipher::BlockCipherEncrypt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SuiteKind {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl SuiteKind {
    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn confidentiality_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 23,
            Self::ChaCha20Poly1305Sha256 => u64::MAX,
        }
    }

    fn integrity_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 52,
            Self::ChaCha20Poly1305Sha256 => 1 << 36,
        }
    }
}

enum PacketCipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha20(ChaCha20Poly1305),
}

struct QuicPacketKey {
    cipher: PacketCipher,
    iv: Iv,
    kind: SuiteKind,
}

impl QuicPacketKey {
    fn new(kind: SuiteKind, key: &[u8], iv: Iv) -> Self {
        let cipher = match kind {
            SuiteKind::Aes128GcmSha256 => PacketCipher::Aes128(
                Aes128Gcm::new_from_slice(key).expect("valid AES-128 key"),
            ),
            SuiteKind::Aes256GcmSha384 => PacketCipher::Aes256(
                Aes256Gcm::new_from_slice(key).expect("valid AES-256 key"),
            ),
            SuiteKind::ChaCha20Poly1305Sha256 => PacketCipher::ChaCha20(
                ChaCha20Poly1305::new_from_slice(key)
                    .expect("valid ChaCha20-Poly1305 key"),
            ),
        };
        Self { cipher, iv, kind }
    }
}

impl PacketKey for QuicPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<QuicTag, RustlsError> {
        let nonce_bytes = Nonce::new(&self.iv, packet_number).0;
        let tag = match &self.cipher {
            PacketCipher::Aes128(cipher) => {
                let nonce = aes_gcm::aead::Nonce::<Aes128Gcm>::from(nonce_bytes);
                cipher
                    .encrypt_inout_detached(&nonce, header, payload.into())
                    .map_err(|_| RustlsError::EncryptError)?
            }
            PacketCipher::Aes256(cipher) => {
                let nonce = aes_gcm::aead::Nonce::<Aes256Gcm>::from(nonce_bytes);
                cipher
                    .encrypt_inout_detached(&nonce, header, payload.into())
                    .map_err(|_| RustlsError::EncryptError)?
            }
            PacketCipher::ChaCha20(cipher) => {
                let nonce =
                    chacha20poly1305::aead::Nonce::<ChaCha20Poly1305>::from(
                        nonce_bytes,
                    );
                cipher
                    .encrypt_inout_detached(&nonce, header, payload.into())
                    .map_err(|_| RustlsError::EncryptError)?
            }
        };
        Ok(QuicTag::from(tag.as_ref()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        let plain_len = payload
            .len()
            .checked_sub(16)
            .ok_or(RustlsError::DecryptError)?;
        let (ciphertext, tag_bytes) = payload.split_at_mut(plain_len);
        let nonce_bytes = Nonce::new(&self.iv, packet_number).0;
        match &self.cipher {
            PacketCipher::Aes128(cipher) => {
                let nonce = aes_gcm::aead::Nonce::<Aes128Gcm>::from(nonce_bytes);
                let tag = aes_gcm::aead::Tag::<Aes128Gcm>::try_from(
                    &*tag_bytes,
                )
                .map_err(|_| RustlsError::DecryptError)?;
                cipher
                    .decrypt_inout_detached(
                        &nonce,
                        header,
                        ciphertext.into(),
                        &tag,
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
            PacketCipher::Aes256(cipher) => {
                let nonce = aes_gcm::aead::Nonce::<Aes256Gcm>::from(nonce_bytes);
                let tag = aes_gcm::aead::Tag::<Aes256Gcm>::try_from(
                    &*tag_bytes,
                )
                .map_err(|_| RustlsError::DecryptError)?;
                cipher
                    .decrypt_inout_detached(
                        &nonce,
                        header,
                        ciphertext.into(),
                        &tag,
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
            PacketCipher::ChaCha20(cipher) => {
                let nonce =
                    chacha20poly1305::aead::Nonce::<ChaCha20Poly1305>::from(
                        nonce_bytes,
                    );
                let tag =
                    chacha20poly1305::aead::Tag::<ChaCha20Poly1305>::try_from(
                        &*tag_bytes,
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
                cipher
                    .decrypt_inout_detached(
                        &nonce,
                        header,
                        ciphertext.into(),
                        &tag,
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
        }
        Ok(&payload[..plain_len])
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        self.kind.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.kind.integrity_limit()
    }
}

enum HeaderCipher {
    Aes128(aes_gcm::aes::Aes128),
    Aes256(aes_gcm::aes::Aes256),
    ChaCha20([u8; 32]),
}

struct QuicHeaderKey {
    cipher: HeaderCipher,
}

impl QuicHeaderKey {
    fn new(kind: SuiteKind, key: &[u8]) -> Self {
        let cipher = match kind {
            SuiteKind::Aes128GcmSha256 => HeaderCipher::Aes128(
                aes_gcm::aes::Aes128::new_from_slice(key)
                    .expect("valid AES-128 header key"),
            ),
            SuiteKind::Aes256GcmSha384 => HeaderCipher::Aes256(
                aes_gcm::aes::Aes256::new_from_slice(key)
                    .expect("valid AES-256 header key"),
            ),
            SuiteKind::ChaCha20Poly1305Sha256 => {
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(key);
                HeaderCipher::ChaCha20(bytes)
            }
        };
        Self { cipher }
    }

    fn mask(&self, sample: &[u8]) -> Result<[u8; 5], RustlsError> {
        let sample: &[u8; 16] = sample
            .get(..16)
            .and_then(|value| value.try_into().ok())
            .ok_or(RustlsError::EncryptError)?;
        let mut mask = [0u8; 5];
        match &self.cipher {
            HeaderCipher::Aes128(cipher) => {
                let mut block = aes_gcm::aes::Block::from(*sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            HeaderCipher::Aes256(cipher) => {
                let mut block = aes_gcm::aes::Block::from(*sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            HeaderCipher::ChaCha20(key) => {
                let counter = u32::from_le_bytes(sample[..4].try_into().unwrap());
                let nonce_bytes: [u8; 12] =
                    sample[4..16].try_into().expect("12-byte nonce");
                let nonce = chacha20::Nonce::from(nonce_bytes);
                let mut stream =
                    chacha20::ChaCha20::new(key.into(), &nonce);
                stream.seek(u64::from(counter) * 64);
                stream.apply_keystream(&mut mask);
            }
        }
        Ok(mask)
    }
}

impl HeaderProtectionKey for QuicHeaderKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        apply_header_mask(self.mask(sample)?, first, packet_number)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        apply_header_mask(self.mask(sample)?, first, packet_number)
    }

    fn sample_len(&self) -> usize {
        16
    }
}

fn apply_header_mask(
    mask: [u8; 5],
    first: &mut u8,
    packet_number: &mut [u8],
) -> Result<(), RustlsError> {
    if packet_number.len() > 4 {
        return Err(RustlsError::EncryptError);
    }
    *first ^= mask[0] & 0x0f;
    for (index, byte) in packet_number.iter_mut().enumerate() {
        *byte ^= mask[index + 1];
    }
    Ok(())
}

struct Aes128Algorithm;
struct Aes256Algorithm;
struct ChaCha20Algorithm;

static AES_128_GCM: Aes128Algorithm = Aes128Algorithm;
static AES_256_GCM: Aes256Algorithm = Aes256Algorithm;
static CHACHA20_POLY1305: ChaCha20Algorithm = ChaCha20Algorithm;

macro_rules! impl_algorithm {
    ($type:ty, $kind:expr) => {
        impl Algorithm for $type {
            fn packet_key(
                &self,
                key: AeadKey,
                iv: Iv,
            ) -> Box<dyn PacketKey> {
                Box::new(QuicPacketKey::new($kind, key.as_ref(), iv))
            }

            fn header_protection_key(
                &self,
                key: AeadKey,
            ) -> Box<dyn HeaderProtectionKey> {
                Box::new(QuicHeaderKey::new($kind, key.as_ref()))
            }

            fn aead_key_len(&self) -> usize {
                $kind.key_len()
            }
        }
    };
}

impl_algorithm!(Aes128Algorithm, SuiteKind::Aes128GcmSha256);
impl_algorithm!(Aes256Algorithm, SuiteKind::Aes256GcmSha384);
impl_algorithm!(ChaCha20Algorithm, SuiteKind::ChaCha20Poly1305Sha256);

fn quic_algorithm(kind: SuiteKind) -> &'static dyn Algorithm {
    match kind {
        SuiteKind::Aes128GcmSha256 => &AES_128_GCM,
        SuiteKind::Aes256GcmSha384 => &AES_256_GCM,
        SuiteKind::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
    }
}

pub(crate) fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let base = rustls_pure::provider();
            let mut cipher_suites = Vec::with_capacity(
                base.cipher_suites.len(),
            );
            for supported in base.cipher_suites {
                let SupportedCipherSuite::Tls13(base_suite) = supported;
                let kind = match base_suite.common.suite {
                    CipherSuite::TLS13_AES_128_GCM_SHA256 => {
                        SuiteKind::Aes128GcmSha256
                    }
                    CipherSuite::TLS13_AES_256_GCM_SHA384 => {
                        SuiteKind::Aes256GcmSha384
                    }
                    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
                        SuiteKind::ChaCha20Poly1305Sha256
                    }
                    other => panic!(
                        "unsupported rustls-pure cipher suite: {other:?}"
                    ),
                };
                let suite: &'static Tls13CipherSuite =
                    Box::leak(Box::new(Tls13CipherSuite {
                        common: CipherSuiteCommon {
                            suite: base_suite.common.suite,
                            hash_provider: base_suite.common.hash_provider,
                            confidentiality_limit: base_suite
                                .common
                                .confidentiality_limit,
                        },
                        hkdf_provider: base_suite.hkdf_provider,
                        aead_alg: base_suite.aead_alg,
                        quic: Some(quic_algorithm(kind)),
                    }));
                cipher_suites.push(SupportedCipherSuite::Tls13(suite));
            }
            Arc::new(CryptoProvider {
                cipher_suites,
                kx_groups: base.kx_groups,
                signature_verification_algorithms: base
                    .signature_verification_algorithms,
                secure_random: base.secure_random,
                key_provider: base.key_provider,
            })
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::quic::Version;

    #[test]
    fn quic_suites_derive_packet_and_header_keys() {
        let provider = provider();
        let suite = provider
            .cipher_suites
            .iter()
            .find_map(|supported| {
                let SupportedCipherSuite::Tls13(suite) = supported;
                (suite.common.suite
                    == CipherSuite::TLS13_AES_128_GCM_SHA256)
                    .then(|| suite.quic_suite())
                    .flatten()
            })
            .expect("QUIC AES-128 suite");
        let keys = suite.keys(&[1, 2, 3, 4], rustls::Side::Client, Version::V1);
        let server_keys =
            suite.keys(&[1, 2, 3, 4], rustls::Side::Server, Version::V1);
        assert_eq!(keys.local.packet.tag_len(), 16);
        assert_eq!(keys.local.header.sample_len(), 16);

        let mut payload = b"bincore quic packet".to_vec();
        let header = b"quic header";
        let tag = keys
            .local
            .packet
            .encrypt_in_place(7, header, &mut payload)
            .unwrap();
        payload.extend_from_slice(tag.as_ref());
        let plain = server_keys
            .remote
            .packet
            .decrypt_in_place(7, header, &mut payload)
            .unwrap();
        assert_eq!(plain, b"bincore quic packet");

        let mut sample = [0u8; 16];
        sample.copy_from_slice(&payload[..16]);
        let mut first = 0x40u8;
        let mut packet_number = [0u8, 1, 2, 3];
        let original = (first, packet_number);
        keys.local
            .header
            .encrypt_in_place(&sample, &mut first, &mut packet_number)
            .unwrap();
        assert_ne!((first, packet_number), original);
        server_keys
            .remote
            .header
            .decrypt_in_place(&sample, &mut first, &mut packet_number)
            .unwrap();
        assert_eq!((first, packet_number), original);
    }
}
