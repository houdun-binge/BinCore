use bincore_proto::NodeId;
use ed25519_dalek::{Signer, SigningKey};
use crate::{verify_signature, CryptoError};

const MAGIC: &[u8; 4] = b"BCRV";
const FORMAT_VERSION_V1: u8 = 1;
const FORMAT_VERSION: u8 = 2;
const BODY_HEADER_LEN_V1: usize = 4 + 1 + 1 + 2 + 16 + 8 + 8 + 2;
const BODY_HEADER_LEN: usize = BODY_HEADER_LEN_V1 + 8;
const ENVELOPE_OVERHEAD: usize = 32 + 64;

/// 单份撤销名单的条目上限；与帧上限一起把名单控制在约 32 KiB。
pub const MAX_REVOKED_NODES: usize = 2_048;

/// 节点固定信任的一份管理员公钥及其不可回退的密钥代次。
///
/// 旧代次密钥不能覆盖已经应用的更高代次名单。轮换时先把新代次公钥加入
/// 各节点配置，再启用新钥匙签发名单，最后删除旧代次公钥。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationAuthorityKey {
    pub epoch: u64,
    pub public_key: [u8; 32],
}

/// 独立于节点和共享网络密钥的离线撤销签名钥匙。
///
/// 私钥不应放在运行节点的机器上。节点只固定 `public_key`，无法自行签发撤销。
pub struct RevocationAuthority {
    signing: SigningKey,
}

impl RevocationAuthority {
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Self { signing }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn trust(&self, epoch: u64) -> RevocationAuthorityKey {
        RevocationAuthorityKey {
            epoch,
            public_key: self.public_key(),
        }
    }

    pub fn sign(
        &self,
        network_id: [u8; 16],
        authority_epoch: u64,
        sequence: u64,
        issued_at: u64,
        mut revoked: Vec<NodeId>,
    ) -> Result<SignedRevocationList, CryptoError> {
        if authority_epoch == 0 {
            return Err(invalid("authority epoch must be greater than zero"));
        }
        if sequence == 0 {
            return Err(invalid("sequence must be greater than zero"));
        }
        if revoked.len() > MAX_REVOKED_NODES {
            return Err(invalid("too many revoked nodes"));
        }
        revoked.sort();
        revoked.dedup();
        let body = encode_body(
            network_id,
            authority_epoch,
            sequence,
            issued_at,
            &revoked,
        )?;
        let signature = self.signing.sign(&body).to_bytes();
        let mut envelope = Vec::with_capacity(body.len() + ENVELOPE_OVERHEAD);
        envelope.extend_from_slice(&body);
        envelope.extend_from_slice(&self.public_key());
        envelope.extend_from_slice(&signature);
        Ok(SignedRevocationList(envelope))
    }
}

/// 尚未验签的传输表示。只有 `verify` 的结果可被节点当作信任状态。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRevocationList(Vec<u8>);

impl SignedRevocationList {
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        parse_envelope(bytes.to_vec()).map(Self)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn decode_hex(text: &str) -> Result<Self, CryptoError> {
        let text = text.trim();
        let max_text = (BODY_HEADER_LEN
            + MAX_REVOKED_NODES * 16
            + ENVELOPE_OVERHEAD)
            * 2;
        if text.is_empty() || text.len() > max_text || text.len() % 2 != 0 {
            return Err(invalid("invalid hexadecimal length"));
        }
        let mut bytes = Vec::with_capacity(text.len() / 2);
        for pair in text.as_bytes().chunks_exact(2) {
            let high = decode_hex(pair[0])
                .ok_or_else(|| invalid("non-hexadecimal character"))?;
            let low = decode_hex(pair[1])
                .ok_or_else(|| invalid("non-hexadecimal character"))?;
            bytes.push((high << 4) | low);
        }
        Self::decode(&bytes)
    }

    pub fn encode_hex(&self) -> String {
        let mut text = String::with_capacity(self.0.len() * 2);
        for byte in &self.0 {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    pub fn verify(
        &self,
        expected_authority: &RevocationAuthorityKey,
        expected_network: &[u8; 16],
    ) -> Result<VerifiedRevocationList, CryptoError> {
        self.verify_trusted(std::slice::from_ref(expected_authority), expected_network)
    }

    /// 在节点的固定信任集合中查找与名单代次和公钥都匹配的管理员钥匙。
    pub fn verify_trusted(
        &self,
        expected_authorities: &[RevocationAuthorityKey],
        expected_network: &[u8; 16],
    ) -> Result<VerifiedRevocationList, CryptoError> {
        let verified = self.verify_any_network_trusted(expected_authorities)?;
        if &verified.network_id != expected_network {
            return Err(invalid("revocation list belongs to another network"));
        }
        Ok(verified)
    }

    /// 验证名单签名与本地固定管理员公钥，但不预设名单所属网络。
    ///
    /// 调用方必须把返回状态按 `network_id` 隔离，不能把名单应用到其它网络。
    pub fn verify_any_network_trusted(
        &self,
        expected_authorities: &[RevocationAuthorityKey],
    ) -> Result<VerifiedRevocationList, CryptoError> {
        let body_len = self.0.len().checked_sub(ENVELOPE_OVERHEAD)
            .ok_or_else(|| invalid("truncated envelope"))?;
        let body = &self.0[..body_len];
        let authority = &self.0[body_len..body_len + 32];
        let signature = &self.0[body_len + 32..];
        let parsed = ParsedBody::decode(body)?;
        let Some(expected) = expected_authorities.iter().find(|expected| {
            expected.epoch == parsed.authority_epoch
                && expected.public_key.as_slice() == authority
        }) else {
            return Err(CryptoError::InvalidSignature);
        };
        let signature: [u8; 64] = signature
            .try_into()
            .map_err(|_| invalid("invalid signature length"))?;
        verify_signature(&expected.public_key, body, &signature)?;
        Ok(VerifiedRevocationList {
            signed: self.clone(),
            network_id: parsed.network_id,
            authority_epoch: parsed.authority_epoch,
            sequence: parsed.sequence,
            issued_at: parsed.issued_at,
            revoked: parsed.revoked,
        })
    }
}

/// 已使用固定管理员公钥与当前网络 ID 验证的撤销名单。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRevocationList {
    signed: SignedRevocationList,
    network_id: [u8; 16],
    authority_epoch: u64,
    sequence: u64,
    issued_at: u64,
    revoked: Vec<NodeId>,
}

impl VerifiedRevocationList {
    pub fn network_id(&self) -> [u8; 16] {
        self.network_id
    }

    pub fn authority_epoch(&self) -> u64 {
        self.authority_epoch
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub fn revoked(&self) -> &[NodeId] {
        &self.revoked
    }

    pub fn is_revoked(&self, node_id: NodeId) -> bool {
        self.revoked.binary_search(&node_id).is_ok()
    }

    pub fn signed(&self) -> &SignedRevocationList {
        &self.signed
    }

    pub fn supersedes(&self, current: &Self) -> bool {
        (self.authority_epoch, self.sequence) > (current.authority_epoch, current.sequence)
    }
}

struct ParsedBody {
    network_id: [u8; 16],
    authority_epoch: u64,
    sequence: u64,
    issued_at: u64,
    revoked: Vec<NodeId>,
}

impl ParsedBody {
    fn decode(body: &[u8]) -> Result<Self, CryptoError> {
        if body.len() < BODY_HEADER_LEN_V1
            || &body[..4] != MAGIC
            || body[5] != 0
            || body[6..8] != [0, 0]
        {
            return Err(invalid("unsupported header"));
        }
        let (header_len, authority_epoch, sequence_offset, issued_offset) = match body[4] {
            FORMAT_VERSION_V1 => (BODY_HEADER_LEN_V1, 1, 24, 32),
            FORMAT_VERSION => {
                if body.len() < BODY_HEADER_LEN {
                    return Err(invalid("truncated body header"));
                }
                let epoch = u64::from_be_bytes(
                    body[24..32].try_into().map_err(|_| invalid("truncated epoch"))?,
                );
                if epoch == 0 {
                    return Err(invalid("authority epoch must be greater than zero"));
                }
                (BODY_HEADER_LEN, epoch, 32, 40)
            }
            _ => return Err(invalid("unsupported format version")),
        };
        let mut network_id = [0u8; 16];
        network_id.copy_from_slice(&body[8..24]);
        let sequence = u64::from_be_bytes(
            body[sequence_offset..sequence_offset + 8]
                .try_into()
                .expect("fixed body slice"),
        );
        let issued_at = u64::from_be_bytes(
            body[issued_offset..issued_offset + 8]
                .try_into()
                .expect("fixed body slice"),
        );
        let count_offset = header_len - 2;
        let count = u16::from_be_bytes([
            body[count_offset],
            body[count_offset + 1],
        ]) as usize;
        let expected = header_len
            .checked_add(count.checked_mul(16).ok_or_else(|| invalid("size overflow"))?)
            .ok_or_else(|| invalid("size overflow"))?;
        if count > MAX_REVOKED_NODES
            || sequence == 0
            || body.len() != expected
        {
            return Err(invalid("invalid count, sequence or length"));
        }
        let mut revoked = Vec::with_capacity(count);
        for chunk in body[header_len..].chunks_exact(16) {
            let id = NodeId(chunk.try_into().expect("exact node ID chunk"));
            if revoked.last().is_some_and(|previous| *previous >= id) {
                return Err(invalid("revoked nodes must be sorted and unique"));
            }
            revoked.push(id);
        }
        Ok(Self {
            network_id,
            authority_epoch,
            sequence,
            issued_at,
            revoked,
        })
    }
}

fn encode_body(
    network_id: [u8; 16],
    authority_epoch: u64,
    sequence: u64,
    issued_at: u64,
    revoked: &[NodeId],
) -> Result<Vec<u8>, CryptoError> {
    let count = u16::try_from(revoked.len())
        .map_err(|_| invalid("too many revoked nodes"))?;
    let mut body = Vec::with_capacity(BODY_HEADER_LEN + revoked.len() * 16);
    body.extend_from_slice(MAGIC);
    body.push(FORMAT_VERSION);
    body.push(0);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&network_id);
    body.extend_from_slice(&authority_epoch.to_be_bytes());
    body.extend_from_slice(&sequence.to_be_bytes());
    body.extend_from_slice(&issued_at.to_be_bytes());
    body.extend_from_slice(&count.to_be_bytes());
    for node_id in revoked {
        body.extend_from_slice(node_id.as_bytes());
    }
    Ok(body)
}

fn parse_envelope(bytes: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let body_len = bytes.len().checked_sub(ENVELOPE_OVERHEAD)
        .ok_or_else(|| invalid("truncated envelope"))?;
    ParsedBody::decode(&bytes[..body_len])?;
    Ok(bytes)
}

fn invalid(message: &str) -> CryptoError {
    CryptoError::InvalidRevocationList(message.to_string())
}

fn decode_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority(seed: u8) -> RevocationAuthority {
        RevocationAuthority::from_seed([seed; 32])
    }

    #[test]
    fn signed_list_roundtrips_and_canonicalizes_nodes() {
        let signer = authority(1);
        let list = signer
            .sign(
                [7; 16],
                1,
                3,
                1_700_000_000,
                vec![NodeId([9; 16]), NodeId([2; 16]), NodeId([9; 16])],
            )
            .unwrap();
        let wire = list.encode_hex();
        let decoded = SignedRevocationList::decode_hex(&wire).unwrap();
        let verified = decoded
            .verify(&signer.trust(1), &[7; 16])
            .unwrap();
        assert_eq!(verified.authority_epoch(), 1);
        assert_eq!(verified.sequence(), 3);
        assert_eq!(verified.issued_at(), 1_700_000_000);
        assert_eq!(verified.revoked(), &[NodeId([2; 16]), NodeId([9; 16])]);
        assert!(verified.is_revoked(NodeId([9; 16])));
        assert_eq!(
            SignedRevocationList::decode(list.as_bytes()).unwrap(),
            list
        );
    }

    #[test]
    fn rejects_wrong_authority_network_and_tampering() {
        let signer = authority(2);
        let list = signer
            .sign([8; 16], 1, 1, 42, vec![NodeId([3; 16])])
            .unwrap();
        assert!(list.verify(&authority(3).trust(1), &[8; 16]).is_err());
        assert!(list.verify(&signer.trust(2), &[8; 16]).is_err());
        assert!(list.verify(&signer.trust(1), &[9; 16]).is_err());
        let mut bytes = list.0;
        bytes[24] ^= 1;
        assert!(SignedRevocationList(bytes)
            .verify(&signer.trust(1), &[8; 16])
            .is_err());
    }

    #[test]
    fn trusted_authority_verification_exposes_the_signed_network() {
        let signer = authority(20);
        let list = signer
            .sign([0x31; 16], 1, 2, 43, vec![NodeId([4; 16])])
            .unwrap();
        let verified = list
            .verify_any_network_trusted(&[signer.trust(1)])
            .unwrap();
        assert_eq!(verified.network_id(), [0x31; 16]);
        assert_eq!(verified.sequence(), 2);
        assert!(list
            .verify_any_network_trusted(&[authority(21).trust(1)])
            .is_err());
        assert!(list
            .verify_any_network_trusted(&[signer.trust(2)])
            .is_err());
        assert!(list
            .verify_trusted(&[signer.trust(1)], &[0x32; 16])
            .is_err());
    }

    #[test]
    fn rejects_malformed_and_ambiguous_encodings() {
        let signer = authority(4);
        assert!(SignedRevocationList::decode_hex("zz").is_err());
        let empty = signer.sign([1; 16], 1, 1, 1, Vec::new()).unwrap();
        let verified = empty.verify(&signer.trust(1), &[1; 16]).unwrap();
        assert!(verified.revoked().is_empty());
        let duplicate = signer
            .sign([1; 16], 1, 1, 1, vec![NodeId([1; 16])])
            .unwrap();
        let mut bytes = duplicate.0.clone();
        let body = encode_body(
            [1; 16],
            1,
            1,
            1,
            &[NodeId([1; 16]), NodeId([1; 16])],
        )
        .unwrap();
        let signature = signer.signing.sign(&body).to_bytes();
        bytes.truncate(bytes.len() - 96);
        bytes.extend_from_slice(&body[BODY_HEADER_LEN..]);
        bytes.extend_from_slice(&signer.public_key());
        bytes.extend_from_slice(&signature);
        assert!(SignedRevocationList::decode_hex(&hex(&bytes)).is_err());
    }

    #[test]
    fn maximum_list_fits_one_encrypted_frame_payload() {
        let signer = authority(5);
        let revoked: Vec<_> = (0..MAX_REVOKED_NODES as u128)
            .map(|index| NodeId(index.to_be_bytes()))
            .collect();
        let list = signer
            .sign([6; 16], 1, 1, 1, revoked)
            .unwrap();
        assert_eq!(list.as_bytes().len(), 32_914);
        assert!(list.as_bytes().len() <= u16::MAX as usize);
        let verified = SignedRevocationList::decode(list.as_bytes())
            .unwrap()
            .verify(&signer.trust(1), &[6; 16])
            .unwrap();
        assert_eq!(verified.revoked().len(), MAX_REVOKED_NODES);
    }

    #[test]
    fn newer_authority_epoch_cannot_be_rolled_back_by_old_key() {
        let old = authority(7);
        let new = authority(8);
        let old_list = old
            .sign([4; 16], 1, 9, 1, vec![NodeId([1; 16])])
            .unwrap()
            .verify(&old.trust(1), &[4; 16])
            .unwrap();
        let new_list = new
            .sign([4; 16], 2, 1, 2, vec![NodeId([2; 16])])
            .unwrap()
            .verify(&new.trust(2), &[4; 16])
            .unwrap();
        assert!(new_list.supersedes(&old_list));
        assert!(!old_list.supersedes(&new_list));

        let old_after_rotation = old
            .sign([4; 16], 1, u64::MAX, 3, Vec::new())
            .unwrap();
        let trusted = [old.trust(1), new.trust(2)];
        let verified = old_after_rotation
            .verify_trusted(&trusted, &[4; 16])
            .unwrap();
        assert!(!verified.supersedes(&new_list));

        let new_under_wrong_epoch = new
            .sign([4; 16], 2, 2, 4, Vec::new())
            .unwrap();
        assert!(new_under_wrong_epoch
            .verify_trusted(&[old.trust(1), new.trust(3)], &[4; 16])
            .is_err());
    }

    #[test]
    fn legacy_v1_list_remains_verifiable_as_epoch_one() {
        let signer = authority(9);
        let body = encode_legacy_v1_body(
            [5; 16],
            7,
            8,
            &[NodeId([3; 16])],
        );
        let signature = signer.signing.sign(&body).to_bytes();
        let mut envelope = body;
        envelope.extend_from_slice(&signer.public_key());
        envelope.extend_from_slice(&signature);
        let verified = SignedRevocationList::decode(&envelope)
            .unwrap()
            .verify(&signer.trust(1), &[5; 16])
            .unwrap();
        assert_eq!(verified.authority_epoch(), 1);
        assert_eq!(verified.sequence(), 7);
        assert_eq!(verified.revoked(), &[NodeId([3; 16])]);
    }

    fn encode_legacy_v1_body(
        network_id: [u8; 16],
        sequence: u64,
        issued_at: u64,
        revoked: &[NodeId],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(MAGIC);
        body.push(FORMAT_VERSION_V1);
        body.push(0);
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&network_id);
        body.extend_from_slice(&sequence.to_be_bytes());
        body.extend_from_slice(&issued_at.to_be_bytes());
        body.extend_from_slice(&(revoked.len() as u16).to_be_bytes());
        for node_id in revoked {
            body.extend_from_slice(node_id.as_bytes());
        }
        body
    }

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}
