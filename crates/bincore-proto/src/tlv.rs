use crate::ProtoError;

pub const TLV_HEADER_LEN: usize = 4;
pub const TLV_CRITICAL_BIT: u16 = 0x8000;

/// 可扩展字段：`kind(2) | len(2) | value`，`kind` 最高位表示 critical。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlv {
    pub kind: u16,
    pub critical: bool,
    pub value: Vec<u8>,
}

impl Tlv {
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        if self.kind & TLV_CRITICAL_BIT != 0 {
            return Err(ProtoError::UnsupportedCriticalTlv(self.kind));
        }
        if self.value.len() > u16::MAX as usize {
            return Err(ProtoError::FrameTooLarge(self.value.len()));
        }
        let raw_kind = if self.critical {
            self.kind | TLV_CRITICAL_BIT
        } else {
            self.kind
        };
        out.extend_from_slice(&raw_kind.to_be_bytes());
        out.extend_from_slice(&(self.value.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.value);
        Ok(())
    }

    /// 解码全部 TLV；未知关键 TLV 通过 `is_known` 判断后拒绝，未知非关键 TLV 丢弃。
    pub fn decode_all(
        bytes: &[u8],
        is_known: impl Fn(u16) -> bool,
    ) -> Result<Vec<Tlv>, ProtoError> {
        let mut out = Vec::with_capacity(if bytes.is_empty() {
            0
        } else {
            (bytes.len() / 16).clamp(1, 16)
        });
        let mut pos = 0;
        while pos < bytes.len() {
            if bytes.len() - pos < TLV_HEADER_LEN {
                return Err(ProtoError::TlvTruncated);
            }
            let raw_kind = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
            let kind = raw_kind & !TLV_CRITICAL_BIT;
            let critical = raw_kind & TLV_CRITICAL_BIT != 0;
            let len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
            pos += TLV_HEADER_LEN;
            if bytes.len() - pos < len {
                return Err(ProtoError::TlvTruncated);
            }
            if !is_known(kind) {
                if critical {
                    return Err(ProtoError::UnsupportedCriticalTlv(kind));
                }
                pos += len;
                continue;
            }
            let value = bytes[pos..pos + len].to_vec();
            pos += len;
            out.push(Tlv {
                kind,
                critical,
                value,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_roundtrip_and_extensions() {
        let mut buf = Vec::new();
        Tlv {
            kind: 1,
            critical: false,
            value: vec![0xaa, 0xbb],
        }
        .encode_into(&mut buf)
        .unwrap();
        Tlv {
            kind: 99,
            critical: false,
            value: vec![1],
        }
        .encode_into(&mut buf)
        .unwrap();
        let decoded = Tlv::decode_all(&buf, |kind| kind == 1).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].value, vec![0xaa, 0xbb]);
    }

    #[test]
    fn unknown_critical_tlv_is_rejected() {
        let mut buf = Vec::new();
        Tlv {
            kind: 7,
            critical: true,
            value: vec![1, 2, 3],
        }
        .encode_into(&mut buf)
        .unwrap();
        assert!(matches!(
            Tlv::decode_all(&buf, |_| false),
            Err(ProtoError::UnsupportedCriticalTlv(7))
        ));
    }
}
