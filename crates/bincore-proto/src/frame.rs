use crate::ProtoError;

pub const FRAME_HEADER_LEN: usize = 4;
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;
/// 接收方不认识该消息类型时，若置位必须拒绝而非忽略。
pub const FLAG_CRITICAL: u8 = 0x01;

/// 会话建立后的明文帧。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub msg_type: u8,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(msg_type: u8, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            msg_type,
            flags: 0,
            payload: payload.into(),
        }
    }

    pub fn with_flags(mut self, flags: u8) -> Self {
        self.flags = flags;
        self
    }

    pub fn is_critical(&self) -> bool {
        self.flags & FLAG_CRITICAL != 0
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(ProtoError::FrameTooLarge(self.payload.len()));
        }
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        out.push(self.msg_type);
        out.push(self.flags);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(ProtoError::FrameTooShort(bytes.len()));
        }
        let msg_type = bytes[0];
        let flags = bytes[1];
        let declared = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        let actual = bytes.len() - FRAME_HEADER_LEN;
        if declared != actual {
            return Err(ProtoError::FrameLengthMismatch { declared, actual });
        }
        Ok(Self {
            msg_type,
            flags,
            payload: bytes[FRAME_HEADER_LEN..].to_vec(),
        })
    }

    /// 解码并按“未知关键类型拒绝、未知非关键类型忽略”的规则分发。
    pub fn decode_checked(
        bytes: &[u8],
        is_known: impl Fn(u8) -> bool,
    ) -> Result<Option<Self>, ProtoError> {
        let frame = Self::decode(bytes)?;
        if !is_known(frame.msg_type) {
            if frame.is_critical() {
                return Err(ProtoError::UnsupportedCriticalMessage(frame.msg_type));
            }
            return Ok(None);
        }
        Ok(Some(frame))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let frame = Frame::new(0x10, vec![1u8, 2, 3, 4]).with_flags(FLAG_CRITICAL);
        let bytes = frame.encode().unwrap();
        assert_eq!(bytes, vec![0x10, 0x01, 0x00, 0x04, 1, 2, 3, 4]);
        assert_eq!(Frame::decode(&bytes).unwrap(), frame);
    }

    #[test]
    fn frame_rejects_length_mismatch() {
        let bytes = [0x10u8, 0x00, 0x00, 0x09, 1, 2];
        assert!(matches!(
            Frame::decode(&bytes),
            Err(ProtoError::FrameLengthMismatch { .. })
        ));
    }

    #[test]
    fn unknown_non_critical_is_ignored_but_critical_is_rejected() {
        let normal = Frame::new(0xee, vec![]).encode().unwrap();
        assert_eq!(Frame::decode_checked(&normal, |_| false).unwrap(), None);
        let critical = Frame::new(0xee, vec![])
            .with_flags(FLAG_CRITICAL)
            .encode()
            .unwrap();
        assert!(matches!(
            Frame::decode_checked(&critical, |_| false),
            Err(ProtoError::UnsupportedCriticalMessage(0xee))
        ));
    }
}
