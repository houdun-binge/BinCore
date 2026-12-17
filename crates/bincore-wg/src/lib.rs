//! Standard WireGuard v1 protocol primitives and peer engine.

mod device;
mod key;
mod noise;
mod replay;
mod transport;

pub use device::{
    WireGuardConfig, WireGuardDevice, WireGuardPacket, WireGuardPeer,
    WireGuardOutput, WireGuardPeerSnapshot, WireGuardSend,
    WireGuardSnapshot,
};
pub use key::{
    decode_key_base64, KeyError, PresharedKey, PrivateKey, PublicKey,
    KEY_LEN,
};

pub use noise::{cookie_encryption_key, Timestamp};
