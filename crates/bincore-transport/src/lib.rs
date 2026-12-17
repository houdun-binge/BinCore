//! UDP 会话建立与加密封装。

mod error;
mod machine;
mod session;

pub use error::TransportError;
pub use machine::{Established, Initiator, MachineOutput, Responder};
pub use session::{
    accept, connect, HandshakeConfig, Session, DATA_MAGIC, HANDSHAKE_MAGIC,
};
