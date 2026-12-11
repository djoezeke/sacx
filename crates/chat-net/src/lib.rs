//! Direct, full-duplex peer-to-peer TCP transport for `sacx`.
//!
//! [`start`] binds a listener and spawns a node. The application drives it
//! purely through channels: [`NetCommand`] in, [`NetEvent`] out. A node holds at
//! most one live session at a time.

mod node;
mod session;
mod types;

pub use node::{NodeHandle, start};
pub use types::{MessageKind, NetCommand, NetConfig, NetError, NetEvent, PeerInfo, SessionId};
