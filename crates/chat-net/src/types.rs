use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use chat_crypto::{CryptoError, PublicIdentity, Role, SafetyNumber, Zeroizing};

/// Identifies one session for the lifetime of a node.
pub type SessionId = u64;

/// Timing parameters. The defaults are what the application ships with.
#[derive(Debug, Clone)]
pub struct NetConfig {
    /// Budget for connecting and completing the handshake.
    pub handshake_timeout: Duration,
    /// Shortest gap between cover-traffic frames.
    pub cover_min: Duration,
    /// Longest gap between cover-traffic frames.
    pub cover_max: Duration,
    /// Silence from the peer after which the connection is presumed dead.
    /// Must comfortably exceed the peer's `cover_max`.
    pub idle_timeout: Duration,
    /// How long one frame may take to be accepted by the socket.
    pub write_timeout: Duration,
    /// Frames a peer may send in one burst. A peer that goes past this and the
    /// sustained rate below is disconnected, so that it cannot fill the vault
    /// or keep the interface busy. A person typing, plus cover traffic every
    /// few seconds, stays far below it.
    pub inbound_burst: u32,
    /// Frames per second a peer may sustain.
    pub inbound_per_second: u32,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            cover_min: Duration::from_secs(5),
            cover_max: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(20),
            inbound_burst: 100,
            inbound_per_second: 20,
        }
    }
}

/// The two kinds of message a user can send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// May be stored by both peers.
    Chat,
    /// Ephemeral: held in memory only.
    Burn,
}

/// Instructions from the application to the node.
pub enum NetCommand {
    /// Dial a peer.
    Connect(SocketAddr),
    /// Send a message on a specific session. Naming the session means text
    /// meant for one peer can never be delivered to a later one.
    Send {
        session: SessionId,
        kind: MessageKind,
        body: Zeroizing<String>,
    },
    /// Close the current session, or abandon a dial in progress.
    Disconnect,
    /// Close everything and stop the node.
    Shutdown,
}

/// What is known about a freshly authenticated peer.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub session: SessionId,
    pub identity: PublicIdentity,
    pub safety_number: SafetyNumber,
    pub address: SocketAddr,
    /// Our role: initiator if we dialled.
    pub role: Role,
}

/// Notifications from the node to the application.
pub enum NetEvent {
    Connected(PeerInfo),
    /// An outbound `Connect` did not produce a session.
    ConnectFailed {
        address: SocketAddr,
        error: NetError,
    },
    /// An incoming connection was turned away.
    InboundRejected {
        address: SocketAddr,
        error: NetError,
    },
    /// A message from the peer.
    Message {
        session: SessionId,
        kind: MessageKind,
        body: Zeroizing<String>,
    },
    /// Our message has been written to the socket. This is not a delivery
    /// receipt.
    Sent {
        session: SessionId,
        kind: MessageKind,
        body: Zeroizing<String>,
    },
    SendFailed {
        error: NetError,
    },
    /// A cover frame arrived and was discarded.
    CoverTraffic {
        session: SessionId,
    },
    /// The session ended. `error` is `None` when we closed it ourselves.
    Disconnected {
        session: SessionId,
        error: Option<NetError>,
    },
}

impl fmt::Debug for NetEvent {
    // Message bodies are left out so that events are safe to print.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connected(info) => f.debug_tuple("Connected").field(info).finish(),
            Self::ConnectFailed { address, error } => {
                write!(f, "ConnectFailed({address}, {error})")
            }
            Self::InboundRejected { address, error } => {
                write!(f, "InboundRejected({address}, {error})")
            }
            Self::Message { session, kind, .. } => write!(f, "Message({session}, {kind:?})"),
            Self::Sent { session, kind, .. } => write!(f, "Sent({session}, {kind:?})"),
            Self::SendFailed { error } => write!(f, "SendFailed({error})"),
            Self::CoverTraffic { session } => write!(f, "CoverTraffic({session})"),
            Self::Disconnected { session, error } => {
                write!(f, "Disconnected({session}, {error:?})")
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("could not listen on {address}: {source}")]
    Bind {
        address: SocketAddr,
        source: std::io::Error,
    },
    #[error("invalid network configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("connection error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Crypto(#[from] CryptoError),
    #[error("handshake timed out")]
    HandshakeTimeout,
    #[error("a session is already active")]
    AlreadyConnected,
    #[error("a dial is already in progress")]
    DialInProgress,
    #[error("dial cancelled")]
    Cancelled,
    #[error("too many handshakes in progress")]
    Busy,
    #[error("not connected to that peer")]
    NotConnected,
    #[error("the send queue is full")]
    QueueFull,
    #[error("peer closed the connection")]
    PeerClosed,
    #[error("no traffic from the peer; connection presumed dead")]
    IdleTimeout,
    #[error("timed out writing to the peer")]
    WriteTimeout,
    #[error("the peer sent frames faster than anyone can type; disconnected")]
    RateLimited,
}
