//! One TCP connection: the handshake, then independent reader and writer tasks.

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use chat_crypto::{
    FRAME_LEN, FrameType, HELLO_LEN, Handshake, Identity, RecvCipher, Role, SIGNATURE_LEN,
    SendCipher, Session, Zeroizing,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};

use crate::types::{MessageKind, NetConfig, NetError, NetEvent, SessionId};

/// Messages queued for the writer task.
const OUTBOUND_QUEUE: usize = 64;
/// How long a closing session may spend flushing queued messages.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) struct Outbound {
    pub kind: MessageKind,
    pub body: Zeroizing<String>,
}

/// Runs the handshake over `stream` and confirms that both sides hold the same
/// keys before reporting success.
pub(crate) async fn handshake(
    stream: &mut TcpStream,
    identity: &Identity,
    role: Role,
) -> Result<Session, NetError> {
    stream.set_nodelay(true)?;
    let (state, hello) = Handshake::start(identity, role)?;

    // The responder speaks second, so something that merely connects to the
    // port, or sends anything but a well-formed hello, learns nothing about
    // our identity. Anyone who does send a well-formed hello is shown our
    // public key and a signature. That cannot be avoided without knowing who
    // may connect, and the key is not secret, but it does mean a port scan can
    // learn it: the README says so.
    let mut peer_hello = [0u8; HELLO_LEN];
    match role {
        Role::Initiator => {
            stream.write_all(&hello).await?;
            read_exact(stream, &mut peer_hello).await?;
        }
        Role::Responder => {
            read_exact(stream, &mut peer_hello).await?;
        }
    }
    let (state, signature) = state.receive_hello(&peer_hello)?;
    if role == Role::Responder {
        stream.write_all(&hello).await?;
    }

    stream.write_all(&signature).await?;
    let mut peer_signature = [0u8; SIGNATURE_LEN];
    read_exact(stream, &mut peer_signature).await?;
    let mut session = state.finish(&peer_signature)?;

    // Key confirmation: one encrypted cover frame in each direction.
    let confirm = session.send.seal(FrameType::Cover, "")?;
    stream.write_all(&confirm).await?;
    let mut frame = [0u8; FRAME_LEN];
    read_exact(stream, &mut frame).await?;
    session.recv.open(&frame)?;

    Ok(session)
}

async fn read_exact<R>(reader: &mut R, buffer: &mut [u8]) -> Result<(), NetError>
where
    R: AsyncReadExt + Unpin,
{
    match reader.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Err(NetError::PeerClosed),
        Err(error) => Err(error.into()),
    }
}

/// The running tasks of an established session.
pub(crate) struct ActiveSession {
    pub id: SessionId,
    outbound: mpsc::Sender<Outbound>,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

/// Why a session task stopped, reported to the node.
pub(crate) struct Ended {
    pub session: SessionId,
    pub error: NetError,
}

impl ActiveSession {
    pub fn spawn(
        id: SessionId,
        stream: TcpStream,
        session: Session,
        config: &NetConfig,
        events: mpsc::Sender<NetEvent>,
        ended: mpsc::Sender<Ended>,
    ) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        let (outbound, queue) = mpsc::channel(OUTBOUND_QUEUE);

        let reader = tokio::spawn({
            let events = events.clone();
            let ended = ended.clone();
            let config = config.clone();
            async move {
                let error = read_loop(id, read_half, session.recv, &config, events).await;
                // Fails only when the node itself is gone.
                let _ = ended.send(Ended { session: id, error }).await;
            }
        });
        let writer = tokio::spawn({
            let config = config.clone();
            async move {
                if let Err(error) =
                    write_loop(id, write_half, session.send, queue, &config, events).await
                {
                    let _ = ended.send(Ended { session: id, error }).await;
                }
            }
        });

        Self {
            id,
            outbound,
            reader,
            writer,
        }
    }

    pub fn queue(&self, message: Outbound) -> Result<(), NetError> {
        self.outbound
            .try_send(message)
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => NetError::QueueFull,
                mpsc::error::TrySendError::Closed(_) => NetError::NotConnected,
            })
    }

    /// Flushes queued messages, closes the socket and stops both tasks.
    pub async fn close(self) {
        let Self {
            outbound,
            reader,
            mut writer,
            ..
        } = self;
        // Closing the queue tells the writer to finish up.
        drop(outbound);
        if timeout(DRAIN_TIMEOUT, &mut writer).await.is_err() {
            writer.abort();
            let _ = writer.await;
        }
        reader.abort();
        // Waiting here guarantees no event from this session follows.
        let _ = reader.await;
    }
}

async fn read_loop(
    session: SessionId,
    mut reader: ReadHalf<TcpStream>,
    mut cipher: RecvCipher,
    config: &NetConfig,
    events: mpsc::Sender<NetEvent>,
) -> NetError {
    let mut buffer = [0u8; FRAME_LEN];
    let mut allowance = Bucket::new(config.inbound_burst, config.inbound_per_second);
    loop {
        match timeout(config.idle_timeout, read_exact(&mut reader, &mut buffer)).await {
            Err(_) => return NetError::IdleTimeout,
            Ok(Err(error)) => return error,
            Ok(Ok(())) => {}
        }
        // Checked before decrypting, so that a flood costs us as little as
        // possible. The session is over either way.
        if !allowance.take(Instant::now()) {
            return NetError::RateLimited;
        }
        // Any replayed, reordered or forged frame ends the session.
        let frame = match cipher.open(&buffer) {
            Ok(frame) => frame,
            Err(error) => return error.into(),
        };
        let kind = match frame.kind {
            FrameType::Cover => None,
            FrameType::Chat => Some(MessageKind::Chat),
            FrameType::Burn => Some(MessageKind::Burn),
        };
        let event = match kind {
            None => NetEvent::CoverTraffic { session },
            Some(kind) => NetEvent::Message {
                session,
                kind,
                body: frame.payload,
            },
        };
        if events.send(event).await.is_err() {
            return NetError::NotConnected;
        }
    }
}

/// A token bucket: `burst` frames at once, refilled at `per_second`.
struct Bucket {
    tokens: f64,
    burst: f64,
    per_second: f64,
    last: Instant,
}

impl Bucket {
    fn new(burst: u32, per_second: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            burst: f64::from(burst),
            per_second: f64::from(per_second),
            last: Instant::now(),
        }
    }

    /// Spends one token if there is one.
    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// A uniformly random delay in `[cover_min, cover_max]`.
fn cover_delay(config: &NetConfig) -> Duration {
    let spread = config.cover_max.saturating_sub(config.cover_min);
    let spread_ms = u64::try_from(spread.as_millis()).unwrap_or(u64::MAX);
    config.cover_min + Duration::from_millis(rand::random_range(0..=spread_ms))
}

async fn write_loop(
    session: SessionId,
    mut writer: WriteHalf<TcpStream>,
    mut cipher: SendCipher,
    mut queue: mpsc::Receiver<Outbound>,
    config: &NetConfig,
    events: mpsc::Sender<NetEvent>,
) -> Result<(), NetError> {
    // The cover schedule runs independently of real messages: resetting it on
    // each send would itself reveal when the user was typing.
    let mut next_cover = Instant::now() + cover_delay(config);
    loop {
        tokio::select! {
            message = queue.recv() => {
                let Some(Outbound { kind, body }) = message else { break };
                let frame_type = match kind {
                    MessageKind::Chat => FrameType::Chat,
                    MessageKind::Burn => FrameType::Burn,
                };
                let frame = cipher.seal(frame_type, &body)?;
                write_frame(&mut writer, &frame, config.write_timeout).await?;
                // The application may already have stopped listening.
                let _ = events.send(NetEvent::Sent { session, kind, body }).await;
            }
            () = sleep_until(next_cover) => {
                let frame = cipher.seal(FrameType::Cover, "")?;
                write_frame(&mut writer, &frame, config.write_timeout).await?;
                next_cover = Instant::now() + cover_delay(config);
            }
        }
    }
    // Best effort: the peer may already have gone.
    let _ = writer.shutdown().await;
    Ok(())
}

async fn write_frame(
    writer: &mut WriteHalf<TcpStream>,
    frame: &[u8; FRAME_LEN],
    limit: Duration,
) -> Result<(), NetError> {
    timeout(limit, async {
        writer.write_all(frame).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| NetError::WriteTimeout)??;
    Ok(())
}

/// Shared by the dial and accept paths.
pub(crate) async fn handshake_with_timeout(
    mut stream: TcpStream,
    identity: Arc<Identity>,
    role: Role,
    limit: Duration,
) -> Result<(TcpStream, Session), NetError> {
    let session = timeout(limit, handshake(&mut stream, &identity, role))
        .await
        .map_err(|_| NetError::HandshakeTimeout)??;
    Ok((stream, session))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cover_delay_stays_between_5_and_15_seconds() {
        let config = NetConfig::default();
        let delays: Vec<_> = (0..2_000).map(|_| cover_delay(&config)).collect();
        assert!(
            delays
                .iter()
                .all(|d| (Duration::from_secs(5)..=Duration::from_secs(15)).contains(d))
        );
        // Randomised, not a fixed beat.
        assert!(delays.iter().any(|d| *d < Duration::from_secs(7)));
        assert!(delays.iter().any(|d| *d > Duration::from_secs(13)));
    }

    #[test]
    fn a_burst_is_allowed_then_the_rate_applies() {
        let mut bucket = Bucket::new(3, 2);
        let start = bucket.last;
        assert!((0..3).all(|_| bucket.take(start)), "the burst goes through");
        assert!(!bucket.take(start), "then it is empty");
        // Half a second at two a second is one more frame.
        let later = start + Duration::from_millis(500);
        assert!(bucket.take(later));
        assert!(!bucket.take(later));
        // A long quiet spell refills to the burst size and no further.
        let much_later = later + Duration::from_secs(3600);
        assert!((0..3).all(|_| bucket.take(much_later)));
        assert!(!bucket.take(much_later));
    }
}
