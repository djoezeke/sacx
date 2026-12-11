//! The node actor: owns the listener and the single session slot.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chat_crypto::{Identity, MAX_PAYLOAD_LEN, Role, Session};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{AbortHandle, Id, JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

use crate::session::{ActiveSession, Ended, Outbound, handshake_with_timeout};
use crate::types::{NetCommand, NetConfig, NetError, NetEvent, PeerInfo, SessionId};

const COMMAND_QUEUE: usize = 64;
const EVENT_QUEUE: usize = 256;
/// Unauthenticated inbound connections allowed to be mid-handshake at once.
const MAX_PENDING_INBOUND: usize = 8;

/// A running node.
pub struct NodeHandle {
    /// The address actually bound, with any ephemeral port resolved.
    pub local_addr: SocketAddr,
    pub commands: mpsc::Sender<NetCommand>,
    /// Completes after `Shutdown`, or once `commands` is dropped.
    pub task: JoinHandle<()>,
}

/// Binds `bind` and starts the node.
pub async fn start(
    bind: SocketAddr,
    identity: Arc<Identity>,
    config: NetConfig,
) -> Result<(NodeHandle, mpsc::Receiver<NetEvent>), NetError> {
    if config.cover_min.is_zero() || config.cover_min > config.cover_max {
        return Err(NetError::InvalidConfig(
            "cover interval must be non-zero with min <= max",
        ));
    }
    if config.inbound_burst == 0 || config.inbound_per_second == 0 {
        return Err(NetError::InvalidConfig(
            "inbound frame limits must be non-zero",
        ));
    }
    let bind_error = |source| NetError::Bind {
        address: bind,
        source,
    };
    let listener = TcpListener::bind(bind).await.map_err(bind_error)?;
    let local_addr = listener.local_addr().map_err(bind_error)?;

    let (commands, command_rx) = mpsc::channel(COMMAND_QUEUE);
    let (events, event_rx) = mpsc::channel(EVENT_QUEUE);
    let (ended_tx, ended_rx) = mpsc::channel(8);
    let node = Node {
        identity,
        config,
        events,
        ended_tx,
        handshakes: JoinSet::new(),
        inbound_slots: Arc::new(Semaphore::new(MAX_PENDING_INBOUND)),
        dial: None,
        active: None,
        next_id: 1,
    };
    let task = tokio::spawn(node.run(listener, command_rx, ended_rx));

    Ok((
        NodeHandle {
            local_addr,
            commands,
            task,
        },
        event_rx,
    ))
}

struct Handshaken {
    address: SocketAddr,
    role: Role,
    result: Result<(TcpStream, Session), NetError>,
}

struct Node {
    identity: Arc<Identity>,
    config: NetConfig,
    events: mpsc::Sender<NetEvent>,
    ended_tx: mpsc::Sender<Ended>,
    handshakes: JoinSet<Handshaken>,
    inbound_slots: Arc<Semaphore>,
    dial: Option<(SocketAddr, AbortHandle)>,
    active: Option<ActiveSession>,
    next_id: SessionId,
}

impl Node {
    async fn run(
        mut self,
        listener: TcpListener,
        mut commands: mpsc::Receiver<NetCommand>,
        mut ended: mpsc::Receiver<Ended>,
    ) {
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    None | Some(NetCommand::Shutdown) => break,
                    Some(command) => self.handle_command(command).await,
                },
                accepted = listener.accept() => match accepted {
                    Ok((stream, address)) => self.handle_inbound(stream, address).await,
                    // Typically out of file descriptors: back off, don't spin.
                    Err(_) => sleep(Duration::from_millis(200)).await,
                },
                Some(joined) = self.handshakes.join_next_with_id() => {
                    // An error here means the dial was cancelled.
                    if let Ok((task, done)) = joined {
                        self.handle_handshake(task, done).await;
                    }
                }
                Some(Ended { session, error }) = ended.recv() => {
                    self.end_session(session, Some(error)).await;
                }
            }
        }
        self.handshakes.abort_all();
        if let Some(active) = self.active.take() {
            // The application may no longer be reading events, so don't let a
            // full queue stall shutdown.
            let _ = timeout(Duration::from_secs(3), active.close()).await;
        }
    }

    async fn emit(&self, event: NetEvent) {
        // A closed channel means the application is exiting.
        let _ = self.events.send(event).await;
    }

    /// For notices nobody depends on. A slow application must not be able to
    /// stall the node, and so every established session, by being flooded with
    /// them: if the queue is full the notice is dropped.
    fn emit_lossy(&self, event: NetEvent) {
        let _ = self.events.try_send(event);
    }

    async fn handle_command(&mut self, command: NetCommand) {
        match command {
            NetCommand::Connect(address) => self.dial(address).await,
            NetCommand::Send {
                session,
                kind,
                body,
            } => {
                let result = match &self.active {
                    _ if body.len() > MAX_PAYLOAD_LEN => Err(NetError::Crypto(
                        chat_crypto::CryptoError::PayloadTooLarge {
                            len: body.len(),
                            max: MAX_PAYLOAD_LEN,
                        },
                    )),
                    Some(active) if active.id == session => active.queue(Outbound { kind, body }),
                    _ => Err(NetError::NotConnected),
                };
                if let Err(error) = result {
                    self.emit(NetEvent::SendFailed { error }).await;
                }
            }
            NetCommand::Disconnect => {
                if let Some((address, handle)) = self.dial.take() {
                    handle.abort();
                    self.emit(NetEvent::ConnectFailed {
                        address,
                        error: NetError::Cancelled,
                    })
                    .await;
                }
                if let Some(id) = self.active.as_ref().map(|a| a.id) {
                    self.end_session(id, None).await;
                }
            }
            // Handled by the caller.
            NetCommand::Shutdown => {}
        }
    }

    async fn dial(&mut self, address: SocketAddr) {
        let refusal = if self.active.is_some() {
            Some(NetError::AlreadyConnected)
        } else if self.dial.is_some() {
            Some(NetError::DialInProgress)
        } else {
            None
        };
        if let Some(error) = refusal {
            self.emit(NetEvent::ConnectFailed { address, error }).await;
            return;
        }

        let identity = Arc::clone(&self.identity);
        let limit = self.config.handshake_timeout;
        let handle = self.handshakes.spawn(async move {
            let result = async {
                let stream = timeout(limit, TcpStream::connect(address))
                    .await
                    .map_err(|_| NetError::HandshakeTimeout)??;
                handshake_with_timeout(stream, identity, Role::Initiator, limit).await
            }
            .await;
            Handshaken {
                address,
                role: Role::Initiator,
                result,
            }
        });
        self.dial = Some((address, handle));
    }

    async fn handle_inbound(&mut self, stream: TcpStream, address: SocketAddr) {
        // While a session is live, drop newcomers before revealing anything.
        let refusal = if self.active.is_some() {
            Err(NetError::AlreadyConnected)
        } else {
            Arc::clone(&self.inbound_slots)
                .try_acquire_owned()
                .map_err(|_| NetError::Busy)
        };
        match refusal {
            Err(error) => self.emit_lossy(NetEvent::InboundRejected { address, error }),
            Ok(permit) => {
                let identity = Arc::clone(&self.identity);
                let limit = self.config.handshake_timeout;
                self.handshakes.spawn(async move {
                    let _permit = permit;
                    let result =
                        handshake_with_timeout(stream, identity, Role::Responder, limit).await;
                    Handshaken {
                        address,
                        role: Role::Responder,
                        result,
                    }
                });
            }
        }
    }

    async fn handle_handshake(&mut self, task: Id, done: Handshaken) {
        let Handshaken {
            address,
            role,
            result,
        } = done;
        if role == Role::Initiator {
            // A dial the user cancelled may have finished before the abort took
            // effect. Its connection must not come up.
            if self.dial.as_ref().is_none_or(|(_, dial)| dial.id() != task) {
                return;
            }
            self.dial = None;
        }
        let result = result.and_then(|established| match self.active {
            // Another handshake won the race for the only session slot.
            Some(_) => Err(NetError::AlreadyConnected),
            None => Ok(established),
        });
        match result {
            Err(error) => match role {
                Role::Initiator => {
                    self.emit(NetEvent::ConnectFailed { address, error }).await;
                }
                Role::Responder => {
                    self.emit_lossy(NetEvent::InboundRejected { address, error });
                }
            },
            Ok((stream, session)) => {
                let id = self.next_id;
                self.next_id += 1;
                // Announce first, so this precedes any message event.
                self.emit(NetEvent::Connected(PeerInfo {
                    session: id,
                    identity: session.peer,
                    safety_number: session.safety_number.clone(),
                    address,
                    role,
                }))
                .await;
                self.active = Some(ActiveSession::spawn(
                    id,
                    stream,
                    session,
                    &self.config,
                    self.events.clone(),
                    self.ended_tx.clone(),
                ));
            }
        }
    }

    async fn end_session(&mut self, session: SessionId, error: Option<NetError>) {
        // Both tasks may report the same session; only the first one counts.
        if self.active.as_ref().is_none_or(|a| a.id != session) {
            return;
        }
        if let Some(active) = self.active.take() {
            active.close().await;
            self.emit(NetEvent::Disconnected { session, error }).await;
        }
    }
}
