use chat_crypto::{
    FrameCipher, FrameType, HandshakeHello, HandshakeState, Identity, SessionKeys, FRAME_LEN,
};
use std::{net::SocketAddr, time::Duration};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum NetError {
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cryptographic protocol error: {0}")]
    Crypto(#[from] chat_crypto::Error),
    #[error("handshake timed out")]
    HandshakeTimeout,
    #[error("peer sent a non-UTF-8 message")]
    InvalidUtf8,
    #[error("network event receiver closed")]
    EventReceiverClosed,
    #[error("network session manager stopped")]
    ManagerClosed,
    #[error("network task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

pub type Result<T> = std::result::Result<T, NetError>;

#[derive(Debug)]
pub enum NetCommand {
    Connect(SocketAddr),
    SendChat(String),
    SendBurn(String),
    Disconnect,
}

#[derive(Debug)]
pub enum NetEvent {
    Connected {
        peer_fingerprint: String,
        safety: String,
        verified: bool,
    },
    Message {
        from: String,
        body: String,
        burn: bool,
    },
    System(String),
    Error(String),
    Disconnected,
}

#[derive(Debug)]
enum SessionCommand {
    Chat(String),
    Burn(String),
    Disconnect,
}

pub async fn start_listener(
    bind: SocketAddr,
    identity: Identity,
    commands: mpsc::Receiver<NetCommand>,
    events: mpsc::Sender<NetEvent>,
) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    let listener = TcpListener::bind(bind).await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(run(listener, identity, commands, events));
    Ok((address, task))
}

pub async fn run_listener(
    bind: SocketAddr,
    identity: Identity,
    commands: mpsc::Receiver<NetCommand>,
    events: mpsc::Sender<NetEvent>,
) -> Result<()> {
    let listener = TcpListener::bind(bind).await?;
    run(listener, identity, commands, events).await
}

async fn run(
    listener: TcpListener,
    identity: Identity,
    mut commands: mpsc::Receiver<NetCommand>,
    events: mpsc::Sender<NetEvent>,
) -> Result<()> {
    let address = listener.local_addr()?;
    let _ = events
        .send(NetEvent::System(format!("listening on {address}")))
        .await;
    let (ready_tx, mut ready_rx) = mpsc::channel::<mpsc::Sender<SessionCommand>>(4);
    let mut active: Option<mpsc::Sender<SessionCommand>> = None;

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                stream.set_nodelay(true)?;
                launch_session(stream, false, identity.clone(), events.clone(), ready_tx.clone());
                let _ = events.send(NetEvent::System(format!("incoming connection from {peer}"))).await;
            }
            command = commands.recv() => {
                let Some(command) = command else { break };
                match command {
                    NetCommand::Connect(address) => {
                        let identity = identity.clone();
                        let events = events.clone();
                        let ready = ready_tx.clone();
                        tokio::spawn(async move {
                            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
                                Ok(Ok(stream)) => {
                                    if let Err(error) = stream.set_nodelay(true) {
                                        let _ = events.send(NetEvent::Error(error.to_string())).await;
                                        return;
                                    }
                                    launch_session(stream, true, identity, events, ready);
                                }
                                Ok(Err(error)) => {
                                    let _ = events.send(NetEvent::Error(format!("connect failed: {error}"))).await;
                                }
                                Err(_) => {
                                    let _ = events.send(NetEvent::Error("connect timed out".to_owned())).await;
                                }
                            }
                        });
                    }
                    NetCommand::SendChat(body) => {
                        route_command(&mut active, SessionCommand::Chat(body), &events).await;
                    }
                    NetCommand::SendBurn(body) => {
                        route_command(&mut active, SessionCommand::Burn(body), &events).await;
                    }
                    NetCommand::Disconnect => {
                        if let Some(session) = active.take() {
                            let _ = session.send(SessionCommand::Disconnect).await;
                        }
                    }
                }
            }
            session = ready_rx.recv() => {
                if let Some(session) = session {
                    if let Some(previous) = active.replace(session) {
                        let _ = previous.send(SessionCommand::Disconnect).await;
                    }
                }
            }
        }
    }
    if let Some(session) = active {
        let _ = session.send(SessionCommand::Disconnect).await;
    }
    Ok(())
}

async fn route_command(
    active: &mut Option<mpsc::Sender<SessionCommand>>,
    command: SessionCommand,
    events: &mpsc::Sender<NetEvent>,
) {
    if let Some(session) = active.clone() {
        if session.send(command).await.is_err() {
            *active = None;
            let _ = events.send(NetEvent::Disconnected).await;
        }
    } else {
        let _ = events
            .send(NetEvent::System("not connected to a peer".to_owned()))
            .await;
    }
}

fn launch_session(
    stream: TcpStream,
    initiator: bool,
    identity: Identity,
    events: mpsc::Sender<NetEvent>,
    ready: mpsc::Sender<mpsc::Sender<SessionCommand>>,
) {
    tokio::spawn(async move {
        if let Err(error) = establish_session(stream, initiator, identity, events.clone(), ready).await {
            let _ = events.send(NetEvent::Error(error.to_string())).await;
        }
    });
}

async fn establish_session(
    mut stream: TcpStream,
    initiator: bool,
    identity: Identity,
    events: mpsc::Sender<NetEvent>,
    ready: mpsc::Sender<mpsc::Sender<SessionCommand>>,
) -> Result<()> {
    let keys = tokio::time::timeout(HANDSHAKE_TIMEOUT, authenticate(&mut stream, &identity, initiator))
        .await
        .map_err(|_| NetError::HandshakeTimeout)??;
    let _ = events
        .send(NetEvent::Connected {
            peer_fingerprint: keys.peer_fingerprint.clone(),
            safety: keys.safety_number.clone(),
            verified: false,
        })
        .await;
    let (command_tx, command_rx) = mpsc::channel(64);
    let task = tokio::spawn(run_session(stream, keys, command_rx, events));
    ready.send(command_tx).await.map_err(|_| NetError::ManagerClosed)?;
    supervise_session(task).await
}

async fn authenticate(
    stream: &mut TcpStream,
    identity: &Identity,
    initiator: bool,
) -> Result<SessionKeys> {
    let state = HandshakeState::new(identity);
    let local_hello = state.hello;
    stream.write_all(&local_hello.to_bytes()).await?;
    let mut hello_bytes = [0u8; 64];
    stream.read_exact(&mut hello_bytes).await?;
    let peer_hello = HandshakeHello::from_bytes(hello_bytes);

    let (initiator_eph, responder_eph) = if initiator {
        (local_hello.eph_pub, peer_hello.eph_pub)
    } else {
        (peer_hello.eph_pub, local_hello.eph_pub)
    };
    let local_signature = HandshakeState::sign_transcript(
        identity,
        &initiator_eph,
        &responder_eph,
    );
    stream.write_all(&local_signature).await?;
    let mut peer_signature = [0u8; 64];
    stream.read_exact(&mut peer_signature).await?;
    Ok(state.finish(identity, peer_hello, peer_signature, initiator)?)
}

async fn run_session(
    stream: TcpStream,
    keys: SessionKeys,
    commands: mpsc::Receiver<SessionCommand>,
    events: mpsc::Sender<NetEvent>,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(stream);
    let peer = keys.peer_fingerprint;
    let reader_events = events.clone();
    let mut reader_task = tokio::spawn(read_frames(reader, FrameCipher::new(keys.rx_key), peer, reader_events));
    let mut writer_task = tokio::spawn(write_frames(
        writer,
        FrameCipher::new(keys.tx_key),
        commands,
        random_cover_delay,
    ));

    tokio::select! {
        result = &mut reader_task => {
            writer_task.abort();
            let _ = writer_task.await;
            result??;
        }
        result = &mut writer_task => {
            reader_task.abort();
            let _ = reader_task.await;
            result??;
        }
    }
    let _ = events.send(NetEvent::Disconnected).await;
    Ok(())
}

async fn supervise_session(task: JoinHandle<Result<()>>) -> Result<()> {
    task.await??;
    Ok(())
}

async fn read_frames<R>(
    mut reader: R,
    mut cipher: FrameCipher,
    peer: String,
    events: mpsc::Sender<NetEvent>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut frame = [0u8; FRAME_LEN];
    loop {
        reader.read_exact(&mut frame).await?;
        let (frame_type, payload) = cipher.open(&frame)?;
        match frame_type {
            FrameType::Cover => {}
            FrameType::Chat | FrameType::Burn => {
                let body = String::from_utf8(payload).map_err(|_| NetError::InvalidUtf8)?;
                events
                    .send(NetEvent::Message {
                        from: peer.clone(),
                        body,
                        burn: frame_type == FrameType::Burn,
                    })
                    .await
                    .map_err(|_| NetError::EventReceiverClosed)?;
            }
        }
    }
}

async fn write_frames<W>(
    mut writer: W,
    mut cipher: FrameCipher,
    mut commands: mpsc::Receiver<SessionCommand>,
    cover_delay: fn() -> Duration,
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut cover_timer = tokio::time::interval(cover_delay());
    cover_timer.tick().await;
    loop {
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else { return Ok(()) };
                let (frame_type, body) = match command {
                    SessionCommand::Chat(body) => (FrameType::Chat, body),
                    SessionCommand::Burn(body) => (FrameType::Burn, body),
                    SessionCommand::Disconnect => return Ok(()),
                };
                let frame = cipher.seal(frame_type, body.as_bytes())?;
                writer.write_all(&frame).await?;
            }
            _ = cover_timer.tick() => {
                let frame = cipher.seal(FrameType::Cover, &[])?;
                writer.write_all(&frame).await?;
                cover_timer.reset_after(cover_delay());
            }
        }
    }
}

fn random_cover_delay() -> Duration {
    Duration::from_secs(5 + rand::random::<u64>() % 11)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn writer_emits_fixed_size_cover_frames() {
        let (writer, mut reader) = tokio::io::duplex(FRAME_LEN * 2);
        let (_command_tx, command_rx) = mpsc::channel(1);
        let task = tokio::spawn(write_frames(
            writer,
            FrameCipher::new([4u8; 32]),
            command_rx,
            || Duration::from_millis(5),
        ));
        let mut frame = [0u8; FRAME_LEN];
        tokio::time::timeout(Duration::from_secs(1), reader.read_exact(&mut frame))
            .await
            .expect("cover frame timeout")
            .expect("read cover frame");
        let (frame_type, payload) = FrameCipher::new([4u8; 32])
            .open(&frame)
            .expect("decrypt cover frame");
        assert_eq!(frame_type, FrameType::Cover);
        assert!(payload.is_empty());

        task.abort();
        let _ = task.await;
    }
}
