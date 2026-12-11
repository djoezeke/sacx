//! End-to-end tests: real nodes on ephemeral localhost ports.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chat_crypto::{FRAME_LEN, Identity, MAX_PAYLOAD_LEN, Role, Zeroizing};
use chat_net::{
    MessageKind, NetCommand, NetConfig, NetError, NetEvent, NodeHandle, PeerInfo, SessionId, start,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::Receiver;
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(10);
/// Hello, signature and key-confirmation frame: what each side sends first.
const HANDSHAKE_BYTES: usize = 64 + 64 + FRAME_LEN;

struct Peer {
    identity: Arc<Identity>,
    node: NodeHandle,
    events: Receiver<NetEvent>,
}

/// Cover traffic far enough apart that it stays out of the way.
fn quiet() -> NetConfig {
    NetConfig {
        cover_min: Duration::from_secs(30),
        cover_max: Duration::from_secs(30),
        ..NetConfig::default()
    }
}

fn chatty() -> NetConfig {
    NetConfig {
        cover_min: Duration::from_millis(10),
        cover_max: Duration::from_millis(30),
        // Cover frames every few milliseconds are far past the default limit.
        inbound_burst: 10_000,
        inbound_per_second: 10_000,
        ..NetConfig::default()
    }
}

async fn peer(config: NetConfig) -> Peer {
    let identity = Arc::new(Identity::generate().unwrap());
    let (node, events) = start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&identity),
        config,
    )
    .await
    .unwrap();
    assert_ne!(node.local_addr.port(), 0);
    Peer {
        identity,
        node,
        events,
    }
}

impl Peer {
    async fn command(&self, command: NetCommand) {
        self.node.commands.send(command).await.unwrap();
    }

    async fn send(&self, session: SessionId, kind: MessageKind, text: &str) {
        self.command(NetCommand::Send {
            session,
            kind,
            body: Zeroizing::new(text.to_owned()),
        })
        .await;
    }

    async fn event(&mut self) -> NetEvent {
        timeout(PATIENCE, self.events.recv())
            .await
            .expect("timed out waiting for an event")
            .expect("event channel closed")
    }

    /// The next event that is not cover traffic.
    async fn next(&mut self) -> NetEvent {
        loop {
            match self.event().await {
                NetEvent::CoverTraffic { .. } => {}
                event => return event,
            }
        }
    }

    async fn connected(&mut self) -> PeerInfo {
        match self.next().await {
            NetEvent::Connected(info) => info,
            other => panic!("expected Connected, got {other:?}"),
        }
    }

    async fn message(&mut self) -> (MessageKind, String) {
        match self.next().await {
            NetEvent::Message { kind, body, .. } => (kind, body.to_string()),
            other => panic!("expected Message, got {other:?}"),
        }
    }

    async fn sent(&mut self) -> String {
        match self.next().await {
            NetEvent::Sent { body, .. } => body.to_string(),
            other => panic!("expected Sent, got {other:?}"),
        }
    }

    async fn disconnected(&mut self) -> Option<NetError> {
        match self.next().await {
            NetEvent::Disconnected { error, .. } => error,
            other => panic!("expected Disconnected, got {other:?}"),
        }
    }

    async fn shutdown(self) {
        self.command(NetCommand::Shutdown).await;
        drop(self.events);
        timeout(PATIENCE, self.node.task).await.unwrap().unwrap();
    }
}

async fn connect(alice: &mut Peer, bob: &mut Peer) -> (PeerInfo, PeerInfo) {
    alice
        .command(NetCommand::Connect(bob.node.local_addr))
        .await;
    (alice.connected().await, bob.connected().await)
}

#[tokio::test]
async fn handshake_matching_safety_codes_and_two_way_delivery() {
    let mut alice = peer(quiet()).await;
    let mut bob = peer(quiet()).await;
    let (a, b) = connect(&mut alice, &mut bob).await;

    assert_eq!(a.safety_number, b.safety_number);
    assert_eq!(a.identity, bob.identity.public());
    assert_eq!(b.identity, alice.identity.public());
    assert_eq!((a.role, b.role), (Role::Initiator, Role::Responder));

    alice.send(a.session, MessageKind::Chat, "hello bob").await;
    assert_eq!(alice.sent().await, "hello bob");
    assert_eq!(bob.message().await, (MessageKind::Chat, "hello bob".into()));

    bob.send(b.session, MessageKind::Burn, "burn after reading 🔥")
        .await;
    assert_eq!(bob.sent().await, "burn after reading 🔥");
    assert_eq!(
        alice.message().await,
        (MessageKind::Burn, "burn after reading 🔥".into())
    );

    let longest = "m".repeat(MAX_PAYLOAD_LEN);
    alice.send(a.session, MessageKind::Chat, &longest).await;
    alice.sent().await;
    assert_eq!(bob.message().await.1, longest);

    alice.shutdown().await;
    assert!(matches!(
        bob.disconnected().await,
        Some(NetError::PeerClosed)
    ));
    bob.shutdown().await;
}

#[tokio::test]
async fn cover_traffic_flows_both_ways_without_disturbing_messages() {
    let mut alice = peer(chatty()).await;
    let mut bob = peer(chatty()).await;
    let (a, b) = connect(&mut alice, &mut bob).await;

    for peer in [&mut alice, &mut bob] {
        for _ in 0..5 {
            assert!(matches!(peer.event().await, NetEvent::CoverTraffic { .. }));
        }
    }

    // Messages interleave with cover frames and still arrive in order.
    for i in 0..20 {
        alice
            .send(a.session, MessageKind::Chat, &format!("n{i}"))
            .await;
        alice.sent().await;
        assert_eq!(bob.message().await.1, format!("n{i}"));
    }
    bob.send(b.session, MessageKind::Chat, "done").await;
    bob.sent().await;
    assert_eq!(alice.message().await.1, "done");

    alice.shutdown().await;
    bob.shutdown().await;
}

#[tokio::test]
async fn disconnect_frees_the_slot_for_a_new_session() {
    let mut alice = peer(quiet()).await;
    let mut bob = peer(quiet()).await;
    let (first, _) = connect(&mut alice, &mut bob).await;

    alice.command(NetCommand::Disconnect).await;
    assert!(alice.disconnected().await.is_none());
    assert!(bob.disconnected().await.is_some());

    let (second, _) = connect(&mut alice, &mut bob).await;
    assert_ne!(first.session, second.session);

    // Text addressed to the old session is not delivered on the new one.
    alice.send(first.session, MessageKind::Chat, "stale").await;
    assert!(matches!(
        alice.next().await,
        NetEvent::SendFailed {
            error: NetError::NotConnected
        }
    ));
    alice.send(second.session, MessageKind::Chat, "fresh").await;
    assert_eq!(bob.message().await.1, "fresh");
}

#[tokio::test]
async fn a_second_peer_is_turned_away_while_connected() {
    let mut alice = peer(quiet()).await;
    let mut bob = peer(quiet()).await;
    let mut carol = peer(quiet()).await;
    connect(&mut alice, &mut bob).await;

    carol
        .command(NetCommand::Connect(bob.node.local_addr))
        .await;
    assert!(matches!(carol.next().await, NetEvent::ConnectFailed { .. }));
    assert!(matches!(
        bob.next().await,
        NetEvent::InboundRejected {
            error: NetError::AlreadyConnected,
            ..
        }
    ));

    let busy_target = carol.node.local_addr;
    alice.command(NetCommand::Connect(busy_target)).await;
    assert!(matches!(
        alice.next().await,
        NetEvent::ConnectFailed {
            error: NetError::AlreadyConnected,
            ..
        }
    ));
}

#[tokio::test]
async fn a_peer_that_floods_frames_is_disconnected() {
    let mut alice = peer(quiet()).await;
    let mut bob = peer(NetConfig {
        inbound_burst: 5,
        inbound_per_second: 1,
        ..quiet()
    })
    .await;
    let (a, _) = connect(&mut alice, &mut bob).await;

    for i in 0..40 {
        alice
            .send(a.session, MessageKind::Chat, &format!("flood {i}"))
            .await;
    }
    let mut delivered = 0;
    loop {
        match bob.next().await {
            NetEvent::Message { .. } => delivered += 1,
            NetEvent::Disconnected {
                error: Some(NetError::RateLimited),
                ..
            } => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(
        (5..=7).contains(&delivered),
        "the burst allowance got through, not the flood: {delivered}"
    );
}

#[tokio::test]
async fn invalid_rate_limits_are_refused() {
    let config = NetConfig {
        inbound_burst: 0,
        ..NetConfig::default()
    };
    let identity = Arc::new(Identity::generate().unwrap());
    let result = start("127.0.0.1:0".parse().unwrap(), identity, config).await;
    assert!(matches!(result, Err(NetError::InvalidConfig(_))));
}

#[tokio::test]
async fn oversized_message_is_refused_and_the_session_survives() {
    let mut alice = peer(quiet()).await;
    let mut bob = peer(quiet()).await;
    let (a, _) = connect(&mut alice, &mut bob).await;

    let too_long = "x".repeat(MAX_PAYLOAD_LEN + 1);
    alice.send(a.session, MessageKind::Chat, &too_long).await;
    assert!(matches!(alice.next().await, NetEvent::SendFailed { .. }));

    alice.send(a.session, MessageKind::Chat, "still here").await;
    assert_eq!(bob.message().await.1, "still here");
}

#[tokio::test]
async fn failed_and_stalled_connections_are_reported() {
    let config = NetConfig {
        handshake_timeout: Duration::from_millis(200),
        ..quiet()
    };
    let mut alice = peer(config).await;

    // Nothing listening there.
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    alice.command(NetCommand::Connect(closed)).await;
    assert!(matches!(
        alice.next().await,
        NetEvent::ConnectFailed {
            error: NetError::Io(_),
            ..
        }
    ));

    // A client that connects and says nothing learns nothing and is dropped.
    let mut silent = TcpStream::connect(alice.node.local_addr).await.unwrap();
    assert!(matches!(
        alice.next().await,
        NetEvent::InboundRejected {
            error: NetError::HandshakeTimeout,
            ..
        }
    ));
    let mut received = Vec::new();
    timeout(PATIENCE, silent.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert!(received.is_empty());

    // Garbage instead of a handshake: a hello and a signature of junk.
    let mut noisy = TcpStream::connect(alice.node.local_addr).await.unwrap();
    noisy.write_all(&[0xff; 128]).await.unwrap();
    assert!(matches!(
        alice.next().await,
        NetEvent::InboundRejected {
            error: NetError::Crypto(_),
            ..
        }
    ));
}

#[tokio::test]
async fn a_pending_dial_can_be_cancelled() {
    let mut alice = peer(quiet()).await;
    // Accepts the TCP connection but never answers the handshake.
    let mute = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = mute.local_addr().unwrap();
    alice.command(NetCommand::Connect(address)).await;
    alice.command(NetCommand::Disconnect).await;
    assert!(matches!(
        alice.next().await,
        NetEvent::ConnectFailed {
            error: NetError::Cancelled,
            ..
        }
    ));
    // The dial slot is free again.
    let mut bob = peer(quiet()).await;
    connect(&mut alice, &mut bob).await;
}

#[tokio::test]
async fn silent_peer_is_dropped_after_the_idle_timeout() {
    let impatient = NetConfig {
        idle_timeout: Duration::from_millis(200),
        ..quiet()
    };
    let mut alice = peer(impatient).await;
    let mut bob = peer(quiet()).await;
    connect(&mut alice, &mut bob).await;
    assert!(matches!(
        alice.disconnected().await,
        Some(NetError::IdleTimeout)
    ));
}

/// A wire tap between two peers. It records everything and can replay the
/// first chat frame the dialler sends.
async fn tap(target: SocketAddr, replay: bool) -> (SocketAddr, Arc<Mutex<[Vec<u8>; 2]>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let log: Arc<Mutex<[Vec<u8>; 2]>> = Arc::default();
    let shared = Arc::clone(&log);
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = TcpStream::connect(target).await.unwrap();
        let (mut client_read, mut client_write) = client.into_split();
        let (mut server_read, mut server_write) = server.into_split();

        let upstream_log = Arc::clone(&shared);
        let upstream = async move {
            let mut chunk = [0u8; 4096];
            let mut replayed = false;
            loop {
                let n = client_read.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                let start = {
                    let mut log = upstream_log.lock().unwrap();
                    log[0].extend_from_slice(&chunk[..n]);
                    log[0].len() - n
                };
                if server_write.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                // The first frame after the handshake is the chat message.
                let end = HANDSHAKE_BYTES + FRAME_LEN;
                if replay && !replayed && start + n >= end {
                    let frame = upstream_log.lock().unwrap()[0][HANDSHAKE_BYTES..end].to_vec();
                    let _ = server_write.write_all(&frame).await;
                    replayed = true;
                }
            }
        };
        let downstream = async move {
            let mut chunk = [0u8; 4096];
            loop {
                let n = server_read.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                shared.lock().unwrap()[1].extend_from_slice(&chunk[..n]);
                if client_write.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
            }
        };
        tokio::join!(upstream, downstream);
    });
    (address, log)
}

#[tokio::test]
async fn wire_carries_only_fixed_size_ciphertext() {
    let mut alice = peer(quiet()).await;
    let mut bob = peer(quiet()).await;
    let (tapped, log) = tap(bob.node.local_addr, false).await;
    alice.command(NetCommand::Connect(tapped)).await;
    let a = alice.connected().await;
    bob.connected().await;

    let texts = ["x", "attack at dawn, bring snacks"];
    for text in texts {
        alice.send(a.session, MessageKind::Chat, text).await;
        alice.sent().await;
        assert_eq!(bob.message().await.1, text);
    }

    let log = log.lock().unwrap();
    assert_eq!(log[0].len(), HANDSHAKE_BYTES + texts.len() * FRAME_LEN);
    assert_eq!(log[1].len(), HANDSHAKE_BYTES);
    let needle = texts[1].as_bytes();
    assert!(!log[0].windows(needle.len()).any(|w| w == needle));
}

#[tokio::test]
async fn frame_replayed_on_the_wire_kills_the_session() {
    let mut alice = peer(quiet()).await;
    let mut bob = peer(quiet()).await;
    let (tapped, _log) = tap(bob.node.local_addr, true).await;
    alice.command(NetCommand::Connect(tapped)).await;
    let a = alice.connected().await;
    bob.connected().await;

    alice.send(a.session, MessageKind::Chat, "only once").await;
    assert_eq!(bob.message().await.1, "only once");
    // The duplicate is not delivered; the connection is torn down instead.
    assert!(matches!(
        bob.disconnected().await,
        Some(NetError::Crypto(
            chat_crypto::CryptoError::OutOfOrder { .. }
        ))
    ));
}
