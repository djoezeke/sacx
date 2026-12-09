use chat_crypto::Identity;
use chat_net::{start_listener, NetCommand, NetEvent};
use std::{net::SocketAddr, time::Duration};
use tokio::sync::mpsc;

async fn connected(
    events: &mut mpsc::Receiver<NetEvent>,
) -> (String, String) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = events.recv().await {
            if let NetEvent::Connected {
                peer_fingerprint,
                safety,
                ..
            } = event
            {
                return (peer_fingerprint, safety);
            }
        }
        panic!("event channel closed before connection");
    })
    .await
    .expect("connection timeout")
}

async fn message(events: &mut mpsc::Receiver<NetEvent>, expected_burn: bool) -> String {
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = events.recv().await {
            if let NetEvent::Message { body, burn, .. } = event {
                assert_eq!(burn, expected_burn);
                return body;
            }
        }
        panic!("event channel closed before message");
    })
    .await
    .expect("message timeout")
}

fn loopback_ephemeral() -> SocketAddr {
    "127.0.0.1:0".parse().expect("valid loopback socket address")
}

#[tokio::test]
async fn two_nodes_authenticate_and_exchange_chat_and_burn_messages() {
    let (a_command_tx, a_command_rx) = mpsc::channel(16);
    let (a_event_tx, mut a_event_rx) = mpsc::channel(32);
    let (a_address, a_task) = start_listener(
        loopback_ephemeral(),
        Identity::generate(),
        a_command_rx,
        a_event_tx,
    )
    .await
    .expect("start first node");

    let (b_command_tx, b_command_rx) = mpsc::channel(16);
    let (b_event_tx, mut b_event_rx) = mpsc::channel(32);
    let (_b_address, b_task) = start_listener(
        loopback_ephemeral(),
        Identity::generate(),
        b_command_rx,
        b_event_tx,
    )
    .await
    .expect("start second node");

    b_command_tx
        .send(NetCommand::Connect(a_address))
        .await
        .expect("request connection");
    let (a_peer, a_safety) = connected(&mut a_event_rx).await;
    let (b_peer, b_safety) = connected(&mut b_event_rx).await;
    assert_eq!(a_safety, b_safety);
    assert_ne!(a_peer, b_peer);

    b_command_tx
        .send(NetCommand::SendChat("hello from B".to_owned()))
        .await
        .expect("send message from B");
    assert_eq!(message(&mut a_event_rx, false).await, "hello from B");

    a_command_tx
        .send(NetCommand::SendBurn("one-time reply".to_owned()))
        .await
        .expect("send burn message from A");
    assert_eq!(message(&mut b_event_rx, true).await, "one-time reply");

    let _ = a_command_tx.send(NetCommand::Disconnect).await;
    let _ = b_command_tx.send(NetCommand::Disconnect).await;
    a_task.abort();
    b_task.abort();
}