//! `p2p-chat` (sacx): server-free, end-to-end encrypted peer-to-peer terminal chat.

mod app;
mod command;
mod input;
mod terminal;
mod text;
mod theme;
mod ui;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chat_crypto::{CryptoError, Identity, KdfParams};
use chat_net::{NetCommand, NetConfig, NetEvent};
use chat_storage::{StorageError, Vault};
use clap::Parser;
use crossterm::event::EventStream;
use futures::StreamExt;
use tokio::sync::mpsc::Receiver;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};
use zeroize::Zeroizing;

use crate::app::App;

const IDENTITY_FILE: &str = "identity.key";
const VAULT_FILE: &str = "vault.db";
const MIN_PASSPHRASE_CHARS: usize = 8;
const TICK: Duration = Duration::from_millis(250);
/// Network events handled between two redraws.
const MAX_EVENT_BATCH: usize = 64;

#[derive(Parser)]
#[command(name = "p2p-chat", version, about)]
struct Cli {
    /// Address to listen on for incoming peers
    #[arg(short, long, default_value = "127.0.0.1:7777")]
    bind: SocketAddr,

    /// Where the identity key and message vault live
    #[arg(short, long, env = "SACX_DATA_DIR")]
    data_dir: Option<PathBuf>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = match cli.data_dir {
        Some(dir) => dir,
        None => dirs::data_dir()
            .context("no data directory on this system; pass --data-dir")?
            .join("sacx"),
    };
    create_private_dir(&data_dir)
        .with_context(|| format!("cannot create {}", data_dir.display()))?;

    // Prompting and Argon2id are blocking work, done before the runtime exists.
    let identity = Arc::new(unlock_identity(&data_dir.join(IDENTITY_FILE))?);

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?
        .block_on(run(cli.bind, &data_dir, identity))
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

fn prompt(label: &str) -> Result<Zeroizing<String>> {
    rpassword::prompt_password(label)
        .map(Zeroizing::new)
        .context("cannot read the passphrase")
}

fn unlock_identity(path: &Path) -> Result<Identity> {
    if path
        .try_exists()
        .context("cannot access the identity file")?
    {
        for attempt in 1..=3 {
            match Identity::load(path, &prompt("Passphrase: ")?) {
                Err(CryptoError::WrongPassphrase) if attempt < 3 => {
                    eprintln!("Wrong passphrase, try again.");
                }
                result => return result.context("cannot unlock the identity"),
            }
        }
        bail!("cannot unlock the identity");
    }

    eprintln!("No identity found. Creating one at {}", path.display());
    eprintln!("The passphrase cannot be recovered if you forget it.");
    let first = prompt("New passphrase: ")?;
    if first.chars().count() < MIN_PASSPHRASE_CHARS {
        bail!("use at least {MIN_PASSPHRASE_CHARS} characters");
    }
    if *first != *prompt("Repeat passphrase: ")? {
        bail!("the passphrases do not match");
    }
    let identity = Identity::generate().context("cannot generate an identity")?;
    identity
        .save(path, &first, KdfParams::default())
        .context("cannot save the identity")?;
    eprintln!(
        "Your fingerprint: {}",
        identity.public().grouped_fingerprint()
    );
    Ok(identity)
}

async fn run(bind: SocketAddr, data_dir: &Path, identity: Arc<Identity>) -> Result<()> {
    let vault_path = data_dir.join(VAULT_FILE);
    let vault = match Vault::open(&vault_path, identity.storage_key()?).await {
        Err(StorageError::Unlock) => bail!(
            "{} belongs to a different identity or is damaged; move it aside to start a new one",
            vault_path.display()
        ),
        other => other.context("cannot open the message vault")?,
    };

    let public = identity.public();
    let (node, mut network_events) = chat_net::start(bind, identity, NetConfig::default()).await?;
    let mut app = App::new(node.local_addr, public, vault, node.commands.clone());

    let outcome = event_loop(&mut app, &mut network_events).await;

    // Let the node flush queued messages, and record the ones it sends.
    let _ = node.commands.send(NetCommand::Shutdown).await;
    let _ = timeout(Duration::from_secs(4), async {
        while let Some(event) = network_events.recv().await {
            app.on_net_event(event).await;
        }
    })
    .await;
    drop(network_events);
    let _ = timeout(Duration::from_secs(2), node.task).await;

    outcome
}

/// Runs the UI until the user quits. The terminal is restored on return.
async fn event_loop(app: &mut App, network_events: &mut Receiver<NetEvent>) -> Result<()> {
    let mut screen = terminal::Session::enter().context("cannot set up the terminal")?;
    let mut keys = EventStream::new();
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut stop = StopSignals::new().context("cannot install signal handlers")?;

    while !app.quit {
        app.purge_expired(Instant::now());
        screen
            .terminal
            .draw(|frame| ui::draw(frame, app))
            .context("cannot draw to the terminal")?;

        tokio::select! {
            event = keys.next() => match event {
                Some(event) => {
                    app.on_terminal_event(event.context("cannot read from the terminal")?).await;
                }
                None => break,
            },
            event = network_events.recv() => match event {
                Some(event) => {
                    app.on_net_event(event).await;
                    // A burst is handled together and drawn once, so a flood
                    // of events cannot force a redraw of the whole pane for
                    // each one. Order is kept; the rest waits for next time.
                    for _ in 1..MAX_EVENT_BATCH {
                        let Ok(event) = network_events.try_recv() else { break };
                        app.on_net_event(event).await;
                    }
                }
                None => bail!("the network task stopped unexpectedly"),
            },
            _ = tick.tick() => {}
            () = stop.recv() => break,
        }
    }
    Ok(())
}

/// SIGTERM and SIGHUP, so that closing the window still shuts down cleanly.
struct StopSignals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
}

impl StopSignals {
    #[cfg(unix)]
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    #[cfg(unix)]
    async fn recv(&mut self) {
        tokio::select! {
            _ = self.terminate.recv() => {}
            _ = self.hangup.recv() => {}
        }
    }

    #[cfg(not(unix))]
    fn new() -> std::io::Result<Self> {
        Ok(Self {})
    }

    #[cfg(not(unix))]
    async fn recv(&mut self) {
        std::future::pending().await
    }
}
