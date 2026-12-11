//! Application state and the rules that connect UI, storage and network.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use chat_crypto::{PublicIdentity, Role};
use chat_net::{MessageKind, NetCommand, NetError, NetEvent, PeerInfo};
use chat_storage::{Sender, Vault};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::command::{self, COMMANDS, Input, SHORTCUTS};
use crate::input::{CommandCompleter, Editor, History, RECENT_LIMIT, actionable_key};

/// How long an ephemeral message stays in memory.
pub const BURN_TTL: Duration = Duration::from_secs(30);
const HISTORY_LIMIT: u32 = 500;
/// Lines kept in memory before the oldest are discarded.
const MAX_ENTRIES: usize = 2_000;
/// Connections turned away are mentioned at most this often, so that someone
/// hammering the port cannot push the real conversation out of the pane.
const REJECTION_NOTICE_GAP: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Author {
    You,
    Peer,
    System,
    Error,
}

/// One item in the chat pane.
pub struct Entry {
    pub author: Author,
    pub body: Zeroizing<String>,
    /// Set for ephemeral messages.
    pub expires: Option<Instant>,
}

pub struct ConnectedPeer {
    pub info: PeerInfo,
    pub alias: Option<String>,
    pub verified: bool,
}

pub enum Link {
    Idle,
    Dialing(SocketAddr),
    Connected(Box<ConnectedPeer>),
}

/// Chat pane position, shared between drawing and key handling.
#[derive(Default)]
pub struct Scroll {
    /// First visible line, or `None` to follow the newest message.
    pub top: Option<usize>,
    /// Filled in by the last draw.
    pub total_lines: usize,
    pub height: usize,
}

impl Scroll {
    fn max_top(&self) -> usize {
        self.total_lines.saturating_sub(self.height)
    }

    fn up(&mut self, lines: usize) {
        let from = self.top.unwrap_or_else(|| self.max_top());
        if self.max_top() > 0 {
            self.top = Some(from.saturating_sub(lines));
        }
    }

    fn down(&mut self, lines: usize) {
        if let Some(top) = self.top {
            let next = top + lines;
            self.top = (next < self.max_top()).then_some(next);
        }
    }
}

pub struct App {
    pub bind: SocketAddr,
    pub identity: PublicIdentity,
    pub entries: VecDeque<Entry>,
    pub link: Link,
    pub burn: bool,
    pub editor: Editor,
    pub completer: CommandCompleter,
    pub scroll: Scroll,
    pub quit: bool,
    history: History,
    /// Addresses dialled during this run, newest first. Never written to disk.
    recent: Vec<String>,
    /// When a turned-away connection was last mentioned, and how many have
    /// been left out of the pane since.
    rejection_noted: Option<Instant>,
    rejections_hidden: u32,
    vault: Vault,
    network: mpsc::Sender<NetCommand>,
}

impl App {
    pub fn new(
        bind: SocketAddr,
        identity: PublicIdentity,
        vault: Vault,
        network: mpsc::Sender<NetCommand>,
    ) -> Self {
        let mut app = Self {
            bind,
            identity,
            entries: VecDeque::new(),
            link: Link::Idle,
            burn: false,
            editor: Editor::default(),
            completer: CommandCompleter::default(),
            scroll: Scroll::default(),
            quit: false,
            history: History::default(),
            recent: Vec::new(),
            rejection_noted: None,
            rejections_hidden: 0,
            vault,
            network,
        };
        app.system(
            "Type /connect <ip:port> to dial a peer, or wait for one to dial you.".to_owned(),
        );
        app.system("Type / to see every command. Tab completes, Esc quits.".to_owned());
        if bind.ip().is_unspecified() {
            app.error(
                "Listening on every interface: anyone who can reach this port can try to connect."
                    .to_owned(),
            );
        }
        app
    }

    fn push(&mut self, author: Author, body: Zeroizing<String>, expires: Option<Instant>) {
        if self.entries.len() >= MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry {
            author,
            body,
            expires,
        });
    }

    fn system(&mut self, text: String) {
        self.push(Author::System, Zeroizing::new(text), None);
    }

    fn error(&mut self, text: String) {
        self.push(Author::Error, Zeroizing::new(text), None);
    }

    /// Drops ephemeral messages whose time is up; their text is zeroed.
    pub fn purge_expired(&mut self, now: Instant) {
        self.entries
            .retain(|entry| entry.expires.is_none_or(|expires| expires > now));
    }

    /// Hands a command to the node without ever blocking the UI.
    fn command_network(&mut self, command: NetCommand) -> bool {
        let sent = self.network.try_send(command).is_ok();
        if !sent {
            self.error("The network task is busy or has stopped; try again.".to_owned());
        }
        sent
    }

    fn refresh_suggestions(&mut self) {
        self.completer.update(self.editor.text(), &self.recent);
    }

    pub async fn on_terminal_event(&mut self, event: Event) {
        if let Some(key) = actionable_key(&event) {
            self.on_key(*key).await;
        } else if let Event::Paste(text) = event {
            let text = Zeroizing::new(text);
            self.history.stop();
            // A multi-line paste must not turn into several sends.
            for c in text.trim().chars() {
                self.editor
                    .insert(if c == '\n' || c == '\t' { ' ' } else { c });
            }
        }
        self.refresh_suggestions();
    }

    async fn on_key(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let page = self.scroll.height.saturating_sub(1).max(1);
        match key.code {
            KeyCode::Esc if self.completer.visible() => self.completer.dismiss(self.editor.text()),
            KeyCode::Esc => self.quit = true,
            // Raw mode swallows SIGINT, so Ctrl-C has to be handled here.
            KeyCode::Char('c') if control => {
                if self.editor.is_empty() {
                    self.quit = true;
                } else {
                    self.editor.clear();
                }
            }
            KeyCode::Char('d') if control && self.editor.is_empty() => self.quit = true,
            KeyCode::Char('u') if control => self.editor.clear(),
            KeyCode::Char('w') if control => self.editor.delete_word(),
            KeyCode::Char('a') if control => self.editor.home(),
            KeyCode::Char('e') if control => self.editor.end(),
            // AltGr arrives as Ctrl+Alt and produces ordinary characters.
            KeyCode::Char(c) if !control || key.modifiers.contains(KeyModifiers::ALT) => {
                self.history.stop();
                self.editor.insert(c);
            }
            KeyCode::Backspace => {
                self.history.stop();
                self.editor.backspace();
            }
            KeyCode::Delete => {
                self.history.stop();
                self.editor.delete();
            }
            KeyCode::Left => {
                self.editor.left();
            }
            KeyCode::Right => self.editor.right(),
            KeyCode::Home => self.editor.home(),
            KeyCode::End => self.editor.end(),
            KeyCode::Tab => {
                self.accept_suggestion();
            }
            KeyCode::BackTab => self.completer.cycle(-1),
            KeyCode::Up => self.up(),
            KeyCode::Down => self.down(),
            KeyCode::PageUp => self.scroll.up(page),
            KeyCode::PageDown => self.scroll.down(page),
            KeyCode::Enter => self.submit().await,
            _ => {}
        }
    }

    /// Up picks the previous suggestion, or recalls earlier input from an
    /// empty line.
    fn up(&mut self) {
        if self.completer.visible() {
            self.completer.cycle(-1);
        } else if self.editor.is_empty() || self.history.navigating() {
            let recalled = self
                .history
                .older(self.editor.text())
                .map(|line| Zeroizing::new(line.to_owned()));
            self.recall(recalled);
        }
    }

    fn down(&mut self) {
        if self.completer.visible() {
            self.completer.cycle(1);
        } else if self.history.navigating() {
            let recalled = self
                .history
                .newer()
                .map(|line| Zeroizing::new(line.to_owned()));
            self.recall(recalled);
        }
    }

    fn recall(&mut self, line: Option<Zeroizing<String>>) {
        if let Some(line) = line {
            self.editor.set(&line);
            // A recalled command should not pop its suggestions open again.
            self.completer.dismiss(self.editor.text());
        }
    }

    /// Replaces the line with the highlighted suggestion. Returns whether it
    /// changed anything.
    fn accept_suggestion(&mut self) -> bool {
        let Some(suggestion) = self.completer.selected_suggestion().cloned() else {
            return false;
        };
        if suggestion.insert == self.editor.text() {
            return false;
        }
        self.history.stop();
        self.editor.set(&suggestion.insert);
        self.refresh_suggestions();
        true
    }

    /// Acts on the input line. Text that could not be sent stays in the box.
    pub async fn submit(&mut self) {
        // Enter on a highlighted suggestion completes it first, and goes on to
        // run it only if it is ready to run as it stands.
        if let Some(suggestion) = self.completer.selected_suggestion().cloned()
            && self.accept_suggestion()
            && !suggestion.finished
        {
            return;
        }
        if self.editor.text().trim().is_empty() {
            return;
        }
        let line = Zeroizing::new(self.editor.text().to_owned());
        self.scroll.top = None;
        // Not recallable: ephemeral text, which must not outlive its 30
        // seconds, and /wipe, which one stray Up and Enter must not repeat.
        // Decided on what the line turned out to be, not on how it starts:
        // "//secret" is a message, and in burn mode an ephemeral one.
        let recallable;
        let done = match command::parse(&line) {
            Err(message) => {
                recallable = false;
                self.error(message);
                false
            }
            Ok(Input::Message(text)) => {
                recallable = !self.burn;
                self.send_message(text)
            }
            Ok(input) => {
                recallable = !matches!(input, Input::Wipe);
                self.run_command(input).await;
                true
            }
        };
        if done {
            if recallable {
                self.history.push(&line);
            }
            self.editor.clear();
        }
        self.history.stop();
        self.refresh_suggestions();
    }

    fn send_message(&mut self, text: &str) -> bool {
        let Link::Connected(peer) = &self.link else {
            self.error("Not connected. Use /connect <ip:port>.".to_owned());
            return false;
        };
        let command = NetCommand::Send {
            session: peer.info.session,
            kind: if self.burn {
                MessageKind::Burn
            } else {
                MessageKind::Chat
            },
            body: Zeroizing::new(text.to_owned()),
        };
        // It appears in the pane once the node reports it written.
        self.command_network(command)
    }

    async fn run_command(&mut self, input: Input<'_>) {
        match input {
            Input::Message(_) => {}
            Input::Quit => self.quit = true,
            Input::Help => self.help(),
            Input::Connect(address) => match self.link {
                Link::Idle => {
                    if self.command_network(NetCommand::Connect(address)) {
                        self.link = Link::Dialing(address);
                        self.remember_address(address);
                        self.system(format!("Dialing {address}…"));
                    }
                }
                Link::Dialing(_) => {
                    self.error("Already dialing. /disconnect to cancel.".to_owned());
                }
                Link::Connected(_) => {
                    self.error("Already connected. /disconnect first.".to_owned());
                }
            },
            Input::Disconnect => {
                if matches!(self.link, Link::Idle) {
                    self.error("Not connected.".to_owned());
                } else {
                    self.command_network(NetCommand::Disconnect);
                }
            }
            Input::Burn => {
                self.burn = !self.burn;
                self.system(if self.burn {
                    "Burn mode ON: messages you send vanish after 30s on both sides and are not saved."
                        .to_owned()
                } else {
                    "Burn mode OFF.".to_owned()
                });
            }
            Input::Wipe => self.wipe().await,
            Input::Verify(alias) => self.verify(alias).await,
            Input::Fingerprint => {
                self.system(format!("You:  {}", self.identity.grouped_fingerprint()));
                if let Link::Connected(peer) = &self.link {
                    let theirs = peer.info.identity.grouped_fingerprint();
                    self.system(format!("Peer: {theirs}"));
                }
            }
        }
    }

    fn help(&mut self) {
        for command in COMMANDS {
            self.system(format!("{:<20}{}", command.usage, command.description));
        }
        for (keys, action) in SHORTCUTS {
            self.system(format!("{keys:<20}{action}"));
        }
    }

    fn remember_address(&mut self, address: SocketAddr) {
        let address = address.to_string();
        self.recent.retain(|known| *known != address);
        self.recent.insert(0, address);
        self.recent.truncate(RECENT_LIMIT);
    }

    async fn wipe(&mut self) {
        match self.vault.wipe_all_messages().await {
            Ok(count) => {
                self.entries.clear();
                self.history.clear();
                self.scroll.top = None;
                self.system(format!(
                    "Wiped {count} saved message(s) from this device. Your peer keeps their own copy."
                ));
            }
            Err(error) => self.error(format!("Wipe failed or is incomplete: {error}")),
        }
    }

    async fn verify(&mut self, alias: &str) {
        let Link::Connected(peer) = &self.link else {
            self.error("Connect to the peer you want to verify first.".to_owned());
            return;
        };
        let identity = peer.info.identity;
        let fingerprint = identity.fingerprint();

        // A familiar name on an unfamiliar key is worth shouting about.
        let reused = match self.vault.fingerprints_for_alias(alias).await {
            Ok(known) => known.iter().any(|other| *other != fingerprint),
            Err(error) => {
                self.error(format!("Could not read contacts: {error}"));
                return;
            }
        };
        if let Err(error) = self.vault.save_contact(&fingerprint, alias, true).await {
            self.error(format!("Could not save contact: {error}"));
            return;
        }
        if let Link::Connected(peer) = &mut self.link {
            peer.alias = Some(alias.to_owned());
            peer.verified = true;
        }
        if reused {
            self.error(format!(
                "WARNING: '{alias}' is also saved for a DIFFERENT key. If you did not expect a new key, stop and check with them."
            ));
        }
        self.system(format!(
            "Marked '{alias}' as verified: {}",
            identity.grouped_fingerprint()
        ));
    }

    pub async fn on_net_event(&mut self, event: NetEvent) {
        match event {
            NetEvent::Connected(info) => self.on_connected(info).await,
            NetEvent::ConnectFailed { address, error } => {
                if matches!(self.link, Link::Dialing(dialing) if dialing == address) {
                    self.link = Link::Idle;
                }
                match error {
                    NetError::Cancelled => self.system(format!("Cancelled dial to {address}.")),
                    error => self.error(format!("Could not connect to {address}: {error}")),
                }
            }
            NetEvent::InboundRejected { address, error } => {
                self.note_rejection(address, &error);
            }
            NetEvent::Message {
                session,
                kind,
                body,
            } => self.record(session, Author::Peer, kind, body).await,
            NetEvent::Sent {
                session,
                kind,
                body,
            } => self.record(session, Author::You, kind, body).await,
            NetEvent::SendFailed { error } => self.error(format!("Message not sent: {error}")),
            NetEvent::CoverTraffic { .. } => {}
            NetEvent::Disconnected { session, error } => {
                if matches!(&self.link, Link::Connected(p) if p.info.session == session) {
                    self.link = Link::Idle;
                    match error {
                        None => self.system("Disconnected.".to_owned()),
                        Some(error) => self.error(format!("Disconnected: {error}")),
                    }
                }
            }
        }
    }

    /// Mentions a turned-away connection, but not more than once in a while.
    fn note_rejection(&mut self, address: SocketAddr, error: &NetError) {
        let now = Instant::now();
        let due = self
            .rejection_noted
            .is_none_or(|at| now.duration_since(at) >= REJECTION_NOTICE_GAP);
        if !due {
            self.rejections_hidden = self.rejections_hidden.saturating_add(1);
            return;
        }
        let hidden = std::mem::take(&mut self.rejections_hidden);
        self.rejection_noted = Some(now);
        let more = if hidden > 0 {
            format!(" ({hidden} more since the last notice)")
        } else {
            String::new()
        };
        self.system(format!("Turned away {address}: {error}{more}"));
    }

    async fn on_connected(&mut self, info: PeerInfo) {
        let fingerprint = info.identity.fingerprint();

        // Never show one peer's conversation alongside another's.
        self.entries
            .retain(|e| matches!(e.author, Author::System | Author::Error));
        self.scroll.top = None;

        // Someone dialled us while a line was half typed. That line was meant
        // for somebody else, so it must not go to them on the next Enter.
        let unsolicited = info.role == Role::Responder && !self.editor.is_empty();
        if unsolicited {
            self.editor.clear();
            self.history.stop();
            self.refresh_suggestions();
        }

        let contact = match self.vault.get_contact(&fingerprint).await {
            Ok(contact) => contact,
            Err(error) => {
                self.error(format!("Could not read contacts: {error}"));
                None
            }
        };
        match self.vault.load_history(&fingerprint, HISTORY_LIMIT).await {
            Ok(history) => {
                for message in history {
                    let author = match message.sender {
                        Sender::Me => Author::You,
                        Sender::Peer => Author::Peer,
                    };
                    self.push(author, message.body, None);
                }
            }
            Err(error) => self.error(format!("Could not load history: {error}")),
        }

        let (alias, verified) = match contact {
            Some(contact) => (Some(contact.alias), contact.verified),
            None => (None, false),
        };
        self.system(format!(
            "Secure session with {}. Safety code {}.",
            info.address, info.safety_number
        ));
        match &alias {
            Some(alias) if verified => {
                self.system(format!("This is your verified contact '{alias}'."));
            }
            _ => self.error(
                "UNVERIFIED peer. Compare the safety code over a trusted channel (use /fingerprint if it matters), then /verify <alias>."
                    .to_owned(),
            ),
        }
        if unsolicited {
            self.error(
                "This peer connected to you while you were typing. Your unsent line was cleared so that it is not sent to them by mistake."
                    .to_owned(),
            );
        }
        self.link = Link::Connected(Box::new(ConnectedPeer {
            info,
            alias,
            verified,
        }));
    }

    /// Shows a message and, unless it is ephemeral, stores it.
    async fn record(
        &mut self,
        session: u64,
        author: Author,
        kind: MessageKind,
        body: Zeroizing<String>,
    ) {
        let Link::Connected(peer) = &self.link else {
            return;
        };
        if peer.info.session != session {
            return;
        }
        match kind {
            MessageKind::Burn => {
                self.push(author, body, Some(Instant::now() + BURN_TTL));
            }
            MessageKind::Chat => {
                let fingerprint = peer.info.identity.fingerprint();
                let sender = if author == Author::You {
                    Sender::Me
                } else {
                    Sender::Peer
                };
                let saved = self.vault.save_message(&fingerprint, sender, &body).await;
                self.push(author, body, None);
                if let Err(error) = saved {
                    self.error(format!("Message could not be saved: {error}"));
                }
            }
        }
    }
}

/// Shared by the unit tests of this module and of `ui`.
#[cfg(test)]
pub mod testing {
    use chat_crypto::{Identity, Role, SafetyNumber};

    use super::*;

    pub struct Harness {
        pub app: App,
        pub commands: mpsc::Receiver<NetCommand>,
        pub vault: Vault,
        _dir: tempfile::TempDir,
    }

    pub async fn harness() -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::generate().unwrap();
        let vault = Vault::open(&dir.path().join("v.db"), identity.storage_key().unwrap())
            .await
            .unwrap();
        let (network, commands) = mpsc::channel(16);
        let app = App::new(
            "127.0.0.1:7777".parse().unwrap(),
            identity.public(),
            vault.clone(),
            network,
        );
        Harness {
            app,
            commands,
            vault,
            _dir: dir,
        }
    }

    pub fn peer_info(app: &App, session: u64) -> PeerInfo {
        let identity = Identity::generate().unwrap().public();
        PeerInfo {
            session,
            identity,
            safety_number: SafetyNumber::compute(&app.identity, &identity),
            address: "127.0.0.1:9".parse().unwrap(),
            role: Role::Initiator,
        }
    }
}

#[cfg(test)]
mod tests {
    use crossterm::event::KeyEventKind;

    use super::testing::*;
    use super::*;

    async fn type_line(app: &mut App, line: &str) {
        for c in line.chars() {
            press(app, KeyCode::Char(c)).await;
        }
        press(app, KeyCode::Enter).await;
    }

    async fn press(app: &mut App, code: KeyCode) {
        key(app, code, KeyModifiers::NONE, KeyEventKind::Press).await;
    }

    async fn key(app: &mut App, code: KeyCode, modifiers: KeyModifiers, kind: KeyEventKind) {
        let event = Event::Key(KeyEvent::new_with_kind(code, modifiers, kind));
        app.on_terminal_event(event).await;
    }

    fn chat(app: &App) -> Vec<&str> {
        app.entries
            .iter()
            .filter(|e| matches!(e.author, Author::You | Author::Peer))
            .map(|e| e.body.as_str())
            .collect()
    }

    fn message(session: u64, kind: MessageKind, text: &str) -> NetEvent {
        NetEvent::Message {
            session,
            kind,
            body: Zeroizing::new(text.to_owned()),
        }
    }

    async fn connected(h: &mut Harness, session: u64) -> PeerInfo {
        let info = peer_info(&h.app, session);
        h.app.on_net_event(NetEvent::Connected(info.clone())).await;
        info
    }

    #[tokio::test]
    async fn each_keystroke_types_one_character_even_with_release_events() {
        // Windows reports Press then Release for every stroke; this used to
        // double everything that was typed.
        let mut h = harness().await;
        for c in "hello".chars() {
            key(
                &mut h.app,
                KeyCode::Char(c),
                KeyModifiers::NONE,
                KeyEventKind::Press,
            )
            .await;
            key(
                &mut h.app,
                KeyCode::Char(c),
                KeyModifiers::NONE,
                KeyEventKind::Release,
            )
            .await;
        }
        assert_eq!(h.app.editor.text(), "hello");
        // A held key auto-repeats, and that is wanted.
        key(
            &mut h.app,
            KeyCode::Backspace,
            KeyModifiers::NONE,
            KeyEventKind::Press,
        )
        .await;
        key(
            &mut h.app,
            KeyCode::Backspace,
            KeyModifiers::NONE,
            KeyEventKind::Repeat,
        )
        .await;
        key(
            &mut h.app,
            KeyCode::Backspace,
            KeyModifiers::NONE,
            KeyEventKind::Release,
        )
        .await;
        assert_eq!(h.app.editor.text(), "hel");
    }

    #[tokio::test]
    async fn sending_does_not_repeat_the_message() {
        let mut h = harness().await;
        connected(&mut h, 1).await;
        for c in "once".chars() {
            key(
                &mut h.app,
                KeyCode::Char(c),
                KeyModifiers::NONE,
                KeyEventKind::Press,
            )
            .await;
            key(
                &mut h.app,
                KeyCode::Char(c),
                KeyModifiers::NONE,
                KeyEventKind::Release,
            )
            .await;
        }
        key(
            &mut h.app,
            KeyCode::Enter,
            KeyModifiers::NONE,
            KeyEventKind::Press,
        )
        .await;
        key(
            &mut h.app,
            KeyCode::Enter,
            KeyModifiers::NONE,
            KeyEventKind::Release,
        )
        .await;
        assert!(matches!(
            h.commands.try_recv(),
            Ok(NetCommand::Send { ref body, .. }) if body.as_str() == "once"
        ));
        assert!(h.commands.try_recv().is_err(), "sent twice");
        assert!(h.app.editor.is_empty());
    }

    #[tokio::test]
    async fn chat_is_saved_but_burn_is_not_and_expires() {
        let mut h = harness().await;
        let info = connected(&mut h, 1).await;
        let fingerprint = info.identity.fingerprint();

        h.app
            .on_net_event(message(1, MessageKind::Chat, "keep"))
            .await;
        h.app
            .on_net_event(message(1, MessageKind::Burn, "vanish"))
            .await;
        h.app
            .on_net_event(NetEvent::Sent {
                session: 1,
                kind: MessageKind::Burn,
                body: Zeroizing::new("mine too".to_owned()),
            })
            .await;
        assert_eq!(chat(&h.app), ["keep", "vanish", "mine too"]);

        let saved = h.vault.load_history(&fingerprint, 10).await.unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].body.as_str(), "keep");

        h.app
            .purge_expired(Instant::now() + BURN_TTL - Duration::from_secs(1));
        assert_eq!(chat(&h.app).len(), 3);
        h.app
            .purge_expired(Instant::now() + BURN_TTL + Duration::from_secs(1));
        assert_eq!(chat(&h.app), ["keep"]);
    }

    #[tokio::test]
    async fn burn_toggle_changes_the_kind_of_outgoing_messages() {
        let mut h = harness().await;
        connected(&mut h, 7).await;

        for (line, expected) in [("one", MessageKind::Chat), ("two", MessageKind::Burn)] {
            type_line(&mut h.app, line).await;
            match h.commands.try_recv().unwrap() {
                NetCommand::Send {
                    session,
                    kind,
                    body,
                } => assert_eq!((session, kind, body.as_str()), (7, expected, line)),
                _ => panic!("expected Send"),
            }
            type_line(&mut h.app, "/burn").await;
        }
        assert!(!h.app.burn);
    }

    #[tokio::test]
    async fn unsent_text_stays_in_the_box_and_typos_are_not_sent() {
        let mut h = harness().await;
        type_line(&mut h.app, "too early").await;
        assert_eq!(h.app.editor.text(), "too early");

        h.app.editor.clear();
        connected(&mut h, 1).await;
        type_line(&mut h.app, "/brun").await;
        assert!(h.commands.try_recv().is_err());
        assert_eq!(h.app.editor.text(), "/brun");
    }

    #[tokio::test]
    async fn wipe_clears_the_vault_the_screen_and_recall() {
        let mut h = harness().await;
        let info = connected(&mut h, 1).await;
        h.app
            .on_net_event(message(1, MessageKind::Chat, "secret"))
            .await;
        type_line(&mut h.app, "remember me").await;
        let _ = h.commands.try_recv();

        type_line(&mut h.app, "/wipe").await;
        assert!(chat(&h.app).is_empty());
        assert!(
            h.vault
                .load_history(&info.identity.fingerprint(), 10)
                .await
                .unwrap()
                .is_empty()
        );
        press(&mut h.app, KeyCode::Up).await;
        assert!(h.app.editor.is_empty(), "recall list survived /wipe");
    }

    #[tokio::test]
    async fn verify_is_remembered_across_sessions_with_history() {
        let mut h = harness().await;
        let info = connected(&mut h, 1).await;
        h.app
            .on_net_event(message(1, MessageKind::Chat, "earlier"))
            .await;
        type_line(&mut h.app, "/verify kofi").await;
        h.app
            .on_net_event(NetEvent::Disconnected {
                session: 1,
                error: None,
            })
            .await;

        // A different peer must not see the previous conversation.
        connected(&mut h, 2).await;
        assert!(chat(&h.app).is_empty());
        type_line(&mut h.app, "/verify kofi").await;
        assert!(
            h.app
                .entries
                .iter()
                .any(|e| e.author == Author::Error && e.body.contains("DIFFERENT key"))
        );
        h.app
            .on_net_event(NetEvent::Disconnected {
                session: 2,
                error: None,
            })
            .await;

        let again = PeerInfo { session: 3, ..info };
        h.app.on_net_event(NetEvent::Connected(again)).await;
        assert_eq!(chat(&h.app), ["earlier"]);
        let Link::Connected(peer) = &h.app.link else {
            panic!("not connected");
        };
        assert!(peer.verified);
        assert_eq!(peer.alias.as_deref(), Some("kofi"));
    }

    #[tokio::test]
    async fn typing_a_slash_opens_suggestions_and_tab_completes() {
        let mut h = harness().await;
        press(&mut h.app, KeyCode::Char('/')).await;
        assert!(h.app.completer.visible());
        assert_eq!(h.app.completer.len(), COMMANDS.len());

        press(&mut h.app, KeyCode::Char('v')).await;
        assert_eq!(h.app.completer.len(), 1);
        press(&mut h.app, KeyCode::Tab).await;
        assert_eq!(h.app.editor.text(), "/verify ");
        // With an argument to type, there is nothing more to suggest.
        assert!(!h.app.completer.visible());
    }

    #[tokio::test]
    async fn up_and_down_pick_a_suggestion_and_enter_takes_it() {
        let mut h = harness().await;
        connected(&mut h, 1).await;
        press(&mut h.app, KeyCode::Char('/')).await;
        press(&mut h.app, KeyCode::Down).await;
        press(&mut h.app, KeyCode::Down).await;
        press(&mut h.app, KeyCode::Up).await;
        // connect, verify, burn: one down from verify is burn after two downs and one up.
        assert_eq!(
            h.app.completer.selected_suggestion().unwrap().insert,
            "/verify "
        );
        press(&mut h.app, KeyCode::Down).await;
        assert_eq!(
            h.app.completer.selected_suggestion().unwrap().insert,
            "/burn"
        );
        press(&mut h.app, KeyCode::Enter).await;
        assert!(h.app.burn, "a finished command runs on Enter");
        assert!(h.app.editor.is_empty());
    }

    #[tokio::test]
    async fn enter_on_a_partial_name_completes_without_running_it() {
        let mut h = harness().await;
        type_line(&mut h.app, "/con").await;
        assert_eq!(h.app.editor.text(), "/connect ");
        assert!(h.commands.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_partial_wipe_needs_a_second_enter() {
        let mut h = harness().await;
        let info = connected(&mut h, 1).await;
        h.app
            .on_net_event(message(1, MessageKind::Chat, "precious"))
            .await;
        type_line(&mut h.app, "/w").await;
        assert_eq!(h.app.editor.text(), "/wipe");
        assert_eq!(
            h.vault
                .load_history(&info.identity.fingerprint(), 10)
                .await
                .unwrap()
                .len(),
            1,
            "wiped by a single Enter on /w"
        );
        press(&mut h.app, KeyCode::Enter).await;
        assert!(chat(&h.app).is_empty());
    }

    #[tokio::test]
    async fn esc_closes_suggestions_before_it_quits() {
        let mut h = harness().await;
        press(&mut h.app, KeyCode::Char('/')).await;
        press(&mut h.app, KeyCode::Esc).await;
        assert!(!h.app.completer.visible());
        assert!(!h.app.quit);
        assert_eq!(h.app.editor.text(), "/");
        press(&mut h.app, KeyCode::Char('b')).await;
        assert!(h.app.completer.visible(), "typing reopens suggestions");
        press(&mut h.app, KeyCode::Esc).await;
        press(&mut h.app, KeyCode::Esc).await;
        assert!(h.app.quit);
    }

    #[tokio::test]
    async fn ctrl_c_clears_the_line_then_quits() {
        let mut h = harness().await;
        press(&mut h.app, KeyCode::Char('x')).await;
        key(
            &mut h.app,
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
            KeyEventKind::Press,
        )
        .await;
        assert!(h.app.editor.is_empty() && !h.app.quit);
        key(
            &mut h.app,
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
            KeyEventKind::Press,
        )
        .await;
        assert!(h.app.quit);
    }

    #[tokio::test]
    async fn up_recalls_earlier_lines_but_never_burn_text() {
        let mut h = harness().await;
        connected(&mut h, 1).await;
        type_line(&mut h.app, "first").await;
        type_line(&mut h.app, "second").await;
        type_line(&mut h.app, "/burn").await;
        type_line(&mut h.app, "ephemeral secret").await;
        type_line(&mut h.app, "/burn").await;
        while h.commands.try_recv().is_ok() {}

        let mut recalled = Vec::new();
        for _ in 0..5 {
            press(&mut h.app, KeyCode::Up).await;
            recalled.push(h.app.editor.text().to_owned());
        }
        assert!(!recalled.iter().any(|line| line.contains("ephemeral")));
        assert_eq!(recalled[0], "/burn");
        assert!(recalled.contains(&"second".to_owned()));
        assert_eq!(recalled.last().unwrap(), "first");
        // Down returns to the empty line that was there before.
        for _ in 0..10 {
            press(&mut h.app, KeyCode::Down).await;
        }
        assert!(h.app.editor.is_empty());
    }

    #[tokio::test]
    async fn a_burn_message_that_starts_with_a_slash_is_not_recallable_either() {
        let mut h = harness().await;
        connected(&mut h, 1).await;
        type_line(&mut h.app, "/burn").await;
        // "//" escapes the slash, so this is ephemeral text, not a command.
        type_line(&mut h.app, "//burn-secret-hunter2").await;
        type_line(&mut h.app, "/burn").await;
        while h.commands.try_recv().is_ok() {}

        for _ in 0..6 {
            press(&mut h.app, KeyCode::Up).await;
            assert!(
                !h.app.editor.text().contains("hunter2"),
                "burn text came back from the recall list"
            );
        }
    }

    #[tokio::test]
    async fn a_flood_of_turned_away_connections_leaves_the_chat_alone() {
        let mut h = harness().await;
        connected(&mut h, 1).await;
        h.app
            .on_net_event(NetEvent::Message {
                session: 1,
                kind: MessageKind::Burn,
                body: Zeroizing::new("hello from the real peer".to_owned()),
            })
            .await;
        for i in 0..2_000u32 {
            h.app
                .on_net_event(NetEvent::InboundRejected {
                    address: format!("203.0.113.9:{}", 1024 + i).parse().unwrap(),
                    error: NetError::AlreadyConnected,
                })
                .await;
        }
        let notices = h
            .app
            .entries
            .iter()
            .filter(|e| e.body.starts_with("Turned away"))
            .count();
        assert_eq!(notices, 1, "one notice, not one per connection");
        assert!(
            h.app.entries.iter().any(|e| e.author == Author::Peer),
            "the peer's message was pushed out of the pane"
        );
    }

    #[tokio::test]
    async fn a_peer_who_dials_in_never_receives_a_half_typed_line() {
        let mut h = harness().await;
        for c in "the password is hunter2".chars() {
            press(&mut h.app, KeyCode::Char(c)).await;
        }
        let mut info = peer_info(&h.app, 1);
        info.role = Role::Responder;
        h.app.on_net_event(NetEvent::Connected(info)).await;

        assert!(h.app.editor.is_empty(), "the line survived the new session");
        press(&mut h.app, KeyCode::Enter).await;
        let sent = std::iter::from_fn(|| h.commands.try_recv().ok()).count();
        assert_eq!(sent, 0, "something was sent to the stranger");
        assert!(
            h.app
                .entries
                .iter()
                .any(|e| e.body.contains("Your unsent line was cleared")),
            "the user is told why the line vanished"
        );
    }

    #[tokio::test]
    async fn a_line_typed_while_dialling_stays_for_the_peer_you_chose() {
        let mut h = harness().await;
        for c in "hello".chars() {
            press(&mut h.app, KeyCode::Char(c)).await;
        }
        // We dialled, so the peer is the one this line was for.
        h.app
            .on_net_event(NetEvent::Connected(peer_info(&h.app, 1)))
            .await;
        assert_eq!(h.app.editor.text(), "hello");
    }

    #[tokio::test]
    async fn connect_remembers_addresses_for_this_run() {
        let mut h = harness().await;
        type_line(&mut h.app, "/connect 10.0.0.2:7777").await;
        h.app
            .on_net_event(NetEvent::ConnectFailed {
                address: "10.0.0.2:7777".parse().unwrap(),
                error: NetError::HandshakeTimeout,
            })
            .await;
        for c in "/connect ".chars() {
            press(&mut h.app, KeyCode::Char(c)).await;
        }
        let suggestion = h.app.completer.selected_suggestion().unwrap();
        assert_eq!(suggestion.insert, "/connect 10.0.0.2:7777");
        press(&mut h.app, KeyCode::Enter).await;
        assert!(matches!(h.commands.try_recv(), Ok(NetCommand::Connect(_))));
    }

    #[tokio::test]
    async fn pasted_text_never_sends_by_itself() {
        let mut h = harness().await;
        connected(&mut h, 1).await;
        h.app
            .on_terminal_event(Event::Paste("line one\nline two\t!".to_owned()))
            .await;
        assert_eq!(h.app.editor.text(), "line one line two !");
        assert!(h.commands.try_recv().is_err());
    }
}
