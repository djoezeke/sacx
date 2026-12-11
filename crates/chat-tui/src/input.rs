//! Everything between the keyboard and the application: filtering raw key
//! events, the single-line editor, input history and command completion.

use std::collections::VecDeque;

use chat_crypto::MAX_PAYLOAD_LEN;
use crossterm::event::{Event, KeyEvent, KeyEventKind};
use zeroize::{Zeroize, Zeroizing};

use crate::command::{self, COMMANDS, CommandSpec};

/// Returns the key event if it should produce input.
///
/// Windows terminals report a key press *and* a key release for every stroke;
/// treating both as input types every character twice. Presses and auto-repeat
/// (a held key) count, releases do not.
pub fn actionable_key(event: &Event) -> Option<&KeyEvent> {
    match event {
        Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
            Some(key)
        }
        _ => None,
    }
}

/// A single-line input buffer that never reallocates, so typed text is not
/// left behind in freed memory. It holds at most one frame's worth of text.
pub struct Editor {
    buffer: Zeroizing<String>,
    /// Byte offset, always on a character boundary.
    cursor: usize,
}

impl Default for Editor {
    fn default() -> Self {
        Self {
            buffer: Zeroizing::new(String::with_capacity(MAX_PAYLOAD_LEN)),
            cursor: 0,
        }
    }
}

impl Editor {
    pub fn text(&self) -> &str {
        &self.buffer
    }

    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    pub fn before_cursor(&self) -> &str {
        &self.buffer[..self.cursor]
    }

    /// Inserts a character unless it would no longer fit in one frame.
    pub fn insert(&mut self, c: char) {
        if !c.is_control()
            && !crate::text::is_deceptive(c)
            && self.buffer.len() + c.len_utf8() <= MAX_PAYLOAD_LEN
        {
            self.buffer.insert(self.cursor, c);
            self.cursor += c.len_utf8();
        }
    }

    /// Replaces the whole line and puts the cursor at the end.
    pub fn set(&mut self, text: &str) {
        self.clear();
        text.chars().for_each(|c| self.insert(c));
    }

    pub fn backspace(&mut self) {
        if self.left() {
            self.delete();
        }
    }

    pub fn delete(&mut self) {
        if self.cursor < self.buffer.len() {
            self.buffer.remove(self.cursor);
        }
    }

    /// Deletes the word before the cursor, as Ctrl-W does in a shell.
    pub fn delete_word(&mut self) {
        while self.before_cursor().ends_with(char::is_whitespace) {
            self.backspace();
        }
        while self
            .before_cursor()
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_whitespace())
        {
            self.backspace();
        }
    }

    /// Moves left; returns whether it could.
    pub fn left(&mut self) -> bool {
        match self.before_cursor().chars().next_back() {
            Some(c) => {
                self.cursor -= c.len_utf8();
                true
            }
            None => false,
        }
    }

    pub fn right(&mut self) {
        if let Some(c) = self.buffer[self.cursor..].chars().next() {
            self.cursor += c.len_utf8();
        }
    }

    pub fn home(&mut self) {
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.cursor = self.buffer.len();
    }

    pub fn clear(&mut self) {
        // `String::zeroize` wipes the whole allocation and keeps its capacity.
        self.buffer.zeroize();
        self.cursor = 0;
    }
}

const HISTORY_LIMIT: usize = 50;

/// Earlier input, recalled with Up and Down. Held in memory only.
#[derive(Default)]
pub struct History {
    entries: VecDeque<Zeroizing<String>>,
    /// Index of the entry being shown, or `None` when editing a fresh line.
    cursor: Option<usize>,
    /// What was being typed before recall started.
    draft: Zeroizing<String>,
}

impl History {
    /// Remembers a line. Blank lines and immediate repeats are skipped.
    pub fn push(&mut self, line: &str) {
        self.cursor = None;
        if line.trim().is_empty()
            || self
                .entries
                .back()
                .is_some_and(|last| last.as_str() == line)
        {
            return;
        }
        if self.entries.len() == HISTORY_LIMIT {
            self.entries.pop_front();
        }
        self.entries.push_back(Zeroizing::new(line.to_owned()));
    }

    /// Whether an earlier entry is currently on screen.
    pub fn navigating(&self) -> bool {
        self.cursor.is_some()
    }

    /// Ends recall, e.g. because the user edited the recalled text.
    pub fn stop(&mut self) {
        self.cursor = None;
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.draft.zeroize();
        self.cursor = None;
    }

    /// The next older entry; `current` is kept as the draft on the first step.
    pub fn older(&mut self, current: &str) -> Option<&str> {
        let last = self.entries.len().checked_sub(1)?;
        let index = match self.cursor {
            None => {
                self.draft.zeroize();
                self.draft.push_str(current);
                last
            }
            Some(index) => index.saturating_sub(1),
        };
        self.cursor = Some(index);
        self.entries.get(index).map(|entry| entry.as_str())
    }

    /// The next newer entry, ending with the draft.
    pub fn newer(&mut self) -> Option<&str> {
        let index = self.cursor?;
        if index + 1 < self.entries.len() {
            self.cursor = Some(index + 1);
            self.entries.get(index + 1).map(|entry| entry.as_str())
        } else {
            self.cursor = None;
            Some(self.draft.as_str())
        }
    }
}

/// Rows of suggestions shown at once.
pub const MAX_ROWS: usize = 6;
/// Peer addresses remembered for `/connect` completion.
pub const RECENT_LIMIT: usize = 5;

/// One entry in the suggestion list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    pub label: String,
    pub detail: String,
    /// The whole input line once this suggestion is accepted.
    pub insert: String,
    /// True when accepting it leaves a line that can run as it is.
    pub finished: bool,
}

/// Offers slash commands as you type, and recent addresses after `/connect`.
#[derive(Default)]
pub struct CommandCompleter {
    suggestions: Vec<Suggestion>,
    selected: usize,
    last_input: String,
    /// Suggestions stay hidden while the input is exactly this.
    dismissed_for: Option<String>,
}

impl CommandCompleter {
    /// Recomputes the list for the current input. Call after every change.
    pub fn update(&mut self, input: &str, recent: &[String]) {
        if input != self.last_input {
            self.selected = 0;
            self.last_input = input.to_owned();
        }
        self.suggestions = if self.dismissed_for.as_deref() == Some(input) {
            Vec::new()
        } else {
            suggest(input, recent)
        };
        self.selected = self.selected.min(self.suggestions.len().saturating_sub(1));
    }

    /// Hides the list until the input changes.
    pub fn dismiss(&mut self, input: &str) {
        self.dismissed_for = Some(input.to_owned());
        self.suggestions.clear();
    }

    pub fn visible(&self) -> bool {
        !self.suggestions.is_empty()
    }

    pub fn selected_suggestion(&self) -> Option<&Suggestion> {
        self.suggestions.get(self.selected)
    }

    /// The rows to draw and the index of the highlighted one within them.
    pub fn window(&self) -> (&[Suggestion], usize) {
        let start = (self.selected + 1).saturating_sub(MAX_ROWS);
        let end = (start + MAX_ROWS).min(self.suggestions.len());
        (&self.suggestions[start..end], self.selected - start)
    }

    /// Total suggestions, which may exceed what the window shows.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.suggestions.len()
    }

    /// Moves the highlight, wrapping around.
    pub fn cycle(&mut self, direction: isize) {
        let count = self.suggestions.len();
        if count > 0 {
            let next = self.selected as isize + direction;
            self.selected = next.rem_euclid(count as isize) as usize;
        }
    }
}

fn suggest(input: &str, recent: &[String]) -> Vec<Suggestion> {
    // `//text` is an escaped message, not a command.
    if !input.starts_with('/') || input.starts_with("//") {
        return Vec::new();
    }
    match input.split_once(char::is_whitespace) {
        None => suggest_commands(input),
        Some(("/connect", argument)) => {
            let typed = argument.trim_start();
            recent
                .iter()
                .filter(|address| address.starts_with(typed))
                .map(|address| Suggestion {
                    label: address.clone(),
                    detail: "recent address (this session only)".to_owned(),
                    insert: format!("/connect {address}"),
                    finished: true,
                })
                .collect()
        }
        Some(_) => Vec::new(),
    }
}

fn suggest_commands(token: &str) -> Vec<Suggestion> {
    let prefix = |command: &&CommandSpec| command.name.starts_with(token);
    let mut matches: Vec<&CommandSpec> = COMMANDS.iter().filter(prefix).collect();
    if matches.is_empty() {
        // Forgive a skipped letter: /cnt finds /connect. A destructive command
        // is only ever offered for the start of its own name, so a slip such
        // as /p or /wp cannot lead to it.
        matches = COMMANDS
            .iter()
            .filter(|command| !command.destructive && is_subsequence(token, command.name))
            .collect();
    }
    matches
        .into_iter()
        .map(|command| Suggestion {
            label: command.usage.to_owned(),
            detail: command.description.to_owned(),
            insert: if command.takes_argument {
                format!("{} ", command.name)
            } else {
                command.name.to_owned()
            },
            // Enter on a partial name must not fire a destructive command.
            finished: !command.takes_argument && (!command.destructive || command.name == token),
        })
        .collect()
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut remaining = haystack.chars();
    needle.chars().all(|c| remaining.any(|h| h == c))
}

/// The command the line is in the middle of giving arguments to, for the hint
/// shown under the prompt.
pub fn argument_hint(input: &str) -> Option<&'static CommandSpec> {
    let (name, _) = input.split_once(char::is_whitespace)?;
    command::find(name).filter(|command| command.takes_argument)
}

#[cfg(test)]
mod tests {
    use crossterm::event::{KeyCode, KeyModifiers};

    use super::*;

    fn key(kind: KeyEventKind) -> Event {
        Event::Key(KeyEvent::new_with_kind(
            KeyCode::Char('x'),
            KeyModifiers::NONE,
            kind,
        ))
    }

    #[test]
    fn a_keystroke_is_one_character_even_when_the_release_is_reported() {
        assert!(actionable_key(&key(KeyEventKind::Press)).is_some());
        assert!(actionable_key(&key(KeyEventKind::Repeat)).is_some());
        assert!(actionable_key(&key(KeyEventKind::Release)).is_none());
        assert!(actionable_key(&Event::FocusGained).is_none());
    }

    #[test]
    fn edits_multibyte_text() {
        let mut editor = Editor::default();
        "héllo".chars().for_each(|c| editor.insert(c));
        editor.home();
        editor.right();
        editor.delete();
        editor.insert('e');
        editor.end();
        editor.backspace();
        assert_eq!(editor.text(), "hell");
        editor.set("one two  ");
        editor.delete_word();
        assert_eq!(editor.text(), "one ");
        editor.delete_word();
        editor.delete_word();
        assert!(editor.is_empty());
    }

    #[test]
    fn stops_at_the_frame_limit_without_reallocating() {
        let mut editor = Editor::default();
        let capacity = editor.buffer.capacity();
        for _ in 0..2_000 {
            editor.insert('€');
        }
        assert!(editor.text().len() <= MAX_PAYLOAD_LEN);
        editor.set(&"y".repeat(5_000));
        assert_eq!(editor.text().len(), MAX_PAYLOAD_LEN);
        assert_eq!(editor.buffer.capacity(), capacity);
        editor.clear();
        assert_eq!(editor.text(), "");
        assert_eq!(editor.buffer.capacity(), capacity);
    }

    #[test]
    fn history_walks_back_and_forward_and_restores_the_draft() {
        let mut history = History::default();
        assert_eq!(history.older("draft"), None);
        for line in ["one", "two", "two", "", "three"] {
            history.push(line);
        }
        assert_eq!(history.older("half typed"), Some("three"));
        assert_eq!(history.older("ignored"), Some("two"));
        assert_eq!(history.older("ignored"), Some("one"));
        assert_eq!(history.older("ignored"), Some("one"));
        assert_eq!(history.newer(), Some("two"));
        assert_eq!(history.newer(), Some("three"));
        assert_eq!(history.newer(), Some("half typed"));
        assert!(!history.navigating());
        assert_eq!(history.newer(), None);
    }

    #[test]
    fn history_is_bounded_and_clearable() {
        let mut history = History::default();
        for i in 0..200 {
            history.push(&i.to_string());
        }
        assert_eq!(history.entries.len(), HISTORY_LIMIT);
        assert_eq!(history.older(""), Some("199"));
        history.clear();
        assert_eq!(history.older(""), None);
    }

    fn labels(completer: &CommandCompleter) -> Vec<&str> {
        completer
            .window()
            .0
            .iter()
            .map(|s| s.label.as_str())
            .collect()
    }

    #[test]
    fn slash_lists_every_command_and_typing_narrows_it() {
        let mut completer = CommandCompleter::default();
        completer.update("/", &[]);
        assert_eq!(completer.len(), COMMANDS.len());
        assert_eq!(completer.window().0.len(), MAX_ROWS);

        completer.update("/con", &[]);
        assert_eq!(labels(&completer), ["/connect <ip:port>"]);
        let selected = completer.selected_suggestion().unwrap();
        assert_eq!(selected.insert, "/connect ");
        assert!(!selected.finished, "it still needs an address");

        completer.update("/b", &[]);
        let selected = completer.selected_suggestion().unwrap();
        assert_eq!(
            (selected.insert.as_str(), selected.finished),
            ("/burn", true)
        );

        // A skipped letter is forgiven; the closest-by-table-order match is first.
        completer.update("/cnt", &[]);
        assert_eq!(labels(&completer), ["/connect <ip:port>", "/disconnect"]);
        completer.update("/zzz", &[]);
        assert!(!completer.visible());
    }

    #[test]
    fn plain_text_and_escaped_slashes_get_no_suggestions() {
        let mut completer = CommandCompleter::default();
        for input in ["", "hello", "hi /burn", "//shrug", "/burn now"] {
            completer.update(input, &[]);
            assert!(!completer.visible(), "{input:?}");
        }
    }

    #[test]
    fn a_partial_wipe_is_never_ready_to_run() {
        let mut completer = CommandCompleter::default();
        completer.update("/w", &[]);
        let partial = completer.selected_suggestion().unwrap();
        assert_eq!(partial.insert, "/wipe");
        assert!(!partial.finished);
        completer.update("/wipe", &[]);
        assert!(completer.selected_suggestion().unwrap().finished);
    }

    #[test]
    fn a_slip_of_the_fingers_never_suggests_wipe() {
        let mut completer = CommandCompleter::default();
        // All of these are subsequences of "/wipe" or typo-adjacent to it.
        for input in ["/p", "/pe", "/wp", "/wie", "/we", "/ip"] {
            completer.update(input, &[]);
            let offered = completer
                .selected_suggestion()
                .is_some_and(|suggestion| suggestion.insert == "/wipe");
            assert!(!offered, "{input:?} must not lead to /wipe");
        }
        // Its own prefix still does, because that is what the user typed.
        completer.update("/wi", &[]);
        assert_eq!(completer.selected_suggestion().unwrap().insert, "/wipe");
    }

    #[test]
    fn the_line_refuses_invisible_and_overriding_characters() {
        let mut editor = Editor::default();
        for c in "a\u{202e}b\u{200b}c\u{feff}d\u{e0041}e".chars() {
            editor.insert(c);
        }
        assert_eq!(editor.text(), "abcde");
        // Joiners that real text needs are kept.
        editor.insert('\u{200c}');
        assert_eq!(editor.text(), "abcde\u{200c}");
    }

    #[test]
    fn selection_wraps_and_the_window_follows_it() {
        let mut completer = CommandCompleter::default();
        completer.update("/", &[]);
        completer.cycle(-1);
        let (rows, highlighted) = completer.window();
        assert_eq!(rows.last().unwrap().insert, "/quit");
        assert_eq!(highlighted, rows.len() - 1);
        completer.cycle(1);
        assert_eq!(completer.window().1, 0);
        assert_eq!(completer.selected_suggestion().unwrap().insert, "/connect ");
    }

    #[test]
    fn dismissal_lasts_until_the_input_changes() {
        let mut completer = CommandCompleter::default();
        completer.update("/b", &[]);
        completer.dismiss("/b");
        completer.update("/b", &[]);
        assert!(!completer.visible());
        completer.update("/bu", &[]);
        assert!(completer.visible());
    }

    #[test]
    fn connect_offers_recent_addresses_only() {
        let recent = vec!["10.0.0.2:7777".to_owned(), "192.168.1.9:7777".to_owned()];
        let mut completer = CommandCompleter::default();
        completer.update("/connect ", &recent);
        assert_eq!(labels(&completer), ["10.0.0.2:7777", "192.168.1.9:7777"]);
        completer.update("/connect 19", &recent);
        let only = completer.selected_suggestion().unwrap();
        assert_eq!(only.insert, "/connect 192.168.1.9:7777");
        assert!(only.finished);
        completer.update("/connect 8", &recent);
        assert!(!completer.visible());
        completer.update("/verify ", &recent);
        assert!(!completer.visible());
    }

    #[test]
    fn argument_hint_names_the_command_being_filled_in() {
        assert_eq!(
            argument_hint("/verify ama").unwrap().usage,
            "/verify <alias>"
        );
        assert!(argument_hint("/verify").is_none());
        assert!(argument_hint("/burn now").is_none());
        assert!(argument_hint("hello there").is_none());
    }
}
