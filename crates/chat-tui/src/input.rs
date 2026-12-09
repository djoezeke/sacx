// crates/chat-tui/src/input.rs
use crossterm::event::{Event, KeyEvent, KeyEventKind};

#[derive(Clone, Copy, Debug)]
pub struct CommandSpec {
    pub name: &'static str,
    pub usage: &'static str,
    pub description: &'static str,
    pub takes_argument: bool,
}

pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "/connect",
        usage: "/connect <ip:port>",
        description: "Connect to a peer",
        takes_argument: true,
    },
    CommandSpec {
        name: "/verify",
        usage: "/verify <alias>",
        description: "Trust this peer identity",
        takes_argument: true,
    },
    CommandSpec {
        name: "/burn",
        usage: "/burn",
        description: "Toggle 30-second messages",
        takes_argument: false,
    },
    CommandSpec {
        name: "/wipe",
        usage: "/wipe",
        description: "Delete saved messages",
        takes_argument: false,
    },
    CommandSpec {
        name: "/help",
        usage: "/help",
        description: "Show available commands",
        takes_argument: false,
    },
    CommandSpec {
        name: "/quit",
        usage: "/quit",
        description: "Exit the application",
        takes_argument: false,
    },
];

#[derive(Default)]
pub struct CommandCompleter {
    matches: Vec<&'static CommandSpec>,
    selected: usize,
}

impl CommandCompleter {
    pub fn update(&mut self, input: &str) {
        let Some(token_end) = input.find(char::is_whitespace).or(Some(input.len())) else {
            self.matches.clear();
            return;
        };
        if token_end != input.len() || !input.starts_with('/') {
            self.matches.clear();
            self.selected = 0;
            return;
        }
        let token = &input[..token_end];
        self.matches = COMMANDS
            .iter()
            .filter(|command| command.name.starts_with(token))
            .collect();
        self.selected = 0;
    }

    pub fn visible(&self) -> bool {
        !self.matches.is_empty()
    }

    pub fn matches(&self) -> &[&'static CommandSpec] {
        &self.matches
    }

    pub fn selected(&self) -> usize {
        self.selected
    }

    pub fn cycle(&mut self, direction: i32) {
        if !self.matches.is_empty() {
            self.selected =
                (self.selected as i32 + direction).rem_euclid(self.matches.len() as i32) as usize;
        }
    }

    pub fn complete(&self, input: &str) -> Option<String> {
        let command = self.matches.get(self.selected)?;
        let token_end = input.find(char::is_whitespace).unwrap_or(input.len());
        let suffix = &input[token_end..];
        let argument_space = if suffix.is_empty() && command.takes_argument {
            " "
        } else {
            ""
        };
        Some(format!("{}{}{}", command.name, suffix, argument_space))
    }
}

pub fn actionable_key(event: &Event) -> Option<&KeyEvent> {
    match event {
        Event::Key(key) if key.kind == KeyEventKind::Press => Some(key),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[test]
    fn ignores_os_key_repeat_and_release_events() {
        let repeated = Event::Key(KeyEvent::new_with_kind(
            KeyCode::Char('x'),
            KeyModifiers::NONE,
            KeyEventKind::Repeat,
        ));
        let released = Event::Key(KeyEvent::new_with_kind(
            KeyCode::Char('x'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        ));
        let pressed = Event::Key(KeyEvent::new_with_kind(
            KeyCode::Char('x'),
            KeyModifiers::NONE,
            KeyEventKind::Press,
        ));

        assert!(actionable_key(&repeated).is_none());
        assert!(actionable_key(&released).is_none());
        assert!(actionable_key(&pressed).is_some());
    }

    #[test]
    fn completes_slash_commands_and_cycles_matching_options() {
        let mut completer = CommandCompleter::default();
        completer.update("/con");
        assert_eq!(completer.complete("/con").as_deref(), Some("/connect "));

        completer.update("/b");
        assert_eq!(completer.matches().len(), 1);
        assert_eq!(completer.complete("/b").as_deref(), Some("/burn"));

        completer.update("/v");
        assert_eq!(completer.complete("/v").as_deref(), Some("/verify "));
    }
}
