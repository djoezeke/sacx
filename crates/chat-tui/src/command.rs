//! The slash commands: one table that drives parsing, `/help` and completion.

use std::net::SocketAddr;

/// Longest alias accepted by `/verify`, in characters.
const MAX_ALIAS_CHARS: usize = 32;

#[derive(Debug)]
pub struct CommandSpec {
    pub name: &'static str,
    pub usage: &'static str,
    pub description: &'static str,
    pub takes_argument: bool,
    /// Never run by Enter on a partial name such as `/w`; the full name must
    /// be typed or completed first.
    pub destructive: bool,
}

pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "/connect",
        usage: "/connect <ip:port>",
        description: "Dial a peer and start an encrypted session",
        takes_argument: true,
        destructive: false,
    },
    CommandSpec {
        name: "/verify",
        usage: "/verify <alias>",
        description: "Mark this peer's key as verified under a nickname",
        takes_argument: true,
        destructive: false,
    },
    CommandSpec {
        name: "/burn",
        usage: "/burn",
        description: "Toggle ephemeral messages (30s, never saved)",
        takes_argument: false,
        destructive: false,
    },
    CommandSpec {
        name: "/wipe",
        usage: "/wipe",
        description: "Delete every saved message on this device",
        takes_argument: false,
        destructive: true,
    },
    CommandSpec {
        name: "/disconnect",
        usage: "/disconnect",
        description: "End the session, or cancel a dial in progress",
        takes_argument: false,
        destructive: false,
    },
    CommandSpec {
        name: "/fingerprint",
        usage: "/fingerprint",
        description: "Show full key fingerprints for comparison",
        takes_argument: false,
        destructive: false,
    },
    CommandSpec {
        name: "/help",
        usage: "/help",
        description: "Show commands and shortcuts",
        takes_argument: false,
        destructive: false,
    },
    CommandSpec {
        name: "/quit",
        usage: "/quit",
        description: "Exit (Esc also works)",
        takes_argument: false,
        destructive: false,
    },
];

pub const SHORTCUTS: &[(&str, &str)] = &[
    ("Enter", "send, or run the highlighted command"),
    ("Tab", "complete the highlighted command"),
    ("Up / Down", "pick a suggestion, or recall earlier input"),
    ("PgUp / PgDn", "scroll the chat"),
    ("Ctrl-U", "clear the line"),
    ("Ctrl-C", "clear the line, then quit"),
    ("Esc", "close suggestions, then quit"),
    ("//text", "send a message that starts with a slash"),
];

pub fn find(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|command| command.name == name)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Input<'a> {
    Message(&'a str),
    Connect(SocketAddr),
    Disconnect,
    Verify(&'a str),
    Fingerprint,
    Burn,
    Wipe,
    Help,
    Quit,
}

/// Anything starting with `/` is a command, so that a mistyped command is
/// reported instead of being sent to the peer.
pub fn parse(line: &str) -> Result<Input<'_>, String> {
    let trimmed = line.trim();
    if trimmed.starts_with("//") {
        // `//text` sends "/text"; the first slash is the escape.
        return Ok(Input::Message(&trimmed[1..]));
    }
    if !trimmed.starts_with('/') {
        return Ok(Input::Message(line));
    }
    let (name, argument) = match trimmed.split_once(char::is_whitespace) {
        Some((name, argument)) => (name, argument.trim()),
        None => (trimmed, ""),
    };
    let bare = |input| {
        if argument.is_empty() {
            Ok(input)
        } else {
            Err(format!("{name} takes no argument"))
        }
    };
    match name {
        "/connect" => argument
            .parse()
            .map(Input::Connect)
            .map_err(|_| "usage: /connect <ip:port>   (an IP address, not a hostname)".to_owned()),
        "/verify" => {
            if argument.is_empty() {
                Err("usage: /verify <alias>".to_owned())
            } else if argument.chars().count() > MAX_ALIAS_CHARS
                || argument != crate::text::sanitize(argument).as_str()
            {
                Err(format!(
                    "an alias is at most {MAX_ALIAS_CHARS} printable characters"
                ))
            } else {
                Ok(Input::Verify(argument))
            }
        }
        "/disconnect" => bare(Input::Disconnect),
        "/fingerprint" => bare(Input::Fingerprint),
        "/burn" => bare(Input::Burn),
        "/wipe" => bare(Input::Wipe),
        "/help" => bare(Input::Help),
        "/quit" => bare(Input::Quit),
        _ => Err("unknown command; try /help".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands_and_messages() {
        assert_eq!(parse("hi there"), Ok(Input::Message("hi there")));
        assert_eq!(parse("//shrug"), Ok(Input::Message("/shrug")));
        assert_eq!(parse("  //shrug "), Ok(Input::Message("/shrug")));
        assert_eq!(
            parse(" /connect 10.0.0.2:7777 "),
            Ok(Input::Connect("10.0.0.2:7777".parse().unwrap()))
        );
        assert!(parse("/connect [::1]:7777").is_ok());
        assert_eq!(
            parse("/verify  Ama Mensah"),
            Ok(Input::Verify("Ama Mensah"))
        );
        assert_eq!(parse("/burn"), Ok(Input::Burn));
        assert_eq!(parse("/quit"), Ok(Input::Quit));
    }

    #[test]
    fn mistakes_are_errors_not_messages() {
        for line in [
            "/brun",
            "/connect",
            "/connect example.com:80",
            "/verify",
            "/wipe please",
            "/verify a\u{202e}b",
        ] {
            assert!(parse(line).is_err(), "{line:?}");
        }
    }

    #[test]
    fn every_command_in_the_table_parses_to_something() {
        for command in COMMANDS {
            assert!(command.name.starts_with('/'));
            assert!(command.usage.starts_with(command.name));
            assert_eq!(command.takes_argument, command.usage.contains('<'));
            let line = match command.name {
                "/connect" => "/connect 127.0.0.1:1",
                "/verify" => "/verify x",
                other => other,
            };
            assert!(parse(line).is_ok(), "{}", command.name);
        }
        // Only /wipe is destructive.
        let destructive: Vec<_> = COMMANDS.iter().filter(|c| c.destructive).collect();
        assert_eq!(destructive.len(), 1);
        assert_eq!(destructive[0].name, "/wipe");
    }
}
