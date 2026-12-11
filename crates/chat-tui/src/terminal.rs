//! Entering and, above all, reliably leaving the full-screen terminal mode.

use std::io::{self, Stdout, Write, stdout};

use crossterm::cursor::Show;
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use crossterm::terminal::{
    Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

/// Restores the terminal when dropped, including on early returns.
pub struct Session {
    pub terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl Session {
    pub fn enter() -> io::Result<Self> {
        install_panic_hook();
        let setup = || {
            enable_raw_mode()?;
            execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste)?;
            Terminal::new(CrosstermBackend::new(stdout()))
        };
        match setup() {
            Ok(terminal) => Ok(Self { terminal }),
            Err(error) => {
                restore();
                Err(error)
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        restore();
    }
}

/// Safe to call more than once. Errors are ignored: there is nothing useful to
/// do if the terminal will not accept the reset.
fn restore() {
    let _ = disable_raw_mode();
    let _ = write_reset(&mut stdout());
}

/// The escape sequences that undo [`Session::enter`], in the order that leaves
/// the user's shell exactly as it was.
fn write_reset(out: &mut impl Write) -> io::Result<()> {
    // The alternate screen is blanked first: most terminals discard it on
    // leaving, but not all do, and it may hold ephemeral messages.
    execute!(
        out,
        DisableBracketedPaste,
        Clear(ClearType::All),
        LeaveAlternateScreen,
        Show
    )
}

/// Restores the terminal before the panic message is printed, then exits: a
/// panic on a background task would otherwise leave the UI running against a
/// terminal that is no longer set up for it.
fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore();
        default(info);
        std::process::exit(101);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_leaves_the_alternate_screen_and_shows_the_cursor() {
        let mut bytes = Vec::new();
        write_reset(&mut bytes).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        for (what, sequence) in [
            ("bracketed paste off", "\x1b[?2004l"),
            ("leave alternate screen", "\x1b[?1049l"),
            ("show cursor", "\x1b[?25h"),
        ] {
            assert!(text.contains(sequence), "missing {what}: {text:?}");
        }
        let blank = text.find("\x1b[2J").expect("screen not blanked");
        let leave = text.find("\x1b[?1049l").unwrap();
        assert!(
            blank < leave,
            "the screen must be blanked before it is left"
        );
    }

    #[test]
    fn the_panic_hook_restores_before_the_panic_message_is_printed() {
        // The ordering is what keeps the message readable, so pin it in the
        // source: `restore()` must come before the default hook runs.
        let source = include_str!("terminal.rs");
        let hook = &source[source.find("fn install_panic_hook").unwrap()..];
        let restore = hook.find("restore();").unwrap();
        let default = hook.find("default(info);").unwrap();
        assert!(restore < default);
    }
}
