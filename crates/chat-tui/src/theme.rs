//! Colours and styles, modelled on the Claude CLI: a coral accent, muted greys
//! and no forced background, so the terminal's own light or dark theme shows
//! through. The palette degrades to 256 colours, to the 16 ANSI colours, and
//! to bold/dim only when `NO_COLOR` is set.

use std::sync::OnceLock;

use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub accent: Color,
    pub green: Color,
    pub amber: Color,
    pub red: Color,
    pub muted: Color,
    pub soft: Color,
    pub burn: Color,
    pub suggestion: Color,
}

impl Palette {
    const TRUECOLOR: Self = Self {
        accent: Color::Rgb(217, 119, 87),
        green: Color::Rgb(132, 180, 145),
        amber: Color::Rgb(226, 180, 104),
        red: Color::Rgb(218, 112, 105),
        muted: Color::Rgb(136, 136, 136),
        soft: Color::Rgb(184, 178, 169),
        burn: Color::Rgb(197, 134, 192),
        suggestion: Color::Rgb(177, 185, 249),
    };

    const ANSI256: Self = Self {
        accent: Color::Indexed(173),
        green: Color::Indexed(108),
        amber: Color::Indexed(179),
        red: Color::Indexed(167),
        muted: Color::Indexed(245),
        soft: Color::Indexed(250),
        burn: Color::Indexed(176),
        suggestion: Color::Indexed(147),
    };

    const ANSI16: Self = Self {
        accent: Color::LightRed,
        green: Color::Green,
        amber: Color::Yellow,
        red: Color::Red,
        muted: Color::DarkGray,
        soft: Color::Gray,
        burn: Color::Magenta,
        suggestion: Color::LightBlue,
    };

    const MONO: Self = Self {
        accent: Color::Reset,
        green: Color::Reset,
        amber: Color::Reset,
        red: Color::Reset,
        muted: Color::Reset,
        soft: Color::Reset,
        burn: Color::Reset,
        suggestion: Color::Reset,
    };

    /// Picks the richest palette the terminal is likely to render.
    pub fn detect(env: impl Fn(&str) -> Option<String>) -> Self {
        if env("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            return Self::MONO;
        }
        let term = env("TERM").unwrap_or_default();
        if term == "dumb" {
            return Self::MONO;
        }
        let colorterm = env("COLORTERM").unwrap_or_default().to_ascii_lowercase();
        let truecolor = colorterm.contains("truecolor")
            || colorterm.contains("24bit")
            || env("WT_SESSION").is_some()
            || matches!(
                env("TERM_PROGRAM").as_deref(),
                Some("iTerm.app" | "vscode" | "WezTerm" | "ghostty")
            )
            || cfg!(windows);
        if truecolor {
            Self::TRUECOLOR
        } else if term.contains("256") {
            Self::ANSI256
        } else {
            Self::ANSI16
        }
    }
}

fn palette() -> &'static Palette {
    static PALETTE: OnceLock<Palette> = OnceLock::new();
    PALETTE.get_or_init(|| Palette::detect(|key| std::env::var(key).ok()))
}

fn fg(color: Color) -> Style {
    Style::new().fg(color)
}

pub fn text() -> Style {
    Style::new()
}

pub fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}

pub fn accent() -> Style {
    fg(palette().accent)
}

pub fn accent_style() -> Style {
    accent().add_modifier(Modifier::BOLD)
}

pub fn you_style() -> Style {
    fg(palette().green).add_modifier(Modifier::BOLD)
}

pub fn peer_style() -> Style {
    accent_style()
}

pub fn burn_style() -> Style {
    fg(palette().burn).add_modifier(Modifier::BOLD)
}

pub fn burn_text() -> Style {
    fg(palette().burn).add_modifier(Modifier::ITALIC)
}

pub fn system_style() -> Style {
    fg(palette().muted).add_modifier(Modifier::DIM)
}

pub fn muted() -> Style {
    fg(palette().muted)
}

pub fn soft() -> Style {
    fg(palette().soft)
}

pub fn ok_style() -> Style {
    fg(palette().green).add_modifier(Modifier::BOLD)
}

pub fn warn_style() -> Style {
    fg(palette().amber).add_modifier(Modifier::BOLD)
}

pub fn error_style() -> Style {
    fg(palette().red)
}

pub fn error_bold() -> Style {
    error_style().add_modifier(Modifier::BOLD)
}

pub fn suggestion_style() -> Style {
    fg(palette().suggestion).add_modifier(Modifier::BOLD)
}

/// Reverse video keeps the badge readable on any terminal background.
pub fn badge_burn() -> Style {
    fg(palette().amber).add_modifier(Modifier::BOLD | Modifier::REVERSED)
}

pub fn border_idle() -> Style {
    muted()
}

pub fn border_banner() -> Style {
    accent()
}

pub fn border_burn() -> Style {
    fg(palette().amber)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detect(vars: &[(&str, &str)]) -> Palette {
        Palette::detect(|key| {
            vars.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    #[test]
    fn picks_the_richest_palette_the_terminal_supports() {
        if !cfg!(windows) {
            assert_eq!(detect(&[("TERM", "xterm-256color")]), Palette::ANSI256);
            assert_eq!(detect(&[("TERM", "linux")]), Palette::ANSI16);
        }
        assert_eq!(detect(&[("COLORTERM", "truecolor")]), Palette::TRUECOLOR);
        assert_eq!(detect(&[("WT_SESSION", "1")]), Palette::TRUECOLOR);
        assert_eq!(detect(&[("TERM_PROGRAM", "vscode")]), Palette::TRUECOLOR);
    }

    #[test]
    fn no_color_and_dumb_terminals_get_no_colours() {
        let colored = [("COLORTERM", "truecolor")];
        assert_eq!(detect(&[("NO_COLOR", "1"), colored[0]]), Palette::MONO);
        assert_eq!(detect(&[("TERM", "dumb"), colored[0]]), Palette::MONO);
        // An empty NO_COLOR is "unset" per no-color.org.
        assert_eq!(detect(&[("NO_COLOR", ""), colored[0]]), Palette::TRUECOLOR);
    }
}
