// crates/chat-tui/src/theme.rs
use ratatui::style::{Color, Modifier, Style};

pub const ACCENT: Color = Color::Rgb(217, 119, 87);
pub const GREEN: Color = Color::Rgb(132, 180, 145);
pub const AMBER: Color = Color::Rgb(226, 180, 104);
pub const RED: Color = Color::Rgb(218, 112, 105);
pub const MUTED: Color = Color::Rgb(135, 132, 128);
pub const BG: Color = Color::Rgb(24, 23, 22);
pub const SURFACE: Color = Color::Rgb(37, 35, 33);
pub const TEXT: Color = Color::Rgb(232, 228, 222);
pub const SOFT: Color = Color::Rgb(184, 178, 169);

pub fn accent_style() -> Style {
    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
}

pub fn you_style() -> Style {
    Style::default().fg(GREEN).add_modifier(Modifier::BOLD)
}

pub fn peer_style() -> Style {
    Style::default().fg(SOFT).add_modifier(Modifier::BOLD)
}

pub fn burn_style() -> Style {
    Style::default().fg(AMBER).add_modifier(Modifier::BOLD)
}

pub fn system_style() -> Style {
    Style::default().fg(MUTED)
}

pub fn input_border() -> Style {
    Style::default().fg(ACCENT)
}
