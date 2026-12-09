use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Padding, Paragraph, Wrap},
    Frame,
};
use std::time::Instant;

use crate::{input::CommandCompleter, theme};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Speaker {
    You,
    Peer,
    System,
}

pub struct ChatLine {
    pub speaker: Speaker,
    pub body: String,
    pub burn: bool,
    pub expires_at: Option<Instant>,
}

pub struct App {
    pub bind_address: String,
    pub input: String,
    pub burn_mode: bool,
    pub peer_alias: Option<String>,
    pub peer_fingerprint: Option<String>,
    pub safety_number: Option<String>,
    pub verified: bool,
    pub messages: Vec<ChatLine>,
    pub completer: CommandCompleter,
    pub scroll: u16,
}

impl App {
    pub fn new(bind_address: String) -> Self {
        Self {
            bind_address,
            input: String::new(),
            burn_mode: false,
            peer_alias: None,
            peer_fingerprint: None,
            safety_number: None,
            verified: false,
            messages: Vec::new(),
            completer: CommandCompleter::default(),
            scroll: 0,
        }
    }

    pub fn system(&mut self, body: impl Into<String>) {
        self.push(Speaker::System, body.into(), false);
    }

    pub fn chat(&mut self, speaker: Speaker, body: String, burn: bool) {
        self.push(speaker, body, burn);
    }

    pub fn purge_expired(&mut self) {
        let now = Instant::now();
        self.messages
            .retain(|message| message.expires_at.is_none_or(|expires| expires > now));
    }

    fn push(&mut self, speaker: Speaker, body: String, burn: bool) {
        let expires_at = burn.then(|| Instant::now() + std::time::Duration::from_secs(30));
        self.messages.push(ChatLine {
            speaker,
            body,
            burn,
            expires_at,
        });
        self.scroll = 0;
    }
}

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(theme::BG)), area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(4),
        ])
        .split(area);

    draw_header(frame, chunks[0], app);
    draw_chat(frame, chunks[1], app);
    draw_input(frame, chunks[2], app);

    if app.completer.visible() {
        draw_completions(frame, chunks[2], &app.completer);
    }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let peer = app
        .peer_alias
        .as_deref()
        .or(app.peer_fingerprint.as_deref())
        .unwrap_or("not connected");
    let verification = if app.verified {
        "verified"
    } else {
        "unverified"
    };
    let connection_style = if app.peer_fingerprint.is_some() {
        theme::you_style()
    } else {
        theme::system_style()
    };
    let mut status = vec![
        Span::styled("● ", connection_style),
        Span::styled(peer, connection_style),
    ];
    if app.peer_fingerprint.is_some() {
        status.extend([
            Span::raw("  ·  "),
            Span::styled(
                verification,
                if app.verified {
                    theme::you_style()
                } else {
                    theme::burn_style()
                },
            ),
        ]);
    }
    if app.burn_mode {
        status.extend([
            Span::raw("  ·  "),
            Span::styled("BURN ON", theme::burn_style()),
        ]);
    }

    let lines = vec![
        Line::from(vec![
            Span::styled("sacx", theme::accent_style()),
            Span::styled("  encrypted peer chat", Style::default().fg(theme::SOFT)),
            Span::raw("                                          "),
            Span::styled(format!("bind {}", app.bind_address), theme::system_style()),
        ]),
        Line::from(status),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .style(Style::default().bg(theme::BG))
            .block(
                Block::default()
                    .borders(Borders::BOTTOM)
                    .border_style(Style::default().fg(theme::SURFACE))
                    .padding(Padding::horizontal(2)),
            ),
        area,
    );
}

fn draw_chat(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines = Vec::new();
    for message in app.messages.iter().rev() {
        if message.speaker == Speaker::System {
            lines.push(Line::from(vec![
                Span::styled("·  ", theme::system_style()),
                Span::styled(message.body.as_str(), theme::system_style()),
            ]));
            continue;
        }
        let (label, style) = match message.speaker {
            Speaker::You => ("You", theme::you_style()),
            Speaker::Peer => ("Peer", theme::peer_style()),
            Speaker::System => unreachable!(),
        };
        let mut heading = vec![Span::styled(label, style)];
        if message.burn {
            heading.extend([
                Span::raw("  "),
                Span::styled("BURN 30s", theme::burn_style()),
            ]);
        }
        lines.push(Line::from(heading));
        lines.push(Line::from(vec![Span::styled(
            message.body.as_str(),
            Style::default().fg(theme::TEXT),
        )]));
        lines.push(Line::from(""));
    }

    let content_area = Rect {
        x: area.x.saturating_add(2),
        y: area.y,
        width: area.width.saturating_sub(4),
        height: area.height,
    };
    frame.render_widget(
        Paragraph::new(lines)
            .style(Style::default().fg(theme::TEXT).bg(theme::BG))
            .wrap(Wrap { trim: false })
            .scroll((app.scroll, 0)),
        content_area,
    );
}

fn draw_input(frame: &mut Frame, area: Rect, app: &App) {
    let prompt = Line::from(vec![
        Span::styled("❯ ", theme::accent_style()),
        Span::styled(app.input.as_str(), Style::default().fg(theme::TEXT)),
    ]);
    let footer = Line::from(vec![
        Span::styled(
            "Enter",
            Style::default()
                .fg(theme::SOFT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" send", theme::system_style()),
        Span::raw("   "),
        Span::styled(
            "Tab",
            Style::default()
                .fg(theme::SOFT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" complete", theme::system_style()),
        Span::raw("                                    "),
        Span::styled(
            app.safety_number
                .as_deref()
                .unwrap_or("safety code unavailable"),
            theme::system_style(),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(vec![prompt, footer])
            .style(Style::default().bg(theme::BG))
            .block(
                Block::default()
                    .borders(Borders::TOP)
                    .border_style(theme::input_border())
                    .padding(Padding::horizontal(2)),
            ),
        area,
    );
}

fn draw_completions(frame: &mut Frame, input_area: Rect, completer: &CommandCompleter) {
    let candidates = completer.matches();
    let height = candidates.len().min(6) as u16;
    if height == 0 {
        return;
    }
    let width = input_area.width.saturating_sub(4);
    let area = Rect {
        x: input_area.x.saturating_add(2),
        y: input_area.y.saturating_sub(height),
        width,
        height,
    };
    let lines = candidates
        .iter()
        .take(height as usize)
        .enumerate()
        .map(|(index, command)| {
            let style = if index == completer.selected() {
                Style::default().fg(theme::TEXT).bg(theme::SURFACE)
            } else {
                Style::default().fg(theme::SOFT).bg(theme::BG)
            };
            Line::from(vec![
                Span::styled(format!(" {:<23}", command.usage), style),
                Span::styled(command.description, style),
            ])
        })
        .collect::<Vec<_>>();
    frame.render_widget(
        Paragraph::new(lines).style(Style::default().bg(theme::BG)),
        area,
    );
}
