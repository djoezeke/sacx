//! Drawing, in the style of the Claude CLI: a rounded banner, a transcript led
//! by glyphs rather than boxes, a rounded prompt, and a quiet line underneath
//! that turns into the suggestion list while a slash command is typed.
//!
//! No background colour is ever set, so the terminal's own theme shows
//! through. Reads application state; changes only scroll bookkeeping.

use chat_crypto::MAX_PAYLOAD_LEN;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Margin, Position, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Padding, Paragraph};
use tokio::time::Instant;
use unicode_width::UnicodeWidthStr;

use crate::app::{App, Author, Entry, Link};
use crate::input;
use crate::text::{sanitize, wrap};
use crate::theme;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PROMPT: &str = "❯ ";
const PLACEHOLDER: &str = "Type a message, or / for commands";
/// Longest peer name drawn in front of a message, in characters.
const MAX_NAME_CHARS: usize = 16;
/// Columns that continuation lines of a message are indented by.
const HANGING_INDENT: usize = 3;

pub fn draw(frame: &mut Frame, app: &mut App) {
    let footer_rows = u16::try_from(app.completer.window().0.len().max(1)).unwrap_or(1);
    let [header, chat, prompt, footer] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(1),
        Constraint::Length(3),
        Constraint::Length(footer_rows),
    ])
    .areas(frame.area());
    draw_header(frame, app, header);
    draw_chat(frame, app, chat);
    draw_prompt(frame, app, prompt);
    draw_footer(frame, app, footer);
}

/// A peer's name as shown in front of their messages and in the header.
fn display_name(alias: Option<&str>) -> String {
    let name = sanitize(alias.unwrap_or("Peer"));
    if name.chars().count() > MAX_NAME_CHARS {
        let kept: String = name.chars().take(MAX_NAME_CHARS - 1).collect();
        format!("{kept}…")
    } else {
        name.to_string()
    }
}

fn peer_name(app: &App) -> String {
    match &app.link {
        Link::Connected(peer) => display_name(peer.alias.as_deref()),
        _ => display_name(None),
    }
}

/// `left` flush left and `right` flush right, if both fit.
fn spread(left: Vec<Span<'static>>, right: Vec<Span<'static>>, width: usize) -> Line<'static> {
    let used = |spans: &[Span]| spans.iter().map(|s| s.content.width()).sum::<usize>();
    let (left_width, right_width) = (used(&left), used(&right));
    let mut spans = left;
    if left_width + right_width < width {
        spans.push(Span::raw(" ".repeat(width - left_width - right_width)));
        spans.extend(right);
    }
    Line::from(spans)
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let title = Line::from(vec![
        Span::styled(" ✻ ", theme::accent_style()),
        Span::styled(format!("sacx v{VERSION} "), theme::bold()),
    ]);
    let border = if app.burn {
        theme::border_burn()
    } else {
        theme::border_banner()
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(border)
        .title(title)
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let width = usize::from(inner.width);

    let listening = vec![
        Span::styled("listening on ", theme::muted()),
        Span::styled(app.bind.to_string(), theme::soft()),
    ];
    let burn = if app.burn {
        vec![Span::styled(" BURN ON ", theme::badge_burn())]
    } else {
        Vec::new()
    };
    let lines = vec![spread(listening, burn, width), status_line(app)];
    frame.render_widget(Paragraph::new(lines), inner);
}

/// The connection line. The safety code and badge come before the address so
/// that a narrow terminal clips the address, never the security information.
fn status_line(app: &App) -> Line<'static> {
    match &app.link {
        Link::Idle => Line::from(vec![
            Span::styled("○ ", theme::muted()),
            Span::styled("not connected", theme::muted()),
        ]),
        Link::Dialing(address) => Line::from(vec![
            Span::styled("◌ ", theme::warn_style()),
            Span::styled(format!("dialing {address}…"), theme::warn_style()),
        ]),
        Link::Connected(peer) => {
            let badge = if peer.verified {
                Span::styled("✓ verified", theme::ok_style())
            } else {
                Span::styled("✗ unverified", theme::error_bold())
            };
            Line::from(vec![
                Span::styled("● ", theme::ok_style()),
                Span::styled(display_name(peer.alias.as_deref()), theme::bold()),
                Span::styled("  safety ", theme::muted()),
                Span::styled(peer.info.safety_number.to_string(), theme::accent_style()),
                Span::raw("  "),
                badge,
                Span::styled(format!("  {}", peer.info.address), theme::muted()),
            ])
        }
    }
}

fn draw_chat(frame: &mut Frame, app: &mut App, area: Rect) {
    let pane = area.inner(Margin::new(1, 0));
    let width = usize::from(pane.width);
    let height = usize::from(pane.height);
    let lines = transcript(app, &peer_name(app), width, Instant::now());

    app.scroll.total_lines = lines.len();
    app.scroll.height = height;
    let max_top = lines.len().saturating_sub(height);
    let top = app.scroll.top.map_or(max_top, |top| top.min(max_top));

    let mut visible: Vec<Line> = lines.into_iter().skip(top).take(height).collect();
    if top < max_top
        && let Some(last) = visible.last_mut()
    {
        *last = Line::styled(
            format!("↓ {} more line(s) below · PgDn", max_top - top),
            theme::muted(),
        );
    }
    frame.render_widget(Paragraph::new(visible), pane);
}

/// Every entry laid out for `width` columns, chat messages set off by a blank
/// line and system notes packed tightly.
fn transcript(app: &App, peer: &str, width: usize, now: Instant) -> Vec<Line<'static>> {
    let is_chat = |author: Author| matches!(author, Author::You | Author::Peer);
    let mut lines = Vec::new();
    let mut previous: Option<Author> = None;
    for entry in &app.entries {
        if previous.is_some_and(|before| is_chat(before) || is_chat(entry.author)) {
            lines.push(Line::default());
        }
        lines.extend(entry_lines(entry, peer, width, now));
        previous = Some(entry.author);
    }
    lines
}

/// Lays one entry out with a hanging indent. Continuation lines always start
/// in the indent, so message text can never pass for a new, labelled entry.
fn entry_lines(entry: &Entry, peer: &str, width: usize, now: Instant) -> Vec<Line<'static>> {
    let (mut glyph, mut glyph_style, label, label_style, mut body_style) = match entry.author {
        Author::You => (
            "❯",
            theme::you_style(),
            "You",
            theme::you_style(),
            theme::text(),
        ),
        Author::Peer => (
            "●",
            theme::peer_style(),
            peer,
            theme::peer_style(),
            theme::text(),
        ),
        Author::System => (
            "⎿",
            theme::system_style(),
            "",
            theme::text(),
            theme::system_style(),
        ),
        Author::Error => (
            "⎿",
            theme::error_bold(),
            "",
            theme::text(),
            theme::error_style(),
        ),
    };

    let mut prefix = vec![Span::raw(" ")];
    let mut prefix_width = 3;
    let tag = entry.expires.map(|expires| {
        // Round up, so a fresh message reads 30s.
        let left = expires.saturating_duration_since(now);
        let seconds = left.as_secs() + u64::from(left.subsec_nanos() > 0);
        format!("[BURN {seconds}s] ")
    });
    if tag.is_some() {
        glyph = "◆";
        glyph_style = theme::burn_style();
        body_style = theme::burn_text();
    }
    prefix.push(Span::styled(glyph, glyph_style));
    prefix.push(Span::raw(" "));
    if !label.is_empty() {
        prefix_width += label.width() + 1;
        prefix.push(Span::styled(label.to_owned(), label_style));
        prefix.push(Span::raw(" "));
    }
    if let Some(tag) = tag {
        prefix_width += tag.width();
        prefix.push(Span::styled(tag, theme::burn_style()));
    }

    let body = sanitize(&entry.body);
    // On very narrow terminals the text moves to the next line rather than
    // being squeezed into a few columns.
    let first_width = width.saturating_sub(prefix_width);
    let (head, rest) = if first_width >= 8 {
        let head = wrap(&body, first_width)[0];
        let rest = &body[head.len()..];
        (head, rest.strip_prefix(' ').unwrap_or(rest))
    } else {
        ("", body.as_str())
    };

    prefix.push(Span::styled(head.to_owned(), body_style));
    let mut lines = vec![Line::from(prefix)];
    if !rest.is_empty() {
        let indent = HANGING_INDENT.min(width.saturating_sub(1));
        for part in wrap(rest, width.saturating_sub(indent).max(1)) {
            lines.push(Line::from(vec![
                Span::raw(" ".repeat(indent)),
                Span::styled(part.to_owned(), body_style),
            ]));
        }
    }
    lines
}

fn draw_prompt(frame: &mut Frame, app: &App, area: Rect) {
    let (border, prompt_style) = if app.burn {
        (theme::border_burn(), theme::warn_style())
    } else {
        (theme::border_idle(), theme::accent_style())
    };
    let mut block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(border);
    if app.burn {
        block = block.title(Line::styled(
            " burn mode · vanishes after 30s, never saved ",
            theme::warn_style(),
        ));
    }
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let at = |x: u16, width: u16| Rect::new(inner.x.saturating_add(x), inner.y, width, 1);
    frame.render_widget(Paragraph::new(Span::styled(PROMPT, prompt_style)), at(1, 2));
    let text_area = at(3, inner.width.saturating_sub(4));
    let text_width = usize::from(text_area.width);

    // Scroll sideways to keep the cursor in view.
    let cursor = app.editor.before_cursor().width();
    let offset = (cursor + 1).saturating_sub(text_width.max(1));
    if app.editor.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(PLACEHOLDER, theme::muted())),
            text_area,
        );
    } else {
        let offset = u16::try_from(offset).unwrap_or(u16::MAX);
        frame.render_widget(
            Paragraph::new(app.editor.text()).scroll((0, offset)),
            text_area,
        );
    }
    let column = u16::try_from(cursor - offset).unwrap_or(u16::MAX);
    frame.set_cursor_position(Position::new(
        text_area.x.saturating_add(column),
        text_area.y,
    ));
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    if app.completer.visible() {
        draw_suggestions(frame, app, area);
    } else {
        draw_hint(frame, app, area);
    }
}

fn draw_suggestions(frame: &mut Frame, app: &App, area: Rect) {
    let (rows, selected) = app.completer.window();
    let label_width = rows
        .iter()
        .map(|row| row.label.width())
        .max()
        .unwrap_or(0)
        .min(32);
    let lines: Vec<Line> = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let (label_style, detail_style) = if index == selected {
                (theme::suggestion_style(), theme::soft())
            } else {
                (theme::muted(), theme::system_style())
            };
            let padding = label_width.saturating_sub(row.label.width()) + 2;
            Line::from(vec![
                // Lines up with the text after the prompt.
                Span::raw("    "),
                Span::styled(row.label.clone(), label_style),
                Span::raw(" ".repeat(padding)),
                Span::styled(row.detail.clone(), detail_style),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_hint(frame: &mut Frame, app: &App, area: Rect) {
    let pane = area.inner(Margin::new(2, 0));
    let left = match input::argument_hint(app.editor.text()) {
        Some(command) => vec![
            Span::styled(command.usage, theme::soft()),
            Span::styled(format!("  {}", command.description), theme::muted()),
        ],
        None => vec![Span::styled(hint(app), theme::muted())],
    };
    let right = if app.editor.is_empty() {
        Vec::new()
    } else {
        vec![Span::styled(
            format!("{}/{MAX_PAYLOAD_LEN}", app.editor.text().len()),
            theme::muted(),
        )]
    };
    frame.render_widget(
        Paragraph::new(spread(left, right, usize::from(pane.width))),
        pane,
    );
}

/// What is worth knowing right now, in one line.
fn hint(app: &App) -> &'static str {
    match &app.link {
        Link::Idle => "/connect <ip:port> to dial a peer · / for commands · Esc to quit",
        Link::Dialing(_) => "dialing… · /disconnect to cancel",
        Link::Connected(peer) if !peer.verified => {
            "compare the safety code with your peer, then /verify <alias>"
        }
        Link::Connected(_) if app.burn => "burn mode: messages vanish after 30s and are not saved",
        Link::Connected(_) => "Enter to send · /burn for ephemeral messages · / for commands",
    }
}

#[cfg(test)]
mod tests {
    use chat_net::{MessageKind, NetEvent};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use zeroize::Zeroizing;

    use super::*;
    use crate::app::testing::{Harness, harness, peer_info};

    fn text_of(line: &Line) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    fn entry(author: Author, body: &str, expires: Option<Instant>) -> Entry {
        Entry {
            author,
            body: Zeroizing::new(body.to_owned()),
            expires,
        }
    }

    fn render(app: &mut App, width: u16, height: u16) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..height)
            .map(|y| {
                (0..width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect()
    }

    /// First row at or after `from` that contains `needle`.
    fn row_after(screen: &[String], from: usize, needle: &str) -> usize {
        from + screen[from..]
            .iter()
            .position(|row| row.contains(needle))
            .unwrap_or_else(|| panic!("{needle:?} not below row {from}:\n{}", screen.join("\n")))
    }

    fn row_of(screen: &[String], needle: &str) -> usize {
        screen
            .iter()
            .position(|row| row.contains(needle))
            .unwrap_or_else(|| panic!("{needle:?} not on screen:\n{}", screen.join("\n")))
    }

    async fn connected(h: &mut Harness) -> chat_net::PeerInfo {
        let info = peer_info(&h.app, 1);
        h.app.on_net_event(NetEvent::Connected(info.clone())).await;
        info
    }

    fn type_text(app: &mut App, text: &str) {
        text.chars().for_each(|c| app.editor.insert(c));
        app.completer.update(app.editor.text(), &[]);
    }

    #[tokio::test]
    async fn idle_screen_has_banner_prompt_and_hint() {
        let mut h = harness().await;
        let screen = render(&mut h.app, 80, 24);
        let banner = row_of(&screen, "sacx v");
        assert!(screen[banner].contains('╭'), "rounded banner");
        assert!(screen[row_of(&screen, "listening on 127.0.0.1:7777")].contains('│'));
        row_of(&screen, "not connected");
        let prompt = row_of(&screen, "❯ Type a message");
        assert!(screen[prompt - 1].contains('╭') && screen[prompt + 1].contains('╰'));
        // The welcome note mentions /connect too; the hint is the one below the prompt.
        row_after(&screen, prompt + 2, "/connect <ip:port> to dial a peer ·");
    }

    #[tokio::test]
    async fn slash_opens_the_suggestion_menu_under_the_prompt() {
        let mut h = harness().await;
        type_text(&mut h.app, "/");
        let screen = render(&mut h.app, 80, 24);
        let prompt = row_of(&screen, "❯ /");
        let first = row_after(&screen, prompt + 2, "/connect <ip:port>");
        assert_eq!(first, prompt + 2, "menu starts right under the prompt box");
        row_after(&screen, first, "Dial a peer and start an encrypted session");
        // Six rows at most, and the hint line is replaced rather than kept.
        assert_eq!(
            screen[first..]
                .iter()
                .filter(|row| !row.trim().is_empty())
                .count(),
            6
        );
        assert!(
            !screen[prompt..]
                .iter()
                .any(|row| row.contains("to dial a peer ·"))
        );

        type_text(&mut h.app, "ver");
        let screen = render(&mut h.app, 80, 24);
        let prompt = row_of(&screen, "❯ /ver");
        row_after(&screen, prompt + 2, "/verify <alias>");
        assert!(
            !screen[prompt..]
                .iter()
                .any(|row| row.contains("/connect <ip:port>"))
        );
    }

    #[tokio::test]
    async fn arguments_get_a_usage_hint_instead_of_a_menu() {
        let mut h = harness().await;
        type_text(&mut h.app, "/verify ama");
        let screen = render(&mut h.app, 80, 24);
        row_of(&screen, "❯ /verify ama");
        row_of(&screen, "/verify <alias>  Mark this peer's key");
        row_of(&screen, "11/997");
    }

    #[tokio::test]
    async fn connected_header_shows_safety_code_and_verification_badge() {
        let mut h = harness().await;
        let info = connected(&mut h).await;
        let screen = render(&mut h.app, 100, 24);
        let status = row_of(&screen, &info.safety_number.to_string());
        assert!(screen[status].contains("● Peer"));
        assert!(screen[status].contains("✗ unverified"));
        assert!(screen[status].contains("127.0.0.1:9"));
        row_of(&screen, "compare the safety code");

        type_text(&mut h.app, "/verify kofi");
        h.app.submit().await;
        let screen = render(&mut h.app, 100, 24);
        let status = row_of(&screen, &info.safety_number.to_string());
        assert!(screen[status].contains("● kofi") && screen[status].contains("✓ verified"));
    }

    #[tokio::test]
    async fn burn_mode_and_burning_messages_are_marked() {
        let mut h = harness().await;
        connected(&mut h).await;
        type_text(&mut h.app, "/burn");
        h.app.submit().await;
        h.app
            .on_net_event(NetEvent::Message {
                session: 1,
                kind: MessageKind::Burn,
                body: Zeroizing::new("psst".to_owned()),
            })
            .await;
        let screen = render(&mut h.app, 90, 24);
        assert!(screen[row_of(&screen, "listening on")].contains("BURN ON"));
        row_of(&screen, "burn mode · vanishes after 30s");
        let line = &screen[row_of(&screen, "psst")];
        assert!(line.contains("◆ Peer [BURN 30s] psst") || line.contains("◆ Peer [BURN 29s] psst"));
    }

    #[tokio::test]
    async fn chat_transcript_uses_glyphs_and_separates_messages() {
        let mut h = harness().await;
        connected(&mut h).await;
        for (author, text) in [(Author::You, "hi"), (Author::Peer, "hello")] {
            h.app
                .on_net_event(match author {
                    Author::You => NetEvent::Sent {
                        session: 1,
                        kind: MessageKind::Chat,
                        body: Zeroizing::new(text.to_owned()),
                    },
                    _ => NetEvent::Message {
                        session: 1,
                        kind: MessageKind::Chat,
                        body: Zeroizing::new(text.to_owned()),
                    },
                })
                .await;
        }
        let screen = render(&mut h.app, 80, 24);
        let you = row_of(&screen, "❯ You hi");
        let peer = row_of(&screen, "● Peer hello");
        assert_eq!(peer, you + 2, "one blank line between messages");
        assert!(screen[row_of(&screen, "Secure session with")].contains('⎿'));
    }

    #[tokio::test]
    async fn scrolled_back_pane_says_how_much_is_below() {
        let mut h = harness().await;
        connected(&mut h).await;
        for i in 0..40 {
            h.app
                .on_net_event(NetEvent::Message {
                    session: 1,
                    kind: MessageKind::Chat,
                    body: Zeroizing::new(format!("message {i}")),
                })
                .await;
        }
        let screen = render(&mut h.app, 80, 24);
        row_of(&screen, "message 39");
        assert!(!screen.iter().any(|row| row.contains("more line(s) below")));

        h.app.scroll.top = Some(0);
        let screen = render(&mut h.app, 80, 24);
        row_of(&screen, "more line(s) below · PgDn");
        assert!(!screen.iter().any(|row| row.contains("message 39")));
    }

    #[tokio::test]
    async fn every_size_down_to_nothing_renders_without_panicking() {
        let mut h = harness().await;
        connected(&mut h).await;
        h.app
            .on_net_event(NetEvent::Message {
                session: 1,
                kind: MessageKind::Burn,
                body: Zeroizing::new("漢字 ".repeat(60)),
            })
            .await;
        type_text(&mut h.app, "/");
        for width in 0..=70 {
            for height in 0..=14 {
                render(&mut h.app, width, height);
            }
        }
        h.app.editor.set(&"€".repeat(300));
        for width in [1, 5, 9, 40] {
            render(&mut h.app, width, 24);
        }
    }

    #[test]
    fn a_peer_cannot_forge_a_labelled_line_by_padding() {
        let hostile = format!("hi{}● You said yes", " ".repeat(60));
        let lines = entry_lines(
            &entry(Author::Peer, &hostile, None),
            "Peer",
            40,
            Instant::now(),
        );
        assert!(text_of(&lines[0]).starts_with(" ● Peer hi"));
        assert!(lines.len() > 1);
        for line in &lines[1..] {
            assert!(text_of(line).starts_with("   "), "{:?}", text_of(line));
        }
    }

    #[test]
    fn burn_messages_show_a_countdown() {
        let now = Instant::now();
        let message = entry(Author::You, "poof", Some(now + crate::app::BURN_TTL));
        let lines = entry_lines(&message, "Peer", 60, now);
        assert_eq!(text_of(&lines[0]), " ◆ You [BURN 30s] poof");
    }

    #[test]
    fn narrow_terminals_do_not_lose_text() {
        for width in 1..30 {
            let lines = entry_lines(
                &entry(Author::Error, "abcdefghijklmnop", None),
                "Peer",
                width,
                Instant::now(),
            );
            let joined: String = lines.iter().map(text_of).collect();
            assert!(joined.replace(' ', "").ends_with("abcdefghijklmnop"));
        }
    }

    #[test]
    fn long_names_are_clipped_and_cannot_carry_control_characters() {
        assert_eq!(display_name(Some("Ama")), "Ama");
        assert_eq!(display_name(None), "Peer");
        assert_eq!(
            display_name(Some(&"x".repeat(40))).chars().count(),
            MAX_NAME_CHARS
        );
        assert!(!display_name(Some("a\u{1b}[31mb")).contains('\u{1b}'));
    }
}
