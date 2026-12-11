//! Making untrusted text safe to draw, and wrapping it.

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use zeroize::Zeroizing;

/// Combining marks drawn on one character. Real text needs one or two;
/// "zalgo" stacks dozens and overflows into neighbouring rows.
const MAX_MARKS: usize = 3;

/// Characters that draw nothing, or reorder or disguise the text around them.
///
/// The joiners U+200C and U+200D, and the emoji and text selectors U+FE0E and
/// U+FE0F, are deliberately absent: Persian, Indic scripts and emoji sequences
/// are written with them.
pub fn is_deceptive(c: char) -> bool {
    matches!(c,
        '\u{00ad}'                        // soft hyphen
        | '\u{034f}'                      // combining grapheme joiner
        | '\u{061c}'                      // Arabic letter mark
        | '\u{115f}' | '\u{1160}'         // Hangul fillers
        | '\u{17b4}' | '\u{17b5}'         // Khmer inherent vowels
        | '\u{180b}'..='\u{180f}'         // Mongolian selectors
        | '\u{200b}'                      // zero width space
        | '\u{200e}' | '\u{200f}'         // direction marks
        | '\u{2028}'..='\u{202e}'         // separators and bidi overrides
        | '\u{2060}'..='\u{206f}'         // invisible operators, bidi isolates
        | '\u{3164}' | '\u{ffa0}'         // Hangul fillers
        | '\u{fe00}'..='\u{fe0d}'         // variation selectors
        | '\u{feff}'                      // zero width no-break space
        | '\u{fff9}'..='\u{fffc}'         // interlinear annotation
        | '\u{e0000}'..='\u{e007f}'       // tag characters
        | '\u{e0100}'..='\u{e01ef}'       // variation selectors supplement
    )
}

/// A zero-width character that stacks on the one before it.
fn is_mark(c: char) -> bool {
    c.width() == Some(0) && !matches!(c, '\u{200c}' | '\u{200d}' | '\u{fe0e}' | '\u{fe0f}')
}

/// Neutralises characters that could drive the terminal or disguise text.
///
/// Peer messages are attacker-controlled: control characters can start escape
/// sequences, bidirectional overrides can make text read as something else,
/// invisible characters can hide it, and stacked marks can smear it across
/// rows. Each is replaced by a visible U+FFFD, or capped.
pub fn sanitize(text: &str) -> Zeroizing<String> {
    // Every replacement is at most three bytes for one input char at least
    // one byte long, so the buffer never reallocates and leaves a copy behind.
    let mut out = Zeroizing::new(String::with_capacity(text.len() * 3));
    for grapheme in text.graphemes(true) {
        let mut marks = 0;
        for c in grapheme.chars() {
            match c {
                '\t' | '\n' | '\r' => out.push(' '),
                c if c.is_control() || is_deceptive(c) => out.push('\u{fffd}'),
                c if is_mark(c) => {
                    marks += 1;
                    if marks <= MAX_MARKS {
                        out.push(c);
                    }
                }
                c => out.push(c),
            }
        }
    }
    out
}

/// Splits `text` into lines no wider than `width` terminal columns, preferring
/// to break at spaces (which are consumed by the break). Always returns at
/// least one line.
pub fn wrap(text: &str, width: usize) -> Vec<&str> {
    let width = width.max(1);
    let mut lines = Vec::new();
    // Byte offset where the current line starts, and the columns it holds.
    let mut start = 0;
    let mut used = 0;
    // The last space on this line that can serve as a break.
    let mut last_space: Option<usize> = None;

    for (index, grapheme) in text.grapheme_indices(true) {
        let columns = grapheme.width();
        if grapheme == " " {
            if used + columns > width && index > start {
                // The space falls off the end of the line: it is the break.
                lines.push(&text[start..index]);
                start = index + 1;
                used = 0;
                last_space = None;
            } else {
                last_space = Some(index);
                used += columns;
            }
            continue;
        }
        if used + columns > width && index > start {
            match last_space {
                // A space at the very start of a line is content, not a break.
                Some(space) if space > start => {
                    lines.push(&text[start..space]);
                    start = space + 1;
                    used = text[start..index].width();
                }
                _ => {
                    lines.push(&text[start..index]);
                    start = index;
                    used = 0;
                }
            }
            last_space = None;
        }
        used += columns;
    }
    lines.push(&text[start..]);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_escapes_and_bidi_overrides() {
        let hostile = "a\u{1b}[2Jb\u{7}\u{9b}c\u{202e}d\ne";
        let clean = sanitize(hostile);
        assert!(!clean.chars().any(char::is_control));
        assert!(!clean.contains('\u{202e}'));
        assert_eq!(clean.as_str(), "a\u{fffd}[2Jb\u{fffd}\u{fffd}c\u{fffd}d e");
    }

    #[test]
    fn invisible_characters_become_visible() {
        let hidden = "pay\u{200b}ment\u{ad}\u{feff}\u{e0041}\u{fe01}\u{2060}!";
        let clean = sanitize(hidden);
        assert_eq!(
            clean.as_str(),
            "pay\u{fffd}ment\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}!"
        );
    }

    #[test]
    fn scripts_and_emoji_that_need_joiners_survive() {
        // Persian uses the zero width non-joiner; family emoji use the joiner.
        let text = "می\u{200c}خواهم 👨\u{200d}👩\u{200d}👧 ❤\u{fe0f}";
        assert_eq!(sanitize(text).as_str(), text);
    }

    #[test]
    fn stacked_combining_marks_are_capped() {
        let zalgo = format!("a{}b", "\u{301}".repeat(40));
        let clean = sanitize(&zalgo);
        assert_eq!(clean.chars().filter(|&c| c == '\u{301}').count(), MAX_MARKS);
        assert!(clean.starts_with('a') && clean.ends_with('b'));
        // Ordinary accents are untouched.
        assert_eq!(sanitize("e\u{301} n\u{303}").as_str(), "e\u{301} n\u{303}");
    }

    #[test]
    fn wraps_at_spaces_and_breaks_long_words() {
        assert_eq!(wrap("hello big world", 9), ["hello big", "world"]);
        assert_eq!(wrap("abcdefgh", 3), ["abc", "def", "gh"]);
        assert_eq!(wrap("ab cdefghij", 4), ["ab", "cdef", "ghij"]);
        assert_eq!(wrap("", 10), [""]);
        // A space exactly at the wrap column is the break, not the next line's
        // first character.
        assert_eq!(wrap("aaaa bbbb", 4), ["aaaa", "bbbb"]);
        assert_eq!(wrap("  ab", 3), [" ", "ab"]);
    }

    #[test]
    fn no_line_exceeds_the_width_with_wide_characters() {
        let text = "漢字漢字 ❤️❤️❤️ 👨‍👩‍👧 mixed text here";
        for width in 2..20 {
            for line in wrap(text, width) {
                assert!(line.width() <= width, "{line:?} wider than {width}");
            }
        }
    }
}
