//! Text that comes from other machines: which characters may not reach a
//! terminal, a list or a log as they are.

/// Whether `c` can start a line of its own or change how the text around it
/// is shown: control characters (line breaks, tabs, terminal codes), the
/// Unicode line and paragraph separators, and the characters that reverse
/// the writing direction.
pub fn can_forge(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{2028}' | '\u{2029}'
            | '\u{061C}' | '\u{200E}' | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_people_use_are_fine_and_what_forges_text_is_not() {
        assert!(
            !"Zoë O'Neil-李 (\"Büro\") 100%\u{200D}"
                .chars()
                .any(can_forge)
        );
        for c in [
            '\n', '\r', '\t', '\0', '\u{1b}', '\u{7f}', '\u{85}', '\u{9b}', '\u{61c}', '\u{200e}',
            '\u{200f}', '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            assert!(can_forge(c), "{:04x}", c as u32);
        }
    }
}
