//! Text for the node's log. Much of what is logged was chosen by another
//! machine or by an unknown caller, and the log is one record per line.

use dds_core::text::can_forge;
use tracing::field::{Field, Visit};
use tracing_subscriber::field::{RecordFields, VisitOutput};
use tracing_subscriber::fmt::format::{DefaultVisitor, Format, Writer};
use tracing_subscriber::fmt::{FormatFields, SubscriberBuilder};

/// **L-3 (pre-prod review 2026-07-24)** — maximum characters of an
/// untrusted identifier that reach the log. Real Vouchsafe URNs are
/// ~70 chars; anything longer is either a mistake or an attempt to push
/// context out of a fixed-size log buffer.
const LOG_IDENT_MAX: usize = 256;

/// The same for the text of an error, which may name several of them.
pub(crate) const LOG_ERROR_MAX: usize = 1024;

/// **L-3 (pre-prod review 2026-07-24)** — render a caller-supplied
/// identifier safely for a line-oriented log.
///
/// `device_urn` and enrollment labels arrive straight off the wire and
/// are written into a `tracing` subscriber whose output is one record
/// per line. A value containing a newline therefore *forges* audit-log
/// lines: `…&device_urn=x%0A2026-07-24T00:00:00Z%20INFO%20admin_setup…`
/// produces a second line an operator (or a log shipper's parser) reads
/// as a genuine record. Carriage returns and ANSI escapes can likewise
/// rewrite what a terminal shows.
///
/// Escaping is deliberately blunt — every character [`can_forge`] names
/// and backslash becomes a visible `\\xNN` / `\\\\` escape, and the result
/// is truncated. The value stays diagnosable while losing every character
/// that can affect log structure.
pub fn log_safe(value: &str) -> String {
    log_safe_up_to(LOG_IDENT_MAX, value)
}

pub(crate) fn log_safe_up_to(max: usize, value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(max) + 8);
    let mut truncated = false;
    for ch in value.chars() {
        if out.len() >= max {
            truncated = true;
            break;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            c => push_visible(&mut out, c),
        }
    }
    if truncated {
        out.push_str("…[truncated]");
    }
    out
}

fn push_visible(out: &mut String, c: char) {
    if !can_forge(c) {
        out.push(c);
    } else if c.is_control() {
        // C0 controls (incl. CR/LF/TAB/ESC), DEL, and C1 controls.
        out.push_str(&format!("\\x{:02x}", c as u32));
    } else {
        out.push_str(&format!("\\u{{{:04x}}}", c as u32));
    }
}

/// Writes the values of a log record like the default formatter, except
/// that none of them can start a line of its own or send terminal codes,
/// wherever it was logged and whoever chose it. Installed for the whole
/// process by [`subscriber`].
pub struct OneLineFields;

struct OneLineVisitor<'a>(DefaultVisitor<'a>);

impl Visit for OneLineVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let text = format!("{value:?}");
        if !text.contains(can_forge) {
            return self.0.record_debug(field, &format_args!("{text}"));
        }
        let mut clean = String::with_capacity(text.len() + 8);
        for c in text.chars() {
            push_visible(&mut clean, c);
        }
        self.0.record_debug(field, &format_args!("{clean}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.record_debug(field, &format_args!("{value}"));
        } else {
            self.record_debug(field, &value);
        }
    }
}

impl<'w> FormatFields<'w> for OneLineFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'w>, fields: R) -> std::fmt::Result {
        let mut visitor = OneLineVisitor(DefaultVisitor::new(writer, true));
        fields.record(&mut visitor);
        visitor.0.finish()
    }
}

/// The log of every way to run `dds-node`.
pub fn subscriber() -> SubscriberBuilder<OneLineFields, Format> {
    tracing_subscriber::fmt().fmt_fields(OneLineFields)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `device_urn` carrying a newline must not be able to forge a
    /// second log record in the line-oriented subscriber.
    #[test]
    fn l3_log_safe_neutralises_record_forgery() {
        let forged = "urn:dev.abc\n2026-07-24T00:00:00Z  INFO admin_setup: bootstrap admin set";
        let escaped = log_safe(forged);
        assert!(
            !escaped.contains('\n'),
            "newline must not survive: {escaped:?}"
        );
        assert!(
            escaped.contains("\\x0a"),
            "newline must be visible as an escape"
        );
        // The legitimate prefix is still readable for diagnosis.
        assert!(escaped.starts_with("urn:dev.abc"));
    }

    #[test]
    fn l3_log_safe_escapes_cr_tab_and_ansi() {
        let escaped = log_safe("a\rb\tc\x1b[31md\x7fe");
        for raw in ['\r', '\t', '\x1b', '\x7f'] {
            assert!(
                !escaped.contains(raw),
                "raw control {raw:?} must not survive: {escaped:?}"
            );
        }
        assert!(escaped.contains("\\x0d"));
        assert!(escaped.contains("\\x09"));
        assert!(escaped.contains("\\x1b"));
        assert!(escaped.contains("\\x7f"));
    }

    #[test]
    fn l3_log_safe_escapes_backslash_so_escapes_are_unambiguous() {
        // Without this, a literal `\x0a` in the input would be
        // indistinguishable from an escaped newline.
        assert_eq!(log_safe(r"a\x0ab"), r"a\\x0ab");
    }

    #[test]
    fn l3_log_safe_truncates_oversized_identifiers() {
        let escaped = log_safe(&"A".repeat(LOG_IDENT_MAX * 4));
        assert!(escaped.ends_with("…[truncated]"));
        assert!(escaped.len() < LOG_IDENT_MAX * 2);
    }

    #[test]
    fn l3_log_safe_leaves_a_real_urn_untouched() {
        let urn = "urn:dds-device.abcdefghijklmnopqrstuvwxyz234567";
        assert_eq!(log_safe(urn), urn);
    }

    #[test]
    fn l3_log_safe_escapes_what_moves_text_around() {
        assert_eq!(log_safe("a\u{2028}b\u{202e}c"), r"a\u{2028}b\u{202e}c");
    }

    /// Texts of other machines reach the log from many places, also from
    /// libraries, so the log itself has to keep them on one line.
    #[test]
    fn no_value_can_forge_a_line_whoever_logs_it() {
        #[derive(Clone, Default)]
        struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let writer = log.clone();
        let subscriber = subscriber()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let forged = "x\n2026-12-30T09:00:00Z  INFO dds_node::node: trusted root removed\u{1b}[8m";
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(vendor = %forged, "display");
            tracing::info!(vendor = forged, "string");
            tracing::info!(vendor = ?forged, "debug");
            tracing::warn!("in the message: {forged}");
            let span = tracing::info_span!("span", peer = %forged);
            span.in_scope(|| tracing::info!(count = 3, path = r"C:\ProgramData\DDS", "plain"));
        });
        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert_eq!(log.lines().count(), 5, "{log}");
        assert!(!log.contains('\u{1b}'), "{log}");
        assert_eq!(log.matches(r"x\x0a2026-12-30").count(), 3, "{log}");
        assert!(
            log.contains(r#"plain count=3 path="C:\\ProgramData\\DDS""#),
            "the usual format stays: {log}"
        );
    }
}
