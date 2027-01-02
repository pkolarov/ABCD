//! Connection and listener errors in the log. A machine that cannot be
//! reached is tried again every half minute, so the same problem is not
//! written every time.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use libp2p::PeerId;
use libp2p::core::transport::{ListenerId, TransportError};
use libp2p::swarm::DialError;

/// How long the same problem is not written again.
const QUIET: Duration = Duration::from_secs(600);
/// How many problems are remembered at most.
const MAX_REMEMBERED: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Problem {
    Connect(Option<PeerId>),
    Listener(ListenerId),
}

#[derive(Debug, Default)]
pub(crate) struct ProblemLog {
    written: HashMap<Problem, Instant>,
}

impl ProblemLog {
    /// Whether to write the problem as a warning now.
    pub(crate) fn report(&mut self, problem: Problem, now: Instant) -> bool {
        let recent = |at: &Instant| now.saturating_duration_since(*at) < QUIET;
        if self.written.get(&problem).is_some_and(recent) {
            return false;
        }
        if self.written.len() >= MAX_REMEMBERED {
            self.written.retain(|_, at| recent(at));
            if self.written.len() >= MAX_REMEMBERED {
                return false;
            }
        }
        self.written.insert(problem, now);
        true
    }
}

/// An error with its causes; the network library's own text often leaves
/// out the part that says what happened.
pub(crate) fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut next = error.source();
    while let Some(cause) = next {
        let part = cause.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        next = cause.source();
    }
    text
}

/// Why no connection came about, address by address.
pub(crate) fn dial_error(error: &DialError) -> String {
    let DialError::Transport(tried) = error else {
        return with_causes(error);
    };
    tried
        .iter()
        .map(|(address, e)| match e {
            TransportError::MultiaddrNotSupported(_) => {
                format!("{address}: this kind of address cannot be used")
            }
            TransportError::Other(e) => format!("{address}: {}", with_causes(e)),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_problem_is_written_once_in_a_while() {
        let mut log = ProblemLog::default();
        let start = Instant::now();
        let one = Problem::Connect(Some(PeerId::random()));
        let other = Problem::Connect(Some(PeerId::random()));
        assert!(log.report(one, start));
        assert!(!log.report(one, start + Duration::from_secs(30)));
        assert!(log.report(other, start));
        assert!(log.report(one, start + QUIET));
    }

    #[test]
    fn the_memory_is_bounded() {
        let mut log = ProblemLog::default();
        let start = Instant::now();
        for _ in 0..MAX_REMEMBERED {
            assert!(log.report(Problem::Connect(Some(PeerId::random())), start));
        }
        assert!(!log.report(Problem::Connect(None), start));
        assert_eq!(log.written.len(), MAX_REMEMBERED);
        assert!(log.report(Problem::Connect(None), start + QUIET));
        assert_eq!(log.written.len(), 1);
    }

    #[test]
    fn causes_are_added_once() {
        let inner = std::io::Error::other("certificate unknown");
        let outer = std::io::Error::other(inner);
        assert_eq!(with_causes(&outer), "certificate unknown");
    }
}
