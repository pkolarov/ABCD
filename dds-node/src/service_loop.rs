//! The life of the Windows service, without Windows: report "starting"
//! until the node's API is up, then "running" until Windows asks to stop or
//! the node ends by itself. `win_service.rs` supplies the real parts.

use std::time::Duration;

/// What the service tells Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    /// Still starting; the number grows with every report, which shows
    /// Windows that the service is not stuck.
    Starting(u32),
    Running,
}

/// Why the service ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Windows asked for it.
    Stopped,
    /// The node ended by itself, always a failure.
    NodeEnded,
}

pub trait Service {
    /// Is the node's API open? Other services start as soon as this one
    /// reports running, and they need the API.
    fn ready(&self) -> bool;
    fn node_ended(&self) -> bool;
    /// Wait up to `patience` for a stop request.
    fn stop_requested(&self, patience: Duration) -> bool;
    fn report(&self, report: Report);
}

/// How often the node and the API are looked at.
pub const POLL: Duration = Duration::from_millis(100);

/// Run the service to its end. After `max_start_polls` it reports running
/// even if the API is not up, so that a slow start is not killed.
pub fn supervise(service: &dyn Service, max_start_polls: u32) -> End {
    let mut polls = 0;
    loop {
        // Checked in every round: a node that failed to start would
        // otherwise be reported as running for ever.
        if service.node_ended() {
            return End::NodeEnded;
        }
        // Never in the first round. Without a pipe to look at, `ready` is
        // always true, and a bad config ends the node a moment later.
        if (polls > 0 && service.ready()) || polls > max_start_polls {
            break;
        }
        polls += 1;
        service.report(Report::Starting(polls));
        if service.stop_requested(POLL) {
            return End::Stopped;
        }
    }
    service.report(Report::Running);
    loop {
        if service.stop_requested(POLL * 5) {
            return End::Stopped;
        }
        if service.node_ended() {
            return End::NodeEnded;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A service whose parts change after a number of polls.
    struct Fake {
        ready_at: u32,
        node_ends_at: u32,
        stop_at: u32,
        now: Cell<u32>,
        reports: RefCell<Vec<Report>>,
    }

    impl Fake {
        fn new(ready_at: u32, node_ends_at: u32, stop_at: u32) -> Self {
            Fake {
                ready_at,
                node_ends_at,
                stop_at,
                now: Cell::new(0),
                reports: RefCell::default(),
            }
        }
        fn running_reported(&self) -> bool {
            self.reports.borrow().contains(&Report::Running)
        }
    }

    impl Service for Fake {
        fn ready(&self) -> bool {
            self.now.get() >= self.ready_at
        }
        fn node_ended(&self) -> bool {
            self.now.get() >= self.node_ends_at
        }
        fn stop_requested(&self, _: Duration) -> bool {
            self.now.set(self.now.get() + 1);
            self.now.get() >= self.stop_at
        }
        fn report(&self, report: Report) {
            self.reports.borrow_mut().push(report);
        }
    }

    const NEVER: u32 = u32::MAX;

    #[test]
    fn service_stops_with_error_when_node_exits() {
        // While starting: never reported as running.
        let s = Fake::new(NEVER, 3, NEVER);
        assert_eq!(supervise(&s, 300), End::NodeEnded);
        assert!(!s.running_reported());

        // At once, where nothing tells whether the API is up.
        let s = Fake::new(0, 1, NEVER);
        assert_eq!(supervise(&s, 300), End::NodeEnded);
        assert!(!s.running_reported());

        // Later, e.g. because the admission certificate ran out.
        let s = Fake::new(2, 10, NEVER);
        assert_eq!(supervise(&s, 300), End::NodeEnded);
        assert!(s.running_reported());
    }

    #[test]
    fn service_reports_running_only_when_the_api_is_open() {
        let s = Fake::new(3, NEVER, 8);
        assert_eq!(supervise(&s, 300), End::Stopped);
        assert_eq!(
            *s.reports.borrow(),
            [
                Report::Starting(1),
                Report::Starting(2),
                Report::Starting(3),
                Report::Running
            ]
        );
    }

    #[test]
    fn a_stop_request_is_obeyed_during_the_start() {
        let s = Fake::new(NEVER, NEVER, 2);
        assert_eq!(supervise(&s, 300), End::Stopped);
        assert!(!s.running_reported());
    }

    #[test]
    fn a_slow_start_is_reported_as_running_in_the_end() {
        let s = Fake::new(NEVER, NEVER, 50);
        assert_eq!(supervise(&s, 10), End::Stopped);
        assert!(s.running_reported());
    }
}
