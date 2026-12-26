//! Stream flow control (Appendix G.8).
//!
//! Each end of a stream may send 1,024 DATA cells before it must wait for
//! credit. The receiver grants more with WINDOW as it passes data onward,
//! so one stalled stream cannot hold up others on the same route.

/// DATA cells either end may send before it is granted more.
///
/// A stream can have no more than this in flight, so the window caps its
/// rate at this many cells per round trip: about 9 MB a second across an
/// ocean (115 ms). The first value, 256, capped it near 2 MB a second
/// there. It is also what a seller may have to hold for one stream whose
/// far side has stopped reading, about 1 MB.
pub const INITIAL_WINDOW: u16 = 1024;
/// Cells passed onward before a WINDOW is sent for them.
pub const GRANT_BATCH: u16 = 32;

/// One end's view of a stream's credit in both directions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// Cells this end may still send.
    send: u16,
    /// Cells the other end may still send.
    receive: u16,
    /// Cells passed onward and not yet granted back.
    owed: u16,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            send: INITIAL_WINDOW,
            receive: INITIAL_WINDOW,
            owed: 0,
        }
    }
}

impl Window {
    /// Cells this end may send now.
    pub fn can_send(&self) -> u16 {
        self.send
    }

    /// Records that this end sent one DATA cell. Returns `false`, and
    /// changes nothing, if it has no credit.
    pub fn sent(&mut self) -> bool {
        if self.send == 0 {
            return false;
        }
        self.send -= 1;
        true
    }

    /// Records a WINDOW from the other end. Returns `false` if it would
    /// raise the credit above the initial window, which an honest peer
    /// never does.
    pub fn granted(&mut self, credit: u16) -> bool {
        match self.send.checked_add(credit) {
            Some(total) if total <= INITIAL_WINDOW => {
                self.send = total;
                true
            }
            _ => false,
        }
    }

    /// Records one DATA cell from the other end. Returns `false` if the
    /// other end had no credit to send it.
    pub fn received(&mut self) -> bool {
        if self.receive == 0 {
            return false;
        }
        self.receive -= 1;
        true
    }

    /// Records that `cells` received cells were passed onward. Returns the
    /// credit to grant in a WINDOW now, if a batch has built up.
    pub fn passed_on(&mut self, cells: u16) -> Option<u16> {
        // Never owe more than the other end has used.
        let used = INITIAL_WINDOW - self.receive - self.owed;
        self.owed += cells.min(used);
        if self.owed >= GRANT_BATCH {
            let grant = self.owed;
            self.owed = 0;
            self.receive += grant;
            Some(grant)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_stops_at_the_window_and_resumes_on_credit() {
        let mut w = Window::default();
        for _ in 0..INITIAL_WINDOW {
            assert!(w.sent());
        }
        assert!(!w.sent());
        assert_eq!(w.can_send(), 0);
        assert!(w.granted(32));
        assert_eq!(w.can_send(), 32);
        assert!(!w.granted(INITIAL_WINDOW));
        assert_eq!(w.can_send(), 32);
    }

    #[test]
    fn receiver_grants_in_batches_and_never_more_than_was_used() {
        let mut w = Window::default();
        for _ in 0..40 {
            assert!(w.received());
        }
        assert_eq!(w.passed_on(31), None);
        assert_eq!(w.passed_on(1), Some(32));
        // Only 8 more cells are outstanding, whatever the caller claims.
        assert_eq!(w.passed_on(500), None);
        for _ in 0..24 {
            assert!(w.received());
        }
        assert_eq!(w.passed_on(24), Some(32));
    }

    #[test]
    fn two_ends_stay_in_step() {
        let mut sender = Window::default();
        let mut receiver = Window::default();
        let mut delivered = 0u32;
        for _ in 0..10_000 {
            if sender.sent() {
                assert!(receiver.received());
                delivered += 1;
                if let Some(grant) = receiver.passed_on(1) {
                    assert!(sender.granted(grant));
                }
            }
        }
        assert_eq!(delivered, 10_000);
    }

    #[test]
    fn a_peer_that_overruns_the_window_is_caught() {
        let mut w = Window::default();
        for _ in 0..INITIAL_WINDOW {
            assert!(w.received());
        }
        assert!(!w.received());
    }
}
