//! Bounded, immutable event observations with pull cursors.

use std::collections::VecDeque;

use crate::TraceEvent;

/// A position immediately before the next event to read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventCursor(usize);

/// A bounded batch of observations and its continuation.
#[derive(Debug)]
pub struct EventPage<'a> {
    pub events: Vec<&'a TraceEvent>,
    pub next: EventCursor,
    /// Number of events overwritten before this cursor was read.
    pub missed: usize,
}

/// The cursor is ahead of this log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCursor;

/// A bounded ring of immutable event observations.
#[derive(Debug, Clone)]
pub struct EventLog {
    capacity: usize,
    emitted: usize,
    events: VecDeque<TraceEvent>,
}

impl EventLog {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            emitted: 0,
            events: VecDeque::new(),
        }
    }

    /// Returns a cursor for observations emitted after this call.
    #[must_use]
    pub fn tail(&self) -> EventCursor {
        EventCursor(self.emitted)
    }

    /// Reads up to `limit` observations following `cursor`.
    ///
    /// An overwritten range is reported in `missed`; the returned cursor
    /// advances past that range even when `limit` is zero.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidCursor`] if the cursor is ahead of this log.
    pub fn read(&self, cursor: EventCursor, limit: usize) -> Result<EventPage<'_>, InvalidCursor> {
        if cursor.0 > self.emitted {
            return Err(InvalidCursor);
        }
        let oldest_predecessor = self.emitted - self.events.len();
        let missed = oldest_predecessor.saturating_sub(cursor.0);
        let start = cursor.0.max(oldest_predecessor);
        let events = self
            .events
            .iter()
            .skip(start - oldest_predecessor)
            .take(limit)
            .collect::<Vec<_>>();
        let next = EventCursor(start + events.len());
        Ok(EventPage {
            events,
            next,
            missed,
        })
    }

    pub(crate) fn push(&mut self, mut event: TraceEvent) {
        self.emitted = self
            .emitted
            .checked_add(1)
            .expect("event sequence exhausted");
        event.sequence = self.emitted;
        if self.capacity == 0 {
            return;
        }
        if self.events.len() == self.capacity {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Engine, EventKind};

    #[test]
    fn cursors_paginate_and_report_overwritten_events() {
        let mut log = EventLog::new(2);
        let start = EventCursor::default();
        for message in ["one", "two", "three"] {
            log.push(TraceEvent::new(
                0,
                Engine::Runbox,
                EventKind::Command,
                message,
            ));
        }
        let page = log.read(start, 1).unwrap();
        assert_eq!(page.missed, 1);
        assert_eq!(page.events[0].message, "two");
        assert_eq!(page.events[0].sequence, 2);
        let page = log.read(page.next, 10).unwrap();
        assert_eq!(page.missed, 0);
        assert_eq!(page.events[0].message, "three");
        assert_eq!(page.next, log.tail());
        assert!(log.read(EventCursor(4), 1).is_err());
    }

    #[test]
    fn zero_capacity_and_zero_page_limit_report_gaps() {
        let mut log = EventLog::new(0);
        log.push(TraceEvent::new(
            0,
            Engine::Runbox,
            EventKind::Command,
            "one",
        ));
        let page = log.read(EventCursor::default(), 0).unwrap();
        assert!(page.events.is_empty());
        assert_eq!(page.missed, 1);
        assert_eq!(page.next, log.tail());
    }
}
