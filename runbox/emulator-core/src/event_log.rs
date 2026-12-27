//! Bounded, immutable event observations with pull cursors.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Weak};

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

/// An error subscribing to live event observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscribeError {
    InvalidCapacity,
    LimitReached,
}

/// A bounded, nonblocking stream of live observations.
#[derive(Debug)]
pub struct EventSubscription {
    receiver: Receiver<TraceEvent>,
    dropped: Arc<AtomicUsize>,
}

impl EventSubscription {
    /// Receives the next observation without waiting.
    ///
    /// # Errors
    ///
    /// Returns [`TryRecvError::Empty`] when no observation is available, or
    /// [`TryRecvError::Disconnected`] when the source has been dropped.
    pub fn try_recv(&self) -> Result<TraceEvent, TryRecvError> {
        self.receiver.try_recv()
    }

    /// Number of observations dropped because this subscription was full.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
struct Subscriber {
    sender: SyncSender<TraceEvent>,
    dropped: Weak<AtomicUsize>,
}

/// A bounded ring of immutable event observations.
#[derive(Debug)]
pub struct EventLog {
    capacity: usize,
    emitted: usize,
    events: VecDeque<TraceEvent>,
    max_subscribers: usize,
    max_queue: usize,
    subscribers: Vec<Subscriber>,
}

impl Clone for EventLog {
    fn clone(&self) -> Self {
        Self {
            capacity: self.capacity,
            emitted: self.emitted,
            events: self.events.clone(),
            max_subscribers: self.max_subscribers,
            max_queue: self.max_queue,
            subscribers: Vec::new(),
        }
    }
}

impl EventLog {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self::with_subscriber_limits(capacity, 16, 1024)
    }

    #[must_use]
    pub fn with_subscriber_limits(
        capacity: usize,
        max_subscribers: usize,
        max_queue: usize,
    ) -> Self {
        Self {
            capacity,
            emitted: 0,
            events: VecDeque::new(),
            max_subscribers,
            max_queue,
            subscribers: Vec::new(),
        }
    }

    /// Subscribes to future observations using a bounded, nonblocking queue.
    /// Dropping the subscription releases its slot.
    ///
    /// # Errors
    ///
    /// Returns an error if `capacity` is zero or exceeds the queue limit, or
    /// if the subscriber limit is reached.
    pub fn subscribe(&mut self, capacity: usize) -> Result<EventSubscription, SubscribeError> {
        if capacity == 0 || capacity > self.max_queue {
            return Err(SubscribeError::InvalidCapacity);
        }
        self.subscribers
            .retain(|subscriber| subscriber.dropped.strong_count() > 0);
        if self.subscribers.len() >= self.max_subscribers {
            return Err(SubscribeError::LimitReached);
        }
        let (sender, receiver) = mpsc::sync_channel(capacity);
        let dropped = Arc::new(AtomicUsize::new(0));
        self.subscribers.push(Subscriber {
            sender,
            dropped: Arc::downgrade(&dropped),
        });
        Ok(EventSubscription { receiver, dropped })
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
        self.subscribers.retain(|subscriber| {
            let Some(dropped) = subscriber.dropped.upgrade() else {
                return false;
            };
            match subscriber.sender.try_send(event.clone()) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    let _ = dropped.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                        Some(value.saturating_add(1))
                    });
                    true
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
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

    #[test]
    fn subscriptions_are_bounded_and_report_dropped_events() {
        let mut log = EventLog::with_subscriber_limits(0, 1, 2);
        assert!(matches!(
            log.subscribe(0),
            Err(SubscribeError::InvalidCapacity)
        ));
        assert!(matches!(
            log.subscribe(3),
            Err(SubscribeError::InvalidCapacity)
        ));
        let subscriber = log.subscribe(1).unwrap();
        assert!(matches!(
            log.subscribe(1),
            Err(SubscribeError::LimitReached)
        ));
        for message in ["one", "two"] {
            log.push(TraceEvent::new(
                0,
                Engine::Runbox,
                EventKind::Command,
                message,
            ));
        }
        assert_eq!(subscriber.dropped(), 1);
        assert_eq!(subscriber.try_recv().unwrap().message, "one");
        log.push(TraceEvent::new(
            0,
            Engine::Runbox,
            EventKind::Command,
            "three",
        ));
        assert_eq!(subscriber.try_recv().unwrap().sequence, 3);
        assert!(matches!(subscriber.try_recv(), Err(TryRecvError::Empty)));
        drop(subscriber);
        assert!(log.subscribe(1).is_ok());
    }

    #[test]
    fn cloned_logs_do_not_share_subscriptions() {
        let mut original = EventLog::new(2);
        let subscriber = original.subscribe(2).unwrap();
        let mut cloned = original.clone();
        cloned.push(TraceEvent::new(
            0,
            Engine::Runbox,
            EventKind::Command,
            "clone",
        ));
        assert!(matches!(subscriber.try_recv(), Err(TryRecvError::Empty)));
        original.push(TraceEvent::new(
            0,
            Engine::Runbox,
            EventKind::Command,
            "original",
        ));
        assert_eq!(subscriber.try_recv().unwrap().message, "original");
        drop(original);
        assert!(matches!(
            subscriber.try_recv(),
            Err(TryRecvError::Disconnected)
        ));
    }
}
