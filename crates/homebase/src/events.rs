//! The live event feed: a sequence-numbered log of recent events with a
//! broadcast channel on top, so a subscriber can resume where it left off.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use homebase_api::{Event, EventKind};
use tokio::sync::broadcast;

/// How many past events a reconnecting subscriber can be sent.
const LOG_CAPACITY: usize = 1024;

pub struct EventBus {
    inner: Mutex<Inner>,
    tx: broadcast::Sender<Event>,
}

struct Inner {
    seq: u64,
    log: VecDeque<Event>,
}

/// What a new subscriber should be sent before live events.
pub enum Backlog {
    /// The events after the one the subscriber last saw.
    Events(Vec<Event>),
    /// The subscriber is too far behind (or ahead of a restarted daemon).
    Reset,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                seq: 0,
                log: VecDeque::with_capacity(LOG_CAPACITY),
            }),
            tx: broadcast::channel(256).0,
        }
    }

    pub fn emit(&self, kind: EventKind) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.seq += 1;
        let event = Event {
            seq: inner.seq,
            ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            kind,
        };
        if inner.log.len() == LOG_CAPACITY {
            inner.log.pop_front();
        }
        inner.log.push_back(event.clone());
        // Sent while the lock is held, so the log and the channel agree on
        // order. An error only means nobody is listening.
        let _ = self.tx.send(event);
    }

    pub fn last_seq(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).seq
    }

    /// Subscribe to live events and collect what was missed since `last_seen`.
    /// With `None` the subscriber starts from now.
    pub fn subscribe(&self, last_seen: Option<u64>) -> (Backlog, broadcast::Receiver<Event>) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rx = self.tx.subscribe();
        let backlog = match last_seen {
            None => Backlog::Events(Vec::new()),
            Some(seen) if seen == inner.seq => Backlog::Events(Vec::new()),
            Some(seen) if seen > inner.seq => Backlog::Reset,
            Some(seen) => match inner.log.front() {
                Some(oldest) if oldest.seq <= seen + 1 => {
                    Backlog::Events(inner.log.iter().filter(|e| e.seq > seen).cloned().collect())
                }
                _ => Backlog::Reset,
            },
        };
        (backlog, rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homebase_api::Change;

    fn changed(name: &str) -> EventKind {
        EventKind::ProviderChanged {
            name: name.into(),
            change: Change::Updated,
        }
    }

    #[tokio::test]
    async fn subscribers_resume_from_the_last_event_they_saw() {
        let bus = EventBus::new();
        for i in 0..5 {
            bus.emit(changed(&format!("p{i}")));
        }
        assert_eq!(bus.last_seq(), 5);

        let (backlog, mut rx) = bus.subscribe(Some(3));
        let Backlog::Events(missed) = backlog else {
            panic!("expected a backlog")
        };
        assert_eq!(missed.iter().map(|e| e.seq).collect::<Vec<_>>(), [4, 5]);

        bus.emit(changed("live"));
        assert_eq!(rx.recv().await.unwrap().seq, 6);

        // Up to date, and starting fresh: nothing to replay.
        assert!(matches!(bus.subscribe(Some(6)).0, Backlog::Events(v) if v.is_empty()));
        assert!(matches!(bus.subscribe(None).0, Backlog::Events(v) if v.is_empty()));
        // A sequence number from before a daemon restart.
        assert!(matches!(bus.subscribe(Some(99)).0, Backlog::Reset));
    }

    #[test]
    fn a_subscriber_too_far_behind_is_told_to_reset() {
        let bus = EventBus::new();
        for i in 0..(LOG_CAPACITY + 10) {
            bus.emit(changed(&i.to_string()));
        }
        assert!(matches!(bus.subscribe(Some(3)).0, Backlog::Reset));
        // The oldest retained event is 11, so having seen 10 is still fine.
        let (backlog, _) = bus.subscribe(Some(10));
        assert!(matches!(backlog, Backlog::Events(v) if v.len() == LOG_CAPACITY));
    }
}
