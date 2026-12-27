//! Operator-side timing of reconcile advisory-lock contention.
//!
//! The reconcile advisory lock (see [`crate::advisory`]) is taken
//! non-blockingly: when another session holds it, the reconcile simply
//! requeues. Brief contention is routine — several replicas, or an admin's
//! `pgroles` CLI run, taking turns on the same database — but a lock that
//! *stays* held blocks a database's reconcile for as long as it is held.
//!
//! This tracks, per database and on the operator's own monotonic clock, how
//! long contention has persisted, so the reconciler can surface it once it
//! crosses a threshold. Timing it here rather than from the holder's database
//! session means the signal does not depend on the operator's database role
//! being able to read other sessions' activity, and it measures the time the
//! lock is actually unavailable to the operator rather than the holder's last
//! state change.
//!
//! The timer runs from the first failed acquire and is reset only when the
//! operator makes progress: it acquires the lock itself, or the lock is held by
//! one of its own sessions (a sibling replica — see `is_self` in
//! [`crate::advisory`]). It is deliberately *not* reset when the holder merely
//! changes between foreign sessions: if non-operator sessions keep the lock
//! from the operator for the whole threshold, that is worth surfacing whether
//! it is one long hold or a run of short ones passing the lock between them.
//! The visible effect of that choice is that a sustained series of legitimate
//! foreign holds — for example repeated `pgroles` CLI runs by a role other than
//! the operator's — can also cross the threshold; it is treated as worth an
//! Event, since the reconcile is blocked for that whole time either way.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a database's reconcile lock may stay continuously held by sessions
/// other than the operator's own before the contention is surfaced as a Warning
/// Event.
pub const LOCK_CONTENTION_EVENT_THRESHOLD: Duration = Duration::from_secs(60);

/// Per-database contention timers, shared across reconciles.
///
/// Held behind a mutex and shared by `Arc` from the operator context, like the
/// in-process database locks beside it. Each entry records when the current run
/// of foreign contention for that database began.
#[derive(Default)]
pub struct LockContentionTracker {
    since: Mutex<HashMap<String, Instant>>,
}

impl LockContentionTracker {
    /// Record a contended acquire for `database` by a session that is not the
    /// operator's own, observed at `now`, and report whether such contention
    /// has been continuous for at least `threshold`.
    ///
    /// The first observation after a reset starts the clock, so it never
    /// crosses the threshold. Subsequent observations do not restart it, so a
    /// run of foreign holders accumulates even as the holder changes. The run
    /// ends only via [`LockContentionTracker::clear`].
    pub fn observe(&self, database: &str, now: Instant, threshold: Duration) -> bool {
        let mut since = self.since.lock().expect("lock-contention map poisoned");
        let started = since.entry(database.to_string()).or_insert(now);
        now.saturating_duration_since(*started) >= threshold
    }

    /// End a database's contention run; call after the operator acquires the
    /// lock, or when the lock is held by one of the operator's own sessions.
    pub fn clear(&self, database: &str) {
        self.since
            .lock()
            .expect("lock-contention map poisoned")
            .remove(database);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Duration = LOCK_CONTENTION_EVENT_THRESHOLD;

    #[test]
    fn first_observation_never_fires() {
        let tracker = LockContentionTracker::default();
        assert!(!tracker.observe("db", Instant::now(), T));
    }

    #[test]
    fn continuous_contention_fires_past_threshold() {
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db", t0, T));
        assert!(!tracker.observe("db", t0 + T - Duration::from_secs(1), T));
        assert!(tracker.observe("db", t0 + T, T));
        assert!(tracker.observe("db", t0 + T + Duration::from_secs(600), T));
    }

    #[test]
    fn a_run_of_foreign_holders_keeps_counting() {
        // The tracker is told only "a foreign session held it", not which one,
        // so a lock passing between foreign sessions keeps the same clock and
        // crosses the threshold once the run as a whole is long enough.
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db", t0, T));
        assert!(!tracker.observe("db", t0 + Duration::from_secs(30), T));
        assert!(tracker.observe("db", t0 + T, T));
    }

    #[test]
    fn clearing_ends_the_run() {
        // The operator acquiring the lock, or a self-held lock, clears the
        // timer; a fresh run then starts timing from the next observation.
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db", t0, T));
        assert!(tracker.observe("db", t0 + T, T));
        tracker.clear("db");
        assert!(!tracker.observe("db", t0 + T, T));
        assert!(tracker.observe("db", t0 + T + T, T));
    }

    #[test]
    fn databases_are_timed_independently() {
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db-a", t0, T));
        assert!(!tracker.observe("db-b", t0 + T, T));
        // db-a has waited the full threshold; db-b has only just started.
        assert!(tracker.observe("db-a", t0 + T, T));
        assert!(!tracker.observe("db-b", t0 + T, T));
    }
}
