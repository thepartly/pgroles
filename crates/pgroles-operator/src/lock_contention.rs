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
//! The timer runs from the first failed acquire and is reset when the operator
//! makes progress: it acquires the lock itself, or the lock is held by one of
//! its own sessions (a sibling replica — see `is_self` in [`crate::advisory`]).
//! It also restarts when too long a gap passes between contended acquires (see
//! `LOCK_CONTENTION_STALE_GAP`): a lone contended acquire long after an earlier
//! one must not inherit the earlier run's age, since the lock was not shown to
//! be contended across the gap. It is deliberately *not* reset when the holder
//! merely changes between foreign sessions within a continuous run: if
//! non-operator sessions keep the lock from the operator for the whole
//! threshold, that is worth surfacing whether it is one long hold or a run of
//! short ones passing the lock between them.
//! The visible effect of that choice is that a sustained series of legitimate
//! foreign holds — for example repeated `pgroles` CLI runs by a role other than
//! the operator's — can also cross the threshold; it is treated as worth an
//! Event, since the reconcile is blocked for that whole time either way.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a database's reconcile lock may stay continuously unavailable to
/// the operator before the contention is surfaced as a Warning Event.
pub const LOCK_CONTENTION_EVENT_THRESHOLD: Duration = Duration::from_secs(60);

/// The longest gap between contended acquires that still counts as one
/// continuous run. A contended reconcile requeues within about 30s, but with
/// `RECONCILE_CONCURRENCY` low the retry then queues behind other policies'
/// reconciles, so on a busy operator contended observations for one database
/// can arrive well over a retry interval apart. The gap is therefore generous:
/// a successful acquire already clears the timer, so the gap only matters when
/// the operator stops attempting entirely (a policy deleted or suspended
/// mid-contention). Set too tight, it would restart the run on every slow retry
/// and a lock held the whole time might never reach the threshold — a missed
/// Event. The cost of a generous gap is that two contended attempts a few
/// minutes apart can fire the Event even if the lock was briefly free between
/// them; for a Warning Event that is the safer mistake.
pub const LOCK_CONTENTION_STALE_GAP: Duration = Duration::from_secs(300);

/// Per-database contention timers, shared across reconciles.
///
/// Held behind a mutex and shared by `Arc` from the operator context, like the
/// in-process database locks beside it. Each entry records the current run of
/// foreign contention for that database.
#[derive(Default)]
pub struct LockContentionTracker {
    timers: Mutex<Timers>,
}

#[derive(Default)]
struct Timers {
    runs: HashMap<String, Run>,
    last_sweep: Option<Instant>,
}

/// One database's current run of foreign reconcile-lock contention.
struct Run {
    /// When this continuous run of contention began.
    since: Instant,
    /// The most recent contended observation, used to notice a gap in which the
    /// operator stopped attempting, which ends the run.
    last_seen: Instant,
}

impl LockContentionTracker {
    /// Record a contended acquire for `database` by a session that is not the
    /// operator's own, observed at `now`, and report whether such contention
    /// has been continuous for at least `threshold`.
    ///
    /// The first observation after a reset starts the clock, so it never
    /// crosses the threshold. Subsequent observations do not restart it, so a
    /// run of foreign holders accumulates even as the holder changes — unless
    /// more than `max_gap` has passed since the last observation, in which case
    /// the operator stopped attempting, the contention was not continuous, and
    /// a fresh run begins. A run also ends via [`LockContentionTracker::clear`].
    pub fn observe(
        &self,
        database: &str,
        now: Instant,
        threshold: Duration,
        max_gap: Duration,
    ) -> bool {
        let mut timers = self.timers.lock().expect("lock-contention map poisoned");
        // A deleted or retargeted policy may never clear its old timer.
        // Sweep on contention, at most once per gap, to avoid scanning
        // every database on each retry. A gap equal to max_gap still counts.
        let last_sweep = *timers.last_sweep.get_or_insert(now);
        if now.saturating_duration_since(last_sweep) > max_gap {
            timers
                .runs
                .retain(|_, run| now.saturating_duration_since(run.last_seen) <= max_gap);
            timers.last_sweep = Some(now);
        }
        let run = timers.runs.entry(database.to_string()).or_insert(Run {
            since: now,
            last_seen: now,
        });
        if now.saturating_duration_since(run.last_seen) > max_gap {
            run.since = now;
        }
        run.last_seen = now;
        now.saturating_duration_since(run.since) >= threshold
    }

    /// End a database's contention run; call after the operator acquires the
    /// lock, or when the lock is held by one of the operator's own sessions.
    pub fn clear(&self, database: &str) {
        self.timers
            .lock()
            .expect("lock-contention map poisoned")
            .runs
            .remove(database);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Duration = LOCK_CONTENTION_EVENT_THRESHOLD;
    const GAP: Duration = LOCK_CONTENTION_STALE_GAP;

    #[test]
    fn first_observation_never_fires() {
        let tracker = LockContentionTracker::default();
        assert!(!tracker.observe("db", Instant::now(), T, GAP));
    }

    // A contended-reconcile cadence well within GAP, so the run stays
    // continuous.
    const STEP: Duration = Duration::from_secs(30);

    #[test]
    fn continuous_contention_fires_past_threshold() {
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db", t0, T, GAP));
        assert!(!tracker.observe("db", t0 + STEP, T, GAP));
        assert!(tracker.observe("db", t0 + STEP * 2, T, GAP)); // 60s >= T
        assert!(tracker.observe("db", t0 + STEP * 3, T, GAP));
    }

    #[test]
    fn spaced_retries_on_a_busy_operator_still_fire() {
        // With RECONCILE_CONCURRENCY low, a contended retry can queue behind
        // other reconciles and land well over a retry interval later. As long
        // as the gap stays under GAP the run is continuous and still fires, so
        // a lock held the whole time is not missed.
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        let spaced = Duration::from_secs(90);
        assert!(!tracker.observe("db", t0, T, GAP));
        assert!(tracker.observe("db", t0 + spaced, T, GAP)); // 90s apart, 90 < GAP, 90 >= T
    }

    #[test]
    fn a_run_of_foreign_holders_keeps_counting() {
        // The tracker is told only "a foreign session held it", not which one,
        // so a lock passing between foreign sessions keeps the same clock and
        // crosses the threshold once the run as a whole is long enough.
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db", t0, T, GAP));
        assert!(!tracker.observe("db", t0 + STEP, T, GAP));
        assert!(tracker.observe("db", t0 + STEP * 2, T, GAP));
    }

    #[test]
    fn a_gap_in_attempts_starts_a_fresh_run() {
        // A single contended acquire long after an earlier one must not inherit
        // the earlier run's age: the lock was not shown to be contended across
        // the gap (the operator simply stopped attempting), so the timer
        // restarts and does not fire immediately.
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db", t0, T, GAP));
        // Long after, with no attempts in between: a fresh run, not a fire,
        // even though wall-clock time since t0 far exceeds the threshold.
        let later = t0 + GAP + Duration::from_secs(1) + T;
        assert!(!tracker.observe("db", later, T, GAP));
        // Continuous from there (within GAP) crosses the threshold as normal.
        assert!(!tracker.observe("db", later + STEP, T, GAP));
        assert!(tracker.observe("db", later + STEP * 2, T, GAP));
    }

    #[test]
    fn sweep_removes_abandoned_timers_but_keeps_the_gap_boundary() {
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("deleted", t0, T, GAP));
        assert!(!tracker.observe("active", t0 + STEP, T, GAP));

        let later = t0 + STEP + GAP;
        assert!(!tracker.observe("other", later, T, GAP));
        assert!(!tracker.timers.lock().unwrap().runs.contains_key("deleted"));
        assert!(tracker.observe("active", later, T, GAP));
    }

    #[test]
    fn clearing_ends_the_run() {
        // The operator acquiring the lock, or a self-held lock, clears the
        // timer; a fresh run then starts timing from the next observation.
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db", t0, T, GAP));
        assert!(!tracker.observe("db", t0 + STEP, T, GAP));
        assert!(tracker.observe("db", t0 + STEP * 2, T, GAP));
        tracker.clear("db");
        // Fresh run from the next observation.
        assert!(!tracker.observe("db", t0 + STEP * 2, T, GAP));
        assert!(!tracker.observe("db", t0 + STEP * 3, T, GAP));
        assert!(tracker.observe("db", t0 + STEP * 4, T, GAP));
    }

    #[test]
    fn databases_are_timed_independently() {
        let tracker = LockContentionTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.observe("db-a", t0, T, GAP));
        assert!(!tracker.observe("db-a", t0 + STEP, T, GAP));
        // db-b starts late; db-a is about to cross its threshold.
        assert!(!tracker.observe("db-b", t0 + STEP * 2, T, GAP));
        assert!(tracker.observe("db-a", t0 + STEP * 2, T, GAP));
        assert!(!tracker.observe("db-b", t0 + STEP * 2, T, GAP));
    }
}
