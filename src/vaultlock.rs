//! Forgetting the master password when the session locks.
//!
//! The agent holds the master password between signatures, which is what
//! makes a signature cost no prompt — and what would leave the vault open to
//! this process for as long as it ran. Walking away locks the screen; this is
//! what makes it lock the vault too. What survives is the `LastPass` *session*,
//! so the way back is the master password rather than a fresh login with a
//! second factor.
//!
//! Everything here is portable. Learning that the screen locked is the one
//! platform-specific part, and it lives behind `ScreenLock` as a value this
//! module looks up; what holding the password means is `crate::unlock`'s.

use std::sync::Arc;
use std::time::Duration;

/// How often the lock state is sampled.
///
/// A lock lasts as long as someone is away from the machine, so there is
/// nothing to gain from a tight loop: the question is only how long the key
/// outlives the lock, and a few seconds either way does not change what an
/// attacker at the keyboard could do. Slow enough that the cost of asking is
/// irrelevant, quick enough that "I locked it" and "the vault is shut" are the
/// same moment to a person.
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How many unreadable readings in a row cost the key, on a watch that had
/// been working.
///
/// Not one: restarting logind — which a distribution does whenever it updates
/// systemd — makes the state unreadable for about a second, and that is no
/// reason to ask for the master password again. Bounded all the same: a screen
/// nobody can vouch for is not one to keep the vault open behind, so at this
/// many the key is forgotten as it is for a lock.
const MAX_UNREADABLE_IN_A_ROW: u32 = 3;

/// Somewhere the session's screen-lock state can be read.
///
/// A trait for the same reason `VaultKey` is one: it keeps the watcher's rules
/// testable without a desktop. The real implementation asks the platform, and a
/// test's hands out a scripted sequence.
///
/// Async because one implementation asks another process over D-Bus, and a
/// synchronous answer would mean blocking a runtime thread until it replies.
#[async_trait::async_trait]
pub trait ScreenLock: Send + Sync {
    /// Whether the screen is locked right now, or `None` when it cannot be read.
    ///
    /// `None` is never "unlocked": the watcher stops if the first reading fails,
    /// and forgets the key over enough later ones in a row. Keeping "no answer"
    /// apart from "not locked" is what lets this module have no `cfg` in it. An implementation
    /// therefore does not need to know which kind of failure it is looking at.
    async fn is_locked(&self) -> Option<bool>;
}

/// Something holding what opens the vault, which can be told to forget it.
///
/// A trait so the watcher's rules are testable without a vault: the real
/// implementation is `crate::unlock::Unlock`, and a test's counts calls.
#[async_trait::async_trait]
pub trait VaultKey: Send + Sync {
    /// Drop it. Already dropped is a success with nothing to do.
    async fn forget(&self);
}

/// Whether a sample means the key should be forgotten now.
///
/// The *transition* into locked, not the state: sampling a locked screen every
/// few seconds would otherwise keep forgetting — and stop the user from
/// re-authenticating at a prompt while still locked, which is exactly what
/// unlocking through a screen saver does on some setups.
const fn locking_now(previous: bool, current: bool) -> bool {
    current && !previous
}

/// One reading, given as long as the gap between two and no longer.
///
/// A reading that never comes back is as unreadable as one that fails, and it
/// has to count as one: left to wait, it would stop the watch where it stood,
/// with the key held and no lock ever seen again.
async fn reading(screen: &dyn ScreenLock, within: Duration) -> Option<bool> {
    tokio::time::timeout(within, screen.is_locked())
        .await
        .ok()
        .flatten()
}

/// Watch the lock state until the process ends, forgetting the vault key each
/// time the screen goes from unlocked to locked.
///
/// `screen` is `platform::SessionScreen` in production. A `None` on the very
/// first sample means this platform cannot answer at all, and the watch stops
/// rather than spinning: there is nothing to learn by asking again. Once one
/// reading has succeeded the platform has proved it can answer, so a later `None`
/// is a failure rather than an absence: retried, and at
/// `MAX_UNREADABLE_IN_A_ROW` of them the key is forgotten. The watch itself never
/// ends for that — the state may become readable again, and the lock after
/// that is one to catch.
/// `enabled` is the config setting rather than a caller-side `if`, so that the
/// decision lives here with the rest of the logic.
///
/// Both arguments are trait objects rather than generics: this runs once for the
/// life of the process, so there is nothing to gain from monomorphising it, and
/// a single instantiation is what lets every path through it be accounted for in
/// one place.
pub async fn watch(
    enabled: bool,
    screen: Arc<dyn ScreenLock>,
    key: Arc<dyn VaultKey>,
    interval: Duration,
) {
    if !enabled {
        return;
    }
    // Announced only once a reading has succeeded: said first, a platform
    // that then cannot answer would leave the log claiming a watch that is
    // not running, with the password held until the idle time instead.
    // No deadline on this one. Nothing is known yet about how long an answer
    // takes here, and "no answer" ends the watch for good — a verdict to
    // leave to the platform, not to a clock.
    let Some(locked_at_startup) = screen.is_locked().await else {
        tracing::warn!(
            "cannot read whether the screen is locked here, so the vault is not locked with \
             it — the master password is kept until `master_password_idle_secs` or exit"
        );
        return;
    };
    tracing::info!(
        "locking the vault with the screen — the master password is forgotten on lock, and \
         asked for when it is next needed"
    );

    // "Before we looked" counts as unlocked, so a screen that is already locked
    // when the agent starts is a lock like any other. Tempting to call it a
    // baseline instead — but a start that scans the vault may already have
    // asked for the password before this runs. Waiting for a later
    // unlock/relock would keep it for the whole locked session, which is the
    // window this exists to close.
    let mut previous = false;
    let mut current = locked_at_startup;
    let mut unreadable_in_a_row = 0u32;
    loop {
        if locking_now(previous, current) {
            tracing::info!("screen locked — the next signature asks for the master password");
            key.forget().await;
        }
        previous = current;

        tokio::time::sleep(interval).await;
        if let Some(next) = reading(screen.as_ref(), interval).await {
            // What the screen did during an outage went unseen, and the
            // password may have been typed again since the key was dropped
            // for it — so a reading of locked after one is acted on as news,
            // not as more of what was last seen.
            if unreadable_in_a_row >= MAX_UNREADABLE_IN_A_ROW {
                previous = false;
            }
            unreadable_in_a_row = 0;
            current = next;
        } else {
            // `current` is left as it was rather than guessed at, so a screen
            // that locks while the state cannot be read is still caught by the
            // first reading that succeeds. Past the limit nobody can vouch for
            // the screen, whatever it last was, and the key goes — once,
            // however long the outage lasts.
            unreadable_in_a_row = unreadable_in_a_row.saturating_add(1);
            if unreadable_in_a_row == MAX_UNREADABLE_IN_A_ROW {
                tracing::warn!(
                    "the screen lock state has been unreadable \
                     {unreadable_in_a_row} checks running, so the screen is taken for \
                     locked — the next signature asks for the master password"
                );
                key.forget().await;
            } else {
                tracing::debug!("could not read the screen lock state; trying again shortly");
            }
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Counts how often the key was forgotten.
    #[derive(Default)]
    struct CountingKey(Mutex<usize>);

    impl CountingKey {
        fn times(&self) -> usize {
            *self.0.lock().unwrap()
        }
    }

    #[async_trait::async_trait]
    impl VaultKey for CountingKey {
        async fn forget(&self) {
            *self.0.lock().unwrap() += 1;
        }
    }

    /// Hands out a scripted sequence of samples, `None` standing for a reading
    /// that failed. Asked for one past the end, it says the script is spent and
    /// never answers: by then the watch has acted on the last, and a watch
    /// that has started does not end by itself.
    struct Scripted {
        readings: Mutex<std::vec::IntoIter<Option<bool>>>,
        spent: tokio::sync::Notify,
    }

    impl Scripted {
        fn new(states: Vec<Option<bool>>) -> Arc<Self> {
            Arc::new(Self {
                readings: Mutex::new(states.into_iter()),
                spent: tokio::sync::Notify::new(),
            })
        }
    }

    #[async_trait::async_trait]
    impl ScreenLock for Scripted {
        async fn is_locked(&self) -> Option<bool> {
            let next = self.readings.lock().unwrap().next();
            if let Some(reading) = next {
                return reading;
            }
            self.spent.notify_one();
            std::future::pending().await
        }
    }

    /// Answers once, unlocked, and after that takes a reading and never
    /// gives one back.
    #[derive(Default)]
    struct Stalling(std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl ScreenLock for Stalling {
        async fn is_locked(&self) -> Option<bool> {
            if self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            Some(false)
        }
    }

    /// Says when it has been forgotten.
    #[derive(Default)]
    struct ForgottenKey(tokio::sync::Notify);

    #[async_trait::async_trait]
    impl VaultKey for ForgottenKey {
        async fn forget(&self) {
            self.0.notify_one();
        }
    }

    /// A screen this platform cannot read at all.
    struct Unreadable;

    #[async_trait::async_trait]
    impl ScreenLock for Unreadable {
        async fn is_locked(&self) -> Option<bool> {
            None
        }
    }

    /// Unlocked whenever asked, and records that it was asked.
    #[derive(Default)]
    struct Noted(std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl ScreenLock for Noted {
        async fn is_locked(&self) -> Option<bool> {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            Some(false)
        }
    }

    /// Run the watch over a sequence of readings that all succeed.
    async fn forgets_for(states: Vec<bool>) -> usize {
        forgets_for_readings(states.into_iter().map(Some).collect()).await
    }

    /// The same, for a sequence with failed readings in it.
    async fn forgets_for_readings(readings: Vec<Option<bool>>) -> usize {
        let key = Arc::new(CountingKey::default());
        let screen = Scripted::new(readings);
        // A real but negligible interval, so no clock control is needed. The
        // watch returns only when it never started; otherwise it is left
        // waiting for a reading past the script's end, and dropped there.
        tokio::select! {
            () = watch(true, screen.clone(), key.clone(), Duration::from_millis(1)) => {}
            () = screen.spent.notified() => {}
        }
        key.times()
    }

    #[tokio::test]
    async fn locking_forgets_the_key_once() {
        assert_eq!(forgets_for(vec![false, true]).await, 1);
    }

    #[tokio::test]
    async fn staying_locked_does_not_keep_forgetting() {
        // Forgetting again is pointless, and would fight a master-password
        // prompt answered while the screen is still locked.
        assert_eq!(forgets_for(vec![false, true, true, true]).await, 1);
    }

    #[tokio::test]
    async fn locking_again_after_an_unlock_forgets_again() {
        assert_eq!(forgets_for(vec![false, true, false, true]).await, 2);
    }

    #[tokio::test]
    async fn a_screen_that_never_locks_never_forgets() {
        assert_eq!(forgets_for(vec![false, false, false]).await, 0);
    }

    #[tokio::test]
    async fn starting_up_locked_drops_the_key_straight_away() {
        // A start that scans the vault may already hold the password, so a
        // screen that is already locked must be acted on rather than recorded
        // as a baseline.
        assert_eq!(forgets_for(vec![true, true]).await, 1);
        // and it is still a single drop across a locked stretch
        assert_eq!(forgets_for(vec![true, true, false, true]).await, 2);
    }

    #[tokio::test]
    async fn switched_off_it_never_even_looks() {
        // Nothing samples, nothing is forgotten, and no task sits in a loop for
        // a feature that was switched off.
        let key = Arc::new(CountingKey::default());
        let screen = Arc::new(Noted::default());
        watch(false, screen.clone(), key.clone(), Duration::from_millis(1)).await;
        assert!(
            !screen.0.load(std::sync::atomic::Ordering::SeqCst),
            "a disabled watch must not even look at the screen"
        );
        assert_eq!(key.times(), 0);
    }

    #[tokio::test]
    async fn a_failed_reading_is_survived_and_the_lock_after_it_still_counts() {
        // Restarting logind makes one reading fail. Giving up there would leave
        // the vault open for the rest of the session, so the lock that follows
        // must still be seen.
        assert_eq!(
            forgets_for_readings(vec![Some(false), None, Some(true)]).await,
            1
        );
    }

    #[tokio::test]
    async fn a_failed_reading_is_not_mistaken_for_an_unlocked_screen() {
        // The state is left as it was rather than guessed at, so a failure in the
        // middle of a locked stretch does not read as an unlock — and the relock
        // that never happened does not drop the key a second time.
        assert_eq!(
            forgets_for_readings(vec![Some(false), Some(true), None, Some(true)]).await,
            1
        );
    }

    #[tokio::test]
    async fn readings_that_keep_failing_count_as_a_lock_and_only_one() {
        // Nobody can vouch for the screen any more, so the key goes — at the
        // third failure, and not again at the fourth and fifth.
        assert_eq!(
            forgets_for_readings(vec![Some(false), None, None, None]).await,
            1
        );
        assert_eq!(
            forgets_for_readings(vec![Some(false), None, None, None, None, None]).await,
            1
        );
    }

    #[tokio::test]
    async fn an_outage_costs_the_key_whatever_the_screen_last_was() {
        // Locked when last seen is no better known than unlocked: it may have
        // been unlocked since and the password typed again. Once for starting
        // up locked, once for the outage.
        assert_eq!(
            forgets_for_readings(vec![Some(true), None, None, None]).await,
            2
        );
        // and an outage that ends with the screen open is that one drop alone
        assert_eq!(
            forgets_for_readings(vec![Some(false), None, None, None, Some(false)]).await,
            1
        );
    }

    #[tokio::test]
    async fn a_screen_found_locked_when_it_can_be_read_again_is_a_lock_of_its_own() {
        // The password may have been typed again since the outage cost the
        // key: once for the outage, once for the lock then seen.
        assert_eq!(
            forgets_for_readings(vec![Some(false), None, None, None, Some(true)]).await,
            2
        );
        // and staying locked after that is still not locking again
        assert_eq!(
            forgets_for_readings(vec![Some(false), None, None, None, Some(true), Some(true)]).await,
            2
        );
    }

    #[tokio::test]
    async fn a_screen_locked_before_an_outage_and_after_it_is_still_a_lock_then() {
        // Nothing seen says it stayed locked in between, and the password may
        // have been typed again while it was not: once for starting up
        // locked, once for the outage, once for the lock seen after it.
        assert_eq!(
            forgets_for_readings(vec![Some(true), None, None, None, Some(true)]).await,
            3
        );
    }

    #[tokio::test]
    async fn the_watch_outlives_an_outage_and_catches_the_lock_after_it() {
        assert_eq!(
            forgets_for_readings(vec![Some(false), None, None, None, Some(false), Some(true)])
                .await,
            2
        );
    }

    #[tokio::test]
    async fn failures_short_of_the_limit_start_over_once_a_reading_succeeds() {
        // two and two, never three running
        assert_eq!(
            forgets_for_readings(vec![
                Some(false),
                None,
                None,
                Some(false),
                None,
                None,
                Some(false)
            ])
            .await,
            0
        );
    }

    /// Run the watch over `screen` until the key is forgotten. The watch does
    /// not end once started, so returning is the key having been forgotten —
    /// and not returning is a failure, not a suite that hangs.
    async fn forgotten_behind(screen: Arc<dyn ScreenLock>) {
        let key = Arc::new(ForgottenKey::default());
        let watching = async {
            tokio::select! {
                () = watch(true, screen, key.clone(), Duration::from_millis(1)) => {
                    unreachable!("a watch that started does not end")
                }
                () = key.0.notified() => {}
            }
        };
        tokio::time::timeout(Duration::from_secs(10), watching)
            .await
            .expect("the key is forgotten");
    }

    #[tokio::test]
    async fn readings_that_never_come_back_count_as_a_lock_too() {
        // Waited on for ever, the first of them would be where the watch
        // stopped.
        forgotten_behind(Arc::new(Stalling::default())).await;
    }

    #[tokio::test]
    async fn a_platform_that_cannot_answer_is_not_watched() {
        let key = Arc::new(CountingKey::default());
        watch(
            true,
            Arc::new(Unreadable),
            key.clone(),
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(key.times(), 0);
    }
}
