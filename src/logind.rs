//! Whether logind says this session's screen is locked.
//!
//! `LockedHint` is the flag a desktop sets when it locks the screen and clears
//! when it unlocks, and logind keeps it per session — which makes it the one
//! place to ask that does not depend on which desktop is running.
//!
//! Its limit is that a desktop which never sets it looks permanently unlocked,
//! and nothing here can tell that apart from a screen nobody has locked. There
//! is no second source to cross-check against, so this reports what logind says
//! and `vaultlock` decides what to do with it.

/// One property on one object, which is the whole of what this needs.
#[zbus::proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1",
    // Resolved by logind to the caller's own session or, for a user service
    // that belongs to no session, to the user's display session. Either way
    // that is the session whose screen locks, so asking for it by name saves
    // looking one up by pid.
    default_path = "/org/freedesktop/login1/session/auto"
)]
trait LoginSession {
    /// Read live rather than from the proxy's property cache: a cached value is
    /// only as fresh as the change signals behind it, and a stale `false` here
    /// would mean the vault quietly never locks. `emits_changed_signal =
    /// "false"` is what turns that caching off.
    #[zbus(property(emits_changed_signal = "false"))]
    fn locked_hint(&self) -> zbus::Result<bool>;
}

/// The flag, or `None` when there is no bus, no logind or no session to ask
/// about — a container, a plain ssh login, a machine without systemd.
///
/// A connection per reading, kept for none. The probe runs every few seconds
/// and a handshake on a local socket costs next to nothing; a connection kept
/// would be one to notice the death of and replace, and until that was done a
/// bus that restarted would read as a screen nobody can vouch for.
pub async fn locked_hint() -> Option<bool> {
    let bus = zbus::Connection::system().await.ok()?;
    LoginSessionProxy::new(&bus)
        .await
        .ok()?
        .locked_hint()
        .await
        .ok()
}
