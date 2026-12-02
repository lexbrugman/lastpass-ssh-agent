use std::sync::Arc;

use crate::keystore::KeyEntry;
use crate::prompt::{Failure, Transport};
use crate::requester::Requester;

mod wording;

pub use wording::{approval_question, describe_request, needs_caution};

/// What the user is being asked to approve. Everything here may be shown in
/// a dialog; none of it is secret. `key_name` comes from the vault/config
/// and must be treated as untrusted text by implementations.
#[derive(Debug, Clone)]
pub struct ConfirmContext {
    pub key_name: String,
    pub fingerprint: String,
    pub item_id: String,
    /// pid/uid of the connecting process, when the socket tells us.
    pub peer: Option<PeerInfo>,
    /// The process behind that pid, looked up once when this is built, so
    /// the prompt and a remembered approval describe the same snapshot.
    pub requester: Option<Requester>,
    /// Hosts this connection is bound to, oldest hop first. Empty when the
    /// client sent no binding (local tools like `ssh-add`, or OpenSSH < 8.9).
    pub bindings: Vec<SessionBinding>,
    /// The account the request logs in to, as what is being signed names it.
    /// Known only on a bound connection, where nothing but a userauth request
    /// is signed. The requester's to choose, so untrusted — and kept as the
    /// bytes signed, since the server is what decides which of them differ.
    pub user: Option<Vec<u8>>,
    /// The namespace of an `ssh-keygen -Y sign` signature — `git` for a commit
    /// or tag — when that is what is being signed rather than a login. The
    /// requester's to choose, like `user`, and kept as bytes for the same
    /// reason.
    pub namespace: Option<Vec<u8>>,
    /// Whether a yes to this is kept and answers the same question again
    /// until the vault locks, so the prompt can say what the yes covers.
    pub remembered: bool,
    /// The request reached the agent over a forward and does not name its
    /// server, so the last binding is the forwarded side's word and nothing
    /// in what gets signed holds it to that host. See `wire::Userauth`.
    pub unverified_destination: bool,
    /// The client did say where it was signing in, with a host key that could
    /// not be checked here, so the connection is unbound and what is signed
    /// over it is held to nothing. The prompt says the destination is unknown
    /// and why, since "not stated" would be untrue — and the answer is never
    /// remembered: it would be for a host nobody could name.
    pub unchecked_host: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PeerInfo {
    pub pid: Option<i32>,
    pub uid: u32,
}

/// One verified `session-bind@openssh.com` hop: which host the SSH session
/// is with, and whether the agent is being forwarded onward from it.
#[derive(Debug, Clone)]
pub struct SessionBinding {
    pub host_fingerprint: String,
    /// The name `known_hosts` records for that key, when it records one.
    /// Untrusted text like any other: escaped before display.
    pub host_name: Option<String>,
    pub is_forwarding: bool,
    /// The session the host signed for, which a signature on this connection
    /// has to be for as well.
    pub session_id: Vec<u8>,
    /// The host's key as it travels on the wire, which a host-bound request
    /// has to name.
    pub host_key: Vec<u8>,
}

impl ConfirmContext {
    pub fn new(entry: &KeyEntry, peer: Option<PeerInfo>, bindings: Vec<SessionBinding>) -> Self {
        Self::describing(
            entry.name.clone(),
            entry.fingerprint(),
            entry.item_id.clone(),
            peer,
            bindings,
        )
    }

    /// For a request about no real key — `doctor`'s test prompt.
    pub fn describing(
        key_name: String,
        fingerprint: String,
        item_id: String,
        peer: Option<PeerInfo>,
        bindings: Vec<SessionBinding>,
    ) -> Self {
        Self {
            key_name,
            fingerprint,
            item_id,
            peer,
            requester: peer.and_then(|peer| peer.pid).and_then(Requester::of),
            bindings,
            user: None,
            namespace: None,
            remembered: false,
            unverified_destination: false,
            unchecked_host: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    /// Denied, timed out, or the confirmer failed — all fail closed.
    Deny,
}

#[async_trait::async_trait]
pub trait Confirmer: Send + Sync {
    async fn confirm(&self, ctx: &ConfirmContext) -> Decision;
}

/// Confirmation over whichever transport reaches the user.
///
/// Fails closed: every way of not getting a yes is a deny. Each is logged as
/// what it was, because a refusal and a prompt that never appeared look
/// identical from outside — both simply stop the signature — and this is the
/// last place that can still tell them apart.
pub struct TransportConfirmer {
    transport: Arc<dyn Transport>,
}

impl TransportConfirmer {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self { transport }
    }
}

#[async_trait::async_trait]
impl Confirmer for TransportConfirmer {
    async fn confirm(&self, ctx: &ConfirmContext) -> Decision {
        match self
            .transport
            .ask_to_confirm(&describe_request(ctx), needs_caution(ctx))
            .await
        {
            Ok(true) => Decision::Approve,
            Ok(false) => {
                tracing::info!("confirmation declined, denying");
                Decision::Deny
            }
            Err(Failure::TimedOut) => {
                tracing::info!("confirmation timed out, denying");
                Decision::Deny
            }
            Err(Failure::TooLong(max)) => {
                tracing::info!(max, "the answer ran past what one can be, denying");
                Decision::Deny
            }
            Err(Failure::Unavailable(why)) => {
                tracing::warn!(
                    "the confirmation prompt could not be shown, so the signature is denied — \
                     nobody refused it: {why}"
                );
                Decision::Deny
            }
        }
    }
}

pub fn from_config(config: &crate::config::Config) -> crate::error::Result<Arc<dyn Confirmer>> {
    Ok(match crate::prompt::from_config(config)? {
        None => Arc::new(NoConfirmer),
        Some(transport) => Arc::new(TransportConfirmer::new(transport)),
    })
}

/// Used when `confirm = "off"` globally. A per-key override is handled by not
/// asking at all.
pub struct NoConfirmer;

#[async_trait::async_trait]
impl Confirmer for NoConfirmer {
    async fn confirm(&self, _ctx: &ConfirmContext) -> Decision {
        Decision::Approve
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::config::Config;

    use crate::testutil::fixtures::*;

    pub(super) fn entry() -> KeyEntry {
        KeyEntry {
            item_id: "42".into(),
            name: "ctx key".into(),
            public: ssh_key::PublicKey::from_openssh(ED25519_PUB.trim()).unwrap(),
            confirm: true,
            passphrase_fallback: crate::config::PassphraseFallback::default(),
        }
    }

    #[tokio::test]
    async fn no_confirmer_always_approves() {
        let ctx = ConfirmContext::new(&entry(), None, Vec::new());
        assert_eq!(NoConfirmer.confirm(&ctx).await, Decision::Approve);
        assert_eq!(ctx.key_name, "ctx key");
        assert_eq!(ctx.item_id, "42");
        assert!(ctx.fingerprint.starts_with("SHA256:"));
    }

    /// A transport that answers as told, and keeps what it was asked.
    struct FakeTransport {
        verdict: Result<bool, Failure>,
        asked: std::sync::Mutex<Vec<(String, bool)>>,
    }

    #[async_trait::async_trait]
    impl Transport for FakeTransport {
        async fn ask_to_confirm(&self, message: &str, caution: bool) -> Result<bool, Failure> {
            self.asked
                .lock()
                .unwrap()
                .push((message.to_string(), caution));
            self.verdict.clone()
        }
        async fn ask_for_secret(
            &self,
            _message: &str,
        ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, Failure> {
            unreachable!("a confirmer never asks for a secret")
        }
    }

    /// Shared body: what each thing a transport can come back with decides.
    async fn expect_decision(verdict: Result<bool, Failure>, expected: Decision) {
        let transport = Arc::new(FakeTransport {
            verdict: verdict.clone(),
            asked: std::sync::Mutex::new(Vec::new()),
        });
        let confirmer = TransportConfirmer::new(transport.clone());
        let ctx = ConfirmContext::new(&entry(), None, Vec::new());
        assert_eq!(confirmer.confirm(&ctx).await, expected, "{verdict:?}");
        // the question put is the request's description
        let asked = transport.asked.lock().unwrap();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0], (describe_request(&ctx), false));
    }

    #[tokio::test]
    async fn a_yes_approves() {
        expect_decision(Ok(true), Decision::Approve).await;
    }

    #[tokio::test]
    async fn a_no_denies() {
        expect_decision(Ok(false), Decision::Deny).await;
    }

    #[tokio::test]
    async fn a_timeout_denies() {
        expect_decision(Err(Failure::TimedOut), Decision::Deny).await;
    }

    #[tokio::test]
    async fn an_overlong_answer_denies() {
        expect_decision(Err(Failure::TooLong(64)), Decision::Deny).await;
    }

    #[tokio::test]
    async fn a_prompt_that_could_not_be_shown_denies() {
        expect_decision(
            Err(Failure::Unavailable("no screen".into())),
            Decision::Deny,
        )
        .await;
    }

    #[test]
    fn from_config_selects_each_mode() {
        let build = |s: &str| {
            let config: Config = toml::from_str(s).unwrap();
            from_config(&config)
        };
        assert!(build("confirm = \"off\"").is_ok());
        assert!(build("confirm = \"osascript\"").is_ok());
        assert!(build("confirm = \"tty\"").is_ok());
        assert!(build("confirm = \"askpass\"\naskpass = \"/bin/true\"").is_ok());
        // config load-time validation normally rejects this; the defensive
        // branch in from_config must fail rather than default to anything
        assert!(build("confirm = \"askpass\"").is_err());
    }

    #[tokio::test]
    async fn a_request_to_be_cautious_about_is_put_as_one() {
        let transport = Arc::new(FakeTransport {
            verdict: Ok(true),
            asked: std::sync::Mutex::new(Vec::new()),
        });
        let forwarded = ConfirmContext::new(
            &entry(),
            None,
            vec![SessionBinding {
                host_fingerprint: "SHA256:fp".into(),
                host_name: None,
                is_forwarding: true,
                session_id: Vec::new(),
                host_key: Vec::new(),
            }],
        );
        TransportConfirmer::new(transport.clone())
            .confirm(&forwarded)
            .await;
        assert!(transport.asked.lock().unwrap()[0].1);
    }
}
