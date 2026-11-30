//! Where a connection is bound: the hosts it has proved it is with, by
//! `session-bind@openssh.com`, and what a binding that was refused leaves it
//! able to do.

use ssh_agent_lib::proto::Response;

use crate::confirm::SessionBinding;
use crate::knownhosts::HostNames;
use crate::signing;

/// What a connection's first binding said of the connection, when that
/// binding was refused.
///
/// A refused binding is not the same as none. `ssh` binds every connection it
/// opens before anything else can use it, and carries on when the agent says
/// no — so on a connection it forwards, the binding is `ssh`'s to send but the
/// far host's to fill, and that host can fill it with a key this agent
/// refuses. Treated as unbound, its requests would then read as local ones:
/// no hop, no forwarding warning, and anything signed.
///
/// The forwarding flag is what tells the two apart. It is `ssh`'s own byte,
/// not the host's, and `ssh` sets it before the far side can send anything.
#[derive(Clone, Copy)]
pub enum RefusedBinding {
    /// `ssh` was forwarding this connection onward, or the binding was too
    /// malformed to say. Nothing is signed for it: where it leads is unknown.
    Forwarded,
    /// `ssh` was logging in to a host whose key could not be checked here.
    /// Only `ssh` is on such a connection, so it signs as an unbound one
    /// does — with a prompt that says so, and an approval that is not
    /// remembered: `ConfirmContext::unchecked_host`.
    Direct,
}

/// A forwarded connection is driven by whoever holds the far end, and they
/// can mint a valid binding per host key they control. Without a ceiling
/// they could grow this list — and every confirmation prompt built from it —
/// without bound. OpenSSH's agent uses the same limit.
pub const MAX_SESSION_BINDINGS: usize = 16;

/// A session id is a key-exchange hash, at most 64 bytes; OpenSSH's agent
/// allows twice that. Kept for the connection's life, so bounded, or a peer
/// could fill memory one signed binding at a time.
pub const MAX_SESSION_ID_BYTES: usize = 128;

/// A host key is a few hundred bytes, and a certificate over one a few
/// kilobytes even listing every name the host answers to; this allows far
/// more. Kept for the connection's life as the session id is, and a
/// certificate's text fields are the peer's to fill, so without a cap the
/// binding limit would bound nothing.
pub const MAX_HOST_KEY_BYTES: usize = 64 * 1024;

/// One connection's bindings.
#[derive(Clone, Default)]
pub struct Bindings {
    /// Hosts this connection has bound itself to, oldest hop first.
    chain: Vec<SessionBinding>,
    /// Set when the first binding this connection sent was refused; see
    /// `RefusedBinding`. Nothing binds after that, so a connection has
    /// bindings or this, never both.
    refused: Option<RefusedBinding>,
}

impl Bindings {
    /// The hosts bound so far, oldest hop first.
    pub fn chain(&self) -> &[SessionBinding] {
        &self.chain
    }

    /// What the first binding said of the connection, when it was refused.
    pub const fn refused(&self) -> Option<RefusedBinding> {
        self.refused
    }

    /// Record where this connection is bound, so the confirmation prompt
    /// can say whether a request reached us over a forwarded agent.
    ///
    /// `session-bind@openssh.com` is what OpenSSH sends on every connection:
    /// the far host's key, the session id, and that host's signature over
    /// it. Verifying the signature is what makes the hop trustworthy — an
    /// unverifiable binding is refused rather than displayed, and what the
    /// connection may do after that is `RefusedBinding`'s to say.
    ///
    /// Decoded by `signing::session_bind` rather than the library's type,
    /// which reads the host key as a plain key: a host with a certificate
    /// sends the certificate, and a binding refused for that would cost
    /// every such host its connection.
    pub fn bind(&mut self, details: &[u8]) -> Response {
        if self.refused.is_some() {
            tracing::warn!(
                "refusing a session binding: this connection already sent one that was refused"
            );
            return Response::Failure;
        }
        let Some(bind) = signing::session_bind(details) else {
            tracing::warn!("refusing a malformed session binding");
            return self.refuse(true);
        };
        if bind.session_id.len() > MAX_SESSION_ID_BYTES {
            tracing::warn!(
                "refusing a session binding whose session id is longer than any key exchange \
                 produces"
            );
            return self.refuse(bind.is_forwarding);
        }
        if bind.host_key.len() > MAX_HOST_KEY_BYTES {
            tracing::warn!(
                "refusing a session binding whose host key is larger than any host sends"
            );
            return self.refuse(bind.is_forwarding);
        }
        let host_key = match signing::bound_host_key(&bind) {
            Ok(host_key) => host_key,
            Err(e) => {
                tracing::warn!("refusing a session binding: {e}");
                return self.refuse(bind.is_forwarding);
            }
        };
        self.append(&bind, &host_key)
    }

    /// Add a verified binding to this connection's chain, by OpenSSH's own
    /// rules for what may follow one (`process_ext_session_bind`).
    ///
    /// A hop that is not forwarding the agent is the connection's
    /// destination, and nothing binds after it. A binding seen before — the
    /// same host key for the same session — is a replay and changes nothing.
    /// The same session under another key is a peer rewriting the chain, and
    /// is refused. A key seen before with a new session is a new connection
    /// to a host already on the chain, and is appended like any other hop:
    /// one wildcard host certificate serves many hosts under one key, and
    /// `ssh -A a` then `ssh a` is a chain of two. Replaying a retained
    /// binding this way buys a peer nothing: what it moves the connection to
    /// is a signature for that session, which the same peer could have by
    /// connecting to that host afresh — and the prompt names the host, warns
    /// of the forwarding, and says so when the request does not hold the
    /// signature to that host.
    fn append(
        &mut self,
        bind: &signing::SessionBindRequest<'_>,
        host_key: &ssh_key::public::KeyData,
    ) -> Response {
        if self.chain.last().is_some_and(|last| !last.is_forwarding) {
            tracing::warn!(
                "refusing a session binding: this connection is already bound to its \
                 destination"
            );
            return Response::Failure;
        }
        let host_fingerprint = host_key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        // Compared as the bytes the host sent, not by fingerprint: two
        // certificates over one key are two host keys, and a request bound
        // to the second has to find the second recorded.
        if self
            .chain
            .iter()
            .any(|seen| seen.host_key == bind.host_key && seen.session_id == bind.session_id)
        {
            return Response::Success;
        }
        if self
            .chain
            .iter()
            .any(|seen| seen.session_id == bind.session_id)
        {
            tracing::warn!(
                "refusing a session binding: this session is already bound to another host key"
            );
            return Response::Failure;
        }
        if self.chain.len() >= MAX_SESSION_BINDINGS {
            tracing::warn!(
                "refusing a session binding: this connection already has \
                 {MAX_SESSION_BINDINGS}"
            );
            return Response::Failure;
        }
        tracing::debug!(host = %host_fingerprint, forwarding = bind.is_forwarding,
            "session bound");
        self.chain.push(SessionBinding {
            host_fingerprint,
            // Named when a signature is actually asked for; see `named`.
            host_name: None,
            is_forwarding: bind.is_forwarding,
            session_id: bind.session_id.to_vec(),
            host_key: bind.host_key.to_vec(),
        });
        Response::Success
    }

    /// Refuse a binding that could not be read or checked, and remember it if
    /// it was the connection's first. One refused later changes nothing: the
    /// bindings already accepted still say what may be signed.
    const fn refuse(&mut self, forwarding: bool) -> Response {
        if self.chain.is_empty() {
            self.refused = Some(if forwarding {
                RefusedBinding::Forwarded
            } else {
                RefusedBinding::Direct
            });
        }
        Response::Failure
    }

    /// This connection's bindings, each with the name `known_hosts` gives its
    /// host key, so the prompt can say "github.com" instead of 43 characters
    /// of base64.
    pub async fn named(&self, host_names: &HostNames) -> Vec<SessionBinding> {
        let mut bindings = self.chain.clone();
        let fingerprints = bindings
            .iter()
            .map(|bind| bind.host_fingerprint.clone())
            .collect();
        // Fewer names than bindings if the lookup gave up; zip stops at the
        // shorter side and the rest keep their fingerprints.
        for (bind, name) in bindings
            .iter_mut()
            .zip(host_names.names_for(fingerprints).await)
        {
            bind.host_name = name;
        }
        bindings
    }
}
