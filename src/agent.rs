use std::sync::Arc;

use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::extension::{MessageExtension as _, QueryResponse, SessionBind};
use ssh_agent_lib::proto::{Extension, Identity, Request, Response, SignRequest};
use ssh_key::{PrivateKey, Signature};
use zeroize::Zeroizing;

use crate::approvals::{Answer, Approvals};
use crate::confirm::{ConfirmContext, Confirmer, Decision, PeerInfo, SessionBinding};
use crate::interaction::InteractionGate;
use crate::keystore::{KeyEntry, Served};
use crate::lpass::{Access, LpassClient};
use crate::passphrase::Unlocker;
use crate::signing;

/// The agent proper. Holds no private-key material — only the public-key ->
/// LastPass-item map and the means to fetch/confirm/sign.
///
/// Cloned once per client connection; shared state lives behind `Arc`s.
#[derive(Clone)]
pub struct LpassAgent {
    store: Served,
    /// The vault. Every call says what it is for: a signature's fetch is fed
    /// only the master password already held, so it can never put a prompt on
    /// screen and needs no interaction gate; only a vault found locked is
    /// asked for the password, and only under the gate, since asking is an
    /// interaction like any other.
    lpass: Arc<dyn LpassClient>,
    confirmer: Arc<dyn Confirmer>,
    /// What has been approved since the vault last locked, when remembering
    /// is on.
    approvals: Arc<Approvals>,
    /// Decrypts the fetched key, resolving a passphrase the vault does not
    /// hold. Reached only for an encrypted key.
    unlocker: Arc<Unlocker>,
    /// Names the hosts a connection is bound to. Read per signature, since
    /// `ssh` records a new host as it agrees to connect — before the signature
    /// the prompt is about.
    host_names: Arc<crate::knownhosts::HostNames>,
    /// One *interaction* at a time, shared by every connection.
    ///
    /// Taken by the first prompt a request shows and held until that request
    /// ends; a request that shows none never takes it and runs alongside the
    /// others. `InteractionGate` documents why it is both late to take and late
    /// to release.
    interaction: Arc<tokio::sync::Mutex<()>>,
    /// pid/uid of the connected client, filled in per session.
    peer: Option<PeerInfo>,
    /// Hosts this connection has bound itself to, oldest hop first. Per
    /// connection: a fresh session starts with none.
    bindings: Vec<SessionBinding>,
    /// Set when the first binding this connection sent was refused; see
    /// `RefusedBinding`. Nothing binds after that, so a connection has
    /// bindings or this, never both.
    refused_binding: Option<RefusedBinding>,
    /// The file the served identities may have been read from, so a signature
    /// that finds the vault contradicting it can discard it.
    remembered: Option<std::path::PathBuf>,
    /// Told after every signature that succeeds, since that is the moment the
    /// vault is known to be reachable.
    refresher: Option<Arc<crate::refresh::Refresher>>,
}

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
enum RefusedBinding {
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
const MAX_SESSION_BINDINGS: usize = 16;

/// A session id is a key-exchange hash, at most 64 bytes; OpenSSH's agent
/// allows twice that. Kept for the connection's life, so bounded, or a peer
/// could fill memory one signed binding at a time.
const MAX_SESSION_ID_BYTES: usize = 128;

/// A host key is a few hundred bytes, and a certificate over one a few
/// kilobytes even listing every name the host answers to; this allows far
/// more. Kept for the connection's life as the session id is, and a
/// certificate's text fields are the peer's to fill, so without a cap the
/// binding limit would bound nothing.
const MAX_HOST_KEY_BYTES: usize = 64 * 1024;

/// The longest account name a request may log in as, or namespace it may sign
/// under. Either is tens of bytes, and the longest account name any directory
/// allows is about this; both are the requester's to fill, and a remembered
/// approval keeps them until the vault locks.
const MAX_NAME_BYTES: usize = 1024;

/// The most bcrypt-pbkdf rounds an encrypted key may declare. The count sits in
/// the key file in the clear, the vault item is whoever wrote it's to fill,
/// and the derivation runs on the thread every other request waits on — so an
/// unbounded one stalls the whole agent for as long as its author likes.
/// `ssh-keygen` writes a count in the tens, and `-a 100` is the usual advice
/// for a slow one; this allows ten times that.
const MAX_KDF_ROUNDS: u32 = 1024;

impl LpassAgent {
    pub fn new(
        store: Served,
        lpass: Arc<dyn LpassClient>,
        confirmer: Arc<dyn Confirmer>,
        unlocker: Arc<Unlocker>,
        host_names: Arc<crate::knownhosts::HostNames>,
    ) -> Self {
        Self {
            store,
            lpass,
            confirmer,
            approvals: Arc::new(Approvals::off()),
            unlocker,
            host_names,
            interaction: Arc::new(tokio::sync::Mutex::new(())),
            peer: None,
            bindings: Vec::new(),
            refused_binding: None,
            remembered: None,
            refresher: None,
        }
    }

    /// Remember approvals until the vault locks; see `approvals`.
    #[must_use]
    pub fn with_approvals(mut self, approvals: Arc<Approvals>) -> Self {
        self.approvals = approvals;
        self
    }

    /// Keep the served set current between starts; see `refresh`.
    #[must_use]
    pub fn with_refresher(mut self, refresher: Arc<crate::refresh::Refresher>) -> Self {
        self.refresher = Some(refresher);
        self
    }

    /// Name the file an earlier start wrote the identities to.
    ///
    /// Not whether this start was served from it: a start that scanned wrote
    /// the same file, and a rotation after that would strand the next start on
    /// it just the same.
    #[must_use]
    pub fn with_remembered_file(mut self, path: std::path::PathBuf) -> Self {
        self.remembered = Some(path);
        self
    }

    pub fn with_peer(&self, peer: Option<PeerInfo>) -> Self {
        Self {
            peer,
            ..self.clone()
        }
    }

    fn handle_extension(&mut self, extension: &Extension) -> Response {
        // A client may ask what we support before using anything. Answering
        // matters: one that negotiates this way would otherwise never send a
        // session binding, and forwarded requests would lose their host
        // chain — silently, since everything else still works.
        if extension.name == QueryResponse::NAME {
            return Extension::new_message(QueryResponse {
                extensions: vec![SessionBind::NAME.into()],
            })
            .map_or(Response::Failure, Response::ExtensionResponse);
        }
        if extension.name != SessionBind::NAME {
            // The name is the client's to choose, and this line can share a
            // terminal with a prompt.
            tracing::debug!(
                extension = %crate::text::display_bounded(&extension.name),
                "refusing unsupported extension"
            );
            return Response::Failure;
        }
        self.bind_session(extension.details.as_ref())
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
    fn bind_session(&mut self, details: &[u8]) -> Response {
        if self.refused_binding.is_some() {
            tracing::warn!(
                "refusing a session binding: this connection already sent one that was refused"
            );
            return Response::Failure;
        }
        let Some(bind) = signing::session_bind(details) else {
            tracing::warn!("refusing a malformed session binding");
            return self.refuse_binding(true);
        };
        if bind.session_id.len() > MAX_SESSION_ID_BYTES {
            tracing::warn!(
                "refusing a session binding whose session id is longer than any key exchange \
                 produces"
            );
            return self.refuse_binding(bind.is_forwarding);
        }
        if bind.host_key.len() > MAX_HOST_KEY_BYTES {
            tracing::warn!(
                "refusing a session binding whose host key is larger than any host sends"
            );
            return self.refuse_binding(bind.is_forwarding);
        }
        let host_key = match signing::bound_host_key(&bind) {
            Ok(host_key) => host_key,
            Err(e) => {
                tracing::warn!("refusing a session binding: {e}");
                return self.refuse_binding(bind.is_forwarding);
            }
        };
        self.append_binding(&bind, &host_key)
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
    fn append_binding(
        &mut self,
        bind: &signing::SessionBindRequest<'_>,
        host_key: &ssh_key::public::KeyData,
    ) -> Response {
        if self.bindings.last().is_some_and(|last| !last.is_forwarding) {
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
            .bindings
            .iter()
            .any(|seen| seen.host_key == bind.host_key && seen.session_id == bind.session_id)
        {
            return Response::Success;
        }
        if self
            .bindings
            .iter()
            .any(|seen| seen.session_id == bind.session_id)
        {
            tracing::warn!(
                "refusing a session binding: this session is already bound to another host key"
            );
            return Response::Failure;
        }
        if self.bindings.len() >= MAX_SESSION_BINDINGS {
            tracing::warn!(
                "refusing a session binding: this connection already has \
                 {MAX_SESSION_BINDINGS}"
            );
            return Response::Failure;
        }
        tracing::debug!(host = %host_fingerprint, forwarding = bind.is_forwarding,
            "session bound");
        self.bindings.push(SessionBinding {
            host_fingerprint,
            // Named when a signature is actually asked for; see `host_names`.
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
    const fn refuse_binding(&mut self, forwarding: bool) -> Response {
        if self.bindings.is_empty() {
            self.refused_binding = Some(if forwarding {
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
    async fn named_bindings(&self) -> Vec<SessionBinding> {
        let mut bindings = self.bindings.clone();
        let fingerprints = bindings
            .iter()
            .map(|bind| bind.host_fingerprint.clone())
            .collect();
        // Fewer names than bindings if the lookup gave up; zip stops at the
        // shorter side and the rest keep their fingerprints.
        for (bind, name) in bindings
            .iter_mut()
            .zip(self.host_names.names_for(fingerprints).await)
        {
            bind.host_name = name;
        }
        bindings
    }

    /// The vault has just contradicted what this agent advertises for one item,
    /// so a file that would advertise it again at the next start is discarded.
    ///
    /// Only the vault's own verdicts reach here — a different key, or no key —
    /// never its unavailability: a locked vault or a timeout says nothing about
    /// the file, which would then be right and thrown away for nothing.
    fn discard_remembered(&self, item_id: &str, why: &str) {
        let Some(path) = &self.remembered else {
            return;
        };
        crate::files::remove_if_present(path).unwrap_or_else(could_not_discard);
        tracing::warn!(item = %item_id, path = %path.display(),
            "{why}, so the remembered identities were discarded — restart the agent to \
             serve what the vault holds");
    }

    /// The private key's bytes from the vault, and the answer the request
    /// holds by the time they are fetched — which is not always the one it
    /// came with.
    async fn fetch_private_key(
        &self,
        asked: &Asked<'_>,
        mut answer: Answer,
        gate: &mut InteractionGate,
    ) -> Result<(Answer, Fetch), AgentError> {
        let entry = asked.entry;
        // Without asking first, and without the gate: with the password held,
        // or the vault open in a shell, this is the whole fetch, and requests
        // that never reach the user run side by side. Only a vault found
        // locked is asked — and never on the strength of an answer from
        // memory. That was given while the vault was open, and the lock ends
        // it the moment it is seen, before any wait: the request gets a new
        // answer and looks again. So a no leaves the vault as locked as it
        // was found, nobody is asked for the master password by a request
        // that could not have used it, and one that went on a yes given to
        // another while it waited still does not ask.
        loop {
            let unasked = self
                .lpass
                .show_field(&entry.item_id, "Private Key", Access::Signing)
                .await;
            if !matches!(unasked, Err(crate::lpass::LpassError::Locked)) {
                return Ok((
                    answer,
                    Fetch {
                        key: unasked,
                        asked: false,
                    },
                ));
            }
            let Answer::Remembered(epoch) = answer else {
                break;
            };
            self.approvals.found_locked_in(epoch);
            tracing::info!(item = %entry.item_id, key = %entry.name,
                "the vault has locked since this was approved, so it is asked again before \
                 the vault is opened");
            answer = self.approval_for(asked, gate).await?;
            // A yes given just now may ask, and its request holds the gate
            // already. One from memory was given to another request while
            // this one waited, and the vault is probably open: look again.
            if !matches!(answer, Answer::Remembered(_)) {
                break;
            }
        }
        // Under the gate, because a master-password prompt is an interaction
        // like any other, and the gate is what keeps it off a screen another
        // request's dialog is on. With it held, an ask counted here can only
        // be this request's own.
        gate.enter().await;
        let before = self.approvals.unlocks();
        let key = self
            .lpass
            .show_field(&entry.item_id, "Private Key", Access::Asking)
            .await;
        Ok((
            answer,
            Fetch {
                key,
                asked: self.approvals.unlocks() != before,
            },
        ))
    }

    /// Everything that touches the private key, in one place.
    async fn sign_with(
        &self,
        entry: &KeyEntry,
        fetched: Result<Zeroizing<Vec<u8>>, crate::lpass::LpassError>,
        data: &[u8],
        flags: u32,
        gate: &mut InteractionGate,
    ) -> Result<Signature, String> {
        let pem: Zeroizing<Vec<u8>> = match fetched {
            Ok(pem) => pem,
            Err(e) => {
                // Absence is the vault's verdict on the key, where a locked vault
                // or a timeout is only the vault being unavailable and says
                // nothing about it.
                if matches!(
                    e,
                    crate::lpass::LpassError::ItemNotFound(_)
                        | crate::lpass::LpassError::FieldNotFound { .. }
                ) {
                    self.discard_remembered(&entry.item_id, "the vault no longer holds this key");
                }
                return Err(format!("fetching private key: {e}"));
            }
        };
        if pem.is_empty() {
            return Err("item has an empty Private Key field".into());
        }

        let mut key =
            PrivateKey::from_openssh(&*pem).map_err(|e| format!("parsing private key: {e}"))?;

        // The vault item could have been edited since startup; never sign with
        // a key other than the one we advertised.
        //
        // Checked before unlocking, which an OpenSSH key allows because it
        // carries its public half in the clear even while encrypted. Doing it
        // afterwards would mean asking for the passphrase of a replacement key
        // this request is going to refuse anyway — and in `keychain` mode,
        // saving that passphrase over the one belonging to the key still being
        // advertised.
        if key.public_key().key_data() != entry.public.key_data() {
            self.discard_remembered(
                &entry.item_id,
                "the vault's key no longer matches the advertised one",
            );
            return Err("private key does not match the advertised public key — vault item changed since startup?".into());
        }

        // Before a passphrase is asked for or anything is derived, for the
        // same reason as the check above: this request is refused regardless.
        if let ssh_key::Kdf::Bcrypt { rounds, .. } = key.kdf()
            && *rounds > MAX_KDF_ROUNDS
        {
            return Err(format!(
                "private key declares {rounds} KDF rounds, more than the {MAX_KDF_ROUNDS} \
                 this agent derives — re-encrypt it with fewer (ssh-keygen -p -a 100)"
            ));
        }

        // Only an encrypted key resolves a passphrase at all: an unencrypted
        // one never fetches the field, never prompts, and costs nothing.
        if key.is_encrypted() {
            // Decryption lives with the passphrase, because "is this the right
            // passphrase?" and "did it decrypt?" are the same question — and a
            // passphrase is only ever saved once that question is answered.
            key = self.unlocker.unlock(entry, &key, gate).await?;
        }

        signing::sign_with_key(&key, data, flags).map_err(|e| e.to_string())
        // `key` (and the encrypted original) zeroize on drop here.
    }

    /// What the prompt for this request shows, over `bindings`.
    fn context_for(&self, asked: &Asked<'_>, bindings: Vec<SessionBinding>) -> ConfirmContext {
        ConfirmContext {
            user: asked.user.map(<[u8]>::to_vec),
            namespace: asked.namespace.map(<[u8]>::to_vec),
            unverified_destination: asked.unverified_destination,
            // only a direct login's refusal gets this far
            unchecked_host: self.refused_binding.is_some(),
            ..ConfirmContext::new(asked.entry, self.peer, bindings)
        }
    }

    /// The question an approval of `ctx` is remembered under, when it may be
    /// remembered at all.
    ///
    /// Past the first hop, a host the request does not name is the forwarded
    /// side's claim: an approval for it is not remembered, or whoever made
    /// the claim could reuse it for a session of their choosing — unless the
    /// config says to anyway.
    fn question_for(&self, ctx: &ConfirmContext) -> Option<String> {
        (!ctx.unverified_destination || self.approvals.remembers_unverified())
            .then(|| crate::confirm::approval_question(ctx))
            .flatten()
    }

    /// The lock epoch `question` was approved in, when that approval stands.
    fn remembered(&self, question: Option<&str>) -> Option<u64> {
        question.and_then(|question| self.approvals.remembered_in(question))
    }

    /// The user's answer for this request: remembered, or asked for now.
    ///
    /// A denial ends the request here.
    async fn approval_for(
        &self,
        asked: &Asked<'_>,
        gate: &mut InteractionGate,
    ) -> Result<Answer, AgentError> {
        let entry = asked.entry;
        // The host lookup first: it can wait on the filesystem, and nothing
        // about it needs the user, so no other request should stand behind it.
        let bindings = self.named_bindings().await;
        let mut ctx = self.context_for(asked, bindings);
        let mut question = self.question_for(&ctx);
        // Asked again once the gate is held: a second request with the same
        // question, arriving while the first was on screen, would otherwise
        // put a second prompt up for an answer just given. The context is
        // rebuilt there too, so what the prompt shows and what is remembered
        // are one snapshot of the requester, taken now rather than before
        // the wait. A request answered from memory takes no gate here; the
        // vault turning out locked under it ends that answer, and
        // `fetch_private_key` comes back here for a new one before the vault
        // is opened.
        let mut answered = self.remembered(question.as_deref());
        if answered.is_none() {
            gate.enter().await;
            ctx = self.context_for(asked, ctx.bindings);
            question = self.question_for(&ctx);
            answered = self.remembered(question.as_deref());
        }
        if let Some(epoch) = answered {
            tracing::info!(item = %entry.item_id, key = %entry.name,
                "signature approved as before, for the same requester and hosts");
            return Ok(Answer::Remembered(epoch));
        }
        // What the yes about to be asked for covers, by the rule `settle`
        // files it under: remembering is on, and this is a question that can
        // be remembered at all.
        ctx.remembered = question.is_some() && self.approvals.remembers();
        self.ask(entry, &ctx, question).await
    }

    /// Put the prompt up. `question` is what a yes is remembered under.
    async fn ask(
        &self,
        entry: &KeyEntry,
        ctx: &ConfirmContext,
        question: Option<String>,
    ) -> Result<Answer, AgentError> {
        match self.confirmer.confirm(ctx).await {
            Decision::Approve => Ok(Answer::Given {
                question,
                epoch: self.approvals.epoch(),
            }),
            Decision::Deny => {
                // Not "denied by user": a prompt that could not be shown
                // denies too, and claiming a refusal that never happened
                // sends whoever reads this looking in the wrong place. The
                // confirmer has just logged which it was.
                tracing::info!(item = %entry.item_id, key = %entry.name,
                    "signature denied");
                Err(AgentError::Failure)
            }
        }
    }

    /// Whom a request on a bound connection logs in as, and whether it names
    /// the host it is for. An unbound connection has neither.
    ///
    /// On a bound connection, what is signed has to be a userauth request
    /// for the session bound last — OpenSSH's own rule. A binding is a
    /// host's signature over a session id, replayable by anyone who has
    /// ever connected to that host, so without this a request for one host
    /// could wear another's binding and the prompt would name the wrong
    /// host; and data that is not a userauth request at all is not what
    /// `ssh` sends on a bound connection.
    ///
    /// Past the first hop the binding itself is the forwarded side's to
    /// send, with a session id of its choosing: only a request that names
    /// its server is held to the host the prompt shows. One that does not
    /// is still signed — plenty of servers offer nothing else — and the
    /// prompt says what it cannot vouch for.
    fn login_for(&self, entry: &KeyEntry, data: &[u8]) -> Result<Login, AgentError> {
        let Some(bound) = self.bindings.last() else {
            return Ok(Login::default());
        };
        let public_key = entry.public.to_bytes().unwrap_or_else(unencodable);
        match signing::userauth_request(data, &public_key, &bound.host_key) {
            Some(userauth) if userauth.session_id == bound.session_id => {
                if userauth.user.len() > MAX_NAME_BYTES {
                    tracing::warn!(item = %entry.item_id, key = %entry.name,
                        "refusing to sign: the request logs in as a name longer than \
                         any account's");
                    return Err(AgentError::Failure);
                }
                Ok(Login {
                    user: Some(userauth.user.to_vec()),
                    unverified_destination: self.bindings.len() > 1 && !userauth.host_bound,
                })
            }
            Some(_) => {
                tracing::warn!(item = %entry.item_id, key = %entry.name,
                    host = %bound.host_fingerprint,
                    "refusing to sign: the request is for a session other than the one \
                     this connection is bound to");
                Err(AgentError::Failure)
            }
            None => {
                tracing::warn!(item = %entry.item_id, key = %entry.name,
                    "refusing to sign: a bound connection asked for something other than \
                     a userauth request");
                Err(AgentError::Failure)
            }
        }
    }

    /// The namespace a request signs under, for the prompt.
    ///
    /// Off a bound connection anything is signed, so the prompt says which
    /// kind of anything this is when the data says so itself. Only for a key
    /// that is confirmed: with nothing shown and nothing remembered, a
    /// namespace's length is no reason to refuse.
    fn namespace_for(&self, entry: &KeyEntry, data: &[u8]) -> Result<Option<Vec<u8>>, AgentError> {
        if entry.confirm
            && self.bindings.is_empty()
            && let Some(signed_under) = signing::sshsig_namespace(data)
        {
            if signed_under.len() > MAX_NAME_BYTES {
                tracing::warn!(item = %entry.item_id, key = %entry.name,
                    "refusing to sign: the request signs under a namespace longer than any \
                     application's");
                return Err(AgentError::Failure);
            }
            Ok(Some(signed_under.to_vec()))
        } else {
            Ok(None)
        }
    }

    /// Log how the request ended and answer it. `voided` is `settle` finding
    /// the answer no longer covers the signature it was given for.
    fn conclude(
        &self,
        entry: &KeyEntry,
        signed: Result<Signature, String>,
        voided: bool,
    ) -> Result<Signature, AgentError> {
        match signed {
            // A signature that failed says why; an answer voided under it is
            // beside the point.
            Ok(_) if voided => {
                tracing::warn!(item = %entry.item_id, key = %entry.name,
                    "the vault locked during this request, so the remembered approval no \
                     longer covers it — retry, and confirm");
                Err(AgentError::Failure)
            }
            Ok(signature) => {
                tracing::info!(item = %entry.item_id, key = %entry.name,
                    algorithm = %signature.algorithm(), "signature issued");
                if let Some(refresher) = &self.refresher {
                    refresher.after_signature();
                }
                Ok(signature)
            }
            Err(reason) => {
                // `reason` never contains key material — only error summaries.
                tracing::warn!(item = %entry.item_id, key = %entry.name,
                    "signature failed: {reason}");
                Err(AgentError::Failure)
            }
        }
    }
}

/// A public key that parsed cannot fail to encode, so this is excluded from
/// coverage rather than pretended testable; an empty encoding matches no
/// request, which refuses the signature.
#[expect(
    clippy::needless_pass_by_value,
    reason = "unwrap_or_else requires FnOnce(ssh_key::Error)"
)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn unencodable(e: ssh_key::Error) -> Vec<u8> {
    tracing::warn!("cannot encode the advertised public key: {e}");
    Vec::new()
}

/// What a request asks to have signed, as far as the user is told of it.
#[derive(Clone, Copy)]
struct Asked<'a> {
    entry: &'a KeyEntry,
    /// Whom the request logs in as, when it is a login that says.
    user: Option<&'a [u8]>,
    /// What it signs under, when it is no login.
    namespace: Option<&'a [u8]>,
    unverified_destination: bool,
}

/// What a request on a bound connection says of the login it is for.
#[derive(Default)]
struct Login {
    user: Option<Vec<u8>>,
    /// The request is past the first hop and does not name its server, so
    /// the host the prompt shows is the forwarded side's claim.
    unverified_destination: bool,
}

/// What fetching a private key came to.
struct Fetch {
    key: Result<Zeroizing<Vec<u8>>, crate::lpass::LpassError>,
    /// Whether the vault had to be asked for the master password, answered
    /// or not — a lock this agent has not otherwise seen.
    asked: bool,
}

/// Removing a file the agent itself wrote cannot fail in practice, so the edge
/// is excluded from coverage rather than pretended testable.
#[cfg_attr(coverage_nightly, coverage(off))]
#[expect(
    clippy::needless_pass_by_value,
    reason = "by value is what unwrap_or_else hands a function"
)]
fn could_not_discard(e: crate::error::Error) {
    tracing::warn!("could not discard the remembered identities: {e}");
}

#[ssh_agent_lib::async_trait]
impl Session for LpassAgent {
    /// Dispatch every request ourselves.
    ///
    /// The default dispatcher signals a refusal by returning `Err`, the way it
    /// reports a fault — but an extension probe and a user pressing Deny are
    /// protocol answers, not faults, so they are returned as such and `Err`
    /// is left meaning what it says. The bytes on the wire are the same
    /// (`SSH_AGENT_FAILURE` either way).
    async fn handle(&mut self, message: Request) -> Result<Response, AgentError> {
        Ok(match message {
            Request::RequestIdentities => {
                Response::IdentitiesAnswer(self.request_identities().await?)
            }
            // `sign` has already logged any refusal, with the key it concerns
            Request::SignRequest(request) => self
                .sign(request)
                .await
                .map_or(Response::Failure, Response::SignResponse),
            // Not a key operation: it tells us which host the session is
            // with, which the confirmation prompt then shows.
            Request::Extension(extension) => self.handle_extension(&extension),
            // This agent is read-only: it serves the vault's SSH keys and
            // nothing else. Adding, removing and locking are all refused.
            _ => Response::Failure,
        })
    }

    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        Ok(self
            .store
            .current()
            .entries()
            .map(|entry| Identity {
                credential: entry.public.key_data().clone().into(),
                comment: format!("lastpass:{} ({})", entry.item_id, entry.name),
            })
            .collect())
    }

    #[expect(
        clippy::significant_drop_tightening,
        reason = "holding the gate to the end of the request is the point: released \
                  at its last use — after the confirmation — it would leave a gap \
                  for another request's prompt before this one asks for a passphrase"
    )]
    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        // Claimed by the first prompt this request shows, and held from there to
        // the end of it. A request that shows none never claims it; see
        // `InteractionGate`.
        let mut gate = InteractionGate::new(self.interaction.clone());

        // One snapshot for the whole request: a refresh landing mid-signature
        // must not change which key this is about.
        let store = self.store.current();
        let key_data = request.credential.key_data();
        let Some(entry) = store.lookup(key_data) else {
            tracing::warn!("sign request for a key this agent does not hold");
            return Err(AgentError::Failure);
        };

        if matches!(self.refused_binding, Some(RefusedBinding::Forwarded)) {
            tracing::warn!(item = %entry.item_id, key = %entry.name,
                "refusing to sign: this connection is forwarded through a host whose \
                 binding was refused, so where the request comes from is unknown");
            return Err(AgentError::Failure);
        }

        let login = self.login_for(entry, &request.data)?;
        let namespace = self.namespace_for(entry, &request.data)?;

        let asked = Asked {
            entry,
            user: login.user.as_deref(),
            namespace: namespace.as_deref(),
            unverified_destination: login.unverified_destination,
        };
        let answer = if entry.confirm {
            self.approval_for(&asked, &mut gate).await?
        } else {
            Answer::NotNeeded
        };
        let (answer, fetch) = self.fetch_private_key(&asked, answer, &mut gate).await?;
        let signed = self
            .sign_with(entry, fetch.key, &request.data, request.flags, &mut gate)
            .await;
        let voided = self
            .approvals
            .settle(answer, fetch.asked, signed.is_ok())
            .is_err();
        self.conclude(entry, signed, voided)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::confirm::NoConfirmer;
    use crate::keystore::KeyStore;
    use crate::lpass::mock::MockLpass;
    use crate::passphrase::{NoPrompt, PassphrasePrompt, PassphraseRequest, PromptError};
    use signature::Verifier;
    use ssh_agent_lib::proto::signature as sigflag;
    use std::assert_matches;

    /// Types a fixed passphrase and counts how often it was asked, so a test
    /// can prove the vault took precedence.
    #[derive(Default)]
    struct TypedPassphrase {
        secret: Vec<u8>,
        calls: std::sync::Mutex<usize>,
    }

    impl TypedPassphrase {
        fn new(secret: &[u8]) -> Arc<Self> {
            Arc::new(Self {
                secret: secret.to_vec(),
                calls: std::sync::Mutex::new(0),
            })
        }
        fn was_asked(&self) -> bool {
            *self.calls.lock().unwrap() > 0
        }
    }

    #[async_trait::async_trait]
    impl PassphrasePrompt for TypedPassphrase {
        async fn prompt(
            &self,
            _request: &PassphraseRequest,
        ) -> Result<Zeroizing<Vec<u8>>, PromptError> {
            *self.calls.lock().unwrap() += 1;
            Ok(Zeroizing::new(self.secret.clone()))
        }
    }

    use crate::testutil::fixtures::*;

    fn init_tracing() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_test_writer()
            .try_init();
    }

    async fn agent_with(client: MockLpass, keys_toml: &str) -> LpassAgent {
        agent_prompting(client, keys_toml, Arc::new(NoPrompt)).await
    }

    /// As `agent_with`, but with a passphrase prompt the test controls.
    async fn agent_prompting(
        client: MockLpass,
        keys_toml: &str,
        prompt: Arc<dyn PassphrasePrompt>,
    ) -> LpassAgent {
        agent_over(Arc::new(client), keys_toml, Arc::new(NoConfirmer), prompt).await
    }

    /// An agent serving the keys `config` names, loaded from and signing
    /// through `vault`, confirming and asking for passphrases as given.
    async fn agent_over(
        vault: Arc<dyn LpassClient>,
        config: &str,
        confirmer: Arc<dyn Confirmer>,
        prompt: Arc<dyn PassphrasePrompt>,
    ) -> LpassAgent {
        init_tracing();
        let config: Config = toml::from_str(config).unwrap();
        let store = Served::new(
            KeyStore::load(vault.as_ref(), &config.keys, &config)
                .await
                .unwrap(),
        );
        let unlocker = Arc::new(Unlocker::new(vault.clone(), prompt));
        LpassAgent::new(store, vault, confirmer, unlocker, no_host_names())
    }

    /// No `known_hosts` at all. Every binding then shows its fingerprint, so
    /// these tests read the same on any machine — with the real files, a
    /// fixture key that happened to be in someone's `~/.ssh/known_hosts`
    /// would change what the prompt says.
    fn no_host_names() -> Arc<crate::knownhosts::HostNames> {
        Arc::new(crate::knownhosts::HostNames::with_files(Vec::new()))
    }

    /// The passphrase machinery wired to one prompt, for the direct
    /// `LpassAgent::new` call sites.
    fn unlocking(client: &Arc<MockLpass>, prompt: Arc<dyn PassphrasePrompt>) -> Arc<Unlocker> {
        Arc::new(Unlocker::new(client.clone(), prompt))
    }

    /// What `ssh` asks the agent to sign on a bound connection: a userauth
    /// request for `session_id` with `public`.
    fn userauth(session_id: &[u8], public: &str) -> Vec<u8> {
        userauth_to(session_id, public, None)
    }

    /// The same in the host-bound form, naming `host` as the server.
    fn userauth_to(session_id: &[u8], public: &str, host: Option<&PrivateKey>) -> Vec<u8> {
        userauth_as(b"user", session_id, public, host)
    }

    /// The same, logging in as `user`.
    fn userauth_as(
        user: &[u8],
        session_id: &[u8],
        public: &str,
        host: Option<&PrivateKey>,
    ) -> Vec<u8> {
        let string = |value: &[u8]| {
            let mut out = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(value);
            out
        };
        let key = ssh_key::PublicKey::from_openssh(public.trim()).unwrap();
        let mut data = string(session_id);
        data.push(50);
        data.extend(string(user));
        data.extend(string(b"ssh-connection"));
        data.extend(string(host.map_or(&b"publickey"[..], |_| {
            b"publickey-hostbound-v00@openssh.com"
        })));
        data.push(1);
        data.extend(string(key.algorithm().as_str().as_bytes()));
        data.extend(string(&key.to_bytes().unwrap()));
        if let Some(host) = host {
            data.extend(string(&host.public_key().to_bytes().unwrap()));
        }
        data
    }

    fn sign_request(public: &str, data: &[u8], flags: u32) -> SignRequest {
        let key = ssh_key::PublicKey::from_openssh(public.trim()).unwrap();
        SignRequest {
            credential: key.key_data().clone().into(),
            data: data.to_vec(),
            flags,
        }
    }

    struct DenyAll;
    #[async_trait::async_trait]
    impl Confirmer for DenyAll {
        async fn confirm(&self, _ctx: &ConfirmContext) -> Decision {
            Decision::Deny
        }
    }

    /// Approves, and counts how often it was asked.
    #[derive(Default)]
    struct CountingConfirmer(std::sync::Mutex<usize>);
    #[async_trait::async_trait]
    impl Confirmer for CountingConfirmer {
        async fn confirm(&self, _ctx: &ConfirmContext) -> Decision {
            *self.0.lock().unwrap() += 1;
            Decision::Approve
        }
    }

    #[tokio::test]
    async fn a_remembered_approval_answers_the_same_question_until_the_vault_locks() {
        let asked = Arc::new(CountingConfirmer::default());
        let epoch = Arc::new(crate::approvals::LockEpoch::default());
        let mut agent = agent_over(
            Arc::new(MockLpass::logged_in().with_ed25519("1")),
            "[[keys]]\nid = \"1\"",
            asked.clone(),
            Arc::new(NoPrompt),
        )
        .await
        .with_approvals(Arc::new(Approvals::new(true, epoch.clone())))
        .with_peer(Some(PeerInfo {
            pid: Some(std::process::id().cast_signed()),
            uid: 501,
        }));

        agent
            .sign(sign_request(ED25519_PUB, b"one", 0))
            .await
            .unwrap();
        agent
            .sign(sign_request(ED25519_PUB, b"two", 0))
            .await
            .unwrap();
        assert_eq!(*asked.0.lock().unwrap(), 1, "the second was remembered");

        epoch.bump();
        agent
            .sign(sign_request(ED25519_PUB, b"three", 0))
            .await
            .unwrap();
        assert_eq!(*asked.0.lock().unwrap(), 2, "asked again after a lock");

        // a requester that cannot be identified is asked every time, on
        let mut anonymous = agent.with_peer(None);
        anonymous
            .sign(sign_request(ED25519_PUB, b"four", 0))
            .await
            .unwrap();
        anonymous
            .sign(sign_request(ED25519_PUB, b"five", 0))
            .await
            .unwrap();
        assert_eq!(*asked.0.lock().unwrap(), 4);

        // and off — the default — every signature asks
        let mut plain = agent.with_peer(agent.peer);
        plain.approvals = Arc::new(Approvals::off());
        plain
            .sign(sign_request(ED25519_PUB, b"six", 0))
            .await
            .unwrap();
        plain
            .sign(sign_request(ED25519_PUB, b"seven", 0))
            .await
            .unwrap();
        assert_eq!(*asked.0.lock().unwrap(), 6);
    }

    /// What a private-key fetch does to the lock epoch, on top of answering.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum OnFetch {
        Nothing,
        /// The vault turns out locked and the master password is asked for.
        Ask,
        /// The screen locks while the vault is being read.
        Lock,
        /// The vault turns out locked, and the prompt for the master password
        /// is dismissed.
        AskAndFail,
    }

    /// A vault whose private-key fetch does what the shared `OnFetch` says,
    /// as seen by a call that may ask and by one that may not.
    struct LockingOnFetch {
        vault: Arc<MockLpass>,
        epoch: Arc<crate::approvals::LockEpoch>,
        mode: Arc<std::sync::Mutex<OnFetch>>,
    }
    #[async_trait::async_trait]
    impl LpassClient for LockingOnFetch {
        async fn show_field(
            &self,
            item_id: &str,
            field: &str,
            access: Access,
        ) -> Result<Zeroizing<Vec<u8>>, crate::lpass::LpassError> {
            if field == "Private Key" {
                let what = *self.mode.lock().unwrap();
                let may_ask = access == Access::Asking;
                match (what, may_ask) {
                    (OnFetch::Nothing, _) | (OnFetch::Lock, true) => {}
                    (OnFetch::Lock, false) => self.epoch.bump(),
                    (OnFetch::Ask | OnFetch::AskAndFail, false) => {
                        return Err(crate::lpass::LpassError::Locked);
                    }
                    (OnFetch::Ask, true) => self.epoch.asked(),
                    (OnFetch::AskAndFail, true) => {
                        self.epoch.asked();
                        return Err(crate::lpass::LpassError::NoMasterPassword(
                            "dismissed".into(),
                        ));
                    }
                }
            }
            self.vault.show_field(item_id, field, access).await
        }
        async fn ls(
            &self,
            access: Access,
        ) -> Result<Vec<crate::lpass::ItemSummary>, crate::lpass::LpassError> {
            self.vault.ls(access).await
        }
    }

    /// A vault whose first fetch is kept waiting, as a call is while another
    /// request's prompt for the master password is up, and answers once that
    /// password has been typed.
    struct FedAfterWaiting {
        vault: Arc<MockLpass>,
        fetched: std::sync::atomic::AtomicBool,
        waiting: tokio::sync::Notify,
        fed: tokio::sync::Notify,
    }
    #[async_trait::async_trait]
    impl LpassClient for FedAfterWaiting {
        async fn show_field(
            &self,
            item_id: &str,
            field: &str,
            access: Access,
        ) -> Result<Zeroizing<Vec<u8>>, crate::lpass::LpassError> {
            if !self.fetched.swap(true, std::sync::atomic::Ordering::SeqCst) {
                self.waiting.notify_one();
                self.fed.notified().await;
            }
            self.vault.show_field(item_id, field, access).await
        }
        async fn ls(
            &self,
            access: Access,
        ) -> Result<Vec<crate::lpass::ItemSummary>, crate::lpass::LpassError> {
            self.vault.ls(access).await
        }
    }

    #[tokio::test]
    async fn an_ask_ends_the_approval_of_a_request_fed_what_it_produced() {
        init_tracing();
        let vault = Arc::new(MockLpass::logged_in().with_ed25519("1"));
        let config: Config = toml::from_str("[[keys]]\nid = \"1\"").unwrap();
        let store = Served::new(
            KeyStore::load(&*vault, &config.keys, &config)
                .await
                .unwrap(),
        );
        let epoch = Arc::new(crate::approvals::LockEpoch::default());
        let approvals = Arc::new(Approvals::new(true, epoch.clone()));
        let client = Arc::new(FedAfterWaiting {
            vault,
            fetched: std::sync::atomic::AtomicBool::new(false),
            waiting: tokio::sync::Notify::new(),
            fed: tokio::sync::Notify::new(),
        });
        let confirmer = Arc::new(CountingConfirmer::default());
        let mut agent = LpassAgent::new(
            store,
            client.clone(),
            confirmer.clone(),
            Arc::new(Unlocker::new(client.clone(), Arc::new(NoPrompt))),
            no_host_names(),
        )
        .with_approvals(approvals.clone())
        .with_peer(Some(PeerInfo {
            pid: Some(std::process::id().cast_signed()),
            uid: 501,
        }));
        // approved while a shell had the vault open, and remembered
        let served = agent.store.current();
        let question = crate::confirm::approval_question(&ConfirmContext::new(
            served.entries().next().unwrap(),
            agent.peer,
            Vec::new(),
        ))
        .unwrap();
        approvals.remember_in(question, 0);

        // Answered from memory, and waiting on the vault when some other
        // request finds it locked and has to ask.
        let mut connection = agent.with_peer(agent.peer);
        let waited = tokio::spawn(async move {
            connection
                .sign(sign_request(ED25519_PUB, b"waited", 0))
                .await
        });
        client.waiting.notified().await;
        epoch.asked();

        // The password is typed and this request is handed it. What it was
        // approved under ended with the ask, so it does not sign.
        client.fed.notify_one();
        assert!(waited.await.unwrap().is_err());
        assert_eq!(*confirmer.0.lock().unwrap(), 0);

        // and the retry is asked
        agent
            .sign(sign_request(ED25519_PUB, b"retry", 0))
            .await
            .unwrap();
        assert_eq!(*confirmer.0.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn a_lock_discovered_during_the_fetch_voids_the_remembered_approval() {
        init_tracing();
        let vault = Arc::new(MockLpass::logged_in().with_ed25519("1"));
        let config: Config = toml::from_str("[[keys]]\nid = \"1\"").unwrap();
        let store = Served::new(
            KeyStore::load(&*vault, &config.keys, &config)
                .await
                .unwrap(),
        );
        let epoch = Arc::new(crate::approvals::LockEpoch::default());
        let mode = Arc::new(std::sync::Mutex::new(OnFetch::Ask));
        let on_fetch = |what: OnFetch| *mode.lock().unwrap() = what;
        let client: Arc<dyn LpassClient> = Arc::new(LockingOnFetch {
            vault: vault.clone(),
            epoch: epoch.clone(),
            mode: mode.clone(),
        });
        let asked = Arc::new(CountingConfirmer::default());
        let mut agent = LpassAgent::new(
            store,
            client.clone(),
            asked.clone(),
            Arc::new(Unlocker::new(client, Arc::new(NoPrompt))),
            no_host_names(),
        )
        .with_approvals(Arc::new(Approvals::new(true, epoch.clone())))
        .with_peer(Some(PeerInfo {
            pid: Some(std::process::id().cast_signed()),
            uid: 501,
        }));
        let sign = |data: &'static [u8]| sign_request(ED25519_PUB, data, 0);

        // asked, approved, and the fetch is what first opens the vault — the
        // approval is filed in the epoch that begins there, so the next
        // request has it
        agent.sign(sign(b"one")).await.unwrap();
        assert_eq!(epoch.current(), 1, "the ask was turned into a lock");
        on_fetch(OnFetch::Nothing);
        agent.sign(sign(b"two")).await.unwrap();
        assert_eq!(
            *asked.0.lock().unwrap(),
            1,
            "remembered across the first unlock"
        );

        // answered from memory, then the vault turns out locked under it:
        // asked afresh before the vault is opened, and signed on that yes
        on_fetch(OnFetch::Ask);
        agent.sign(sign(b"three")).await.unwrap();
        assert_eq!(
            *asked.0.lock().unwrap(),
            2,
            "not signed on the answer the lock had ended"
        );
        // and that yes, given across the unlock, is the one remembered now
        on_fetch(OnFetch::Nothing);
        agent.sign(sign(b"four")).await.unwrap();
        assert_eq!(*asked.0.lock().unwrap(), 2);

        // the screen locking while the vault is read: the same refusal for
        // an answer from memory
        on_fetch(OnFetch::Lock);
        assert!(agent.sign(sign(b"five")).await.is_err());
        assert_eq!(*asked.0.lock().unwrap(), 2);
        // and a confirmation given just before such a lock is not carried past
        // it: the next request asks again
        agent.sign(sign(b"six")).await.unwrap();
        assert_eq!(*asked.0.lock().unwrap(), 3);
        on_fetch(OnFetch::Nothing);
        agent.sign(sign(b"seven")).await.unwrap();
        assert_eq!(*asked.0.lock().unwrap(), 4);

        // a prompt dismissed leaves the vault as locked as it was found, and
        // ends what was approved before just the same: the request is asked
        // afresh, fails at the prompt, and the next one asks again even once
        // the vault is open — once for the lock found, once for the ask
        on_fetch(OnFetch::AskAndFail);
        let before = epoch.current();
        assert!(agent.sign(sign(b"eight")).await.is_err());
        assert_eq!(*asked.0.lock().unwrap(), 5);
        assert_eq!(epoch.current(), before + 2);
        on_fetch(OnFetch::Nothing);
        agent.sign(sign(b"nine")).await.unwrap();
        assert_eq!(*asked.0.lock().unwrap(), 6);
    }

    /// Approves once and denies from then on, counting how often it was asked.
    #[derive(Default)]
    struct OnceThenDeny(std::sync::Mutex<usize>);
    #[async_trait::async_trait]
    impl Confirmer for OnceThenDeny {
        async fn confirm(&self, _ctx: &ConfirmContext) -> Decision {
            let mut asked = self.0.lock().unwrap();
            *asked += 1;
            if *asked == 1 {
                Decision::Approve
            } else {
                Decision::Deny
            }
        }
    }

    #[tokio::test]
    async fn a_no_to_a_request_that_found_the_vault_locked_leaves_it_locked() {
        init_tracing();
        let vault = Arc::new(MockLpass::logged_in().with_ed25519("1"));
        let config: Config = toml::from_str("[[keys]]\nid = \"1\"").unwrap();
        let store = Served::new(
            KeyStore::load(&*vault, &config.keys, &config)
                .await
                .unwrap(),
        );
        let epoch = Arc::new(crate::approvals::LockEpoch::default());
        let mode = Arc::new(std::sync::Mutex::new(OnFetch::Nothing));
        let client: Arc<dyn LpassClient> = Arc::new(LockingOnFetch {
            vault,
            epoch: epoch.clone(),
            mode: mode.clone(),
        });
        let confirmer = Arc::new(OnceThenDeny::default());
        let mut agent = LpassAgent::new(
            store,
            client.clone(),
            confirmer.clone(),
            Arc::new(Unlocker::new(client, Arc::new(NoPrompt))),
            no_host_names(),
        )
        .with_approvals(Arc::new(Approvals::new(true, epoch.clone())))
        .with_peer(Some(PeerInfo {
            pid: Some(std::process::id().cast_signed()),
            uid: 501,
        }));

        // approved with the vault open, and remembered
        agent
            .sign(sign_request(ED25519_PUB, b"one", 0))
            .await
            .unwrap();

        // The vault locks unseen. The next request is answered from memory,
        // finds it locked, and is asked again — before anyone is asked for
        // the master password, so a no ends it with the vault still shut.
        *mode.lock().unwrap() = OnFetch::Ask;
        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"two", 0))
                .await
                .is_err()
        );
        assert_eq!(*confirmer.0.lock().unwrap(), 2);
        assert_eq!(
            epoch.unlocks(),
            0,
            "the master password was never asked for"
        );
    }

    /// A vault found locked by a request whose answer came from memory —
    /// after some other request had asked for the master password and been
    /// approved for the same thing, which `meanwhile` stands for.
    struct LockedAfterAnotherAsked {
        vault: Arc<MockLpass>,
        found: std::sync::atomic::AtomicBool,
        meanwhile: Box<dyn Fn() + Send + Sync>,
    }
    #[async_trait::async_trait]
    impl LpassClient for LockedAfterAnotherAsked {
        async fn show_field(
            &self,
            item_id: &str,
            field: &str,
            access: Access,
        ) -> Result<Zeroizing<Vec<u8>>, crate::lpass::LpassError> {
            if !self.found.swap(true, std::sync::atomic::Ordering::SeqCst) {
                (self.meanwhile)();
                return Err(crate::lpass::LpassError::Locked);
            }
            self.vault.show_field(item_id, field, access).await
        }
        async fn ls(
            &self,
            access: Access,
        ) -> Result<Vec<crate::lpass::ItemSummary>, crate::lpass::LpassError> {
            self.vault.ls(access).await
        }
    }

    #[tokio::test]
    async fn a_request_that_waited_out_anothers_unlock_goes_on_the_yes_given_there() {
        init_tracing();
        let vault = Arc::new(MockLpass::logged_in().with_ed25519("1"));
        let config: Config = toml::from_str("[[keys]]\nid = \"1\"").unwrap();
        let store = Served::new(
            KeyStore::load(&*vault, &config.keys, &config)
                .await
                .unwrap(),
        );
        let peer = Some(PeerInfo {
            pid: Some(std::process::id().cast_signed()),
            uid: 501,
        });
        let question = crate::confirm::approval_question(&ConfirmContext::new(
            store.current().entries().next().unwrap(),
            peer,
            Vec::new(),
        ))
        .unwrap();
        let epoch = Arc::new(crate::approvals::LockEpoch::default());
        let approvals = Arc::new(Approvals::new(true, epoch.clone()));
        // approved while a shell had the vault open
        approvals.remember_in(question.clone(), 0);
        let client = Arc::new(LockedAfterAnotherAsked {
            vault,
            found: std::sync::atomic::AtomicBool::new(false),
            meanwhile: {
                let approvals = approvals.clone();
                Box::new(move || {
                    epoch.asked();
                    approvals.remember_in(question.clone(), 1);
                })
            },
        });
        let confirmer = Arc::new(CountingConfirmer::default());
        let mut agent = LpassAgent::new(
            store,
            client.clone(),
            confirmer.clone(),
            Arc::new(Unlocker::new(client, Arc::new(NoPrompt))),
            no_host_names(),
        )
        .with_approvals(approvals.clone())
        .with_peer(peer);

        // The same question was put, and answered, by the request that did
        // the unlocking: this one is not asked it a second time.
        agent
            .sign(sign_request(ED25519_PUB, b"waited", 0))
            .await
            .unwrap();
        assert_eq!(*confirmer.0.lock().unwrap(), 0);
        assert_eq!(approvals.epoch(), 1, "the lock was already known of");
    }

    #[tokio::test]
    async fn a_request_waiting_at_the_gate_takes_an_approval_given_meanwhile() {
        // Two identical requests at once: the first is on screen, the second
        // waits at the gate — and must not put a second prompt up for an answer
        // the first has just been given.
        init_tracing();
        let client = Arc::new(MockLpass::logged_in().with_ed25519("1"));
        let config: Config = toml::from_str("[[keys]]\nid = \"1\"").unwrap();
        let store = Served::new(
            KeyStore::load(&*client, &config.keys, &config)
                .await
                .unwrap(),
        );
        let asked = Arc::new(CountingConfirmer::default());
        let approvals = Arc::new(Approvals::new(
            true,
            Arc::new(crate::approvals::LockEpoch::default()),
        ));
        let peer = Some(PeerInfo {
            pid: Some(std::process::id().cast_signed()),
            uid: 501,
        });
        let first = LpassAgent::new(
            store.clone(),
            client.clone(),
            asked.clone(),
            unlocking(&client, Arc::new(NoPrompt)),
            no_host_names(),
        )
        .with_approvals(approvals.clone())
        .with_peer(peer);
        let mut second = first.with_peer(peer);

        // the first request holds the gate, as it would while its prompt is up
        let on_screen = first.interaction.clone().lock_owned().await;
        let waiting = tokio::spawn(async move {
            second
                .sign(sign_request(ED25519_PUB, b"two", 0))
                .await
                .unwrap()
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(*asked.0.lock().unwrap(), 0, "waiting at the gate");

        // the first is approved and finishes
        let served = store.current();
        let entry = served.entries().next().unwrap();
        let question =
            crate::confirm::approval_question(&ConfirmContext::new(entry, peer, Vec::new()))
                .unwrap();
        approvals.remember_in(question, approvals.epoch());
        drop(on_screen);

        waiting.await.unwrap();
        assert_eq!(
            *asked.0.lock().unwrap(),
            0,
            "answered by the first's approval"
        );
    }

    #[tokio::test]
    async fn identities_and_ed25519_signature() {
        let client = MockLpass::logged_in().with_ed25519("1");
        let mut agent = agent_with(
            client,
            "confirm = \"off\"\n[[keys]]\nid = \"1\"\nname = \"test\"",
        )
        .await;

        let identities = agent.request_identities().await.unwrap();
        assert_eq!(identities.len(), 1);
        assert!(identities[0].comment.contains("lastpass:1"));

        let sig = agent
            .sign(sign_request(ED25519_PUB, b"payload", 0))
            .await
            .unwrap();
        ssh_key::PublicKey::from_openssh(ED25519_PUB.trim())
            .unwrap()
            .key_data()
            .verify(b"payload", &sig)
            .unwrap();
    }

    #[tokio::test]
    async fn with_peer_carries_state_and_peer() {
        let client = MockLpass::logged_in().with_ed25519("1");
        let agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        let mut session = agent.with_peer(Some(PeerInfo {
            pid: Some(1234),
            uid: 501,
        }));
        assert_eq!(session.request_identities().await.unwrap().len(), 1);
        assert!(
            session
                .sign(sign_request(ED25519_PUB, b"via peer session", 0))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn empty_private_key_field_fails() {
        let client =
            MockLpass::logged_in()
                .with_ed25519_public("1")
                .with_field("1", "Private Key", b"");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn identity_comments_neutralize_vault_controlled_names() {
        // `ssh-add -l` prints these comments straight to a terminal
        let client = MockLpass::logged_in().with_ed25519_public("1");
        let mut agent = agent_with(
            client,
            "confirm = \"off\"\n[[keys]]\nid = \"1\"\nname = \"spoof\\u001b[2Ksafe\"",
        )
        .await;
        let identities = agent.request_identities().await.unwrap();
        assert!(!identities[0].comment.contains('\u{1b}'));
        assert!(identities[0].comment.contains("spoof\\x1b[2Ksafe"));
    }

    #[tokio::test]
    async fn unknown_key_fails() {
        let client = MockLpass::logged_in().with_ed25519_public("1");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        assert!(
            agent
                .sign(sign_request(RSA_PUB, b"payload", sigflag::RSA_SHA2_256))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn denied_confirmation_blocks_and_never_touches_private_key() {
        let client = Arc::new(MockLpass::logged_in().with_ed25519("1"));
        let mut agent = agent_over(
            client.clone(),
            "[[keys]]\nid = \"1\"",
            Arc::new(DenyAll),
            Arc::new(NoPrompt),
        )
        .await;

        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(
            client
                .fetch_log
                .lock()
                .unwrap()
                .iter()
                .all(|(_, field, _)| field != "Private Key"),
            "denied request must not fetch the private key"
        );
    }

    #[tokio::test]
    async fn logged_out_mid_session_fails_but_agent_survives() {
        // Store loaded while logged in; then simulate logout by swapping the client.
        let loaded = MockLpass::logged_in().with_ed25519_public("1");
        let config: Config = toml::from_str("confirm = \"off\"\n[[keys]]\nid = \"1\"").unwrap();
        let store = Served::new(
            KeyStore::load(&loaded, &config.keys, &config)
                .await
                .unwrap(),
        );
        let logged_out = Arc::new(MockLpass::default()); // logged_in: false
        let mut agent = LpassAgent::new(
            store,
            logged_out.clone(),
            Arc::new(NoConfirmer),
            unlocking(&logged_out, Arc::new(NoPrompt)),
            no_host_names(),
        );

        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_err()
        );
        // next request still served
        assert_eq!(agent.request_identities().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn mismatched_private_key_is_refused_before_any_passphrase_is_asked_for() {
        // Vault item advertises the ed25519_pw public key but returns a
        // different private key (item edited after startup).
        //
        // The mismatch is caught before unlocking, which matters beyond
        // tidiness: asking for the replacement key's passphrase would be a
        // prompt for a signature that is refused regardless, and in `keychain`
        // mode saving it would overwrite the passphrase of the key still being
        // advertised.
        let prompt = TypedPassphrase::new(b"fixture-passphrase");
        let client = MockLpass::logged_in()
            .with_ed25519_public("1")
            // encrypted, and a different key from the advertised one
            .with_field("1", "Private Key", ED25519_PW.as_bytes());
        let mut agent = agent_prompting(
            client,
            "confirm = \"off\"\n[[keys]]\nid = \"1\"",
            prompt.clone(),
        )
        .await;
        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(
            !prompt.was_asked(),
            "a key we will not sign with must not be unlocked"
        );
    }

    #[tokio::test]
    async fn a_key_declaring_too_many_kdf_rounds_is_refused_before_any_passphrase_is_asked_for() {
        // The round count is the vault item's to choose and the derivation
        // blocks every other request, so the refusal has to come before the
        // passphrase is resolved — which is also before anything is derived.
        let prompt = TypedPassphrase::new(b"fixture-passphrase");
        let client = MockLpass::logged_in()
            .with_field("1", "Public Key", ED25519_SLOW_KDF_PUB.as_bytes())
            .with_field("1", "Private Key", ED25519_SLOW_KDF.as_bytes());
        let mut agent = agent_prompting(
            client,
            "confirm = \"off\"\n[[keys]]\nid = \"1\"",
            prompt.clone(),
        )
        .await;
        assert!(
            agent
                .sign(sign_request(ED25519_SLOW_KDF_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(
            !prompt.was_asked(),
            "a key we will not derive for must not be unlocked"
        );
    }

    #[tokio::test]
    async fn a_pinned_item_the_vault_no_longer_has_discards_the_remembered_identities() {
        // Deleted, or unshared: the private key fetch fails before any key is
        // compared, so this has to be caught on its own — or every start would
        // go on advertising an identity that cannot sign. A locked vault must
        // not count: the file is right about the key, the vault was merely
        // unavailable.
        let dir = tempfile::tempdir().unwrap();
        let remembered = dir.path().join("agent.sock.identities");

        // still advertised, but the item is gone from the vault
        let loaded = MockLpass::logged_in().with_ed25519_public("1");
        let config: Config = toml::from_str("confirm = \"off\"\n[[keys]]\nid = \"1\"").unwrap();
        let store = Served::new(
            KeyStore::load(&loaded, &config.keys, &config)
                .await
                .unwrap(),
        );
        let agent = |vault: MockLpass| {
            let vault = Arc::new(vault);
            LpassAgent::new(
                store.clone(),
                vault.clone(),
                Arc::new(NoConfirmer),
                unlocking(&vault, Arc::new(NoPrompt)),
                no_host_names(),
            )
            .with_remembered_file(remembered.clone())
        };

        std::fs::write(&remembered, "[[keys]]\n").unwrap();
        let mut locked = agent(MockLpass::default());
        assert!(
            locked
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(
            remembered.exists(),
            "a locked vault is not a verdict on the key"
        );

        let mut deleted = agent(MockLpass::logged_in());
        assert!(
            deleted
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(
            !remembered.exists(),
            "the next start must learn the item is gone"
        );
    }

    #[tokio::test]
    async fn a_signature_that_succeeds_tells_the_refresher() {
        // The moment the vault is known reachable is the moment to bring the
        // remembered identities up to date — in the background.
        let dir = tempfile::tempdir().unwrap();
        let config: Arc<Config> = Arc::new(toml::from_str("confirm = \"off\"").unwrap());
        let vault = Arc::new(
            MockLpass::logged_in()
                .with_ed25519("1")
                .with_field("1", "NoteType", b"SSH Key")
                .with_field("2", "Public Key", ECDSA_PUB.as_bytes())
                .with_field("2", "NoteType", b"SSH Key"),
        );
        let mut two = MockLpass::logged_in();
        two.items = vec![
            crate::lpass::ItemSummary {
                id: "1".into(),
                name: "one".into(),
            },
            crate::lpass::ItemSummary {
                id: "2".into(),
                name: "two".into(),
            },
        ];
        // the refresher's own view of the vault lists both items
        let listing = Arc::new(
            two.with_field("1", "NoteType", b"SSH Key")
                .with_ed25519_public("1")
                .with_field("2", "NoteType", b"SSH Key")
                .with_field("2", "Public Key", ECDSA_PUB.as_bytes()),
        );
        // served: key 1 only, as an earlier start remembered it
        let served = Served::new(
            KeyStore::load(
                &*vault,
                &[crate::config::KeyConfig {
                    id: "1".into(),
                    name: None,
                    confirm: None,
                    passphrase_fallback: None,
                }],
                &config,
            )
            .await
            .unwrap(),
        );
        let refresher = Arc::new(crate::refresh::Refresher::new(
            served.clone(),
            dir.path().join("agent.sock.identities"),
            config,
            listing,
            std::time::Duration::ZERO,
        ));
        let mut agent = LpassAgent::new(
            served.clone(),
            vault.clone(),
            Arc::new(NoConfirmer),
            unlocking(&vault, Arc::new(NoPrompt)),
            no_host_names(),
        )
        .with_refresher(refresher);

        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_ok()
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while served.current().len() != 2 {
            assert!(
                deadline > std::time::Instant::now(),
                "the refresh never landed"
            );
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_vault_that_contradicts_the_remembered_identities_discards_them() {
        // A key pair rotated inside the same item: the file goes on advertising
        // the old public key, so every start would refuse every signature until
        // someone found the file. The refusal itself has to clear the way.
        let dir = tempfile::tempdir().unwrap();
        let remembered = dir.path().join("agent.sock.identities");
        std::fs::write(&remembered, "[[keys]]\n").unwrap();

        let client = MockLpass::logged_in().with_ed25519_public("1").with_field(
            "1",
            "Private Key",
            ECDSA.as_bytes(),
        );
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"")
            .await
            .with_remembered_file(remembered.clone());
        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(
            !remembered.exists(),
            "the next start must read the vault, not the file"
        );
    }

    #[tokio::test]
    async fn passphrase_protected_key_signs() {
        let client = MockLpass::logged_in()
            .with_field("1", "Public Key", ED25519_PW_PUB.as_bytes())
            .with_field("1", "Private Key", ED25519_PW.as_bytes())
            .with_field("1", "Passphrase", b"fixture-passphrase");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        let sig = agent
            .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
            .await
            .unwrap();
        ssh_key::PublicKey::from_openssh(ED25519_PW_PUB.trim())
            .unwrap()
            .key_data()
            .verify(b"payload", &sig)
            .unwrap();
    }

    #[tokio::test]
    async fn garbage_private_key_fails() {
        let client = MockLpass::logged_in().with_ed25519_public("1").with_field(
            "1",
            "Private Key",
            b"this is not a PEM at all",
        );
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn wrong_passphrase_fails() {
        let client = MockLpass::logged_in()
            .with_field("1", "Public Key", ED25519_PW_PUB.as_bytes())
            .with_field("1", "Private Key", ED25519_PW.as_bytes())
            .with_field("1", "Passphrase", b"not the passphrase");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        assert!(
            agent
                .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn passphrase_fetch_failure_fails() {
        let client = MockLpass::logged_in()
            .with_field("1", "Public Key", ED25519_PW_PUB.as_bytes())
            .with_field("1", "Private Key", ED25519_PW.as_bytes())
            .with_broken_field("1", "Passphrase");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        assert!(
            agent
                .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn encrypted_key_with_missing_passphrase_and_no_prompt_fails() {
        let client = MockLpass::logged_in()
            .with_field("1", "Public Key", ED25519_PW_PUB.as_bytes())
            .with_field("1", "Private Key", ED25519_PW.as_bytes());
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        assert!(
            agent
                .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
                .await
                .is_err()
        );
    }

    /// An agent serving the passphrase-protected fixture, with whatever
    /// `Passphrase` field and config the case needs.
    async fn pw_agent(
        stored: Option<&[u8]>,
        config: &str,
        prompt: &Arc<TypedPassphrase>,
    ) -> LpassAgent {
        let mut client = MockLpass::logged_in()
            .with_field("1", "Public Key", ED25519_PW_PUB.as_bytes())
            .with_field("1", "Private Key", ED25519_PW.as_bytes());
        if let Some(stored) = stored {
            client = client.with_field("1", "Passphrase", stored);
        }
        agent_prompting(client, config, prompt.clone()).await
    }

    const PW_KEY: &str = "confirm = \"off\"\n[[keys]]\nid = \"1\"";

    #[tokio::test]
    async fn an_empty_passphrase_field_is_typed_instead_and_signs() {
        // The point of the feature: the passphrase lives nowhere but the
        // user's head, and the encrypted key alone sits in the vault.
        let prompt = TypedPassphrase::new(b"fixture-passphrase");
        let mut agent = pw_agent(None, PW_KEY, &prompt).await;
        let sig = agent
            .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
            .await
            .unwrap();
        ssh_key::PublicKey::from_openssh(ED25519_PW_PUB.trim())
            .unwrap()
            .key_data()
            .verify(b"payload", &sig)
            .unwrap();
        assert!(prompt.was_asked());
    }

    #[tokio::test]
    async fn a_wrongly_typed_passphrase_fails_the_signature() {
        let prompt = TypedPassphrase::new(b"not the passphrase");
        let mut agent = pw_agent(None, PW_KEY, &prompt).await;
        assert!(
            agent
                .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(prompt.was_asked());
    }

    #[tokio::test]
    async fn error_mode_refuses_without_ever_asking() {
        let prompt = TypedPassphrase::new(b"fixture-passphrase");
        let mut agent = pw_agent(
            None,
            "confirm = \"off\"\npassphrase_fallback = \"error\"\n[[keys]]\nid = \"1\"",
            &prompt,
        )
        .await;
        assert!(
            agent
                .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(!prompt.was_asked(), "error mode must not prompt");
    }

    #[tokio::test]
    async fn a_per_key_fallback_overrides_the_global_one() {
        let prompt = TypedPassphrase::new(b"fixture-passphrase");
        let mut agent = pw_agent(
            None,
            "confirm = \"off\"\npassphrase_fallback = \"prompt\"\n\
             [[keys]]\nid = \"1\"\npassphrase_fallback = \"error\"",
            &prompt,
        )
        .await;
        assert!(
            agent
                .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(!prompt.was_asked());
    }

    #[tokio::test]
    async fn a_populated_field_wins_over_the_prompt() {
        // The vault field is authoritative: a populated one is used, and
        // nothing is asked.
        let prompt = TypedPassphrase::new(b"would be wrong");
        let mut agent = pw_agent(Some(b"fixture-passphrase"), PW_KEY, &prompt).await;
        assert!(
            agent
                .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
                .await
                .is_ok()
        );
        assert!(!prompt.was_asked(), "the vault answered; nothing to ask");
    }

    #[tokio::test]
    async fn a_wrong_field_fails_rather_than_falling_through_to_the_prompt() {
        // Fallback happens on absence, never on failure. Otherwise anything
        // able to draw a prompt could override a passphrase the vault pins.
        let prompt = TypedPassphrase::new(b"fixture-passphrase");
        let mut agent = pw_agent(Some(b"wrong but present"), PW_KEY, &prompt).await;
        assert!(
            agent
                .sign(sign_request(ED25519_PW_PUB, b"payload", 0))
                .await
                .is_err()
        );
        assert!(
            !prompt.was_asked(),
            "a wrong vault passphrase must not open a prompt"
        );
    }

    /// Notices any two user interactions being in flight at once, whether two
    /// confirmations or a confirmation and a passphrase entry.
    #[derive(Default)]
    struct ChannelWatch {
        busy: std::sync::atomic::AtomicBool,
        overlapped: std::sync::atomic::AtomicBool,
    }

    impl ChannelWatch {
        async fn occupy(&self) {
            use std::sync::atomic::Ordering;
            if self.busy.swap(true, Ordering::SeqCst) {
                self.overlapped.store(true, Ordering::SeqCst);
            }
            // long enough that a concurrent request would land inside it
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            self.busy.store(false, Ordering::SeqCst);
        }
        fn overlapped(&self) -> bool {
            self.overlapped.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct WatchingConfirmer(Arc<ChannelWatch>);

    #[async_trait::async_trait]
    impl Confirmer for WatchingConfirmer {
        async fn confirm(&self, _ctx: &ConfirmContext) -> Decision {
            self.0.occupy().await;
            Decision::Approve
        }
    }

    struct WatchingPrompt(Arc<ChannelWatch>, Vec<u8>);

    #[async_trait::async_trait]
    impl PassphrasePrompt for WatchingPrompt {
        async fn prompt(
            &self,
            _request: &PassphraseRequest,
        ) -> Result<Zeroizing<Vec<u8>>, PromptError> {
            self.0.occupy().await;
            Ok(Zeroizing::new(self.1.clone()))
        }
    }

    #[tokio::test]
    async fn a_confirmation_never_shares_the_channel_with_a_passphrase_prompt() {
        // Both prompts have their own lock, so each only stops itself from
        // overlapping. On one terminal the pair still collides, and whichever
        // read first would take the answer meant for the other.
        let watch = Arc::new(ChannelWatch::default());
        let client = Arc::new(
            MockLpass::logged_in()
                .with_field("1", "Public Key", ED25519_PW_PUB.as_bytes())
                .with_field("1", "Private Key", ED25519_PW.as_bytes())
                .with_field("1", "Passphrase", b""),
        );
        // confirmation left on, so every request confirms *and* prompts
        let config: Config = toml::from_str("[[keys]]\nid = \"1\"").unwrap();
        let store = Served::new(
            KeyStore::load(&*client, &config.keys, &config)
                .await
                .unwrap(),
        );
        let unlocker = unlocking(
            &client,
            Arc::new(WatchingPrompt(
                watch.clone(),
                b"fixture-passphrase".to_vec(),
            )),
        );
        let agent = LpassAgent::new(
            store,
            client,
            Arc::new(WatchingConfirmer(watch.clone())),
            unlocker,
            no_host_names(),
        );

        // two client connections, as separate sessions sharing the agent
        let mut first = agent.with_peer(None);
        let mut second = agent.with_peer(None);
        let (a, b) = tokio::join!(
            first.sign(sign_request(ED25519_PW_PUB, b"first", 0)),
            second.sign(sign_request(ED25519_PW_PUB, b"second", 0)),
        );
        assert!(a.is_ok() && b.is_ok());
        assert!(
            !watch.overlapped(),
            "two prompts were open on the same channel at once"
        );
    }

    /// Waits for the test to let it through, standing in for a human who has
    /// not answered the dialog yet.
    struct BlockUntilReleased(Arc<tokio::sync::Notify>);

    #[async_trait::async_trait]
    impl Confirmer for BlockUntilReleased {
        async fn confirm(&self, _ctx: &ConfirmContext) -> Decision {
            self.0.notified().await;
            Decision::Approve
        }
    }

    #[tokio::test]
    async fn a_signature_that_asks_nothing_does_not_queue_behind_one_waiting_on_a_human() {
        // The gate is for interaction, so it must cost nothing to a request
        // that has none. Item 2 confirms off and its key is unencrypted, so it
        // never prompts; item 1 sits in a confirmation that only completes once
        // item 2 has been signed. Taking the gate at request entry instead
        // would deadlock this exactly — hence the timeout, so the regression
        // fails the test rather than hanging it.
        let release = Arc::new(tokio::sync::Notify::new());
        let client = Arc::new(
            MockLpass::logged_in()
                .with_ed25519("1")
                .with_field("2", "Public Key", ECDSA_PUB.as_bytes())
                .with_field("2", "Private Key", ECDSA.as_bytes()),
        );
        let config: Config =
            toml::from_str("[[keys]]\nid = \"1\"\n[[keys]]\nid = \"2\"\nconfirm = false").unwrap();
        let store = Served::new(
            KeyStore::load(&*client, &config.keys, &config)
                .await
                .unwrap(),
        );
        let agent = LpassAgent::new(
            store,
            client.clone(),
            Arc::new(BlockUntilReleased(release.clone())),
            unlocking(&client, Arc::new(NoPrompt)),
            no_host_names(),
        );

        // two client connections, as separate sessions sharing the agent
        let mut confirming = agent.with_peer(None);
        let mut silent = agent.with_peer(None);
        let finished = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                confirming.sign(sign_request(ED25519_PUB, b"needs a human", 0)),
                async {
                    let signed = silent
                        .sign(sign_request(ECDSA_PUB, b"needs nobody", 0))
                        .await;
                    // Only now is the confirmation allowed to finish: reaching
                    // this line at all is what the test is proving.
                    release.notify_one();
                    signed
                }
            )
        })
        .await;

        let (confirmed, unattended) =
            finished.expect("a signature needing no interaction queued behind one that did");
        assert!(confirmed.is_ok() && unattended.is_ok());
    }

    #[tokio::test]
    async fn a_vault_found_locked_is_asked_under_the_gate() {
        // The fetch that may not ask reports the vault locked; only then does
        // it take the gate and ask. Two such requests at once must not overlap
        // on screen, even though neither confirms — and both sign.
        let watch = Arc::new(ChannelWatch::default());
        let vault = Arc::new(
            MockLpass::logged_in()
                .with_field("1", "Public Key", ED25519_PW_PUB.as_bytes())
                .with_field("1", "Private Key", ED25519_PW.as_bytes())
                .with_field("1", "Passphrase", b"")
                .with_locked_field("1", "Private Key"),
        );
        let config: Config = toml::from_str(PW_KEY).unwrap();
        let store = Served::new(
            KeyStore::load(&*vault, &config.keys, &config)
                .await
                .unwrap(),
        );
        let unlocker = Arc::new(Unlocker::new(
            vault.clone(),
            Arc::new(WatchingPrompt(
                watch.clone(),
                b"fixture-passphrase".to_vec(),
            )),
        ));
        let agent = LpassAgent::new(
            store,
            vault.clone(),
            Arc::new(NoConfirmer),
            unlocker,
            no_host_names(),
        );

        let mut first = agent.with_peer(None);
        let mut second = agent.with_peer(None);
        let (a, b) = tokio::join!(
            first.sign(sign_request(ED25519_PW_PUB, b"first", 0)),
            second.sign(sign_request(ED25519_PW_PUB, b"second", 0)),
        );
        assert!(a.is_ok() && b.is_ok());
        assert!(!watch.overlapped(), "two prompts shared one screen");
        assert_eq!(
            vault
                .fetch_log
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, field, access)| field == "Private Key" && *access == Access::Asking)
                .count(),
            2,
            "both fetched by asking"
        );
    }

    #[tokio::test]
    async fn an_unencrypted_key_resolves_no_passphrase_at_all() {
        let prompt = TypedPassphrase::new(b"never needed");
        let client = Arc::new(MockLpass::logged_in().with_ed25519("1"));
        let mut agent = agent_over(
            client.clone(),
            PW_KEY,
            Arc::new(NoConfirmer),
            prompt.clone(),
        )
        .await;
        assert!(
            agent
                .sign(sign_request(ED25519_PUB, b"payload", 0))
                .await
                .is_ok()
        );
        assert!(!prompt.was_asked());
        assert!(
            client
                .fetch_log
                .lock()
                .unwrap()
                .iter()
                .all(|(_, field, _)| field != "Passphrase"),
            "an unencrypted key must not even read the Passphrase field"
        );
    }

    #[tokio::test]
    async fn refusals_are_protocol_answers_not_errors() {
        // A refusal must come back as an Ok(Response::Failure) rather than
        // the Err the trait's own dispatcher returns: identical on the wire,
        // and not a fault. Extension probes arrive on every OpenSSH
        // connection.
        use ssh_agent_lib::proto::{AddIdentity, Extension, PrivateCredential, RemoveIdentity};

        let client = MockLpass::logged_in().with_ed25519_public("1");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        let private = PrivateKey::from_openssh(ED25519).unwrap();

        let refused = [
            // a vendor extension we do not implement
            Request::Extension(Extension {
                name: "restrict-destination-v00@openssh.com".into(),
                details: Vec::new().into(),
            }),
            Request::AddIdentity(AddIdentity {
                credential: PrivateCredential::Key {
                    privkey: private.key_data().clone(),
                    comment: "nope".into(),
                },
            }),
            Request::RemoveIdentity(RemoveIdentity {
                credential: private.public_key().key_data().clone().into(),
            }),
            Request::RemoveAllIdentities,
            Request::Lock("secret".into()),
            Request::Unlock("secret".into()),
        ];
        for request in refused {
            let response = agent.handle(request).await.unwrap();
            assert_matches!(response, Response::Failure, "{response:?}");
        }

        // and the two operations we do serve still answer normally
        assert_matches!(
            agent.handle(Request::RequestIdentities).await.unwrap(),
            Response::IdentitiesAnswer(_)
        );
    }

    /// A binding as OpenSSH sends it: the host signs the session id with
    /// its host key. `host` doubles as the host key here.
    fn session_bind(host: &PrivateKey, session_id: &[u8], is_forwarding: bool) -> Request {
        use signature::Signer as _;
        Request::Extension(
            Extension::new_message(SessionBind {
                host_key: host.public_key().key_data().clone(),
                session_id: session_id.to_vec(),
                signature: host.try_sign(session_id).unwrap(),
                is_forwarding,
            })
            .unwrap(),
        )
    }

    /// A binding from a host whose key is a certificate, as a server with
    /// `HostCertificate` sends it: the certificate travels as the host key
    /// and the key inside it signs the session id.
    fn certificate_bind(host: &PrivateKey, session_id: &[u8], is_forwarding: bool) -> Request {
        use signature::Signer as _;
        use ssh_agent_lib::ssh_encoding::Encode as _;
        let ca = PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        let mut builder = ssh_key::certificate::Builder::new(
            [0u8; 16],
            host.public_key().key_data().clone(),
            0,
            u64::from(u32::MAX),
        )
        .unwrap();
        builder
            .cert_type(ssh_key::certificate::CertType::Host)
            .unwrap()
            .all_principals_valid()
            .unwrap();
        let certificate = builder.sign(&ca).unwrap().to_bytes().unwrap();
        let mut payload = Vec::new();
        certificate.encode(&mut payload).unwrap();
        session_id.to_vec().encode(&mut payload).unwrap();
        host.try_sign(session_id)
            .unwrap()
            .encode_prefixed(&mut payload)
            .unwrap();
        u8::from(is_forwarding).encode(&mut payload).unwrap();
        Request::Extension(Extension {
            name: SessionBind::NAME.into(),
            details: payload.into(),
        })
    }

    #[tokio::test]
    async fn a_certificate_host_key_binds_like_a_plain_one() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        let response = agent
            .handle(certificate_bind(&host, b"cert-session", true))
            .await
            .unwrap();
        assert_matches!(response, Response::Success, "{response:?}");
        assert_eq!(agent.bindings.len(), 1);
        assert_eq!(agent.bindings[0].session_id, b"cert-session");
        assert!(agent.bindings[0].is_forwarding);
        // named by the key inside the certificate, which is what known_hosts
        // could record and what the fingerprint of a plain host would be
        assert_eq!(
            agent.bindings[0].host_fingerprint,
            host.public_key()
                .fingerprint(ssh_key::HashAlg::Sha256)
                .to_string()
        );
    }

    /// Captures the prompt a signing request would have shown.
    #[derive(Default)]
    struct RecordingConfirmer(std::sync::Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl Confirmer for RecordingConfirmer {
        async fn confirm(&self, ctx: &ConfirmContext) -> Decision {
            self.0
                .lock()
                .unwrap()
                .push(crate::confirm::describe_request(ctx));
            Decision::Approve
        }
    }

    async fn agent_recording(confirmer: Arc<RecordingConfirmer>) -> LpassAgent {
        agent_over(
            Arc::new(MockLpass::logged_in().with_ed25519("1")),
            "[[keys]]\nid = \"1\"",
            confirmer,
            Arc::new(NoPrompt),
        )
        .await
    }

    #[tokio::test]
    async fn query_advertises_session_bind() {
        // a client that negotiates before binding must be told we bind,
        // or forwarded requests would quietly lose their host chain
        let client = MockLpass::logged_in().with_ed25519_public("1");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;

        let response = agent
            .handle(Request::Extension(Extension {
                name: QueryResponse::NAME.into(),
                details: Vec::new().into(),
            }))
            .await
            .unwrap();
        let Response::ExtensionResponse(extension) = response else {
            panic!("expected an extension response, got {response:?}");
        };
        let query = extension
            .parse_message::<QueryResponse>()
            .unwrap()
            .expect("a query response");
        assert_eq!(query.extensions, vec![SessionBind::NAME.to_string()]);
    }

    #[tokio::test]
    async fn a_request_logging_in_as_a_name_longer_than_any_account_is_refused() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        agent
            .handle(session_bind(&host, b"session-one", false))
            .await
            .unwrap();
        let sign_as = |user: &[u8]| {
            Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth_as(user, b"session-one", ED25519_PUB, None),
                0,
            ))
        };

        assert_matches!(
            agent.handle(sign_as(&[b'a'; 1025])).await.unwrap(),
            Response::Failure
        );
        assert!(
            confirmer.0.lock().unwrap().is_empty(),
            "refused before anyone is asked"
        );
        // the longest allowed is still signed
        assert_matches!(
            agent.handle(sign_as(&[b'a'; 1024])).await.unwrap(),
            Response::SignResponse(_)
        );
    }

    /// What `ssh-keygen -Y sign` asks an agent to sign, under `namespace`.
    fn sshsig(namespace: &[u8]) -> Vec<u8> {
        let string = |value: &[u8]| {
            let mut out = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(value);
            out
        };
        let mut data = b"SSHSIG".to_vec();
        data.extend(string(namespace));
        data.extend(string(b""));
        data.extend(string(b"sha512"));
        data.extend(string(&[7; 64]));
        data
    }

    #[tokio::test]
    async fn a_signature_that_is_no_login_is_asked_for_as_what_it_is() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let sign = |data: &[u8]| Request::SignRequest(sign_request(ED25519_PUB, data, 0));

        assert_matches!(
            agent.handle(sign(&sshsig(b"git"))).await.unwrap(),
            Response::SignResponse(_)
        );
        // a namespace longer than any application's is refused unasked
        assert_matches!(
            agent.handle(sign(&sshsig(&[b'n'; 1025]))).await.unwrap(),
            Response::Failure
        );
        // and anything else is signed as before, said to name no destination
        assert_matches!(
            agent.handle(sign(b"anything")).await.unwrap(),
            Response::SignResponse(_)
        );

        // a key that is not confirmed shows and remembers no namespace, so
        // the length of one is nothing to refuse it over
        let unconfirmed = MockLpass::logged_in().with_ed25519("1");
        let mut unasked = agent_with(unconfirmed, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        assert_matches!(
            unasked.handle(sign(&sshsig(&[b'n'; 1025]))).await.unwrap(),
            Response::SignResponse(_)
        );

        let prompts = confirmer.0.lock().unwrap();
        assert_eq!(prompts.len(), 2);
        assert!(
            prompts[0].starts_with("Sign data for \"git\"?\n"),
            "{}",
            prompts[0]
        );
        assert!(
            prompts[1].starts_with("Allow an SSH signature?\n\nKey: "),
            "{}",
            prompts[1]
        );
    }

    #[tokio::test]
    async fn the_prompt_says_a_yes_is_remembered_only_when_it_will_be() {
        let said = "Allow is remembered until the vault locks.";
        let known = Some(PeerInfo {
            pid: Some(std::process::id().cast_signed()),
            uid: 501,
        });
        let remembering = || {
            Arc::new(Approvals::new(
                true,
                Arc::new(crate::approvals::LockEpoch::default()),
            ))
        };
        let sign = || Request::SignRequest(sign_request(ED25519_PUB, b"anything", 0));

        // remembering on, and a requester that can be told from another
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone())
            .await
            .with_approvals(remembering())
            .with_peer(known);
        agent.handle(sign()).await.unwrap();
        assert!(confirmer.0.lock().unwrap()[0].contains(said));

        // remembering on, but nothing to tell this requester by
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone())
            .await
            .with_approvals(remembering());
        agent.handle(sign()).await.unwrap();
        assert!(!confirmer.0.lock().unwrap()[0].contains(said));

        // remembering off
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await.with_peer(known);
        agent.handle(sign()).await.unwrap();
        assert!(!confirmer.0.lock().unwrap()[0].contains(said));
    }

    #[tokio::test]
    async fn a_verified_binding_tells_the_prompt_which_host_asked() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();

        assert_matches!(
            agent
                .handle(session_bind(&host, b"session-one", false))
                .await
                .unwrap(),
            Response::Success
        );
        agent
            .handle(Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth(b"session-one", ED25519_PUB),
                0,
            )))
            .await
            .unwrap();

        let prompts = confirmer.0.lock().unwrap();
        let host_fp = host
            .public_key()
            .key_data()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string();
        assert!(prompts[0].contains(&host_fp), "{}", prompts[0]);
        // not forwarded: no warning
        assert!(!prompts[0].contains("WARNING"), "{}", prompts[0]);
        // and which account there, from what is being signed
        assert!(prompts[0].contains(" as user?\n"), "{}", prompts[0]);
    }

    #[tokio::test]
    async fn a_forwarded_binding_warns_and_shows_the_whole_chain() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let first = PrivateKey::from_openssh(ED25519).unwrap();
        let second = PrivateKey::from_openssh(ED25519_PW)
            .unwrap()
            .decrypt("fixture-passphrase")
            .unwrap();

        // ssh -A to `first`, which then opens a session to `second`
        agent
            .handle(session_bind(&first, b"hop-one", true))
            .await
            .unwrap();
        agent
            .handle(session_bind(&second, b"hop-two", false))
            .await
            .unwrap();
        agent
            .handle(Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth(b"hop-two", ED25519_PUB),
                0,
            )))
            .await
            .unwrap();

        let prompts = confirmer.0.lock().unwrap();
        let fp = |key: &PrivateKey| {
            key.public_key()
                .key_data()
                .fingerprint(ssh_key::HashAlg::Sha256)
                .to_string()
        };
        assert!(prompts[0].contains(&fp(&first)), "{}", prompts[0]);
        assert!(prompts[0].contains(&fp(&second)), "{}", prompts[0]);
        assert!(
            prompts[0].contains("forwarding the agent onward"),
            "{}",
            prompts[0]
        );
        assert!(prompts[0].contains("WARNING"), "{}", prompts[0]);
        // a request that names no server leaves the last hop a claim
        assert!(
            prompts[0].contains("UNVERIFIED DESTINATION"),
            "{}",
            prompts[0]
        );
        assert!(
            prompts[0].contains(" (unverified)\n\nDetails"),
            "{}",
            prompts[0]
        );
    }

    /// How many times two identical requests for an unverified destination
    /// prompt, with remembering on.
    async fn prompts_for_an_unverified_destination_asked_twice(remember_unverified: bool) -> usize {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let epoch = Arc::new(crate::approvals::LockEpoch::default());
        let mut agent = agent_recording(confirmer.clone())
            .await
            .with_approvals(Arc::new(
                Approvals::new(true, epoch).remembering_unverified(remember_unverified),
            ))
            .with_peer(Some(PeerInfo {
                pid: Some(std::process::id().cast_signed()),
                uid: 501,
            }));
        let first = PrivateKey::from_openssh(ED25519).unwrap();
        let second = PrivateKey::from_openssh(ED25519_PW)
            .unwrap()
            .decrypt("fixture-passphrase")
            .unwrap();
        agent
            .handle(session_bind(&first, b"hop-one", true))
            .await
            .unwrap();
        agent
            .handle(session_bind(&second, b"hop-two", false))
            .await
            .unwrap();
        for _ in 0..2 {
            // signed both times: a failed signature is never remembered, and
            // would make the count say nothing about the policy
            assert_matches!(
                agent
                    .handle(Request::SignRequest(sign_request(
                        ED25519_PUB,
                        &userauth(b"hop-two", ED25519_PUB),
                        0,
                    )))
                    .await
                    .unwrap(),
                Response::SignResponse(_)
            );
        }
        confirmer.0.lock().unwrap().len()
    }

    #[tokio::test]
    async fn an_approval_for_an_unverified_destination_is_not_remembered() {
        assert_eq!(
            prompts_for_an_unverified_destination_asked_twice(false).await,
            2
        );
    }

    #[tokio::test]
    async fn an_approval_for_an_unverified_destination_is_remembered_when_configured() {
        assert_eq!(
            prompts_for_an_unverified_destination_asked_twice(true).await,
            1
        );
    }

    #[tokio::test]
    async fn a_forwarded_request_naming_its_server_is_not_marked_unverified() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let first = PrivateKey::from_openssh(ED25519).unwrap();
        let second = PrivateKey::from_openssh(ED25519_PW)
            .unwrap()
            .decrypt("fixture-passphrase")
            .unwrap();
        agent
            .handle(session_bind(&first, b"hop-one", true))
            .await
            .unwrap();
        agent
            .handle(session_bind(&second, b"hop-two", false))
            .await
            .unwrap();
        agent
            .handle(Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth_to(b"hop-two", ED25519_PUB, Some(&second)),
                0,
            )))
            .await
            .unwrap();

        let prompts = confirmer.0.lock().unwrap();
        assert!(prompts[0].contains("WARNING"), "{}", prompts[0]);
        assert!(!prompts[0].contains("UNVERIFIED"), "{}", prompts[0]);
        assert!(!prompts[0].contains("(unverified)"), "{}", prompts[0]);
    }

    #[tokio::test]
    async fn bindings_are_capped_and_deduplicated() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();

        // the same hop repeated adds nothing; the same host under a new
        // session is a new connection to it, and is a hop of its own
        for session in [&b"same-host"[..], b"same-host", b"same-host-again"] {
            assert_matches!(
                agent
                    .handle(session_bind(&host, session, true))
                    .await
                    .unwrap(),
                Response::Success
            );
        }
        assert_eq!(agent.bindings.len(), 2);
        assert_eq!(agent.bindings[0].session_id, b"same-host");
        assert_eq!(agent.bindings[1].session_id, b"same-host-again");

        // a session already bound cannot be claimed by another host key
        let other = PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        assert_matches!(
            agent
                .handle(session_bind(&other, b"same-host", true))
                .await
                .unwrap(),
            Response::Failure
        );
        assert_eq!(agent.bindings.len(), 2);

        // distinct forwarding hops accumulate only up to our own cap
        for hop in 0..MAX_SESSION_BINDINGS + 4 {
            let key =
                PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
            let _ = agent
                .handle(session_bind(&key, format!("hop{hop}").as_bytes(), true))
                .await
                .unwrap();
        }
        assert_eq!(agent.bindings.len(), MAX_SESSION_BINDINGS);
    }

    #[tokio::test]
    async fn nothing_binds_after_the_destination() {
        // A hop that is not forwarding the agent is where the connection
        // ends; a binding after it could only be a peer rewriting the chain.
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let first = PrivateKey::from_openssh(ED25519).unwrap();
        let destination =
            PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        agent
            .handle(session_bind(&first, b"hop-one", true))
            .await
            .unwrap();
        agent
            .handle(session_bind(&destination, b"the-end", false))
            .await
            .unwrap();
        // neither a new host nor a replay of the first hop gets in
        let another =
            PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        for (key, session) in [(&another, &b"later"[..]), (&first, b"hop-one")] {
            assert_matches!(
                agent
                    .handle(session_bind(key, session, false))
                    .await
                    .unwrap(),
                Response::Failure
            );
        }
        assert_eq!(agent.bindings.len(), 2);
        assert_eq!(agent.bindings.last().unwrap().session_id, b"the-end");
    }

    #[tokio::test]
    async fn a_forged_binding_is_refused_and_never_shown() {
        use signature::Signer as _;

        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        let impostor = PrivateKey::from_openssh(ED25519_PW)
            .unwrap()
            .decrypt("fixture-passphrase")
            .unwrap();

        // claims to be `host`, but the signature is by someone else
        let forged = Request::Extension(
            Extension::new_message(SessionBind {
                host_key: host.public_key().key_data().clone(),
                session_id: b"session".to_vec(),
                signature: impostor.try_sign(b"session").unwrap(),
                is_forwarding: true,
            })
            .unwrap(),
        );
        assert_matches!(agent.handle(forged).await.unwrap(), Response::Failure);
        assert!(agent.bindings.is_empty());

        // The binding said the connection is forwarded, and that much is
        // `ssh`'s word rather than the host's: with no host to show, nothing
        // is signed and nobody is asked.
        for data in [&b"x"[..], &userauth(b"session", ED25519_PUB)[..]] {
            let response = agent
                .handle(Request::SignRequest(sign_request(ED25519_PUB, data, 0)))
                .await
                .unwrap();
            assert_matches!(response, Response::Failure);
        }
        assert!(confirmer.0.lock().unwrap().is_empty());

        // Nor can the far side bind the connection itself afterwards, to a
        // host of its choosing that would then read as a direct login.
        let response = agent
            .handle(session_bind(&impostor, b"its-own", false))
            .await
            .unwrap();
        assert_matches!(response, Response::Failure);
        assert!(agent.bindings.is_empty());
        let response = agent
            .handle(Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth(b"its-own", ED25519_PUB),
                0,
            )))
            .await
            .unwrap();
        assert_matches!(response, Response::Failure);
    }

    /// A binding for `host`'s key and `session` that does not verify: the
    /// signature is over something else.
    fn unverifiable_bind(host: &PrivateKey, is_forwarding: bool) -> Request {
        use signature::Signer as _;
        Request::Extension(
            Extension::new_message(SessionBind {
                host_key: host.public_key().key_data().clone(),
                session_id: b"session".to_vec(),
                signature: host.try_sign(b"another session").unwrap(),
                is_forwarding,
            })
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn a_refused_binding_that_was_not_forwarding_signs_unbound_and_is_never_remembered() {
        // `ssh` logging in to a host whose key cannot be checked here: only
        // `ssh` is on this connection, so it is served — as an unbound one,
        // naming no host, and with nothing remembered for a host nobody named.
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_over(
            Arc::new(MockLpass::logged_in().with_ed25519("1")),
            "[[keys]]\nid = \"1\"",
            confirmer.clone(),
            Arc::new(NoPrompt),
        )
        .await
        .with_approvals(Arc::new(Approvals::new(
            true,
            Arc::new(crate::approvals::LockEpoch::default()),
        )))
        .with_peer(Some(PeerInfo {
            pid: Some(std::process::id().cast_signed()),
            uid: 501,
        }));
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        let response = agent.handle(unverifiable_bind(&host, false)).await.unwrap();
        assert_matches!(response, Response::Failure);

        for _ in 0..2 {
            let response = agent
                .handle(Request::SignRequest(sign_request(
                    ED25519_PUB,
                    &userauth(b"session", ED25519_PUB),
                    0,
                )))
                .await
                .unwrap();
            assert_matches!(response, Response::SignResponse(_));
        }
        // asked both times, and told why no host is named
        let prompts = confirmer.0.lock().unwrap().clone();
        assert_eq!(prompts.len(), 2);
        for prompt in &prompts {
            assert!(
                prompt.contains(
                    "\nDestination: unknown — the host the client named could not be checked here\n"
                ),
                "{prompt}"
            );
            assert!(
                !prompt.contains("\nAllow is remembered until the vault locks."),
                "{prompt}"
            );
        }

        // and it stays unbound: nothing binds after a refusal
        let response = agent
            .handle(session_bind(&host, b"later", false))
            .await
            .unwrap();
        assert_matches!(response, Response::Failure);
        assert!(agent.bindings.is_empty());
    }

    #[tokio::test]
    async fn a_binding_refused_after_one_was_accepted_leaves_the_connection_as_it_was() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        agent
            .handle(session_bind(&host, b"bound", true))
            .await
            .unwrap();
        let response = agent.handle(unverifiable_bind(&host, true)).await.unwrap();
        assert_matches!(response, Response::Failure);

        // still bound where it was, and still signing for that session
        assert_eq!(agent.bindings.len(), 1);
        let response = agent
            .handle(Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth(b"bound", ED25519_PUB),
                0,
            )))
            .await
            .unwrap();
        assert_matches!(response, Response::SignResponse(_));
        let prompts = confirmer.0.lock().unwrap();
        assert!(prompts[0].contains("WARNING"), "{}", prompts[0]);
    }

    #[tokio::test]
    async fn a_host_certificate_that_never_expires_binds() {
        // What `ssh-keygen -s ca -h` issues unless told otherwise, and so what
        // most hosts with a certificate present.
        use signature::Signer as _;
        use ssh_agent_lib::ssh_encoding::base64::{Base64, Encoding as _};
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        let certificate = Base64::decode_vec(ED25519_HOST_CERT.split(' ').nth(1).unwrap()).unwrap();
        let signature = Vec::<u8>::try_from(host.try_sign(b"session").unwrap()).unwrap();

        let response = agent
            .handle(Request::Extension(Extension {
                name: SessionBind::NAME.into(),
                details: bind_payload(&certificate, &signature, b"").into(),
            }))
            .await
            .unwrap();
        assert_matches!(response, Response::Success, "{response:?}");
        assert!(agent.bindings[0].is_forwarding);
        assert_eq!(
            agent.bindings[0].host_fingerprint,
            "SHA256:0WfFJFesqXKxE3C4SGTzZ/+mb3AzYvhjoxgKemT4FQw"
        );
    }

    /// `string host_key, string session_id, string signature, byte flag`,
    /// followed by whatever `trailing` is — nothing, for a well-formed one.
    fn bind_payload(host_key: &[u8], signature: &[u8], trailing: &[u8]) -> Vec<u8> {
        use ssh_agent_lib::ssh_encoding::Encode as _;
        let mut payload = Vec::new();
        for field in [host_key, b"session", signature] {
            field.to_vec().encode(&mut payload).unwrap();
        }
        1u8.encode(&mut payload).unwrap();
        payload.extend_from_slice(trailing);
        payload
    }

    #[tokio::test]
    async fn a_malformed_binding_is_refused() {
        use signature::Signer as _;
        use ssh_agent_lib::ssh_encoding::Encode as _;
        let confirmer = Arc::new(RecordingConfirmer::default());
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        let key = host.public_key().to_bytes().unwrap();
        let signature = Vec::<u8>::try_from(host.try_sign(b"session").unwrap()).unwrap();
        let mut algorithm_only = Vec::new();
        "ssh-ed25519".encode(&mut algorithm_only).unwrap();
        let mut cert_without_body = Vec::new();
        "ssh-ed25519-cert-v01@openssh.com"
            .encode(&mut cert_without_body)
            .unwrap();

        // right extension name, payload that does not decode — at each of
        // the places it could fail to
        let malformed: [(&str, Vec<u8>); 7] = [
            ("truncated", vec![0xff, 0x00, 0x01]),
            ("bytes after the flag", bind_payload(&key, &signature, b"!")),
            ("empty host key", bind_payload(b"", &signature, b"")),
            (
                "plain key without its bytes",
                bind_payload(&algorithm_only, &signature, b""),
            ),
            (
                "certificate without its body",
                bind_payload(&cert_without_body, &signature, b""),
            ),
            (
                "signature that is not one",
                bind_payload(&key, &[0xff], b""),
            ),
            (
                "bytes after the signature",
                bind_payload(&key, &[&signature[..], b"!"].concat(), b""),
            ),
        ];
        // a connection apiece: the first refusal is the last thing one binds
        for (case, details) in malformed {
            let mut agent = agent_recording(confirmer.clone()).await;
            let response = agent
                .handle(Request::Extension(Extension {
                    name: SessionBind::NAME.into(),
                    details: details.into(),
                }))
                .await
                .unwrap();
            assert!(
                matches!(response, Response::Failure),
                "{case}: {response:?}"
            );
            assert!(agent.bindings.is_empty(), "{case}");
            // every one of them claimed a forwarded connection, or was too
            // malformed to claim anything
            assert!(
                matches!(agent.refused_binding, Some(RefusedBinding::Forwarded)),
                "{case}"
            );
        }

        // and the well-formed version of the same bytes binds
        let mut agent = agent_recording(confirmer).await;
        let response = agent
            .handle(Request::Extension(Extension {
                name: SessionBind::NAME.into(),
                details: bind_payload(&key, &signature, b"").into(),
            }))
            .await
            .unwrap();
        assert_matches!(response, Response::Success, "{response:?}");
    }

    #[tokio::test]
    async fn a_bound_connection_signs_only_userauth_requests_for_its_session() {
        // A binding is replayable by anyone who has connected to that host, so
        // the data must say which session it is for, and that must be the one
        // bound last: anything else would put the wrong host on the prompt.
        let confirmer = Arc::new(RecordingConfirmer::default());
        let mut agent = agent_recording(confirmer.clone()).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        agent
            .handle(session_bind(&host, b"bound", false))
            .await
            .unwrap();

        // another session's userauth request, and data that is no userauth
        // request at all: refused before any prompt
        for data in [userauth(b"other", ED25519_PUB), b"just bytes".to_vec()] {
            let response = agent
                .handle(Request::SignRequest(sign_request(ED25519_PUB, &data, 0)))
                .await
                .unwrap();
            assert_matches!(response, Response::Failure);
        }
        assert!(confirmer.0.lock().unwrap().is_empty(), "nothing was asked");

        // the bound session's own request is signed
        let response = agent
            .handle(Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth(b"bound", ED25519_PUB),
                0,
            )))
            .await
            .unwrap();
        assert_matches!(response, Response::SignResponse(_));

        // the host-bound form names the server: the bound host is signed for,
        // a host in the middle naming the one beyond it is not
        let beyond = PrivateKey::from_openssh(ED25519_PW)
            .unwrap()
            .decrypt("fixture-passphrase")
            .unwrap();
        let response = agent
            .handle(Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth_to(b"bound", ED25519_PUB, Some(&host)),
                0,
            )))
            .await
            .unwrap();
        assert_matches!(response, Response::SignResponse(_));
        let response = agent
            .handle(Request::SignRequest(sign_request(
                ED25519_PUB,
                &userauth_to(b"bound", ED25519_PUB, Some(&beyond)),
                0,
            )))
            .await
            .unwrap();
        assert_matches!(response, Response::Failure);

        // a session id longer than any key exchange produces is refused
        let response = agent
            .handle(session_bind(&host, &[7u8; MAX_SESSION_ID_BYTES + 1], false))
            .await
            .unwrap();
        assert_matches!(response, Response::Failure);

        // as is a host key larger than any host sends, before it is parsed
        let response = agent
            .handle(Request::Extension(Extension {
                name: SessionBind::NAME.into(),
                details: bind_payload(&vec![7u8; MAX_HOST_KEY_BYTES + 1], b"", b"").into(),
            }))
            .await
            .unwrap();
        assert_matches!(response, Response::Failure);

        // an unbound connection is under no such rule
        let mut plain = agent_recording(confirmer.clone()).await;
        let response = plain
            .handle(Request::SignRequest(sign_request(ED25519_PUB, b"x", 0)))
            .await
            .unwrap();
        assert_matches!(response, Response::SignResponse(_));
    }

    #[tokio::test]
    async fn bindings_do_not_leak_between_connections() {
        let confirmer = Arc::new(RecordingConfirmer::default());
        let template = agent_recording(confirmer.clone()).await;
        let host = PrivateKey::from_openssh(ED25519).unwrap();

        let mut bound = template.with_peer(None);
        bound
            .handle(session_bind(&host, b"session", true))
            .await
            .unwrap();

        // a second client connects: it inherits nothing from the first
        let mut fresh = template.with_peer(None);
        fresh
            .handle(Request::SignRequest(sign_request(ED25519_PUB, b"x", 0)))
            .await
            .unwrap();
        let prompts = confirmer.0.lock().unwrap();
        assert!(!prompts[0].contains("Sign in to"), "{}", prompts[0]);
    }

    #[tokio::test]
    async fn a_denied_signature_answers_failure_without_erroring() {
        let mut agent = agent_over(
            Arc::new(MockLpass::logged_in().with_ed25519("1")),
            "[[keys]]\nid = \"1\"",
            Arc::new(DenyAll),
            Arc::new(NoPrompt),
        )
        .await;

        let response = agent
            .handle(Request::SignRequest(sign_request(ED25519_PUB, b"x", 0)))
            .await
            .unwrap();
        assert_matches!(response, Response::Failure);
    }

    #[tokio::test]
    async fn a_granted_signature_answers_with_the_signature() {
        let client = MockLpass::logged_in().with_ed25519("1");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;
        let response = agent
            .handle(Request::SignRequest(sign_request(ED25519_PUB, b"x", 0)))
            .await
            .unwrap();
        assert_matches!(response, Response::SignResponse(_));
    }

    #[tokio::test]
    async fn trait_defaults_still_refuse_direct_calls() {
        use ssh_agent_lib::proto::{AddIdentity, PrivateCredential, RemoveIdentity};
        let client = MockLpass::logged_in().with_ed25519_public("1");
        let mut agent = agent_with(client, "confirm = \"off\"\n[[keys]]\nid = \"1\"").await;

        let private = PrivateKey::from_openssh(ED25519).unwrap();
        assert!(
            agent
                .add_identity(AddIdentity {
                    credential: PrivateCredential::Key {
                        privkey: private.key_data().clone(),
                        comment: "x".into()
                    },
                })
                .await
                .is_err()
        );
        assert!(
            agent
                .remove_identity(RemoveIdentity {
                    credential: private.public_key().key_data().clone().into(),
                })
                .await
                .is_err()
        );
        assert!(agent.lock("secret".into()).await.is_err());
    }
}
