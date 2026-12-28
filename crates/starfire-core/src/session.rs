// SPDX-License-Identifier: Apache-2.0
//! Session orchestration — the connection state machine that walks the protocol
//! lifecycle (docs/02-architecture.md §lifecycle): discover → pair → serverinfo →
//! launch → rtsp → control up → media ingest, with IDR/reconnect on loss and
//! clean teardown on quit. Drives the per-layer modules; owns no wire format.

/// Where we are in the connection lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    #[default]
    Idle,
    Discovered,
    Paired,
    Negotiated,
    Launched,
    RtspReady,
    ControlUp,
    Streaming,
    TearingDown,
}

/// The session driver. Phase 1 wires the real layers behind this; today it only
/// models the phase progression so the state machine has a home.
#[derive(Debug, Default)]
pub struct Session {
    phase: Phase,
}

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }
}

/// Run the pairing ladder against `host` and return an authenticated client.
/// **Blocks until the PIN is entered on the host** (out of band) — callers that
/// auto-submit the PIN (e.g. via the host's web API) should do so concurrently
/// on another thread. `device_name` is shown in the host's client list.
pub fn pair(
    host: &str,
    device_name: &str,
    pin: &str,
) -> crate::Result<crate::launch::PairedClient> {
    use crate::https::{cert_pem_to_der, HttpsClient};
    use crate::launch::PairedClient;
    use crate::pairing::{ClientIdentity, PairingClient};

    let id = ClientIdentity::generate(device_name)?;
    let (cert, key) = (id.cert_pem.clone(), id.key_pem.clone());
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| crate::Error::Protocol(format!("rng: {e}")))?;

    let pairing = PairingClient::new(host, 47989, id);
    let host_pem = pairing.pair(&salt, pin)?; // blocks on the host-side PIN entry
    let der = cert_pem_to_der(&host_pem)?;
    let https = HttpsClient::new(&cert, &key, Some(der))?;
    pairing.pair_challenge(&https, 47984)?;
    let uid = pairing.identity.unique_id.clone();
    Ok(PairedClient::new(https, host, 47984, &uid))
}

/// What a running [`StreamSession`] delivers to its consumer. Media datagrams
/// are stamped with their arrival time **on the receive thread**, so time spent
/// queued behind the consumer shows up in the latency numbers instead of hiding.
///
/// Media events ride a bounded queue: when it is full (or a terminal event is
/// pending), the newest media event is dropped and counted in the session
/// counters (exposed via [`NetStats`]), so a slow consumer cannot grow memory
/// or block the receive threads. A terminal `Disconnected` event has a
/// dedicated slot, is delivered with priority, and never waits for media
/// capacity. Channel operations may briefly acquire the internal mutex, but
/// never wait for queue capacity or receiver progress.
#[derive(Debug)]
pub enum SessionEvent {
    /// One video datagram (RTP + NV header + shard).
    Video {
        at: std::time::Instant,
        data: Vec<u8>,
    },
    /// One audio datagram (RTP + Opus, or audio FEC).
    Audio {
        at: std::time::Instant,
        data: Vec<u8>,
    },
    /// The control channel ended (host closed it, or it timed out). The session
    /// is over; drop it.
    Disconnected(String),
}

/// Receive-buffer size requested for the video socket. A keyframe is hundreds of
/// datagrams sent back to back; with the OS default (tens to a few hundred KB)
/// the tail of such a burst is dropped in the kernel before the application can
/// read it, which looks exactly like network loss. 4 MiB holds several of the
/// largest frames, so the host never has to slow its sending to protect us.
pub const VIDEO_RCVBUF: usize = 4 * 1024 * 1024;
/// Receive-buffer size requested for the audio socket.
pub const AUDIO_RCVBUF: usize = 256 * 1024;

/// Largest datagram we accept (well above the ~1.4 KB media packets).
const MAX_DATAGRAM: usize = 2048;
/// How often each media socket re-pings the host (keeps the return path open).
const PING_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);
/// Upper bound on how long a receive thread sleeps in `recv` before it checks
/// the stop flag and the ping timer.
const RECV_TICK: std::time::Duration = std::time::Duration::from_millis(50);
/// Idle wake-up of the control thread (ENet keepalive / retransmit service).
const CONTROL_TICK: std::time::Duration = std::time::Duration::from_millis(2);
/// Maximum inbound control events serviced per pass before returning to the
/// command-channel/Stop check and service tick. Prevents sustained inbound
/// control traffic from starving `ControlCmd::Stop` while a failed startup is
/// joining the control worker.
const CONTROL_EVENTS_PER_PASS: usize = 32;
/// Recycled datagram buffers kept for reuse.
const POOL_LIMIT: usize = 1024;
/// Overall timeout for best-effort host cancellation requests.
const CANCEL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Poll slice while waiting on a startup lease so an external cancellation
/// (Client::stop) wakes a queued startup promptly without busy-spinning.
const STARTUP_LEASE_CANCEL_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(25);
/// Maximum time a start attempt waits for another attempt's startup lease on
/// the same cancellation target before failing instead of blocking forever.
///
/// Must exceed the worst-case time one attempt can hold the lease:
///   * stale `/cancel` + `/launch`: 2 x 15 s overall mTLS request deadlines
///   * RTSP handshake: 10 s shared deadline across OPTIONS..PLAY
///   * endpoint resolution: 10 s shared deadline across the three lookups
///   * ENet control connect: 7 s = 6 s retry window + one 1 s in-flight attempt
///   * armed startup cleanup `/cancel` after a post-launch failure: 2 s
/// Total: 59 s. 65 s leaves scheduling margin while keeping admission bounded.
/// Under repeated same-key contention a waiter can still time out; timing out
/// does not disturb the current owner's lease.
const STARTUP_LEASE_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(65);
/// Maximum time teardown cancellation waits for a transient same-target
/// lifecycle lease. On timeout teardown abandons cancellation permanently
/// (final status `NotAttempted`, ownership released, no later retry): a
/// deferred first attempt could otherwise cancel a successor session started
/// by another caller for the same pairing after the lease clears.
const CANCEL_LEASE_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Retry window for the ENet control connect in `control_loop` while the
/// startup lease is held. A final attempt started before the window expires can
/// run one `CONTROL_CONNECT_ATTEMPT_TIMEOUT`, so the phase is bounded by the
/// sum of the two.
const CONTROL_CONNECT_RETRY_WINDOW: std::time::Duration = std::time::Duration::from_secs(6);
/// Per-attempt ENet control connect timeout. See `CONTROL_CONNECT_RETRY_WINDOW`.
const CONTROL_CONNECT_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
/// Overall budget for resolving the control/video/audio endpoint addresses
/// after RTSP PLAY. Shared across the three lookups and enforced by the
/// discovery resolver limiter so a stalled OS resolver cannot hold the startup
/// lease indefinitely.
const STARTUP_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Overall budget for the entire RTSP handshake (OPTIONS..PLAY) while the
/// startup lease is held. All seven requests share this one deadline in
/// `RtspClient::handshake`, so individually slow-but-valid replies cannot
/// multiply the timeout and hold the lease past the same-key waiter's
/// `STARTUP_LEASE_WAIT_TIMEOUT` (which covers this phase in the startup lease
/// hold bound).
///
/// Deliberate tradeoff: a host whose seven otherwise valid exchanges fit their
/// individual request budgets but exceed this shared budget fails the handshake
/// after `/launch` already confirmed a host session, so startup cleanup sends
/// `/cancel` and rolls back that launch. Skipping cleanup would orphan the host
/// session, and per-request deadlines would let seven slow exchanges hold the
/// lease for up to ~70 s. Any finite shared budget has this cliff; see
/// docs/protocol/05-rtsp.md.
const STARTUP_RTSP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Bounded session-event queue capacity: enough for a keyframe-sized burst
/// while the consumer is briefly busy, without unbounded growth if it stalls.
const EVENT_QUEUE_CAPACITY: usize = 4096;

/// Shared state for the bounded media queue and the dedicated terminal slot.
/// One mutex/condvar pair makes media enqueue, terminal record, sender drop,
/// and receiver wait all participate in the same wakeup.
struct EventState {
    media: std::collections::VecDeque<SessionEvent>,
    capacity: usize,
    terminal: Option<String>,
    terminal_pending: bool,
    sender_count: usize,
    receiver_alive: bool,
    session_claimed: bool,
}

impl EventState {
    fn take_terminal(&mut self) -> Option<String> {
        let reason = self.terminal.take();
        if reason.is_some() {
            self.terminal_pending = false;
        }
        reason
    }
}

struct EventShared {
    state: std::sync::Mutex<EventState>,
    wake: std::sync::Condvar,
    #[cfg(test)]
    wait_hook: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl EventShared {
    fn lock(&self) -> std::sync::MutexGuard<'_, EventState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn clear_pending(&self) {
        let mut state = self.lock();
        state.terminal_pending = false;
    }

    fn discard_pending(&self) {
        let media = {
            let mut state = self.lock();
            state.terminal = None;
            state.terminal_pending = false;
            std::mem::take(&mut state.media)
        };
        drop(media);
        self.wake.notify_all();
    }

    #[cfg(test)]
    fn notify_wait(&self) {
        let mut hook = self.wait_hook.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = hook.take() {
            let _ = tx.send(());
        }
    }
}

/// Best-effort host `/cancel` cleanup for a start attempt, armed around
/// launch and startup. Post-launch startup failures have a confirmed host
/// session; an unconfirmed launch error (transport/TLS/timeout, malformed
/// response, or missing session URL) may have committed despite the error, so
/// both run cleanup cancel while the per-cancellation-target startup lease is
/// held. The original launch/start error is preserved; a failed rollback on a
/// normal error path is appended as a reconciliation marker, while the Drop
/// fallback for panic/unwind ignores cancel errors because no error value can be
/// decorated. A definitive launch rejection (host responded launch refused, or
/// the request was never sent) did not commit a host session, so it disarms the
/// guard and must not send another cancel. Disarm on success too. A confirmed
/// launch whose RTSP handshake exceeded the shared `STARTUP_RTSP_TIMEOUT`
/// budget (even if each exchange was individually valid) still takes this
/// cleanup path; see `STARTUP_RTSP_TIMEOUT` and docs/protocol/05-rtsp.md for
/// that bounded-rollback tradeoff.
///
/// Pre-launch/unconfirmed cleanup is also gated by the same incumbent-owner
/// policy as startup stale cancellation: if an owner existed before this start
/// waited for the lease or a prior start registered one while it queued, this
/// start is not allowed to act on the target and an unconfirmed launch error
/// skips `/cancel` instead of stopping the incumbent's live session. A confirmed
/// launch (`launch_attempt` returned `Ok`) that later fails during attachment,
/// RTSP, or startup always rolls back: the host accepted a fresh launch, so the
/// old local owner may be stale and leaving the accepted session running would
/// orphan it. Normal error paths perform the rollback explicitly so a failed
/// `/cancel` is surfaced in the returned error; Drop remains the RAII fallback
/// for panic/unwind (where no error value can be decorated).
///
/// Sunshine `/cancel` is host-wide (and destination host/HTTPS port scoped),
/// with no attempt or session token, so this cleanup cancel cannot be
/// distinguished from cancelling a successor session for the same host. The
/// lease below only serializes same-target attempts inside this process;
/// another process (or code outside this lease) can still have its session
/// stopped by this cleanup. Removing the guard is not safe without a
/// host/protocol change.
struct StartupCancel<'a> {
    client: &'a crate::launch::PairedClient,
    key: &'a StartupLeaseKey,
    owner_before_wait: Option<u64>,
    launch_confirmed: bool,
    armed: bool,
}

impl<'a> StartupCancel<'a> {
    fn new(
        client: &'a crate::launch::PairedClient,
        key: &'a StartupLeaseKey,
        owner_before_wait: Option<u64>,
    ) -> Self {
        Self {
            client,
            key,
            owner_before_wait,
            launch_confirmed: false,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn confirm_launch(&mut self) {
        self.launch_confirmed = true;
    }

    fn should_cancel(&self) -> bool {
        self.armed
            && (self.launch_confirmed
                || startup_may_clear_stale_session(self.key, self.owner_before_wait))
    }

    /// Perform the armed rollback once, returning `None` when incumbent gating
    /// skipped it. Disarms before sending so Drop cannot duplicate the attempt.
    ///
    /// A dispatched rollback sends host-wide `/cancel`, which may stop whatever
    /// session is running for this target — including one started by an outside
    /// caller. If an older local generation was still registered when a fresh
    /// launch was confirmed and then failed, its later teardown would otherwise
    /// send a second, separate host-wide stop to a successor. Retire that prior
    /// generation with `SessionOwner::supersede` whenever a rollback is actually
    /// dispatched (for both `Ok` and `Err` cancel outcomes, and on the `Drop`
    /// fallback), so the old handle fails `is_current` and skips its cancel, and
    /// mark the target reconciliation-required so a later start skips stale
    /// cleanup against a possibly still-live incumbent. Gated or disarmed
    /// guards do not dispatch and therefore leave any incumbent owner untouched.
    fn rollback_now(&mut self) -> Option<crate::Result<()>> {
        if !self.should_cancel() {
            return None;
        }
        self.armed = false;
        let outcome = self.client.cancel_startup_with_timeout(CANCEL_TIMEOUT);
        // The request was (or may have been) sent, so its outcome is unknown;
        // retire any pre-existing local owner generation either way. Doing it
        // after the send keeps the lease/owner state unchanged when the guard is
        // gated or disarmed and no rollback is dispatched.
        let _ = SessionOwner::supersede(self.key);
        Some(outcome)
    }
}

impl Drop for StartupCancel<'_> {
    fn drop(&mut self) {
        let _ = self.rollback_now();
    }
}

/// Decide whether this startup may send its initial stale-session `/cancel`
/// while holding the startup lease. `owner_before_wait` is the target's local
/// owner generation captured before waiting for the lease. If an owner existed
/// before the wait or a prior start registered one while this start was queued,
/// skip the stale cancel so this start cannot cancel an incumbent live session.
/// Also skip while the target is reconciliation-required: a startup superseded
/// the prior owner entry but the host session may still be live until a fresh
/// session registers.
fn startup_may_clear_stale_session(key: &StartupLeaseKey, owner_before_wait: Option<u64>) -> bool {
    owner_before_wait.is_none() && SessionOwner::owner_state(key).is_none()
}

/// Stable marker embedded in managed [`StreamSession::start`] errors when
/// `/launch` was unconfirmed (the host may have committed a session) but startup
/// rollback `/cancel` was skipped because an incumbent local owner was
/// registered. Prefer [`is_unconfirmed_launch_rollback_skipped`] over parsing
/// error text.
pub const UNCONFIRMED_LAUNCH_ROLLBACK_SKIPPED_MARKER: &str =
    "unconfirmed host launch; rollback cancel skipped due to incumbent local owner";

/// Whether a managed [`StreamSession::start`] error reports an unconfirmed
/// launch whose rollback `/cancel` was skipped to protect an incumbent local
/// owner. The host may have committed a new session; inspect/reconcile host
/// state (`/serverinfo` current game or `/resume`) before retrying.
pub fn is_unconfirmed_launch_rollback_skipped(error: &crate::Error) -> bool {
    matches!(
        error,
        crate::Error::Protocol(message) if message.contains(UNCONFIRMED_LAUNCH_ROLLBACK_SKIPPED_MARKER)
    )
}

fn with_unconfirmed_rollback_skipped_context(error: crate::Error) -> crate::Error {
    crate::Error::Protocol(format!(
        "{error}; {UNCONFIRMED_LAUNCH_ROLLBACK_SKIPPED_MARKER}; reconcile host session state (/serverinfo current game or /resume) before retrying"
    ))
}

/// Stable marker embedded in managed [`StreamSession::start`] errors when an
/// incumbent owner existed before/during the wait, then disappeared before this
/// queued start acquired the lease, so stale-session cleanup was skipped. A
/// launch refusal may mean the old host app/session is still running. Prefer
/// [`is_stale_cleanup_skipped_after_abandoned`] over parsing error text.
pub const STALE_CLEANUP_SKIPPED_AFTER_ABANDONED_MARKER: &str =
    "stale-session cleanup skipped after incumbent owner disappeared; host may still be running an old session";

/// Whether a managed [`StreamSession::start`] error reports that stale-session
/// cleanup was skipped after a previously registered incumbent owner
/// disappeared (abandoned/timeout). Inspect/reconcile host state
/// (`/serverinfo` current game or `/resume`) and retry if appropriate.
pub fn is_stale_cleanup_skipped_after_abandoned(error: &crate::Error) -> bool {
    matches!(
        error,
        crate::Error::Protocol(message) if message.contains(STALE_CLEANUP_SKIPPED_AFTER_ABANDONED_MARKER)
    )
}

fn with_stale_cleanup_skipped_after_abandoned_context(error: crate::Error) -> crate::Error {
    crate::Error::Protocol(format!(
        "{error}; {STALE_CLEANUP_SKIPPED_AFTER_ABANDONED_MARKER}; reconcile host state (/serverinfo current game or /resume) before retrying"
    ))
}

/// Whether a stale-cleanup skip happened specifically because an incumbent
/// owner existed before/during the lease wait and then disappeared before this
/// start acquired the lease (abandoned incumbent). A live incumbent or a fresh
/// target does not set this marker.
fn stale_cleanup_skipped_after_abandoned(
    key: &StartupLeaseKey,
    owner_before_wait: Option<u64>,
) -> bool {
    owner_before_wait.is_some() && SessionOwner::current_generation(key).is_none()
}

/// Re-evaluate the stale-cleanup abandonment disposition on launch failure:
/// an incumbent present at lease acquisition that disappears while the launch is
/// in flight also means stale cleanup was skipped and the host may still be
/// running an old session. A reconciliation-required target also leaves
/// `current_generation` empty, so its stale-cleanup skip carries the same
/// reconciliation marker on failure.
fn stale_cleanup_abandoned_on_failure(
    key: &StartupLeaseKey,
    stale_cleanup_skipped: bool,
    abandoned_at_acquire: bool,
) -> bool {
    abandoned_at_acquire
        || (stale_cleanup_skipped && SessionOwner::current_generation(key).is_none())
}

/// Stable marker embedded in managed [`StreamSession::start`] errors when a
/// confirmed launch later failed attachment because the managed startup-attachment
/// resolver pool was exhausted by other stalled lookups (admission contention,
/// not a target failure). Host-wide rollback `/cancel` is skipped so a healthy
/// confirmed launch is not cancelled; callers must reconcile host state.
/// Prefer [`is_startup_attachment_rollback_skipped`] over parsing error text.
pub const STARTUP_ATTACHMENT_CONTENTION_ROLLBACK_SKIPPED_MARKER: &str =
    "confirmed host launch; rollback cancel skipped due to startup attachment resolver contention; host session may still be running";

/// Whether a managed [`StreamSession::start`] error reports a confirmed
/// launch whose attachment failed due to startup-attachment resolver admission
/// contention and whose rollback cancel was skipped. Inspect/reconcile host
/// state (`/serverinfo` current game or `/resume`) before retrying.
pub fn is_startup_attachment_rollback_skipped(error: &crate::Error) -> bool {
    matches!(
        error,
        crate::Error::Protocol(message) if message.contains(STARTUP_ATTACHMENT_CONTENTION_ROLLBACK_SKIPPED_MARKER)
    )
}

fn with_startup_attachment_contention_context(error: crate::Error) -> crate::Error {
    crate::Error::Protocol(format!(
        "{error}; {STARTUP_ATTACHMENT_CONTENTION_ROLLBACK_SKIPPED_MARKER}; reconcile host session state (/serverinfo current game or /resume) before retrying"
    ))
}

/// Stable marker embedded in managed [`StreamSession::start`] errors when a
/// startup rollback `/cancel` was attempted but not confirmed. The host session
/// may still be running; callers should reconcile host state before retrying.
/// Prefer [`is_startup_rollback_failed`] over parsing error text.
pub const STARTUP_ROLLBACK_FAILED_MARKER: &str =
    "startup rollback cancel failed; host session may still be running";

/// Whether a managed [`StreamSession::start`] error reports that startup
/// rollback `/cancel` was attempted but not confirmed. Inspect/reconcile host
/// state (`/serverinfo` current game or `/resume`) before retrying.
pub fn is_startup_rollback_failed(error: &crate::Error) -> bool {
    matches!(
        error,
        crate::Error::Protocol(message) if message.contains(STARTUP_ROLLBACK_FAILED_MARKER)
    )
}

fn with_startup_rollback_failed_context(
    error: crate::Error,
    cancel_error: &crate::Error,
) -> crate::Error {
    crate::Error::Protocol(format!(
        "{error}; {STARTUP_ROLLBACK_FAILED_MARKER}: {cancel_error}; reconcile host session state (/serverinfo current game or /resume) before retrying"
    ))
}

/// Explicitly run an armed startup rollback and decorate the original start
/// error when the rollback cannot be confirmed. A dispatched rollback (either
/// outcome) retires any pre-existing local owner generation so a prior
/// generation's later teardown cannot send a separate host-wide stop to a
/// successor. Incumbent-gated skips keep their existing disposition and are
/// handled by the caller.
fn finish_startup_rollback(
    startup_cancel: &mut StartupCancel<'_>,
    error: crate::Error,
) -> crate::Error {
    match startup_cancel.rollback_now() {
        Some(Ok(())) | None => error,
        Some(Err(cancel_error)) => with_startup_rollback_failed_context(error, &cancel_error),
    }
}

/// Finish an unconfirmed launch error exactly once: either perform the armed
/// rollback now, or record the incumbent-skip disposition, supersede the
/// incumbent owner entry (so any old teardown waiting on this startup lease
/// fails its post-lease `is_current` check and cannot cancel a possibly-committed
/// replacement), and disarm the guard so a later Drop cannot send a hidden
/// host-wide cancel that contradicts the returned error.
fn finish_unconfirmed_launch_failure(
    startup_cancel: &mut StartupCancel<'_>,
    error: crate::Error,
) -> crate::Error {
    if !startup_cancel.should_cancel() {
        startup_cancel.disarm();
        let _ = SessionOwner::supersede(startup_cancel.key);
        return with_unconfirmed_rollback_skipped_context(error);
    }
    finish_startup_rollback(startup_cancel, error)
}

/// Finish a post-launch attachment failure: a confirmed launch whose attachment
/// failed only because the startup-attachment resolver pool was exhausted keeps
/// the healthy host session instead of sending host-wide rollback; disarm the
/// guard, supersede any incumbent owner entry so its later teardown cannot
/// cancel the kept session, and mark the error for reconciliation. Other
/// attachment failures keep the normal explicit rollback/rollback-failure
/// disposition.
fn finish_attachment_failure(
    startup_cancel: &mut StartupCancel<'_>,
    error: crate::Error,
) -> crate::Error {
    if crate::discovery::is_resolver_admission_contention(&error) {
        startup_cancel.disarm();
        let _ = SessionOwner::supersede(startup_cancel.key);
        return with_startup_attachment_contention_context(error);
    }
    finish_startup_rollback(startup_cancel, error)
}

/// Send the initial stale-session `/cancel` before launch at most once and
/// keep any failure so a later launch error reports it. No retry is attempted:
/// Sunshine `/cancel` is host-wide (no attempt or session token), so if the
/// first attempt fails before connecting and another authorized caller outside
/// this process starts a session for the same host before a retry connects, the
/// retry would cancel that successor.
/// Connectivity recovery cannot distinguish the stale session from a new one,
/// so the retry would be unsafe even though this call keeps the paired client's
/// normal request deadline (cleanup/shutdown cancellation still uses
/// `CANCEL_TIMEOUT`). Managed startup uses the isolated startup-pre-launch
/// resolver pool so public paired-client lookups and other-target attachment
/// lookups cannot starve pre-launch.
fn clear_stale_session(client: &crate::launch::PairedClient) -> crate::Result<()> {
    client.cancel_with_admission(crate::discovery::ResolverAdmission::StartupPreLaunch)
}

/// Preserve the launch error and, when the initial stale-session cancel could
/// not be confirmed, include that failure instead of hiding it.
fn with_stale_cancel_context(
    launch_error: crate::Error,
    stale_cancel: &crate::Result<()>,
) -> crate::Error {
    match stale_cancel {
        Ok(()) => launch_error,
        Err(cancel_error) => crate::Error::Protocol(format!(
            "{launch_error}; stale host session cancel failed: {cancel_error}"
        )),
    }
}

/// Send a teardown `/cancel` and report whether the request was (or may have
/// been) written. `RequestFailure` marks anything at or after the request write
/// as possibly sent; only a connect/TLS/handshake failure before the write is a
/// definite non-send, which teardown reports as `ShutdownCancelStatus::NotSent`
/// without retrying on a later shutdown/Drop.
fn cancel_request_attempted(client: &crate::launch::PairedClient) -> bool {
    match client.cancel_with_timeout_phase(CANCEL_TIMEOUT) {
        Ok(()) => true,
        Err(failure) => failure.was_request_written(),
    }
}

/// Normalize a host for the `/cancel` destination key: IP literals compare
/// by address (so alternate IPv6 spellings map together), and DNS names are
/// case-insensitive with an optional trailing root dot.
fn normalize_cancel_host(host: &str) -> String {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    let lower = host.to_ascii_lowercase();
    lower
        .strip_suffix('.')
        .filter(|stripped| !stripped.is_empty())
        .unwrap_or(&lower)
        .to_string()
}

/// Cancellation destination (normalized host + HTTPS port) used to scope the
/// startup lease and session ownership. Sunshine `/cancel` is host-wide (it
/// terminates all stream sessions / the running app without reading
/// `uniqueid`), so different paired identities at the same destination share
/// cancellation scope; different hosts or HTTPS ports remain independent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StartupLeaseKey {
    host: String,
    https_port: u16,
}

impl StartupLeaseKey {
    fn new(host: &str, https_port: u16) -> Self {
        Self {
            host: normalize_cancel_host(host),
            https_port,
        }
    }
}

fn startup_leases() -> &'static (
    std::sync::Mutex<std::collections::HashSet<StartupLeaseKey>>,
    std::sync::Condvar,
) {
    static LEASES: std::sync::OnceLock<(
        std::sync::Mutex<std::collections::HashSet<StartupLeaseKey>>,
        std::sync::Condvar,
    )> = std::sync::OnceLock::new();
    LEASES.get_or_init(|| {
        (
            std::sync::Mutex::new(std::collections::HashSet::new()),
            std::sync::Condvar::new(),
        )
    })
}

/// Process-wide lease per host cancellation target covering initial stale
/// cancel, launch, and startup cleanup. Sunshine `/cancel` is host-wide (it
/// terminates all stream sessions / the running app without reading
/// `uniqueid`), so the lease is keyed by normalized host + HTTPS port only:
/// attempts for the same destination serialize even across different paired
/// identities, while different hosts/HTTPS ports do not block.
///
/// Residual: this lease is process-local and the protocol has no attempt or
/// session token for `/cancel`; another process using the same host/HTTPS port
/// can still have a successor session cancelled by startup cleanup.
struct StartupLeaseGuard {
    key: StartupLeaseKey,
}

impl StartupLeaseGuard {
    fn acquire(key: StartupLeaseKey) -> crate::Result<Self> {
        Self::acquire_with_timeout(key, STARTUP_LEASE_WAIT_TIMEOUT, || {})
    }

    fn acquire_with(key: StartupLeaseKey, on_wait: impl FnMut()) -> crate::Result<Self> {
        Self::acquire_with_timeout(key, STARTUP_LEASE_WAIT_TIMEOUT, on_wait)
    }

    /// `on_wait` runs while the lease mutex is held, immediately before the
    /// condvar wait on an occupied key (used by tests to observe the blocked
    /// branch). Waits at most `timeout`; on timeout returns an error without
    /// mutating the active set or disturbing the owner's lease.
    fn acquire_with_timeout(
        key: StartupLeaseKey,
        timeout: std::time::Duration,
        on_wait: impl FnMut(),
    ) -> crate::Result<Self> {
        Self::acquire_with_cancel(key, timeout, on_wait, || false)
    }

    /// Like `acquire_with_timeout`, but also wakes while queued when `cancelled`
    /// returns true (polling at a small bounded slice) and returns an error
    /// without acquiring the lease, mutating the active set, or sending any
    /// host cancellation. Used by `StreamSession::start_with_cancel` so
    /// `Client::stop` can abort a queued startup promptly.
    fn acquire_with_cancel(
        key: StartupLeaseKey,
        timeout: std::time::Duration,
        mut on_wait: impl FnMut(),
        cancelled: impl Fn() -> bool,
    ) -> crate::Result<Self> {
        if cancelled() {
            return Err(startup_lease_cancelled_error(&key));
        }
        let (lock, wake) = startup_leases();
        let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = std::time::Instant::now().checked_add(timeout);
        let mut waited_for_slot = false;
        while active.contains(&key) {
            if cancelled() {
                return Err(startup_lease_cancelled_error(&key));
            }
            on_wait();
            waited_for_slot = true;
            let now = std::time::Instant::now();
            let wait_for = match deadline {
                Some(deadline) => {
                    if now >= deadline {
                        return Err(startup_lease_timeout_error(&key));
                    }
                    deadline
                        .saturating_duration_since(now)
                        .min(STARTUP_LEASE_CANCEL_POLL_INTERVAL)
                }
                None => STARTUP_LEASE_CANCEL_POLL_INTERVAL,
            };
            let (guard, _) = wake
                .wait_timeout(active, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            active = guard;
        }
        if cancelled() {
            return Err(startup_lease_cancelled_error(&key));
        }
        // A waiter can exit the while-loop because the holder removed the key
        // just as the wait deadline passed; record that the loop waited so it
        // cannot take the lease past its deadline.
        if startup_lease_waited_past_deadline(waited_for_slot, deadline, std::time::Instant::now())
        {
            return Err(startup_lease_timeout_error(&key));
        }
        active.insert(key.clone());
        Ok(Self { key })
    }
}

impl Drop for StartupLeaseGuard {
    fn drop(&mut self) {
        let (lock, wake) = startup_leases();
        let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
        active.remove(&self.key);
        wake.notify_all();
    }
}

fn startup_lease_waited_past_deadline(
    waited_for_slot: bool,
    deadline: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    waited_for_slot && deadline.is_some_and(|deadline| now >= deadline)
}

fn startup_lease_timeout_error(key: &StartupLeaseKey) -> crate::Error {
    crate::Error::Protocol(format!(
        "timed out waiting for startup lease on {}:{}",
        key.host, key.https_port
    ))
}

fn startup_lease_cancelled_error(key: &StartupLeaseKey) -> crate::Error {
    crate::Error::StartupCancelled(format!(
        "waiting for startup lease on {}:{}",
        key.host, key.https_port
    ))
}

/// Whether `error` is the genuine queued-startup cancellation returned when the
/// startup lease wait is interrupted (for example by `Client::stop`).
pub fn is_startup_lease_cancelled(error: &crate::Error) -> bool {
    matches!(error, crate::Error::StartupCancelled(_))
}

/// Per-target local ownership state. `ReconciliationRequired` means a startup
/// superseded the prior owner entry without registering a replacement (a
/// dispatched rollback or an incumbent-gated skip), so the host session may
/// still be live and stale cleanup must not blindly cancel it. A fresh
/// registered owner is the reconciliation and clears the marker.
#[derive(Clone, Copy)]
enum OwnerState {
    Active(u64),
    ReconciliationRequired,
}

/// Latest successfully started session for one host cancellation target.
/// Sunshine `/cancel` is host-wide (it terminates all stream sessions / the
/// running app without reading `uniqueid`), so an old handle must not send
/// teardown cancellation after a newer session has become the owner of that
/// host + HTTPS port target, even with a different paired identity. Generation
/// updates are short critical sections; callbacks and network requests run
/// outside the map lock. Dropping the guard removes it only if no newer owner
/// has replaced it.
struct SessionOwner {
    key: StartupLeaseKey,
    generation: u64,
}

fn session_owners(
) -> &'static std::sync::Mutex<std::collections::HashMap<StartupLeaseKey, OwnerState>> {
    static OWNERS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<StartupLeaseKey, OwnerState>>,
    > = std::sync::OnceLock::new();
    OWNERS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

impl SessionOwner {
    fn register(key: StartupLeaseKey) -> Self {
        static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let generation = NEXT_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut owners = session_owners().lock().unwrap_or_else(|e| e.into_inner());
        // A fresh live session clears any outstanding reconciliation marker.
        owners.insert(key.clone(), OwnerState::Active(generation));
        Self { key, generation }
    }

    fn is_current(&self) -> bool {
        matches!(
            session_owners()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&self.key),
            Some(OwnerState::Active(generation)) if *generation == self.generation
        )
    }

    fn owner_state(key: &StartupLeaseKey) -> Option<OwnerState> {
        session_owners()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .copied()
    }

    fn current_generation(key: &StartupLeaseKey) -> Option<u64> {
        match Self::owner_state(key) {
            Some(OwnerState::Active(generation)) => Some(generation),
            Some(OwnerState::ReconciliationRequired) | None => None,
        }
    }

    /// Remove any current owner entry for `key` during a startup supersession
    /// (without registering a replacement) and mark the target as
    /// reconciliation-required. Called when a startup rollback `/cancel` is
    /// actually dispatched and on the incumbent-skip paths. The old handle then
    /// fails `is_current` and its later teardown skips host-wide cancellation,
    /// and later starts skip stale cleanup until a fresh session registers.
    fn supersede(key: &StartupLeaseKey) -> Option<u64> {
        let mut owners = session_owners().lock().unwrap_or_else(|e| e.into_inner());
        let previous = match owners.remove(key) {
            Some(OwnerState::Active(generation)) => Some(generation),
            Some(OwnerState::ReconciliationRequired) | None => None,
        };
        owners.insert(key.clone(), OwnerState::ReconciliationRequired);
        previous
    }

    /// Remove this owner only when it is still the latest generation.
    fn release_if_current(&self) -> bool {
        let mut owners = session_owners().lock().unwrap_or_else(|e| e.into_inner());
        if matches!(
            owners.get(&self.key),
            Some(OwnerState::Active(generation)) if *generation == self.generation
        ) {
            owners.remove(&self.key);
            true
        } else {
            false
        }
    }
}

impl Drop for SessionOwner {
    fn drop(&mut self) {
        let _ = self.release_if_current();
    }
}

/// Exclusive admission token for one [`StreamSession`] on an event channel.
/// Once committed (a session actually starts), the channel remains permanently
/// claimed so stale terminal state can never leak into a reused session.
/// Dropping an uncommitted token (early start failure) releases the claim.
struct SessionClaim {
    shared: std::sync::Arc<EventShared>,
    committed: bool,
}

impl SessionClaim {
    fn acquire(shared: std::sync::Arc<EventShared>) -> crate::Result<Self> {
        let mut state = shared.lock();
        if state.session_claimed {
            return Err(crate::Error::Protocol(
                "session event channel is already claimed by a session".into(),
            ));
        }
        state.session_claimed = true;
        drop(state);
        Ok(Self {
            shared,
            committed: false,
        })
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for SessionClaim {
    fn drop(&mut self) {
        if !self.committed {
            let mut state = self.shared.lock();
            state.session_claimed = false;
        }
    }
}

/// Producer side of the session event channel. Cloneable and `Send`; media
/// enqueues are bounded and never wait for capacity or receiver progress;
/// terminal events use the dedicated slot and complete without waiting for
/// media capacity, waking any blocked receiver. Enqueue/record operations may
/// briefly acquire the internal channel mutex.
pub struct EventSender {
    shared: std::sync::Arc<EventShared>,
}

impl Clone for EventSender {
    fn clone(&self) -> Self {
        {
            let mut state = self.shared.lock();
            state.sender_count += 1;
        }
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl Drop for EventSender {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.sender_count = state.sender_count.saturating_sub(1);
        let last = state.sender_count == 0;
        drop(state);
        if last {
            self.shared.wake.notify_all();
        }
    }
}

impl EventSender {
    /// Non-blocking with respect to capacity and receiver progress (may
    /// briefly acquire the channel mutex). A terminal `Disconnected` event
    /// returns `Ok` only when its reason is actually recorded: `Full` if an
    /// unread terminal reason already occupies the slot, or `Disconnected` if
    /// the receiver is closed. Media events use the bounded queue and return
    /// `Full` when it is saturated or terminal is pending.
    pub fn try_send(
        &self,
        event: SessionEvent,
    ) -> Result<(), std::sync::mpsc::TrySendError<SessionEvent>> {
        match event {
            SessionEvent::Disconnected(reason) => self.record_terminal(reason),
            event => self.try_send_media(event),
        }
    }

    fn try_send_media(
        &self,
        event: SessionEvent,
    ) -> Result<(), std::sync::mpsc::TrySendError<SessionEvent>> {
        let mut state = self.shared.lock();
        if !state.receiver_alive {
            return Err(std::sync::mpsc::TrySendError::Disconnected(event));
        }
        if state.terminal.is_some() || state.terminal_pending || state.media.len() >= state.capacity
        {
            return Err(std::sync::mpsc::TrySendError::Full(event));
        }
        state.media.push_back(event);
        drop(state);
        self.shared.wake.notify_one();
        Ok(())
    }

    fn record_terminal(
        &self,
        reason: String,
    ) -> Result<(), std::sync::mpsc::TrySendError<SessionEvent>> {
        let mut state = self.shared.lock();
        if !state.receiver_alive {
            return Err(std::sync::mpsc::TrySendError::Disconnected(
                SessionEvent::Disconnected(reason),
            ));
        }
        if state.terminal.is_some() {
            return Err(std::sync::mpsc::TrySendError::Full(
                SessionEvent::Disconnected(reason),
            ));
        }
        state.terminal = Some(reason);
        state.terminal_pending = true;
        drop(state);
        self.shared.wake.notify_all();
        Ok(())
    }

    fn terminal_pending(&self) -> bool {
        let state = self.shared.lock();
        state.terminal.is_some() || state.terminal_pending
    }

    fn clear_terminal_pending(&self) {
        self.shared.clear_pending();
    }

    fn discard_pending_events(&self) {
        self.shared.discard_pending();
    }
}

/// Consumer side of the session event channel. A pending terminal
/// `Disconnected` event is returned before queued media, and receivers blocked
/// in `recv`/`recv_timeout` wake immediately when terminal is recorded.
/// Channel operations may briefly acquire the internal mutex; `recv` and
/// `recv_timeout` block only while waiting for an event, terminal reason, or
/// sender close.
pub struct EventReceiver {
    shared: std::sync::Arc<EventShared>,
}

impl EventReceiver {
    #[cfg(test)]
    fn install_wait_hook(&self, tx: std::sync::mpsc::Sender<()>) {
        *self
            .shared
            .wait_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    /// Receive without waiting for a new event (may briefly acquire the
    /// channel mutex); a pending terminal event is returned before media.
    pub fn try_recv(&self) -> Result<SessionEvent, std::sync::mpsc::TryRecvError> {
        let mut state = self.shared.lock();
        if let Some(reason) = state.take_terminal() {
            return Ok(SessionEvent::Disconnected(reason));
        }
        if let Some(event) = state.media.pop_front() {
            return Ok(event);
        }
        if state.sender_count == 0 {
            return Err(std::sync::mpsc::TryRecvError::Disconnected);
        }
        Err(std::sync::mpsc::TryRecvError::Empty)
    }

    /// Blocking receive with timeout; a pending terminal event is returned
    /// before media and wakes a waiting receiver immediately.
    pub fn recv_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<SessionEvent, std::sync::mpsc::RecvTimeoutError> {
        let deadline = std::time::Instant::now().checked_add(timeout);
        let mut state = self.shared.lock();
        loop {
            if let Some(reason) = state.take_terminal() {
                return Ok(SessionEvent::Disconnected(reason));
            }
            if let Some(event) = state.media.pop_front() {
                return Ok(event);
            }
            if state.sender_count == 0 {
                return Err(std::sync::mpsc::RecvTimeoutError::Disconnected);
            }
            match deadline {
                Some(deadline) => {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Err(std::sync::mpsc::RecvTimeoutError::Timeout);
                    }
                    #[cfg(test)]
                    self.shared.notify_wait();
                    let (guard, _) = self
                        .shared
                        .wake
                        .wait_timeout(state, deadline - now)
                        .unwrap_or_else(|e| e.into_inner());
                    state = guard;
                }
                None => {
                    #[cfg(test)]
                    self.shared.notify_wait();
                    state = self
                        .shared
                        .wake
                        .wait(state)
                        .unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }

    /// Blocking receive; a pending terminal event is returned before media and
    /// wakes a waiting receiver immediately.
    pub fn recv(&self) -> Result<SessionEvent, std::sync::mpsc::RecvError> {
        let mut state = self.shared.lock();
        loop {
            if let Some(reason) = state.take_terminal() {
                return Ok(SessionEvent::Disconnected(reason));
            }
            if let Some(event) = state.media.pop_front() {
                return Ok(event);
            }
            if state.sender_count == 0 {
                return Err(std::sync::mpsc::RecvError);
            }
            #[cfg(test)]
            self.shared.notify_wait();
            state = self
                .shared
                .wake
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}

impl Drop for EventReceiver {
    fn drop(&mut self) {
        // Mark closed and detach queued buffers under the lock, then release
        // them outside it so producers never wait on buffer destruction.
        let media = {
            let mut state = self.shared.lock();
            state.receiver_alive = false;
            state.terminal_pending = false;
            state.terminal = None;
            std::mem::take(&mut state.media)
        };
        drop(media);
    }
}

fn event_channel_with_capacity(capacity: usize) -> (EventSender, EventReceiver) {
    let shared = std::sync::Arc::new(EventShared {
        state: std::sync::Mutex::new(EventState {
            media: std::collections::VecDeque::new(),
            capacity,
            terminal: None,
            terminal_pending: false,
            sender_count: 1,
            receiver_alive: true,
            session_claimed: false,
        }),
        wake: std::sync::Condvar::new(),
        #[cfg(test)]
        wait_hook: std::sync::Mutex::new(None),
    });
    (
        EventSender {
            shared: shared.clone(),
        },
        EventReceiver { shared },
    )
}

/// Create the bounded channel that carries [`SessionEvent`]s from a
/// [`StreamSession`] to its consumer. Media events use the bounded queue and
/// are dropped non-blockingly when it is full (counted in
/// [`NetStats::dropped_media_packets`]); a terminal `Disconnected` event is
/// recorded in a dedicated slot, wakes blocked receivers, and is delivered with
/// priority without waiting for media capacity.
///
/// Each channel can back at most one started [`StreamSession`]: once a session
/// actually starts, the channel stays permanently claimed. Pass a fresh
/// channel to every `StreamSession::start` call; start attempts that fail before
/// a session exists release their claim. Enqueue/record/try-receive operations
/// may briefly acquire the internal channel mutex but never wait for media
/// capacity or receiver progress.
pub fn event_channel() -> (EventSender, EventReceiver) {
    event_channel_with_capacity(EVENT_QUEUE_CAPACITY)
}

/// Network-side counters for a session (lock-free). Live snapshots read each
/// field independently from a relaxed atomic without taking the receive-path
/// lock, so live values are approximate, non-atomic samples with no fixed skew
/// bound (for example `video_packets` and `video_bytes` are updated
/// separately and can be mutually inconsistent). A final snapshot captured
/// after workers join is frozen and unchanging.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetStats {
    pub video_packets: u64,
    pub video_bytes: u64,
    pub audio_packets: u64,
    /// Datagrams from an address other than the host — discarded.
    pub foreign_packets: u64,
    /// Media events dropped because the bounded event queue was full or a
    /// terminal control event was pending.
    pub dropped_media_packets: u64,
    /// Receive-buffer sizes the OS actually granted (bytes).
    pub video_rcvbuf: usize,
    pub audio_rcvbuf: usize,
}

#[derive(Default)]
struct NetCounters {
    video_packets: std::sync::atomic::AtomicU64,
    video_bytes: std::sync::atomic::AtomicU64,
    audio_packets: std::sync::atomic::AtomicU64,
    foreign_packets: std::sync::atomic::AtomicU64,
    dropped_media_packets: std::sync::atomic::AtomicU64,
}

/// A cheap, cloneable live view of a session's lock-free network counters.
/// Lets callers capture consistent reset baselines and final shutdown stats.
#[derive(Clone)]
pub struct NetStatsHandle {
    counters: std::sync::Arc<NetCounters>,
    video_rcvbuf: usize,
    audio_rcvbuf: usize,
}

impl NetStatsHandle {
    /// Snapshot the live cumulative counters and granted receive-buffer sizes.
    /// Each field is loaded independently from a relaxed atomic without
    /// locking the receive hot path, so a live snapshot is an approximate,
    /// non-atomic sample with no fixed skew bound (e.g. `video_packets` and
    /// `video_bytes` can disagree). After workers stop, the final captured
    /// session sample is frozen.
    pub fn snapshot(&self) -> NetStats {
        use std::sync::atomic::Ordering::Relaxed;
        NetStats {
            video_packets: self.counters.video_packets.load(Relaxed),
            video_bytes: self.counters.video_bytes.load(Relaxed),
            audio_packets: self.counters.audio_packets.load(Relaxed),
            foreign_packets: self.counters.foreign_packets.load(Relaxed),
            dropped_media_packets: self.counters.dropped_media_packets.load(Relaxed),
            video_rcvbuf: self.video_rcvbuf,
            audio_rcvbuf: self.audio_rcvbuf,
        }
    }
}

/// Outcome of best-effort host `/cancel` during `StreamSession` teardown.
///
/// Sunshine `/cancel` is host-wide (destination host/HTTPS port) with no
/// attempt or session token. Teardown therefore makes at most one `/cancel`
/// attempt per session and does not automatically retry a deferred teardown
/// cancel across later `shutdown`/`Drop`: local owner generations only see
/// same-process replacements, and a retry could cancel a successor session
/// started by another caller for the same host.
/// A definite pre-write non-send is reported as `NotSent`; a lease-wait
/// timeout abandons teardown cancellation with final status `NotAttempted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShutdownCancelStatus {
    /// No `/cancel` was sent by teardown: the pre-cancel callback sample, a
    /// stale handle superseded by a replacement owner, a repeated shutdown
    /// after an earlier `NotAttempted` decision, or a teardown lease-wait
    /// timeout that abandoned cancellation. For a completed teardown decision
    /// this is final and later shutdown/`Drop` does not retry.
    #[default]
    NotAttempted,
    /// A `/cancel` request was written or may have been written. Errors and
    /// timeouts after the request write still report `Attempted`; the host
    /// stopping its session is not confirmed. Repeated shutdown preserves
    /// this recorded status.
    Attempted,
    /// The `/cancel` connection failed definitively before writing the request
    /// (connect/TLS/handshake failure), so this teardown did not touch the
    /// host session. No automatic retry is made because a later retry could
    /// cancel a successor session for the same pairing. Repeated shutdown
    /// preserves this recorded status.
    NotSent,
}

/// Final local network counters plus the instant captured after media/control
/// workers stopped and before best-effort host cancellation was requested.
#[derive(Debug, Clone, Copy)]
pub struct ShutdownNetStats {
    /// Final cumulative local network counters after workers joined.
    pub net: NetStats,
    /// Instant captured after workers joined and before cancel was requested.
    pub captured_at: std::time::Instant,
    /// Outcome of the teardown `/cancel`. The sample passed to the
    /// `on_workers_stopped` callback is captured before cancellation, so its
    /// value is `ShutdownCancelStatus::NotAttempted`; the returned and cached
    /// samples carry the final teardown decision, and repeated shutdown calls
    /// preserve the recorded `Attempted`/`NotSent` status.
    pub cancel_status: ShutdownCancelStatus,
}

enum ControlCmd {
    Send(Vec<u8>),
    Stop,
}

/// A cheap, cloneable handle for talking to the host over the control channel.
/// Messages are handed to a dedicated control thread, which wakes immediately
/// and sends them — input never waits behind video receive or decode. Sends
/// after the control thread has closed admission (terminal error/disconnect or
/// teardown) fail safely and are ignored.
#[derive(Clone)]
pub struct ControlHandle {
    tx: std::sync::mpsc::Sender<ControlCmd>,
    rtt_us: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl ControlHandle {
    /// Send one encoded input message (see [`crate::input`]). Reliable, in order.
    pub fn send_input(&self, msg: Vec<u8>) {
        let _ = self.tx.send(ControlCmd::Send(msg));
    }

    /// Ask the host for an IDR keyframe — Sunshine `REQUEST_IDR_FRAME` (0x0302),
    /// `control_header_v2` framing (type LE u16 + len LE u16 + payload). Sent the
    /// moment a frame is known to be unrecoverable, so the host re-keys at once
    /// instead of the picture staying broken until its next scheduled keyframe.
    pub fn request_idr(&self) {
        let _ = self.tx.send(ControlCmd::Send(vec![0x02, 0x03, 0x00, 0x00]));
    }

    /// Send a periodic loss report — Sunshine `LOSS_STATS` (0x0201) with the
    /// `int32[4]{count, time_ms, reserved, lastGoodFrame}` payload.
    pub fn send_loss_stats(&self, count: i32, time_ms: i32, last_good: i32) {
        let mut m = Vec::with_capacity(20);
        m.extend_from_slice(&0x0201u16.to_le_bytes());
        m.extend_from_slice(&16u16.to_le_bytes());
        m.extend_from_slice(&count.to_le_bytes());
        m.extend_from_slice(&time_ms.to_le_bytes());
        m.extend_from_slice(&0i32.to_le_bytes()); // reserved
        m.extend_from_slice(&last_good.to_le_bytes());
        let _ = self.tx.send(ControlCmd::Send(m));
    }

    /// Network round-trip time to the host (ENet control-channel RTT), as of the
    /// control thread's last service pass. Zero until the first measurement.
    pub fn rtt(&self) -> std::time::Duration {
        let us = self.rtt_us.load(std::sync::atomic::Ordering::Relaxed);
        std::time::Duration::from_micros(us as u64)
    }
}

/// A live streaming session's data plane: it launches the app, walks the RTSP
/// handshake (which arms the host), connects the ENet control channel (which
/// sets the host's RTP source address), and opens/pings the media sockets — then
/// streams received datagrams to the caller as [`SessionEvent`]s. Assumes an
/// already-paired [`PairedClient`]. Cancels the host session on drop while this
/// handle is still the latest owner for its cancellation target.
///
/// Threads (all owned by the session, all stopped on drop):
/// * **video receive** / **audio receive** — each blocks in `recv` on its own
///   socket, stamps the arrival time and forwards the datagram. Blocking receive
///   means a packet is handed on the moment the kernel has it; there is no
///   polling interval to wait out.
/// * **control** — owns the ENet channel; sends input and feedback the moment
///   they are queued and keeps ENet serviced.
///
/// [`PairedClient`]: crate::launch::PairedClient
pub struct StreamSession {
    client: crate::launch::PairedClient,
    owner: SessionOwner,
    control: ControlHandle,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    pool: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    counters: std::sync::Arc<NetCounters>,
    terminal: std::sync::Arc<EventShared>,
    rcvbuf: (usize, usize),
    workers_stopped: bool,
    cancel_requested: bool,
    cancel_status: ShutdownCancelStatus,
    shutdown_stats: Option<ShutdownNetStats>,
    _claim: SessionClaim,
}

/// Bind a media socket on `port` (falling back to an ephemeral port if taken)
/// with a large receive buffer; returns the socket and the buffer size granted.
fn bind_media(port: u16, rcvbuf: usize) -> std::io::Result<(std::net::UdpSocket, usize)> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{Ipv4Addr, SocketAddr};

    let make = |port: u16| -> std::io::Result<Socket> {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
        Ok(s)
    };
    let sock = make(port).or_else(|_| make(0))?;
    // Best effort: the OS may clamp it (macOS `kern.ipc.maxsockbuf`); report
    // what we actually got rather than what we asked for.
    let _ = sock.set_recv_buffer_size(rcvbuf);
    let granted = sock.recv_buffer_size().unwrap_or(0);
    let sock: std::net::UdpSocket = sock.into();
    sock.set_read_timeout(Some(RECV_TICK))?;
    Ok((sock, granted))
}

/// The media-port ping: Sunshine's 20-byte `SS_PING` (the session's 16-byte
/// payload + a big-endian sequence), or the legacy 4-byte `"PING"`.
fn ping_packet(payload: &[u8], seq: u32) -> Vec<u8> {
    if payload.len() == 16 {
        let mut pkt = Vec::with_capacity(20);
        pkt.extend_from_slice(payload);
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt
    } else {
        b"PING".to_vec()
    }
}

/// Everything one media receive thread needs.
struct RecvCtx {
    sock: std::net::UdpSocket,
    /// The host port this socket pings (its own stream's port).
    ping_addr: std::net::SocketAddr,
    host_ip: std::net::IpAddr,
    audio_port: u16,
    ping_payload: std::sync::Arc<Vec<u8>>,
    events: EventSender,
    pool: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    counters: std::sync::Arc<NetCounters>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Receive loop for one media socket. Datagrams are classified by their
/// **source port** — video RTP always originates from the host's video port,
/// audio from its audio port — so a stream reaches the right consumer no matter
/// which local socket the host sent it to (Sunshine routes both onto one socket
/// when its ping registration races, or when client and host share an IP).
fn recv_loop(ctx: RecvCtx) {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    // A packet must be picked up the moment it arrives, however busy the machine.
    starfire_rt::promote_current_thread(starfire_rt::Role::Network);
    let mut last_ping = Instant::now() - PING_INTERVAL;
    let mut ping_seq = 0u32;
    while !ctx.stop.load(Ordering::Relaxed) {
        if last_ping.elapsed() >= PING_INTERVAL {
            let _ = ctx
                .sock
                .send_to(&ping_packet(&ctx.ping_payload, ping_seq), ctx.ping_addr);
            ping_seq = ping_seq.wrapping_add(1);
            last_ping = Instant::now();
        }
        let mut buf = ctx
            .pool
            .lock()
            .ok()
            .and_then(|mut p| p.pop())
            .unwrap_or_default();
        buf.resize(MAX_DATAGRAM, 0);
        match ctx.sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let at = Instant::now();
                buf.truncate(n);
                if src.ip() != ctx.host_ip {
                    // Not from the host: never let a stray or hostile datagram
                    // into the reassembler.
                    ctx.counters.foreign_packets.fetch_add(1, Ordering::Relaxed);
                    recycle_into(&ctx.pool, buf);
                    continue;
                }
                let event = if src.port() == ctx.audio_port {
                    ctx.counters.audio_packets.fetch_add(1, Ordering::Relaxed);
                    SessionEvent::Audio { at, data: buf }
                } else {
                    ctx.counters.video_packets.fetch_add(1, Ordering::Relaxed);
                    ctx.counters
                        .video_bytes
                        .fetch_add(n as u64, Ordering::Relaxed);
                    SessionEvent::Video { at, data: buf }
                };
                match try_send_media_event(&ctx.events, event, &ctx.pool, &ctx.counters) {
                    MediaSendResult::Sent | MediaSendResult::Dropped => {}
                    MediaSendResult::Disconnected => return, // consumer is gone
                }
            }
            Err(e) => {
                recycle_into(&ctx.pool, buf);
                match e.kind() {
                    // The read timeout: nothing arrived this tick.
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {}
                    // Windows reports an ICMP "port unreachable" for an earlier
                    // ping as a reset on the next receive; the socket is fine.
                    std::io::ErrorKind::ConnectionReset => {}
                    _ => {
                        // Never log synchronously from a media receive thread;
                        // back off briefly and retry the socket instead.
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
            }
        }
    }
}

fn recycle_into(pool: &std::sync::Mutex<Vec<Vec<u8>>>, buf: Vec<u8>) {
    if let Ok(mut p) = pool.lock() {
        if p.len() < POOL_LIMIT {
            p.push(buf);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MediaSendResult {
    Sent,
    Dropped,
    Disconnected,
}

/// Non-blocking enqueue for a media datagram. If the bounded queue is full, or
/// a terminal control event is pending, the newest media event is dropped and
/// its buffer recycled, so the receive thread keeps servicing the socket
/// instead of waiting on a slow consumer.
fn try_send_media_event(
    events: &EventSender,
    event: SessionEvent,
    pool: &std::sync::Mutex<Vec<Vec<u8>>>,
    counters: &NetCounters,
) -> MediaSendResult {
    match events.try_send_media(event) {
        Ok(()) => MediaSendResult::Sent,
        Err(std::sync::mpsc::TrySendError::Full(event)) => {
            if let SessionEvent::Video { data, .. } | SessionEvent::Audio { data, .. } = event {
                recycle_into(pool, data);
            }
            counters
                .dropped_media_packets
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            MediaSendResult::Dropped
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => MediaSendResult::Disconnected,
    }
}

/// Record a terminal event in the dedicated slot. Never waits for a media
/// slot: the control worker can finish even with a saturated media queue and
/// an idle receiver; a later receiver read yields the disconnect reason first.
/// A prior unread terminal reason (or a closed receiver) is left untouched so
/// control exit never overwrites the first reason or fails.
fn send_control_event(events: &EventSender, reason: String) {
    let _ = events.record_terminal(reason);
}

/// Drop the command-admission receiver (so `ControlHandle` senders start
/// failing instead of filling an unserviced queue) and then record the terminal
/// event in its dedicated slot.
fn close_control_with_event(
    rx: std::sync::mpsc::Receiver<ControlCmd>,
    events: &EventSender,
    reason: String,
) {
    drop(rx);
    send_control_event(events, reason);
}

/// The control thread: connect ENet (reporting the outcome through `ready`),
/// then send queued messages the moment they arrive and keep ENet serviced.
fn control_loop(
    addr: std::net::SocketAddr,
    connect_data: u32,
    ready: std::sync::mpsc::SyncSender<crate::Result<()>>,
    rx: std::sync::mpsc::Receiver<ControlCmd>,
    rtt_us: std::sync::Arc<std::sync::atomic::AtomicU32>,
    events: EventSender,
) {
    use crate::control::{ControlChannel, ControlEvent};
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::{Duration, Instant};

    // Input must go out the moment it is queued.
    starfire_rt::promote_current_thread(starfire_rt::Role::Network);
    // The control channel must connect before any RTP can flow (the host
    // derives its send source address from this peer). Retry within a bounded
    // window; a final attempt in flight can add one attempt timeout, and both
    // are counted in the startup lease hold bound.
    let deadline = Instant::now() + CONTROL_CONNECT_RETRY_WINDOW;
    let mut last_err = String::new();
    let mut control = None;
    while Instant::now() < deadline {
        match ControlChannel::connect(addr, connect_data, 1, 0, CONTROL_CONNECT_ATTEMPT_TIMEOUT) {
            Ok(c) => {
                control = Some(c);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let Some(mut control) = control else {
        let _ = ready.send(Err(crate::Error::Protocol(format!(
            "ENet control connect failed: {last_err}"
        ))));
        return;
    };
    if ready.send(Ok(())).is_err() {
        return;
    }

    let mut batch: Vec<Vec<u8>> = Vec::new();
    loop {
        // Sleep until there is something to send, or the service tick.
        let mut stop = false;
        match rx.recv_timeout(CONTROL_TICK) {
            Ok(ControlCmd::Send(m)) => batch.push(m),
            Ok(ControlCmd::Stop) | Err(RecvTimeoutError::Disconnected) => stop = true,
            Err(RecvTimeoutError::Timeout) => {}
        }
        // Take everything else that is already queued. If relative mouse moves
        // have piled up (the link stalled), fold them into one message so the
        // host gets the same total motion in a single packet instead of a
        // backlog it must replay.
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                ControlCmd::Send(m) => {
                    let merged = batch
                        .last_mut()
                        .is_some_and(|last| crate::input::merge_mouse_rel(last, &m));
                    if !merged {
                        batch.push(m);
                    }
                }
                ControlCmd::Stop => stop = true,
            }
        }
        if !batch.is_empty() {
            for m in batch.drain(..) {
                if let Err(e) = control.queue(0, &m) {
                    let reason = format!("control send: {e}");
                    // Release the local transport before recording the
                    // terminal event.
                    drop(control);
                    return close_control_with_event(rx, &events, reason);
                }
            }
            control.flush();
        }
        if stop {
            return;
        }
        // Service ENet until it has nothing more for us, capped so sustained
        // inbound traffic cannot starve ControlCmd::Stop/teardown.
        let mut events_this_pass = 0usize;
        loop {
            match control.poll() {
                Ok(Some(ControlEvent::Disconnected)) => {
                    // Release the local transport before recording the
                    // terminal event.
                    drop(control);
                    return close_control_with_event(
                        rx,
                        &events,
                        "the host closed the control channel".into(),
                    );
                }
                Ok(Some(_)) => {
                    events_this_pass += 1;
                    if events_this_pass >= CONTROL_EVENTS_PER_PASS {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let reason = format!("control channel: {e}");
                    // Release the local transport before recording the
                    // terminal event.
                    drop(control);
                    return close_control_with_event(rx, &events, reason);
                }
            }
        }
        rtt_us.store(
            control.rtt().as_micros().min(u32::MAX as u128) as u32,
            Ordering::Relaxed,
        );
    }
}

/// Resolve a startup endpoint to an IPv4 address within a bounded deadline via
/// the isolated startup-attachment resolver admission pool (separate from shared
/// probes and cancel pools). Direct IP literals bypass the limiter. Failures
/// keep mapping to `Protocol` with the same `resolve`/`no IPv4` text.
fn resolve_endpoint_ipv4_until(
    host: &str,
    port: u16,
    deadline: std::time::Instant,
) -> crate::Result<std::net::SocketAddr> {
    let addrs = crate::discovery::resolve_until_with_admission(
        host,
        port,
        deadline,
        crate::discovery::ResolverAdmission::StartupAttachment,
    )
    .map_err(|e| match e {
        crate::Error::ResolverContention(detail) => {
            crate::Error::ResolverContention(format!("resolve {host}: {detail}"))
        }
        crate::Error::Io(io) => crate::Error::Protocol(format!("resolve {host}: {}", io)),
        other => crate::Error::Protocol(format!("resolve {host}: {other}")),
    })?;
    addrs
        .into_iter()
        .find(std::net::SocketAddr::is_ipv4)
        .ok_or_else(|| crate::Error::Protocol(format!("{host} has no IPv4 address")))
}

impl StreamSession {
    /// Bring up the data plane for `app_id` on `host` (an IP the host can reach
    /// back — not loopback) and start streaming datagrams into `events`.
    /// `client` must already be paired. `events` should be the sender from
    /// [`event_channel`]: media events are dropped non-blockingly when the queue
    /// is full, while a terminal control event uses its dedicated slot and
    /// never waits for media capacity. Each event channel can back one started
    /// session for its lifetime; use a fresh [`event_channel`] for each session
    /// (early start failures before a session exists release the claim).
    ///
    /// A dispatched startup rollback `/cancel` (confirmed launch OR unconfirmed
    /// launch with no incumbent) retires any pre-existing local owner generation
    /// so that generation's later teardown cannot send a separate host-wide stop
    /// to a successor started after the rollback.
    ///
    /// If `/launch` is unconfirmed while a local incumbent owner is registered,
    /// rollback `/cancel` is skipped to protect the incumbent (its owner entry is
    /// superseded so an old teardown waiting on the startup lease cannot cancel a
    /// possibly-committed replacement) and the returned error is marked for
    /// [`is_unconfirmed_launch_rollback_skipped`]; if an
    /// armed startup rollback `/cancel` fails, the returned error is marked for
    /// [`is_startup_rollback_failed`]; if a confirmed launch's attachment fails
    /// due to startup-attachment resolver admission contention instead of a
    /// target failure, host-wide rollback is skipped and the error is marked for
    /// [`is_startup_attachment_rollback_skipped`]; if an incumbent owner
    /// disappeared during the lease wait so stale cleanup was skipped, a launch
    /// failure is marked for [`is_stale_cleanup_skipped_after_abandoned`]. In
    /// each case callers must reconcile host session state (`/serverinfo`
    /// current game or `/resume`) before retrying.
    pub fn start(
        client: crate::launch::PairedClient,
        host: &str,
        app_id: &str,
        launch: &crate::launch::LaunchConfig,
        announce: &crate::rtsp::AnnounceConfig,
        events: EventSender,
    ) -> crate::Result<Self> {
        Self::start_with_cancel(client, host, app_id, launch, announce, events, || false)
    }

    /// Like [`start`](Self::start), but aborts while waiting for the startup
    /// lease when `cancelled` returns true (used by `Client::stop` to interrupt
    /// a queued startup). Cancellation before lease acquisition returns an error
    /// without touching the lease, owner map, or host session.
    #[doc(hidden)]
    pub fn start_with_cancel(
        client: crate::launch::PairedClient,
        host: &str,
        app_id: &str,
        launch: &crate::launch::LaunchConfig,
        announce: &crate::rtsp::AnnounceConfig,
        events: EventSender,
        cancelled: impl Fn() -> bool,
    ) -> crate::Result<Self> {
        use crate::launch::LaunchFailure;
        use crate::rtsp::RtspClient;
        use std::sync::atomic::{AtomicBool, AtomicU32};
        use std::sync::{mpsc, Arc, Mutex};

        let mut claim = SessionClaim::acquire(events.shared.clone())?;
        // Hold the per-cancellation-target startup lease across stale cancel,
        // launch, and cleanup: Sunshine `/cancel` is host-wide for the client's
        // host + HTTPS port, so another attempt to the same target (regardless
        // of paired identity/uniqueid) must not race a successor session.
        // Attempts for a different host/HTTPS port do not block each other.
        let (cancel_host, cancel_port) = client.cancel_target();
        let cancel_key = StartupLeaseKey::new(cancel_host, cancel_port);
        // Capture the local owner generation before waiting for the lease so a
        // queued start can detect an owner registered by an earlier start while
        // it waited (that earlier start registers ownership before releasing
        // the lease).
        let owner_before_wait = SessionOwner::current_generation(&cancel_key);
        let lease = StartupLeaseGuard::acquire_with_cancel(
            cancel_key.clone(),
            STARTUP_LEASE_WAIT_TIMEOUT,
            || {},
            &cancelled,
        )?;
        // Keep the abandoned-incumbent marker tied to acquisition time: an
        // owner that existed before/during the wait is gone now.
        let stale_cleanup_abandoned =
            stale_cleanup_skipped_after_abandoned(&cancel_key, owner_before_wait);
        // Also gate rollback on an owner first observed after waiting for the
        // lease, even if it releases before the launch failure is handled.
        let owner_before_wait =
            owner_before_wait.or_else(|| SessionOwner::current_generation(&cancel_key));
        let may_clear_stale_session =
            startup_may_clear_stale_session(&cancel_key, owner_before_wait);
        let stale_cleanup_skipped = !may_clear_stale_session;

        // Clear any stale session first (e.g. a prior client that didn't tear
        // down cleanly) so launch doesn't 400 with "app already running". A
        // production client would `resume()` an owned session instead. Under
        // the lease, skip this when a local owner already exists or was
        // registered while this start queued: otherwise a queued start could
        // cancel the incumbent's live session before its own launch is refused.
        // Send at most one attempt: host-wide `/cancel` has no attempt/session
        // token, so retrying after a connectivity failure could cancel a
        // successor launched by an outside caller once connectivity returns.
        // Keep any failure so a later launch error reports both instead of
        // hiding why the stale session was not cleared.
        let stale_cancel = if may_clear_stale_session {
            clear_stale_session(&client)
        } else {
            Ok(())
        };
        // Arm cleanup before launch: a definitive launch rejection did not
        // commit a host session, so disarm instead of sending a second cancel
        // (it could stop a successor launched by an outside caller); an
        // unconfirmed launch error may have committed, so keep the guard armed
        // to cancel best-effort while still holding the lease. The original
        // launch/start error wins (with stale-cancel context when needed).
        let mut startup_cancel = StartupCancel::new(&client, &cancel_key, owner_before_wait);
        let session = match client.launch_attempt_with_admission(
            app_id,
            launch,
            crate::discovery::ResolverAdmission::StartupPreLaunch,
        ) {
            Ok(session) => {
                // A confirmed launch may have created/replaced the host session
                // even while a stale local incumbent owner is still registered;
                // attachment failures must be allowed to roll it back.
                startup_cancel.confirm_launch();
                session
            }
            Err(failure) => {
                let rejected = matches!(&failure, LaunchFailure::Rejected(_));
                let err = with_stale_cancel_context(failure.into_error(), &stale_cancel);
                let err = if stale_cleanup_abandoned_on_failure(
                    &cancel_key,
                    stale_cleanup_skipped,
                    stale_cleanup_abandoned,
                ) {
                    with_stale_cleanup_skipped_after_abandoned_context(err)
                } else {
                    err
                };
                if rejected {
                    startup_cancel.disarm();
                    return Err(err);
                }
                return Err(finish_unconfirmed_launch_failure(&mut startup_cancel, err));
            }
        };
        struct Attachment {
            control: ControlHandle,
            stop: Arc<AtomicBool>,
            threads: Vec<std::thread::JoinHandle<()>>,
            pool: Arc<Mutex<Vec<Vec<u8>>>>,
            counters: Arc<NetCounters>,
            terminal: Arc<EventShared>,
            rcvbuf: (usize, usize),
        }

        let attachment = (|| -> crate::Result<Attachment> {
            // The launch response's `rtsp_url` carries the HOST's own view of its
            // address — e.g. a VM's internal 192.168.122.x behind the box's NAT, which
            // the client can't reach. Reconnect RTSP at the address we actually dialed
            // (`host`), keeping the host's advertised port. Without this the RTSP
            // handshake hangs on the unreachable internal IP and video never starts.
            let rtsp_port = session
                .rtsp_url
                .rsplit(':')
                .next()
                .and_then(|p| p.trim_end_matches('/').parse::<u16>().ok())
                .unwrap_or(48010);
            let rtsp_url = format!("rtsp://{host}:{rtsp_port}");
            let mut rtsp = RtspClient::new_with_admission(
                &rtsp_url,
                STARTUP_RTSP_TIMEOUT,
                crate::discovery::ResolverAdmission::StartupAttachment,
            )?;

            // Bind the media ports we advertise in RTSP SETUP (X-GS-ClientPort=
            // 50000-50001) so the host streams to where we listen, whether it uses the
            // SETUP port or the ping source. Fall back to ephemeral if taken. Bound
            // before the handshake so the announce can state the receive buffer the OS
            // actually granted (a host that knows it can skip pacing its frames).
            let (video, video_rcvbuf) = bind_media(50000, VIDEO_RCVBUF)?;
            let (audio, audio_rcvbuf) = bind_media(50001, AUDIO_RCVBUF)?;
            let announce = crate::rtsp::AnnounceConfig {
                recv_buffer_bytes: video_rcvbuf.min(u32::MAX as usize) as u32,
                ..announce.clone()
            };
            let rs = rtsp.handshake(&announce)?; // OPTIONS..ANNOUNCE..PLAY — arms the host

            let resolve_deadline = std::time::Instant::now() + STARTUP_RESOLVE_TIMEOUT;
            let control_addr =
                resolve_endpoint_ipv4_until(host, rs.ports.control_port, resolve_deadline)?;
            let video_addr =
                resolve_endpoint_ipv4_until(host, rs.ports.video_port, resolve_deadline)?;
            let audio_addr =
                resolve_endpoint_ipv4_until(host, rs.ports.audio_port, resolve_deadline)?;

            // Control thread: owns ENet from connect to teardown.
            let (cmd_tx, cmd_rx) = mpsc::channel::<ControlCmd>();
            let (ready_tx, ready_rx) = mpsc::sync_channel::<crate::Result<()>>(1);
            let rtt_us = Arc::new(AtomicU32::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let terminal = events.shared.clone();
            let counters = Arc::new(NetCounters::default());
            let mut threads = Vec::with_capacity(3);
            {
                let (rtt, ev) = (rtt_us.clone(), events.clone());
                let connect_data = rs.control_connect_data;
                let spawned = std::thread::Builder::new()
                    .name("starfire-control".into())
                    .spawn(move || {
                        control_loop(control_addr, connect_data, ready_tx, cmd_rx, rtt, ev)
                    });
                match spawned {
                    Ok(handle) => threads.push(handle),
                    Err(e) => {
                        return Err(crate::Error::Protocol(format!("spawn control thread: {e}")));
                    }
                }
            }
            match ready_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    for t in threads.drain(..) {
                        let _ = t.join();
                    }
                    events.discard_pending_events();
                    return Err(e);
                }
                Err(_) => {
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    for t in threads.drain(..) {
                        let _ = t.join();
                    }
                    events.discard_pending_events();
                    return Err(crate::Error::Protocol("control thread exited".into()));
                }
            }
            let control = ControlHandle { tx: cmd_tx, rtt_us };

            // Each socket pings its OWN stream's port with the same session payload:
            // the host routes each stream's RTP back to the source address+port of the
            // ping that arrived on that stream's port. [SOURCE: observed Sunshine wire
            // behavior — distinct source ports ping distinct server ports with the same
            // 16-byte payload; verified against stock Sunshine from a separate client
            // machine, both video and audio routed correctly.]
            let pool = Arc::new(Mutex::new(Vec::new()));
            let ping_payload = Arc::new(rs.ping_payload);
            for (sock, ping_addr) in [(video, video_addr), (audio, audio_addr)] {
                let ctx = RecvCtx {
                    sock,
                    ping_addr,
                    host_ip: video_addr.ip(),
                    audio_port: rs.ports.audio_port,
                    ping_payload: ping_payload.clone(),
                    events: events.clone(),
                    pool: pool.clone(),
                    counters: counters.clone(),
                    stop: stop.clone(),
                };
                let spawned = std::thread::Builder::new()
                    .name("starfire-media".into())
                    .spawn(move || recv_loop(ctx));
                match spawned {
                    Ok(handle) => threads.push(handle),
                    Err(e) => {
                        stop.store(true, std::sync::atomic::Ordering::Relaxed);
                        let _ = control.tx.send(ControlCmd::Stop);
                        for t in threads.drain(..) {
                            let _ = t.join();
                        }
                        events.discard_pending_events();
                        return Err(crate::Error::Protocol(format!("spawn media thread: {e}")));
                    }
                }
            }

            Ok(Attachment {
                control,
                stop,
                threads,
                pool,
                counters,
                terminal,
                rcvbuf: (video_rcvbuf, audio_rcvbuf),
            })
        })();
        let attachment = match attachment {
            Ok(attachment) => attachment,
            Err(err) => {
                return Err(finish_attachment_failure(&mut startup_cancel, err));
            }
        };

        startup_cancel.disarm();
        drop(startup_cancel);
        claim.commit();
        // Register ownership while the startup lease still excludes same-target
        // starts so an old handle's pending teardown sees the replacement.
        let owner = SessionOwner::register(cancel_key);
        drop(lease);
        Ok(Self {
            client,
            owner,
            control: attachment.control,
            stop: attachment.stop,
            threads: attachment.threads,
            pool: attachment.pool,
            counters: attachment.counters,
            terminal: attachment.terminal,
            rcvbuf: attachment.rcvbuf,
            workers_stopped: false,
            cancel_requested: false,
            cancel_status: ShutdownCancelStatus::NotAttempted,
            shutdown_stats: None,
            _claim: claim,
        })
    }

    /// A handle for sending input and feedback to the host. Clone it freely —
    /// e.g. hand one to the UI thread so input bypasses the video pipeline.
    pub fn control(&self) -> ControlHandle {
        self.control.clone()
    }

    /// Give a datagram buffer back for reuse once its contents are consumed, so
    /// steady-state receive does not allocate per packet.
    pub fn recycle(&self, buf: Vec<u8>) {
        recycle_into(&self.pool, buf);
    }

    /// A cloneable live handle for reading this session's network counters
    /// from another thread (e.g. for a consistent stats reset baseline).
    pub fn net_handle(&self) -> NetStatsHandle {
        NetStatsHandle {
            counters: self.counters.clone(),
            video_rcvbuf: self.rcvbuf.0,
            audio_rcvbuf: self.rcvbuf.1,
        }
    }

    /// Network-side counters since the session started.
    pub fn net_stats(&self) -> NetStats {
        self.net_handle().snapshot()
    }

    /// Stop the media/control workers and capture the final cumulative local
    /// network counters plus timestamp after all workers have joined and before
    /// any host cancellation is requested. Idempotent: repeated calls return
    /// the same cached sample and skip further teardown; the captured instant
    /// remains the pre-cancel boundary. Kept private so a caller cannot pause
    /// between worker stop and host cancellation (see
    /// [`Self::shutdown_with`]).
    fn stop_workers(&mut self) -> ShutdownNetStats {
        if let Some(stats) = self.shutdown_stats {
            return stats;
        }
        if !self.workers_stopped {
            self.workers_stopped = true;
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = self.control.tx.send(ControlCmd::Stop);
            for t in self.threads.drain(..) {
                let _ = t.join();
            }
            // Keep terminal suppression active through worker joins so an
            // in-flight receive iteration drops/recycles media consistently;
            // clear only once no receive worker can enqueue again.
            self.terminal.clear_pending();
        }
        let captured_at = std::time::Instant::now();
        let net = self.net_stats();
        let stats = ShutdownNetStats {
            net,
            captured_at,
            cancel_status: self.cancel_status,
        };
        self.shutdown_stats = Some(stats);
        stats
    }

    /// Request host-session cancellation (best effort, bounded by one overall
    /// deadline). Stops workers and captures final stats first if a caller has
    /// not already done so, preserving the pre-cancel stats boundary.
    /// Errors/timeouts do not confirm that the host stopped its session.
    /// Returns true only when this call was the current ownership generation
    /// for the cancellation target and a `/cancel` request was (or may have
    /// been) sent. Teardown makes at most one `/cancel` attempt per session: a
    /// definite pre-write non-send (connect/TLS/handshake failure before the
    /// request write) is recorded as `ShutdownCancelStatus::NotSent`, releases
    /// ownership, and is not retried by a later shutdown/Drop because a retry
    /// could cancel a successor session for the same pairing outside this
    /// process's owner tracking. A bounded startup-lease wait timeout also
    /// records a final `NotAttempted` abandonment (releasing ownership and
    /// never retrying) rather than risking a deferred attempt against an
    /// outside replacement. A stale handle superseded by a replacement skips
    /// both cancellation and ownership removal without blocking on or touching
    /// the startup lease. Kept private so cancellation stays ordered with
    /// teardown (see [`Self::shutdown_with`]).
    ///
    /// Residual contended-lease/outside-caller race: if this owner waits for a
    /// contended same-target lease and its holder exits without registering an
    /// owner, local ownership can still be current after acquisition, while an
    /// outside caller may have replaced the host session during the wait. A
    /// host-wide `/cancel` cannot distinguish that replacement and could stop
    /// it. The bounded wait is kept because abandoning whenever the lease is
    /// briefly held would permanently lose the live owner's cancel; closing
    /// this race needs a host session/attempt token.
    fn cancel_host(&mut self) -> bool {
        self.cancel_host_with_lease_timeout(CANCEL_LEASE_WAIT_TIMEOUT, || {})
    }

    fn cancel_host_with_lease_timeout(
        &mut self,
        lease_timeout: std::time::Duration,
        on_wait: impl FnMut(),
    ) -> bool {
        self.cancel_host_with_attempt(lease_timeout, on_wait, cancel_request_attempted)
    }

    /// Core teardown-cancel state machine. `attempt` reports whether a
    /// `/cancel` request was (or may have been) written; a definite pre-write
    /// non-send is recorded once as `ShutdownCancelStatus::NotSent` and is not
    /// retried by later shutdown/Drop.
    fn cancel_host_with_attempt(
        &mut self,
        lease_timeout: std::time::Duration,
        on_wait: impl FnMut(),
        attempt: impl FnOnce(&crate::launch::PairedClient) -> bool,
    ) -> bool {
        let _ = self.stop_workers();
        if self.cancel_requested {
            // Teardown cancellation is already final: preserve the recorded
            // Attempted/NotSent status (or NotAttempted abandonment) and never
            // send another /cancel on a repeated shutdown/Drop.
            return false;
        }
        // A superseded handle's decision is final and must not block on the
        // lease another handle may hold or disturb that handle's ownership.
        if !self.owner.is_current() {
            self.cancel_requested = true;
            return false;
        }
        // Serialize cancellation with same-target startup/teardown. Briefly
        // held leases (for example while a stale handle notices it was
        // superseded) must not make the current owner lose its cancel forever,
        // so wait boundedly for the lease to become available and then re-check
        // ownership under it. A replacement/startup wins via that check; a
        // failed startup releases the lease and lets the current owner cancel
        // the old session (see cancel_host's residual outside-replacement note
        // for what local ownership cannot observe during this wait). On timeout,
        // abandon teardown cancellation as a final
        // decision (leave status `NotAttempted`, release ownership if still
        // current, and never retry on later shutdown/Drop): a deferred first
        // attempt could target an outside caller's replacement for this pairing.
        let Ok(_lease) =
            StartupLeaseGuard::acquire_with_timeout(self.owner.key.clone(), lease_timeout, on_wait)
        else {
            let _ = self.owner.release_if_current();
            self.cancel_requested = true;
            self.cancel_status = ShutdownCancelStatus::NotAttempted;
            return false;
        };
        if !self.owner.is_current() {
            self.cancel_requested = true;
            return false;
        }
        // Bounded overall deadline; best effort cancellation, host state is not
        // confirmed here. The startup lease stays held across the request so a
        // replacement cannot register while this owner's cancel is in flight.
        let attempted = attempt(&self.client);
        // Record the single teardown decision and release ownership whether the
        // request was sent or failed pre-write. A later shutdown/Drop must not
        // retry (even a definite non-send) because that retry could cancel a
        // successor session started by another caller outside this process.
        let _ = self.owner.release_if_current();
        self.cancel_requested = true;
        self.cancel_status = if attempted {
            ShutdownCancelStatus::Attempted
        } else {
            ShutdownCancelStatus::NotSent
        };
        attempted
    }

    /// Stop the media/control workers, invoke `on_workers_stopped` with the
    /// frozen final local network counters, and then request local host-session
    /// cancellation (best effort, bounded by one overall deadline), returning
    /// the cached final sample. Cancellation errors/timeouts do not confirm
    /// that the host stopped its session. Idempotent: repeated calls return the
    /// cached sample and skip worker teardown and the callback. If an earlier
    /// call unwound before cancellation, a later call completes that pending
    /// teardown decision; otherwise later calls preserve the recorded
    /// `cancel_status` and never send another `/cancel`. Dropping a session
    /// also performs this shutdown.
    ///
    /// This is the only public teardown entry point (besides `Drop`): the
    /// worker-stop and cancellation steps are intentionally not exposed
    /// separately. `on_workers_stopped` runs after local teardown and before
    /// cancellation so stats publication stays ahead of host cancellation. If
    /// the callback starts a replacement session for the same cancellation
    /// target, that session registers as the latest owner and this older
    /// handle skips `/cancel`; repeated shutdown and `Drop` also leave the new
    /// owner untouched. The callback runs only on the call that performs
    /// teardown. Teardown makes at most one `/cancel` attempt per session,
    /// including a definite pre-write non-send (reported as
    /// `ShutdownCancelStatus::NotSent` in the returned and cached sample); it
    /// is not retried on later shutdown or `Drop` because the host-wide
    /// `/cancel` could otherwise stop a successor session outside this
    /// process's owner tracking. A lease-wait timeout records final
    /// `NotAttempted` abandonment with no later attempt. Repeated shutdown
    /// preserves the previously recorded `Attempted`/`NotSent` status. The
    /// callback sample is captured before cancellation and always reports
    /// `ShutdownCancelStatus::NotAttempted`.
    pub fn shutdown_with(
        &mut self,
        on_workers_stopped: impl FnOnce(ShutdownNetStats),
    ) -> ShutdownNetStats {
        let first_shutdown = self.shutdown_stats.is_none();
        let mut stats = self.stop_workers();
        if first_shutdown {
            on_workers_stopped(stats);
        }
        let _ = self.cancel_host();
        stats.cancel_status = self.cancel_status;
        if let Some(cached) = self.shutdown_stats.as_mut() {
            cached.cancel_status = self.cancel_status;
        }
        stats
    }

    /// Stop the media/control workers and request local host-session
    /// cancellation without a stats-publication callback. Equivalent to
    /// [`Self::shutdown_with`] with a no-op callback and the same atomic
    /// teardown/cancellation boundary and cached-sample idempotence. Returns
    /// the final cumulative local network counters captured after all workers
    /// have joined and before cancellation begins, plus the final
    /// `cancel_status` for the best-effort teardown `/cancel`.
    pub fn shutdown(&mut self) -> ShutdownNetStats {
        self.shutdown_with(|_| {})
    }
}

impl Drop for StreamSession {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};

    #[test]
    fn new_session_is_idle() {
        assert_eq!(Session::new().phase(), Phase::Idle);
    }

    #[test]
    fn resolve_endpoint_ipv4_until_is_bounded_and_maps_errors() {
        let expired = Instant::now() - Duration::from_millis(1);
        let v4 = resolve_endpoint_ipv4_until("127.0.0.1", 47984, expired)
            .expect("direct IPv4 literal bypasses resolver deadline");
        assert_eq!(v4, "127.0.0.1:47984".parse::<SocketAddr>().unwrap());

        let err = resolve_endpoint_ipv4_until("::1", 47984, Instant::now())
            .expect_err("IPv6 literal has no IPv4 address");
        assert!(matches!(err, crate::Error::Protocol(msg) if msg == "::1 has no IPv4 address"));

        let err =
            resolve_endpoint_ipv4_until("definitely-does-not-resolve.invalid", 47984, expired)
                .expect_err("expired deadline must fail before starting a resolver call");
        match err {
            crate::Error::Protocol(msg) => {
                assert!(msg.starts_with("resolve definitely-does-not-resolve.invalid: "));
                assert!(msg.contains("timed out"));
            }
            other => panic!("expected Protocol error, got {other:?}"),
        }
    }

    /// One receive thread wired to loopback sockets standing in for the host.
    struct Rig {
        events: EventReceiver,
        sender: EventSender,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
        pool: Arc<Mutex<Vec<Vec<u8>>>>,
        counters: Arc<NetCounters>,
        /// Where the client's media socket listens.
        client_addr: SocketAddr,
        /// The "host video port": receives our pings, sends video.
        host_video: UdpSocket,
        /// The "host audio port".
        host_audio: UdpSocket,
        rcvbuf: usize,
    }

    impl Rig {
        fn new(ping_payload: &[u8]) -> Self {
            let lo = Ipv4Addr::LOCALHOST;
            let host_video = UdpSocket::bind((lo, 0)).unwrap();
            let host_audio = UdpSocket::bind((lo, 0)).unwrap();
            host_video
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let (sock, rcvbuf) = bind_media(0, VIDEO_RCVBUF).unwrap();
            let client_addr = SocketAddr::from((lo, sock.local_addr().unwrap().port()));
            let (tx, events) = event_channel();
            let sender = tx.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let pool = Arc::new(Mutex::new(Vec::new()));
            let counters = Arc::new(NetCounters::default());
            let ctx = RecvCtx {
                sock,
                ping_addr: host_video.local_addr().unwrap(),
                host_ip: IpAddr::V4(lo),
                audio_port: host_audio.local_addr().unwrap().port(),
                ping_payload: Arc::new(ping_payload.to_vec()),
                events: tx,
                pool: pool.clone(),
                counters: counters.clone(),
                stop: stop.clone(),
            };
            let thread = Some(std::thread::spawn(move || recv_loop(ctx)));
            Self {
                events,
                sender,
                stop,
                thread,
                pool,
                counters,
                client_addr,
                host_video,
                host_audio,
                rcvbuf,
            }
        }

        fn next(&self) -> SessionEvent {
            self.events
                .recv_timeout(Duration::from_secs(2))
                .expect("an event within 2 s")
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// The receive thread opens the return path by pinging its stream's host
    /// port with the session payload + a big-endian sequence, and keeps pinging.
    #[test]
    fn receive_thread_pings_the_host_with_the_session_payload() {
        let payload = *b"0123456789ABCDEF";
        let rig = Rig::new(&payload);
        let mut buf = [0u8; 64];
        let (n, from) = rig.host_video.recv_from(&mut buf).expect("first ping");
        assert_eq!(n, 20);
        assert_eq!(&buf[..16], &payload);
        assert_eq!(&buf[16..20], &0u32.to_be_bytes());
        assert_eq!(
            from.port(),
            rig.client_addr.port(),
            "pinged from the media socket"
        );
        let (n, _) = rig.host_video.recv_from(&mut buf).expect("second ping");
        assert_eq!(
            (n, &buf[16..20]),
            (20, &1u32.to_be_bytes()[..]),
            "sequence advances"
        );
    }

    /// Without a 16-byte session payload the legacy 4-byte ping is used.
    #[test]
    fn legacy_hosts_get_the_four_byte_ping() {
        let rig = Rig::new(b"");
        let mut buf = [0u8; 64];
        let (n, _) = rig.host_video.recv_from(&mut buf).expect("ping");
        assert_eq!(&buf[..n], b"PING");
    }

    /// Datagrams are routed by the host port they came FROM, not by the local
    /// socket they arrived on, and each is stamped with its arrival time.
    #[test]
    fn datagrams_are_classified_by_source_port_and_timestamped() {
        let rig = Rig::new(b"");
        let before = Instant::now();
        rig.host_video
            .send_to(b"video-bytes", rig.client_addr)
            .unwrap();
        match rig.next() {
            SessionEvent::Video { at, data } => {
                assert_eq!(data, b"video-bytes");
                assert!(at >= before && at <= Instant::now());
            }
            other => panic!("expected video, got {other:?}"),
        }
        // Audio arriving on the SAME local socket is still audio.
        rig.host_audio
            .send_to(b"audio-bytes", rig.client_addr)
            .unwrap();
        match rig.next() {
            SessionEvent::Audio { data, .. } => assert_eq!(data, b"audio-bytes"),
            other => panic!("expected audio, got {other:?}"),
        }
        assert_eq!(rig.counters.video_packets.load(Ordering::Relaxed), 1);
        assert_eq!(rig.counters.video_bytes.load(Ordering::Relaxed), 11);
        assert_eq!(rig.counters.audio_packets.load(Ordering::Relaxed), 1);
    }

    /// A datagram from any address other than the host never reaches the
    /// consumer. (Needs a second loopback address; skipped where the OS has
    /// only 127.0.0.1 configured.)
    #[test]
    fn datagrams_from_other_addresses_are_discarded() {
        let rig = Rig::new(b"");
        let Ok(stranger) = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)) else {
            // Skipped where the OS has only 127.0.0.1 configured.
            return;
        };
        stranger.send_to(b"injected", rig.client_addr).unwrap();
        rig.host_video.send_to(b"genuine", rig.client_addr).unwrap();
        match rig.next() {
            SessionEvent::Video { data, .. } => assert_eq!(data, b"genuine"),
            other => panic!("expected the genuine datagram, got {other:?}"),
        }
        assert_eq!(rig.counters.foreign_packets.load(Ordering::Relaxed), 1);
        assert!(rig.events.try_recv().is_err(), "nothing else was delivered");
    }

    /// A burst far larger than a default socket buffer survives intact while
    /// the consumer is not reading — the reason for the large receive buffer.
    #[test]
    fn a_keyframe_sized_burst_is_not_dropped_by_the_socket() {
        let rig = Rig::new(b"");
        assert!(
            rig.rcvbuf >= 1024 * 1024,
            "expected >= 1 MiB of receive buffer, the OS granted {} bytes",
            rig.rcvbuf
        );
        // 600 x 1392 bytes = 835 KB sent back to back, with nobody draining the
        // event channel in the meantime.
        let pkt = [0xA5u8; 1392];
        for _ in 0..600 {
            rig.host_video.send_to(&pkt, rig.client_addr).unwrap();
        }
        let mut got = 0;
        let deadline = Instant::now() + Duration::from_secs(3);
        while got < 600 && Instant::now() < deadline {
            if let Ok(SessionEvent::Video { data, .. }) =
                rig.events.recv_timeout(Duration::from_millis(200))
            {
                assert_eq!(data.len(), 1392);
                got += 1;
            }
        }
        assert_eq!(got, 600, "every datagram of the burst must arrive");
    }

    /// Returned buffers are reused, so steady-state receive does not allocate.
    ///
    /// Asserted on allocation count, not on *which* buffer comes back when: the
    /// pool is LIFO and the receive thread re-pools its held buffer on every
    /// `RECV_TICK` timeout, so the order buffers resurface in depends on
    /// scheduling. (The old form — "this exact buffer returns within three
    /// datagrams" — failed ~1 run in 150.) Pooled buffers are never freed, so
    /// distinct addresses are distinct live allocations: with recycling, a
    /// ping-pong stream needs at most one buffer in the receive thread, one in
    /// flight and one in the pool. Without it, every datagram allocates afresh
    /// (with recycling disabled this test sees ~10 distinct addresses in 20,
    /// fewer than 20 only because the allocator reuses freed blocks).
    #[test]
    fn recycled_buffers_are_reused() {
        const SENDS: usize = 20;
        let rig = Rig::new(b"");
        let mut seen = std::collections::HashSet::new();
        for _ in 0..SENDS {
            rig.host_video.send_to(b"next", rig.client_addr).unwrap();
            let SessionEvent::Video { data, .. } = rig.next() else {
                panic!("expected video")
            };
            seen.insert(data.as_ptr() as usize);
            recycle_into(&rig.pool, data);
        }
        assert!(
            seen.len() <= 3,
            "{SENDS} datagrams used {} distinct buffers: recycled buffers are not being reused",
            seen.len()
        );
    }

    /// The control thread reports a failed connect instead of hanging, and a
    /// `ControlHandle` whose thread is gone swallows sends without panicking.
    #[test]
    fn control_thread_reports_connect_failure() {
        // Nothing listens on this port: ENet's connect must time out.
        let dead = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = dead.local_addr().unwrap();
        let (cmd_tx, cmd_rx) = mpsc::channel::<ControlCmd>();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let rtt = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let (ev_tx, _ev_rx) = event_channel();
        let rtt2 = rtt.clone();
        let t = std::thread::spawn(move || control_loop(addr, 7, ready_tx, cmd_rx, rtt2, ev_tx));
        let outcome = ready_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("the control thread must report");
        assert!(outcome.is_err(), "connecting to a dead port must fail");
        t.join().unwrap();
        let handle = ControlHandle {
            tx: cmd_tx,
            rtt_us: rtt,
        };
        assert!(
            handle.tx.send(ControlCmd::Send(vec![1])).is_err(),
            "command admission is closed after the control thread exits"
        );
        handle.request_idr(); // thread is gone: must be a silent no-op
        handle.send_input(vec![1, 2, 3]);
        assert_eq!(handle.rtt(), Duration::ZERO);
    }

    #[test]
    fn full_queue_drops_newest_media_without_blocking_and_recycles_buffer() {
        let (tx, rx) = event_channel_with_capacity(1);
        let pool = Arc::new(Mutex::new(Vec::new()));
        let counters = Arc::new(NetCounters::default());
        let first = SessionEvent::Video {
            at: Instant::now(),
            data: b"first".to_vec(),
        };
        assert_eq!(
            try_send_media_event(&tx, first, &pool, &counters),
            MediaSendResult::Sent
        );

        // Run the full-queue enqueue on a worker and require it to report
        // while the receiver stays idle: waiting for capacity would hang.
        let (done_tx, done_rx) = mpsc::channel();
        let tx2 = tx.clone();
        let pool2 = pool.clone();
        let counters2 = counters.clone();
        let worker = std::thread::spawn(move || {
            let second = SessionEvent::Audio {
                at: Instant::now(),
                data: b"dropped".to_vec(),
            };
            let result = try_send_media_event(&tx2, second, &pool2, &counters2);
            let _ = done_tx.send(result);
        });
        match done_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(MediaSendResult::Dropped) => {}
            Ok(other) => panic!("expected Dropped while receiver idle, got {other:?}"),
            Err(_) => panic!("enqueue did not return while receiver was idle"),
        }
        worker.join().unwrap();
        assert_eq!(
            counters.dropped_media_packets.load(Ordering::Relaxed),
            1,
            "drop counter increments"
        );
        assert_eq!(pool.lock().unwrap().len(), 1, "dropped buffer is recycled");
        match rx.try_recv() {
            Ok(SessionEvent::Video { data, .. }) => assert_eq!(data, b"first"),
            other => panic!("expected queued video, got {other:?}"),
        }
        drop(rx);
        let third = SessionEvent::Video {
            at: Instant::now(),
            data: vec![1],
        };
        assert_eq!(
            try_send_media_event(&tx, third, &pool, &counters),
            MediaSendResult::Disconnected
        );
        assert_eq!(counters.dropped_media_packets.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn media_events_are_suppressed_and_recycled_while_terminal_pending() {
        let (tx, rx) = event_channel_with_capacity(1);
        let pool = Arc::new(Mutex::new(Vec::new()));
        let counters = NetCounters::default();
        send_control_event(&tx, "terminal".into());
        assert!(tx.terminal_pending());

        let event = SessionEvent::Video {
            at: Instant::now(),
            data: vec![1, 2, 3],
        };
        assert_eq!(
            try_send_media_event(&tx, event, &pool, &counters),
            MediaSendResult::Dropped
        );
        assert_eq!(
            pool.lock().unwrap().len(),
            1,
            "suppressed buffer is recycled"
        );
        assert_eq!(counters.dropped_media_packets.load(Ordering::Relaxed), 1);
        match rx.try_recv() {
            Ok(SessionEvent::Disconnected(reason)) => assert_eq!(reason, "terminal"),
            other => panic!("expected disconnect, got {other:?}"),
        }
        assert!(!tx.terminal_pending(), "delivery clears pending");
        assert!(
            rx.try_recv().is_err(),
            "suppressed media must not have been queued"
        );

        let event = SessionEvent::Audio {
            at: Instant::now(),
            data: vec![4],
        };
        assert_eq!(
            try_send_media_event(&tx, event, &pool, &counters),
            MediaSendResult::Sent
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(SessionEvent::Audio { data, .. }) if data == vec![4u8]
        ));
    }

    #[test]
    fn receive_thread_drops_media_while_terminal_pending_and_resumes_after() {
        let rig = Rig::new(b"");
        send_control_event(&rig.sender, "terminal".into());
        rig.host_video
            .send_to(b"suppressed", rig.client_addr)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while rig.counters.dropped_media_packets.load(Ordering::Relaxed) == 0
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            rig.counters.dropped_media_packets.load(Ordering::Relaxed),
            1
        );
        match rig.events.try_recv() {
            Ok(SessionEvent::Disconnected(why)) => assert_eq!(why, "terminal"),
            other => panic!("expected disconnect, got {other:?}"),
        }
        assert!(!rig.sender.terminal_pending());
        assert!(
            rig.events.try_recv().is_err(),
            "suppressed media must not reach the consumer"
        );

        rig.host_video.send_to(b"resumed", rig.client_addr).unwrap();
        match rig.next() {
            SessionEvent::Video { data, .. } => assert_eq!(data, b"resumed"),
            other => panic!("expected resumed video, got {other:?}"),
        }
    }

    #[test]
    fn full_media_queue_terminal_send_finishes_without_receiver_progress() {
        let (tx, rx) = event_channel_with_capacity(1);
        tx.try_send(SessionEvent::Video {
            at: Instant::now(),
            data: vec![1],
        })
        .expect("fill media queue");
        let tx2 = tx.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let sender = std::thread::spawn(move || {
            send_control_event(&tx2, "host closed".into());
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("terminal send must not wait for a media slot");
        sender.join().unwrap();
        assert!(tx.terminal_pending(), "terminal remains pending until read");

        match rx.try_recv() {
            Ok(SessionEvent::Disconnected(why)) => assert_eq!(why, "host closed"),
            other => panic!("expected disconnect, got {other:?}"),
        }
        assert!(!tx.terminal_pending(), "delivery clears pending");
        match rx.try_recv() {
            Ok(SessionEvent::Video { data, .. }) => assert_eq!(data, vec![1u8]),
            other => panic!("expected queued media, got {other:?}"),
        }
    }

    #[test]
    fn terminal_event_clears_pending_when_receiver_gone_or_stopped() {
        let (tx, rx) = event_channel_with_capacity(1);
        send_control_event(&tx, "pending".into());
        assert!(tx.terminal_pending());
        tx.clear_terminal_pending(); // flag cleared, but reason still occupies slot
        assert!(tx.terminal_pending());
        let pool = Arc::new(Mutex::new(Vec::new()));
        let counters = NetCounters::default();
        let media = SessionEvent::Video {
            at: Instant::now(),
            data: vec![1],
        };
        assert_eq!(
            try_send_media_event(&tx, media, &pool, &counters),
            MediaSendResult::Dropped,
            "unread terminal reason must continue suppressing media"
        );
        assert_eq!(counters.dropped_media_packets.load(Ordering::Relaxed), 1);
        match rx.try_recv() {
            Ok(SessionEvent::Disconnected(why)) => assert_eq!(why, "pending"),
            other => panic!("expected disconnect, got {other:?}"),
        }
        assert!(
            !tx.terminal_pending(),
            "consuming reason clears suppression"
        );

        let (tx, rx) = event_channel_with_capacity(1);
        send_control_event(&tx, "dropped receiver".into());
        assert!(tx.terminal_pending());
        drop(rx);
        assert!(
            !tx.terminal_pending(),
            "dropping the receiver clears pending suppression"
        );

        let (tx, rx) = event_channel_with_capacity(1);
        drop(rx);
        send_control_event(&tx, "receiver gone".into());
        assert!(
            !tx.terminal_pending(),
            "no receiver means no pending suppression"
        );
    }

    #[test]
    fn terminal_failure_closes_command_admission_while_event_queue_is_full() {
        let (cmd_tx, cmd_rx) = mpsc::channel::<ControlCmd>();
        let (ev_tx, ev_rx) = event_channel_with_capacity(1);
        ev_tx
            .try_send(SessionEvent::Video {
                at: Instant::now(),
                data: vec![1],
            })
            .expect("fill media queue");
        let tx2 = ev_tx.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let sender = std::thread::spawn(move || {
            close_control_with_event(cmd_rx, &tx2, "control channel failed".into());
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("terminal failure must not wait for a media slot");
        sender.join().unwrap();
        assert!(
            cmd_tx.send(ControlCmd::Send(vec![1])).is_err(),
            "command admission is closed"
        );
        assert!(ev_tx.terminal_pending());

        // Receiver was untouched until now; terminal is delivered first.
        match ev_rx.try_recv() {
            Ok(SessionEvent::Disconnected(why)) => assert_eq!(why, "control channel failed"),
            other => panic!("expected disconnect, got {other:?}"),
        }
        assert!(!ev_tx.terminal_pending());
        assert!(matches!(
            ev_rx.try_recv(),
            Ok(SessionEvent::Video { data, .. }) if data == vec![1u8]
        ));
    }

    #[test]
    fn blocked_recv_wakes_on_terminal_record_empty_and_full_media_queue() {
        // Empty media queue: a receiver blocked in recv() wakes on terminal.
        let (tx, rx) = event_channel_with_capacity(1);
        let (wait_tx, wait_rx) = mpsc::channel();
        rx.install_wait_hook(wait_tx);
        let (done_tx, done_rx) = mpsc::channel();
        let receiver = std::thread::spawn(move || {
            let _ = done_tx.send(rx.recv().map_err(|_| "recv error"));
        });
        wait_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("receiver reached condvar wait");
        send_control_event(&tx, "wake empty".into());
        match done_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(SessionEvent::Disconnected(why))) => assert_eq!(why, "wake empty"),
            Ok(other) => panic!("expected disconnect, got {other:?}"),
            Err(_) => panic!("blocked recv did not wake on terminal record"),
        }
        receiver.join().unwrap();

        // Full media queue: terminal still takes priority promptly.
        let (tx, rx) = event_channel_with_capacity(1);
        tx.try_send(SessionEvent::Video {
            at: Instant::now(),
            data: vec![1],
        })
        .expect("fill media queue");
        send_control_event(&tx, "wake full".into());
        match rx.recv() {
            Ok(SessionEvent::Disconnected(why)) => assert_eq!(why, "wake full"),
            other => panic!("expected disconnect, got {other:?}"),
        }
        assert!(matches!(rx.try_recv(), Ok(SessionEvent::Video { .. })));
    }

    #[test]
    fn blocked_recv_timeout_wakes_promptly_on_terminal_record() {
        let (tx, rx) = event_channel_with_capacity(1);
        let (wait_tx, wait_rx) = mpsc::channel();
        rx.install_wait_hook(wait_tx);
        let (done_tx, done_rx) = mpsc::channel();
        let receiver = std::thread::spawn(move || {
            let result = rx.recv_timeout(Duration::from_secs(5));
            let _ = done_tx.send(result);
        });
        wait_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("receiver reached condvar wait");
        send_control_event(&tx, "wake timeout".into());
        // If the 5 s recv_timeout slept instead of waking, this 2 s watchdog
        // would expire before the worker reports.
        match done_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(SessionEvent::Disconnected(why))) => assert_eq!(why, "wake timeout"),
            Ok(_) => panic!("expected disconnect from recv_timeout"),
            Err(_) => panic!("blocked recv_timeout did not wake on terminal record"),
        }
        receiver.join().unwrap();
    }

    #[test]
    fn terminal_reason_survives_sender_drop_with_full_media_queue() {
        let (tx, rx) = event_channel_with_capacity(1);
        tx.try_send(SessionEvent::Video {
            at: Instant::now(),
            data: vec![1],
        })
        .expect("fill media queue");
        send_control_event(&tx, "final reason".into());
        drop(tx);

        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(SessionEvent::Disconnected(why)) => assert_eq!(why, "final reason"),
            other => panic!("expected disconnect, got {other:?}"),
        }
        assert!(matches!(rx.try_recv(), Ok(SessionEvent::Video { .. })));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn sender_drop_wakes_blocked_receiver_as_disconnected() {
        let (tx, rx) = event_channel_with_capacity(1);
        let (wait_tx, wait_rx) = mpsc::channel();
        rx.install_wait_hook(wait_tx);
        let (done_tx, done_rx) = mpsc::channel();
        let receiver = std::thread::spawn(move || {
            let _ = done_tx.send(rx.recv().is_err());
        });
        wait_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("receiver reached condvar wait");
        drop(tx);
        match done_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(true) => {}
            Ok(false) => panic!("expected disconnected error, got an event"),
            Err(_) => panic!("blocked recv did not wake on sender drop"),
        }
        receiver.join().unwrap();

        let (tx, rx) = event_channel_with_capacity(1);
        let (wait_tx, wait_rx) = mpsc::channel();
        rx.install_wait_hook(wait_tx);
        let (done_tx, done_rx) = mpsc::channel();
        let receiver = std::thread::spawn(move || {
            let _ = done_tx.send(matches!(
                rx.recv_timeout(Duration::from_secs(5)),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ));
        });
        wait_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("receiver reached condvar wait");
        drop(tx);
        match done_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(true) => {}
            Ok(false) => panic!("expected disconnected error, got an event"),
            Err(_) => panic!("blocked recv_timeout did not wake on sender drop"),
        }
        receiver.join().unwrap();
    }

    #[test]
    fn event_channel_claim_is_permanent_once_committed() {
        let (tx, _rx) = event_channel_with_capacity(1);
        let claim = SessionClaim::acquire(tx.shared.clone()).expect("first claim");
        assert!(
            SessionClaim::acquire(tx.shared.clone()).is_err(),
            "second session on the same channel must be rejected"
        );
        drop(claim);
        assert!(
            SessionClaim::acquire(tx.shared.clone()).is_ok(),
            "uncommitted early-start claim release allows retry"
        );

        let mut committed = SessionClaim::acquire(tx.shared.clone()).expect("retry claim");
        committed.commit();
        assert!(
            SessionClaim::acquire(tx.shared.clone()).is_err(),
            "committed claim rejects a concurrent session"
        );
        drop(committed);
        assert!(
            SessionClaim::acquire(tx.shared.clone()).is_err(),
            "committed claim remains permanently rejected after session drop"
        );
    }

    #[test]
    fn receiver_drop_with_queued_media_disconnects_sender() {
        let (tx, rx) = event_channel_with_capacity(2);
        tx.try_send(SessionEvent::Video {
            at: Instant::now(),
            data: vec![1, 2, 3],
        })
        .expect("queue media");
        tx.try_send(SessionEvent::Audio {
            at: Instant::now(),
            data: vec![4, 5],
        })
        .expect("queue media");
        drop(rx);
        assert!(matches!(
            tx.try_send(SessionEvent::Video {
                at: Instant::now(),
                data: vec![6],
            }),
            Err(mpsc::TrySendError::Disconnected(_))
        ));
    }

    #[test]
    fn net_stats_handle_snapshots_live_counters() {
        let counters = Arc::new(NetCounters::default());
        counters.video_packets.store(4, Ordering::Relaxed);
        counters.dropped_media_packets.store(3, Ordering::Relaxed);
        let handle = NetStatsHandle {
            counters,
            video_rcvbuf: 111,
            audio_rcvbuf: 222,
        };
        let snap = handle.snapshot();
        assert_eq!(snap.video_packets, 4);
        assert_eq!(snap.dropped_media_packets, 3);
        assert_eq!(snap.video_rcvbuf, 111);
        assert_eq!(snap.audio_rcvbuf, 222);
    }

    #[test]
    fn public_terminal_send_reports_recorded_closed_and_occupied() {
        let (tx, rx) = event_channel_with_capacity(1);
        assert!(
            tx.try_send(SessionEvent::Disconnected("first".into()))
                .is_ok(),
            "recording into an empty slot succeeds"
        );
        assert!(tx.terminal_pending());
        assert!(matches!(
            tx.try_send(SessionEvent::Disconnected("second".into())),
            Err(mpsc::TrySendError::Full(SessionEvent::Disconnected(reason)))
                if reason == "second"
        ));
        match rx.try_recv() {
            Ok(SessionEvent::Disconnected(reason)) => assert_eq!(reason, "first"),
            other => panic!("expected first disconnect, got {other:?}"),
        }
        assert!(!tx.terminal_pending(), "delivery clears pending");

        drop(rx);
        assert!(matches!(
            tx.try_send(SessionEvent::Disconnected("after close".into())),
            Err(mpsc::TrySendError::Disconnected(SessionEvent::Disconnected(reason)))
                if reason == "after close"
        ));
    }

    #[test]
    fn control_terminal_send_preserves_first_reason() {
        let (tx, rx) = event_channel_with_capacity(1);
        send_control_event(&tx, "first".into());
        send_control_event(&tx, "second".into());
        match rx.try_recv() {
            Ok(SessionEvent::Disconnected(reason)) => assert_eq!(reason, "first"),
            other => panic!("expected first disconnect, got {other:?}"),
        }
    }

    #[test]
    fn failed_start_discard_clears_media_and_terminal_before_retry() {
        let (tx, rx) = event_channel_with_capacity(2);
        let claim = SessionClaim::acquire(tx.shared.clone()).expect("startup claim");
        tx.try_send(SessionEvent::Video {
            at: Instant::now(),
            data: vec![1, 2, 3],
        })
        .expect("queue failed-start media");
        send_control_event(&tx, "stale terminal".into());
        assert!(tx.terminal_pending());

        tx.discard_pending_events();
        assert!(!tx.terminal_pending());
        assert!(
            rx.try_recv().is_err(),
            "failed-start media and terminal must be discarded"
        );
        drop(claim); // uncommitted failure releases the claim

        let retry = SessionClaim::acquire(tx.shared.clone()).expect("retry claim");
        send_control_event(&tx, "fresh terminal".into());
        match rx.try_recv() {
            Ok(SessionEvent::Disconnected(why)) => assert_eq!(why, "fresh terminal"),
            other => panic!("expected fresh disconnect, got {other:?}"),
        }
        drop(retry);
    }

    fn lease_key(_uniqueid: &str, host: &str, port: u16) -> StartupLeaseKey {
        StartupLeaseKey::new(host, port)
    }

    #[test]
    fn startup_lease_serializes_same_host_and_port_across_uniqueids() {
        let key = lease_key("first-client", "192.0.2.10", 47984);
        let other_identity_key = lease_key("second-client", "192.0.2.10", 47984);
        assert_eq!(key, other_identity_key);
        let first = StartupLeaseGuard::acquire(key).expect("first startup lease");
        let (started_tx, started_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let mut started_tx = Some(started_tx);
            let second = StartupLeaseGuard::acquire_with(other_identity_key, || {
                if let Some(tx) = started_tx.take() {
                    let _ = tx.send(());
                }
            })
            .expect("second startup lease after release");
            let _ = ready_tx.send(());
            drop(second);
        });
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("waiter reached occupied-key branch before condvar wait");
        assert!(
            ready_rx.try_recv().is_err(),
            "second lease must wait while first is held"
        );
        drop(first);
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second lease acquired after first released");
        waiter.join().unwrap();
    }

    #[test]
    fn cancelled_startup_lease_waiter_exits_without_disturbing_holder() {
        let key = lease_key("cancelled-wait-id", "192.0.2.30", 47984);
        let first = StartupLeaseGuard::acquire(key.clone()).expect("holder lease");
        let cancelled = Arc::new(AtomicBool::new(false));
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let mut waiting_tx = Some(waiting_tx);
        let cancel_waiter = cancelled.clone();
        let waiter_key = key.clone();
        let waiter = std::thread::spawn(move || {
            let started = Instant::now();
            let result = StartupLeaseGuard::acquire_with_cancel(
                waiter_key,
                Duration::from_secs(60),
                || {
                    if let Some(tx) = waiting_tx.take() {
                        let _ = tx.send(());
                    }
                },
                || cancel_waiter.load(Ordering::Acquire),
            );
            (result.err(), started.elapsed())
        });
        waiting_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("waiter must queue behind holder lease");
        cancelled.store(true, Ordering::Release);
        let (err, elapsed) = waiter.join().unwrap();
        let err = err.expect("cancelled startup waiter must return an error");
        assert!(is_startup_lease_cancelled(&err));
        assert!(err.to_string().contains("cancelled"));
        assert!(!is_startup_lease_cancelled(
            &crate::Error::ResolverContention("slot wait exhausted".into())
        ));
        assert!(
            elapsed < Duration::from_secs(1),
            "cancellation must wake the queued waiter promptly, took {elapsed:?}"
        );
        assert!(
            StartupLeaseGuard::acquire_with_timeout(key.clone(), Duration::from_millis(20), || {})
                .is_err(),
            "cancelled waiter must leave holder lease untouched"
        );
        drop(first);
        let after = StartupLeaseGuard::acquire_with_timeout(key, Duration::from_millis(200), || {})
            .expect("lease is free after holder drops");
        drop(after);
    }

    #[test]
    fn waited_startup_lease_acquisition_after_deadline_is_rejected() {
        let now = Instant::now();
        let expired = Some(now - Duration::from_millis(1));
        assert!(
            startup_lease_waited_past_deadline(true, expired, now),
            "waiter exiting loop past deadline must not acquire"
        );
        assert!(
            !startup_lease_waited_past_deadline(false, expired, now),
            "uncontended acquisition skips the post-wait deadline check"
        );
        assert!(!startup_lease_waited_past_deadline(
            true,
            Some(now + Duration::from_secs(1)),
            now
        ));
        assert!(!startup_lease_waited_past_deadline(true, None, now));
    }

    #[test]
    fn startup_lease_allows_different_hosts_or_ports() {
        let first = StartupLeaseGuard::acquire(lease_key("same-id", "alpha.example", 47984))
            .expect("first startup lease");
        let (ready_tx, ready_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let other_host =
                StartupLeaseGuard::acquire(lease_key("same-id", "beta.example", 47984))
                    .expect("unrelated host lease");
            drop(other_host);
            let other_port =
                StartupLeaseGuard::acquire(lease_key("same-id", "alpha.example", 48000))
                    .expect("unrelated port lease");
            let _ = ready_tx.send(());
            drop(other_port);
        });
        let acquired = ready_rx.recv_timeout(Duration::from_secs(2)).is_ok();
        drop(first);
        waiter.join().unwrap();
        assert!(acquired, "a different host or HTTPS port must not block");
    }

    #[test]
    fn startup_lease_normalizes_equivalent_cancel_targets() {
        assert_eq!(
            normalize_cancel_host("Example.COM."),
            normalize_cancel_host("example.com")
        );
        assert_eq!(
            normalize_cancel_host("0:0:0:0:0:0:0:1"),
            normalize_cancel_host("::1")
        );
        let first = StartupLeaseGuard::acquire(lease_key("norm-id", "Example.COM.", 47984))
            .expect("first startup lease");
        let (blocked_tx, blocked_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let mut blocked_tx = Some(blocked_tx);
            let second =
                StartupLeaseGuard::acquire_with(lease_key("norm-id", "example.com", 47984), || {
                    if let Some(tx) = blocked_tx.take() {
                        let _ = tx.send(());
                    }
                })
                .expect("normalized startup lease after release");
            let _ = ready_tx.send(());
            drop(second);
        });
        blocked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("equivalent normalized target must hit the occupied key");
        assert!(
            ready_rx.try_recv().is_err(),
            "second lease on the normalized target must wait"
        );
        drop(first);
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("normalized target acquired after release");
        waiter.join().unwrap();
    }

    #[test]
    fn startup_lease_waiter_times_out_without_touching_owner() {
        let key = lease_key("timeout-id", "192.0.2.20", 47984);
        let first = StartupLeaseGuard::acquire(key.clone()).expect("first startup lease");
        let started = std::time::Instant::now();
        let err =
            StartupLeaseGuard::acquire_with_timeout(key.clone(), Duration::from_millis(25), || {})
                .err()
                .expect("second startup lease must time out while first is held");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            err.to_string().contains("startup lease"),
            "unexpected error: {err}"
        );
        // Timing out must not release the owner's lease; dropping it does.
        let still_held =
            StartupLeaseGuard::acquire_with_timeout(key.clone(), Duration::from_millis(20), || {})
                .err();
        assert!(still_held.is_some(), "owner lease must still be held");
        drop(first);
        let reacquired =
            StartupLeaseGuard::acquire_with_timeout(key, Duration::from_millis(200), || {})
                .expect("lease free after owner drop");
        drop(reacquired);
    }

    #[test]
    fn queued_second_start_skips_stale_cancel_for_incumbent_live_session() {
        let key = lease_key("queued-stale-cancel-owner-id", "127.0.0.101", 0);
        let first_lease = StartupLeaseGuard::acquire(key.clone()).expect("first startup lease");
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let waiter_key = key.clone();
        let waiter = std::thread::spawn(move || {
            // Capture before waiting, like StreamSession::start.
            let owner_before_wait = SessionOwner::current_generation(&waiter_key);
            let mut waiting_tx = Some(waiting_tx);
            let lease = StartupLeaseGuard::acquire_with(waiter_key.clone(), || {
                if let Some(tx) = waiting_tx.take() {
                    let _ = tx.send(());
                }
            })
            .expect("queued second start lease");
            let identity =
                crate::pairing::ClientIdentity::generate("starfire-stale-cancel-test").unwrap();
            let https = crate::https::HttpsClient::new(&identity.cert_pem, &identity.key_pem, None)
                .unwrap();
            // Port 0 would fail immediately if the stale cancel were attempted.
            let client = crate::launch::PairedClient::new(
                https,
                &waiter_key.host,
                waiter_key.https_port,
                "queued-stale-cancel-client",
            );
            let stale_ok = if startup_may_clear_stale_session(&waiter_key, owner_before_wait) {
                clear_stale_session(&client).is_ok()
            } else {
                true
            };
            let _ = result_tx.send((owner_before_wait, stale_ok));
            drop(lease);
        });
        waiting_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second start must wait behind first startup lease");
        // First start registers its live session owner before releasing lease.
        let incumbent = SessionOwner::register(key.clone());
        drop(first_lease);
        let (owner_before_wait, stale_ok) = result_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("queued second start finishes after first releases lease");
        waiter.join().unwrap();
        assert!(owner_before_wait.is_none());
        assert!(
            stale_ok,
            "queued second start must skip stale cancel for the incumbent live owner"
        );
        assert_eq!(
            SessionOwner::current_generation(&key),
            Some(incumbent.generation),
            "incumbent live owner must remain current"
        );
        drop(incumbent);
        assert!(SessionOwner::current_generation(&key).is_none());
    }

    #[test]
    fn startup_cancel_gates_unconfirmed_but_allows_confirmed_launch_rollback() {
        let key = lease_key("startup-cancel-incumbent-owner-id", "127.0.0.102", 0);
        let identity =
            crate::pairing::ClientIdentity::generate("starfire-startup-cancel-test").unwrap();
        let https =
            crate::https::HttpsClient::new(&identity.cert_pem, &identity.key_pem, None).unwrap();
        let client = crate::launch::PairedClient::new(
            https,
            &key.host,
            key.https_port,
            "startup-cancel-client",
        );
        let incumbent = SessionOwner::register(key.clone());
        let guard = StartupCancel::new(&client, &key, None);
        assert!(
            !guard.should_cancel(),
            "unconfirmed failed-start rollback must skip when an incumbent owner is live"
        );
        drop(guard);
        assert!(
            incumbent.is_current(),
            "dropping a gated rollback guard must not disturb the incumbent owner"
        );

        let mut confirmed_incumbent = StartupCancel::new(&client, &key, None);
        confirmed_incumbent.confirm_launch();
        assert!(
            confirmed_incumbent.should_cancel(),
            "confirmed launch rollback must run even with a local incumbent owner"
        );
        confirmed_incumbent.disarm();
        drop(confirmed_incumbent);
        assert!(
            incumbent.is_current(),
            "disarmed confirmed rollback must not disturb the incumbent owner"
        );
        drop(incumbent);

        let guard_owner_changed = StartupCancel::new(&client, &key, Some(1));
        assert!(
            !guard_owner_changed.should_cancel(),
            "unconfirmed rollback must skip when an owner existed before or during the wait"
        );
        drop(guard_owner_changed);

        let mut confirmed_owner_changed = StartupCancel::new(&client, &key, Some(1));
        confirmed_owner_changed.confirm_launch();
        assert!(
            confirmed_owner_changed.should_cancel(),
            "confirmed launch rollback is not gated by the incumbent policy"
        );
        confirmed_owner_changed.disarm();
        drop(confirmed_owner_changed);

        let mut fresh = StartupCancel::new(&client, &key, None);
        assert!(
            fresh.should_cancel(),
            "a fresh start with no incumbent keeps cleanup rollback"
        );
        fresh.disarm();
        assert!(!fresh.should_cancel());
    }

    #[test]
    fn unconfirmed_rollback_skipped_error_is_marked_for_reconciliation() {
        let base = crate::Error::Protocol("launch: timed out".into());
        let stale_failed = Err(crate::Error::Protocol("stale cancel failed".into()));
        let with_stale = with_stale_cancel_context(base, &stale_failed);
        let marked = with_unconfirmed_rollback_skipped_context(with_stale);
        assert!(is_unconfirmed_launch_rollback_skipped(&marked));
        let text = marked.to_string();
        assert!(text.contains("timed out"));
        assert!(text.contains("stale cancel failed"));
        assert!(text.contains(UNCONFIRMED_LAUNCH_ROLLBACK_SKIPPED_MARKER));
        assert!(text.contains("/serverinfo") && text.contains("/resume"));

        let refusal = crate::Error::Protocol("launch failed: status 400".into());
        assert!(!is_unconfirmed_launch_rollback_skipped(&refusal));
        assert!(!is_startup_rollback_failed(&refusal));
        assert!(!is_stale_cleanup_skipped_after_abandoned(&refusal));
    }

    #[test]
    fn startup_attachment_contention_skips_rollback_and_marks_error() {
        let key = lease_key("startup-attachment-contention-id", "127.0.0.107", 0);
        let identity =
            crate::pairing::ClientIdentity::generate("starfire-attachment-contention").unwrap();
        let https =
            crate::https::HttpsClient::new(&identity.cert_pem, &identity.key_pem, None).unwrap();
        let client = crate::launch::PairedClient::new(
            https,
            &key.host,
            key.https_port,
            "attachment-contention-client",
        );
        let incumbent = SessionOwner::register(key.clone());
        assert!(incumbent.is_current());
        let contention = crate::Error::ResolverContention(
            "example.invalid:48010: slot wait exhausted the deadline".into(),
        );
        let mut guard = StartupCancel::new(&client, &key, None);
        guard.confirm_launch();
        assert!(guard.should_cancel());
        let marked = finish_attachment_failure(&mut guard, contention);
        assert!(is_startup_attachment_rollback_skipped(&marked));
        assert!(
            !guard.should_cancel(),
            "contention skip must disarm rollback so Drop cannot cancel the healthy launch"
        );
        assert!(
            !incumbent.is_current(),
            "contention skip must supersede incumbent owner so old teardown cannot cancel kept session"
        );
        assert!(SessionOwner::current_generation(&key).is_none());
        drop(incumbent);
        let text = marked.to_string();
        assert!(text.contains(STARTUP_ATTACHMENT_CONTENTION_ROLLBACK_SKIPPED_MARKER));
        assert!(text.contains("/serverinfo") && text.contains("/resume"));

        let mut normal_guard = StartupCancel::new(&client, &key, None);
        normal_guard.confirm_launch();
        let normal = finish_attachment_failure(
            &mut normal_guard,
            crate::Error::Protocol("rtsp handshake failed".into()),
        );
        assert!(!is_startup_attachment_rollback_skipped(&normal));
        assert!(is_startup_rollback_failed(&normal));
    }

    #[test]
    fn unconfirmed_skip_disarms_so_late_owner_removal_cannot_send_cancel() {
        let key = lease_key("unconfirmed-skip-owner-race-id", "127.0.0.105", 0);
        let identity =
            crate::pairing::ClientIdentity::generate("starfire-unconfirmed-skip-race").unwrap();
        let https =
            crate::https::HttpsClient::new(&identity.cert_pem, &identity.key_pem, None).unwrap();
        let client = crate::launch::PairedClient::new(
            https,
            &key.host,
            key.https_port,
            "unconfirmed-skip-race-client",
        );
        // This start saw no owner when it began waiting, but an earlier start
        // registers an owner before this start checks after lease acquisition.
        let owner_before_wait = SessionOwner::current_generation(&key);
        assert!(owner_before_wait.is_none());
        let incumbent = SessionOwner::register(key.clone());
        let owner_before_wait =
            owner_before_wait.or_else(|| SessionOwner::current_generation(&key));
        assert!(owner_before_wait.is_some());
        let mut guard = StartupCancel::new(&client, &key, owner_before_wait);
        let base = crate::Error::Protocol("launch: timed out".into());
        let marked = finish_unconfirmed_launch_failure(&mut guard, base);
        assert!(is_unconfirmed_launch_rollback_skipped(&marked));
        assert!(
            !incumbent.is_current(),
            "unconfirmed skip must supersede incumbent owner so old teardown cannot cancel a possible replacement"
        );
        assert!(SessionOwner::current_generation(&key).is_none());
        assert!(
            !guard.should_cancel(),
            "skip path must disarm the guard so Drop cannot re-check later"
        );
        drop(incumbent);
        assert!(SessionOwner::current_generation(&key).is_none());
        assert!(guard.rollback_now().is_none());
        drop(guard);
    }

    #[test]
    fn abandoned_incumbent_stale_cleanup_skip_is_marked() {
        let key = lease_key("abandoned-incumbent-owner-id", "127.0.0.104", 0);
        let incumbent = SessionOwner::register(key.clone());
        let owner_before_wait = SessionOwner::current_generation(&key);
        assert!(owner_before_wait.is_some());
        assert!(
            !stale_cleanup_skipped_after_abandoned(&key, owner_before_wait),
            "a live incumbent is not the abandoned-disappearance case"
        );
        drop(incumbent);
        assert!(SessionOwner::current_generation(&key).is_none());
        assert!(
            !startup_may_clear_stale_session(&key, owner_before_wait),
            "protect against blind stale cancel even after incumbent disappears"
        );
        assert!(stale_cleanup_skipped_after_abandoned(
            &key,
            owner_before_wait
        ));
        let base = crate::Error::Protocol("launch failed: status 400".into());
        let marked = with_stale_cleanup_skipped_after_abandoned_context(base);
        assert!(is_stale_cleanup_skipped_after_abandoned(&marked));
        let text = marked.to_string();
        assert!(text.contains("launch failed: status 400"));
        assert!(text.contains(STALE_CLEANUP_SKIPPED_AFTER_ABANDONED_MARKER));
        assert!(text.contains("/serverinfo") && text.contains("/resume"));
        assert!(!is_stale_cleanup_skipped_after_abandoned(
            &crate::Error::Protocol("launch rejected".into())
        ));
        assert!(!stale_cleanup_skipped_after_abandoned(&key, None));
    }

    #[test]
    fn stale_cleanup_skip_is_reevaluated_when_incumbent_abandons_during_launch() {
        let key = lease_key("launch-abandoned-incumbent-id", "127.0.0.106", 0);
        let incumbent = SessionOwner::register(key.clone());
        let owner_before_wait = SessionOwner::current_generation(&key);
        assert!(owner_before_wait.is_some());
        let stale_cleanup_skipped = !startup_may_clear_stale_session(&key, owner_before_wait);
        assert!(stale_cleanup_skipped);
        let abandoned_at_acquire = stale_cleanup_skipped_after_abandoned(&key, owner_before_wait);
        assert!(!abandoned_at_acquire);
        assert!(
            !stale_cleanup_abandoned_on_failure(&key, stale_cleanup_skipped, abandoned_at_acquire),
            "live incumbent must not set the abandoned marker"
        );
        drop(incumbent);
        assert!(SessionOwner::current_generation(&key).is_none());
        assert!(
            stale_cleanup_abandoned_on_failure(&key, stale_cleanup_skipped, abandoned_at_acquire),
            "incumbent disappearing during launch must set the abandoned marker"
        );
        let rejected = with_stale_cleanup_skipped_after_abandoned_context(crate::Error::Protocol(
            "launch failed: status 400".into(),
        ));
        assert!(is_stale_cleanup_skipped_after_abandoned(&rejected));
    }

    #[test]
    fn startup_rollback_failure_is_surfaced_in_error() {
        let key = lease_key("startup-rollback-failed-id", "127.0.0.103", 0);
        let identity =
            crate::pairing::ClientIdentity::generate("starfire-startup-rollback-test").unwrap();
        let https =
            crate::https::HttpsClient::new(&identity.cert_pem, &identity.key_pem, None).unwrap();
        let client = crate::launch::PairedClient::new(
            https,
            &key.host,
            key.https_port,
            "startup-rollback-client",
        );
        let mut guard = StartupCancel::new(&client, &key, None);
        guard.confirm_launch();
        let base = crate::Error::Protocol("rtsp handshake failed".into());
        let marked = finish_startup_rollback(&mut guard, base);
        assert!(is_startup_rollback_failed(&marked));
        let text = marked.to_string();
        assert!(text.contains("rtsp handshake failed"));
        assert!(text.contains(STARTUP_ROLLBACK_FAILED_MARKER));
        assert!(text.contains("/serverinfo") && text.contains("/resume"));
        assert!(
            !guard.should_cancel(),
            "explicit rollback failure must not leave Drop armed for a duplicate attempt"
        );
    }

    #[test]
    fn dispatched_startup_rollback_retires_prior_owner_generation() {
        let key = lease_key("startup-rollback-retires-owner-id", "127.0.0.119", 0);
        let identity =
            crate::pairing::ClientIdentity::generate("starfire-rollback-retire-owner").unwrap();
        let https =
            crate::https::HttpsClient::new(&identity.cert_pem, &identity.key_pem, None).unwrap();
        let client = crate::launch::PairedClient::new(
            https,
            &key.host,
            key.https_port,
            "rollback-retire-client",
        );
        // An older local generation is still registered when a fresh launch is
        // confirmed and then fails before attachment. A confirmed rollback is
        // not incumbent-gated, so it dispatches a host-wide /cancel even though
        // the old generation is still current.
        let incumbent = SessionOwner::register(key.clone());
        assert!(incumbent.is_current());
        let mut guard = StartupCancel::new(&client, &key, None);
        guard.confirm_launch();
        assert!(guard.should_cancel());
        // Port 0 makes the cancel attempt fail before writing, but it still
        // represents a dispatched (possibly sent) host-wide rollback.
        let base = crate::Error::Protocol("rtsp handshake failed".into());
        let _ = finish_startup_rollback(&mut guard, base);
        assert!(
            !incumbent.is_current(),
            "a dispatched startup rollback must retire the prior local owner generation"
        );
        assert!(
            SessionOwner::current_generation(&key).is_none(),
            "the retired generation must leave no current owner for the target"
        );
        drop(incumbent);
        assert!(SessionOwner::current_generation(&key).is_none());
    }

    #[test]
    fn supersede_marks_reconciliation_required_until_register() {
        let key = lease_key("supersede-reconciliation-id", "127.0.0.121", 0);
        assert!(startup_may_clear_stale_session(&key, None));
        assert!(SessionOwner::current_generation(&key).is_none());

        let incumbent = SessionOwner::register(key.clone());
        assert_eq!(
            SessionOwner::supersede(&key),
            Some(incumbent.generation),
            "supersede must return the removed active generation"
        );
        assert!(
            SessionOwner::current_generation(&key).is_none(),
            "reconciliation-required must not expose an active generation"
        );
        assert!(
            !startup_may_clear_stale_session(&key, None),
            "reconciliation-required must block stale cleanup even with no observed owner"
        );

        let owner = SessionOwner::register(key.clone());
        assert_eq!(
            SessionOwner::current_generation(&key),
            Some(owner.generation)
        );
        assert!(
            matches!(SessionOwner::owner_state(&key), Some(OwnerState::Active(generation)) if generation == owner.generation),
            "registering a fresh live owner clears reconciliation-required"
        );
        drop(owner);
        assert!(SessionOwner::current_generation(&key).is_none());
        assert!(
            startup_may_clear_stale_session(&key, None),
            "normal owner drop leaves no reconciliation marker"
        );
        assert!(
            SessionOwner::supersede(&key).is_none(),
            "supersede with no active owner returns None but still marks reconciliation"
        );
        assert!(
            SessionOwner::current_generation(&key).is_none(),
            "reconciliation-required is not an active generation"
        );
        assert!(!startup_may_clear_stale_session(&key, None));
    }

    #[test]
    fn dropping_superseded_owner_does_not_clear_reconciliation_required() {
        let key = lease_key("supersede-drop-owner-id", "127.0.0.122", 0);
        let incumbent = SessionOwner::register(key.clone());
        let _ = SessionOwner::supersede(&key);
        assert!(
            !startup_may_clear_stale_session(&key, None),
            "supersede must mark reconciliation-required"
        );
        drop(incumbent);
        assert!(
            SessionOwner::current_generation(&key).is_none(),
            "dropping the superseded owner must leave no active generation"
        );
        assert!(
            !startup_may_clear_stale_session(&key, None),
            "dropping the superseded old owner must not clear reconciliation-required"
        );
        assert_eq!(
            SessionOwner::supersede(&key),
            None,
            "a repeated supersede finds no active owner to return"
        );
        assert!(!startup_may_clear_stale_session(&key, None));
    }

    #[test]
    fn third_start_skips_stale_cleanup_after_supersede_and_marks_failure() {
        let key = lease_key("supersede-third-start-id", "127.0.0.123", 0);
        // Start A supersedes the incumbent owner state (for example a
        // dispatched rollback or an incumbent-gated skip).
        let incumbent = SessionOwner::register(key.clone());
        let _ = SessionOwner::supersede(&key);
        drop(incumbent);
        // Start B arrives with no owner before its wait and no active current
        // generation, yet must still skip stale cleanup.
        let owner_before_wait = SessionOwner::current_generation(&key);
        assert!(owner_before_wait.is_none());
        let stale_cleanup_abandoned =
            stale_cleanup_skipped_after_abandoned(&key, owner_before_wait);
        assert!(!stale_cleanup_abandoned);
        let stale_cleanup_skipped = !startup_may_clear_stale_session(&key, owner_before_wait);
        assert!(
            stale_cleanup_skipped,
            "reconciliation-required must make the third start skip stale cleanup"
        );
        assert!(
            stale_cleanup_abandoned_on_failure(
                &key,
                stale_cleanup_skipped,
                stale_cleanup_abandoned,
            ),
            "a launch failure after a reconciliation-required skip must carry the reconciliation marker"
        );
        let marked = with_stale_cleanup_skipped_after_abandoned_context(crate::Error::Protocol(
            "launch failed: status 400".into(),
        ));
        assert!(is_stale_cleanup_skipped_after_abandoned(&marked));
        let text = marked.to_string();
        assert!(text.contains(STALE_CLEANUP_SKIPPED_AFTER_ABANDONED_MARKER));
        assert!(text.contains("/serverinfo") && text.contains("/resume"));
    }

    #[test]
    fn gated_or_disarmed_startup_rollback_leaves_incumbent_owner_current() {
        let key = lease_key("startup-rollback-keeps-owner-id", "127.0.0.120", 0);
        let identity =
            crate::pairing::ClientIdentity::generate("starfire-rollback-keep-owner").unwrap();
        let https =
            crate::https::HttpsClient::new(&identity.cert_pem, &identity.key_pem, None).unwrap();
        let client = crate::launch::PairedClient::new(
            https,
            &key.host,
            key.https_port,
            "rollback-keep-client",
        );
        // Unconfirmed launch with an incumbent owner: rollback is gated, so it
        // must not dispatch and must leave the incumbent current.
        let incumbent = SessionOwner::register(key.clone());
        let mut gated = StartupCancel::new(&client, &key, Some(incumbent.generation));
        assert!(!gated.should_cancel());
        assert!(gated.rollback_now().is_none());
        assert!(
            incumbent.is_current(),
            "a gated rollback that does not dispatch must leave the incumbent current"
        );
        // A definitively rejected launch disarms the guard; no rollback is
        // dispatched and the incumbent stays current.
        let mut rejected = StartupCancel::new(&client, &key, Some(incumbent.generation));
        rejected.disarm();
        assert!(rejected.rollback_now().is_none());
        assert!(
            incumbent.is_current(),
            "a rejected launch must not retire an incumbent from another generation"
        );
        assert!(SessionOwner::current_generation(&key).is_some());
        drop(incumbent);
        assert!(SessionOwner::current_generation(&key).is_none());
    }

    #[test]
    fn startup_lease_waiter_outlasts_bounded_holder_path() {
        // One attempt's worst-case lease hold: two paired-client request
        // deadlines (stale /cancel + /launch), shared RTSP handshake, shared
        // endpoint resolution, ENet control connect window + one in-flight
        // attempt, and armed startup cleanup /cancel after a post-launch error.
        let holder_bound = Duration::from_secs(
            2 * crate::launch::PAIRED_REQUEST_TIMEOUT.as_secs()
                + CONTROL_CONNECT_RETRY_WINDOW.as_secs()
                + CONTROL_CONNECT_ATTEMPT_TIMEOUT.as_secs()
                + STARTUP_RTSP_TIMEOUT.as_secs()
                + STARTUP_RESOLVE_TIMEOUT.as_secs()
                + CANCEL_TIMEOUT.as_secs(),
        );
        assert_eq!(
            holder_bound,
            Duration::from_secs(59),
            "documented startup lease hold bound drifted; update comments and protocol docs"
        );
        assert!(
            STARTUP_LEASE_WAIT_TIMEOUT > holder_bound,
            "same-key waiter timeout {:?} must exceed worst-case holder path {:?}",
            STARTUP_LEASE_WAIT_TIMEOUT,
            holder_bound
        );
    }

    #[test]
    fn stale_cancel_failure_is_reported_with_launch_error() {
        let launch_error = crate::Error::Protocol("launch failed: status 400".into());
        let stale_failed = Err(crate::Error::Protocol(
            "connect+TLS handshake timed out".into(),
        ));
        let combined = with_stale_cancel_context(launch_error, &stale_failed).to_string();
        assert!(combined.contains("launch failed: status 400"));
        assert!(combined.contains("connect+TLS handshake timed out"));

        let launch_error = crate::Error::Protocol("launch failed: status 400".into());
        let combined = with_stale_cancel_context(launch_error, &Ok(())).to_string();
        assert_eq!(
            combined, "protocol error: launch failed: status 400",
            "a confirmed stale cancel leaves the launch error unchanged"
        );
    }

    fn owner_generation(key: &StartupLeaseKey) -> Option<u64> {
        match session_owners()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
        {
            Some(OwnerState::Active(generation)) => Some(*generation),
            Some(OwnerState::ReconciliationRequired) | None => None,
        }
    }

    fn session_for_shutdown_test() -> StreamSession {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let host = format!("127.0.1.{}", NEXT_ID.fetch_add(1, Ordering::Relaxed));
        session_for_shutdown_test_with_key(lease_key("unused", &host, 0))
    }

    fn session_for_shutdown_test_with_key(key: StartupLeaseKey) -> StreamSession {
        let identity = crate::pairing::ClientIdentity::generate("starfire-shutdown-test").unwrap();
        let https =
            crate::https::HttpsClient::new(&identity.cert_pem, &identity.key_pem, None).unwrap();
        // Port 0 fails connect immediately without touching a real host service.
        let client = crate::launch::PairedClient::new(
            https,
            &key.host,
            key.https_port,
            "shutdown-test-client",
        );
        let (cmd_tx, _cmd_rx) = mpsc::channel::<ControlCmd>();
        let (events_tx, _events_rx) = event_channel();
        let claim = SessionClaim::acquire(events_tx.shared.clone()).unwrap();
        let counters = Arc::new(NetCounters::default());
        counters.video_packets.store(7, Ordering::Relaxed);
        counters.video_bytes.store(700, Ordering::Relaxed);
        let owner = SessionOwner::register(key);
        StreamSession {
            client,
            owner,
            control: ControlHandle {
                tx: cmd_tx,
                rtt_us: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            },
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
            pool: Arc::new(Mutex::new(Vec::new())),
            counters,
            terminal: events_tx.shared.clone(),
            rcvbuf: (0, 0),
            workers_stopped: false,
            cancel_requested: false,
            cancel_status: ShutdownCancelStatus::NotAttempted,
            shutdown_stats: None,
            _claim: claim,
        }
    }

    #[test]
    fn shutdown_caches_first_final_stats_sample() {
        let mut sess = session_for_shutdown_test();
        let mut callbacks = Vec::new();
        let first = sess.shutdown_with(|stats| callbacks.push(stats));
        let after_first = Instant::now();
        std::thread::sleep(Duration::from_millis(2));
        sess.counters.video_packets.store(99, Ordering::Relaxed);
        let second = sess.shutdown_with(|stats| callbacks.push(stats));
        assert_eq!(callbacks.len(), 1, "callback runs only on first teardown");
        assert_eq!(callbacks[0].net, first.net);
        assert_eq!(callbacks[0].captured_at, first.captured_at);
        assert_eq!(
            callbacks[0].cancel_status,
            ShutdownCancelStatus::NotAttempted,
            "pre-cancel callback sample has not attempted cancellation yet"
        );
        assert_eq!(
            first.cancel_status,
            ShutdownCancelStatus::NotSent,
            "port 0 fails connect before writing the cancel request"
        );
        assert_eq!(second.cancel_status, first.cancel_status);
        assert_eq!(first.net.video_packets, 7);
        assert_eq!(first.net.video_bytes, 700);
        assert_eq!(second.net, first.net);
        assert_eq!(
            second.captured_at, first.captured_at,
            "repeated shutdown returns the cached pre-cancel sample"
        );
        assert!(first.captured_at <= after_first);
        assert!(sess.workers_stopped && sess.cancel_requested);
        assert!(
            !sess.owner.is_current(),
            "a recorded pre-write non-send still releases ownership"
        );
        assert!(owner_generation(&sess.owner.key).is_none());
    }

    #[test]
    fn shutdown_callback_runs_after_worker_stop_before_cancel() {
        let mut sess = session_for_shutdown_test();
        let worker_done = Arc::new(AtomicBool::new(false));
        let worker_flag = worker_done.clone();
        sess.threads.push(std::thread::spawn(move || {
            worker_flag.store(true, Ordering::Release);
        }));

        let observed_worker_done = Arc::new(AtomicBool::new(false));
        let observed = observed_worker_done.clone();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sess.shutdown_with(|stats| {
                assert_eq!(stats.net.video_packets, 7);
                assert_eq!(stats.cancel_status, ShutdownCancelStatus::NotAttempted);
                observed.store(worker_done.load(Ordering::Acquire), Ordering::Release);
                panic!("stop after callback to inspect teardown state");
            })
        }));
        assert!(outcome.is_err(), "callback must abort before cancellation");
        assert!(
            observed_worker_done.load(Ordering::Acquire),
            "workers must be joined before the callback runs"
        );
        assert!(sess.workers_stopped);
        assert!(
            !sess.cancel_requested,
            "host cancellation must not be requested before the callback"
        );

        let mut rerun = 0;
        let stats = sess.shutdown_with(|_| rerun += 1);
        assert_eq!(stats.net.video_packets, 7);
        assert_eq!(rerun, 0, "callback does not rerun after teardown");
        assert_eq!(stats.cancel_status, ShutdownCancelStatus::NotSent);
        assert!(
            sess.cancel_requested,
            "port-0 pre-write failure is a final single attempt decision"
        );
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::NotSent);
        assert!(!sess.owner.is_current());
    }

    #[test]
    fn current_owner_shutdown_requests_cancel_once() {
        let mut sess = session_for_shutdown_test();
        let key = sess.owner.key.clone();
        assert!(sess.owner.is_current());
        assert!(
            sess.cancel_host_with_attempt(CANCEL_LEASE_WAIT_TIMEOUT, || {}, |_| true),
            "current owner must attempt host cancellation"
        );
        assert!(sess.cancel_requested);
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::Attempted);
        assert!(
            !sess.owner.is_current(),
            "sending cancellation releases the current owner"
        );
        assert!(owner_generation(&key).is_none());
        assert!(
            !sess.cancel_host_with_attempt(
                CANCEL_LEASE_WAIT_TIMEOUT,
                || {},
                |_| panic!("repeated shutdown must skip cancellation")
            ),
            "repeated shutdown must skip cancellation"
        );
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::Attempted);
    }

    #[test]
    fn pre_write_cancel_non_send_is_recorded_once_without_retry() {
        let key = lease_key(
            "shutdown-cancel-nonsend-single-attempt-id",
            "127.0.0.111",
            0,
        );
        let mut sess = session_for_shutdown_test_with_key(key.clone());
        assert!(
            !sess.cancel_host_with_attempt(CANCEL_LEASE_WAIT_TIMEOUT, || {}, |_| false),
            "definite pre-write non-send must not report an attempted cancel"
        );
        assert!(
            sess.cancel_requested,
            "definite pre-write non-send is still a final teardown decision"
        );
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::NotSent);
        assert!(
            !sess.owner.is_current(),
            "recorded pre-write non-send releases ownership"
        );
        assert!(owner_generation(&key).is_none());

        assert!(
            !sess.cancel_host_with_attempt(
                CANCEL_LEASE_WAIT_TIMEOUT,
                || {},
                |_| panic!("pre-write non-send must not be retried on a later shutdown/Drop")
            ),
            "recorded non-send must make later shutdown skip cancellation"
        );
        assert_eq!(
            sess.cancel_status,
            ShutdownCancelStatus::NotSent,
            "later teardown keeps reporting the recorded non-send outcome"
        );
    }

    #[test]
    fn uncertain_cancel_failure_marks_attempted_and_releases_ownership() {
        let key = lease_key("shutdown-cancel-uncertain-id", "127.0.0.112", 0);
        let mut sess = session_for_shutdown_test_with_key(key.clone());
        assert!(
            sess.cancel_host_with_attempt(CANCEL_LEASE_WAIT_TIMEOUT, || {}, |_| true),
            "post-write/uncertain failure counts as an attempted cancel"
        );
        assert!(sess.cancel_requested);
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::Attempted);
        assert!(!sess.owner.is_current());
        assert!(owner_generation(&key).is_none());
        assert!(
            !sess.cancel_host(),
            "recorded attempt skips duplicate cancel"
        );
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::Attempted);
    }

    #[test]
    fn superseded_owner_skips_cancel_and_drop_leaves_replacement() {
        let key = lease_key("shutdown-superseded-id", "127.0.0.113", 0);
        let mut old = session_for_shutdown_test_with_key(key.clone());
        assert!(old.owner.is_current());
        let replacement = SessionOwner::register(key.clone());
        assert!(!old.owner.is_current());

        assert!(
            !old.cancel_host(),
            "superseded owner must skip host cancellation"
        );
        assert!(
            old.cancel_requested,
            "shutdown still records that cancellation was decided"
        );
        assert_eq!(old.cancel_status, ShutdownCancelStatus::NotAttempted);
        assert!(replacement.is_current());

        drop(old);
        assert!(
            replacement.is_current(),
            "dropping an old handle must not clear the replacement owner"
        );
        drop(replacement);
        assert!(owner_generation(&key).is_none());
    }

    #[test]
    fn shutdown_callback_replacement_owner_skips_stale_cancel_without_deadlock() {
        let key = lease_key("shutdown-callback-replacement-id", "127.0.0.114", 0);
        let mut old = session_for_shutdown_test_with_key(key.clone());
        let (done_tx, done_rx) = mpsc::channel();
        let thread_key = key.clone();
        let handle = std::thread::spawn(move || {
            let mut replacement = None;
            let first = old.shutdown_with(|stats| {
                assert_eq!(stats.net.video_packets, 7);
                assert_eq!(stats.cancel_status, ShutdownCancelStatus::NotAttempted);
                let lease = StartupLeaseGuard::acquire(thread_key.clone())
                    .expect("replacement startup lease must be available in callback");
                replacement = Some(session_for_shutdown_test_with_key(thread_key.clone()));
                drop(lease);
            });
            let replacement = replacement.expect("callback must register a replacement");
            let replacement_current = replacement.owner.is_current();
            let old_current = old.owner.is_current();
            let second = old.shutdown();
            assert_eq!(second.net, first.net);
            drop(old);
            let replacement_current_after_old_drop = replacement.owner.is_current();
            let packets = first.net.video_packets;
            drop(replacement);
            let owner_cleared = owner_generation(&thread_key).is_none();
            let _ = done_tx.send((
                packets,
                replacement_current,
                old_current,
                replacement_current_after_old_drop,
                owner_cleared,
            ));
        });

        let outcome = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("old shutdown deadlocked while callback registered a replacement");
        assert_eq!(outcome.0, 7);
        assert!(outcome.1, "replacement must own the cancellation target");
        assert!(
            !outcome.2,
            "old handle must no longer be current after replacement"
        );
        assert!(
            outcome.3,
            "dropping old handle must not clear the replacement owner"
        );
        assert!(outcome.4, "replacement drop must clear its own ownership");
        handle.join().unwrap();
        assert!(owner_generation(&key).is_none());
    }

    #[test]
    fn current_owner_waits_out_transient_lease_and_cancels() {
        let key = lease_key("shutdown-transient-lease-id", "127.0.0.115", 0);
        let mut sess = session_for_shutdown_test_with_key(key.clone());
        let transient = StartupLeaseGuard::acquire(key.clone()).expect("transient lease");
        let (release_tx, release_rx) = mpsc::channel();
        let releaser = std::thread::spawn(move || {
            release_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("cancel_host must wait for the occupied lease");
            drop(transient);
        });
        let mut signal = Some(release_tx);
        let attempted = sess.cancel_host_with_attempt(
            Duration::from_secs(2),
            || {
                if let Some(tx) = signal.take() {
                    let _ = tx.send(());
                }
            },
            |_| true,
        );
        assert!(
            attempted,
            "current owner must cancel after a transient lease is released"
        );
        releaser.join().unwrap();
        assert!(sess.cancel_requested);
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::Attempted);
        assert!(
            !sess.owner.is_current(),
            "cancellation releases the current owner after acquiring the lease"
        );
        assert!(owner_generation(&key).is_none());
    }

    #[test]
    fn superseded_owner_skips_without_blocking_on_held_lease() {
        let key = lease_key("shutdown-superseded-held-lease-id", "127.0.0.116", 0);
        let mut old = session_for_shutdown_test_with_key(key.clone());
        let replacement = SessionOwner::register(key.clone());
        let held = StartupLeaseGuard::acquire(key.clone()).expect("held lease");
        let started = Instant::now();
        assert!(
            !old.cancel_host(),
            "superseded owner must skip without waiting for the lease"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "stale cancel must not block on the lease"
        );
        assert!(old.cancel_requested);
        assert_eq!(old.cancel_status, ShutdownCancelStatus::NotAttempted);
        assert!(replacement.is_current());
        assert!(
            StartupLeaseGuard::acquire_with_timeout(key.clone(), Duration::from_millis(20), || {})
                .is_err(),
            "skipping stale cancel must leave the held lease intact"
        );
        drop(held);
        drop(old);
        assert!(replacement.is_current());
        drop(replacement);
        assert!(owner_generation(&key).is_none());
    }

    #[test]
    fn current_owner_superseded_while_waiting_skips_cancel() {
        let key = lease_key("shutdown-wait-superseded-id", "127.0.0.117", 0);
        let old = session_for_shutdown_test_with_key(key.clone());
        let transient = StartupLeaseGuard::acquire(key.clone()).expect("transient lease");
        let (wait_tx, wait_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut old = old;
            let mut wait_tx = Some(wait_tx);
            let attempted = old.cancel_host_with_lease_timeout(Duration::from_secs(2), || {
                if let Some(tx) = wait_tx.take() {
                    let _ = tx.send(());
                }
            });
            (attempted, old)
        });
        wait_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("cancel_host must wait on the transient lease");
        let replacement = SessionOwner::register(key.clone());
        drop(transient);
        let (attempted, old) = handle.join().unwrap();
        assert!(
            !attempted,
            "a replacement registered while waiting must win cancellation"
        );
        assert!(old.cancel_requested);
        assert_eq!(old.cancel_status, ShutdownCancelStatus::NotAttempted);
        assert!(replacement.is_current());
        assert!(
            owner_generation(&key).is_some_and(|generation| generation != old.owner.generation),
            "re-evaluating ownership must leave the replacement generation owned"
        );
        drop(old);
        assert!(replacement.is_current());
        drop(replacement);
        assert!(owner_generation(&key).is_none());
    }

    #[test]
    fn cancel_wait_timeout_abandons_and_releases_without_retry() {
        let key = lease_key("shutdown-cancel-abandon-id", "127.0.0.118", 0);
        let mut sess = session_for_shutdown_test_with_key(key.clone());
        let busy = StartupLeaseGuard::acquire(key.clone()).expect("busy lease");
        let attempted = sess.cancel_host_with_lease_timeout(Duration::from_millis(20), || {});
        assert!(
            !attempted,
            "busy lease must not report a cancel attempt after bounded wait"
        );
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::NotAttempted);
        assert!(
            sess.cancel_requested,
            "timed-out wait is a final abandoned teardown decision"
        );
        assert!(
            !sess.owner.is_current(),
            "abandoned teardown releases ownership so it cannot disturb a replacement"
        );
        assert!(owner_generation(&key).is_none());
        assert!(
            StartupLeaseGuard::acquire_with_timeout(key.clone(), Duration::from_millis(20), || {})
                .is_err(),
            "abandoning must not disturb the busy lease"
        );
        drop(busy);
        assert!(
            !sess.cancel_host_with_attempt(
                CANCEL_LEASE_WAIT_TIMEOUT,
                || {},
                |_| panic!("abandoned lease-timeout decision must not retry cancel")
            ),
            "later shutdown/Drop must not attempt the abandoned cancel"
        );
        assert!(sess.cancel_requested);
        assert_eq!(sess.cancel_status, ShutdownCancelStatus::NotAttempted);
        assert!(!sess.owner.is_current());
    }

    #[test]
    fn event_sender_is_clone_and_send() {
        fn assert_clone_send<T: Clone + Send>() {}
        assert_clone_send::<EventSender>();
    }
}
