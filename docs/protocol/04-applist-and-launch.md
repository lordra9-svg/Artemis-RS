# Protocol 04 — App List & Session Launch

> Provenance: observation against **Sunshine 2026.516.143833**. Clean-room.
> Validated by a live session starting (`launch` returns the RTSP URL).

## ✅ Status — applist + launch work live (F4)
`starfire_core::launch::PairedClient` (the authenticated mTLS client) does
`/serverinfo`, `/applist`, `/launch`, `/resume`, `/cancel`. Confirmed by
`live_launch` + golden tests against captured fixtures.

### Live-validation note
- **2026-06-18** — over mTLS: `/applist` returned Desktop + Steam Big Picture;
  `/launch` (Desktop, `mode=1920x1080x60`) returned
  `sessionUrl0 = rtsp://127.0.0.1:48010`, `gamesession=1`; `/cancel` → 200.
  Fixtures: `tests/fixtures/{applist,launch}/`.

### `/applist` — real shape
```xml
<root status_code="200">
  <App><IsHdrSupported>1</IsHdrSupported><AppTitle>Desktop</AppTitle><ID>881448767</ID></App>
  <App>…Steam Big Picture…<ID>1093255277</ID></App>
</root>
```
`App = { ID, AppTitle, IsHdrSupported }`. **App IDs are host-assigned hashes**, not
sequential — you must read them from `/applist` (launching `appid=1` fails with an
inner `status_code="404"`, "Failed to start the specified application").

### `/launch` — confirmed params + response
Request (mTLS GET) — the param set that started a session:
```
/launch?uniqueid=<id>&appid=<id>&mode=<W>x<H>x<FPS>&additionalStates=1&sops=0
        &rikey=<hex16>&rikeyid=<i32>&localAudioPlayMode=0&surroundAudioInfo=<u32>
        &remoteControllersBitmap=0&gcmap=0&hdrMode=0|1
```
- **`rikey`** = 16 random bytes (hex) = the RI session key; **`rikeyid`** = an i32.
  Generated client-side; reused by control/input/video (F6+). The IV derivation is
  still **[CAPTURE-LOCKED]** (resolved in F6).
- `surroundAudioInfo=196610` worked for stereo; per-layout encoding [CAPTURE-LOCKED].
Response: `<sessionUrl0>rtsp://host:48010</sessionUrl0><gamesession>1</gamesession>`.
On failure, `<root status_code≠200 status_message=…>` (parsed as an error).

## Goal

Enumerate launchable apps and start (or rejoin) a session, carrying the negotiated
config and seeding the session crypto.

## 1. `/applist`

- `GET https://<host>:47984/applist` (mTLS) → GameStream XML list of apps
  (Desktop, Steam Big Picture, custom). Each has an **app id** and title.
- Parse with `quick-xml`; expose `Vec<App { id, title }>`.

## 2. `/launch`

Starts a fresh session. A GET with a query string of session parameters:

```
GET https://<host>:47984/launch?appid=<id>&mode=<W>x<H>x<FPS>&...
```

Parameters we must send — **[CAPTURE-LOCKED]** names/encodings:

| Param (logical) | Meaning |
|-----------------|---------|
| app id | which app (from `/applist`) |
| mode | `WxHxFPS` |
| bitrate | target kbps |
| packet size | media packet MTU sizing |
| HDR | on/off (+ HDR metadata mode) |
| surround / audio config | channel layout |
| gamepad mask | which controller slots are present |
| client cert hash | binds the session to our identity |
| **RI key / IV** | session crypto material (hex) — keys control+input AES-GCM |
| FEC / refresh flags | per-host options |

- The **RI key + IV** sent/derived here are the session keys §02 names and §06/§09
  consume. **[CAPTURE-LOCKED]**: whether the client supplies them or the host
  returns them, and the exact hex encoding/length.

## 3. `/resume`

- Rejoin a session already running on the host (the host was left streaming).
  `GET .../resume?...` with the subset of params needed to re-attach + fresh
  crypto. Decide resume vs launch from `currentgame` in `/serverinfo` (§03).

## 4. `/cancel`

- `GET .../cancel?...` to terminate the running session cleanly. Sent on quit and
  on unrecoverable error before teardown.
- **Scope boundary:** Sunshine `/cancel` is host-wide — it terminates all
  stream sessions / the running app without reading `uniqueid` — so the
  protocol has no session or launch-attempt token and cancellation is scoped by
  destination host/HTTPS port only. Startup cleanup after a launch/start error
  therefore cannot be distinguished from cancelling a successor session for the
  same host. `starfire-core` holds a process-local startup lease keyed by
  normalized host (case-insensitive DNS name, canonical IP literal) + HTTPS port
  only so same-process attempts to the same cancellation target serialize across
  stale cancel, launch, and cleanup, including across different paired
  identities; different hosts/ports do not block. Both the HTTP status and the
  response XML `status_code` of `/cancel` are validated: Sunshine can return
  HTTP 200 with `status_code=401` for an untrusted client, and non-200/malformed
  XML counts as an unconfirmed cancellation rather than success.
- **Startup lease hold bound and admission wait:** one attempt's bounded lease
  hold is 59 s worst case: stale `/cancel` + `/launch` each use the fixed 15 s
  overall mTLS request deadline (30 s), RTSP handshake uses a shared 10 s
  deadline across OPTIONS..PLAY, endpoint resolution uses a shared 10 s deadline
  across the three lookups, ENet control connect uses a 6 s retry window plus
  one in-flight 1 s attempt (7 s), and an armed startup cleanup `/cancel` after a
  post-launch failure can add 2 s. Direct IP literals skip resolution, but the
  wait bound covers the full path. The same-key waiter timeout is 65 s, above
  this 59 s maximum with scheduling margin, so a valid incumbent startup path
  does not make a waiter time out prematurely while admission stays bounded.
  Under repeated same-key contention a waiter can still time out; timing out
  never disturbs the active owner's lease.
- **No pre-launch stale-cancel retry:** startup sends the initial stale-session
  `/cancel` at most once. Retrying after a failed attempt (even a pre-write
  connect/TLS failure) is unsafe: once connectivity returns, another authorized
  caller outside the process-local lease may have started a session under the
  same host, and a host-wide `/cancel` cannot tell that successor from the
  stale session. The failed attempt's error is kept and reported alongside a
  later launch error instead of being retried.
- **Residual:** another process (or code outside that process-local lease) using
  the same host/HTTPS port can still have its successor session stopped by
  failed-start cleanup. Fixing that needs a host/protocol
  change (an attempt/session-scoped cancel); the best-effort launch-error cleanup
  cancel remains.
- **Cumulative launch-response deadline residual:** `/launch` uses one overall
  mTLS deadline across connect, TLS handshake, request write, and response read.
  The small write reserve keeps a slow handshake from starving the request send,
  but if connect/TLS (or a stalled write) consumes most of the budget, a host
  that committed the launch may lack time to return its valid response. That
  timeout is `Unconfirmed`, so startup cleanup sends the host-wide `/cancel`
  and can roll back the caller's own launch. The protocol provides no host
  response-time bound or session-scoped cancel token; carving a larger fixed
  response slice out of the same deadline would only move the cliff to slower
  responses while shortening valid connect/TLS paths. The single bounded
  deadline is kept deliberately; the paired-client request timeout is fixed at
  15 s with no public override, and startup cleanup still resolves an ambiguous
  post-write outcome.
- **Direct-caller launch outcome recovery:** `PairedClient::launch` keeps plain
  error behavior, but direct callers that manage the host lifecycle themselves
  should use `PairedClient::launch_attempt` and inspect `LaunchFailure`.
  `Rejected` definitively did not commit a host session (explicit host refusal,
  HTTP 4xx, or a pre-write connect/TLS/handshake failure), so no cleanup cancel
  is needed. `Unconfirmed` may have committed a session (post-write
  transport/TLS/timeout, including the cumulative deadline cutting off an
  otherwise valid response, malformed/partial response, 5xx/other status, or a
  200 response missing `sessionUrl0`). An `Unconfirmed` error is not proof
  that relaunching is safe: inspect host state (`/serverinfo` current game /
  `/resume`) and clean up the session before retrying. Because `/cancel`
  is host-wide, cleanup can stop a successor session for the same host;
  serialize same-target attempts. Managed `StreamSession`
  start uses the same classification for startup cleanup (guard armed across
  launch, disarmed only on `Rejected` or success).
- **Teardown cancel single attempt, abandonment, and non-send reporting:**
  `StreamSession` teardown uses a phase-aware `/cancel` and makes at most one
  cancel attempt per session across later `shutdown`/`Drop` calls. A definite
  pre-write non-send (connect/TLS/handshake failure before the request write) is
  **not** retried: local owner generations only see same-process replacements,
  so a deferred retry could cancel a successor session started by another
  authorized caller for the same pairing. Instead teardown records the final
  decision, releases ownership so it cannot disturb a later local replacement,
  and reports the outcome as `ShutdownCancelStatus::NotSent` in the
  returned/cached `ShutdownNetStats`. Any post-write or ambiguous failure
  reports `Attempted` and also releases ownership. Repeated teardown preserves
  the recorded `Attempted`/`NotSent` status and sends no duplicate cancel; the
  pre-cancel `shutdown_with` callback sample always reports `NotAttempted`
  because cancellation runs after the callback. A bounded startup-lease wait
  timeout records final `NotAttempted` abandonment, releases ownership if
  current, and never retries on later `shutdown`/`Drop`; this trades a
  possibly orphaned host session under contended-lease contention for never
  risking a deferred host-wide cancel against an outside caller's
  replacement. The client publishes `ClientStats::host_cancel_status` only
  after fully dropping the session, so the final teardown decision is complete
  before it is visible (final counters are still published before cancellation).
  Residual contended-lease/outside-caller race: if an owner waits for a
  contended same-target startup lease and the holder exits without registering
  an owner, an outside caller can replace the host session during that bounded
  wait; local owner-generation checks cannot observe the outside replacement and
  the subsequent first host-wide `/cancel` can stop it. The bounded wait is
  kept because abandoning whenever the lease is briefly held would permanently
  lose the live owner's cancel; eliminating this race requires a host
  session/attempt token.
- **Managed startup rollback owner guard:** a start that queued behind an
  incumbent owner (or saw an owner registered during its wait) skips its initial
  stale-session `/cancel`, and its armed rollback `/cancel` is skipped for
  pre-launch/unconfirmed launch failures to protect the incumbent's live
  session. A confirmed launch (`launch_attempt` returned `Ok`) that fails during
  attachment/RTSP/startup performs rollback `/cancel` even if a local
  incumbent owner remains registered, except when attachment fails specifically
  due to resolver admission contention (below), where rollback is skipped and
  the caller must reconcile; otherwise the host accepted a fresh launch, the old
  local owner may be stale, and leaving the new host session running would
  orphan it. A fresh start with no incumbent owner keeps the single cleanup
  rollback behavior. When `/launch` is unconfirmed and rollback was skipped due
  to that incumbent guard, `StreamSession::start` supersedes the incumbent
  owner entry (so an old handle waiting on the startup lease fails its
  ownership check and cannot cancel a possibly-committed replacement) and
  returns an error carrying `session::UNCONFIRMED_LAUNCH_ROLLBACK_SKIPPED_MARKER`,
  detectable with `session::is_unconfirmed_launch_rollback_skipped`; the caller
  must reconcile host state (`/serverinfo` current game or `/resume`) before
  retrying because the host may have committed a new session. If an armed startup rollback
  `/cancel` is attempted but not confirmed (for example a pre-write resolver
  failure), the returned error carries `session::STARTUP_ROLLBACK_FAILED_MARKER`,
  detectable with `session::is_startup_rollback_failed`; the host session may
  still be running and must be reconciled. If a queued start had an incumbent
  owner that disappeared before it acquired the lease, stale-session cleanup
  stays skipped (no blind cancel), and a resulting launch failure is marked with
  `session::STALE_CLEANUP_SKIPPED_AFTER_ABANDONED_MARKER`, detectable with
  `session::is_stale_cleanup_skipped_after_abandoned`, so the caller can
  reconcile host state and retry. If a confirmed launch's attachment fails only
  because managed startup-attachment resolver admission slot wait exhausted
  the deadline (not a target lookup/connect failure after slot grant), host-wide rollback is
  skipped so a healthy confirmed launch is not cancelled, the incumbent owner
  entry is superseded so an old handle cannot later cancel the kept session, and
  the error carries `session::STARTUP_ATTACHMENT_CONTENTION_ROLLBACK_SKIPPED_MARKER`,
  detectable with `session::is_startup_attachment_rollback_skipped`, for caller
  reconciliation. Successful rollback and Rejected paths with no such history
  preserve the original error without these markers.
- **Resolver pool isolation (attachment + cancels):** hostname resolution for
  managed startup pre-launch (stale-session `/cancel` and `/launch`) and
  attachment (RTSP connect and startup endpoint resolution), direct
  paired-client ordinary HTTP (`launch`/`serverinfo`/`applist`/`resume`/
  `cancel`), standalone public `RtspClient` connections, established session
  teardown `/cancel`, startup/rollback cleanup `/cancel`, and direct timed
  `/cancel` each uses its own bounded resolver admission pool, separate from
  shared probes/lookups and from each other, so stuck shared or unrelated
  lookups cannot starve a direct paired workflow, managed pre-launch, attachment
  after a confirmed launch, or a healthy established teardown. Managed
  pre-launch and post-confirmation attachment deliberately use **separate**
  bounded pools: pre-launch lookups for unrelated targets cannot fill the
  attachment pool and force a confirmed healthy launch into rollback. Each pool is itself bounded (with
  the shared pool, total detached resolver workers remain capped); direct IP
  literals still bypass resolution and admission entirely, and the request's
  overall deadline and request-write reserve are unchanged.
- **Accepted residual — failed managed startup after pairing leaves a trusted
  host client entry:** the managed client pipeline pairs (phases 4/5) before the
  mandatory `/applist` request. If `/applist` fails — including resolver
  admission denial on the `DirectPaired` pool — the host has already finalized
  that client certificate in its trusted set, while the local `PairedClient` is
  dropped and a later `Client::connect` generates a new identity; retrying does
  not remove the earlier trusted entry. This crate has no unpair protocol
  endpoint and does not persist client identities, so full cleanup needs durable
  client-identity storage and/or host-side unpair management outside this PR's
  scope.
- **RTSP shared-budget rollback cliff:** after a confirmed `/launch`, startup
  cleanup also runs when the RTSP handshake fails, except when attachment fails
  specifically due to startup-attachment resolver admission contention (rollback
  skipped for reconciliation as above). The handshake uses one shared 10 s
  deadline across all seven requests (see
  [05-rtsp.md](05-rtsp.md#startup-handshake-budget-and-confirmed-launch-rollback)),
  so a host whose individually valid exchanges together exceed that budget is
  cancelled. Skipping cleanup would orphan the confirmed host session, and
  per-request deadlines would let seven slow exchanges hold the startup lease
  for up to ~70 s. The bounded shared budget plus cleanup is deliberate; see
  [05-rtsp.md](05-rtsp.md) for the rationale.

## Output of this phase

A launched (or resumed) session on the host, plus the negotiated config and the
RI key/IV in hand, ready for RTSP (§05) to set up the actual media/control streams.

## Tests

- **Fixture:** the exact `/applist` XML and the `/launch` request line (with
  secrets redacted/synthesized per fixture hygiene).
- **Golden:** build the launch URL from a config struct, assert it equals the
  captured request line byte-for-byte (param order included).
- **Live:** launch Desktop on the real host; dated note.

## Open / to-confirm

- [ ] Full launch param set + exact names and order. **[CAPTURE-LOCKED]**
- [ ] RI key/IV direction (client-supplied vs host-returned) + encoding. **[CAPTURE-LOCKED]**
- [ ] `/resume` param subset. **[CAPTURE-LOCKED]**
- [ ] Gamepad mask bit semantics. **[CAPTURE-LOCKED]**
