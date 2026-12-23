# Protocol 05 — RTSP Stream Setup

> Provenance: observation against **Sunshine 2026.516.143833**. Clean-room. RTSP
> on **TCP 48010** is plaintext. Validated by a live handshake returning the
> stream binding.

## ✅ Status — RTSP handshake works live (F5)
`starfire_core::rtsp::{RtspClient, RtspSession}` walks the exchange and returns
everything the media planes need. Confirmed by `live_rtsp_handshake` + golden test.

### Live-validation note
- **2026-06-18** — `OPTIONS → DESCRIBE → SETUP×3 → PLAY` against local Sunshine
  returned: ports video=47998, audio=48000, control=47999; `Session=DEADBEEFCAFE`;
  `X-SS-Ping-Payload` (8 bytes); `X-SS-Connect-Data`; `PLAY` → 200. SDP fixture:
  `tests/fixtures/rtsp/describe-sdp.bin`.

### Sunshine RTSP quirks (confirmed)
- **One request per TCP connection** — the host closes after each response;
  `RtspClient` opens a fresh socket per request (CSeq still increments globally).
- **No `Content-Length`** on responses — body runs to connection close (read to EOF).
- **`X-GS-ClientVersion`** header required, else the host RSTs the connection.
- **ANNOUNCE _is_ required** — it **arms the data plane**. (An earlier note here
  said otherwise: PLAY 200s without it, but the host then never streams.) The
  body+headers must be sent in **one `write`** (the host reads the request in a
  single pass; a separate body write lands in a later segment and is missed).

### ANNOUNCE — the mandatory SDP attributes
Sunshine's ANNOUNCE handler `.at()`s a fixed set of SDP attributes and returns
**400** (no logged reason) if *any* is missing. [SOURCE: rtsp.cpp `cmd_announce`]
The complete mandatory set for 2026.516 spans three namespaces; the ones newer
than the classic GameStream SDP (and easy to miss) are:
`x-nv-video[0].clientRefreshRateX100`, `x-nv-video[0].maxNumReferenceFrames`,
`x-ml-general.featureFlags`, `x-ml-video.configuredBitrateKbps`,
`x-ss-general.encryptionEnabled`, `x-ss-video[0].chromaSamplingType`,
`x-ss-video[0].intraRefresh`. Built by `RtspClient::build_announce_sdp`.
- `a=x-ss-general.encryptionEnabled:0` → **plaintext** video/audio/control (valid
  while the host's encryption mode is not MANDATORY for this client).

### The handshake
| Step | Request | Yields |
|------|---------|--------|
| OPTIONS | `OPTIONS rtsp://host:48010` | liveness (`CSeq` only) |
| DESCRIBE | + `Accept` | SDP: `x-ss-general.{featureFlags,encryptionSupported,encryptionRequested}`, `sprop-parameter-sets`, `fmtp:97 surround-params` |
| SETUP×3 | `…/streamid={audio,video,control}` + `Transport: unicast;X-GS-ClientPort=…` | `Transport: server_port=<n>`, `Session`, `X-SS-Ping-Payload` (a/v), `X-SS-Connect-Data` (control) |
| ANNOUNCE | + `Content-type: application/sdp` + the mandatory-attr SDP | **200 arms the session** (400 = a missing attr) |
| PLAY | + `Session` | 200 → host ready to stream |

### Media encryption — resolved
The DESCRIBE advertises `encryptionRequested:1`, but that is the host's *request*,
not a hard requirement when its encryption mode is not MANDATORY. The client
chooses in the ANNOUNCE via `x-ss-general.encryptionEnabled`; Starfire sends `0`
and gets **plaintext** HEVC + control (no AES-GCM). See [06-control-enet.md] for
the data-plane bring-up (control connect → ping → video).

### `X-SS-Ping-Payload` note
The header is the hex of the host's random ping bytes, but Starfire sends the
legacy literal `"PING"` to the media ports (it advertises `featureFlags:0`, so
the host accepts it). Details in [06-control-enet.md].

## Startup handshake budget and confirmed-launch rollback

While startup holds the per-cancellation-target startup lease
([04-applist-and-launch.md](04-applist-and-launch.md)), the RTSP handshake is
bounded by **one shared 10 s deadline across all seven exchanges**, not a 10 s
allowance per request (`STARTUP_RTSP_TIMEOUT`, enforced by
`RtspClient::handshake` / `DeadlineStream`). Connect, request write, and the
response reads for every request spend from that same deadline. Managed
`StreamSession` startup resolves RTSP connections and post-handshake endpoints
through the isolated bounded startup-attachment resolver admission pool, while
managed pre-launch stale cancel and `/launch` use a separate bounded
startup-pre-launch pool; stalled pre-launch lookups for other targets, shared
discovery/probe lookups, or standalone public `RtspClient` lookups cannot
consume attachment capacity and fail a healthy confirmed launch's attachment.
Public standalone `RtspClient::new` uses its own isolated bounded direct-RTSP
resolver pool. If managed startup attachment fails specifically because the
startup-attachment resolver pool was exhausted by other lookups, startup skips
host-wide rollback of the confirmed launch and returns a reconciliation-marked
error instead of cancelling healthy host state.

- **Why shared:** a host that slows each valid reply but stays under the old
  per-request 10 s timeout could otherwise stretch OPTIONS..PLAY to ~70 s while
  holding the startup lease and blocking same-key admission. The shared budget
  bounds that phase and is included in the startup lease hold bound that sizes
  `STARTUP_LEASE_WAIT_TIMEOUT` (65 s, above the 59 s worst-case holder path; see
  [04-applist-and-launch.md](04-applist-and-launch.md)).
- **Deliberate tradeoff / residual cliff:** if the seven exchanges are each
  individually valid but their combined time exceeds 10 s, the handshake fails
  even though no request was malformed or hung. Because `/launch` already
  succeeded and confirmed a host session, startup cleanup then sends the
  best-effort host-wide `/cancel` (across any paired identity at the same host
  + HTTPS port), rolling back that confirmed launch — except when attachment
  fails specifically due to startup-attachment resolver admission contention
  (slot-wait deadline exhaustion; target lookup/connect timeouts after slot
  grant remain ordinary failures and keep rollback), where rollback is skipped
  and the caller must reconcile host state.
  There is no way to remove this cliff while keeping all three guarantees:
  (a) bounded startup admission, (b) a bounded handshake while the lease is
  held, and (c) no orphaned host session after a confirmed launch. Skipping
  cleanup would leave the host session running; per-request or unbounded
  deadlines restore the ~70 s lease hold; the protocol supplies neither a
  host response-time bound nor a session-scoped cancel token that could make
  rollback conditional or harmless. The shared 10 s budget and confirmed-launch
  cleanup are therefore kept intentionally. Any future budget change must keep
  the startup lease hold bound below `STARTUP_LEASE_WAIT_TIMEOUT` and update
  both protocol notes.
- **Direct `RtspClient` callers:** `RtspClient::new(..., timeout)` sets one
  cumulative budget for `handshake` across all seven `OPTIONS..PLAY` exchanges,
  not a per-request timeout (`request`/`announce` use the same value as a
  standalone request deadline). A direct caller that calls `handshake` after
  `/launch` must size `timeout` for the full handshake and, on handshake
  error, arrange host-session cancel/recovery itself: `/launch` may already
  have created/armed a host session, and a direct `RtspClient` has no automatic
  rollback. The managed `StreamSession` path performs the confirmed-launch
  cleanup described above; if an unconfirmed launch skips rollback because an
  incumbent local owner is registered, `StreamSession::start` supersedes the
  incumbent owner entry and returns an error marked for
  `session::is_unconfirmed_launch_rollback_skipped` so callers know to reconcile
  host state; a failed managed rollback `/cancel` is likewise
  marked for `session::is_startup_rollback_failed` because the host session may
  still be running.

## Goal

Negotiate the concrete media + control streams: their formats, FEC parameters,
ports, and per-stream crypto, by walking the RTSP exchange.

## The exchange

```
OPTIONS   → capabilities / liveness
DESCRIBE  → host returns SDP: supported formats, FEC params, audio config
SETUP     → per stream (video / audio / control): negotiate transport + ports
ANNOUNCE  → client pushes the negotiated config (codec/res/fps/bitdepth/HDR/…)
PLAY      → start streaming
```

> Sunshine's RTSP is a customized dialect (non-standard methods/headers and an
> `ANNOUNCE` that carries the session config). Treat the captured exchange as
> authoritative grammar, not RFC 2326. **[CAPTURE-LOCKED]** end to end.

## What we extract

From `DESCRIBE`'s **SDP** and the `SETUP` responses:

| Extracted | Used by |
|-----------|---------|
| video format(s) + codec params | §07 depacketizer / decoder |
| audio format + Opus config (rate/channels) | §08 audio |
| **FEC parameters** (RS block geometry hints) | §07 FEC — cross-check vs capture |
| per-stream **ports** (video/audio/control) | binds §06/§07/§08 sockets |
| per-stream **crypto** (RI key/IV confirmation) | §06 control, §09 input AES-GCM |
| RTP payload types / SSRC expectations | RTP parsing |

## What we push (`ANNOUNCE`)

The negotiated config from §03/§04: codec, resolution, FPS, bit depth, HDR,
color space, bitrate, packet size, audio channel layout. **[CAPTURE-LOCKED]**:
exact SDP attribute names and value formats for each.

## Implementation notes

- Parser is a small, strict RTSP/SDP reader — **no `unwrap` on malformed input**;
  a bad response aborts the session cleanly, never panics.
- Sequence numbers (`CSeq`) and session IDs must be tracked exactly as the host
  expects. **[CAPTURE-LOCKED]**.
- This is the layer that *binds everything together*: after `PLAY`, we have ports
  + crypto + FEC params and can bring up control (§06) and start ingest (§07/§08).

## Tests

- **Fixture:** the verbatim RTSP request/response transcript + SDP body.
- **Golden:** parse the transcript → assert extracted ports/crypto/FEC/formats;
  serialize our `ANNOUNCE` → assert == captured `ANNOUNCE` bytes.
- **Live:** complete `OPTIONS..PLAY` against the real host; dated note.

## Open / to-confirm

- [ ] Exact method set + custom headers. **[CAPTURE-LOCKED]**
- [ ] SDP attribute grammar for FEC + crypto + formats. **[CAPTURE-LOCKED]**
- [ ] Port-assignment scheme (from SETUP vs derived). **[CAPTURE-LOCKED]**
- [ ] Session-id / CSeq handling rules. **[CAPTURE-LOCKED]**
