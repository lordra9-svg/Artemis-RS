// SPDX-License-Identifier: Apache-2.0
//! RTSP stream setup — docs/protocol/05-rtsp.md.
//! Derived from protocol observation against Sunshine 2026.516.143833. Clean-room.
//!
//! Sunshine's RTSP is a customized text dialect over TCP 48010 (plaintext) with
//! two confirmed quirks:
//!   - **one request per TCP connection** — the host closes after each response,
//!     so [`RtspClient`] opens a fresh socket per request (CSeq still increments);
//!   - **no `Content-Length`** on responses — the body runs to connection close,
//!     so we read to EOF.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use crate::discovery::ResolverAdmission;

/// Maximum RTSP response header size (excluding the terminating `\r\n\r\n`).
/// Matches the HTTP client cap: far above Sunshine's small responses, while
/// bounding memory from a hostile/broken peer.
pub const MAX_RTSP_HEADER_BYTES: usize = 64 * 1024;
/// Maximum RTSP response body size (16 MiB). DESCRIBE SDP bodies are tiny;
/// the cap also applies to close-delimited (no Content-Length) responses.
pub const MAX_RTSP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Per-stream UDP server ports learned from SETUP.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StreamSetup {
    pub video_port: u16,
    pub audio_port: u16,
    pub control_port: u16,
}

/// Capability/encryption flags parsed from the DESCRIBE SDP (Sunshine's custom
/// `a=x-ss-general.*` attributes). Bit meanings of the encryption fields are
/// resolved with the media planes (F6/F7). [CAPTURE-LOCKED]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SdpInfo {
    pub feature_flags: u32,
    pub encryption_supported: u32,
    pub encryption_requested: u32,
    /// `a=fmtp:97 surround-params=…` values (audio channel layouts).
    pub surround_params: Vec<String>,
}

impl SdpInfo {
    /// Parse the (non-standard, attribute-only) DESCRIBE SDP.
    pub fn parse(sdp: &[u8]) -> Self {
        let text = String::from_utf8_lossy(sdp);
        let mut out = SdpInfo::default();
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("a=x-ss-general.featureFlags:") {
                out.feature_flags = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("a=x-ss-general.encryptionSupported:") {
                out.encryption_supported = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("a=x-ss-general.encryptionRequested:") {
                out.encryption_requested = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("a=fmtp:97 surround-params=") {
                out.surround_params.push(v.trim().to_string());
            }
        }
        out
    }

    /// Whether the host requests media encryption at all (any bit set).
    pub fn encryption_required(&self) -> bool {
        self.encryption_requested != 0
    }
}

/// Stream parameters carried into the RTSP `ANNOUNCE` SDP. Mirrors the launch
/// `mode`; the values must be self-consistent with what `/launch` was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnounceConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    /// Encoder slices per frame (`videoEncoderSlicesPerFrame`). >1 lets the host
    /// encode — and us decode — slices in parallel, trading a little coding
    /// efficiency for lower per-frame latency on multi-core. 1 = single slice.
    pub slices_per_frame: u32,
    /// FEC repair overhead percent (`x-nv-vqos[0].fec.repairPercent`). Higher =
    /// more redundancy (survives more loss) at the cost of bandwidth and packet
    /// count; on a clean LAN this can be dialled well below the 50 % default.
    pub fec_percent: u32,
    /// UDP payload size for video packets (`packetSize`). Larger packets mean
    /// fewer packets per frame (less overhead) but risk IP fragmentation above
    /// the path MTU. 1392 is the MTU-safe default.
    pub packet_size: u32,
    /// `x-ss-general.encryptionEnabled` bitmask. 0 = fully plaintext video +
    /// audio + control (only valid when the host's encryption mode is not
    /// MANDATORY for this client, e.g. `lan_encryption_mode = 0`).
    pub encryption_enabled: u32,
    /// Size in bytes of our video receive buffer, announced to the host as
    /// `x-sf-client.recvBufferBytes` (0 = say nothing). A host that understands
    /// it can send a whole frame back to back instead of pacing it to protect a
    /// small buffer; a host that does not simply ignores the attribute.
    /// [`StreamSession`](crate::session::StreamSession) fills this in with the
    /// size the OS actually granted.
    pub recv_buffer_bytes: u32,
}

impl Default for AnnounceConfig {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_kbps: 10_000,
            slices_per_frame: 1,
            fec_percent: 50,
            packet_size: 1392,
            encryption_enabled: 0,
            recv_buffer_bytes: 0,
        }
    }
}

/// The result of the RTSP handshake — everything the media planes (F6/F7/F8)
/// need to bind sockets and start streaming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspSession {
    pub session_id: String,
    pub ports: StreamSetup,
    /// `X-SS-Ping-Payload` — the **literal** header string (NOT hex-decoded; the
    /// client sends these exact bytes + a 4-byte BE counter to each media UDP
    /// port to open the return path). Confirmed from a Moonlight capture.
    pub ping_payload: Vec<u8>,
    /// `X-SS-Connect-Data` — the ENet control-channel connect token.
    pub control_connect_data: u32,
    pub sdp: SdpInfo,
}

/// A parsed RTSP response.
#[derive(Debug, Clone)]
pub struct RtspResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RtspResponse {
    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// An RTSP client for one host. Each request opens a fresh connection (Sunshine
/// closes after every response); the CSeq counter spans the whole exchange.
///
/// The constructor `timeout` is one cumulative budget for the entire
/// `OPTIONS..PLAY` handshake when used via [`handshake`](Self::handshake), not
/// a per-request allowance. Direct callers that call `handshake` after
/// `/launch` must size `timeout` for all seven exchanges and arrange
/// host-session cancel/recovery on handshake error. Managed
/// `StreamSession::start` performs startup rollback cleanup automatically,
/// except when attachment fails due to typed resolver admission contention
/// (`Error::ResolverContention`): rollback is disarmed and the error is marked
/// for `session::is_startup_attachment_rollback_skipped`; callers should
/// reconcile host state (see docs/protocol/04-applist-and-launch.md).
/// Public standalone clients resolve hostnames through their own bounded
/// direct-RTSP resolver pool; managed `StreamSession::start` uses the isolated
/// startup-attachment pool so standalone lookups and shared probes cannot
/// starve a healthy managed launch's attachment.
pub struct RtspClient {
    host: String,
    port: u16,
    target: String,
    cseq: u32,
    timeout: Duration,
    resolver: ResolverAdmission,
}

impl RtspClient {
    /// Build from an `rtsp://host:port` URL (the `sessionUrl0` from `/launch`).
    ///
    /// `timeout` is one cumulative budget for [`handshake`](Self::handshake)
    /// across all seven `OPTIONS..PLAY` exchanges (and the overall deadline for
    /// one standalone [`request`](Self::request)/[`announce`](Self::announce)
    /// call). Direct callers must size it for the full handshake and arrange
    /// host-session cancel/recovery if the handshake fails; `/launch` may
    /// already have created/armed a host session. Managed
    /// `StreamSession::start` performs that rollback cleanup, except on typed
    /// resolver admission contention (`Error::ResolverContention`), where
    /// rollback is disarmed and the error is marked for
    /// `session::is_startup_attachment_rollback_skipped` for reconciliation
    /// (see docs/protocol/04-applist-and-launch.md).
    ///
    /// Standalone/public clients resolve RTSP hostnames through their own
    /// bounded direct-RTSP pool so they are isolated from shared discovery
    /// probes and cannot fill the managed startup-attachment pool.
    pub fn new(rtsp_url: &str, timeout: Duration) -> crate::Result<Self> {
        Self::new_with_admission(rtsp_url, timeout, ResolverAdmission::DirectRtsp)
    }

    /// Build with an explicit bounded resolver admission pool. Managed startup
    /// uses `StartupAttachment`; standalone/public `new` uses `DirectRtsp`.
    pub(crate) fn new_with_admission(
        rtsp_url: &str,
        timeout: Duration,
        resolver: ResolverAdmission,
    ) -> crate::Result<Self> {
        let rest = rtsp_url
            .strip_prefix("rtsp://")
            .ok_or_else(|| crate::Error::Protocol(format!("not an rtsp URL: {rtsp_url}")))?;
        let host_port = rest.split('/').next().unwrap_or(rest);
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse()
                    .map_err(|_| crate::Error::Protocol(format!("bad RTSP port in {rtsp_url}")))?,
            ),
            None => (host_port.to_string(), 48010u16),
        };
        Ok(Self {
            target: format!("rtsp://{host}:{port}"),
            host,
            port,
            cseq: 0,
            timeout,
            resolver,
        })
    }

    /// The base request URI (`rtsp://host:port`).
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The next CSeq that will be used (1-based).
    pub fn next_cseq(&self) -> u32 {
        self.cseq + 1
    }

    /// Send one request on a fresh connection and read the response within one
    /// overall deadline (`timeout`) covering connect, write, and all reads.
    /// (`handshake` instead shares one `timeout` budget across all seven
    /// exchanges rather than allowing `timeout` per request.)
    pub fn request(
        &mut self,
        method: &str,
        uri: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> crate::Result<RtspResponse> {
        let deadline = Instant::now() + self.timeout;
        self.request_until(method, uri, extra_headers, body, deadline)
    }

    /// Send one request on a fresh connection with connect, request write, and
    /// response reads all sharing `deadline` instead of separate per-call
    /// socket timeouts.
    fn request_until(
        &mut self,
        method: &str,
        uri: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        deadline: Instant,
    ) -> crate::Result<RtspResponse> {
        self.cseq += 1;
        let uri = uri.unwrap_or(&self.target).to_string();
        let mut req = format!("{method} {uri} RTSP/1.0\r\nCSeq: {}\r\n", self.cseq);
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");

        // Send headers + body in ONE write — Sunshine's RTSP reads the request in
        // a single pass, so a separate body write lands in a later segment and the
        // host sees an empty payload (confirmed via its debug log).
        let mut packet = req.into_bytes();
        packet.extend_from_slice(body);

        let stream = crate::discovery::connect_until_with_admission(
            &self.host,
            self.port,
            deadline,
            self.resolver,
        )?;
        let mut stream = DeadlineStream {
            sock: stream,
            deadline,
        };
        stream.write_all(&packet)?;
        read_response(&mut stream)
    }

    /// Build the `ANNOUNCE` SDP body. Sunshine's ANNOUNCE handler `.at()`s a fixed
    /// set of attributes (across the `x-nv-*`, `x-ml-*`, `x-ss-*` namespaces) and
    /// returns 400 if any are missing — this list is the complete mandatory set
    /// for Sunshine 2026.516. The `x-ss-general.encryptionEnabled` value selects
    /// the media-plane encryption (0 = plaintext). [SOURCE: Sunshine rtsp.cpp]
    fn build_announce_sdp(&self, cfg: &AnnounceConfig) -> String {
        let host = &self.host;
        let kbps = cfg.bitrate_kbps;
        let mut lines = vec![
            "v=0".to_string(),
            format!("o=android 0 14 IN IPv4 {host}"),
            "s=NVIDIA Streaming Client".to_string(),
            "t=0 0".to_string(),
            format!("a=x-nv-video[0].clientViewportWd:{}", cfg.width),
            format!("a=x-nv-video[0].clientViewportHt:{}", cfg.height),
            format!("a=x-nv-video[0].maxFPS:{}", cfg.fps),
            format!("a=x-nv-video[0].clientRefreshRateX100:{}", cfg.fps * 100),
            format!("a=x-nv-video[0].packetSize:{}", cfg.packet_size),
            "a=x-nv-video[0].rateControlMode:4".to_string(),
            "a=x-nv-video[0].timeoutLengthMs:7000".to_string(),
            "a=x-nv-video[0].framesWithInvalidRefThreshold:0".to_string(),
            format!("a=x-nv-video[0].initialBitrateKbps:{kbps}"),
            format!("a=x-nv-video[0].initialPeakBitrateKbps:{kbps}"),
            "a=x-nv-video[0].maxNumReferenceFrames:1".to_string(),
            format!(
                "a=x-nv-video[0].videoEncoderSlicesPerFrame:{}",
                cfg.slices_per_frame
            ),
            "a=x-nv-video[0].encoderCscMode:0".to_string(),
            "a=x-nv-video[0].dynamicRangeMode:0".to_string(),
            format!("a=x-nv-vqos[0].bw.minimumBitrateKbps:{kbps}"),
            format!("a=x-nv-vqos[0].bw.maximumBitrateKbps:{kbps}"),
            "a=x-nv-vqos[0].fec.enable:1".to_string(),
            "a=x-nv-vqos[0].fec.numSrcPackets:0".to_string(),
            format!("a=x-nv-vqos[0].fec.repairPercent:{}", cfg.fec_percent),
            "a=x-nv-vqos[0].fec.repairMaxPercent:100".to_string(),
            "a=x-nv-vqos[0].fec.minRequiredFecPackets:2".to_string(),
            "a=x-nv-vqos[0].drc.enable:0".to_string(),
            "a=x-nv-vqos[0].qosTrafficType:5".to_string(),
            "a=x-nv-vqos[0].bitStreamFormat:1".to_string(),
            "a=x-nv-aqos.qosTrafficType:4".to_string(),
            "a=x-nv-aqos.packetDuration:5".to_string(),
            "a=x-nv-aqos.coupledAq:1".to_string(),
            format!("a=x-nv-general.serverAddress:{host}"),
            "a=x-nv-general.featureFlags:135".to_string(),
            "a=x-nv-general.useReliableUdp:1".to_string(),
            "a=x-nv-clientSupportHevc:1".to_string(),
            "a=x-nv-audio.surround.numChannels:2".to_string(),
            "a=x-nv-audio.surround.channelMask:3".to_string(),
            "a=x-nv-audio.surround.enable:0".to_string(),
            "a=x-nv-audio.surround.AudioQuality:0".to_string(),
            "a=x-ml-general.featureFlags:0".to_string(),
            format!("a=x-ml-video.configuredBitrateKbps:{kbps}"),
            format!(
                "a=x-ss-general.encryptionEnabled:{}",
                cfg.encryption_enabled
            ),
            "a=x-ss-video[0].chromaSamplingType:0".to_string(),
            "a=x-ss-video[0].intraRefresh:0".to_string(),
        ];
        if cfg.recv_buffer_bytes > 0 {
            lines.push(format!(
                "a=x-sf-client.recvBufferBytes:{}",
                cfg.recv_buffer_bytes
            ));
        }
        lines.push(String::new());
        lines.join("\r\n")
    }

    /// Send `ANNOUNCE` with the stream config SDP. Arms the host's session so it
    /// will start streaming once the client pings the media ports. Must run after
    /// SETUP (needs the session id) and before PLAY.
    pub fn announce(&mut self, session_id: &str, cfg: &AnnounceConfig) -> crate::Result<()> {
        let deadline = Instant::now() + self.timeout;
        self.announce_until(session_id, cfg, deadline)
    }

    fn announce_until(
        &mut self,
        session_id: &str,
        cfg: &AnnounceConfig,
        deadline: Instant,
    ) -> crate::Result<()> {
        const GS: (&str, &str) = ("X-GS-ClientVersion", "14");
        let sdp = self.build_announce_sdp(cfg);
        let resp = self.request_until(
            "ANNOUNCE",
            None,
            &[
                ("Content-type", "application/sdp"),
                ("Session", session_id),
                GS,
            ],
            sdp.as_bytes(),
            deadline,
        )?;
        if resp.status != 200 {
            return Err(crate::Error::Protocol(format!(
                "ANNOUNCE: RTSP {} (SDP missing a mandatory attribute?)",
                resp.status
            )));
        }
        Ok(())
    }

    /// Walk the full RTSP handshake — `OPTIONS → DESCRIBE → SETUP×3 → ANNOUNCE →
    /// PLAY` — and return the session binding. The ANNOUNCE arms the host's
    /// session (without it, PLAY 200s but the host never streams). After this the
    /// host is ready to stream once the client pings the media ports.
    ///
    /// The constructor `timeout` is one cumulative deadline across all seven
    /// exchanges, not a per-request timeout. Direct callers that launched the
    /// app must size it for the full handshake and, on error, arrange
    /// host-session cancel/recovery themselves. Managed
    /// `StreamSession::start` performs confirmed-launch rollback cleanup
    /// automatically, except on typed resolver admission contention
    /// (`Error::ResolverContention`), where rollback is disarmed and the error
    /// is marked for `session::is_startup_attachment_rollback_skipped`;
    /// callers should reconcile host state (docs/protocol/04-applist-and-launch.md).
    pub fn handshake(&mut self, cfg: &AnnounceConfig) -> crate::Result<RtspSession> {
        const GS: (&str, &str) = ("X-GS-ClientVersion", "14");
        let target = self.target.clone();
        // One overall deadline spans every request and each request's
        // connect/write/read, so a host that stalls each reply individually
        // still cannot multiply the timeout across the seven-request exchange.
        let deadline = Instant::now() + self.timeout;

        self.request_until("OPTIONS", None, &[GS], b"", deadline)?;

        let describe = self.request_until("DESCRIBE", None, &[GS], b"", deadline)?;
        let sdp = SdpInfo::parse(&describe.body);

        let mut ports = StreamSetup::default();
        let mut session_id = String::new();
        let mut ping_payload = Vec::new();
        let mut control_connect_data = 0u32;

        // SETUP order matches Moonlight (video, audio, control). The host streams
        // to the address that pinged each stream's port, and pairs ports by SETUP
        // order — requesting audio first mis-binds video to the audio socket.
        for stream in ["video", "audio", "control"] {
            let uri = format!("{target}/streamid={stream}");
            let resp = self.request_until(
                "SETUP",
                Some(&uri),
                &[("Transport", "unicast;X-GS-ClientPort=50000-50001"), GS],
                b"",
                deadline,
            )?;
            if resp.status != 200 {
                return Err(crate::Error::Protocol(format!(
                    "SETUP {stream}: RTSP {}",
                    resp.status
                )));
            }
            let port = parse_server_port(resp.header("Transport"))?;
            match stream {
                "audio" => ports.audio_port = port,
                "video" => ports.video_port = port,
                _ => ports.control_port = port,
            }
            if let Some(s) = resp.header("Session") {
                session_id = s.split(';').next().unwrap_or(s).trim().to_string();
            }
            if let Some(p) = resp.header("X-SS-Ping-Payload") {
                // The client sends the header's **literal ASCII bytes** to the
                // media UDP ports — NOT hex-decoded. moonlight-common-c does
                // `memcpy(SS_PING.payload, header, strlen(header))` with
                // `strlen == sizeof(payload)` (16); the host registers the session
                // under those exact bytes and matches the client's ping against
                // them. [SOURCE: moonlight-common-c RtspConnection.c — structure]
                ping_payload = p.trim().as_bytes().to_vec();
            }
            if let Some(c) = resp.header("X-SS-Connect-Data") {
                control_connect_data = c.trim().parse().unwrap_or(0);
            }
        }

        // ANNOUNCE arms the session (the host won't stream without it).
        self.announce_until(&session_id, cfg, deadline)?;

        let play = self.request_until(
            "PLAY",
            None,
            &[("Session", session_id.as_str()), GS],
            b"",
            deadline,
        )?;
        if play.status != 200 {
            return Err(crate::Error::Protocol(format!(
                "PLAY: RTSP {}",
                play.status
            )));
        }

        Ok(RtspSession {
            session_id,
            ports,
            ping_payload,
            control_connect_data,
            sdp,
        })
    }
}

/// Parse `server_port=<n>` from an RTSP `Transport` header.
fn parse_server_port(transport: Option<&str>) -> crate::Result<u16> {
    let t = transport.ok_or_else(|| crate::Error::Protocol("SETUP: no Transport header".into()))?;
    t.split(';')
        .find_map(|p| p.trim().strip_prefix("server_port="))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| crate::Error::Protocol(format!("SETUP: no server_port in {t:?}")))
}

/// Socket wrapper that refreshes the OS read/write timeout with the remaining
/// request budget before every operation, so connect + request write +
/// response read share one overall deadline rather than per-call timeouts.
struct DeadlineStream {
    sock: std::net::TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> std::io::Result<Duration> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "RTSP request deadline exceeded",
            ));
        }
        Ok(self.deadline.saturating_duration_since(now))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.remaining()?;
        self.sock.set_read_timeout(Some(remaining))?;
        self.sock.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let remaining = self.remaining()?;
        self.sock.set_write_timeout(Some(remaining))?;
        self.sock.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let remaining = self.remaining()?;
        self.sock.set_write_timeout(Some(remaining))?;
        self.sock.flush()
    }
}

fn read_response<R: Read>(stream: &mut R) -> crate::Result<RtspResponse> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut scan_from = 0usize;

    let header_end = loop {
        if let Some(pos) = find_subslice(&buf[scan_from..], b"\r\n\r\n") {
            let sep = scan_from + pos;
            if sep > MAX_RTSP_HEADER_BYTES {
                return Err(crate::Error::Protocol(format!(
                    "RTSP: response headers exceed {MAX_RTSP_HEADER_BYTES} bytes"
                )));
            }
            break sep + 4;
        }
        if buf.len() > MAX_RTSP_HEADER_BYTES + 4 {
            return Err(crate::Error::Protocol(format!(
                "RTSP: response headers exceed {MAX_RTSP_HEADER_BYTES} bytes"
            )));
        }
        // Only scan the newly appended bytes plus a 3-byte overlap so the
        // terminator search stays linear in the response size.
        scan_from = buf.len().saturating_sub(3);
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(crate::Error::Protocol(
                "RTSP: connection closed before headers".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| crate::Error::Protocol(format!("RTSP: bad status line {status_line:?}")))?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            if k.eq_ignore_ascii_case("Content-Length") {
                content_length = v.parse().ok();
            }
            headers.push((k, v));
        }
    }

    if let Some(len) = content_length {
        if len > MAX_RTSP_BODY_BYTES {
            return Err(crate::Error::Protocol(format!(
                "RTSP: response body length {len} exceeds {MAX_RTSP_BODY_BYTES} bytes"
            )));
        }
    }

    // Sunshine omits Content-Length and closes the connection, so when it is
    // absent we read until EOF; when present we read exactly that many bytes.
    let mut body = buf[header_end..].to_vec();
    if body.len() > MAX_RTSP_BODY_BYTES {
        return Err(crate::Error::Protocol(format!(
            "RTSP: response body exceeds {MAX_RTSP_BODY_BYTES} bytes"
        )));
    }
    loop {
        if let Some(len) = content_length {
            if body.len() >= len {
                break;
            }
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        if body.len() + n > MAX_RTSP_BODY_BYTES {
            return Err(crate::Error::Protocol(format!(
                "RTSP: response body exceeds {MAX_RTSP_BODY_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    Ok(RtspResponse {
        status,
        headers,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn new_rejects_non_rtsp_url() {
        assert!(RtspClient::new("http://x", Duration::from_secs(1)).is_err());
    }

    #[test]
    fn resolver_admission_defaults_to_direct_rtsp_and_supports_managed_attachment() {
        let standalone = RtspClient::new("rtsp://127.0.0.1:48010", Duration::from_secs(1)).unwrap();
        assert_eq!(standalone.resolver, ResolverAdmission::DirectRtsp);
        let managed = RtspClient::new_with_admission(
            "rtsp://127.0.0.1:48010",
            Duration::from_secs(1),
            ResolverAdmission::StartupAttachment,
        )
        .unwrap();
        assert_eq!(managed.resolver, ResolverAdmission::StartupAttachment);
    }

    #[test]
    fn new_parses_host_port() {
        let c = RtspClient::new("rtsp://127.0.0.1:48010", Duration::from_secs(1)).unwrap();
        assert_eq!(c.target(), "rtsp://127.0.0.1:48010");
        assert_eq!(c.next_cseq(), 1);
    }

    /// The receive-buffer attribute appears only when a size is given, so a
    /// default announce is byte-for-byte what it was.
    #[test]
    fn announce_states_the_receive_buffer_only_when_known() {
        let c = RtspClient::new("rtsp://127.0.0.1:48010", Duration::from_secs(1)).unwrap();
        let plain = c.build_announce_sdp(&AnnounceConfig::default());
        assert!(!plain.contains("x-sf-client"));
        assert!(plain.ends_with("a=x-ss-video[0].intraRefresh:0\r\n"));
        let with = c.build_announce_sdp(&AnnounceConfig {
            recv_buffer_bytes: 4_194_304,
            ..AnnounceConfig::default()
        });
        assert!(with.ends_with("a=x-sf-client.recvBufferBytes:4194304\r\n"));
        assert_eq!(
            with.replace("a=x-sf-client.recvBufferBytes:4194304\r\n", ""),
            plain
        );
    }

    #[test]
    fn read_response_parses_and_bounds_responses() {
        let mut ok = std::io::Cursor::new(
            b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 2\r\n\r\nhi".to_vec(),
        );
        let resp = read_response(&mut ok).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hi");

        let big_header = format!(
            "RTSP/1.0 200 OK\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_RTSP_HEADER_BYTES + 1)
        );
        let mut hdr = std::io::Cursor::new(big_header.into_bytes());
        assert!(read_response(&mut hdr).is_err());

        let declared_too_big = format!(
            "RTSP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_RTSP_BODY_BYTES + 1
        );
        let mut body = std::io::Cursor::new(declared_too_big.into_bytes());
        assert!(read_response(&mut body).is_err());
    }

    #[test]
    fn request_with_expired_deadline_maps_to_timed_out_io() {
        let mut c = RtspClient::new("rtsp://127.0.0.1:1", Duration::ZERO).unwrap();
        let err = c.request("OPTIONS", None, &[], b"").unwrap_err();
        match err {
            crate::Error::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected timed-out io error, got {other:?}"),
        }
    }

    #[test]
    fn handshake_bounds_all_requests_with_one_deadline() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let server = std::thread::spawn(move || {
            let reply = b"RTSP/1.0 200 OK\r\nTransport: server_port=48000\r\nSession: test\r\nContent-Length: 0\r\n\r\n";
            while !server_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let mut request = [0u8; 512];
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = sock.read(&mut request);
                        // Each reply is within the per-request timeout, but all
                        // seven combined exceed the shared handshake deadline.
                        std::thread::sleep(Duration::from_millis(60));
                        let _ = sock.write_all(reply);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut client = RtspClient::new(&format!("rtsp://{addr}"), Duration::from_millis(250))
            .expect("rtsp client");
        let started = Instant::now();
        let result = client.handshake(&AnnounceConfig::default());
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        server.join().expect("server thread");

        assert!(
            result.is_err(),
            "shared handshake deadline must stop a slow trickle of valid replies"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "handshake must finish near the shared deadline, took {elapsed:?}"
        );
    }

    #[test]
    fn parse_server_port_from_transport() {
        assert_eq!(parse_server_port(Some("server_port=48000")).unwrap(), 48000);
        assert_eq!(
            parse_server_port(Some("unicast;server_port=47998")).unwrap(),
            47998
        );
        assert!(parse_server_port(None).is_err());
        assert!(parse_server_port(Some("unicast")).is_err());
    }

    /// Golden test: the real captured DESCRIBE SDP parses to the expected flags.
    #[test]
    fn parses_real_describe_sdp_fixture() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/rtsp/describe-sdp.bin"
        );
        let fx = starfire_testkit::Fixture::load(path).expect("load sdp fixture");
        assert_eq!(fx.meta.layer, "rtsp/describe-sdp");

        let sdp = SdpInfo::parse(&fx.bytes);
        assert_eq!(sdp.feature_flags, 3);
        assert_eq!(sdp.encryption_supported, 5);
        assert_eq!(sdp.encryption_requested, 1);
        assert!(sdp.encryption_required());
        assert_eq!(sdp.surround_params.len(), 6);
        assert_eq!(sdp.surround_params[0], "21101");
    }
}
