// SPDX-License-Identifier: Apache-2.0
//! Discovery & host management — docs/protocol/01-discovery.md.
//! Derived from protocol observation against Sunshine 2026.516.143833. Clean-room.
//!
//! F1: manual host entry + a reachability/pair-status probe of `/serverinfo` over
//! plaintext HTTP (47989). mDNS `_nvstream._tcp` browse is still TODO (needs a
//! capture mechanism on Windows to freeze its fixture). The HTTP probe is a tiny
//! std-only client — the unauthenticated endpoint needs no TLS, so no HTTP/TLS
//! dependency enters the tree yet.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::serverinfo::ServerInfo;

/// Conventional Sunshine ports (defaults; the host may override). [CAPTURE-LOCKED]
pub const DEFAULT_HTTP_PORT: u16 = 47989;
pub const DEFAULT_HTTPS_PORT: u16 = 47984;

/// mDNS service type Sunshine advertises. [CAPTURE-LOCKED] — confirm against a
/// real mDNS capture before relying on the exact string.
pub const MDNS_SERVICE: &str = "_nvstream._tcp.local.";

/// A host to probe: an address plus the plaintext HTTP control port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAddress {
    pub host: String,
    pub http_port: u16,
}

impl HostAddress {
    /// Parse manual entry: `host`, `host:port`, `[v6]`, or `[v6]:port`.
    pub fn parse(input: &str) -> crate::Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(crate::Error::Protocol("empty host".into()));
        }

        // Bracketed IPv6 literal, optionally with a port.
        if let Some(rest) = input.strip_prefix('[') {
            let (addr, after) = rest
                .split_once(']')
                .ok_or_else(|| crate::Error::Protocol("unterminated IPv6 literal".into()))?;
            let http_port = match after.strip_prefix(':') {
                Some(p) => parse_port(p)?,
                None if after.is_empty() => DEFAULT_HTTP_PORT,
                None => return Err(crate::Error::Protocol("junk after IPv6 literal".into())),
            };
            return Ok(Self {
                host: addr.to_string(),
                http_port,
            });
        }

        // `host:port` only when there is exactly one colon (else it's a bare v6).
        match input.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') && !h.is_empty() => Ok(Self {
                host: h.to_string(),
                http_port: parse_port(p)?,
            }),
            _ => Ok(Self {
                host: input.to_string(),
                http_port: DEFAULT_HTTP_PORT,
            }),
        }
    }
}

fn parse_port(s: &str) -> crate::Result<u16> {
    s.parse()
        .map_err(|_| crate::Error::Protocol(format!("invalid port {s:?}")))
}

/// Maximum HTTP response header size (excluding the terminating `\r\n\r\n`).
/// 64 KiB is well above the headers of the small GameStream XML endpoints while
/// bounding memory use by a hostile or broken peer.
pub const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Maximum HTTP response body size (16 MiB). Covers the largest XML response
/// (`/applist`, `/launch`) with ample headroom without allowing unbounded reads.
pub const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// A minimal HTTP/1.1 response: status code + body bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Probe a host: GET `/serverinfo` over HTTP and parse it. This is how we decide
/// pair vs connect and surface reachability (docs/protocol/01).
pub fn probe(address: &HostAddress) -> crate::Result<ServerInfo> {
    let resp = http_get(
        &address.host,
        address.http_port,
        "/serverinfo",
        Duration::from_secs(5),
    )?;
    if resp.status != 200 {
        return Err(crate::Error::Protocol(format!(
            "/serverinfo returned HTTP {}",
            resp.status
        )));
    }
    ServerInfo::parse(&resp.body)
}

/// Resolve `host:port` and connect, trying every resolved address within a
/// single `timeout` budget (so address fallback cannot multiply the connect
/// budget). Returns the last error only if no address succeeds.
pub(crate) fn connect_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
) -> crate::Result<TcpStream> {
    connect_until(host, port, Instant::now() + timeout)
}

/// Which bounded resolver admission pool a hostname lookup uses.
///
/// Managed startup pre-launch (stale cancel / launch), managed post-confirmation
/// startup attachment (RTSP connect / endpoint resolve), direct paired-client
/// HTTP/RTSP attachment, established teardown, startup/rollback cleanup, and
/// direct timed cancels each get their own bounded pool so stuck shared
/// probes/lookups or other classes cannot consume every slot and starve a
/// healthy direct/startup workflow or established session teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolverAdmission {
    Shared,
    StartupPreLaunch,
    StartupAttachment,
    DirectPaired,
    DirectRtsp,
    EstablishedTeardownCancel,
    StartupCancel,
    DirectCancel,
}

/// Resolve and connect to every address within a caller-supplied overall
/// deadline (so callers can share one budget across resolution, connect, and
/// later I/O). A stalled resolver thread is detached on timeout because the OS
/// resolver call itself cannot be cancelled; detached workers are bounded
/// process-wide by `ResolverLimiter` (see the tradeoff there). Direct IP
/// literals bypass resolution, resolver capacity admission, and that
/// contention.
pub(crate) fn connect_until(host: &str, port: u16, deadline: Instant) -> crate::Result<TcpStream> {
    connect_until_with_admission(host, port, deadline, ResolverAdmission::Shared)
}

/// Like [`connect_until`] but selects the bounded resolver admission pool
/// (`Shared` for normal lifecycle lookups; the cancel classes are isolated
/// from shared lookups and from each other).
pub(crate) fn connect_until_with_admission(
    host: &str,
    port: u16,
    deadline: Instant,
    admission: ResolverAdmission,
) -> crate::Result<TcpStream> {
    if Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("timed out before resolving {host}:{port}"),
        )
        .into());
    }
    let (addrs, contended) = resolve_until_internal(host, port, deadline, admission)?;
    if addrs.is_empty() {
        return Err(crate::Error::Protocol(format!(
            "could not resolve {host}:{port}"
        )));
    }
    match try_connect_addrs(&addrs, deadline, |addr, remaining| {
        TcpStream::connect_timeout(&addr, remaining)
    }) {
        Ok(stream) => Ok(stream),
        Err(e) => Err(connection_error_after_slot(host, port, contended, e)),
    }
}

/// Process-wide caps on detached OS resolver workers. `to_socket_addrs` runs
/// a blocking OS resolution call that cannot be cancelled; a timed-out lookup
/// leaves its worker detached until the OS call eventually returns. Capping
/// concurrent workers bounds how many such threads can accumulate process-wide.
/// Capacity acquisition waits only until the caller's overall deadline and
/// maps expiry to `TimedOut`.
///
/// Shared lifecycle lookups, managed startup pre-launch (stale cancel +
/// `/launch`), managed post-confirmation startup attachment (RTSP connect and
/// startup endpoint resolution), direct paired-client HTTP, standalone public
/// `RtspClient` connect, established teardown `/cancel`, startup/rollback
/// cleanup `/cancel`, and direct timed `/cancel` each use separate pools.
/// Pre-launch and post-confirmation attachment have distinct pools so stalled
/// managed pre-launch lookups on other targets cannot consume all attachment
/// slots and fail a healthy confirmed launch after it is already running;
/// direct paired HTTP, standalone RTSP, and cancels are isolated as well. No
/// class consumes another's slots, and total detached workers are bounded by
/// the sum of all pool caps.
///
/// Tradeoff / residual: bounding detached workers turns stalls into admission
/// contention within the affected pool. If all `MAX_CONCURRENT_RESOLVERS`
/// shared lookups are stuck, a subsequent healthy shared hostname lookup can
/// wait for a slot until its deadline and fail `TimedOut` without ever starting
/// its resolver call. Startup pre-launch/attachment, direct paired/RTSP,
/// established teardown, startup-cancel, and direct-cancel each have their own
/// pools so shared or other-class stalls do not block them; if all slots in one
/// of those pools are themselves stuck, another lookup in that same class can
/// still time out the same way. Slot-wait deadline expiry, and timeouts after
/// a contended slot acquisition consumed the remaining budget, are reported as
/// `Error::ResolverContention` so managed startup can distinguish admission
/// exhaustion from a target lookup/connect failure and avoid rolling back a
/// healthy confirmed launch. A slot is released only when the blocking OS
/// resolver call returns, and waiting for a slot never extends beyond the
/// caller's overall deadline (so the connect timeline stays bounded). Direct IP
/// literals bypass resolution entirely and take neither a slot nor any of this
/// admission contention.
///
/// There is no low-risk cancellation or fairness fix with std-only blocking
/// resolution: stalled workers cannot be preempted, the limiter cannot tell a
/// stuck lookup from a healthy one before the OS returns, and allowing overflow
/// workers or an inline fallback would either reintroduce unbounded worker
/// growth or let one blocking call exceed the caller's deadline. Callers that
/// need guaranteed lookup progress should prefer IP literals where possible.
const MAX_CONCURRENT_RESOLVERS: usize = 8;
/// Separate bounded pool for managed startup pre-launch resolution
/// (stale-session cancel + `/launch`) so those lookups cannot consume the
/// post-confirmation attachment pool of another target.
const MAX_CONCURRENT_STARTUP_PRELAUNCH_RESOLVERS: usize = 2;
/// Separate bounded pool for managed post-confirmation startup attachment
/// resolution (RTSP connect and endpoint resolution) so shared discovery/probe,
/// standalone `RtspClient`, or other-target pre-launch lookups cannot starve a
/// confirmed healthy launch's attachment.
const MAX_CONCURRENT_STARTUP_ATTACHMENT_RESOLVERS: usize = 2;
/// Separate bounded pool for direct paired-client ordinary host requests
/// (launch/serverinfo/applist/resume/cancel), isolated from shared discovery
/// probes and from managed startup/direct-RTSP attachment.
const MAX_CONCURRENT_DIRECT_PAIRED_RESOLVERS: usize = 2;
/// Separate bounded pool for standalone/public `RtspClient` connections,
/// isolated from shared discovery probes and from managed startup attachment.
const MAX_CONCURRENT_DIRECT_RTSP_RESOLVERS: usize = 2;
/// Separate bounded pool for established-session teardown `/cancel` hostname
/// resolution so shared/startup/rollback/direct-cancel pressure cannot starve it.
const MAX_CONCURRENT_ESTABLISHED_TEARDOWN_CANCEL_RESOLVERS: usize = 2;
/// Separate bounded pool for startup/rollback cleanup `/cancel` lookups.
const MAX_CONCURRENT_STARTUP_CANCEL_RESOLVERS: usize = 2;
/// Separate bounded pool for direct/public timed `/cancel` lookups.
const MAX_CONCURRENT_DIRECT_CANCEL_RESOLVERS: usize = 2;

struct ResolverLimiter {
    limit: usize,
    in_flight: std::sync::Mutex<usize>,
    wake: std::sync::Condvar,
}

impl ResolverLimiter {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            in_flight: std::sync::Mutex::new(0),
            wake: std::sync::Condvar::new(),
        }
    }

    fn acquire(&self, host: &str, port: u16, deadline: Instant) -> crate::Result<ResolverSlot<'_>> {
        let mut in_flight = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        let mut waited_for_slot = false;
        loop {
            let now = Instant::now();
            if now >= deadline {
                if waited_for_slot {
                    return Err(resolver_contention_error(
                        host,
                        port,
                        "slot wait exhausted the deadline",
                    ));
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("hostname resolution timed out for {host}:{port}"),
                )
                .into());
            }
            if *in_flight < self.limit {
                *in_flight += 1;
                return Ok(ResolverSlot {
                    limiter: self,
                    contended: waited_for_slot,
                });
            }
            waited_for_slot = true;
            let remaining = deadline.saturating_duration_since(now);
            let (guard, _) = self
                .wake
                .wait_timeout(in_flight, remaining)
                .unwrap_or_else(|e| e.into_inner());
            in_flight = guard;
        }
    }

    fn release(&self) {
        let mut in_flight = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        *in_flight = in_flight.saturating_sub(1);
        // Wake all waiters so a waiter whose own deadline just expired cannot
        // consume the only notification while a live waiter could take the slot.
        self.wake.notify_all();
    }
}

struct ResolverSlot<'a> {
    limiter: &'a ResolverLimiter,
    contended: bool,
}

impl Drop for ResolverSlot<'_> {
    fn drop(&mut self) {
        self.limiter.release();
    }
}

fn resolver_contention_error(host: &str, port: u16, detail: &str) -> crate::Error {
    crate::Error::ResolverContention(format!("{host}:{port}: {detail}"))
}

fn resolution_timeout_error(host: &str, port: u16, contended: bool) -> crate::Error {
    if contended {
        resolver_contention_error(
            host,
            port,
            "contended slot exhausted remaining lookup budget",
        )
    } else {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("hostname resolution timed out for {host}:{port}"),
        )
        .into()
    }
}

fn connection_error_after_slot(
    host: &str,
    port: u16,
    contended: bool,
    error: std::io::Error,
) -> crate::Error {
    if contended
        && matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        )
    {
        resolver_contention_error(
            host,
            port,
            "contended slot exhausted remaining connect budget",
        )
    } else {
        error.into()
    }
}

/// Whether `error` is genuine resolver admission contention (typed cause)
/// rather than a target lookup/connect failure.
pub(crate) fn is_resolver_admission_contention(error: &crate::Error) -> bool {
    matches!(error, crate::Error::ResolverContention(_))
}

fn resolver_limiter(admission: ResolverAdmission) -> &'static ResolverLimiter {
    match admission {
        ResolverAdmission::Shared => {
            static LIMITER: std::sync::OnceLock<ResolverLimiter> = std::sync::OnceLock::new();
            LIMITER.get_or_init(|| ResolverLimiter::new(MAX_CONCURRENT_RESOLVERS))
        }
        ResolverAdmission::StartupPreLaunch => {
            static LIMITER: std::sync::OnceLock<ResolverLimiter> = std::sync::OnceLock::new();
            LIMITER.get_or_init(|| ResolverLimiter::new(MAX_CONCURRENT_STARTUP_PRELAUNCH_RESOLVERS))
        }
        ResolverAdmission::StartupAttachment => {
            static LIMITER: std::sync::OnceLock<ResolverLimiter> = std::sync::OnceLock::new();
            LIMITER
                .get_or_init(|| ResolverLimiter::new(MAX_CONCURRENT_STARTUP_ATTACHMENT_RESOLVERS))
        }
        ResolverAdmission::DirectPaired => {
            static LIMITER: std::sync::OnceLock<ResolverLimiter> = std::sync::OnceLock::new();
            LIMITER.get_or_init(|| ResolverLimiter::new(MAX_CONCURRENT_DIRECT_PAIRED_RESOLVERS))
        }
        ResolverAdmission::DirectRtsp => {
            static LIMITER: std::sync::OnceLock<ResolverLimiter> = std::sync::OnceLock::new();
            LIMITER.get_or_init(|| ResolverLimiter::new(MAX_CONCURRENT_DIRECT_RTSP_RESOLVERS))
        }
        ResolverAdmission::EstablishedTeardownCancel => {
            static LIMITER: std::sync::OnceLock<ResolverLimiter> = std::sync::OnceLock::new();
            LIMITER.get_or_init(|| {
                ResolverLimiter::new(MAX_CONCURRENT_ESTABLISHED_TEARDOWN_CANCEL_RESOLVERS)
            })
        }
        ResolverAdmission::StartupCancel => {
            static LIMITER: std::sync::OnceLock<ResolverLimiter> = std::sync::OnceLock::new();
            LIMITER.get_or_init(|| ResolverLimiter::new(MAX_CONCURRENT_STARTUP_CANCEL_RESOLVERS))
        }
        ResolverAdmission::DirectCancel => {
            static LIMITER: std::sync::OnceLock<ResolverLimiter> = std::sync::OnceLock::new();
            LIMITER.get_or_init(|| ResolverLimiter::new(MAX_CONCURRENT_DIRECT_CANCEL_RESOLVERS))
        }
    }
}

/// Resolve `host:port` to every address within `deadline`, using the shared
/// process-wide bounded resolver limiter. Direct IP literals bypass resolution
/// and the limiter, returning immediately even if the deadline has passed.
pub(crate) fn resolve_until(
    host: &str,
    port: u16,
    deadline: Instant,
) -> crate::Result<Vec<SocketAddr>> {
    resolve_until_with_admission(host, port, deadline, ResolverAdmission::Shared)
}

/// Like [`resolve_until`] but selects the bounded resolver admission pool.
pub(crate) fn resolve_until_with_admission(
    host: &str,
    port: u16,
    deadline: Instant,
    admission: ResolverAdmission,
) -> crate::Result<Vec<SocketAddr>> {
    resolve_until_internal(host, port, deadline, admission).map(|(addrs, _)| addrs)
}

fn resolve_until_internal(
    host: &str,
    port: u16,
    deadline: Instant,
    admission: ResolverAdmission,
) -> crate::Result<(Vec<SocketAddr>, bool)> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok((vec![SocketAddr::new(ip, port)], false));
    }
    if Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("timed out before resolving {host}:{port}"),
        )
        .into());
    }
    let slot = resolver_limiter(admission).acquire(host, port, deadline)?;
    let contended = slot.contended;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let host_owned = host.to_string();
    let _resolver = std::thread::Builder::new()
        .name("starfire-resolve".into())
        .spawn(move || {
            let result = (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|it| it.collect::<Vec<_>>());
            drop(slot);
            let _ = tx.send(result);
        })
        .map_err(crate::Error::from)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(Ok(addrs)) => Ok((addrs, contended)),
        Ok(Err(e)) => Err(e.into()),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(resolution_timeout_error(host, port, contended))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("hostname resolution failed for {host}:{port}"),
        )
        .into()),
    }
}

fn try_connect_addrs<T, F>(
    addrs: &[SocketAddr],
    deadline: Instant,
    mut connect: F,
) -> std::io::Result<T>
where
    F: FnMut(SocketAddr, Duration) -> std::io::Result<T>,
{
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no resolved addresses",
        ));
    }
    let mut last_err = None;
    for &addr in addrs {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connection timed out before all addresses were tried",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        match connect(addr, remaining) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out")
    }))
}

/// Issue a one-shot `GET` and read the full response (server closes the
/// connection). Std-only; for the unauthenticated HTTP control port.
pub fn http_get(
    host: &str,
    port: u16,
    path: &str,
    timeout: Duration,
) -> crate::Result<HttpResponse> {
    let mut stream = connect_with_timeout(host, port, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: starfire\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;

    read_http_response(&mut stream, false)
}

/// Read a full `Connection: close` HTTP response with header/body size caps.
/// `tolerate_unexpected_eof` preserves the HTTPS behavior where a peer that
/// closes without a TLS `close_notify` still yields any complete response read.
pub(crate) fn read_http_response<R: Read>(
    stream: &mut R,
    tolerate_unexpected_eof: bool,
) -> crate::Result<HttpResponse> {
    read_http_response_limited(
        stream,
        MAX_HTTP_HEADER_BYTES,
        MAX_HTTP_BODY_BYTES,
        tolerate_unexpected_eof,
    )
}

fn read_http_response_limited<R: Read>(
    stream: &mut R,
    max_header: usize,
    max_body: usize,
    tolerate_unexpected_eof: bool,
) -> crate::Result<HttpResponse> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut scan_from = 0usize;

    loop {
        if header_end.is_none() {
            if let Some(pos) = find_subslice(&raw[scan_from..], b"\r\n\r\n") {
                let sep = scan_from + pos;
                if sep > max_header {
                    return Err(crate::Error::Protocol(format!(
                        "HTTP response headers exceed {max_header} bytes"
                    )));
                }
                content_length = parse_content_length(&raw[..sep])?;
                if let Some(len) = content_length {
                    if len > max_body {
                        return Err(crate::Error::Protocol(format!(
                            "HTTP response body length {len} exceeds {max_body} bytes"
                        )));
                    }
                }
                header_end = Some(sep + 4);
            } else {
                if raw.len() > max_header + 4 {
                    return Err(crate::Error::Protocol(format!(
                        "HTTP response headers exceed {max_header} bytes"
                    )));
                }
                scan_from = raw.len().saturating_sub(3);
            }
        }
        if let Some(end) = header_end {
            let body_len = raw.len().saturating_sub(end);
            if let Some(len) = content_length {
                if body_len >= len {
                    return finish_http_response(raw, header_end, content_length);
                }
            }
            if body_len > max_body {
                return Err(crate::Error::Protocol(format!(
                    "HTTP response body exceeds {max_body} bytes"
                )));
            }
        }

        let n = match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                if http_response_complete(&raw, header_end, content_length) {
                    return finish_http_response(raw, header_end, content_length);
                }
                return Err(e.into());
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    && tolerate_unexpected_eof
                    && !raw.is_empty() =>
            {
                break;
            }
            Err(e) => return Err(e.into()),
        };
        raw.extend_from_slice(&tmp[..n]);
    }
    finish_http_response(raw, header_end, content_length)
}

fn http_response_complete(
    raw: &[u8],
    header_end: Option<usize>,
    content_length: Option<usize>,
) -> bool {
    match (header_end, content_length) {
        (Some(end), Some(len)) => raw.len().saturating_sub(end) >= len,
        _ => false,
    }
}

fn finish_http_response(
    mut raw: Vec<u8>,
    header_end: Option<usize>,
    content_length: Option<usize>,
) -> crate::Result<HttpResponse> {
    if let (Some(end), Some(len)) = (header_end, content_length) {
        let body_len = raw.len().saturating_sub(end);
        if body_len < len {
            return Err(crate::Error::Protocol(format!(
                "HTTP response body truncated: got {body_len} of {len} bytes"
            )));
        }
        raw.truncate(end + len);
    }
    parse_http_response(&raw)
}

fn parse_content_length(header: &[u8]) -> crate::Result<Option<usize>> {
    let mut content_length = None;
    for line in header.split(|&b| b == b'\n') {
        let line = if line.ends_with(b"\r") {
            &line[..line.len() - 1]
        } else {
            line
        };
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = line[..colon].trim_ascii();
        if !name.eq_ignore_ascii_case(b"content-length") {
            continue;
        }
        let value = line[colon + 1..].trim_ascii();
        let text = std::str::from_utf8(value)
            .map_err(|_| crate::Error::Protocol("Content-Length is not UTF-8".into()))?;
        let len: usize = text
            .parse()
            .map_err(|_| crate::Error::Protocol(format!("invalid Content-Length: {text:?}")))?;
        if let Some(prev) = content_length {
            if prev != len {
                return Err(crate::Error::Protocol(
                    "conflicting Content-Length headers".into(),
                ));
            }
        }
        content_length = Some(len);
    }
    Ok(content_length)
}

/// Parse a raw HTTP/1.1 response into status + body. Pure (no I/O), so it is unit
/// tested directly. Assumes `Connection: close` (body = everything after the
/// header terminator); good enough for `/serverinfo`.
pub fn parse_http_response(raw: &[u8]) -> crate::Result<HttpResponse> {
    let sep = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| crate::Error::Protocol("no header/body separator in response".into()))?;
    if sep > MAX_HTTP_HEADER_BYTES {
        return Err(crate::Error::Protocol(format!(
            "HTTP response headers exceed {MAX_HTTP_HEADER_BYTES} bytes"
        )));
    }
    if raw.len() - (sep + 4) > MAX_HTTP_BODY_BYTES {
        return Err(crate::Error::Protocol(format!(
            "HTTP response body exceeds {MAX_HTTP_BODY_BYTES} bytes"
        )));
    }
    let header = &raw[..sep];
    let body = raw[sep + 4..].to_vec();

    let status_line = header
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .unwrap_or(header);
    let status_line = std::str::from_utf8(status_line)
        .map_err(|_| crate::Error::Protocol("non-UTF8 status line".into()))?;
    // "HTTP/1.1 200 OK" -> the second whitespace-separated token is the code.
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| crate::Error::Protocol(format!("bad status line: {status_line:?}")))?;

    Ok(HttpResponse { status, body })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    struct ScriptedReader {
        chunks: std::collections::VecDeque<std::io::Result<Vec<u8>>>,
        reads: usize,
    }

    impl ScriptedReader {
        fn new(chunks: Vec<std::io::Result<Vec<u8>>>) -> Self {
            Self {
                chunks: chunks.into_iter().collect(),
                reads: 0,
            }
        }
    }

    impl std::io::Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            match self.chunks.pop_front() {
                Some(Ok(chunk)) => {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.chunks.push_front(Ok(chunk[n..].to_vec()));
                    }
                    Ok(n)
                }
                Some(Err(e)) => Err(e),
                None => Ok(0),
            }
        }
    }

    #[test]
    fn connect_addrs_uses_fallback_within_budget() {
        let addrs: Vec<std::net::SocketAddr> = vec![
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        ];
        let timeout = Duration::from_secs(60);
        let deadline = Instant::now() + timeout;
        let mut tried = Vec::new();
        let mut remaining = Vec::new();
        let result = try_connect_addrs(&addrs, deadline, |addr, left| {
            tried.push(addr);
            remaining.push(left);
            if tried.len() == 1 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "refused",
                ))
            } else {
                Ok(42u8)
            }
        })
        .unwrap();
        assert_eq!(result, 42);
        assert_eq!(tried, addrs);
        assert!(remaining[0] <= timeout);
        assert!(remaining[1] <= remaining[0]);
        assert!(remaining[1] > Duration::ZERO);

        let mut single_calls = 0;
        let value = try_connect_addrs(
            &addrs[..1],
            Instant::now() + Duration::from_secs(60),
            |_, left| {
                single_calls += 1;
                assert!(left > Duration::ZERO && left <= timeout);
                Ok::<_, std::io::Error>(7u8)
            },
        )
        .unwrap();
        assert_eq!(value, 7);
        assert_eq!(single_calls, 1);
    }

    #[test]
    fn connect_addrs_returns_last_error_or_timeout() {
        let addrs: Vec<std::net::SocketAddr> = vec![
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        ];
        let err = try_connect_addrs(
            &addrs,
            Instant::now() + Duration::from_secs(60),
            |addr, _| {
                let kind = if addr.port() == 1 {
                    std::io::ErrorKind::ConnectionRefused
                } else {
                    std::io::ErrorKind::ConnectionReset
                };
                Err::<(), _>(std::io::Error::new(kind, format!("port {}", addr.port())))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(err.to_string().contains("port 2"));

        let mut calls = 0;
        let err = try_connect_addrs(&addrs, Instant::now(), |_, _| {
            calls += 1;
            Ok::<(), std::io::Error>(())
        })
        .unwrap_err();
        assert_eq!(calls, 0);
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn connect_until_rejects_expired_deadline_before_resolve() {
        let err = connect_until(
            "definitely-does-not-resolve.invalid",
            1,
            Instant::now() - Duration::from_millis(1),
        )
        .unwrap_err();
        match err {
            crate::Error::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected timed-out io error, got {other:?}"),
        }
    }

    #[test]
    fn resolver_limiter_bounds_workers_and_reports_typed_contention() {
        let limiter = ResolverLimiter::new(1);
        let first = limiter
            .acquire(
                "first.invalid",
                47984,
                Instant::now() + Duration::from_secs(1),
            )
            .expect("first resolver slot");
        let started = Instant::now();
        let err = match limiter.acquire(
            "second.invalid",
            47984,
            Instant::now() + Duration::from_millis(50),
        ) {
            Ok(_) => panic!("slot acquisition must not exceed the cap"),
            Err(e) => e,
        };
        match &err {
            crate::Error::ResolverContention(message) => {
                assert!(message.contains("second.invalid"));
            }
            other => panic!("expected typed resolver contention, got {other:?}"),
        }
        assert!(
            is_resolver_admission_contention(&err),
            "slot-wait deadline expiry must be distinguishable as admission contention"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "slot wait must end at the caller deadline"
        );
        let expired = crate::Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "hostname resolution timed out for x:1",
        ));
        assert!(!is_resolver_admission_contention(&expired));
        let spoofed =
            crate::Error::Protocol("RTSP/1.0 resolver admission capacity exhausted".into());
        assert!(
            !is_resolver_admission_contention(&spoofed),
            "diagnostic text from a peer must not spoof admission contention"
        );
        let immediate = match limiter.acquire(
            "immediate.invalid",
            1,
            Instant::now() - Duration::from_millis(1),
        ) {
            Ok(_) => panic!("expired deadline must fail before waiting for a slot"),
            Err(e) => e,
        };
        assert!(matches!(immediate, crate::Error::Io(_)));
        assert!(!is_resolver_admission_contention(&immediate));

        let lookup_contention = resolution_timeout_error("x.invalid", 1, true);
        assert!(is_resolver_admission_contention(&lookup_contention));
        let lookup_timeout = resolution_timeout_error("x.invalid", 1, false);
        assert!(!is_resolver_admission_contention(&lookup_timeout));
        assert!(matches!(lookup_timeout, crate::Error::Io(_)));
        let connect_contention = connection_error_after_slot(
            "x.invalid",
            1,
            true,
            std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"),
        );
        assert!(is_resolver_admission_contention(&connect_contention));
        let connect_refused = connection_error_after_slot(
            "x.invalid",
            1,
            true,
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"),
        );
        assert!(!is_resolver_admission_contention(&connect_refused));
        let uncontended_timeout = connection_error_after_slot(
            "x.invalid",
            1,
            false,
            std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"),
        );
        assert!(!is_resolver_admission_contention(&uncontended_timeout));
        drop(first);
        let released = limiter
            .acquire(
                "third.invalid",
                47984,
                Instant::now() + Duration::from_secs(1),
            )
            .expect("released resolver slot");
        drop(released);

        // Direct IP literals still bypass resolver workers/capacity (and keep
        // their direct-address result even when the deadline has expired).
        let direct: Vec<SocketAddr> = resolve_until("127.0.0.1", 47984, Instant::now())
            .expect("direct IP bypasses resolution");
        let expected: SocketAddr = "127.0.0.1:47984".parse().unwrap();
        assert_eq!(direct, vec![expected]);
        for admission in [
            ResolverAdmission::StartupPreLaunch,
            ResolverAdmission::StartupAttachment,
            ResolverAdmission::DirectPaired,
            ResolverAdmission::DirectRtsp,
            ResolverAdmission::EstablishedTeardownCancel,
            ResolverAdmission::StartupCancel,
            ResolverAdmission::DirectCancel,
        ] {
            let direct_cancel =
                resolve_until_with_admission("127.0.0.1", 47984, Instant::now(), admission)
                    .expect("direct IP bypasses cancel resolver admission too");
            assert_eq!(direct_cancel, vec![expected]);
        }
    }

    #[test]
    fn resolver_admission_uses_separate_bounded_pools() {
        let shared = resolver_limiter(ResolverAdmission::Shared);
        let prelaunch = resolver_limiter(ResolverAdmission::StartupPreLaunch);
        let attachment = resolver_limiter(ResolverAdmission::StartupAttachment);
        let paired = resolver_limiter(ResolverAdmission::DirectPaired);
        let rtsp = resolver_limiter(ResolverAdmission::DirectRtsp);
        let established = resolver_limiter(ResolverAdmission::EstablishedTeardownCancel);
        let startup = resolver_limiter(ResolverAdmission::StartupCancel);
        let direct = resolver_limiter(ResolverAdmission::DirectCancel);
        let pools = [
            shared,
            prelaunch,
            attachment,
            paired,
            rtsp,
            established,
            startup,
            direct,
        ];
        for (i, a) in pools.iter().enumerate() {
            for b in pools.iter().skip(i + 1) {
                assert!(!std::ptr::eq(*a, *b));
            }
        }
        assert_eq!(shared.limit, MAX_CONCURRENT_RESOLVERS);
        assert_eq!(prelaunch.limit, MAX_CONCURRENT_STARTUP_PRELAUNCH_RESOLVERS);
        assert_eq!(
            attachment.limit,
            MAX_CONCURRENT_STARTUP_ATTACHMENT_RESOLVERS
        );
        assert_eq!(paired.limit, MAX_CONCURRENT_DIRECT_PAIRED_RESOLVERS);
        assert_eq!(rtsp.limit, MAX_CONCURRENT_DIRECT_RTSP_RESOLVERS);
        assert_eq!(
            established.limit,
            MAX_CONCURRENT_ESTABLISHED_TEARDOWN_CANCEL_RESOLVERS
        );
        assert_eq!(startup.limit, MAX_CONCURRENT_STARTUP_CANCEL_RESOLVERS);
        assert_eq!(direct.limit, MAX_CONCURRENT_DIRECT_CANCEL_RESOLVERS);
    }

    #[test]
    fn host_address_parse_forms() {
        assert_eq!(
            HostAddress::parse("192.168.1.10").unwrap(),
            HostAddress {
                host: "192.168.1.10".into(),
                http_port: DEFAULT_HTTP_PORT
            }
        );
        assert_eq!(
            HostAddress::parse("192.168.1.10:48000").unwrap(),
            HostAddress {
                host: "192.168.1.10".into(),
                http_port: 48000
            }
        );
        assert_eq!(
            HostAddress::parse("[::1]:47989").unwrap(),
            HostAddress {
                host: "::1".into(),
                http_port: 47989
            }
        );
        assert_eq!(
            HostAddress::parse("[fe80::1]").unwrap(),
            HostAddress {
                host: "fe80::1".into(),
                http_port: DEFAULT_HTTP_PORT
            }
        );
        // Bare IPv6 (multiple colons, unbracketed) -> treated as host, default port.
        assert_eq!(HostAddress::parse("fe80::1").unwrap().host, "fe80::1");
        assert!(HostAddress::parse("host:notaport").is_err());
        assert!(HostAddress::parse("").is_err());
    }

    #[test]
    fn bounded_http_read_rejects_oversized_header_and_body() {
        let mut ok = std::io::Cursor::new(b"HTTP/1.1 200 OK\r\n\r\nhello".to_vec());
        let r = read_http_response_limited(&mut ok, 64, 64, false).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");

        let mut big_header =
            std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nX: 1234567890\r\n\r\n".to_vec());
        assert!(read_http_response_limited(&mut big_header, 16, 64, false).is_err());

        let mut big_body = std::io::Cursor::new(b"HTTP/1.1 200 OK\r\n\r\n0123456789".to_vec());
        assert!(read_http_response_limited(&mut big_body, 64, 4, false).is_err());
    }

    #[test]
    fn complete_content_length_response_survives_stall() {
        let mut reader = ScriptedReader::new(vec![
            Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n".to_vec()),
            Ok(b"hi".to_vec()),
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "stalled")),
        ]);
        let r = read_http_response(&mut reader, true).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hi");
        assert_eq!(reader.reads, 2);
    }

    #[test]
    fn incomplete_content_length_response_timeout_is_error() {
        let mut reader = ScriptedReader::new(vec![
            Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec()),
            Ok(b"hi".to_vec()),
            Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "stalled",
            )),
        ]);
        let err = read_http_response(&mut reader, true).unwrap_err();
        match err {
            crate::Error::Io(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
            }
            other => panic!("expected io error, got {other:?}"),
        }
        assert_eq!(reader.reads, 3);
    }

    #[test]
    fn content_length_is_validated_and_capped() {
        let mut bad = ScriptedReader::new(vec![Ok(
            b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n".to_vec(),
        )]);
        assert!(read_http_response(&mut bad, true).is_err());

        let mut big = ScriptedReader::new(vec![Ok(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec(),
        )]);
        assert!(read_http_response_limited(&mut big, 64, 4, true).is_err());
    }

    #[test]
    fn http_response_parsing() {
        let raw =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: 5\r\n\r\nhello";
        let r = parse_http_response(raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");

        let r404 = parse_http_response(b"HTTP/1.1 404 Not Found\r\n\r\n").unwrap();
        assert_eq!(r404.status, 404);
        assert!(r404.body.is_empty());

        assert!(parse_http_response(b"garbage").is_err());
    }

    /// Live probe against a locally-running Sunshine. Ignored by default (CI has
    /// no host); run with `cargo test -p starfire-core -- --ignored live_probe`
    /// while Sunshine is up on 47989.
    #[test]
    #[ignore = "requires a running Sunshine host on 127.0.0.1:47989"]
    fn live_probe_localhost() {
        let addr = HostAddress::parse("127.0.0.1").unwrap();
        let si = probe(&addr).expect("probe localhost serverinfo");
        assert_eq!(si.status_code, Some(200));
        assert!(si.https_port.is_some());
        println!(
            "live host: pair_status={:?} codec_mode={:?} state={:?}",
            si.pair_status, si.server_codec_mode_support, si.state
        );
    }
}
