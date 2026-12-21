// SPDX-License-Identifier: Apache-2.0
//! Minimal mTLS HTTPS client for the paired GameStream endpoints (F3+):
//! authenticated `/serverinfo`, `/applist`, `/launch` on 47984, and the host's
//! web API. Uses our client identity for TLS client auth (docs/protocol/02) and
//! **pins the host's certificate** (the one learned at pairing) rather than CA
//! validation — the right trust model for a self-signed, self-hosted peer.
//!
//! rustls with the `ring` provider; no global state (provider passed explicitly).

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

use crate::discovery::{read_http_response, HttpResponse, ResolverAdmission};

/// An mTLS HTTPS client bound to one client identity + (optionally) one pinned
/// host certificate.
pub struct HttpsClient {
    config: Arc<ClientConfig>,
}

/// A failed HTTPS request together with whether the request bytes may have
/// reached the host. Callers use this to tell a definite pre-write failure
/// (name/TLS setup, connect, handshake) apart from an ambiguous post-write
/// failure (request write started, response read failed), which matters for
/// non-idempotent actions like `/launch` (definitive rejection vs unconfirmed
/// commit for startup cleanup).
#[derive(Debug)]
pub(crate) struct RequestFailure {
    error: crate::Error,
    request_written: bool,
}

impl RequestFailure {
    pub(crate) fn not_sent(error: crate::Error) -> Self {
        Self {
            error,
            request_written: false,
        }
    }

    pub(crate) fn possibly_sent(error: crate::Error) -> Self {
        Self {
            error,
            request_written: true,
        }
    }

    pub(crate) fn was_request_written(&self) -> bool {
        self.request_written
    }

    pub(crate) fn into_error(self) -> crate::Error {
        self.error
    }
}

impl HttpsClient {
    /// Build a client with TLS client auth from the identity PEMs. If
    /// `pinned_host_cert_der` is `Some`, the host must present exactly that leaf
    /// certificate; if `None`, any host cert is accepted (dev/bring-up only —
    /// always pin in production).
    pub fn new(
        client_cert_pem: &str,
        client_key_pem: &str,
        pinned_host_cert_der: Option<Vec<u8>>,
    ) -> crate::Result<Self> {
        // ring has no post-quantum support yet. Moving to aws-lc-rs would swap the
        // whole TLS stack, so that is a separate decision, not a lint fix.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs = load_certs(client_cert_pem)?;
        let key = load_key(client_key_pem)?;

        let verifier = Arc::new(HostCertVerifier {
            pinned: pinned_host_cert_der.map(CertificateDer::from),
            schemes: provider
                .signature_verification_algorithms
                .supported_schemes(),
            provider: provider.clone(),
        });

        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(tls_err)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(certs, key)
            .map_err(tls_err)?;

        // Sunshine's TLS rejects resumed sessions (sends an InternalError alert on
        // the 2nd connection), so each request gets a fresh full handshake.
        config.resumption = rustls::client::Resumption::disabled();

        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Issue a one-shot `GET` over mTLS and read the full response. `timeout`
    /// is one overall deadline spanning connect, request write, and all reads.
    ///
    /// A final slice of the budget (see `request_write_reserve`) is reserved
    /// for writing the request: connect and the TLS handshake run against an
    /// earlier deadline so a slow handshake cannot consume the whole budget
    /// before a shutdown `/cancel` request is written. Tradeoff: if connect or
    /// the handshake does not finish before that earlier deadline the request is
    /// not sent; all work remains bounded by the overall `timeout`. See
    /// [`get_with_phase`](Self::get_with_phase) for the response-window
    /// residual this cumulative deadline leaves.
    pub fn get(
        &self,
        host: &str,
        port: u16,
        path: &str,
        timeout: Duration,
    ) -> crate::Result<HttpResponse> {
        self.get_with_phase(host, port, path, timeout, ResolverAdmission::Shared)
            .map_err(RequestFailure::into_error)
    }

    /// Like [`get`](Self::get), but preserves whether the failure happened
    /// before or after the request write began so callers can tell a definite
    /// non-send (connect/TLS/handshake failure) from an ambiguous outcome.
    /// `resolver` selects the bounded resolver admission pool; public generic
    /// `get` uses shared, while paired-client ordinary HTTP, managed startup,
    /// standalone RTSP, established teardown, startup/rollback cleanup, and
    /// direct timed cancels each pass their own isolated pool so unrelated
    /// lookups cannot starve them.
    ///
    /// Tradeoff / residual: every phase shares this one deadline, and only a
    /// small slice is reserved from connect/TLS for the request write. If
    /// connect/TLS (or a stalled write) consumes most of the budget, a host may
    /// still commit a non-idempotent request such as `/launch` and then lack
    /// time to return its otherwise valid response. `/launch` treats that
    /// timeout as unconfirmed and startup cleanup sends `/cancel`, which can
    /// roll back the caller's own just-launched session. Carving out a larger
    /// fixed response slice would merely move the cliff to slower responses
    /// while shortening valid connect/TLS paths; the protocol defines neither
    /// a host response-time bound nor a session-scoped cancel token. The single
    /// cumulative deadline is therefore deliberate; the paired-client launch
    /// path uses a fixed 15-second request timeout with no public override, and
    /// startup cleanup must still resolve an ambiguous post-write outcome.
    pub(crate) fn get_with_phase(
        &self,
        host: &str,
        port: u16,
        path: &str,
        timeout: Duration,
        resolver: ResolverAdmission,
    ) -> std::result::Result<HttpResponse, RequestFailure> {
        let server_name = ServerName::try_from(host.to_string()).map_err(|e| {
            RequestFailure::not_sent(crate::Error::Protocol(format!(
                "invalid server name {host}: {e}"
            )))
        })?;
        let conn = ClientConnection::new(self.config.clone(), server_name)
            .map_err(|e| RequestFailure::not_sent(tls_err(e)))?;

        let deadline = Instant::now() + timeout;
        let handshake_deadline = deadline
            .checked_sub(request_write_reserve(timeout))
            .unwrap_or(deadline);
        let sock = crate::discovery::connect_until_with_admission(
            host,
            port,
            handshake_deadline,
            resolver,
        )
        .map_err(RequestFailure::not_sent)?;
        let sock = DeadlineStream {
            sock,
            deadline: handshake_deadline,
        };
        let mut tls = StreamOwned::new(conn, sock);
        // Complete the TLS handshake under the earlier deadline, then give the
        // remaining overall budget (at least the reserved slice) to the request
        // write and response read. `complete_io` can return `Ok` after partial
        // progress while still handshaking, so keep driving it until the
        // handshake actually finishes instead of extending the deadline early.
        complete_tls_handshake(&mut tls.conn, &mut tls.sock, handshake_deadline)
            .map_err(|e| RequestFailure::not_sent(e.into()))?;
        tls.sock.deadline = deadline;

        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: starfire\r\n\r\n"
        );
        // From here on the host may have received the request; write or read
        // errors are ambiguous rather than definite non-sends.
        tls.write_all(request.as_bytes())
            .map_err(|e| RequestFailure::possibly_sent(e.into()))?;

        // A peer that closes without close_notify surfaces as UnexpectedEof; that
        // is a normal end-of-response here, so keep whatever we read.
        read_http_response(&mut tls, true).map_err(RequestFailure::possibly_sent)
    }
}

/// Drive `conn.complete_io` until the TLS handshake finishes, keeping the
/// earlier handshake deadline in force. `complete_io` may return `Ok` after
/// partial progress while still handshaking (for example after reading part of
/// a record and then hitting WouldBlock); retrying under the same deadline
/// preserves the request-write reserve. A WouldBlock/TimedOut from the socket's
/// deadline timeout is surfaced as TimedOut once the deadline is reached, and
/// no-progress retries pause briefly so a stuck handshake cannot busy-spin
/// until the deadline.
fn complete_tls_handshake<T: Read + Write>(
    conn: &mut ClientConnection,
    io: &mut T,
    deadline: Instant,
) -> std::io::Result<()> {
    while conn.is_handshaking() {
        match conn.complete_io(io) {
            Ok((0, 0)) => {
                let remaining = remaining_until(deadline, Instant::now())?;
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                let remaining = remaining_until(deadline, Instant::now())?;
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Slice of the overall request budget reserved for writing the request after
/// connect/TLS: at most 100 ms and at most a quarter of the timeout.
fn request_write_reserve(timeout: Duration) -> Duration {
    (timeout / 4).min(Duration::from_millis(100))
}

fn remaining_until(deadline: Instant, now: Instant) -> std::io::Result<Duration> {
    if now >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "request deadline exceeded",
        ));
    }
    Ok(deadline.saturating_duration_since(now))
}

/// Socket wrapper that refreshes the OS read/write timeout with the remaining
/// request budget before every operation, so connect + TLS + request/response
/// share one overall deadline rather than per-call timeouts.
struct DeadlineStream {
    sock: std::net::TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> std::io::Result<Duration> {
        remaining_until(self.deadline, Instant::now())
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

/// Verifies the host cert by **pinning** (exact leaf match) when a pin is set,
/// and always verifies the handshake signature against the presented cert (so a
/// peer must actually possess the key, not merely replay a known public cert).
#[derive(Debug)]
struct HostCertVerifier {
    pinned: Option<CertificateDer<'static>>,
    schemes: Vec<SignatureScheme>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for HostCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match &self.pinned {
            Some(p) if p.as_ref() != end_entity.as_ref() => Err(rustls::Error::General(
                "host certificate does not match the pinned certificate".into(),
            )),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Extract the first certificate's DER bytes from PEM — used to turn the host
/// cert learned at pairing (PEM) into the DER form [`HostCertVerifier`] pins.
pub fn cert_pem_to_der(pem: &[u8]) -> crate::Result<Vec<u8>> {
    use rustls::pki_types::pem::PemObject;
    let cert = CertificateDer::pem_slice_iter(pem)
        .next()
        .ok_or_else(|| crate::Error::Protocol("no certificate in host PEM".into()))?
        .map_err(|e| crate::Error::Protocol(format!("parse host cert PEM: {e}")))?;
    Ok(cert.as_ref().to_vec())
}

fn load_certs(pem: &str) -> crate::Result<Vec<CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject;
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| crate::Error::Protocol(format!("load client cert: {e}")))
}

fn load_key(pem: &str) -> crate::Result<PrivateKeyDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| crate::Error::Protocol(format!("load client key: {e}")))
}

fn tls_err(e: rustls::Error) -> crate::Error {
    crate::Error::Protocol(format!("TLS: {e}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn cert_pem_to_der_extracts_a_cert() {
        let id = crate::pairing::ClientIdentity::generate("starfire-test").unwrap();
        let der = cert_pem_to_der(id.cert_pem.as_bytes()).unwrap();
        assert!(!der.is_empty());
        assert_eq!(der[0], 0x30, "DER certificate starts with a SEQUENCE tag");
    }

    #[test]
    fn cert_pem_to_der_rejects_empty() {
        assert!(cert_pem_to_der(b"not a pem").is_err());
    }

    #[test]
    fn request_write_reserve_leaves_a_bounded_write_slice() {
        assert_eq!(
            request_write_reserve(Duration::from_secs(2)),
            Duration::from_millis(100)
        );
        assert_eq!(
            request_write_reserve(Duration::from_millis(200)),
            Duration::from_millis(50)
        );
        assert_eq!(request_write_reserve(Duration::ZERO), Duration::ZERO);
        let timeout = Duration::from_secs(2);
        let deadline = Instant::now() + timeout;
        let handshake_deadline = deadline
            .checked_sub(request_write_reserve(timeout))
            .unwrap_or(deadline);
        assert!(
            handshake_deadline < deadline
                && deadline.saturating_duration_since(handshake_deadline)
                    >= Duration::from_millis(99)
        );
    }

    #[test]
    fn deadline_helper_rejects_expired_and_returns_remaining() {
        let now = Instant::now();
        let remaining =
            remaining_until(now + Duration::from_secs(1), now).expect("future deadline");
        assert!(remaining >= Duration::from_millis(900));
        assert_eq!(
            remaining_until(now, now).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert_eq!(
            remaining_until(now - Duration::from_millis(1), now)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn handshake_retries_would_block_and_times_out_at_deadline() {
        let id = crate::pairing::ClientIdentity::generate("starfire-test").unwrap();
        let https = HttpsClient::new(&id.cert_pem, &id.key_pem, None).unwrap();
        let server_name = ServerName::try_from("example.invalid".to_string()).unwrap();
        let mut conn = ClientConnection::new(https.config.clone(), server_name).unwrap();
        struct BlockedIo;
        impl Read for BlockedIo {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::WouldBlock.into())
            }
        }
        impl Write for BlockedIo {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::WouldBlock.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut io = BlockedIo;
        let started = Instant::now();
        let err = complete_tls_handshake(&mut conn, &mut io, started + Duration::from_millis(20))
            .expect_err("blocked handshake must hit the handshake deadline");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn pre_write_request_failure_is_marked_not_sent() {
        let id = crate::pairing::ClientIdentity::generate("starfire-test").unwrap();
        let https = HttpsClient::new(&id.cert_pem, &id.key_pem, None).unwrap();
        let failure = https
            .get_with_phase(
                "invalid host name",
                47984,
                "/serverinfo",
                Duration::from_secs(1),
                ResolverAdmission::Shared,
            )
            .expect_err("invalid server name fails before connecting");
        assert!(!failure.was_request_written());
        assert!(failure
            .into_error()
            .to_string()
            .contains("invalid server name"));
        assert!(
            RequestFailure::possibly_sent(crate::Error::Protocol("read failed".into()))
                .was_request_written()
        );
    }

    #[test]
    fn https_client_builds_with_and_without_pin() {
        let id = crate::pairing::ClientIdentity::generate("starfire-test").unwrap();
        assert!(HttpsClient::new(&id.cert_pem, &id.key_pem, None).is_ok());
        let der = cert_pem_to_der(id.cert_pem.as_bytes()).unwrap();
        assert!(HttpsClient::new(&id.cert_pem, &id.key_pem, Some(der)).is_ok());
    }
}
