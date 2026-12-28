// SPDX-License-Identifier: Apache-2.0
//! App list & session launch — docs/protocol/04-applist-and-launch.md.
//! Derived from protocol observation against Sunshine 2026.516.143833; the launch
//! parameters + response shape are validated by a live session starting. Clean-room.
//!
//! [`PairedClient`] is the authenticated (mTLS) client: once paired (F2/F3) it
//! does `/serverinfo`, `/applist`, `/launch`, `/resume`, `/cancel`.

use std::time::Duration;

use crate::discovery::ResolverAdmission;
use crate::hex;
use crate::https::{HttpsClient, RequestFailure};
use crate::pairing::crypto::random_bytes;
use crate::serverinfo::ServerInfo;

/// Overall deadline for one paired-client mTLS request (`/serverinfo`,
/// `/applist`, `/launch`, `/resume`, `/cancel`), spanning connect, TLS
/// handshake, request write, and response read. Startup lease admission and
/// docs/protocol/04-applist-and-launch.md rely on this fixed bound.
pub(crate) const PAIRED_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// A launchable app from `/applist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    pub id: String,
    pub title: String,
    pub hdr_supported: bool,
}

/// The streaming config carried into `/launch` (the `mode` + media options).
/// Resolution/FPS/HDR are the *client's* choice, bounded by the host's
/// `MaxLumaPixelsHEVC` (docs/protocol/03) — Sunshine does not advertise them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub hdr: bool,
    /// `surroundAudioInfo` (channel layout encoding). `0x00060003` ≈ stereo here;
    /// confirm per layout in F8 audio. [CAPTURE-LOCKED]
    pub surround_audio_info: u32,
}

impl Default for LaunchConfig {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            fps: 60,
            hdr: false,
            surround_audio_info: 196610, // stereo (validated live)
        }
    }
}

/// A launched (or resumed) session. `rtsp_url` (from `sessionUrl0`) feeds RTSP
/// setup (F5); `rikey`/`rikey_id` are the session crypto material (the RI key)
/// the control/input/video planes consume (F6+).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub rtsp_url: String,
    pub game_session: bool,
    pub rikey: [u8; 16],
    pub rikey_id: i32,
}

/// Why a `/launch` attempt failed, and whether the host may have committed a
/// session. Sunshine `/cancel` is host-wide across any paired identity at the
/// same normalized host + HTTPS port (not identity-scoped), so cleanup must not
/// run when the host definitively refused the launch (it could cancel another
/// caller's session), while unconfirmed outcomes leave the cleanup guard armed
/// because the host may have committed despite the error.
///
/// Returned by [`PairedClient::launch_attempt`] for direct callers managing the
/// host lifecycle themselves; [`PairedClient::launch`] keeps the original
/// error-only behavior. Managed `StreamSession` starts use the same outcome to
/// decide whether startup cleanup is safe.
///
/// Direct-caller recovery guidance:
/// * [`Rejected`](Self::Rejected) is a definitive non-commit (explicit host
///   refusal, 4xx response, or failure before the request was sent), so no
///   cleanup cancel is needed and the failure can be handled as a rejected
///   start.
/// * [`Unconfirmed`](Self::Unconfirmed) means the host may have committed a
///   session even though no usable session was returned (for example a timeout
///   after the request was written, including the cumulative deadline cutting
///   off an otherwise valid response, a malformed/partial response, a 5xx, or a
///   200 response missing `sessionUrl0`). The error is not proof that
///   relaunching is safe: inspect host state (`/serverinfo` current game /
///   `/resume`) and clean up the session before retrying. Sunshine `/cancel`
///   is host-wide across any paired identity at the same normalized host +
///   HTTPS port, not attempt-scoped, so it can stop a successor session for the
///   same host/port; serialize same-target attempts and clean up deliberately
///   rather than blindly relaunching. Managed `StreamSession::start` marks an
///   `Unconfirmed` failure
///   whose rollback was skipped for an incumbent owner so callers can detect it
///   with `session::is_unconfirmed_launch_rollback_skipped` and reconcile host
///   state.
#[derive(Debug)]
pub enum LaunchFailure {
    /// The host explicitly rejected the launch (non-200 protocol
    /// `status_code`, or an HTTP 4xx response), or the request was never sent
    /// (connect/TLS/handshake failure before the request write): this attempt
    /// definitely did not commit a host session.
    Rejected(crate::Error),
    /// Transport/TLS/timeout at or after the request write, malformed/partial
    /// response, or a 200 response without a session URL: the host may have
    /// committed a session. This includes a committed launch whose valid
    /// response missed the one cumulative HTTPS deadline (see
    /// `HttpsClient::get_with_phase`): cleanup then sends the host-wide
    /// `/cancel`, which cannot distinguish it from a successor session at the
    /// same host/HTTPS port.
    Unconfirmed(crate::Error),
}

impl LaunchFailure {
    /// Whether this outcome definitively did not commit a host session.
    pub fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected(_))
    }

    /// Whether the host may have committed a session despite this failure.
    pub fn is_unconfirmed(&self) -> bool {
        matches!(self, Self::Unconfirmed(_))
    }

    /// Borrow the underlying error.
    pub fn error(&self) -> &crate::Error {
        match self {
            Self::Rejected(e) | Self::Unconfirmed(e) => e,
        }
    }

    /// Consume this outcome and return the underlying error.
    pub fn into_error(self) -> crate::Error {
        match self {
            Self::Rejected(e) | Self::Unconfirmed(e) => e,
        }
    }
}

/// Authenticated GameStream client over mTLS for a single paired host.
pub struct PairedClient {
    https: HttpsClient,
    host: String,
    https_port: u16,
    uniqueid: String,
    timeout: Duration,
}

impl PairedClient {
    pub fn new(https: HttpsClient, host: &str, https_port: u16, uniqueid: &str) -> Self {
        Self {
            https,
            host: host.to_string(),
            https_port,
            uniqueid: uniqueid.to_string(),
            timeout: PAIRED_REQUEST_TIMEOUT,
        }
    }

    /// Paired-client identity used in host `/cancel?uniqueid=...` requests.
    pub(crate) fn unique_id(&self) -> &str {
        &self.uniqueid
    }

    /// Destination (host, HTTPS port) that host management and `/cancel`
    /// requests are sent to.
    pub(crate) fn cancel_target(&self) -> (&str, u16) {
        (&self.host, self.https_port)
    }

    fn get(&self, path: &str) -> crate::Result<crate::discovery::HttpResponse> {
        self.get_within(path, self.timeout)
    }

    /// Issue a request with `timeout` as one overall deadline across connect,
    /// request write, TLS handshake, and response reads. Ordinary paired-client
    /// host requests use the isolated direct-paired resolver pool so shared
    /// discovery/probe lookups cannot starve serverinfo/applist/resume/cancel.
    fn get_within(
        &self,
        path: &str,
        timeout: Duration,
    ) -> crate::Result<crate::discovery::HttpResponse> {
        let resp = self
            .https
            .get_with_phase(
                &self.host,
                self.https_port,
                path,
                timeout,
                ResolverAdmission::DirectPaired,
            )
            .map_err(RequestFailure::into_error)?;
        if resp.status != 200 {
            return Err(crate::Error::Protocol(format!(
                "{path}: HTTP {}",
                resp.status
            )));
        }
        Ok(resp)
    }

    /// Authenticated `/serverinfo` (reports `PairStatus=1` when paired).
    pub fn server_info(&self) -> crate::Result<ServerInfo> {
        let resp = self.get(&format!("/serverinfo?uniqueid={}", self.uniqueid))?;
        ServerInfo::parse(&resp.body)
    }

    /// `/applist` — the apps the host can launch.
    pub fn applist(&self) -> crate::Result<Vec<App>> {
        let resp = self.get(&format!("/applist?uniqueid={}", self.uniqueid))?;
        parse_applist(&resp.body)
    }

    /// `/launch` — start a fresh session for `app_id`. Generates the RI key/IV and
    /// returns the session (RTSP URL + the crypto material to reuse downstream).
    pub fn launch(&self, app_id: &str, config: &LaunchConfig) -> crate::Result<Session> {
        self.launch_attempt(app_id, config)
            .map_err(LaunchFailure::into_error)
    }

    /// Like [`launch`](Self::launch), but returns a [`LaunchFailure`] that
    /// preserves whether the failure was a definitive non-commit rejection or
    /// an unconfirmed outcome so direct callers can distinguish a safe
    /// non-commit from a host that may have committed a session.
    ///
    /// Direct callers using this method do not get the managed `StreamSession`
    /// cleanup guard: follow the recovery guidance on [`LaunchFailure`] (in
    /// particular, an [`Unconfirmed`](LaunchFailure::Unconfirmed) error is not
    /// proof that relaunching is safe). Public calls use the isolated
    /// direct-paired resolver pool.
    pub fn launch_attempt(
        &self,
        app_id: &str,
        config: &LaunchConfig,
    ) -> std::result::Result<Session, LaunchFailure> {
        self.launch_attempt_with_admission(app_id, config, ResolverAdmission::DirectPaired)
    }

    /// Like [`launch_attempt`](Self::launch_attempt), but selects the bounded
    /// resolver admission pool. Managed `StreamSession` startup passes the
    /// isolated startup-pre-launch pool so public direct-paired and other-target
    /// attachment lookups cannot block pre-launch.
    pub(crate) fn launch_attempt_with_admission(
        &self,
        app_id: &str,
        config: &LaunchConfig,
        resolver: ResolverAdmission,
    ) -> std::result::Result<Session, LaunchFailure> {
        let rikey: [u8; 16] = random_bytes().map_err(LaunchFailure::Rejected)?;
        let rikey_id = i32::from_le_bytes(random_bytes::<4>().map_err(LaunchFailure::Rejected)?);
        let path = launch_query("/launch", &self.uniqueid, app_id, config, &rikey, rikey_id);
        let resp = self
            .https
            .get_with_phase(&self.host, self.https_port, &path, self.timeout, resolver)
            .map_err(launch_transport_failure)?;
        if resp.status != 200 {
            return Err(launch_http_failure(&path, resp.status));
        }
        parse_session_attempt(&resp.body, rikey, rikey_id)
    }

    /// `/resume` — rejoin a session already running on the host.
    pub fn resume(&self, config: &LaunchConfig) -> crate::Result<Session> {
        let rikey: [u8; 16] = random_bytes()?;
        let rikey_id = i32::from_le_bytes(random_bytes::<4>()?);
        // /resume omits appid; same crypto/mode params otherwise.
        let path = launch_query("/resume", &self.uniqueid, "", config, &rikey, rikey_id);
        let resp = self.get(&path)?;
        parse_session(&resp.body, rikey, rikey_id)
    }

    /// `/cancel` — terminate the running session. Both the HTTP status and the
    /// response XML `status_code` are checked: Sunshine can return HTTP 200 with
    /// `status_code=401` for an untrusted client. Public calls use the isolated
    /// direct-paired resolver pool.
    pub fn cancel(&self) -> crate::Result<()> {
        self.cancel_with_admission(ResolverAdmission::DirectPaired)
    }

    /// `/cancel` with an explicit bounded resolver admission pool. Managed
    /// startup stale-session cleanup uses `StartupPreLaunch` so public
    /// direct-paired and other-target attachment lookups cannot block
    /// pre-launch.
    pub(crate) fn cancel_with_admission(&self, resolver: ResolverAdmission) -> crate::Result<()> {
        let path = format!("/cancel?uniqueid={}", self.uniqueid);
        let resp = self
            .https
            .get_with_phase(&self.host, self.https_port, &path, self.timeout, resolver)
            .map_err(RequestFailure::into_error)?;
        if resp.status != 200 {
            return Err(crate::Error::Protocol(format!(
                "{path}: HTTP {}",
                resp.status
            )));
        }
        parse_cancel_response(&path, &resp.body)
    }

    /// `/cancel` with one overall deadline covering connect, TLS handshake,
    /// request write, and response read — for direct timed cancellation, where
    /// a host that has gone away must not hold the caller. An error means
    /// cancellation was not confirmed (the host may still have the session).
    /// Hostname resolution uses the isolated direct-cancel admission pool so
    /// established teardown, startup rollback, and shared lifecycle lookups do
    /// not share its bounded slots.
    pub fn cancel_with_timeout(&self, timeout: Duration) -> crate::Result<()> {
        self.cancel_with_timeout_phase_for(timeout, ResolverAdmission::DirectCancel)
            .map_err(RequestFailure::into_error)
    }

    /// Startup/rollback cleanup `/cancel` with its own isolated resolver
    /// admission pool, separate from established teardown and direct cancels.
    pub(crate) fn cancel_startup_with_timeout(&self, timeout: Duration) -> crate::Result<()> {
        self.cancel_with_timeout_phase_for(timeout, ResolverAdmission::StartupCancel)
            .map_err(RequestFailure::into_error)
    }

    /// Phase-aware established-teardown `/cancel`: like
    /// [`cancel_with_timeout`](Self::cancel_with_timeout), but preserves whether
    /// the request was (or may have been) written so teardown reports a definite
    /// pre-write non-send distinctly from an attempted cancellation
    /// (`ShutdownCancelStatus::NotSent` vs `Attempted`). Teardown still makes
    /// at most one attempt: a non-send is not automatically retried across later
    /// shutdown/Drop because a later host-wide cancel could stop a successor
    /// session. Hostname resolution uses the isolated
    /// established-teardown-cancel admission pool so shared/startup/rollback/
    /// direct-cancel lookups cannot starve a healthy established teardown.
    /// Non-200 responses are post-write and stay marked as written.
    pub(crate) fn cancel_with_timeout_phase(
        &self,
        timeout: Duration,
    ) -> std::result::Result<(), RequestFailure> {
        self.cancel_with_timeout_phase_for(timeout, ResolverAdmission::EstablishedTeardownCancel)
    }

    fn cancel_with_timeout_phase_for(
        &self,
        timeout: Duration,
        admission: ResolverAdmission,
    ) -> std::result::Result<(), RequestFailure> {
        let path = format!("/cancel?uniqueid={}", self.uniqueid);
        let resp =
            self.https
                .get_with_phase(&self.host, self.https_port, &path, timeout, admission)?;
        if resp.status != 200 {
            return Err(RequestFailure::possibly_sent(crate::Error::Protocol(
                format!("{path}: HTTP {}", resp.status),
            )));
        }
        parse_cancel_response(&path, &resp.body).map_err(RequestFailure::possibly_sent)
    }
}

fn launch_query(
    endpoint: &str,
    uniqueid: &str,
    app_id: &str,
    config: &LaunchConfig,
    rikey: &[u8; 16],
    rikey_id: i32,
) -> String {
    let appid = if app_id.is_empty() {
        String::new()
    } else {
        format!("&appid={app_id}")
    };
    format!(
        "{endpoint}?uniqueid={uniqueid}{appid}&mode={w}x{h}x{fps}\
         &additionalStates=1&sops=0&rikey={rikey}&rikeyid={rikey_id}\
         &localAudioPlayMode=0&surroundAudioInfo={surround}\
         &remoteControllersBitmap=0&gcmap=0&hdrMode={hdr}",
        w = config.width,
        h = config.height,
        fps = config.fps,
        rikey = hex::encode(rikey),
        surround = config.surround_audio_info,
        hdr = u8::from(config.hdr),
    )
}

/// Classify a transport failure from `/launch`: a pre-write connect/TLS/
/// handshake failure definitely did not reach the host, so it is a rejection;
/// anything once the request write began leaves the outcome unconfirmed.
fn launch_transport_failure(failure: RequestFailure) -> LaunchFailure {
    if failure.was_request_written() {
        LaunchFailure::Unconfirmed(failure.into_error())
    } else {
        LaunchFailure::Rejected(failure.into_error())
    }
}

/// Validate a `/cancel` response body's XML `status_code`. A non-200 status
/// (for example HTTP 200 with XML status_code 401 for an untrusted client) means
/// cancellation was not confirmed; malformed XML is also an error.
fn parse_cancel_response(path: &str, body: &[u8]) -> crate::Result<()> {
    let f = crate::xml::parse_flat(body)?;
    if f.status_code != Some(200) {
        return Err(crate::Error::Protocol(format!(
            "{path}: status {:?} {}",
            f.status_code,
            f.status_message.as_deref().unwrap_or("")
        )));
    }
    Ok(())
}

/// Classify a non-200 HTTP response to `/launch`. A 4xx is an explicit
/// refusal; 5xx/other statuses leave the launch outcome unconfirmed.
fn launch_http_failure(path: &str, status: u16) -> LaunchFailure {
    let err = crate::Error::Protocol(format!("{path}: HTTP {status}"));
    if (400..500).contains(&status) {
        LaunchFailure::Rejected(err)
    } else {
        LaunchFailure::Unconfirmed(err)
    }
}

/// Parse a `/launch` or `/resume` response into a [`Session`].
fn parse_session(xml: &[u8], rikey: [u8; 16], rikey_id: i32) -> crate::Result<Session> {
    parse_session_attempt(xml, rikey, rikey_id).map_err(LaunchFailure::into_error)
}

/// Read the raw `<root status_code="...">` attribute text for launch
/// classification. Kept launch-only so shared `parse_flat` u16 semantics and
/// other callers are unchanged.
fn parse_launch_status_code_text(xml: &[u8]) -> crate::Result<Option<String>> {
    use rusty_xml_reader::{ReaderType, XmlTextReader};

    let mut reader = XmlTextReader::xml_reader_for_memory(xml, None, None, 0)
        .map_err(|e| crate::Error::Protocol(format!("launch XML: {e}")))?;
    loop {
        match reader.read() {
            1 => {}
            0 => return Ok(None),
            _ => {
                return Err(crate::Error::Protocol(
                    "launch XML: malformed document".into(),
                ))
            }
        }
        if reader.node_type() == ReaderType::Element
            && reader.local_name().as_deref() == Some("root")
        {
            return Ok(reader.get_attribute("status_code"));
        }
    }
}

fn parse_session_attempt(
    xml: &[u8],
    rikey: [u8; 16],
    rikey_id: i32,
) -> std::result::Result<Session, LaunchFailure> {
    let raw_status = parse_launch_status_code_text(xml).map_err(LaunchFailure::Unconfirmed)?;
    let f = crate::xml::parse_flat(xml).map_err(LaunchFailure::Unconfirmed)?;
    let parsed_status = raw_status
        .as_deref()
        .and_then(|text| text.trim().parse::<i64>().ok());
    if parsed_status != Some(200) {
        let err = crate::Error::Protocol(match parsed_status {
            Some(code) => format!(
                "launch failed: status {} {}",
                code,
                f.status_message.as_deref().unwrap_or("")
            ),
            None => format!(
                "launch failed: status {:?} {}",
                raw_status,
                f.status_message.as_deref().unwrap_or("")
            ),
        });
        return Err(match parsed_status {
            Some(_) => LaunchFailure::Rejected(err),
            None => LaunchFailure::Unconfirmed(err),
        });
    }
    let rtsp_url = f
        .get("sessionUrl0")
        .ok_or_else(|| {
            LaunchFailure::Unconfirmed(crate::Error::Protocol(
                "launch: no <sessionUrl0> in response".into(),
            ))
        })?
        .to_string();
    Ok(Session {
        rtsp_url,
        game_session: f.get("gamesession") == Some("1"),
        rikey,
        rikey_id,
    })
}

/// Parse `/applist` — a `<root>` of repeated `<App>` records.
pub fn parse_applist(xml: &[u8]) -> crate::Result<Vec<App>> {
    use rusty_xml_reader::{ReaderType, XmlTextReader};

    let mut reader = XmlTextReader::xml_reader_for_memory(xml, None, None, 0)
        .map_err(|e| crate::Error::Protocol(format!("/applist XML: {e}")))?;
    let mut apps = Vec::new();
    let mut in_app = false;
    let mut cur_tag: Option<String> = None;
    let mut title = String::new();
    let mut id = String::new();
    let mut hdr = false;

    // libxml2 `read()`: 1 = a node, 0 = end of document, -1 = error.
    loop {
        match reader.read() {
            1 => {}
            0 => break,
            _ => {
                return Err(crate::Error::Protocol(
                    "/applist XML: malformed document".into(),
                ))
            }
        }
        match reader.node_type() {
            ReaderType::Element => {
                // The reader returns the local name with any `ns:` prefix stripped.
                let name = reader.local_name().unwrap_or_default().to_string();
                if name == "App" {
                    in_app = true;
                    title.clear();
                    id.clear();
                    hdr = false;
                }
                let empty = reader.is_empty_element();
                cur_tag = Some(name.clone());
                // `<App/>` would otherwise never close.
                if empty && name == "App" {
                    in_app = false;
                    cur_tag = None;
                }
            }
            ReaderType::Text | ReaderType::CData if in_app => {
                if let Some(text) = reader.value() {
                    let t = text.trim();
                    if !t.is_empty() {
                        match cur_tag.as_deref() {
                            Some("AppTitle") => title = t.to_string(),
                            Some("ID") => id = t.to_string(),
                            Some("IsHdrSupported") => hdr = t == "1",
                            _ => {}
                        }
                    }
                }
            }
            ReaderType::EndElement => {
                if reader.local_name().unwrap_or_default() == "App" {
                    in_app = false;
                    if !id.is_empty() {
                        apps.push(App {
                            id: id.clone(),
                            title: title.clone(),
                            hdr_supported: hdr,
                        });
                    }
                }
                cur_tag = None;
            }
            _ => {}
        }
    }
    Ok(apps)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn load(name: &str) -> Vec<u8> {
        let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(path).expect("read fixture")
    }

    #[test]
    fn parses_real_applist_fixture() {
        let apps = parse_applist(&load("applist/desktop-steam.bin")).unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].title, "Desktop");
        assert_eq!(apps[0].id, "881448767");
        assert!(apps[0].hdr_supported);
        assert_eq!(apps[1].title, "Steam Big Picture");
        assert_eq!(apps[1].id, "1093255277");
    }

    #[test]
    fn parses_real_launch_session_fixture() {
        let s = parse_session(&load("launch/desktop-session.bin"), [9u8; 16], 42).unwrap();
        assert_eq!(s.rtsp_url, "rtsp://127.0.0.1:48010");
        assert!(s.game_session);
        assert_eq!(s.rikey, [9u8; 16]);
        assert_eq!(s.rikey_id, 42);
    }

    #[test]
    fn launch_failure_is_an_error() {
        let xml = br#"<root status_code="404" status_message="Failed to start the specified application"><gamesession>0</gamesession></root>"#;
        assert!(parse_session(xml, [0u8; 16], 0).is_err());
    }

    #[test]
    fn launch_status_failure_is_a_definitive_rejection() {
        let xml = br#"<root status_code="404" status_message="Failed to start the specified application"><gamesession>0</gamesession></root>"#;
        match parse_session_attempt(xml, [0u8; 16], 0) {
            Err(LaunchFailure::Rejected(_)) => {}
            other => panic!("expected a definitive launch rejection, got {other:?}"),
        }
        let negative = br#"<root status_code="-1" status_message="failed"><gamesession>0</gamesession></root>"#;
        match parse_session_attempt(negative, [0u8; 16], 0) {
            Err(LaunchFailure::Rejected(_)) => {}
            other => panic!("negative integer status must be a rejection, got {other:?}"),
        }
    }

    #[test]
    fn launch_missing_or_non_integer_status_remains_unconfirmed() {
        let missing = br#"<root status_message="no status"><gamesession>0</gamesession></root>"#;
        match parse_session_attempt(missing, [0u8; 16], 0) {
            Err(LaunchFailure::Unconfirmed(_)) => {}
            other => panic!("missing status must remain unconfirmed, got {other:?}"),
        }
        let non_integer = br#"<root status_code="not-an-int"><gamesession>0</gamesession></root>"#;
        match parse_session_attempt(non_integer, [0u8; 16], 0) {
            Err(LaunchFailure::Unconfirmed(_)) => {}
            other => panic!("non-integer status must remain unconfirmed, got {other:?}"),
        }
    }

    #[test]
    fn cancel_response_xml_status_is_validated() {
        assert!(parse_cancel_response("/cancel", br#"<root status_code="200"/>"#).is_ok());
        let untrusted = parse_cancel_response(
            "/cancel",
            br#"<root status_code="401" status_message="Unauthorized"/>"#,
        )
        .expect_err("HTTP 200 with XML status 401 must not count as cancelled");
        assert!(untrusted.to_string().contains("401"));
        assert!(parse_cancel_response("/cancel", br#"<root/>"#).is_err());
        assert!(parse_cancel_response("/cancel", b"<root").is_err());
    }

    #[test]
    fn cancel_phase_marks_pre_write_failure_not_sent() {
        let id = crate::pairing::ClientIdentity::generate("starfire-cancel-test").unwrap();
        let https = HttpsClient::new(&id.cert_pem, &id.key_pem, None).unwrap();
        let client = PairedClient::new(https, "127.0.0.1", 0, "cancel-phase-test");
        let failure = client
            .cancel_with_timeout_phase(Duration::from_secs(1))
            .expect_err("port 0 cannot complete a request");
        assert!(!failure.was_request_written());
    }

    #[test]
    fn launch_failure_exposes_classification_and_underlying_error() {
        let rejected = LaunchFailure::Rejected(crate::Error::Protocol("refused".into()));
        assert!(rejected.is_rejected());
        assert!(!rejected.is_unconfirmed());
        assert!(rejected.error().to_string().contains("refused"));
        assert!(rejected.into_error().to_string().contains("refused"));

        let unconfirmed = LaunchFailure::Unconfirmed(crate::Error::Protocol("timed out".into()));
        assert!(unconfirmed.is_unconfirmed());
        assert!(!unconfirmed.is_rejected());
        assert!(unconfirmed.error().to_string().contains("timed out"));
        assert!(unconfirmed.into_error().to_string().contains("timed out"));
    }

    #[test]
    fn launch_http_status_classification() {
        assert!(matches!(
            launch_http_failure("/launch", 404),
            LaunchFailure::Rejected(_)
        ));
        assert!(matches!(
            launch_http_failure("/launch", 503),
            LaunchFailure::Unconfirmed(_)
        ));
    }

    #[test]
    fn launch_transport_failure_distinguishes_pre_and_post_write() {
        match launch_transport_failure(RequestFailure::not_sent(crate::Error::Protocol(
            "connect failed".into(),
        ))) {
            LaunchFailure::Rejected(err) => assert!(err.to_string().contains("connect failed")),
            other => panic!("pre-write failure must be a definitive rejection, got {other:?}"),
        }
        match launch_transport_failure(RequestFailure::possibly_sent(crate::Error::Protocol(
            "response timed out".into(),
        ))) {
            LaunchFailure::Unconfirmed(err) => {
                assert!(err.to_string().contains("response timed out"))
            }
            other => panic!("post-write failure must stay unconfirmed, got {other:?}"),
        }
    }

    #[test]
    fn launch_parse_and_missing_url_failures_are_unconfirmed() {
        let malformed = br#"<root status_code="200">"#;
        match parse_session_attempt(malformed, [0u8; 16], 0) {
            Err(LaunchFailure::Unconfirmed(_)) => {}
            other => panic!("expected an unconfirmed parse failure, got {other:?}"),
        }
        let missing_url = br#"<root status_code="200"><gamesession>1</gamesession></root>"#;
        match parse_session_attempt(missing_url, [0u8; 16], 0) {
            Err(LaunchFailure::Unconfirmed(_)) => {}
            other => panic!("expected an unconfirmed missing-URL failure, got {other:?}"),
        }
    }

    #[test]
    fn launch_query_has_expected_shape() {
        let q = launch_query(
            "/launch",
            "ABCD",
            "881448767",
            &LaunchConfig::default(),
            &[0xab; 16],
            12345,
        );
        assert!(q.starts_with("/launch?uniqueid=ABCD&appid=881448767&mode=1920x1080x60"));
        assert!(q.contains("&rikey=abababababababababababababababab"));
        assert!(q.contains("&rikeyid=12345"));
        assert!(q.contains("&hdrMode=0"));
    }
}
