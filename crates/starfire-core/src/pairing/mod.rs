// SPDX-License-Identifier: Apache-2.0
//! Pairing & client crypto — docs/protocol/02-pairing-and-crypto.md.
//! Derived from the public GameStream pairing protocol; validated by live pairing
//! against Sunshine. Clean-room — no Moonlight source consulted.
//!
//! Owns: the PIN challenge crypto ([`crypto`]), the client identity, the `/pair`
//! ladder, auto-PIN, and the naming of the session RI key/IV (established later,
//! at launch/RTSP). Built up across F2:
//!   F2a — crypto primitives (this commit).
//!   F2b — client identity (RSA-2048 cert + signature extraction).
//!   F2c — the `/pair` ladder + auto-PIN, iterated live.

// The PIN-challenge crypto and the self-signed identity now live in the shared
// starfire-protocol crate (Comet's pairing server needs them too); re-export so
// `crate::pairing::{crypto, identity, ClientIdentity}` keep resolving for the
// ladder driver and other callers (https.rs, launch.rs).
pub use starfire_protocol::pairing::{crypto, identity, ClientIdentity};

pub mod ladder;
pub use ladder::PairingClient;

/// Verify `signature` over `message` using the public key of `cert_bytes` (PEM
/// or DER). Accepts RSA-PKCS#1-SHA256 and ECDSA-SHA256 signatures — the forms a
/// GameStream host uses for its `pairingsecret` signature. Used to authenticate
/// the host certificate before it is pinned/returned.
pub fn verify_cert_signature(
    cert_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> crate::Result<()> {
    use rustls_pki_types::{alg_id, SignatureVerificationAlgorithm};
    use x509_parser::prelude::FromDer;

    if signature.is_empty() {
        return Err(crate::Error::Protocol("signature is empty".into()));
    }

    let der_owned;
    let der: &[u8] = match x509_parser::pem::parse_x509_pem(cert_bytes) {
        Ok((_, pem)) => {
            der_owned = pem.contents;
            &der_owned
        }
        Err(_) => cert_bytes,
    };
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der)
        .map_err(|e| crate::Error::Protocol(format!("parse host cert: {e}")))?;
    let public_key = cert.public_key().subject_public_key.data.as_ref();

    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    for &algorithm in provider.signature_verification_algorithms.all {
        let scheme_alg = SignatureVerificationAlgorithm::signature_alg_id(algorithm);
        if scheme_alg != alg_id::RSA_PKCS1_SHA256 && scheme_alg != alg_id::ECDSA_SHA256 {
            continue;
        }
        if SignatureVerificationAlgorithm::verify_signature(
            algorithm, public_key, message, signature,
        )
        .is_ok()
        {
            return Ok(());
        }
    }
    Err(crate::Error::Protocol(
        "certificate signature verification failed".into(),
    ))
}

/// Session crypto material surfaced by launch/RTSP and consumed by control/input.
/// (Established later in the lifecycle; named here as the canonical home.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub ri_key: Vec<u8>,
    pub ri_iv: Vec<u8>,
}

// The `/pair` ladder lives in [`ladder::PairingClient`] (validated live against
// Sunshine). Auto-PIN submission to the host's web API is integrated in F2's
// follow-up (needs the TLS client also used for HTTPS `/serverinfo` in F3).
