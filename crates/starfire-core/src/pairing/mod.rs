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
    let spki = cert.public_key();
    let public_key = spki.subject_public_key.data.as_ref();

    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    for &algorithm in provider.signature_verification_algorithms.all {
        let scheme_alg = SignatureVerificationAlgorithm::signature_alg_id(algorithm);
        if scheme_alg != alg_id::RSA_PKCS1_SHA256 && scheme_alg != alg_id::ECDSA_SHA256 {
            continue;
        }
        let key_alg = SignatureVerificationAlgorithm::public_key_alg_id(algorithm);
        if !spki_matches_public_key_alg(spki, key_alg) {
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

/// Whether an AlgorithmIdentifier's parameters are a UNIVERSAL primitive
/// element with `expected_tag`. `Any::as_null`/`as_oid` ignore the tag class
/// and constructed bit, so context-specific encodings (e.g. `85 00` for NULL)
/// must be rejected explicitly.
fn is_universal_primitive(
    params: &x509_parser::asn1_rs::Any<'_>,
    expected_tag: x509_parser::asn1_rs::Tag,
) -> bool {
    params.class() == x509_parser::asn1_rs::Class::Universal
        && params.header.is_primitive()
        && params.tag() == expected_tag
}

/// Whether the certificate's SubjectPublicKeyInfo algorithm matches the public
/// key algorithm expected by a signature verification scheme. Without this
/// check a valid signature scheme could be run against key bytes under a
/// mismatched SPKI algorithm identifier.
fn spki_matches_public_key_alg(
    spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
    public_key_alg: rustls_pki_types::AlgorithmIdentifier,
) -> bool {
    algorithm_matches_public_key_alg(&spki.algorithm, public_key_alg)
}

fn algorithm_matches_public_key_alg(
    algorithm: &x509_parser::x509::AlgorithmIdentifier<'_>,
    public_key_alg: rustls_pki_types::AlgorithmIdentifier,
) -> bool {
    use rustls_pki_types::alg_id;
    use x509_parser::asn1_rs::Tag;
    use x509_parser::oid_registry::{
        OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION,
    };

    if public_key_alg == alg_id::RSA_ENCRYPTION {
        algorithm.algorithm == OID_PKCS1_RSAENCRYPTION
            && algorithm.parameters.as_ref().is_none_or(|params| {
                is_universal_primitive(params, Tag::Null) && params.as_null().is_ok()
            })
    } else if public_key_alg == alg_id::ECDSA_P256 || public_key_alg == alg_id::ECDSA_P384 {
        let expected_curve = if public_key_alg == alg_id::ECDSA_P256 {
            OID_EC_P256
        } else {
            OID_NIST_EC_P384
        };
        algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
            && algorithm
                .parameters
                .as_ref()
                .and_then(|params| {
                    is_universal_primitive(params, Tag::Oid)
                        .then(|| params.as_oid().ok())
                        .flatten()
                })
                .is_some_and(|curve| curve == expected_curve)
    } else {
        false
    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use x509_parser::prelude::FromDer;

    /// Self-signed RSA-2048 test cert and its RSA-PKCS#1-SHA256 signature over
    /// `TEST_MSG` (generated with OpenSSL for this test only).
    const TEST_MSG: &[u8] = b"starfire pairing secret signature test";
    const RSA_CERT_PEM: &[u8] = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIC8DCCAdigAwIBAgIUNuw40MXvx8tWPlQRmwzUMQ/1NDIwDQYJKoZIhvcNAQEL\n",
        "BQAwGDEWMBQGA1UEAwwNU3RhcmZpcmUgVGVzdDAeFw0yNjEyMTgyMjE2MjFaFw0z\n",
        "NjEyMTUyMjE2MjFaMBgxFjAUBgNVBAMMDVN0YXJmaXJlIFRlc3QwggEiMA0GCSqG\n",
        "SIb3DQEBAQUAA4IBDwAwggEKAoIBAQC9RgmkIab2GDgeIFI/dSFZHK28ETo5Dgat\n",
        "jwiZmDLmby+Iv3uik0umH37e8aw7xb0gqN5oh7+WarF6VTLGTcYB8MRUbgfXyJNb\n",
        "kJ4oRw7SjrS/kU1mwt4ou9y9FKhz92S01n8jnGu5SpphAmW/EMbDFi97aNPf5pur\n",
        "9HO9PCxxyL2vf1fNeCkmLU4QlZG3Zt4fU7jjm2ow/2mKfojulz4agarEk0pkeJRb\n",
        "MFKlU1j38Dhw7D/3l+wyKokz2JpkRXHU9b4+zBUWBtaXRzPm+D+3WsDFXdKnx4Z8\n",
        "vFnLvREJLG1NG9DMzYSv52eKowqGrNEBhzIadAWmbvG9N7DWseBDAgMBAAGjMjAw\n",
        "MB0GA1UdDgQWBBT3sqVjuXgitPnRHnWa/cCLN4idlTAPBgNVHRMBAf8EBTADAQH/\n",
        "MA0GCSqGSIb3DQEBCwUAA4IBAQCLLVgCKRGtii2tKJTQt9dcxTcr0vzozOiQvynw\n",
        "GY9489yRWIFxzrWBeEntnzi4ohjrEiQ+TmUDqeBfIJzWBG+GPBZnlWAU0P0sAJBE\n",
        "VAth/qM7bcrubTdSfNGBBviUGoi55pFdgEy9TIBkSHQEDZEJ1xNCNNwMdeJZ//me\n",
        "UI8QnhR4mYxPt1If5ntWYQOZxKUQglEhW2Atj5s/DGcv10DsG9fu412AuQrFT+hg\n",
        "EX00ZtknVhd0+LwZ8C1VbAkwWag4+EbzitZLSK8JF2UVb2oSHvpy8h5yJGNi8Fru\n",
        "lKEY0A3+u3hY8Mkh/u0CYoclV2HXQIYIDQ6Tgq1yDU83qRiX\n",
        "-----END CERTIFICATE-----\n",
    )
    .as_bytes();
    const RSA_SIG: &[u8] = &[
        0x33, 0x8f, 0xc7, 0x4d, 0x7f, 0xf1, 0x27, 0x9c, 0xba, 0xae, 0x09, 0x2b, 0xb6, 0x52, 0x07,
        0xaa, 0xd9, 0x41, 0xba, 0x6f, 0x16, 0xfb, 0xd0, 0x4d, 0x24, 0xd4, 0xa3, 0x63, 0xba, 0xa5,
        0x78, 0x0d, 0x1c, 0xdf, 0x66, 0xd8, 0x27, 0x35, 0xef, 0x71, 0x9c, 0x83, 0x7c, 0xd9, 0xa1,
        0x79, 0x41, 0x22, 0x76, 0x41, 0xbb, 0x33, 0x15, 0xae, 0xeb, 0x67, 0x0b, 0xfc, 0xc6, 0x2b,
        0xab, 0x3b, 0xb5, 0x89, 0xcd, 0xe3, 0x70, 0xed, 0x89, 0x51, 0x9e, 0x48, 0x5c, 0x6f, 0x9f,
        0xd0, 0xc8, 0xe8, 0x19, 0xee, 0x6e, 0x0e, 0x93, 0x0e, 0x13, 0x46, 0x29, 0xc2, 0xd0, 0xf6,
        0x70, 0xf3, 0x64, 0x9d, 0x0c, 0xac, 0x37, 0xb9, 0xcd, 0xf6, 0xc1, 0x89, 0x81, 0x70, 0xae,
        0x35, 0x2d, 0x6e, 0x39, 0x1c, 0x84, 0x00, 0x21, 0xa2, 0xa4, 0xba, 0x1b, 0x91, 0xbd, 0xe5,
        0x8d, 0xc1, 0x5b, 0x8a, 0xa8, 0xaf, 0xb9, 0x1a, 0xc5, 0xfc, 0x79, 0x07, 0xea, 0xfc, 0x2f,
        0xbe, 0x4e, 0x5a, 0x91, 0xb6, 0x0a, 0x3e, 0x10, 0x30, 0x85, 0x52, 0x77, 0x7a, 0x64, 0x6a,
        0x8d, 0xa0, 0x1b, 0xa4, 0x42, 0xf9, 0x06, 0xbc, 0x19, 0x12, 0x81, 0xf0, 0x16, 0x5b, 0x53,
        0xce, 0x08, 0xda, 0x08, 0x89, 0xde, 0x65, 0x47, 0xc6, 0xd8, 0xd8, 0xfe, 0x23, 0xff, 0xd9,
        0xb8, 0xc4, 0x53, 0x19, 0x9c, 0x24, 0xb7, 0x08, 0x2f, 0x3c, 0x93, 0xf6, 0x97, 0x41, 0x95,
        0xac, 0x6d, 0x6d, 0x8b, 0xa5, 0x61, 0xc0, 0x46, 0x9c, 0xc0, 0x6a, 0x11, 0x28, 0xd2, 0xc8,
        0xa0, 0x28, 0x2c, 0x48, 0x19, 0xf5, 0x65, 0x11, 0xe8, 0x3c, 0x28, 0xa3, 0x8d, 0x9a, 0xf7,
        0x0e, 0x54, 0x5e, 0xbd, 0x3f, 0x1d, 0x82, 0x37, 0x7d, 0x09, 0x23, 0x0e, 0x8e, 0x50, 0xbf,
        0x51, 0xbd, 0xcf, 0x9f, 0xc7, 0x2f, 0xe9, 0x14, 0x85, 0x85, 0xf0, 0xf5, 0x46, 0xb6, 0x7a,
        0xa9,
    ];

    #[test]
    fn verifies_rsa_pkcs1_sha256_signature() {
        assert!(verify_cert_signature(RSA_CERT_PEM, TEST_MSG, RSA_SIG).is_ok());
        let mut tampered = TEST_MSG.to_vec();
        tampered.push(b'!');
        assert!(verify_cert_signature(RSA_CERT_PEM, &tampered, RSA_SIG).is_err());
    }

    #[test]
    fn verifies_ecdsa_p256_signature_and_rejects_tampering() {
        let id = ClientIdentity::generate("starfire-test").expect("identity");
        let msg = b"pairing secret signature";
        let signature = id.sign(msg).expect("sign");
        assert!(verify_cert_signature(id.cert_pem.as_bytes(), msg, &signature).is_ok());
        assert!(verify_cert_signature(id.cert_pem.as_bytes(), b"tampered", &signature).is_err());
        assert!(verify_cert_signature(id.cert_pem.as_bytes(), msg, b"").is_err());
        let mut bad = signature.clone();
        bad[0] ^= 0xff;
        assert!(verify_cert_signature(id.cert_pem.as_bytes(), msg, &bad).is_err());
    }

    #[test]
    fn spki_algorithm_must_match_signature_scheme_key_algorithm() {
        use rustls_pki_types::alg_id;
        use rustls_pki_types::SignatureVerificationAlgorithm as Sva;

        let (_, rsa_pem) = x509_parser::pem::parse_x509_pem(RSA_CERT_PEM).expect("rsa pem");
        let (_, rsa_cert) = x509_parser::certificate::X509Certificate::from_der(&rsa_pem.contents)
            .expect("rsa der");
        let id = ClientIdentity::generate("spki-test").expect("identity");
        let (_, ec_pem) = x509_parser::pem::parse_x509_pem(id.cert_pem.as_bytes()).expect("ec pem");
        let (_, ec_cert) =
            x509_parser::certificate::X509Certificate::from_der(&ec_pem.contents).expect("ec der");

        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let mut saw_rsa = false;
        let mut saw_ec = false;
        for &algorithm in provider.signature_verification_algorithms.all {
            let sig = Sva::signature_alg_id(algorithm);
            if sig != alg_id::RSA_PKCS1_SHA256 && sig != alg_id::ECDSA_SHA256 {
                continue;
            }
            let key = Sva::public_key_alg_id(algorithm);
            if key == alg_id::RSA_ENCRYPTION {
                saw_rsa = true;
                assert!(spki_matches_public_key_alg(rsa_cert.public_key(), key));
                assert!(!spki_matches_public_key_alg(ec_cert.public_key(), key));
            } else if key == alg_id::ECDSA_P256 {
                saw_ec = true;
                assert!(spki_matches_public_key_alg(ec_cert.public_key(), key));
                assert!(!spki_matches_public_key_alg(rsa_cert.public_key(), key));
            }
        }
        assert!(saw_rsa && saw_ec, "expected RSA and ECDSA P-256 candidates");
    }

    #[test]
    fn spki_parameters_must_be_universal_primitive() {
        use rustls_pki_types::alg_id;
        use x509_parser::asn1_rs::{Any, Class, Header, Length, Oid, Tag};
        use x509_parser::oid_registry::{OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS1_RSAENCRYPTION};
        use x509_parser::x509::AlgorithmIdentifier;

        fn param(
            class: Class,
            constructed: bool,
            tag: Tag,
            content: &'static [u8],
        ) -> Any<'static> {
            Any::new(
                Header::new(class, constructed, tag, Length::Definite(content.len())),
                content,
            )
        }

        fn alg<'a>(oid: Oid<'a>, parameters: Option<Any<'a>>) -> AlgorithmIdentifier<'a> {
            AlgorithmIdentifier {
                algorithm: oid,
                parameters,
            }
        }

        const EMPTY: &[u8] = &[];
        const P256_OID_CONTENT: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

        // Universal primitive NULL is the valid rsaEncryption parameter.
        let rsa_ok = alg(
            OID_PKCS1_RSAENCRYPTION,
            Some(param(Class::Universal, false, Tag::Null, EMPTY)),
        );
        assert!(algorithm_matches_public_key_alg(
            &rsa_ok,
            alg_id::RSA_ENCRYPTION
        ));
        // Absent params remain accepted for RSA (pre-existing compatibility).
        assert!(algorithm_matches_public_key_alg(
            &alg(OID_PKCS1_RSAENCRYPTION, None),
            alg_id::RSA_ENCRYPTION
        ));
        // Context-specific [5] NULL (85 00) and constructed NULL must be rejected.
        let rsa_ctx = alg(
            OID_PKCS1_RSAENCRYPTION,
            Some(param(Class::ContextSpecific, false, Tag::Null, EMPTY)),
        );
        assert!(!algorithm_matches_public_key_alg(
            &rsa_ctx,
            alg_id::RSA_ENCRYPTION
        ));
        let rsa_constructed = alg(
            OID_PKCS1_RSAENCRYPTION,
            Some(param(Class::Universal, true, Tag::Null, EMPTY)),
        );
        assert!(!algorithm_matches_public_key_alg(
            &rsa_constructed,
            alg_id::RSA_ENCRYPTION
        ));

        // Universal primitive OID is the valid EC parameter.
        let ec_ok = alg(
            OID_KEY_TYPE_EC_PUBLIC_KEY,
            Some(param(Class::Universal, false, Tag::Oid, P256_OID_CONTENT)),
        );
        assert!(algorithm_matches_public_key_alg(&ec_ok, alg_id::ECDSA_P256));
        // Context-specific OID and constructed OID encodings must be rejected.
        let ec_ctx = alg(
            OID_KEY_TYPE_EC_PUBLIC_KEY,
            Some(param(
                Class::ContextSpecific,
                false,
                Tag::Oid,
                P256_OID_CONTENT,
            )),
        );
        assert!(!algorithm_matches_public_key_alg(
            &ec_ctx,
            alg_id::ECDSA_P256
        ));
        let ec_constructed = alg(
            OID_KEY_TYPE_EC_PUBLIC_KEY,
            Some(param(Class::Universal, true, Tag::Oid, P256_OID_CONTENT)),
        );
        assert!(!algorithm_matches_public_key_alg(
            &ec_constructed,
            alg_id::ECDSA_P256
        ));
    }
}
