// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// How a gateway proves which gateway it is.

//! How a gateway proves which gateway it is.
//!
//! The request names the gateway (its EUI). The server then checks that the
//! caller holds what that gateway's file says: either a client certificate
//! with a given SHA-256 fingerprint, or a bearer token with a given SHA-256.
//! The server stores only digests, so a gateway file holds no secret.

use sha2::{Digest, Sha256};
use std::fmt;

/// What a gateway must present, from its configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayAuth {
    /// SHA-256 of the client certificate (DER) it connects with.
    CertSha256([u8; 32]),
    /// SHA-256 of the token in its `Authorization: Bearer <token>` header.
    TokenSha256([u8; 32]),
}

/// What the caller presented on this connection and request.
#[derive(Debug, Clone, Copy, Default)]
pub struct Presented<'a> {
    /// The client certificate (DER), if the TLS handshake had one.
    pub client_cert: Option<&'a [u8]>,
    /// The raw `Authorization` header value, if any.
    pub authorization: Option<&'a [u8]>,
}

/// Why a caller was refused. Never carries the presented secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailure {
    NoCertificate,
    WrongCertificate,
    NoToken,
    WrongToken,
}

impl fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AuthFailure::NoCertificate => "no client certificate",
            AuthFailure::WrongCertificate => "client certificate doesn't match the gateway's",
            AuthFailure::NoToken => "no Authorization header",
            AuthFailure::WrongToken => "token doesn't match the gateway's",
        })
    }
}

/// Checks the caller against what the gateway's file requires.
pub fn check(expected: &GatewayAuth, presented: &Presented<'_>) -> Result<(), AuthFailure> {
    match expected {
        GatewayAuth::CertSha256(want) => {
            let cert = presented.client_cert.ok_or(AuthFailure::NoCertificate)?;
            digests_equal(&sha256(cert), want)
                .then_some(())
                .ok_or(AuthFailure::WrongCertificate)
        }
        GatewayAuth::TokenSha256(want) => {
            let value = presented.authorization.ok_or(AuthFailure::NoToken)?;
            digests_equal(&sha256(bearer_token(value)), want)
                .then_some(())
                .ok_or(AuthFailure::WrongToken)
        }
    }
}

/// The token in an `Authorization` value: what follows `Bearer `, or the
/// whole value when it has no such scheme.
fn bearer_token(value: &[u8]) -> &[u8] {
    match value.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case(b"bearer ") => value[7..].trim_ascii(),
        _ => value.trim_ascii(),
    }
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compares two digests in constant time, so response timing reveals nothing
/// about how much of a guess was right.
fn digests_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Parses a SHA-256 digest written as 64 hex digits, optionally with `:`
/// between bytes as `openssl x509 -fingerprint -sha256` prints it.
pub fn parse_digest(s: &str) -> Option<[u8; 32]> {
    let hex: String = s.trim().chars().filter(|&c| c != ':').collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A digest as 64 lower-case hex digits.
pub fn format_digest(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_fingerprint() {
        let cert = b"certificate der";
        let auth = GatewayAuth::CertSha256(sha256(cert));
        assert_eq!(
            check(
                &auth,
                &Presented {
                    client_cert: Some(cert),
                    ..Default::default()
                }
            ),
            Ok(())
        );
        assert_eq!(
            check(
                &auth,
                &Presented {
                    client_cert: Some(b"other"),
                    ..Default::default()
                }
            ),
            Err(AuthFailure::WrongCertificate)
        );
        assert_eq!(
            check(&auth, &Presented::default()),
            Err(AuthFailure::NoCertificate)
        );
        // A token doesn't stand in for a certificate.
        let token_only = Presented {
            authorization: Some(b"Bearer x"),
            ..Default::default()
        };
        assert_eq!(check(&auth, &token_only), Err(AuthFailure::NoCertificate));
    }

    #[test]
    fn bearer_token() {
        let auth = GatewayAuth::TokenSha256(sha256(b"NNSXS.SECRET"));
        for ok in [
            &b"Bearer NNSXS.SECRET"[..],
            b"bearer NNSXS.SECRET ",
            b"NNSXS.SECRET",
        ] {
            assert_eq!(
                check(
                    &auth,
                    &Presented {
                        authorization: Some(ok),
                        ..Default::default()
                    }
                ),
                Ok(())
            );
        }
        let wrong = Presented {
            authorization: Some(b"Bearer NNSXS.SECRE"),
            ..Default::default()
        };
        assert_eq!(check(&auth, &wrong), Err(AuthFailure::WrongToken));
        assert_eq!(
            check(&auth, &Presented::default()),
            Err(AuthFailure::NoToken)
        );
    }

    #[test]
    fn digest_forms() {
        let d = sha256(b"x");
        let hex = format_digest(&d);
        assert_eq!(parse_digest(&hex), Some(d));
        let colons: Vec<String> = d.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(parse_digest(&colons.join(":")), Some(d));
        assert_eq!(parse_digest(&hex[1..]), None);
        assert_eq!(parse_digest(&format!("{}zz", &hex[2..])), None);
    }
}
