// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// Bench fault injection, enabled only by the `[test]` section of server.toml.

//! Bench fault injection, for testing how gateways handle a failing server.
//!
//! Faults exist only when `server.toml` has a `[test]` section, and every
//! request logs a warning while one is active, so they can't be left on
//! unnoticed. They apply to every gateway.

use bytes::Bytes;
use serde::Deserialize;

/// The `[test]` section of `server.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Faults {
    /// Answer every request with this HTTP status and no body. The station
    /// treats any status but 200 as a rejection and tries its next
    /// credential set.
    pub reject: Option<u16>,
    /// Close the connection after reading the request, without answering.
    #[serde(default)]
    pub drop_connection: bool,
    /// Send only this many bytes of the answer body, then close the
    /// connection. The `Content-Length` still announces the whole body.
    pub truncate_after: Option<u64>,
    /// Flip one bit of every firmware signature, so the gateway's check of
    /// the image fails.
    #[serde(default)]
    pub corrupt_signature: bool,
    /// Offer a release even when the gateway holds none of the keys it is
    /// signed by, with its first signature: the gateway gets an image signed
    /// by a key it lacks, or a signed image while it has no key at all.
    #[serde(default)]
    pub ignore_gateway_keys: bool,
    /// Send a release's image without its signature.
    #[serde(default)]
    pub omit_signature: bool,
}

impl Faults {
    /// Whether any fault is set.
    pub fn any(&self) -> bool {
        *self != Faults::default()
    }

    /// The active faults, for the warning logged with each request.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(status) = self.reject {
            parts.push(format!("reject={status}"));
        }
        if self.drop_connection {
            parts.push("drop_connection".into());
        }
        if let Some(n) = self.truncate_after {
            parts.push(format!("truncate_after={n}"));
        }
        if self.corrupt_signature {
            parts.push("corrupt_signature".into());
        }
        if self.ignore_gateway_keys {
            parts.push("ignore_gateway_keys".into());
        }
        if self.omit_signature {
            parts.push("omit_signature".into());
        }
        parts.join(" ")
    }
}

/// A copy of a signature segment with the last bit of the DER signature
/// flipped. That byte is the end of the signature's S value, so the DER
/// still parses and only the verification fails.
pub fn corrupt_signature(segment: &Bytes) -> Bytes {
    let mut v = segment.to_vec();
    if let Some(last) = v.last_mut() {
        *last ^= 0x01;
    }
    Bytes::from(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn description_lists_each_fault() {
        assert!(!Faults::default().any());
        let f = Faults {
            reject: Some(503),
            drop_connection: true,
            truncate_after: Some(10),
            corrupt_signature: true,
            ignore_gateway_keys: true,
            omit_signature: true,
        };
        assert!(f.any());
        assert_eq!(
            f.describe(),
            "reject=503 drop_connection truncate_after=10 corrupt_signature ignore_gateway_keys omit_signature"
        );
    }

    #[test]
    fn corruption_changes_only_the_last_byte() {
        let seg = Bytes::from_static(&[1, 2, 3, 4, 0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07]);
        let bad = corrupt_signature(&seg);
        assert_eq!(bad[..11], seg[..11]);
        assert_eq!(bad[11], 0x06);
    }
}
