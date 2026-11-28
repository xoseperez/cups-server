// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// The CUPS wire format: the gateway's update-info request and the segments
// of the answer.

//! The CUPS wire format, as Basic Station's `cups.c` reads it.
//!
//! The gateway posts a JSON object describing what it has. The answer is a
//! binary body of six length-prefixed segments, always all six and always in
//! this order, with little-endian lengths:
//!
//! | Segment                  | Length prefix |
//! | ------------------------ | ------------- |
//! | CUPS URI                 | 1 byte        |
//! | network-server (TC) URI  | 1 byte        |
//! | CUPS credentials         | 2 bytes       |
//! | network-server credentials | 2 bytes     |
//! | firmware signature       | 4 bytes       |
//! | firmware image           | 4 bytes       |
//!
//! A zero length means "no change". The signature segment is the 4-byte
//! CRC-32 of the signing key's public key, then the DER ECDSA signature.

use bytes::Bytes;
use serde::Deserialize;

/// The longest URI a one-byte length can carry.
pub const MAX_URI_LEN: usize = u8::MAX as usize;
/// The signature segment's bounds in the station: 4 bytes of key CRC and a
/// DER signature of 4 to 128 bytes.
pub const SIGNATURE_SEGMENT_LEN: std::ops::RangeInclusive<usize> = 8..=132;
/// The station reads segment lengths as signed 32-bit values.
pub const MAX_IMAGE_LEN: usize = i32::MAX as usize;

/// What a gateway reports about itself when it checks in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfoRequest {
    /// The gateway EUI.
    pub router: u64,
    /// The CUPS URI it has, empty if none.
    pub cups_uri: String,
    /// The network-server URI it has, empty if none.
    pub tc_uri: String,
    /// CRC-32 of its stored CUPS credential set.
    pub cups_cred_crc: u32,
    /// CRC-32 of its stored network-server credential set.
    pub tc_cred_crc: u32,
    /// The station's own version string.
    pub station: String,
    /// The platform, which releases match against.
    pub model: String,
    /// The firmware version it runs.
    pub package: String,
    /// CRC-32 of each signing public key it holds.
    pub keys: Vec<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRequest {
    router: serde_json::Value,
    cups_uri: Option<String>,
    tc_uri: Option<String>,
    cups_cred_crc: u64,
    tc_cred_crc: u64,
    station: Option<String>,
    model: String,
    package: String,
    #[serde(default)]
    keys: Vec<u64>,
}

fn crc(name: &str, v: u64) -> Result<u32, String> {
    u32::try_from(v).map_err(|_| format!("{name} {v} is larger than a CRC-32"))
}

/// Parses an update-info request body.
pub fn parse_request(body: &[u8]) -> Result<UpdateInfoRequest, String> {
    let raw: RawRequest =
        serde_json::from_slice(body).map_err(|e| format!("bad request JSON: {e}"))?;
    let router = parse_router(&raw.router)?;
    let keys = raw
        .keys
        .iter()
        .map(|&k| crc("key CRC", k))
        .collect::<Result<_, _>>()?;
    Ok(UpdateInfoRequest {
        router,
        cups_uri: raw.cups_uri.unwrap_or_default(),
        tc_uri: raw.tc_uri.unwrap_or_default(),
        cups_cred_crc: crc("cupsCredCrc", raw.cups_cred_crc)?,
        tc_cred_crc: crc("tcCredCrc", raw.tc_cred_crc)?,
        station: raw.station.unwrap_or_default(),
        model: raw.model,
        package: raw.package,
        keys,
    })
}

/// Reads the `router` field: a number or a string in any form Basic Station
/// uses for an EUI.
fn parse_router(v: &serde_json::Value) -> Result<u64, String> {
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| format!("router {n} is not an EUI")),
        serde_json::Value::String(s) => {
            parse_eui(s).ok_or_else(|| format!("router {s:?} is not an EUI"))
        }
        _ => Err("router must be a string or a number".into()),
    }
}

/// Parses an EUI written as 16 hex digits, as eight hex bytes separated by
/// `-` or `:`, or in ID6 form (four 16-bit hex groups separated by `:`,
/// with `::` standing for zero groups, as the station writes it).
pub fn parse_eui(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return u64::from_str_radix(s, 16).ok();
    }
    for sep in ['-', ':'] {
        let parts: Vec<&str> = s.split(sep).collect();
        if parts.len() == 8
            && parts
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return u64::from_str_radix(&parts.concat(), 16).ok();
        }
    }
    parse_id6(s)
}

fn parse_id6(s: &str) -> Option<u64> {
    fn groups(part: &str) -> Option<Vec<u16>> {
        if part.is_empty() {
            return Some(Vec::new());
        }
        part.split(':')
            .map(|g| {
                (!g.is_empty() && g.len() <= 4)
                    .then(|| u16::from_str_radix(g, 16).ok())
                    .flatten()
            })
            .collect()
    }
    let all = match s.split_once("::") {
        Some((head, tail)) => {
            let (head, tail) = (groups(head)?, groups(tail)?);
            if head.len() + tail.len() > 3 {
                return None;
            }
            let zeros = 4 - head.len() - tail.len();
            [head, vec![0; zeros], tail].concat()
        }
        None => groups(s)?,
    };
    if all.len() != 4 {
        return None;
    }
    Some(all.iter().fold(0u64, |acc, &g| acc << 16 | g as u64))
}

/// An EUI as the server writes it in file names and logs: 16 lower-case hex
/// digits.
pub fn format_eui(eui: u64) -> String {
    format!("{eui:016x}")
}

/// The longest host name the station takes from a URI.
const MAX_URI_HOST_LEN: usize = 127;

/// Checks a URI as the station does before using it: `scheme://host:port`,
/// where the scheme is `tls_scheme` (`https`, `wss`) or the same without the
/// final `s`, the port is required and there is no path, not even `/`. An
/// IPv6 address goes in brackets.
///
/// A URI the station would refuse is refused when the configuration loads;
/// sent to a gateway, it would leave the gateway unable to reach anything
/// until someone fixes it by hand.
pub fn check_station_uri(uri: &str, tls_scheme: &str) -> Result<(), String> {
    let plain = &tls_scheme[..tls_scheme.len() - 1];
    if uri.len() > MAX_URI_LEN {
        return Err(format!(
            "the URI is {} bytes; CUPS carries at most {MAX_URI_LEN}",
            uri.len()
        ));
    }
    if !uri.is_ascii()
        || uri
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("the URI must be ASCII with no spaces".into());
    }
    let rest = [tls_scheme, plain]
        .iter()
        .find_map(|s| {
            let head = uri.get(..s.len() + 3)?;
            head.eq_ignore_ascii_case(&format!("{s}://"))
                .then(|| &uri[s.len() + 3..])
        })
        .ok_or_else(|| format!("the URI must start with {tls_scheme}:// or {plain}://"))?;
    let (host, after) = match rest.strip_prefix('[') {
        Some(v6) => {
            let end = v6.find(']').ok_or("an IPv6 address needs its closing ]")?;
            (&v6[..end], &v6[end + 1..])
        }
        None => rest.split_at(rest.find([':', '/']).unwrap_or(rest.len())),
    };
    if host.is_empty() {
        return Err("the URI has no host".into());
    }
    if host.len() > MAX_URI_HOST_LEN {
        return Err(format!(
            "the host is longer than the station takes ({MAX_URI_HOST_LEN} bytes)"
        ));
    }
    let Some(port) = after.strip_prefix(':') else {
        return Err(if after.starts_with('/') {
            "the station takes no path in this URI, not even /".into()
        } else {
            "the URI needs a port: the station has no default".into()
        });
    };
    if port.contains('/') {
        return Err("the station takes no path in this URI, not even /".into());
    }
    match port.parse::<u16>() {
        Ok(p) if p > 0 && port.bytes().all(|b| b.is_ascii_digit()) => Ok(()),
        _ => Err(format!("port {port:?} is not a number from 1 to 65535")),
    }
}

/// The segments of one answer. `None` sends a zero length: no change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Segments {
    pub cups_uri: Option<Bytes>,
    pub tc_uri: Option<Bytes>,
    pub cups_cred: Option<Bytes>,
    pub tc_cred: Option<Bytes>,
    /// Key CRC (4 bytes) followed by the DER signature.
    pub signature: Option<Bytes>,
    pub image: Option<Bytes>,
}

impl Segments {
    /// Whether the answer changes nothing.
    pub fn is_empty(&self) -> bool {
        *self == Segments::default()
    }

    /// The body as a list of chunks: everything up to the image's length
    /// prefix in the first, then the image itself, so the image is never
    /// copied.
    ///
    /// The lengths must fit their prefixes; configuration loading checks
    /// that before a segment can be built.
    pub fn encode(&self) -> Vec<Bytes> {
        fn put(head: &mut Vec<u8>, seg: &Option<Bytes>, width: usize) {
            let data = seg.as_deref().unwrap_or(&[]);
            assert!(
                width == 4 || data.len() < 1 << (8 * width),
                "segment too long for its prefix"
            );
            head.extend_from_slice(&(data.len() as u32).to_le_bytes()[..width]);
            head.extend_from_slice(data);
        }
        let mut head = Vec::new();
        put(&mut head, &self.cups_uri, 1);
        put(&mut head, &self.tc_uri, 1);
        put(&mut head, &self.cups_cred, 2);
        put(&mut head, &self.tc_cred, 2);
        put(&mut head, &self.signature, 4);
        let image = self.image.clone().unwrap_or_default();
        assert!(image.len() <= MAX_IMAGE_LEN, "image too long");
        head.extend_from_slice(&(image.len() as u32).to_le_bytes());
        let mut chunks = vec![Bytes::from(head)];
        if !image.is_empty() {
            chunks.push(image);
        }
        chunks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn station_request_parses() {
        // As the station builds it: router in ID6 form, unsigned CRCs.
        let body = br#"{"router":"::1","cupsUri":"https://cups:6040","tcUri":"wss://lns:6887",
            "cupsCredCrc":3735928559,"tcCredCrc":0,"station":"2.0.6(linux/std) 2026-01-01",
            "model":"linux","package":"1.0.0","keys":[1234,4294967295]}"#;
        let r = parse_request(body).unwrap();
        assert_eq!(r.router, 1);
        assert_eq!(r.cups_cred_crc, 0xdeadbeef);
        assert_eq!(r.keys, vec![1234, u32::MAX]);
        assert_eq!(r.model, "linux");
    }

    #[test]
    fn missing_uris_and_keys_are_empty() {
        let body = br#"{"router":"0016c001ff10a235","cupsUri":null,"cupsCredCrc":0,"tcCredCrc":0,"model":"m","package":"p"}"#;
        let r = parse_request(body).unwrap();
        assert_eq!(
            (r.cups_uri.as_str(), r.tc_uri.as_str(), r.keys.len()),
            ("", "", 0)
        );
    }

    #[test]
    fn malformed_requests_are_refused() {
        for body in [
            &b"not json"[..],
            br#"{"cupsCredCrc":0,"tcCredCrc":0,"model":"m","package":"p"}"#,
            br#"{"router":"xyz","cupsCredCrc":0,"tcCredCrc":0,"model":"m","package":"p"}"#,
            br#"{"router":1,"cupsCredCrc":4294967296,"tcCredCrc":0,"model":"m","package":"p"}"#,
            br#"{"router":1,"cupsCredCrc":0,"tcCredCrc":0,"package":"p"}"#,
            br#"{"router":1,"cupsCredCrc":0,"tcCredCrc":0,"model":"m"}"#,
            br#"{"router":1,"cupsCredCrc":-1,"tcCredCrc":0,"model":"m","package":"p"}"#,
        ] {
            assert!(
                parse_request(body).is_err(),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn eui_forms() {
        let eui = 0x0016_c001_ff10_a235;
        for s in [
            "0016c001ff10a235",
            "00-16-C0-01-FF-10-A2-35",
            "00:16:c0:01:ff:10:a2:35",
            "16:c001:ff10:a235",
        ] {
            assert_eq!(parse_eui(s), Some(eui), "{s}");
        }
        assert_eq!(parse_eui("::0"), Some(0));
        assert_eq!(parse_eui("1::"), Some(1 << 48));
        assert_eq!(parse_eui("1::2"), Some(1 << 48 | 2));
        assert_eq!(parse_eui("1:2::"), Some(1 << 48 | 2 << 32));
        assert_eq!(parse_eui("::1:2"), Some(1 << 16 | 2));
        for bad in [
            "",
            "1:2:3",
            "1:2:3:4:5",
            "12345::",
            "1::2::3",
            "g::",
            "1:::2",
            "0016c001ff10a23",
        ] {
            assert_eq!(parse_eui(bad), None, "{bad}");
        }
        assert_eq!(format_eui(eui), "0016c001ff10a235");
    }

    #[test]
    fn uris_the_station_accepts() {
        for ok in [
            "https://cups.example.net:6040",
            "http://10.0.0.1:80",
            "HTTPS://h:1",
            "https://[2001:db8::1]:443",
        ] {
            assert_eq!(check_station_uri(ok, "https"), Ok(()), "{ok}");
        }
        assert_eq!(
            check_station_uri("wss://eu1.cloud.thethings.network:8887", "wss"),
            Ok(())
        );
        assert_eq!(check_station_uri("ws://lns:1", "wss"), Ok(()));
    }

    #[test]
    fn uris_the_station_refuses() {
        for (bad, why) in [
            ("https://cups.example.net", "needs a port"),
            ("https://cups.example.net:6040/", "no path"),
            ("https://cups.example.net/path", "no path"),
            ("https://:6040", "no host"),
            ("wss://lns:6887", "must start with https:// or http://"),
            ("https://h:0", "not a number"),
            ("https://h:http", "not a number"),
            ("https://h:65536", "not a number"),
            ("https://[::1:443", "closing ]"),
            ("https://h :1", "no spaces"),
        ] {
            let e = check_station_uri(bad, "https").unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
        let long_host = format!("https://{}:1", "h".repeat(128));
        assert!(check_station_uri(&long_host, "https")
            .unwrap_err()
            .contains("longer"));
    }

    #[test]
    fn empty_answer_is_fourteen_zero_bytes() {
        let chunks = Segments::default().encode();
        assert_eq!(chunks.concat(), vec![0u8; 1 + 1 + 2 + 2 + 4 + 4]);
    }

    #[test]
    fn segments_in_order_with_little_endian_lengths() {
        let s = Segments {
            cups_uri: Some(Bytes::from_static(b"https://c")),
            tc_uri: None,
            cups_cred: None,
            tc_cred: Some(Bytes::from(vec![7u8; 0x123])),
            signature: Some(Bytes::from_static(&[1, 2, 3, 4, 0x30, 0x02, 0, 0])),
            image: Some(Bytes::from_static(b"IMAGE")),
        };
        let body = s.encode().concat();
        let mut want = vec![9u8];
        want.extend(b"https://c");
        want.push(0);
        want.extend([0, 0]);
        want.extend([0x23, 0x01]);
        want.extend(vec![7u8; 0x123]);
        want.extend([8, 0, 0, 0, 1, 2, 3, 4, 0x30, 0x02, 0, 0]);
        want.extend([5, 0, 0, 0]);
        want.extend(b"IMAGE");
        assert_eq!(body, want);
    }
}
