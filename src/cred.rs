// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// Credential sets in the form Basic Station receives them over CUPS.

//! Credential sets in the form Basic Station receives them over CUPS.
//!
//! A set travels as one blob: the trust certificate, then the client
//! certificate, then the client key, each as one DER object. The station
//! splits the blob by reading ASN.1 SEQUENCE lengths. A missing certificate
//! or key is sent as four zero bytes. Without a client certificate, the key
//! part may instead be an authorization token: HTTP header lines that the
//! station adds to its requests, sent as text to the end of the blob.
//!
//! After storing a set, the station reports a CRC-32 over the files it wrote,
//! counting an empty file as four zero bytes. That equals the CRC-32 of the
//! blob, so comparing it with the configured set's CRC tells whether the
//! gateway already has the set. Both sides must therefore agree on every
//! byte: PEM input is reduced to the DER of one block, so line endings,
//! trailing spaces and text around the block never change the CRC. This
//! follows the normalisation in Basic Station's own test CUPS server.

use std::fmt;

/// Four zero bytes stand for a missing certificate or key in the blob.
const ABSENT: [u8; 4] = [0, 0, 0, 0];

/// The largest blob: its length travels as a 16-bit value.
pub const MAX_BLOB_LEN: usize = u16::MAX as usize;

/// The part of a credential set an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Trust,
    Crt,
    Key,
    Token,
    /// The set as a whole.
    Set,
}

/// Why a credential set could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredError {
    pub part: Part,
    pub message: String,
}

impl fmt::Display for CredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let part = match self.part {
            Part::Trust => "trust",
            Part::Crt => "crt",
            Part::Key => "key",
            Part::Token => "token",
            Part::Set => "credential set",
        };
        write!(f, "{part}: {}", self.message)
    }
}

impl std::error::Error for CredError {}

fn err<T>(msg: impl Into<String>) -> Result<T, String> {
    Err(msg.into())
}

fn in_part(part: Part) -> impl FnOnce(String) -> CredError {
    move |message| CredError { part, message }
}

/// How the gateway authenticates itself to the server the set is for.
#[derive(Debug, Clone, Copy)]
pub enum Client<'a> {
    /// Server authentication only: the set holds just the trust.
    None,
    /// A client certificate and its private key (PEM or DER file contents).
    Cert { crt: &'a [u8], key: &'a [u8] },
    /// An authorization token file: one or more `Name: value` header lines.
    Token(&'a [u8]),
}

/// A credential set ready to send, with the CRC the station will report
/// once it has stored it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredSet {
    blob: Vec<u8>,
    crc: u32,
}

impl CredSet {
    /// Builds a set from file contents. `trust` is the certificate of the
    /// authority that signed the server's certificate, PEM or DER.
    pub fn build(trust: &[u8], client: Client<'_>) -> Result<CredSet, CredError> {
        let mut blob = certificate_der(trust).map_err(in_part(Part::Trust))?;
        match client {
            Client::None => {
                blob.extend_from_slice(&ABSENT);
                blob.extend_from_slice(&ABSENT);
            }
            Client::Cert { crt, key } => {
                blob.extend(certificate_der(crt).map_err(in_part(Part::Crt))?);
                blob.extend(private_key_der(key).map_err(in_part(Part::Key))?);
            }
            Client::Token(token) => {
                blob.extend_from_slice(&ABSENT);
                blob.extend(token_text(token).map_err(in_part(Part::Token))?);
            }
        }
        if blob.len() > MAX_BLOB_LEN {
            return Err(CredError {
                part: Part::Set,
                message: format!(
                    "the set is {} bytes; a CUPS credential segment holds at most {MAX_BLOB_LEN}",
                    blob.len()
                ),
            });
        }
        let crc = crc32fast::hash(&blob);
        Ok(CredSet { blob, crc })
    }

    /// The bytes of the credential segment, without its length prefix.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// The CRC-32 the station reports for this set once it has stored it.
    pub fn crc(&self) -> u32 {
        self.crc
    }
}

/// The DER of a certificate file: the first `CERTIFICATE` block of a PEM
/// file, or the file itself when it is already DER.
///
/// A trust file with several certificates yields only the first, because
/// the station reads exactly one object per part.
pub fn certificate_der(input: &[u8]) -> Result<Vec<u8>, String> {
    if is_der(input) {
        return single_der(input);
    }
    match first_pem_block(input, |label| label == "CERTIFICATE")? {
        Some(der) => single_der(&der),
        None => err("no CERTIFICATE block (expected PEM or DER)"),
    }
}

/// The DER of a private key file: the first private-key block of a PEM file
/// (SEC1 `EC PRIVATE KEY`, PKCS#8 `PRIVATE KEY` or PKCS#1 `RSA PRIVATE KEY`),
/// or the file itself when it is already DER.
///
/// Other blocks, such as the `EC PARAMETERS` block that
/// `openssl ecparam -genkey` writes first, are skipped.
pub fn private_key_der(input: &[u8]) -> Result<Vec<u8>, String> {
    if is_der(input) {
        return single_der(input);
    }
    let is_key =
        |label: &str| matches!(label, "EC PRIVATE KEY" | "PRIVATE KEY" | "RSA PRIVATE KEY");
    match first_pem_block(input, is_key)? {
        Some(der) => single_der(&der),
        None if find_label(input, "ENCRYPTED PRIVATE KEY") => {
            err("the key is encrypted; the station needs it unencrypted")
        }
        None => err("no private-key block (expected PEM or DER)"),
    }
}

/// A token file as the station stores it: surrounding whitespace removed and
/// one CRLF added, so the station sends it as complete header lines.
///
/// Each line must be `Name: value`, as the station requires before it sends
/// the token.
pub fn token_text(input: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(input)
        .ok()
        .filter(|t| t.is_ascii())
        .ok_or("the token must be ASCII text")?;
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b');
    if text.is_empty() {
        return err("the token file is empty");
    }
    // The station tells a token from a DER key by its first byte: 0x30
    // (the character '0') would be read as the start of a SEQUENCE.
    if text.as_bytes()[0] == 0x30 {
        return err("a token line can't start with '0' (the station would read it as DER)");
    }
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some((name, _value)) = line.split_once(": ") else {
            return err(format!("line {line:?} is not a 'Name: value' header"));
        };
        let valid_name = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_name {
            return err(format!("{name:?} is not a valid header name"));
        }
    }
    let mut out = text.as_bytes().to_vec();
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

fn is_der(input: &[u8]) -> bool {
    input.first() == Some(&0x30)
}

/// Checks that `der` is exactly one SEQUENCE whose length the station can
/// read, and returns it.
///
/// The station reads a long-form length as two bytes, whatever the length
/// byte says. DER uses a one-byte long form for contents of 128 to 255
/// bytes, which the station would misread and so split the blob in the
/// wrong place. A PKCS#8 P-256 key (138 bytes) is the common case.
fn single_der(der: &[u8]) -> Result<Vec<u8>, String> {
    if der.len() < 2 || der[0] != 0x30 {
        return err("not a DER SEQUENCE");
    }
    let total = match der[1] {
        n if n < 0x80 => n as usize + 2,
        0x82 if der.len() >= 4 => ((der[2] as usize) << 8 | der[3] as usize) + 4,
        0x81 => {
            return err(
                "its DER length uses the one-byte long form (128 to 255 bytes), which the \
                 station misreads; for an EC key, convert it to SEC1 \
                 (openssl ec -in key.pem -out key-sec1.pem)",
            )
        }
        _ => return err("its DER length form isn't one the station can read"),
    };
    if total != der.len() {
        return err(format!(
            "the DER object is {total} bytes but the data is {} bytes",
            der.len()
        ));
    }
    Ok(der.to_vec())
}

fn find_label(input: &[u8], label: &str) -> bool {
    let begin = format!("BEGIN {label}-");
    input.windows(begin.len()).any(|w| w == begin.as_bytes())
}

/// Decodes the first PEM block whose label `want` accepts.
///
/// Lines are split on LF with any trailing whitespace (CR included)
/// ignored, and text outside blocks is ignored. Blocks with other labels
/// are skipped. A matching block with headers (such as an encrypted key's
/// `Proc-Type`) or characters outside base64 is an error.
fn first_pem_block(input: &[u8], want: impl Fn(&str) -> bool) -> Result<Option<Vec<u8>>, String> {
    let Ok(text) = std::str::from_utf8(input) else {
        return err("neither DER nor PEM text");
    };
    let mut lines = text.split('\n').map(|l| l.trim_end());
    while let Some(line) = lines.next() {
        let Some(label) = pem_label(line, "BEGIN") else {
            continue;
        };
        let wanted = want(label);
        let mut b64 = String::new();
        let mut ended = false;
        for body in lines.by_ref() {
            if let Some(end) = pem_label(body, "END") {
                if end != label {
                    return err(format!("PEM block {label:?} ends with {end:?}"));
                }
                ended = true;
                break;
            }
            b64.push_str(body);
        }
        if !ended {
            return err(format!("PEM block {label:?} has no END line"));
        }
        if wanted {
            if b64.contains(':') {
                return err(format!(
                    "PEM block {label:?} has headers (is it encrypted?)"
                ));
            }
            return base64_decode(&b64)
                .map(Some)
                .ok_or_else(|| format!("PEM block {label:?} isn't valid base64"));
        }
    }
    Ok(None)
}

/// The label of a `-----BEGIN label-----` or `-----END label-----` line.
fn pem_label<'a>(line: &'a str, kind: &str) -> Option<&'a str> {
    let rest = line.trim_start_matches('-');
    if rest.len() == line.len() {
        return None;
    }
    let rest = rest.strip_prefix(kind)?.strip_prefix(' ')?;
    let label = rest.trim_end_matches('-');
    (label.len() < rest.len() && !label.is_empty() && !label.contains('-')).then_some(label)
}

/// Standard base64 with padding; spaces and tabs inside lines are ignored,
/// as in Basic Station's test server.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let chars: Vec<u8> = text
        .bytes()
        .filter(|c| !matches!(c, b' ' | b'\t'))
        .collect();
    let data_len = chars.iter().rposition(|&c| c != b'=').map_or(0, |p| p + 1);
    let padding = chars.len() - data_len;
    if chars.len() % 4 != 0 || padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(chars.len() / 4 * 3);
    for quad in chars[..data_len].chunks(4) {
        let mut acc = 0u32;
        for &c in quad {
            acc = acc << 6 | value(c)?;
        }
        match quad.len() {
            4 => out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]),
            3 => out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]),
            2 => out.push((acc >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(content_len: usize) -> Vec<u8> {
        let mut v = vec![0x30];
        if content_len < 0x80 {
            v.push(content_len as u8);
        } else if content_len < 0x100 {
            v.extend([0x81, content_len as u8]);
        } else {
            v.extend([0x82, (content_len >> 8) as u8, content_len as u8]);
        }
        v.extend(std::iter::repeat_n(0x05, content_len));
        v
    }

    fn pem(label: &str, der: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for c in der.chunks(3) {
            let n = c.len();
            let v = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                b64.push(if i <= n {
                    T[(v >> (18 - 6 * i) & 63) as usize] as char
                } else {
                    '='
                });
            }
        }
        let body: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            body.join("\n")
        )
    }

    #[test]
    fn base64_round_trips() {
        for n in 0..10 {
            let data: Vec<u8> = (0..n as u8).collect();
            let p = pem("X", &data);
            let body: String = p.lines().filter(|l| !l.starts_with('-')).collect();
            assert_eq!(base64_decode(&body).unwrap(), data, "length {n}");
        }
        assert!(base64_decode("abc").is_none());
        assert!(base64_decode("ab!d").is_none());
    }

    #[test]
    fn pem_and_der_give_the_same_bytes() {
        let cert = seq(300);
        assert_eq!(certificate_der(&cert).unwrap(), cert);
        assert_eq!(
            certificate_der(pem("CERTIFICATE", &cert).as_bytes()).unwrap(),
            cert
        );
        let crlf = pem("CERTIFICATE", &cert).replace('\n', "  \r\n");
        assert_eq!(certificate_der(crlf.as_bytes()).unwrap(), cert);
    }

    #[test]
    fn first_certificate_of_a_chain_is_used() {
        let (a, b) = (seq(300), seq(400));
        let chain = format!("{}{}", pem("CERTIFICATE", &a), pem("CERTIFICATE", &b));
        assert_eq!(certificate_der(chain.as_bytes()).unwrap(), a);
    }

    #[test]
    fn ec_parameters_block_is_skipped() {
        let key = seq(119);
        let file = format!(
            "{}{}",
            pem("EC PARAMETERS", &[0x06, 0x01, 0x01]),
            pem("EC PRIVATE KEY", &key)
        );
        assert_eq!(private_key_der(file.as_bytes()).unwrap(), key);
    }

    #[test]
    fn one_byte_long_form_is_refused() {
        let pkcs8 = seq(135);
        let e = private_key_der(pem("PRIVATE KEY", &pkcs8).as_bytes()).unwrap_err();
        assert!(e.contains("one-byte long form"), "{e}");
        assert!(single_der(&seq(119)).is_ok());
        assert!(single_der(&seq(1200)).is_ok());
    }

    #[test]
    fn trailing_bytes_after_der_are_refused() {
        let mut der = seq(10);
        der.push(0);
        assert!(certificate_der(&der).is_err());
    }

    #[test]
    fn encrypted_keys_are_refused() {
        let file = pem("ENCRYPTED PRIVATE KEY", &seq(200));
        assert!(private_key_der(file.as_bytes())
            .unwrap_err()
            .contains("encrypted"));
        let legacy = "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES\n\nAAAA\n-----END EC PRIVATE KEY-----\n";
        assert!(private_key_der(legacy.as_bytes()).is_err());
    }

    #[test]
    fn tokens_are_trimmed_and_end_in_crlf() {
        assert_eq!(
            token_text(b"  Authorization: Bearer abc \n\n").unwrap(),
            b"Authorization: Bearer abc\r\n"
        );
        assert_eq!(
            token_text(b"Authorization: Bearer abc\r\nX-Gw: 1\n").unwrap(),
            b"Authorization: Bearer abc\r\nX-Gw: 1\r\n"
        );
        assert!(token_text(b"Bearer abc").is_err());
        assert!(token_text(b"0x: 1").is_err());
        assert!(token_text(b"Bad Name: 1").is_err());
        assert!(token_text(b"\n").is_err());
    }

    #[test]
    fn blob_layout() {
        let (ca, crt, key) = (seq(300), seq(400), seq(119));
        let set = CredSet::build(
            &ca,
            Client::Cert {
                crt: &crt,
                key: &key,
            },
        )
        .unwrap();
        assert_eq!(set.blob(), [ca.clone(), crt, key].concat());
        assert_eq!(set.crc(), crc32fast::hash(set.blob()));

        let set = CredSet::build(&ca, Client::None).unwrap();
        assert_eq!(set.blob(), [ca.clone(), vec![0; 8]].concat());

        let set = CredSet::build(&ca, Client::Token(b"Authorization: Bearer t\n")).unwrap();
        assert_eq!(
            set.blob(),
            [ca, vec![0; 4], b"Authorization: Bearer t\r\n".to_vec()].concat()
        );
    }
}
