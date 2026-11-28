// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// What to send a gateway that has checked in.

//! What to send a gateway that has checked in.
//!
//! Each segment is sent only when the gateway's file configures it and the
//! gateway reports something different, so a gateway that is up to date gets
//! an empty answer and nothing is ever written twice. Firmware is offered
//! when the gateway's release is for its model, it doesn't run that version
//! already, its version matches the release's `from_versions` (if any), and
//! the release has a signature by a key the gateway holds. An image without
//! such a signature is never sent: the gateway would download it only to
//! refuse it.

use crate::config::{Gateway, Release};
use crate::protocol::{Segments, UpdateInfoRequest};

/// The answer to one check-in, with notes for the log.
#[derive(Debug, Default)]
pub struct Answer {
    pub segments: Segments,
    /// What was sent, one entry per segment.
    pub sent: Vec<String>,
    /// Why a configured release was not offered, if it wasn't.
    pub held: Option<String>,
}

/// Works out the answer for `req` from the gateway's configuration.
pub fn answer(req: &UpdateInfoRequest, gw: &Gateway) -> Answer {
    let mut a = Answer::default();
    if let Some(uri) = &gw.cups_uri {
        if req.cups_uri.as_bytes() != uri.as_ref() {
            a.segments.cups_uri = Some(uri.clone());
            a.sent.push("cups_uri".into());
        }
    }
    if let Some(uri) = &gw.tc_uri {
        if req.tc_uri.as_bytes() != uri.as_ref() {
            a.segments.tc_uri = Some(uri.clone());
            a.sent.push("tc_uri".into());
        }
    }
    if let Some(set) = &gw.cups_cred {
        if req.cups_cred_crc != set.crc() {
            a.segments.cups_cred = Some(set.blob().to_vec().into());
            a.sent.push(format!(
                "cups_cred({} B, crc {:08x})",
                set.blob().len(),
                set.crc()
            ));
        }
    }
    if let Some(set) = &gw.tc_cred {
        if req.tc_cred_crc != set.crc() {
            a.segments.tc_cred = Some(set.blob().to_vec().into());
            a.sent.push(format!(
                "tc_cred({} B, crc {:08x})",
                set.blob().len(),
                set.crc()
            ));
        }
    }
    if let Some(rel) = &gw.release {
        match offer(req, rel) {
            Offer::Send(sig) => {
                a.segments.signature = Some(sig.segment.clone());
                a.segments.image = Some(rel.image.clone());
                a.sent.push(format!("signature(key {:08x})", sig.key_crc));
                a.sent.push(format!(
                    "image({} {}, {} B)",
                    rel.name,
                    rel.version,
                    rel.image.len()
                ));
            }
            Offer::UpToDate => {}
            Offer::Held(why) => a.held = Some(why),
        }
    }
    a
}

enum Offer<'a> {
    Send(&'a crate::config::Signature),
    UpToDate,
    Held(String),
}

fn offer<'a>(req: &UpdateInfoRequest, rel: &'a Release) -> Offer<'a> {
    if req.model != rel.model {
        return Offer::Held(format!(
            "release {} is for model {:?}, the gateway reports {:?}",
            rel.name, rel.model, req.model
        ));
    }
    if req.package == rel.version {
        return Offer::UpToDate;
    }
    if !rel.from_versions.is_empty()
        && !rel
            .from_versions
            .iter()
            .any(|p| glob_match(p, &req.package))
    {
        return Offer::Held(format!(
            "release {} doesn't update from version {:?} (from_versions {:?})",
            rel.name, req.package, rel.from_versions
        ));
    }
    match rel
        .signatures
        .iter()
        .find(|s| req.keys.contains(&s.key_crc))
    {
        Some(sig) => Offer::Send(sig),
        None => {
            let have: Vec<String> = req.keys.iter().map(|k| format!("{k:08x}")).collect();
            let signed: Vec<String> = rel
                .signatures
                .iter()
                .map(|s| format!("{:08x}", s.key_crc))
                .collect();
            Offer::Held(format!(
                "release {} is signed by keys [{}], the gateway holds [{}]",
                rel.name,
                signed.join(" "),
                have.join(" ")
            ))
        }
    }
}

/// Matches `text` against a pattern where `*` stands for any run of
/// characters and `?` for any one character.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    // Where the last `*` was, and the text position it is matched up to.
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn globs() {
        for (p, t) in [
            ("1.0.*", "1.0.3"),
            ("*", ""),
            ("*", "x"),
            ("1.?.0", "1.2.0"),
            ("*-rc*", "2.0.0-rc1"),
            ("a*b*c", "aXbYc"),
        ] {
            assert!(glob_match(p, t), "{p} {t}");
        }
        for (p, t) in [
            ("1.0.*", "1.1.0"),
            ("1.?.0", "1.10.0"),
            ("", "x"),
            ("a*b", "ac"),
            ("1.0", "1.0.0"),
        ] {
            assert!(!glob_match(p, t), "{p} {t}");
        }
    }
}
