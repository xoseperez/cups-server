// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// Helpers shared by the integration tests: scratch folders, fixture paths,
// requests as a station writes them, and a decoder for answers.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A folder under the system temporary directory, removed when dropped.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cups-server-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Writes a file, creating its folders, and returns its path.
    pub fn write(&self, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, contents).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A file of the golden-test inputs, as a TOML string literal.
pub fn input(name: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/inputs")
        .join(name);
    format!("{:?}", p.to_str().unwrap())
}

/// The contents of a golden-test input.
pub fn input_bytes(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/inputs")
            .join(name),
    )
    .unwrap()
}

/// A signature file as the signing script writes it: the key CRC, then a
/// DER signature (here a well-formed stand-in).
pub fn signature_file(key_crc: u32) -> Vec<u8> {
    let mut v = key_crc.to_le_bytes().to_vec();
    v.extend([0x30, 0x44, 0x02, 0x20]);
    v.extend([0x11; 32]);
    v.extend([0x02, 0x20]);
    v.extend([0x22; 32]);
    v
}

/// What a station reports.
pub struct Report<'a> {
    pub router: &'a str,
    pub cups_uri: &'a str,
    pub tc_uri: &'a str,
    pub cups_crc: u32,
    pub tc_crc: u32,
    pub model: &'a str,
    pub package: &'a str,
    pub keys: Vec<u32>,
}

impl Default for Report<'_> {
    fn default() -> Self {
        Report {
            router: "::1",
            cups_uri: "",
            tc_uri: "",
            cups_crc: 0,
            tc_crc: 0,
            model: "linux",
            package: "0.9.0",
            keys: vec![],
        }
    }
}

impl Report<'_> {
    pub fn json(&self) -> Vec<u8> {
        let keys: Vec<String> = self.keys.iter().map(|k| k.to_string()).collect();
        format!(
            r#"{{"router":"{}","cupsUri":"{}","tcUri":"{}","cupsCredCrc":{},"tcCredCrc":{},"station":"2.0.6(test) 2026-11-16","model":"{}","package":"{}","keys":[{}]}}"#,
            self.router, self.cups_uri, self.tc_uri, self.cups_crc, self.tc_crc, self.model, self.package, keys.join(",")
        )
        .into_bytes()
    }
}

/// The six segments of an answer, decoded as the station reads them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    pub cups_uri: Vec<u8>,
    pub tc_uri: Vec<u8>,
    pub cups_cred: Vec<u8>,
    pub tc_cred: Vec<u8>,
    pub signature: Vec<u8>,
    pub image: Vec<u8>,
}

pub fn decode(body: &[u8]) -> Decoded {
    let mut pos = 0;
    let mut take = |width: usize| {
        let mut len = 0usize;
        for i in 0..width {
            len |= (body[pos + i] as usize) << (8 * i);
        }
        pos += width;
        let seg = body[pos..pos + len].to_vec();
        pos += len;
        seg
    };
    let d = Decoded {
        cups_uri: take(1),
        tc_uri: take(1),
        cups_cred: take(2),
        tc_cred: take(2),
        signature: take(4),
        image: take(4),
    };
    assert_eq!(pos, body.len(), "trailing bytes after the six segments");
    d
}
