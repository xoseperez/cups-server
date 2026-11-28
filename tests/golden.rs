// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// Credential blobs and CRCs compared byte for byte with the ones Basic
// Station's own test CUPS server (pysys/tcutils.py) builds from the same
// files. tests/golden/generate.py regenerates expected/ from upstream.

mod common;

use common::input_bytes;
use cups_server::cred::{self, Client, CredSet};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Deserialize)]
struct Case {
    trust: String,
    crt: Option<String>,
    key: Option<String>,
    token: Option<String>,
    len: usize,
    crc: String,
}

fn expected(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/expected")
            .join(name),
    )
    .unwrap()
}

fn cases() -> BTreeMap<String, Case> {
    serde_json::from_slice(&expected("cases.json")).unwrap()
}

fn build(case: &Case) -> CredSet {
    let trust = input_bytes(&case.trust);
    let (crt, key, token) = (
        case.crt.as_deref().map(input_bytes),
        case.key.as_deref().map(input_bytes),
        case.token.as_deref().map(input_bytes),
    );
    let client = match (&crt, &key, &token) {
        (Some(crt), Some(key), None) => Client::Cert { crt, key },
        (None, None, Some(token)) => Client::Token(token),
        (None, None, None) => Client::None,
        _ => panic!("bad case"),
    };
    CredSet::build(&trust, client).unwrap()
}

#[test]
fn blobs_and_crcs_match_upstream() {
    let cases = cases();
    assert!(cases.len() >= 7);
    for (name, case) in &cases {
        let set = build(case);
        assert_eq!(set.blob(), expected(&format!("{name}.bin")), "{name}: blob");
        assert_eq!(set.blob().len(), case.len, "{name}: length");
        assert_eq!(format!("{:08x}", set.crc()), case.crc, "{name}: CRC");
    }
}

#[test]
fn der_files_give_the_same_blob_as_pem() {
    let set = CredSet::build(
        &input_bytes("ca.der"),
        Client::Cert {
            crt: &input_bytes("gw.crt.der"),
            key: &input_bytes("gw.key.der"),
        },
    )
    .unwrap();
    assert_eq!(set.blob(), expected("cert.bin"));
}

#[test]
fn pkcs8_p256_key_is_refused() {
    // 138 bytes of DER: its length uses the one-byte long form, which the
    // station misreads. Upstream's test server would send it anyway.
    let e = cred::private_key_der(&input_bytes("ec-pkcs8.key")).unwrap_err();
    assert!(e.contains("one-byte long form"), "{e}");
}

#[test]
fn ec_parameters_block_before_the_key_is_skipped() {
    // `openssl ecparam -genkey` writes an EC PARAMETERS block first.
    // Upstream's test server takes the first block of any kind, which would
    // send the parameters as the key; this server takes the key.
    let der = cred::private_key_der(&input_bytes("ec-params.key")).unwrap();
    assert_eq!(&der[..2], &[0x30, 0x77], "a SEC1 P-256 key");
}
