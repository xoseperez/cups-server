// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// The answer to each kind of request, through the same handler the HTTPS
// listener calls: no rewrite, authentication, release rules, malformed
// requests and test faults.

mod common;

use common::{decode, input, signature_file, Report, TempDir};
use cups_server::auth::{format_digest, sha256};
use cups_server::config::{self, ConfigSet};
use cups_server::server::{handle, Outcome, Peer};
use hyper::StatusCode;

const CERT_GW: &str = "0000000000000001"; // "::1" in the station's ID6 form
const TOKEN_GW: &str = "0000000000000002";
const KEY_CRC: u32 = 0x1234_5678;
const TOKEN: &str = "NNSXS.TEST";

/// Client certificate of the certificate gateway (any bytes will do: only
/// its digest is compared).
const CLIENT_CERT: &[u8] = b"client certificate der";

fn set(dir: &TempDir, test_section: &str) -> ConfigSet {
    dir.write(
        "server.toml",
        format!("listen = \"127.0.0.1:6040\"\ncert = \"s.crt\"\nkey = \"s.key\"\nclient_ca = {}\n{test_section}", input("ca.pem")),
    );
    dir.write(
        &format!("gateways/{CERT_GW}.toml"),
        format!(
            "cups_uri = \"https://cups.test:6040\"\ntc_uri = \"wss://lns.test:6887\"\nrelease = \"fw\"\n\
             [auth]\ncert_sha256 = \"{}\"\n\
             [cups_cred]\ntrust = {}\ncrt = {}\nkey = {}\n\
             [tc_cred]\ntrust = {}\ntoken = {}\n",
            format_digest(&sha256(CLIENT_CERT)),
            input("ca.pem"),
            input("gw.crt"),
            input("gw.key"),
            input("ca.pem"),
            input("gw.token"),
        ),
    );
    dir.write(
        &format!("gateways/{TOKEN_GW}.toml"),
        format!(
            "[auth]\ntoken_sha256 = \"{}\"\n",
            format_digest(&sha256(TOKEN.as_bytes()))
        ),
    );
    dir.write(
        "releases/fw.toml",
        "model = \"linux\"\nversion = \"1.0.0\"\nimage = \"fw.bin\"\nsignature = [\"other.sig\", \"fw.sig\"]\nfrom_versions = [\"0.9.*\"]\n",
    );
    dir.write("fw.bin", b"FIRMWARE IMAGE");
    dir.write("fw.sig", signature_file(KEY_CRC));
    dir.write("other.sig", signature_file(0x0bad_cafe));
    config::load(&dir.path().join("server.toml")).unwrap_or_else(|e| panic!("{e:#?}"))
}

fn peer(cert: Option<&[u8]>) -> Peer {
    Peer {
        addr: "192.0.2.1:40000".parse().unwrap(),
        cert: cert.map(|c| c.to_vec()),
    }
}

fn post(cfg: &ConfigSet, peer: &Peer, auth: Option<&str>, body: &[u8]) -> (StatusCode, Vec<u8>) {
    match handle(
        cfg,
        peer,
        "POST",
        "/update-info",
        auth.map(str::as_bytes),
        body,
    ) {
        Outcome::Reply { status, body } => (status, body.collect_bytes()),
        Outcome::Drop => panic!("dropped"),
    }
}

fn cert_gw(cfg: &ConfigSet, report: &Report) -> common::Decoded {
    let (status, body) = post(cfg, &peer(Some(CLIENT_CERT)), None, &report.json());
    assert_eq!(status, StatusCode::OK);
    decode(&body)
}

#[test]
fn first_contact_gets_everything_then_nothing_is_rewritten() {
    let dir = TempDir::new();
    let cfg = set(&dir, "");
    let first = cert_gw(
        &cfg,
        &Report {
            keys: vec![KEY_CRC],
            ..Default::default()
        },
    );
    assert_eq!(first.cups_uri, b"https://cups.test:6040");
    assert_eq!(first.tc_uri, b"wss://lns.test:6887");
    assert_eq!(
        first.cups_cred,
        std::fs::read(format!(
            "{}/tests/golden/expected/cert.bin",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    );
    assert_eq!(
        first.tc_cred,
        std::fs::read(format!(
            "{}/tests/golden/expected/token.bin",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    );
    assert_eq!(
        first.signature,
        signature_file(KEY_CRC),
        "the signature by the key the gateway holds"
    );
    assert_eq!(first.image, b"FIRMWARE IMAGE");

    // The station stores what it got and reports the CRC of each set it
    // wrote, which is the CRC of the blob; the update brings the new version.
    let after = Report {
        cups_uri: "https://cups.test:6040",
        tc_uri: "wss://lns.test:6887",
        cups_crc: crc32fast::hash(&first.cups_cred),
        tc_crc: crc32fast::hash(&first.tc_cred),
        package: "1.0.0",
        keys: vec![KEY_CRC],
        ..Default::default()
    };
    assert_eq!(
        cert_gw(&cfg, &after),
        common::Decoded::default(),
        "nothing is sent twice"
    );
}

#[test]
fn only_what_differs_is_sent() {
    let dir = TempDir::new();
    let cfg = set(&dir, "");
    let tc_crc = crc32fast::hash(
        &std::fs::read(format!(
            "{}/tests/golden/expected/token.bin",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    );
    let d = cert_gw(
        &cfg,
        &Report {
            cups_uri: "https://cups.test:6040",
            tc_uri: "wss://old:1",
            tc_crc,
            package: "1.0.0",
            ..Default::default()
        },
    );
    assert!(d.cups_uri.is_empty() && d.tc_cred.is_empty() && d.image.is_empty());
    assert_eq!(d.tc_uri, b"wss://lns.test:6887");
    assert!(!d.cups_cred.is_empty());
}

#[test]
fn nothing_unconfigured_is_sent() {
    let dir = TempDir::new();
    let cfg = set(&dir, "");
    let (status, body) = post(
        &cfg,
        &peer(None),
        Some(&format!("Bearer {TOKEN}")),
        &Report {
            router: "::2",
            ..Default::default()
        }
        .json(),
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        vec![0u8; 14],
        "a gateway with only [auth] gets six empty segments"
    );
}

#[test]
fn authentication() {
    let dir = TempDir::new();
    let cfg = set(&dir, "");
    let cert_report = Report::default().json();
    let token_report = Report {
        router: "::2",
        ..Default::default()
    }
    .json();
    let refused = |p: &Peer, auth: Option<&str>, body: &[u8]| {
        post(&cfg, p, auth, body).0 == StatusCode::FORBIDDEN
    };

    assert!(
        refused(&peer(Some(b"another certificate")), None, &cert_report),
        "wrong certificate"
    );
    assert!(refused(&peer(None), None, &cert_report), "no certificate");
    assert!(
        refused(&peer(None), Some(&format!("Bearer {TOKEN}")), &cert_report),
        "token for a certificate gateway"
    );
    assert!(
        refused(&peer(None), Some("Bearer NNSXS.WRONG"), &token_report),
        "wrong token"
    );
    assert!(refused(&peer(None), None, &token_report), "no token");
    assert!(
        refused(
            &peer(Some(CLIENT_CERT)),
            None,
            &Report {
                router: "::99",
                ..Default::default()
            }
            .json()
        ),
        "unknown gateway"
    );

    assert_eq!(
        post(
            &cfg,
            &peer(None),
            Some(&format!("Bearer {TOKEN}")),
            &token_report
        )
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(&cfg, &peer(Some(CLIENT_CERT)), None, &cert_report).0,
        StatusCode::OK
    );
}

#[test]
fn release_rules() {
    let dir = TempDir::new();
    let cfg = set(&dir, "");
    let offered = |r: Report| !cert_gw(&cfg, &r).image.is_empty();
    assert!(
        offered(Report {
            keys: vec![KEY_CRC],
            ..Default::default()
        }),
        "a match"
    );
    assert!(
        !offered(Report {
            model: "corecell",
            keys: vec![KEY_CRC],
            ..Default::default()
        }),
        "another model"
    );
    assert!(
        !offered(Report {
            package: "1.0.0",
            keys: vec![KEY_CRC],
            ..Default::default()
        }),
        "the same version"
    );
    assert!(
        !offered(Report {
            package: "0.8.0",
            keys: vec![KEY_CRC],
            ..Default::default()
        }),
        "from_versions doesn't match"
    );
    assert!(
        !offered(Report {
            keys: vec![],
            ..Default::default()
        }),
        "no key the release is signed by"
    );
    let held = cert_gw(
        &cfg,
        &Report {
            keys: vec![],
            ..Default::default()
        },
    );
    assert!(held.signature.is_empty(), "no signature without the image");
    // The other signature is chosen when the gateway holds that key instead.
    let other = cert_gw(
        &cfg,
        &Report {
            keys: vec![0x0bad_cafe],
            ..Default::default()
        },
    );
    assert_eq!(other.signature, signature_file(0x0bad_cafe));
}

#[test]
fn malformed_requests() {
    let dir = TempDir::new();
    let cfg = set(&dir, "");
    let p = peer(Some(CLIENT_CERT));
    assert_eq!(
        post(&cfg, &p, None, b"{\"router\": 1").0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post(
            &cfg,
            &p,
            None,
            b"{\"router\":\"::1\",\"cupsCredCrc\":0,\"tcCredCrc\":0}"
        )
        .0,
        StatusCode::BAD_REQUEST
    );
    let get = |method: &str, path: &str| match handle(&cfg, &p, method, path, None, b"") {
        Outcome::Reply { status, .. } => status,
        Outcome::Drop => panic!(),
    };
    assert_eq!(get("GET", "/update-info"), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(get("POST", "/"), StatusCode::NOT_FOUND);
}

#[test]
fn test_faults() {
    let report = Report {
        keys: vec![KEY_CRC],
        ..Default::default()
    }
    .json();
    let p = peer(Some(CLIENT_CERT));

    let dir = TempDir::new();
    let cfg = set(&dir, "[test]\nreject = 503\n");
    assert_eq!(
        post(&cfg, &p, None, &report),
        (StatusCode::SERVICE_UNAVAILABLE, vec![])
    );

    let dir = TempDir::new();
    let cfg = set(&dir, "[test]\ndrop_connection = true\n");
    assert!(matches!(
        handle(&cfg, &p, "POST", "/update-info", None, &report),
        Outcome::Drop
    ));
    assert_eq!(
        post(&cfg, &peer(None), None, &report).0,
        StatusCode::FORBIDDEN,
        "an unauthenticated caller is refused, not dropped"
    );

    let dir = TempDir::new();
    let cfg = set(&dir, "[test]\ntruncate_after = 10\n");
    match handle(&cfg, &p, "POST", "/update-info", None, &report) {
        Outcome::Reply { body, .. } => {
            assert!(body.len() > 10, "the full length is still announced");
            assert_eq!(body.collect_bytes().len(), 10);
        }
        Outcome::Drop => panic!(),
    }

    let dir = TempDir::new();
    let cfg = set(&dir, "[test]\ncorrupt_signature = true\n");
    let d = decode(&post(&cfg, &p, None, &report).1);
    let good = signature_file(KEY_CRC);
    assert_eq!(d.signature.len(), good.len());
    assert_eq!(d.signature[..good.len() - 1], good[..good.len() - 1]);
    assert_ne!(d.signature.last(), good.last());
    // Faults never bypass authentication.
    assert_eq!(
        post(&cfg, &peer(None), None, &report).0,
        StatusCode::FORBIDDEN
    );

    // A gateway holding none of the release's keys gets the image anyway,
    // with the release's first signature.
    let keyless = Report {
        keys: vec![],
        ..Default::default()
    }
    .json();
    let dir = TempDir::new();
    let cfg = set(&dir, "");
    assert!(decode(&post(&cfg, &p, None, &keyless).1).image.is_empty());
    let cfg = set(&dir, "[test]\nignore_gateway_keys = true\n");
    let d = decode(&post(&cfg, &p, None, &keyless).1);
    assert_eq!(d.image, b"FIRMWARE IMAGE");
    assert_eq!(d.signature, signature_file(0x0bad_cafe));

    // The image goes without its signature.
    let cfg = set(&dir, "[test]\nomit_signature = true\n");
    let d = decode(&post(&cfg, &p, None, &report).1);
    assert_eq!(d.image, b"FIRMWARE IMAGE");
    assert!(d.signature.is_empty());

    // Both: what a gateway with no key at all gets from a server that
    // doesn't sign.
    let cfg = set(
        &dir,
        "[test]\nignore_gateway_keys = true\nomit_signature = true\n",
    );
    let d = decode(&post(&cfg, &p, None, &keyless).1);
    assert_eq!(d.image, b"FIRMWARE IMAGE");
    assert!(d.signature.is_empty());
}
