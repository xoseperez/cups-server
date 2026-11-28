// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// The example set parses, and each kind of malformed file is reported with
// its file and line.

mod common;

use common::{input, signature_file, TempDir};
use cups_server::auth::GatewayAuth;
use cups_server::config::{self, ClientPaths};
use std::path::Path;

const DIGEST: &str = "47c7255f1402a267bbd30ad897b2b193f5c9ede3419c190a18a87f35add9e014";
const GW: &str = "gateways/0016c001ff10a235.toml";

#[test]
fn example_set_parses() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/server.toml");
    let src = config::parse(&examples).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(src.listen.port(), 6040);
    assert!(
        src.faults.is_none(),
        "the example must not enable test faults"
    );
    assert_eq!(src.gateways.len(), 2);
    assert_eq!(src.releases.len(), 1);

    let cert_gw = &src.gateways[&0x0016_c001_ff10_a235];
    assert!(matches!(cert_gw.auth, GatewayAuth::CertSha256(_)));
    assert!(matches!(
        cert_gw.tc_cred.as_ref().unwrap().client,
        ClientPaths::Cert { .. }
    ));
    let token_gw = &src.gateways[&0x0016_c001_ff10_a236];
    assert!(matches!(token_gw.auth, GatewayAuth::TokenSha256(_)));
    assert_eq!(token_gw.release.as_deref(), Some("linux-1.0.0"));

    let rel = &src.releases["linux-1.0.0"];
    assert_eq!(
        (rel.model.as_str(), rel.version.as_str()),
        ("linux", "1.0.0")
    );
    assert_eq!(rel.from_versions, ["0.9.*", "1.0.0-rc*"]);

    // The example names files it doesn't ship (they would be secrets), so
    // reading them fails, each error pointing at the line that names it.
    let errors = src.load_files().unwrap_err();
    assert!(errors.iter().all(|e| e.line.is_some()), "{errors:?}");
}

/// A valid set with one gateway and one release; each test breaks one part.
fn valid_set(dir: &TempDir) {
    dir.write(
        "server.toml",
        format!(
            "listen = \"127.0.0.1:6040\"\ncert = \"s.crt\"\nkey = \"s.key\"\nclient_ca = {}\n",
            input("ca.pem")
        ),
    );
    dir.write(
        GW,
        format!(
            "release = \"r1\"\n[auth]\ncert_sha256 = \"{DIGEST}\"\n[tc_cred]\ntrust = {}\n",
            input("ca.pem")
        ),
    );
    dir.write(
        "releases/r1.toml",
        "model = \"m\"\nversion = \"1.0\"\nimage = \"img.bin\"\nsignature = \"img.sig\"\n",
    );
    dir.write("img.bin", "IMAGE");
    dir.write("img.sig", signature_file(0x1234_5678));
}

/// Parses (and loads) the set and returns every error as text.
fn errors(dir: &TempDir) -> Vec<String> {
    let path = dir.path().join("server.toml");
    match config::parse(&path) {
        Ok(src) => src.load_files().err().unwrap_or_default(),
        Err(e) => e,
    }
    .iter()
    .map(|e| e.to_string())
    .collect()
}

#[track_caller]
fn assert_error(dir: &TempDir, file: &str, line: Option<usize>, text: &str) {
    let errs = errors(dir);
    let at = match line {
        Some(l) => format!("{file}:{l}: "),
        None => format!("{file}: "),
    };
    assert!(
        errs.iter().any(|e| e.contains(&at) && e.contains(text)),
        "want {at}…{text}…, got {errs:#?}"
    );
}

#[test]
fn valid_set_loads() {
    let dir = TempDir::new();
    valid_set(&dir);
    assert_eq!(errors(&dir), Vec::<String>::new());
    let set = config::load(&dir.path().join("server.toml")).unwrap();
    let rel = &set.releases["r1"];
    assert_eq!(rel.signatures[0].key_crc, 0x1234_5678);
    assert_eq!(&rel.image[..], b"IMAGE");
}

#[test]
fn toml_syntax_error() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        "server.toml",
        "listen = \"127.0.0.1:6040\"\ncert = \"s.crt\nkey = \"s.key\"\n",
    );
    assert_error(&dir, "server.toml", Some(2), "");
}

#[test]
fn unknown_key() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        GW,
        format!("[auth]\ncert_sha256 = \"{DIGEST}\"\ntc_uri = \"wss://x:1\"\n"),
    );
    assert_error(&dir, GW, Some(3), "unknown field `tc_uri`");
}

#[test]
fn missing_required_key() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        "releases/r1.toml",
        "model = \"m\"\nversion = \"1.0\"\nimage = \"img.bin\"\n",
    );
    assert_error(
        &dir,
        "releases/r1.toml",
        Some(1),
        "missing field `signature`",
    );
}

#[test]
fn bad_server_values() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write("server.toml", "listen = \"nowhere\"\ncert = \"s.crt\"\nkey = \"s.key\"\nlog_level = \"loud\"\n[test]\nreject = 200\n");
    assert_error(&dir, "server.toml", Some(1), "not an address:port");
    assert_error(&dir, "server.toml", Some(4), "log_level must be");
    assert_error(&dir, "server.toml", Some(5), "test.reject must be");
}

#[test]
fn empty_test_section() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        "server.toml",
        "listen = \"127.0.0.1:1\"\ncert = \"s.crt\"\nkey = \"s.key\"\n\n[test]\n",
    );
    assert_error(&dir, "server.toml", Some(5), "sets no fault");
}

#[test]
fn gateway_file_name_must_be_an_eui() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        "gateways/my-gateway.toml",
        format!("[auth]\ncert_sha256 = \"{DIGEST}\"\n"),
    );
    assert_error(&dir, "gateways/my-gateway.toml", None, "16 hex digits");
}

#[test]
fn same_gateway_twice() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        "gateways/0016C001FF10A235.toml",
        format!("[auth]\ncert_sha256 = \"{DIGEST}\"\n"),
    );
    let errs = errors(&dir);
    assert!(
        errs.iter().any(|e| e.contains("the same gateway as")),
        "{errs:?}"
    );
}

#[test]
fn auth_needs_exactly_one_method() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        GW,
        format!("[auth]\ncert_sha256 = \"{DIGEST}\"\ntoken_sha256 = \"{DIGEST}\"\n"),
    );
    assert_error(&dir, GW, Some(1), "exactly one of");
    dir.write(GW, "[auth]\n");
    assert_error(&dir, GW, Some(1), "exactly one of");
}

#[test]
fn bad_digest() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(GW, "\n[auth]\ntoken_sha256 = \"abc\"\n");
    assert_error(&dir, GW, Some(3), "64 hex digits");
}

#[test]
fn certificate_auth_needs_a_client_ca() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        "server.toml",
        "listen = \"127.0.0.1:6040\"\ncert = \"s.crt\"\nkey = \"s.key\"\n",
    );
    assert_error(&dir, GW, Some(3), "needs client_ca");
}

#[test]
fn unknown_release() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write(
        GW,
        format!("release = \"r2\"\n[auth]\ncert_sha256 = \"{DIGEST}\"\n"),
    );
    assert_error(&dir, GW, Some(1), "no release \"r2\"");
}

#[test]
fn credential_set_shapes() {
    let dir = TempDir::new();
    valid_set(&dir);
    let ca = input("ca.pem");
    dir.write(
        GW,
        format!("[auth]\ncert_sha256 = \"{DIGEST}\"\n[tc_cred]\ntrust = {ca}\ncrt = {ca}\n"),
    );
    assert_error(&dir, GW, Some(3), "crt and key together");
    dir.write(GW, format!("[auth]\ncert_sha256 = \"{DIGEST}\"\n[cups_cred]\ntrust = {ca}\ncrt = {ca}\nkey = {ca}\ntoken = {ca}\n"));
    assert_error(&dir, GW, Some(3), "crt and key together");
}

#[test]
fn uris() {
    let dir = TempDir::new();
    valid_set(&dir);
    let long = format!("https://{}", "x".repeat(250));
    dir.write(GW, format!("cups_uri = \"{long}\"\ntc_uri = \"https://lns:1\"\n[auth]\ncert_sha256 = \"{DIGEST}\"\n"));
    assert_error(&dir, GW, Some(1), "at most 255");
    assert_error(&dir, GW, Some(2), "must start with wss:// or ws://");
    // The station refuses a URI without a port or with a path.
    dir.write(GW, format!("cups_uri = \"https://cups.example.net\"\ntc_uri = \"wss://lns:1/\"\n[auth]\ncert_sha256 = \"{DIGEST}\"\n"));
    assert_error(&dir, GW, Some(1), "needs a port");
    assert_error(&dir, GW, Some(2), "no path");
}

#[test]
fn unreadable_and_invalid_files() {
    let dir = TempDir::new();
    valid_set(&dir);
    // The PKCS#8 P-256 key has a DER length form the station misreads.
    dir.write(
        GW,
        format!(
            "[auth]\ncert_sha256 = \"{DIGEST}\"\n[tc_cred]\ntrust = {}\ncrt = {}\nkey = {}\n[cups_cred]\ntrust = \"missing.pem\"\n",
            input("ca.pem"),
            input("gw.crt"),
            input("ec-pkcs8.key")
        ),
    );
    dir.write("img.sig", b"short");
    assert_error(
        &dir,
        GW,
        Some(6),
        "key: its DER length uses the one-byte long form",
    );
    assert_error(&dir, GW, Some(8), "can't read");
    assert_error(&dir, "releases/r1.toml", Some(4), "not a signature file");
}

#[test]
fn signature_list_and_duplicate_keys() {
    let dir = TempDir::new();
    valid_set(&dir);
    dir.write("b.sig", signature_file(0x1234_5678));
    dir.write(
        "releases/r1.toml",
        "model = \"m\"\nversion = \"1.0\"\nimage = \"img.bin\"\nsignature = [\"img.sig\", \"b.sig\"]\n",
    );
    assert_error(
        &dir,
        "releases/r1.toml",
        Some(4),
        "two signatures by the same key",
    );
}
