// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// The configuration set: server.toml, one file per gateway, one per release.

//! The configuration set.
//!
//! ```text
//! server.toml            listen address, TLS files, folders, log level, [test]
//! gateways/<eui>.toml    one per gateway, named by its EUI (16 hex digits)
//! releases/<name>.toml   one per firmware release; gateways name it
//! ```
//!
//! Relative paths in any file are relative to the folder holding
//! `server.toml`. Loading is in two steps: [`parse`] reads and checks the
//! TOML files themselves, and [`Source::load_files`] then reads the
//! credential, image and signature files they name. Every error names its
//! file and, where it can, the line.

use crate::auth::{self, GatewayAuth};
use crate::cred::{Client, CredSet, Part};
use crate::faults::Faults;
use crate::protocol::{self, MAX_IMAGE_LEN, SIGNATURE_SEGMENT_LEN};
use bytes::Bytes;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::SocketAddr;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use toml::Spanned;

/// One problem in the configuration set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub file: PathBuf,
    pub line: Option<usize>,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "{}:{}: {}", self.file.display(), line, self.message),
            None => write!(f, "{}: {}", self.file.display(), self.message),
        }
    }
}

/// A TOML file being read, for errors that point at a line in it.
struct Doc<'a> {
    path: &'a Path,
    text: &'a str,
}

impl Doc<'_> {
    fn line(&self, span: Range<usize>) -> usize {
        let end = span.start.min(self.text.len());
        self.text[..end].bytes().filter(|&b| b == b'\n').count() + 1
    }

    fn at(&self, span: Range<usize>, message: impl Into<String>) -> ConfigError {
        ConfigError {
            file: self.path.to_path_buf(),
            line: Some(self.line(span)),
            message: message.into(),
        }
    }

    fn whole(&self, message: impl Into<String>) -> ConfigError {
        ConfigError {
            file: self.path.to_path_buf(),
            line: None,
            message: message.into(),
        }
    }

    fn parse<T: for<'de> Deserialize<'de>>(&self) -> Result<T, ConfigError> {
        toml::from_str(self.text).map_err(|e| {
            let message = e.message().trim().to_string();
            match e.span() {
                Some(span) => self.at(span, message),
                None => self.whole(message),
            }
        })
    }

    fn located(&self, root: &Path, s: &Spanned<String>) -> Located<PathBuf> {
        Located {
            value: root.join(s.get_ref()),
            file: self.path.to_path_buf(),
            line: self.line(s.span()),
        }
    }
}

/// A value with the file and line it was configured at.
#[derive(Debug, Clone)]
pub struct Located<T> {
    pub value: T,
    pub file: PathBuf,
    pub line: usize,
}

impl<T> Located<T> {
    fn error(&self, message: impl Into<String>) -> ConfigError {
        ConfigError {
            file: self.file.clone(),
            line: Some(self.line),
            message: message.into(),
        }
    }
}

// --- The files as written --------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerFile {
    listen: Spanned<String>,
    cert: Spanned<String>,
    key: Spanned<String>,
    client_ca: Option<Spanned<String>>,
    gateways: Option<Spanned<String>>,
    releases: Option<Spanned<String>>,
    log_level: Option<Spanned<String>>,
    test: Option<Spanned<Faults>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayFile {
    auth: Spanned<AuthSection>,
    cups_uri: Option<Spanned<String>>,
    tc_uri: Option<Spanned<String>>,
    cups_cred: Option<Spanned<CredSection>>,
    tc_cred: Option<Spanned<CredSection>>,
    release: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthSection {
    cert_sha256: Option<Spanned<String>>,
    token_sha256: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredSection {
    trust: Spanned<String>,
    crt: Option<Spanned<String>>,
    key: Option<Spanned<String>>,
    token: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseFile {
    model: Spanned<String>,
    version: Spanned<String>,
    image: Spanned<String>,
    signature: Spanned<OneOrMany>,
    from_versions: Option<Spanned<Vec<Spanned<String>>>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

// --- Parsed, with paths not yet read ---------------------------------------

/// The TLS files of the listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca: Option<PathBuf>,
}

/// The configuration set as parsed, before the files it names are read.
#[derive(Debug, Clone)]
pub struct Source {
    pub server_file: PathBuf,
    pub listen: SocketAddr,
    pub tls: TlsPaths,
    pub log_level: String,
    pub faults: Option<Faults>,
    pub gateways: BTreeMap<u64, GatewaySource>,
    pub releases: BTreeMap<String, ReleaseSource>,
}

/// One gateway file, parsed.
#[derive(Debug, Clone)]
pub struct GatewaySource {
    pub file: PathBuf,
    pub auth: GatewayAuth,
    pub cups_uri: Option<String>,
    pub tc_uri: Option<String>,
    pub cups_cred: Option<CredPaths>,
    pub tc_cred: Option<CredPaths>,
    pub release: Option<String>,
}

/// The files of one credential set.
#[derive(Debug, Clone)]
pub struct CredPaths {
    pub trust: Located<PathBuf>,
    pub client: ClientPaths,
}

/// The client part of a credential set.
#[derive(Debug, Clone)]
pub enum ClientPaths {
    None,
    Cert {
        crt: Located<PathBuf>,
        key: Located<PathBuf>,
    },
    Token(Located<PathBuf>),
}

/// One release file, parsed.
#[derive(Debug, Clone)]
pub struct ReleaseSource {
    pub name: String,
    pub file: PathBuf,
    pub model: String,
    pub version: String,
    pub image: Located<PathBuf>,
    pub signatures: Vec<Located<PathBuf>>,
    pub from_versions: Vec<String>,
}

// --- Loaded, ready to serve ------------------------------------------------

/// The configuration set with every file read and checked.
#[derive(Debug, Clone)]
pub struct ConfigSet {
    pub server_file: PathBuf,
    pub listen: SocketAddr,
    pub tls: TlsPaths,
    pub log_level: String,
    pub faults: Option<Faults>,
    pub gateways: HashMap<u64, Gateway>,
    pub releases: BTreeMap<String, Arc<Release>>,
}

impl ConfigSet {
    /// A one-line description for the log.
    pub fn summary(&self) -> String {
        let count = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
        format!(
            "{}, {}",
            count(self.gateways.len(), "gateway"),
            count(self.releases.len(), "release")
        )
    }
}

/// One gateway, ready to serve.
#[derive(Debug, Clone)]
pub struct Gateway {
    pub eui: u64,
    pub file: PathBuf,
    pub auth: GatewayAuth,
    pub cups_uri: Option<Bytes>,
    pub tc_uri: Option<Bytes>,
    pub cups_cred: Option<Arc<CredSet>>,
    pub tc_cred: Option<Arc<CredSet>>,
    pub release: Option<Arc<Release>>,
}

/// One firmware release, with its image in memory.
#[derive(Debug, Clone)]
pub struct Release {
    pub name: String,
    pub model: String,
    pub version: String,
    pub image: Bytes,
    pub signatures: Vec<Signature>,
    pub from_versions: Vec<String>,
}

/// One signature of a release image, by one signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// CRC-32 of the signing key's 64-byte public key, as gateways report it.
    pub key_crc: u32,
    /// The whole signature segment: the key CRC, then the DER signature.
    pub segment: Bytes,
}

/// Reads and checks the whole configuration set.
pub fn load(server_file: &Path) -> Result<ConfigSet, Vec<ConfigError>> {
    parse(server_file)?.load_files()
}

/// Reads and checks the TOML files of the set, without reading the
/// credential, image and signature files they name.
pub fn parse(server_file: &Path) -> Result<Source, Vec<ConfigError>> {
    let mut errors = Vec::new();
    let text = std::fs::read_to_string(server_file).map_err(|e| {
        vec![ConfigError {
            file: server_file.to_path_buf(),
            line: None,
            message: format!("can't read: {e}"),
        }]
    })?;
    let doc = Doc {
        path: server_file,
        text: &text,
    };
    let raw: ServerFile = doc.parse().map_err(|e| vec![e])?;
    let root = server_file.parent().unwrap_or(Path::new(".")).to_path_buf();

    let listen = raw.listen.get_ref().parse().unwrap_or_else(|_| {
        errors.push(doc.at(
            raw.listen.span(),
            format!("listen {:?} is not an address:port", raw.listen.get_ref()),
        ));
        SocketAddr::from(([0, 0, 0, 0], 0))
    });
    let log_level = match &raw.log_level {
        Some(level)
            if !["error", "warn", "info", "debug", "trace"].contains(&level.get_ref().as_str()) =>
        {
            errors.push(doc.at(
                level.span(),
                "log_level must be error, warn, info, debug or trace",
            ));
            "info".to_string()
        }
        Some(level) => level.get_ref().clone(),
        None => "info".to_string(),
    };
    let faults = raw.test.map(|t| {
        let span = t.span();
        let faults = t.into_inner();
        if matches!(faults.reject, Some(s) if !(400..=599).contains(&s)) {
            errors.push(doc.at(
                span.clone(),
                "test.reject must be an HTTP error status (400 to 599)",
            ));
        }
        if !faults.any() {
            errors.push(doc.at(span, "the [test] section sets no fault; remove it"));
        }
        faults
    });
    let tls = TlsPaths {
        cert: root.join(raw.cert.get_ref()),
        key: root.join(raw.key.get_ref()),
        client_ca: raw.client_ca.as_ref().map(|p| root.join(p.get_ref())),
    };
    let dir = |s: &Option<Spanned<String>>, default: &str| {
        root.join(s.as_ref().map_or(default, |s| s.get_ref().as_str()))
    };
    let gateways_dir = dir(&raw.gateways, "gateways");
    let releases_dir = dir(&raw.releases, "releases");

    let releases = parse_releases(&releases_dir, &root, &mut errors);
    let gateways = parse_gateways(&gateways_dir, &root, &tls, &releases, &mut errors);

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Source {
        server_file: server_file.to_path_buf(),
        listen,
        tls,
        log_level,
        faults,
        gateways,
        releases,
    })
}

/// The `.toml` files in a folder, sorted, with dot files skipped.
fn toml_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "toml"))
        .filter(|p| {
            !p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('.'))
        })
        .collect();
    files.sort();
    Ok(files)
}

fn parse_releases(
    dir: &Path,
    root: &Path,
    errors: &mut Vec<ConfigError>,
) -> BTreeMap<String, ReleaseSource> {
    let mut releases = BTreeMap::new();
    // A set may serve credentials only, with no releases folder at all.
    if !dir.exists() {
        return releases;
    }
    let files = match toml_files(dir) {
        Ok(f) => f,
        Err(e) => {
            errors.push(ConfigError {
                file: dir.to_path_buf(),
                line: None,
                message: format!("can't list: {e}"),
            });
            return releases;
        }
    };
    for file in files {
        let name = file
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let text = match std::fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) => {
                errors.push(ConfigError {
                    file: file.clone(),
                    line: None,
                    message: format!("can't read: {e}"),
                });
                continue;
            }
        };
        let doc = Doc {
            path: &file,
            text: &text,
        };
        let raw: ReleaseFile = match doc.parse() {
            Ok(r) => r,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        for (field, value) in [("model", &raw.model), ("version", &raw.version)] {
            if value.get_ref().trim().is_empty() {
                errors.push(doc.at(value.span(), format!("{field} is empty")));
            }
        }
        let names = match raw.signature.get_ref() {
            OneOrMany::One(s) => vec![s.clone()],
            OneOrMany::Many(v) => v.clone(),
        };
        if names.is_empty() {
            errors.push(doc.at(raw.signature.span(), "signature lists no file"));
        }
        let sig_line = doc.line(raw.signature.span());
        let signatures = names
            .into_iter()
            .map(|n| Located {
                value: root.join(n),
                file: file.clone(),
                line: sig_line,
            })
            .collect();
        let mut from_versions = Vec::new();
        for pattern in raw
            .from_versions
            .map(|v| v.into_inner())
            .unwrap_or_default()
        {
            if pattern.get_ref().is_empty() {
                errors.push(doc.at(
                    pattern.span(),
                    "an empty from_versions pattern matches nothing",
                ));
            }
            from_versions.push(pattern.into_inner());
        }
        let release = ReleaseSource {
            name: name.clone(),
            file: file.clone(),
            model: raw.model.into_inner(),
            version: raw.version.into_inner(),
            image: doc.located(root, &raw.image),
            signatures,
            from_versions,
        };
        releases.insert(name, release);
    }
    releases
}

fn parse_gateways(
    dir: &Path,
    root: &Path,
    tls: &TlsPaths,
    releases: &BTreeMap<String, ReleaseSource>,
    errors: &mut Vec<ConfigError>,
) -> BTreeMap<u64, GatewaySource> {
    let mut gateways = BTreeMap::new();
    let files = match toml_files(dir) {
        Ok(f) => f,
        Err(e) => {
            errors.push(ConfigError {
                file: dir.to_path_buf(),
                line: None,
                message: format!("can't list: {e}"),
            });
            return gateways;
        }
    };
    for file in files {
        let stem = file
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let eui = match (stem.len(), u64::from_str_radix(&stem, 16)) {
            (16, Ok(eui)) => eui,
            _ => {
                errors.push(ConfigError {
                    file: file.clone(),
                    line: None,
                    message: "the file name must be the gateway EUI: 16 hex digits, then .toml"
                        .into(),
                });
                continue;
            }
        };
        if let Some(other) = gateways.get(&eui).map(|g: &GatewaySource| g.file.clone()) {
            errors.push(ConfigError {
                file: file.clone(),
                line: None,
                message: format!("the same gateway as {}", other.display()),
            });
            continue;
        }
        let text = match std::fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) => {
                errors.push(ConfigError {
                    file: file.clone(),
                    line: None,
                    message: format!("can't read: {e}"),
                });
                continue;
            }
        };
        let doc = Doc {
            path: &file,
            text: &text,
        };
        match parse_gateway(&doc, root, tls, releases) {
            Ok(g) => {
                gateways.insert(eui, g);
            }
            Err(mut e) => errors.append(&mut e),
        }
    }
    gateways
}

fn parse_gateway(
    doc: &Doc<'_>,
    root: &Path,
    tls: &TlsPaths,
    releases: &BTreeMap<String, ReleaseSource>,
) -> Result<GatewaySource, Vec<ConfigError>> {
    let raw: GatewayFile = doc.parse().map_err(|e| vec![e])?;
    let mut errors = Vec::new();

    let auth_span = raw.auth.span();
    let auth = match (
        &raw.auth.get_ref().cert_sha256,
        &raw.auth.get_ref().token_sha256,
    ) {
        (Some(cert), None) => {
            if tls.client_ca.is_none() {
                errors.push(doc.at(
                    cert.span(),
                    "cert_sha256 needs client_ca in server.toml; without it the server doesn't ask for client certificates",
                ));
            }
            digest(doc, cert, &mut errors).map(GatewayAuth::CertSha256)
        }
        (None, Some(token)) => digest(doc, token, &mut errors).map(GatewayAuth::TokenSha256),
        _ => {
            errors.push(doc.at(
                auth_span,
                "[auth] needs exactly one of cert_sha256 and token_sha256",
            ));
            None
        }
    };
    let cups_uri = raw
        .cups_uri
        .as_ref()
        .map(|u| uri(doc, u, "https", &mut errors));
    let tc_uri = raw.tc_uri.as_ref().map(|u| uri(doc, u, "wss", &mut errors));
    let cups_cred = raw
        .cups_cred
        .as_ref()
        .and_then(|c| cred_paths(doc, root, c, &mut errors));
    let tc_cred = raw
        .tc_cred
        .as_ref()
        .and_then(|c| cred_paths(doc, root, c, &mut errors));
    let release = raw.release.as_ref().map(|r| {
        if !releases.contains_key(r.get_ref()) {
            errors.push(doc.at(
                r.span(),
                format!(
                    "no release {:?} (releases/{}.toml)",
                    r.get_ref(),
                    r.get_ref()
                ),
            ));
        }
        r.get_ref().clone()
    });

    match auth {
        Some(auth) if errors.is_empty() => Ok(GatewaySource {
            file: doc.path.to_path_buf(),
            auth,
            cups_uri,
            tc_uri,
            cups_cred,
            tc_cred,
            release,
        }),
        _ => Err(errors),
    }
}

fn digest(doc: &Doc<'_>, s: &Spanned<String>, errors: &mut Vec<ConfigError>) -> Option<[u8; 32]> {
    let d = auth::parse_digest(s.get_ref());
    if d.is_none() {
        errors.push(doc.at(
            s.span(),
            "a SHA-256 must be 64 hex digits (colons between bytes allowed)",
        ));
    }
    d
}

fn uri(
    doc: &Doc<'_>,
    u: &Spanned<String>,
    tls_scheme: &str,
    errors: &mut Vec<ConfigError>,
) -> String {
    if let Err(e) = protocol::check_station_uri(u.get_ref(), tls_scheme) {
        errors.push(doc.at(u.span(), e));
    }
    u.get_ref().clone()
}

fn cred_paths(
    doc: &Doc<'_>,
    root: &Path,
    c: &Spanned<CredSection>,
    errors: &mut Vec<ConfigError>,
) -> Option<CredPaths> {
    let sec = c.get_ref();
    let client = match (&sec.crt, &sec.key, &sec.token) {
        (None, None, None) => ClientPaths::None,
        (Some(crt), Some(key), None) => ClientPaths::Cert {
            crt: doc.located(root, crt),
            key: doc.located(root, key),
        },
        (None, None, Some(token)) => ClientPaths::Token(doc.located(root, token)),
        _ => {
            errors.push(doc.at(
                c.span(),
                "a credential set has crt and key together, or token alone, or neither",
            ));
            return None;
        }
    };
    Some(CredPaths {
        trust: doc.located(root, &sec.trust),
        client,
    })
}

// --- Reading the named files -----------------------------------------------

impl Source {
    /// Reads and checks every credential, image and signature file.
    pub fn load_files(&self) -> Result<ConfigSet, Vec<ConfigError>> {
        let mut errors = Vec::new();
        let mut releases = BTreeMap::new();
        for (name, r) in &self.releases {
            match load_release(r) {
                Ok(rel) => {
                    releases.insert(name.clone(), Arc::new(rel));
                }
                Err(mut e) => errors.append(&mut e),
            }
        }
        // Gateways sharing one credential set read its files once.
        let mut sets: HashMap<Vec<PathBuf>, Arc<CredSet>> = HashMap::new();
        let mut gateways = HashMap::new();
        for (&eui, g) in &self.gateways {
            let mut set = |paths: &Option<CredPaths>| {
                let paths = paths.as_ref()?;
                let key = cred_key(paths);
                if let Some(set) = sets.get(&key) {
                    return Some(set.clone());
                }
                match load_cred(paths) {
                    Ok(set) => {
                        let set = Arc::new(set);
                        sets.insert(key, set.clone());
                        Some(set)
                    }
                    Err(e) => {
                        errors.push(e);
                        None
                    }
                }
            };
            let cups_cred = set(&g.cups_cred);
            let tc_cred = set(&g.tc_cred);
            gateways.insert(
                eui,
                Gateway {
                    eui,
                    file: g.file.clone(),
                    auth: g.auth.clone(),
                    cups_uri: g.cups_uri.clone().map(Bytes::from),
                    tc_uri: g.tc_uri.clone().map(Bytes::from),
                    cups_cred,
                    tc_cred,
                    release: g.release.as_ref().and_then(|r| releases.get(r).cloned()),
                },
            );
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(ConfigSet {
            server_file: self.server_file.clone(),
            listen: self.listen,
            tls: self.tls.clone(),
            log_level: self.log_level.clone(),
            faults: self.faults.clone(),
            gateways,
            releases,
        })
    }
}

fn cred_key(p: &CredPaths) -> Vec<PathBuf> {
    let mut key = vec![p.trust.value.clone()];
    match &p.client {
        ClientPaths::None => {}
        ClientPaths::Cert { crt, key: k } => key.extend([crt.value.clone(), k.value.clone()]),
        ClientPaths::Token(t) => key.extend([PathBuf::new(), t.value.clone()]),
    }
    key
}

fn read(at: &Located<PathBuf>) -> Result<Vec<u8>, ConfigError> {
    std::fs::read(&at.value)
        .map_err(|e| at.error(format!("can't read {}: {e}", at.value.display())))
}

fn load_cred(p: &CredPaths) -> Result<CredSet, ConfigError> {
    let trust = read(&p.trust)?;
    let data;
    let client = match &p.client {
        ClientPaths::None => Client::None,
        ClientPaths::Cert { crt, key } => {
            data = (read(crt)?, read(key)?);
            Client::Cert {
                crt: &data.0,
                key: &data.1,
            }
        }
        ClientPaths::Token(t) => {
            data = (read(t)?, Vec::new());
            Client::Token(&data.0)
        }
    };
    CredSet::build(&trust, client).map_err(|e| {
        // Point at the line naming the file at fault.
        let at = match (&p.client, e.part) {
            (ClientPaths::Cert { crt, .. }, Part::Crt) => crt,
            (ClientPaths::Cert { key, .. }, Part::Key) => key,
            (ClientPaths::Token(t), Part::Token) => t,
            _ => &p.trust,
        };
        at.error(e.to_string())
    })
}

fn load_release(r: &ReleaseSource) -> Result<Release, Vec<ConfigError>> {
    let mut errors = Vec::new();
    let image = match read(&r.image) {
        Ok(img) if img.is_empty() => {
            errors.push(r.image.error("the image file is empty"));
            Bytes::new()
        }
        Ok(img) if img.len() > MAX_IMAGE_LEN => {
            errors.push(
                r.image
                    .error("the image is larger than CUPS can carry (2 GB)"),
            );
            Bytes::new()
        }
        Ok(img) => Bytes::from(img),
        Err(e) => {
            errors.push(e);
            Bytes::new()
        }
    };
    let mut signatures: Vec<Signature> = Vec::new();
    for at in &r.signatures {
        let seg = match read(at) {
            Ok(s) => s,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        if !SIGNATURE_SEGMENT_LEN.contains(&seg.len()) || seg[4] != 0x30 {
            errors.push(at.error(format!(
                "{} is not a signature file: expected a 4-byte key CRC and a DER signature, {} to {} bytes in all",
                at.value.display(),
                SIGNATURE_SEGMENT_LEN.start(),
                SIGNATURE_SEGMENT_LEN.end()
            )));
            continue;
        }
        let key_crc = u32::from_le_bytes([seg[0], seg[1], seg[2], seg[3]]);
        if signatures.iter().any(|s| s.key_crc == key_crc) {
            errors.push(at.error(format!(
                "two signatures by the same key (CRC {key_crc:08x})"
            )));
            continue;
        }
        signatures.push(Signature {
            key_crc,
            segment: Bytes::from(seg),
        });
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Release {
        name: r.name.clone(),
        model: r.model.clone(),
        version: r.version.clone(),
        image,
        signatures,
        from_versions: r.from_versions.clone(),
    })
}
