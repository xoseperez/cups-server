// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// The real listener over TLS: client certificates, tokens on connections
// without one, certificates from another CA, and the Content-Length the
// station needs.

mod common;

use common::{decode, Report, TempDir};
use cups_server::auth::{format_digest, sha256};
use cups_server::{config, server, tls};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Ca {
    fn new(name: &str) -> Ca {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name.push(DnType::CommonName, name);
        Ca {
            cert: p.self_signed(&key).unwrap(),
            key,
        }
    }

    fn issue(
        &self,
        names: Vec<String>,
        usage: ExtendedKeyUsagePurpose,
    ) -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(names).unwrap();
        p.extended_key_usages = vec![usage];
        (p.signed_by(&key, &self.cert, &self.key).unwrap(), key)
    }
}

struct Client {
    cert: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    token: Option<&'static str>,
}

async fn post(
    addr: SocketAddr,
    server_ca: &Ca,
    client: Client,
    body: &[u8],
) -> std::io::Result<(u16, Vec<u8>)> {
    let mut roots = RootCertStore::empty();
    roots.add(server_ca.cert.der().clone()).unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = match client.cert {
        Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    let tcp = TcpStream::connect(addr).await?;
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await?;
    // The request as the station writes it.
    let mut req = format!(
        "POST /update-info HTTP/1.1\r\nHost: localhost:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        addr.port(),
        body.len()
    );
    if let Some(t) = client.token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).await?;
    tls.write_all(body).await?;
    let mut resp = Vec::new();
    // The server closes the connection after its answer; a client
    // certificate refused after the handshake shows up here as an error.
    tls.read_to_end(&mut resp).await?;
    let text = String::from_utf8_lossy(&resp);
    let status: u16 = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = text[..split].to_ascii_lowercase();
    let body = resp[split..].to_vec();
    if status == 200 {
        assert!(
            head.contains(&format!("content-length: {}\r\n", body.len())),
            "{head}"
        );
        assert!(!head.contains("transfer-encoding"), "{head}");
    }
    Ok((status, body))
}

#[tokio::test]
async fn over_tls() {
    let dir = TempDir::new();
    let server_ca = Ca::new("Server CA");
    let gateway_ca = Ca::new("Gateway CA");
    let stranger_ca = Ca::new("Some other CA");
    let (srv, srv_key) = server_ca.issue(
        vec!["localhost".into()],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (gw, gw_key) = gateway_ca.issue(vec![], ExtendedKeyUsagePurpose::ClientAuth);
    let (other_gw, other_key) = gateway_ca.issue(vec![], ExtendedKeyUsagePurpose::ClientAuth);
    let (stranger, stranger_key) = stranger_ca.issue(vec![], ExtendedKeyUsagePurpose::ClientAuth);

    dir.write("server.crt", srv.pem());
    dir.write("server.key", srv_key.serialize_pem());
    dir.write("gateway-ca.crt", gateway_ca.cert.pem());
    dir.write(
        "server.toml",
        "listen = \"127.0.0.1:0\"\ncert = \"server.crt\"\nkey = \"server.key\"\nclient_ca = \"gateway-ca.crt\"\n",
    );
    dir.write(
        "gateways/0000000000000001.toml",
        format!(
            "tc_uri = \"wss://lns.test:6887\"\n[auth]\ncert_sha256 = \"{}\"\n",
            format_digest(&sha256(gw.der()))
        ),
    );
    dir.write(
        "gateways/0000000000000002.toml",
        format!(
            "tc_uri = \"wss://lns.test:6887\"\n[auth]\ntoken_sha256 = \"{}\"\n",
            format_digest(&sha256(b"NNSXS.OK"))
        ),
    );
    let cfg = config::load(&dir.path().join("server.toml")).unwrap_or_else(|e| panic!("{e:#?}"));
    let acceptor = tls::acceptor(&cfg.tls).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(RwLock::new(Arc::new(cfg)));
    tokio::spawn(server::serve(
        listener,
        acceptor,
        shared,
        std::future::pending(),
    ));

    let pkcs8 = |k: &KeyPair| PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k.serialize_der()));
    let cert_report = Report::default().json();
    let token_report = Report {
        router: "::2",
        ..Default::default()
    }
    .json();

    let (status, body) = post(
        addr,
        &server_ca,
        Client {
            cert: Some((gw.der().clone(), pkcs8(&gw_key))),
            token: None,
        },
        &cert_report,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(decode(&body).tc_uri, b"wss://lns.test:6887");

    // A certificate from the right CA, but not this gateway's.
    let (status, _) = post(
        addr,
        &server_ca,
        Client {
            cert: Some((other_gw.der().clone(), pkcs8(&other_key))),
            token: None,
        },
        &cert_report,
    )
    .await
    .unwrap();
    assert_eq!(status, 403);

    // No certificate at all: the handshake succeeds, the gateway is refused.
    let (status, _) = post(
        addr,
        &server_ca,
        Client {
            cert: None,
            token: None,
        },
        &cert_report,
    )
    .await
    .unwrap();
    assert_eq!(status, 403);

    // A token gateway connects without a certificate.
    let (status, body) = post(
        addr,
        &server_ca,
        Client {
            cert: None,
            token: Some("NNSXS.OK"),
        },
        &token_report,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(decode(&body).tc_uri, b"wss://lns.test:6887");
    let (status, _) = post(
        addr,
        &server_ca,
        Client {
            cert: None,
            token: Some("NNSXS.BAD"),
        },
        &token_report,
    )
    .await
    .unwrap();
    assert_eq!(status, 403);

    // A certificate from a CA the server doesn't trust fails the handshake.
    let r = post(
        addr,
        &server_ca,
        Client {
            cert: Some((stranger.der().clone(), pkcs8(&stranger_key))),
            token: None,
        },
        &cert_report,
    )
    .await;
    assert!(r.is_err(), "{r:?}");
}
