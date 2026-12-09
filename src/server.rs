// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// The HTTPS side: accepting connections and answering update-info requests.

//! The HTTPS side: accepting connections and answering `POST /update-info`.
//!
//! [`handle`] decides the whole answer from plain inputs, so it can be tested
//! without a network. [`serve`] runs the TLS listener around it. Each
//! request reads the configuration set current at that moment, so a reload
//! applies from the next request on.

use crate::answer::answer;
use crate::auth::{self, Presented};
use crate::config::ConfigSet;
use crate::faults;
use crate::protocol::{self, format_eui};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

/// The configuration set in use, replaced as a whole on reload.
pub type Shared = Arc<RwLock<Arc<ConfigSet>>>;

/// A station's request is a few hundred bytes; anything much larger is not
/// a station.
pub const MAX_REQUEST_LEN: usize = 8 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// Who is on the other end of a connection.
#[derive(Debug, Clone)]
pub struct Peer {
    pub addr: SocketAddr,
    /// The client certificate (DER) from the TLS handshake, if any.
    pub cert: Option<Vec<u8>>,
}

/// What to do with one request.
#[derive(Debug)]
pub enum Outcome {
    Reply {
        status: StatusCode,
        body: ResponseBody,
    },
    /// Close the connection without answering.
    Drop,
}

impl Outcome {
    fn status(status: StatusCode) -> Outcome {
        Outcome::Reply {
            status,
            body: ResponseBody::new(Vec::new()),
        }
    }
}

/// Decides the answer to one request and logs it.
pub fn handle(
    cfg: &ConfigSet,
    peer: &Peer,
    method: &str,
    path: &str,
    authorization: Option<&[u8]>,
    body: &[u8],
) -> Outcome {
    let remote = peer.addr;
    let faults = cfg.faults.as_ref().filter(|f| f.any());
    if let Some(f) = faults {
        warn!(%remote, "test faults active: {}", f.describe());
    }
    if path != "/update-info" {
        debug!(%remote, "{method} {path}: not found");
        return Outcome::status(StatusCode::NOT_FOUND);
    }
    if method != "POST" {
        debug!(%remote, "{method} {path}: method not allowed");
        return Outcome::status(StatusCode::METHOD_NOT_ALLOWED);
    }
    let req = match protocol::parse_request(body) {
        Ok(r) => r,
        Err(e) => {
            warn!(%remote, "malformed request: {e}");
            return Outcome::status(StatusCode::BAD_REQUEST);
        }
    };
    let gw = format_eui(req.router);
    let Some(gateway) = cfg.gateways.get(&req.router) else {
        warn!(%remote, %gw, "unknown gateway: no gateways/{gw}.toml");
        return Outcome::status(StatusCode::FORBIDDEN);
    };
    let presented = Presented {
        client_cert: peer.cert.as_deref(),
        authorization,
    };
    if let Err(why) = auth::check(&gateway.auth, &presented) {
        warn!(%remote, %gw, "refused: {why}");
        return Outcome::status(StatusCode::FORBIDDEN);
    }
    // Faults act only on authenticated gateways, so a stray caller never
    // sees the server misbehave.
    if faults.is_some_and(|f| f.drop_connection) {
        warn!(%remote, %gw, "test fault: connection dropped without an answer");
        return Outcome::Drop;
    }
    if let Some(status) = faults.and_then(|f| f.reject) {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
        warn!(%remote, %gw, "test fault: rejected with {status}");
        return Outcome::status(status);
    }

    let mut a = match (
        faults.is_some_and(|f| f.ignore_gateway_keys),
        &gateway.release,
    ) {
        // The release's first key is added to the ones the gateway reported,
        // so that signature goes with the image whatever the gateway holds.
        (true, Some(rel)) if !rel.signatures.is_empty() => {
            let mut pretend = req.clone();
            pretend.keys.push(rel.signatures[0].key_crc);
            answer(&pretend, gateway)
        }
        _ => answer(&req, gateway),
    };
    if faults.is_some_and(|f| f.corrupt_signature) {
        if let Some(sig) = &a.segments.signature {
            a.segments.signature = Some(faults::corrupt_signature(sig));
            a.sent.push("(signature corrupted by test fault)".into());
        }
    }
    if faults.is_some_and(|f| f.omit_signature) && a.segments.signature.take().is_some() {
        a.sent.push("(signature omitted by test fault)".into());
    }
    let mut body = ResponseBody::new(a.segments.encode());
    let sent = if a.sent.is_empty() {
        "nothing".to_string()
    } else {
        a.sent.join(" ")
    };
    let held = a.held.map(|h| format!(" held: {h}")).unwrap_or_default();
    info!(
        %remote, %gw, model = %req.model, package = %req.package,
        "sent {sent} ({} B){held}", body.len()
    );
    if let Some(n) = faults.and_then(|f| f.truncate_after) {
        if n < body.len() {
            warn!(%remote, %gw, "test fault: body cut after {n} of {} B", body.len());
            body.cut_after(n);
        }
    }
    Outcome::Reply {
        status: StatusCode::OK,
        body,
    }
}

/// A response body of ready chunks with an exact length, so it is sent with
/// a `Content-Length`: the station reads no other kind of body.
///
/// When cut, it sends that many bytes and then fails, which closes the
/// connection while the `Content-Length` still announces the whole body.
#[derive(Debug)]
pub struct ResponseBody {
    chunks: VecDeque<Bytes>,
    len: u64,
    budget: Option<u64>,
    failed: bool,
}

impl ResponseBody {
    pub fn new(chunks: Vec<Bytes>) -> ResponseBody {
        let len = chunks.iter().map(|c| c.len() as u64).sum();
        ResponseBody {
            chunks: chunks.into(),
            len,
            budget: None,
            failed: false,
        }
    }

    /// The announced length.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the body is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Sends only the first `n` bytes, then fails.
    pub fn cut_after(&mut self, n: u64) {
        self.budget = Some(n);
    }

    /// The bytes the body will deliver, for tests.
    pub fn collect_bytes(&self) -> Vec<u8> {
        let all = self.chunks.iter().flat_map(|c| c.iter().copied());
        match self.budget {
            Some(n) => all.take(n as usize).collect(),
            None => all.collect(),
        }
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(None);
        }
        let Some(mut chunk) = this.chunks.pop_front() else {
            return Poll::Ready(None);
        };
        if let Some(budget) = this.budget.as_mut() {
            if *budget == 0 {
                this.failed = true;
                return Poll::Ready(Some(Err(std::io::Error::other("body cut by test fault"))));
            }
            if (chunk.len() as u64) > *budget {
                chunk.truncate(*budget as usize);
                this.chunks.clear();
                this.chunks.push_back(Bytes::new());
            }
            *budget -= chunk.len() as u64;
        }
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.chunks.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.len)
    }
}

/// Accepts TLS connections until `shutdown` completes.
pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    shared: Shared,
    shutdown: impl Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    loop {
        let (tcp, addr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => {
                    // Running out of file descriptors is the usual cause; a
                    // short pause lets connections close.
                    warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let acceptor = acceptor.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    info!(remote = %addr, "TLS handshake failed: {e}");
                    return;
                }
                Err(_) => {
                    info!(remote = %addr, "TLS handshake timed out");
                    return;
                }
            };
            let cert = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec());
            let peer = Arc::new(Peer { addr, cert });
            let service = hyper::service::service_fn(move |req| {
                let (shared, peer) = (shared.clone(), peer.clone());
                async move { respond(req, &shared, &peer).await }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .keep_alive(false)
                .serve_connection(TokioIo::new(tls), service);
            if let Err(e) = conn.await {
                debug!(remote = %addr, "connection ended: {e}");
            }
        });
    }
}

async fn respond(
    req: Request<Incoming>,
    shared: &Shared,
    peer: &Peer,
) -> Result<Response<ResponseBody>, std::io::Error> {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let authorization = req
        .headers()
        .get(AUTHORIZATION)
        .map(|v| v.as_bytes().to_vec());
    let body = match tokio::time::timeout(
        BODY_TIMEOUT,
        Limited::new(req.into_body(), MAX_REQUEST_LEN).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(e)) => {
            let too_large = e
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some();
            warn!(remote = %peer.addr, "{method} {path}: request body {}", if too_large { "too large" } else { "unreadable" });
            let status = if too_large {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            return Ok(reply(status, ResponseBody::new(Vec::new())));
        }
        Err(_) => {
            warn!(remote = %peer.addr, "{method} {path}: request body timed out");
            return Err(std::io::Error::other("request body timed out"));
        }
    };
    let cfg = shared.read().unwrap_or_else(|e| e.into_inner()).clone();
    match handle(&cfg, peer, &method, &path, authorization.as_deref(), &body) {
        Outcome::Reply { status, body } => Ok(reply(status, body)),
        Outcome::Drop => Err(std::io::Error::other("dropped by test fault")),
    }
}

fn reply(status: StatusCode, body: ResponseBody) -> Response<ResponseBody> {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    if status == StatusCode::OK {
        resp.headers_mut().insert(
            CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/octet-stream"),
        );
    }
    resp
}
