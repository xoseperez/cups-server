// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// Command line, logging, configuration reload and the listener.

use cups_server::config::{self, ConfigSet};
use cups_server::{server, tls};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{error, info, warn};

const USAGE: &str = "\
usage: cups-server [-c FILE] [--check]

  -c, --config FILE   server.toml of the configuration set (default: ./server.toml)
      --check         check the whole configuration set and exit
  -V, --version       print the version and exit
  -h, --help          print this help and exit

Signals: SIGHUP reloads the gateway and release files and the [test] section;
SIGTERM and SIGINT stop the server.";

struct Args {
    config: PathBuf,
    check: bool,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut args = Args {
        config: PathBuf::from("server.toml"),
        check: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-c" | "--config" => args.config = it.next().ok_or("--config needs a file")?.into(),
            "--check" => args.check = true,
            "-V" | "--version" => {
                println!("cups-server {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(None);
            }
            other => return Err(format!("unknown argument {other:?}\n\n{USAGE}")),
        }
    }
    Ok(Some(args))
}

fn print_errors(errors: &[config::ConfigError]) {
    for e in errors {
        eprintln!("{e}");
    }
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(Some(a)) => a,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let cfg = match config::load(&args.config) {
        Ok(c) => c,
        Err(errors) => {
            print_errors(&errors);
            return ExitCode::FAILURE;
        }
    };
    let acceptor = match tls::acceptor(&cfg.tls) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("TLS: {e}");
            return ExitCode::FAILURE;
        }
    };
    if args.check {
        println!("{}: OK, {}", args.config.display(), cfg.summary());
        if let Some(f) = &cfg.faults {
            println!("warning: test faults are on: {}", f.describe());
        }
        return ExitCode::SUCCESS;
    }

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(format!(
            "cups_server={}",
            cfg.log_level
        )))
        .with_target(false)
        // Colour only on a terminal, not in files or the journal.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            error!("can't start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run(args.config, cfg, acceptor))
}

async fn run(path: PathBuf, cfg: ConfigSet, acceptor: tokio_rustls::TlsAcceptor) -> ExitCode {
    let listener = match TcpListener::bind(cfg.listen).await {
        Ok(l) => l,
        Err(e) => {
            error!("can't listen on {}: {e}", cfg.listen);
            return ExitCode::FAILURE;
        }
    };
    info!("listening on {}, {}", cfg.listen, cfg.summary());
    if let Some(f) = &cfg.faults {
        warn!("test faults are on: {}", f.describe());
    }
    let shared: server::Shared = Arc::new(RwLock::new(Arc::new(cfg)));

    let (mut hup, mut term) = match (
        signal(SignalKind::hangup()),
        signal(SignalKind::terminate()),
    ) {
        (Ok(h), Ok(t)) => (h, t),
        _ => {
            error!("can't install signal handlers");
            return ExitCode::FAILURE;
        }
    };
    let reload_shared = shared.clone();
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            let p = path.clone();
            match tokio::task::spawn_blocking(move || config::load(&p)).await {
                Ok(Ok(new)) => reload(&reload_shared, new),
                Ok(Err(errors)) => {
                    for e in &errors {
                        error!("reload: {e}");
                    }
                    warn!("reload failed; still serving the previous configuration");
                }
                Err(e) => error!("reload: {e}"),
            }
        }
    });

    let shutdown = async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        info!("stopping");
    };
    server::serve(listener, acceptor, shared, shutdown).await;
    ExitCode::SUCCESS
}

/// Swaps in a reloaded set. The listener, its TLS files and the log level
/// were fixed at start, so changes to them wait for a restart.
fn reload(shared: &server::Shared, new: ConfigSet) {
    let mut current = shared.write().unwrap_or_else(|e| e.into_inner());
    if new.listen != current.listen || new.tls != current.tls || new.log_level != current.log_level
    {
        warn!("reload: listen, cert, key, client_ca and log_level changes apply after a restart");
    }
    info!("reloaded: {}", new.summary());
    if let Some(f) = &new.faults {
        warn!("test faults are on: {}", f.describe());
    }
    *current = Arc::new(new);
}
