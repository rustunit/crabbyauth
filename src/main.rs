use std::{
    future::IntoFuture,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::Context;
use axum::{
    extract::Request,
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
};
use crabbyauth::{AppState, config::Config, keys, router};

const USAGE: &str = "usage: crabbyauth serve <config.yaml> | keygen | secret";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen"] => print!("{}", keys::generate_signing_pem()),
        ["secret"] => println!("{}", keys::generate_secret()),
        ["serve", path] => serve(PathBuf::from(path)).await?,
        _ => anyhow::bail!(USAGE),
    }
    Ok(())
}

async fn serve(path: PathBuf) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let config = Config::load(&path)?;
    let listen = config.listen;
    let drain = match config.instance_url {
        Some(_) => config.tokens.code_ttl + SIGTERM_DRAIN_MARGIN,
        None => SIGTERM_DRAIN,
    };
    if config.instance_url.is_some() {
        let grace = drain + SHUTDOWN_DEADLINE;
        tracing::info!("stopping takes up to {grace:?}; the orchestrator's grace period must be longer");
    }
    let state = AppState::new(config).await?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!(%listen, "crabbyauth listening");
    let (stopping, stopped) = tokio::sync::oneshot::channel();
    let app = router(state).layer(middleware::from_fn(close_when_draining));
    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        shutdown_signal(drain).await;
        let _ = stopping.send(());
    });
    tokio::select! {
        res = server.into_future() => res?,
        _ = async {
            match stopped.await {
                Ok(()) => tokio::time::sleep(SHUTDOWN_DEADLINE).await,
                Err(_) => std::future::pending().await,
            }
        } => tracing::warn!("connections still open after {SHUTDOWN_DEADLINE:?}; exiting"),
    }
    Ok(())
}

/// Keep serving this long after SIGTERM so load balancers drop the pod first.
const SIGTERM_DRAIN: Duration = Duration::from_secs(5);
/// With peers, outlive the codes issued here (only this process can redeem them), plus
/// this long for load balancers to stop sending new sign-ins.
const SIGTERM_DRAIN_MARGIN: Duration = Duration::from_secs(10);
/// Then give open connections this long before exiting anyway.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(10);

static DRAINING: AtomicBool = AtomicBool::new(false);

/// Moves kept-open proxy connections to a live replica, so this one stops issuing codes
/// and answering forward-auth from an old config.
async fn close_when_draining(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    if DRAINING.load(Ordering::Relaxed) {
        res.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    res
}

/// Ctrl-C locally, SIGTERM from Kubernetes/Docker.
async fn shutdown_signal(drain: Duration) {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {
                DRAINING.store(true, Ordering::Relaxed);
                tracing::info!("SIGTERM; draining for {drain:?}");
                tokio::time::sleep(drain).await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = drain;
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("shutting down");
}
