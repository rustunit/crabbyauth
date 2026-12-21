use std::{future::IntoFuture, path::PathBuf, time::Duration};

use anyhow::Context;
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
    let state = AppState::new(config).await?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!(%listen, "crabbyauth listening");
    let (stopping, stopped) = tokio::sync::oneshot::channel();
    let server = axum::serve(listener, router(state)).with_graceful_shutdown(async {
        shutdown_signal().await;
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
/// Then give open connections this long before exiting anyway.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(10);

/// Ctrl-C locally, SIGTERM from Kubernetes/Docker.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {
                tracing::info!("SIGTERM; draining for {SIGTERM_DRAIN:?}");
                tokio::time::sleep(SIGTERM_DRAIN).await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}
