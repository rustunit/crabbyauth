use std::path::PathBuf;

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
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
