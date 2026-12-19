//! A self-contained demo for the e2e test and README screenshot: a fake Google,
//! crabbyauth, a fake Grafana (OIDC client) and a fake Traefik dashboard behind
//! forward-auth. `cargo run --example demo`, then open http://localhost:4400/.

use std::{collections::HashMap, sync::Arc};

use axum::{
    Json, Router,
    extract::{Form, Query, Request, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
    routing::{get, post},
};
use crabbyauth::{AppState, config::Config, keys, now, router};
use openidconnect::reqwest;
use serde_json::json;
use tokio::net::TcpListener;

const CRABBYAUTH: &str = "http://localhost:4400";
const GOOGLE: &str = "http://localhost:4401";
const GRAFANA: &str = "http://localhost:4402";
// Its own host name, so forward-auth has a rule for it.
const TRAEFIK: &str = "http://127.0.0.1:4403";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    serve(4401, fake_google()).await?;
    // The products' real icons, fetched from their repos rather than kept in ours.
    let grafana_icon = real_icon(
        "https://raw.githubusercontent.com/grafana/grafana/main/public/img/grafana_icon.svg",
        "image/svg+xml",
        GRAFANA_ICON,
    )
    .await;
    let traefik_icon = real_icon(
        "https://raw.githubusercontent.com/traefik/traefik/master/webui/public/icons/apple-icon-180x180.png",
        "image/png",
        TRAEFIK_ICON,
    )
    .await;
    serve(4402, fake_grafana(grafana_icon)).await?;
    serve(4403, fake_traefik(traefik_icon)).await?;

    let dir = std::env::temp_dir().join(format!("crabbyauth-demo-{}", keys::random_token()));
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("signing.pem"), keys::generate_signing_pem())?;
    std::fs::write(dir.join("secret"), keys::generate_secret())?;
    let config = format!(
        r#"
issuer: {CRABBYAUTH}
listen: 127.0.0.1:4400
keys:
  signing_key_files: [{d}/signing.pem]
  secret_key_file: {d}/secret
upstreams:
  - {{ id: google, name: Google, issuer: "{GOOGLE}", client_id: demo, client_secret: demo }}
clients:
  - id: grafana
    secret: demo
    redirect_uris: ["{GRAFANA}/login/generic_oauth"]
    allowed_groups: [admins]
    portal: {{ name: Grafana, url: "{GRAFANA}/", description: Dashboards and logs }}
users:
  - id: alice
    name: Alice Example
    email: alice@example.com
    groups: [admins, ops]
    identities:
      - {{ upstream: google, sub: "demo-google-sub" }}
forward_auth:
  - host: 127.0.0.1
    allowed_groups: [admins]
    portal: {{ name: Traefik, url: "{TRAEFIK}/dashboard/", description: Dashboard }}
"#,
        d = dir.display()
    );
    std::fs::write(dir.join("config.yaml"), config)?;
    let state = AppState::new(Config::load(&dir.join("config.yaml"))?).await?;
    let listener = TcpListener::bind("127.0.0.1:4400").await?;
    tracing::info!("demo ready at {CRABBYAUTH}/");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

async fn serve(port: u16, app: Router) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Ok(())
}

/// Consents instantly and signs in as the one demo account.
fn fake_google() -> Router {
    let signer = Arc::new(keys::Signer256::from_pems(&[keys::generate_signing_pem()]).unwrap());
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|| async {
                Json(json!({
                    "issuer": GOOGLE, "authorization_endpoint": format!("{GOOGLE}/authorize"),
                    "token_endpoint": format!("{GOOGLE}/token"), "jwks_uri": format!("{GOOGLE}/jwks"),
                    "userinfo_endpoint": format!("{GOOGLE}/userinfo"),
                    "response_types_supported": ["code"], "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["ES256"],
                }))
            }),
        )
        .route(
            "/jwks",
            get(|State(s): State<Arc<keys::Signer256>>| async move { Json(s.jwks()) }),
        )
        .route(
            "/authorize",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                // The code carries the nonce back to /token.
                let mut url = url::Url::parse(&q["redirect_uri"]).unwrap();
                url.query_pairs_mut()
                    .append_pair("code", &q["nonce"])
                    .append_pair("state", &q["state"]);
                Redirect::to(url.as_str())
            }),
        )
        .route(
            "/token",
            post(
                |State(s): State<Arc<keys::Signer256>>, Form(f): Form<HashMap<String, String>>| async move {
                    let id = json!({
                        "iss": GOOGLE, "sub": "demo-google-sub", "aud": "demo",
                        "iat": now(), "exp": now() + 300, "nonce": f["code"],
                        "email": "alice@example.com", "email_verified": true,
                    });
                    Json(json!({"access_token": "x", "token_type": "Bearer", "id_token": s.sign("JWT", &id)}))
                },
            ),
        )
        .route("/userinfo", get(|| async { Json(json!({"sub": "demo-google-sub"})) }))
        .with_state(signer)
}

fn fake_grafana(icon: Icon) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async {
                Html(r#"<html><head><link rel="icon" href="/public/img/icon.svg"></head><body>Grafana</body></html>"#)
            }),
        )
        .route("/public/img/icon.svg", get(move || async move { icon.response() }))
}

/// Gated like the real thing: every request asks crabbyauth's forward-auth first.
fn fake_traefik(icon: Icon) -> Router {
    Router::new().fallback(move |req: Request| async move {
        let path = req.uri().path().to_string();
        let mut check = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(format!("{CRABBYAUTH}/forward-auth"))
            .header("x-forwarded-proto", "http")
            .header("x-forwarded-host", "127.0.0.1:4403")
            .header("x-forwarded-uri", &path);
        for name in ["cookie", "x-crabbyauth-icon"] {
            if let Some(v) = req.headers().get(name) {
                check = check.header(name, v);
            }
        }
        if check.send().await.map(|r| r.status() != 200).unwrap_or(true) {
            return (StatusCode::FORBIDDEN, "sign in through crabbyauth").into_response();
        }
        match path.as_str() {
            "/dashboard/" => {
                Html(r#"<html><head><link rel="icon" href="/dashboard/icon"></head><body>Traefik</body></html>"#)
                    .into_response()
            }
            "/dashboard/icon" => icon.response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    })
}

#[derive(Clone)]
struct Icon {
    content_type: &'static str,
    bytes: Vec<u8>,
}

impl Icon {
    fn response(&self) -> axum::response::Response {
        ([("content-type", self.content_type)], self.bytes.clone()).into_response()
    }
}

/// The real icon, or the stand-in when offline.
async fn real_icon(url: &str, content_type: &'static str, fallback: &str) -> Icon {
    let fetched = async {
        let res = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .ok()?
            .get(url)
            .send()
            .await
            .ok()?;
        res.status().is_success().then_some(())?;
        res.bytes().await.ok().map(|b| b.to_vec())
    };
    match fetched.await {
        Some(bytes) => Icon { content_type, bytes },
        None => {
            tracing::warn!(url, "couldn't fetch the real icon; using a stand-in");
            Icon {
                content_type: "image/svg+xml",
                bytes: fallback.as_bytes().to_vec(),
            }
        }
    }
}

// Stand-ins for offline runs, drawn for the demo (not the products' logos).
const GRAFANA_ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#f46800"/><rect x="14" y="34" width="8" height="16" rx="2" fill="#fff"/><rect x="28" y="24" width="8" height="26" rx="2" fill="#fff"/><rect x="42" y="14" width="8" height="36" rx="2" fill="#fff"/></svg>"##;
const TRAEFIK_ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#24a1c1"/><path d="M14 22h22l-6-6M50 42H28l6 6" stroke="#fff" stroke-width="5" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;
