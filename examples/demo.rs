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
const GRAFANA_HOST: &str = "grafana.example.com";
const TRAEFIK_HOST: &str = "traefik.example.com";
const SERVICES_PORT: u16 = 4402;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // SAFETY: before anything else reads the environment.
    unsafe {
        std::env::set_var("HTTP_PROXY", format!("http://127.0.0.1:{SERVICES_PORT}"));
        std::env::set_var("NO_PROXY", "localhost,127.0.0.1");
    }
    tracing_subscriber::fmt().with_env_filter("info").init();
    serve(4401, fake_google()).await?;
    // The products' real icons, fetched from their repos rather than kept in ours.
    let grafana_icon = real_icon(
        "https://raw.githubusercontent.com/grafana/grafana/main/public/img/grafana_icon.svg",
        "image/svg+xml",
    )
    .await?;
    let traefik_icon = real_icon(
        "https://raw.githubusercontent.com/traefik/traefik/master/webui/public/icons/apple-icon-180x180.png",
        "image/png",
    )
    .await?;
    serve(SERVICES_PORT, fake_services(grafana_icon, traefik_icon)).await?;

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
    redirect_uris: ["http://{GRAFANA_HOST}/login/generic_oauth"]
    allowed_groups: [admins]
    portal: {{ name: Grafana, url: "http://{GRAFANA_HOST}/", description: Dashboards and logs }}
users:
  - id: alice
    name: Alice Example
    email: alice@example.com
    groups: [admins, ops]
    identities:
      - {{ upstream: google, sub: "demo-google-sub" }}
forward_auth:
  - host: {TRAEFIK_HOST}
    allowed_groups: [admins]
    portal: {{ name: Traefik, url: "http://{TRAEFIK_HOST}/dashboard/", description: Dashboard }}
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

/// Both services on one port, told apart by host name. crabbyauth reaches them
/// through `HTTP_PROXY`, so its icon fetches see the example.com hosts.
fn fake_services(grafana_icon: Icon, traefik_icon: Icon) -> Router {
    Router::new().fallback(move |req: Request| {
        let (grafana_icon, traefik_icon) = (grafana_icon.clone(), traefik_icon.clone());
        async move {
            let host = req
                .headers()
                .get("host")
                .and_then(|h| h.to_str().ok())
                .unwrap_or("")
                .to_string();
            let path = req.uri().path().to_string();
            match host.as_str() {
            GRAFANA_HOST => match path.as_str() {
                "/" => Html(
                    r#"<html><head><link rel="icon" href="/public/img/icon.svg"></head><body>Grafana</body></html>"#,
                )
                .into_response(),
                "/public/img/icon.svg" => grafana_icon.response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            },
            TRAEFIK_HOST => {
                // Gated like the real thing: every request asks crabbyauth's forward-auth first.
                if !forward_auth(req.headers().clone(), &path).await {
                    return (StatusCode::FORBIDDEN, "sign in through crabbyauth").into_response();
                }
                match path.as_str() {
                    "/dashboard/" => Html(
                        r#"<html><head><link rel="icon" href="/dashboard/icon"></head><body>Traefik</body></html>"#,
                    )
                    .into_response(),
                    "/dashboard/icon" => traefik_icon.response(),
                    _ => StatusCode::NOT_FOUND.into_response(),
                }
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        }
        }
    })
}

async fn forward_auth(headers: axum::http::HeaderMap, path: &str) -> bool {
    let mut check = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!("{CRABBYAUTH}/forward-auth"))
        .header("x-forwarded-proto", "http")
        .header("x-forwarded-host", TRAEFIK_HOST)
        .header("x-forwarded-uri", path);
    for name in ["cookie", "x-crabbyauth-icon"] {
        if let Some(v) = headers.get(name) {
            check = check.header(name, v);
        }
    }
    check.send().await.is_ok_and(|r| r.status() == 200)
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

async fn real_icon(url: &str, content_type: &'static str) -> anyhow::Result<Icon> {
    let res = reqwest::Client::new().get(url).send().await?.error_for_status()?;
    Ok(Icon {
        content_type,
        bytes: res.bytes().await?.to_vec(),
    })
}
