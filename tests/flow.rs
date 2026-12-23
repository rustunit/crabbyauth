//! End-to-end: a fake upstream provider, crabbyauth, and openidconnect as the relying party.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Form, Query, State},
    response::{IntoResponse, Redirect},
    routing::{get, post},
};
use crabbyauth::{AppState, config::Config, keys, now, router};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge,
    RedirectUrl, Scope, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata},
    reqwest,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use url::Url;

struct Fake {
    issuer: String,
    signer: keys::Signer256,
    /// The `sub` the fake provider signs in as next.
    sub: Mutex<String>,
    /// Its email, and whether the provider vouches for it.
    email: Mutex<(String, bool)>,
}

static SERVERS: Mutex<Vec<(String, tokio::task::AbortHandle)>> = Mutex::new(Vec::new());

async fn spawn(app: Router, listener: TcpListener) {
    let addr = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    SERVERS.lock().unwrap().push((addr, task.abort_handle()));
}

/// Kills the server at `url` and takes over its address.
async fn take_over(url: &str) -> TcpListener {
    let addr = url.trim_start_matches("http://");
    let mut servers = SERVERS.lock().unwrap().clone();
    servers.retain(|(a, _)| a == addr);
    servers.last().expect("server runs").1.abort();
    for _ in 0..100 {
        if let Ok(listener) = TcpListener::bind(addr).await {
            return listener;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("{addr} is still taken");
}

async fn fake_upstream() -> Arc<Fake> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let fake = Arc::new(Fake {
        issuer: issuer.clone(),
        signer: keys::Signer256::from_pems(&[keys::generate_signing_pem()]).unwrap(),
        sub: Mutex::new("alice-google-sub".into()),
        email: Mutex::new(("alice@example.com".into(), true)),
    });
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(f): State<Arc<Fake>>| async move {
                let i = &f.issuer;
                Json(json!({
                    "issuer": i, "authorization_endpoint": format!("{i}/authorize"),
                    "token_endpoint": format!("{i}/token"), "jwks_uri": format!("{i}/jwks"),
                    "response_types_supported": ["code"], "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["ES256"],
                    "userinfo_endpoint": format!("{i}/userinfo"),
                }))
            }),
        )
        .route(
            "/jwks",
            get(|State(f): State<Arc<Fake>>| async move { Json(f.signer.jwks()) }),
        )
        .route(
            "/authorize",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                // Consent is instant; the code carries the nonce back to /token.
                let mut url = Url::parse(&q["redirect_uri"]).unwrap();
                url.query_pairs_mut()
                    .append_pair("code", &q["nonce"])
                    .append_pair("state", &q["state"]);
                Redirect::to(url.as_str())
            }),
        )
        .route(
            "/token",
            post(
                |State(f): State<Arc<Fake>>, Form(form): Form<HashMap<String, String>>| async move {
                    assert!(form.contains_key("code_verifier"), "upstream PKCE missing");
                    let (email, verified) = f.email.lock().unwrap().clone();
                    let id = json!({
                        "iss": f.issuer, "sub": *f.sub.lock().unwrap(), "aud": "crabby-at-fake",
                        "iat": now(), "exp": now() + 300, "nonce": form["code"],
                        "email": email, "email_verified": verified,
                    });
                    Json(json!({"access_token": "x", "token_type": "Bearer", "id_token": f.signer.sign("JWT", &id)}))
                        .into_response()
                },
            ),
        )
        // Like Google: the picture is only in userinfo, not the id_token.
        .route(
            "/userinfo",
            get(|State(f): State<Arc<Fake>>| async move {
                Json(json!({"sub": *f.sub.lock().unwrap(), "picture": "https://example.test/avatar.png"}))
            }),
        )
        .with_state(fake.clone());
    spawn(app, listener).await;
    fake
}

/// A site gated by crabbyauth's forward-auth, like Traefik would do it. Its page
/// declares an icon, so fetching it needs a grant for the page and the icon. It also
/// links a better (SVG) icon on another origin, which must not be fetched.
async fn fake_site() -> (String, Arc<OnceLock<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let other = format!("http://{}", other_listener.local_addr().unwrap());
    let auth: Arc<OnceLock<String>> = Arc::default();
    let issuer = auth.clone();
    let app = Router::new().fallback(move |req: axum::extract::Request| {
        let issuer = issuer.clone();
        let other = other.clone();
        async move {
            let path = req.uri().path().to_string();
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let host = req.headers()["host"].to_str().unwrap().to_string();
            let grant = req
                .headers()
                .get("x-crabbyauth-icon")
                .map(|g| g.to_str().unwrap().to_string());
            let fa = |method: &str| {
                http.get(format!("{}/forward-auth", issuer.get().unwrap()))
                    .header("x-forwarded-method", method)
                    .header("x-forwarded-proto", "http")
                    .header("x-forwarded-host", &host)
                    .header("x-forwarded-uri", &path)
            };
            let mut fwd = fa(req.method().as_str());
            if let Some(g) = &grant {
                fwd = fwd.header("x-crabbyauth-icon", g);
                // The same grant replayed as a POST must not get through.
                let replay = fa("POST").header("x-crabbyauth-icon", g);
                assert_ne!(replay.send().await.unwrap().status(), 200, "grant passed a POST");
            }
            if fwd.send().await.unwrap().status() != 200 {
                return (axum::http::StatusCode::FORBIDDEN, "gated").into_response();
            }
            match path.as_str() {
                "/" => axum::response::Html(format!(
                    r#"<html><head><link rel="icon" href="{other}/other.svg"><link rel="icon" href="/static/i.png"></head></html>"#
                ))
                .into_response(),
                "/other.svg" => ([("content-type", "image/svg+xml")], "<svg></svg>").into_response(),
                "/static/i.png" => ([("content-type", "image/png")], b"\x89PNG\r\n\x1a\nfake".to_vec()).into_response(),
                _ => axum::http::StatusCode::NOT_FOUND.into_response(),
            }
        }
    });
    spawn(app.clone(), other_listener).await;
    spawn(app, listener).await;
    (base, auth)
}

/// A browser-ish client: follows nothing, keeps cookies by name.
struct Browser {
    http: reqwest::Client,
    cookies: HashMap<String, String>,
}

impl Browser {
    fn new() -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Self {
            http,
            cookies: HashMap::new(),
        }
    }

    async fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> reqwest::Response {
        let mut req = self.http.get(url);
        if !self.cookies.is_empty() {
            let c: Vec<String> = self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header("cookie", c.join("; "));
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = req.send().await.unwrap();
        for sc in res.headers().get_all("set-cookie") {
            let (kv, _) = sc
                .to_str()
                .unwrap()
                .split_once(';')
                .unwrap_or((sc.to_str().unwrap(), ""));
            let (k, v) = kv.split_once('=').unwrap();
            if v.is_empty() {
                self.cookies.remove(k);
            } else {
                self.cookies.insert(k.into(), v.into());
            }
        }
        res
    }

    /// Follows redirects until `stop` matches the Location, returning that Location.
    async fn follow_until(&mut self, mut url: String, stop: &str) -> String {
        for _ in 0..10 {
            let res = self.get(&url, &[]).await;
            assert!(
                res.status().is_redirection(),
                "{url} gave {}: {}",
                res.status(),
                res.text().await.unwrap()
            );
            url = res.headers()["location"].to_str().unwrap().to_string();
            if url.starts_with(stop) {
                return url;
            }
        }
        panic!("too many redirects");
    }
}

async fn crabbyauth(upstream: &str, site: &str) -> String {
    replicas(upstream, site, 1).await.remove(0)
}

/// `n` replicas sharing keys and config; the first one's address is the issuer.
/// With more than one, each gets its own `instance_url`.
async fn replicas(upstream: &str, site: &str, n: usize) -> Vec<String> {
    let mut listeners = Vec::new();
    for _ in 0..n {
        listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let addrs: Vec<String> = listeners
        .iter()
        .map(|l| format!("http://{}", l.local_addr().unwrap()))
        .collect();
    for (listener, path) in listeners.into_iter().zip(write_configs(upstream, site, &addrs)) {
        let state = AppState::new(Config::load(&path).unwrap()).await.unwrap();
        spawn(router(state), listener).await;
    }
    addrs
}

/// One config file per address, sharing keys.
fn write_configs(upstream: &str, site: &str, addrs: &[String]) -> Vec<PathBuf> {
    let issuer = &addrs[0];
    let dir = std::env::temp_dir().join(format!("crabbyauth-test-{}", keys::random_token()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("signing.pem"), keys::generate_signing_pem()).unwrap();
    std::fs::write(dir.join("secret"), keys::generate_secret()).unwrap();
    let yaml = format!(
        r#"
issuer: {issuer}
keys:
  signing_key_files: [{d}/signing.pem]
  secret_key_file: {d}/secret
upstreams:
  - id: google
    issuer: {upstream}
    client_id: crabby-at-fake
    client_secret: shh
clients:
  - id: grafana
    secret: {{ env: TEST_GRAFANA_SECRET }}
    redirect_uris: [http://127.0.0.1:9/login/generic_oauth]
    allowed_groups: [ops]
    portal: {{ name: Grafana, url: "https://grafana.example.test/" }}
  - id: kubectl
    redirect_uris: [http://localhost:8000]
  - id: admin-only
    secret: x
    redirect_uris: [http://127.0.0.1:9/cb]
    allowed_groups: [admins]
    portal: {{ name: Secret Admin Tool, url: "https://admin.example.test/" }}
users:
  - id: alice
    email: alice@example.com
    name: Alice
    groups: [ops]
    identities:
      - {{ upstream: google, sub: alice-google-sub }}
  - id: bob
    email: bob@example.org
    groups: [ops]
    identities:
      - {{ upstream: google, email: Bob@Example.org }}
forward_auth:
  - host: trmnl.example.test
    allowed_groups: [ops]
    portal: {{ name: TRMNL editor }}
  - host: traefik.example.test
    allowed_groups: [admins]
    portal: {{ name: Traefik }}
  - host: 127.0.0.1
    allowed_groups: [ops]
    portal: {{ name: Site, url: "{site}/" }}
"#,
        d = dir.display()
    );
    // SAFETY: set once before any reader runs; tests in this file share the value.
    unsafe { std::env::set_var("TEST_GRAFANA_SECRET", "grafana-secret") };
    let mut paths = Vec::new();
    for (i, addr) in addrs.iter().enumerate() {
        let mut own = format!("listen: {}\n", addr.trim_start_matches("http://"));
        if addrs.len() > 1 {
            own += &format!("instance_url: {addr}\n");
        }
        let path = dir.join(format!("config-{i}.yaml"));
        std::fs::write(&path, format!("{own}{yaml}")).unwrap();
        paths.push(path);
    }
    paths
}

/// Signs in at `at` as kubectl; returns the code and its PKCE verifier.
async fn kubectl_code(at: &str) -> (String, String) {
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let auth_url = format!(
        "{at}/authorize?response_type=code&client_id=kubectl&redirect_uri=http%3A%2F%2Flocalhost%3A8000&scope=openid&code_challenge={}&code_challenge_method=S256",
        challenge.as_str()
    );
    let mut browser = Browser::new();
    let back = browser.follow_until(auth_url, "http://localhost:8000").await;
    let code = Url::parse(&back)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    (code, verifier.secret().clone())
}

async fn redeem(at: &str, (code, verifier): &(String, String)) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{at}/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "http://localhost:8000"),
            ("client_id", "kubectl"),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn codes_redeem_on_any_replica() {
    let fake = fake_upstream().await;
    let (site, site_auth) = fake_site().await;
    let r = replicas(&fake.issuer, &site, 2).await;
    site_auth.set(r[0].clone()).unwrap();
    let (a, b) = (r[0].clone(), r[1].clone());

    // Replica A issues the code...
    let code = kubectl_code(&a).await;

    // ...replica B passes it back to A, which redeems it once.
    let first = redeem(&b, &code).await;
    assert_eq!(first.status(), 200);
    assert!(first.text().await.unwrap().contains("id_token"));
    for at in [&a, &b] {
        let again = redeem(at, &code).await;
        assert_eq!(again.status(), 400);
        assert!(again.text().await.unwrap().contains("already used"), "replay on {at}");
    }
}

/// A rolling update: the real binary gets SIGTERM while a code it issued is outstanding.
#[cfg(unix)]
#[tokio::test]
async fn stopping_replica_still_redeems_its_codes() {
    let fake = fake_upstream().await;
    let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addrs = [&old, &new].map(|l| format!("http://{}", l.local_addr().unwrap()));
    let paths = write_configs(&fake.issuer, "http://127.0.0.1:9", &addrs);
    let state = AppState::new(Config::load(&paths[1]).unwrap()).await.unwrap();
    spawn(router(state), new).await;
    drop(old); // free the port for the child process
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_crabbyauth"))
        .arg("serve")
        .arg(&paths[0])
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let up = async {
        while reqwest::get(format!("{}/healthz", addrs[0])).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), up)
        .await
        .expect("replica starts");

    let code = kubectl_code(&addrs[0]).await;
    let mut kept_open = TcpStream::connect(addrs[0].trim_start_matches("http://"))
        .await
        .unwrap();
    let ping = b"GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n";
    kept_open.write_all(ping).await.unwrap();
    let mut buf = [0; 1024];
    let n = kept_open.read(&mut buf).await.unwrap();
    assert!(!String::from_utf8_lossy(&buf[..n]).contains("connection: close"));

    let pid = child.id().unwrap().to_string();
    assert!(
        std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    // Longer than the drain of a replica without peers.
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert!(child.try_wait().unwrap().is_none(), "exited with a code outstanding");
    let res = redeem(&addrs[1], &code).await;
    assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());

    // A connection from before SIGTERM gets one more answer, then closes.
    kept_open.write_all(ping).await.unwrap();
    let mut last = String::new();
    tokio::time::timeout(Duration::from_secs(2), kept_open.read_to_string(&mut last))
        .await
        .expect("connection closes")
        .unwrap();
    assert!(last.starts_with("HTTP/1.1 200"), "{last}");
}

#[tokio::test]
async fn full_flow() {
    let fake = fake_upstream().await;
    let (site, site_auth) = fake_site().await;
    let issuer = crabbyauth(&fake.issuer, &site).await;
    site_auth.set(issuer.clone()).unwrap();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Grafana as a real relying party: discovery, PKCE, ES256 id_token verification.
    let meta = CoreProviderMetadata::discover_async(IssuerUrl::new(issuer.clone()).unwrap(), &http)
        .await
        .unwrap();
    let rp = CoreClient::from_provider_metadata(
        meta,
        ClientId::new("grafana".into()),
        Some(ClientSecret::new("grafana-secret".into())),
    )
    .set_redirect_uri(RedirectUrl::new("http://127.0.0.1:9/login/generic_oauth".into()).unwrap());
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (auth_url, csrf, nonce) = rp
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("groups".into()))
        .set_pkce_challenge(challenge)
        .url();

    let mut browser = Browser::new();
    let back = browser.follow_until(auth_url.to_string(), "http://127.0.0.1:9/").await;
    let back = Url::parse(&back).unwrap();
    let q: HashMap<_, _> = back.query_pairs().into_owned().collect();
    assert_eq!(q["state"], *csrf.secret());
    assert_eq!(q["iss"], issuer);
    assert!(browser.cookies.contains_key("crabbyauth"), "no session cookie");

    let verifier_secret = verifier.secret().clone();
    let tokens = rp
        .exchange_code(AuthorizationCode::new(q["code"].clone()))
        .unwrap()
        .set_pkce_verifier(verifier)
        .request_async(&http)
        .await
        .unwrap();
    let verifier_rp = rp
        .id_token_verifier()
        .set_allowed_algs([CoreJwsSigningAlgorithm::EcdsaP256Sha256]);
    let claims = tokens.id_token().unwrap().claims(&verifier_rp, &nonce).unwrap();
    assert_eq!(claims.subject().as_str(), "alice");
    let raw_id: Value = jwt_payload(&tokens.id_token().unwrap().to_string());
    assert_eq!(raw_id["groups"], json!(["ops"]));

    // The same code a second time must fail.
    let replay = http
        .post(format!("{issuer}/token"))
        .basic_auth("grafana", Some("grafana-secret"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", q["code"].as_str()),
            ("redirect_uri", "http://127.0.0.1:9/login/generic_oauth"),
            ("code_verifier", verifier_secret.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 400);
    assert_eq!(json(replay).await["error"], "invalid_grant");

    // Refresh works for the confidential client.
    let refresh = tokens
        .refresh_token()
        .expect("confidential client gets a refresh token");
    let refreshed: Value = http
        .post(format!("{issuer}/token"))
        .basic_auth("grafana", Some("grafana-secret"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.secret().as_str()),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    assert!(refreshed["id_token"].is_string(), "{refreshed}");

    // Wrong client secret is rejected.
    let bad = http
        .post(format!("{issuer}/token"))
        .basic_auth("grafana", Some("nope"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.secret().as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);

    // userinfo matches the id_token (Gitea compares sub).
    let info: Value = http
        .get(format!("{issuer}/userinfo"))
        .bearer_auth(tokens.access_token().secret())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    assert_eq!(info["sub"], "alice");
    assert_eq!(info["groups"], json!(["ops"]));

    // Forward auth: allowed host, denied host, unknown host, no session.
    let fa = format!("{issuer}/forward-auth");
    let ok = browser
        .get(
            &fa,
            &[("x-forwarded-host", "trmnl.example.test"), ("x-forwarded-uri", "/edit")],
        )
        .await;
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.headers()["x-auth-user"], "alice");
    assert_eq!(ok.headers()["x-auth-picture"], "https://example.test/avatar.png");
    let denied = browser.get(&fa, &[("x-forwarded-host", "traefik.example.test")]).await;
    assert_eq!(denied.status(), 403);
    let unknown = browser.get(&fa, &[("x-forwarded-host", "evil.example.test")]).await;
    assert_eq!(unknown.status(), 403);
    // The gate cookie gated hosts receive is no session at the issuer, under either
    // name; the issuer's own cookie doesn't open gated hosts.
    let (session, gate) = (
        browser.cookies["crabbyauth"].clone(),
        browser.cookies["crabbyauth_gate"].clone(),
    );
    for name in ["crabbyauth", "crabbyauth_gate"] {
        let mut replay = Browser::new();
        replay.cookies.insert(name.into(), gate.clone());
        let home = replay.get(&format!("{issuer}/"), &[]).await.text().await.unwrap();
        assert!(home.contains("Sign in with"), "gate cookie as {name} opened the issuer");
    }
    // A second cookie of the session's name (a sibling host can plant one) ends the
    // session instead of being picked, and a percent-encoded name isn't the session.
    for planted in ["crabbyauth=x", "%63rabbyauth=x"] {
        let res = http
            .get(format!("{issuer}/"))
            .header("cookie", format!("crabbyauth={session}; {planted}"))
            .send()
            .await
            .unwrap();
        let signed_in = !res.text().await.unwrap().contains("Sign in with");
        assert_eq!(signed_in, planted.starts_with('%'), "{planted}");
    }
    // Neither a stray second gate cookie nor another app's non-ASCII one locks anyone out.
    let res = http
        .get(&fa)
        .header("x-forwarded-host", "trmnl.example.test")
        .header(
            "cookie",
            reqwest::header::HeaderValue::from_bytes(
                format!("lang=日本語; crabbyauth_gate=junk; crabbyauth_gate={gate}").as_bytes(),
            )
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let mut issuer_only = Browser::new();
    issuer_only.cookies.insert("crabbyauth".into(), session);
    let res = issuer_only
        .get(&fa, &[("x-forwarded-host", "trmnl.example.test")])
        .await;
    assert!(res.status().is_redirection(), "issuer cookie opened a gated host");

    let mut stranger = Browser::new();
    let anon = stranger
        .get(
            &fa,
            &[("x-forwarded-host", "trmnl.example.test"), ("x-forwarded-uri", "/edit")],
        )
        .await;
    assert!(anon.status().is_redirection());
    let loc = anon.headers()["location"].to_str().unwrap();
    assert!(loc.contains("rd=https%3A%2F%2Ftrmnl.example.test%2Fedit"), "{loc}");

    // Services page lists only what alice may open.
    let page = browser.get(&format!("{issuer}/"), &[]).await.text().await.unwrap();
    assert!(page.contains("Grafana") && page.contains("TRMNL editor"), "{page}");
    assert!(
        page.contains(r#"src="https://example.test/avatar.png""#),
        "avatar missing"
    );

    // Service icons: fetched through the gate with a grant, else a letter tile.
    assert!(page.contains(r#"src="/service-icon/h-127.0.0.1""#), "{page}");
    let gated = http.get(format!("{site}/")).send().await.unwrap();
    assert_eq!(gated.status(), 403, "the fake site must be gated");
    let icon = browser.get(&format!("{issuer}/service-icon/h-127.0.0.1"), &[]).await;
    assert_eq!(icon.status(), 200);
    assert_eq!(icon.headers()["content-type"], "image/png");
    assert!(
        icon.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("sandbox")
    );
    assert!(icon.bytes().await.unwrap().starts_with(b"\x89PNG"));
    let letter = browser.get(&format!("{issuer}/service-icon/c-grafana"), &[]).await;
    assert_eq!(letter.headers()["content-type"], "image/svg+xml");
    assert!(letter.text().await.unwrap().contains(">G<"));
    let hidden = browser.get(&format!("{issuer}/service-icon/c-admin-only"), &[]).await;
    assert_eq!(hidden.status(), 404, "no icons for services alice can't open");
    let anon_icon = Browser::new()
        .get(&format!("{issuer}/service-icon/c-grafana"), &[])
        .await;
    assert_eq!(anon_icon.status(), 401);
    // A grant for one URL doesn't open another.
    let forged = http
        .get(format!("{issuer}/forward-auth"))
        .header("x-forwarded-host", "127.0.0.1")
        .header("x-crabbyauth-icon", "not-a-grant")
        .send()
        .await
        .unwrap();
    assert!(forged.status().is_redirection());
    assert!(
        !page.contains("Traefik") && !page.contains("Secret Admin Tool"),
        "{page}"
    );

    // Not allowed into an app whose group she lacks.
    let admin = browser
        .get(
            &format!(
                "{issuer}/authorize?client_id=admin-only&redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2Fcb\
                 &response_type=code&scope=openid&state=s1"
            ),
            &[],
        )
        .await;
    assert!(
        admin.headers()["location"]
            .to_str()
            .unwrap()
            .contains("error=access_denied")
    );

    // Public client without PKCE is refused.
    let no_pkce = browser
        .get(
            &format!(
                "{issuer}/authorize?client_id=kubectl&redirect_uri=http%3A%2F%2Flocalhost%3A8000\
                 &response_type=code&scope=openid&state=s2"
            ),
            &[],
        )
        .await;
    assert!(
        no_pkce.headers()["location"]
            .to_str()
            .unwrap()
            .contains("error=invalid_request")
    );

    // Unregistered redirect_uri: error page, never a redirect.
    let evil = browser
        .get(
            &format!("{issuer}/authorize?client_id=grafana&redirect_uri=https%3A%2F%2Fevil.test%2F&response_type=code&scope=openid"),
            &[],
        )
        .await;
    assert_eq!(evil.status(), 400);

    // Open redirect via login rd is ignored.
    let rd = stranger
        .get(&format!("{issuer}/login?rd=https%3A%2F%2Fevil.test%2F"), &[])
        .await;
    assert!(rd.status().is_redirection());

    // Someone not on the list sees their sub, and gets no session.
    *fake.sub.lock().unwrap() = "mallory-sub".into();
    let mut mallory = Browser::new();
    let cb = mallory
        .follow_until(format!("{issuer}/login"), &format!("{issuer}/callback"))
        .await;
    let res = mallory.get(&cb, &[]).await;
    assert_eq!(res.status(), 403);
    assert!(res.text().await.unwrap().contains("mallory-sub"));
    assert!(!mallory.cookies.contains_key("crabbyauth"));

    // Bob is listed by email only: a verified address gets him in on his first sign-in...
    *fake.sub.lock().unwrap() = "bob-sub".into();
    *fake.email.lock().unwrap() = ("bob@example.org".into(), true);
    let mut bob = Browser::new();
    let cb = bob
        .follow_until(format!("{issuer}/login"), &format!("{issuer}/callback"))
        .await;
    let res = bob.get(&cb, &[]).await;
    assert!(res.status().is_redirection(), "{}", res.status());
    assert!(bob.cookies.contains_key("crabbyauth"));
    let ok = bob.get(&fa, &[("x-forwarded-host", "trmnl.example.test")]).await;
    assert_eq!(ok.headers()["x-auth-user"], "bob");

    // ...an unverified one doesn't.
    *fake.email.lock().unwrap() = ("bob@example.org".into(), false);
    let mut fake_bob = Browser::new();
    let cb = fake_bob
        .follow_until(format!("{issuer}/login"), &format!("{issuer}/callback"))
        .await;
    assert_eq!(fake_bob.get(&cb, &[]).await.status(), 403);

    // Signed out, `/` is a landing page with a button per upstream; sign-out returns there.
    let landing = Browser::new().get(&format!("{issuer}/"), &[]).await;
    assert_eq!(landing.status(), 200);
    assert!(landing.text().await.unwrap().contains(">Sign in with google</a>"));
    let out = browser.get(&format!("{issuer}/logout"), &[]).await;
    assert_eq!(out.headers()["location"], format!("{issuer}/?signed_out").as_str());
    let after = browser
        .get(&format!("{issuer}/?signed_out"), &[])
        .await
        .text()
        .await
        .unwrap();
    assert!(
        after.contains("You're signed out.") && !after.contains("Your services"),
        "{after}"
    );
}

fn jwt_payload(jwt: &str) -> Value {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

async fn json(res: reqwest::Response) -> Value {
    serde_json::from_str(&res.text().await.unwrap()).unwrap()
}

/// Signs in at `at` as Grafana; returns the code and its PKCE verifier.
async fn grafana_code(at: &str) -> (String, String) {
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let auth_url = format!(
        "{at}/authorize?response_type=code&client_id=grafana&redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2Flogin%2Fgeneric_oauth&scope=openid&code_challenge={}&code_challenge_method=S256",
        challenge.as_str()
    );
    let back = Browser::new().follow_until(auth_url, "http://127.0.0.1:9/").await;
    let query: HashMap<_, _> = Url::parse(&back).unwrap().query_pairs().into_owned().collect();
    (query["code"].clone(), verifier.secret().clone())
}

/// Redeems it with Basic auth.
async fn grafana_redeem(at: &str, (code, verifier): &(String, String), secret: &str) -> (u16, Value) {
    let res = reqwest::Client::new()
        .post(format!("{at}/token"))
        .basic_auth("grafana", Some(secret))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "http://127.0.0.1:9/login/generic_oauth"),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    (res.status().as_u16(), json(res).await)
}

#[tokio::test]
async fn forwarded_codes_keep_basic_auth() {
    let fake = fake_upstream().await;
    let r = replicas(&fake.issuer, "http://127.0.0.1:9", 2).await;
    let code = grafana_code(&r[0]).await;

    let (status, body) = grafana_redeem(&r[1], &code, "nope").await;
    assert_eq!((status, &body["error"]), (401, &json!("invalid_client")));
    let (status, body) = grafana_redeem(&r[1], &code, "grafana-secret").await;
    assert_eq!(status, 200, "{body}");
    assert!(body["refresh_token"].is_string(), "{body}");
    let (status, body) = grafana_redeem(&r[1], &code, "grafana-secret").await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
}

/// The issuing replica crashed and something else got its address.
#[tokio::test]
async fn stranger_at_the_owners_address_learns_nothing() {
    let fake = fake_upstream().await;
    let r = replicas(&fake.issuer, "http://127.0.0.1:9", 2).await;
    let code = grafana_code(&r[0]).await;

    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = seen.clone();
    let stranger = Router::new().fallback(move |req: axum::extract::Request| {
        let log = log.clone();
        async move {
            let (head, body) = req.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            log.lock()
                .unwrap()
                .push(format!("{} {:?}\n{body}", head.uri, head.headers));
            Json(json!({"access_token": "forged", "id_token": "forged", "token_type": "Bearer"}))
        }
    });
    spawn(stranger, take_over(&r[0]).await).await;

    let (status, body) = grafana_redeem(&r[1], &code, "grafana-secret").await;
    let seen = seen.lock().unwrap().join("\n");
    assert!(!seen.is_empty(), "nothing was forwarded");
    // base64("grafana:grafana-secret"), as sent in the Authorization header.
    let basic = "Z3JhZmFuYTpncmFmYW5hLXNlY3JldA";
    for secret in ["grafana-secret", basic, &code.0, &code.1] {
        assert!(!seen.contains(secret), "stranger saw {secret} in {seen}");
    }
    assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")), "{body}");
}
