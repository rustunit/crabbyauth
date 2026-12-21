//! crabbyauth: a stateless OpenID Connect provider that signs people in only
//! through outside providers and adds groups from a config file.

pub mod config;
mod icons;
pub mod keys;
mod oidc;
pub mod upstream;
mod web;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    routing::{any, get, post},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::{ClientConfig, Config, IdentityKey, UserConfig, is_loopback, read_trimmed},
    keys::{Sealer, Signer256},
    upstream::{HttpClient, Upstream, UpstreamIdentity},
};

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs()
}

pub struct AppState {
    pub config: Config,
    /// Issuer without trailing slash, exactly as published in `iss`.
    issuer: String,
    signer: Signer256,
    sealer: Sealer,
    upstreams: Vec<Arc<Upstream>>,
    client_secrets: HashMap<String, String>,
    http: HttpClient,
    /// Codes issued before this are rejected, so a restart can't reopen used codes.
    started_at: u64,
    used_codes: Mutex<HashMap<String, u64>>,
    secure_cookies: bool,
    icon_http: openidconnect::reqwest::Client,
    icons: icons::IconCache,
    /// Who issued a code: this process (`boot`) at `instance_url`.
    boot: String,
    instance_url: Option<String>,
    peer_http: openidconnect::reqwest::Client,
}

type State = Arc<AppState>;

#[derive(Serialize, Deserialize)]
struct Session {
    u: String,
    at: u64,
    /// The upstream's avatar URL, shown on the services page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p: Option<String>,
}

const LOGIN_COOKIE: &str = "crabbyauth_login";

impl AppState {
    pub async fn new(config: Config) -> anyhow::Result<Self> {
        let pems = config
            .keys
            .signing_key_files
            .iter()
            .map(|p| read_trimmed(p))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let signer = Signer256::from_pems(&pems)?;
        let sealer = Sealer::from_base64(&read_trimmed(&config.keys.secret_key_file)?)?;
        let issuer = config.issuer.as_str().trim_end_matches('/').to_string();

        let http = upstream::http_client();
        let callback = Url::parse(&format!("{issuer}/callback"))?;
        let mut upstreams = Vec::new();
        for cfg in &config.upstreams {
            upstreams.push(Upstream::discover(cfg, &callback, &http).await?);
        }
        let mut client_secrets = HashMap::new();
        for client in &config.clients {
            if let Some(secret) = &client.secret {
                client_secrets.insert(client.id.clone(), secret.resolve()?);
            }
        }
        Ok(Self {
            secure_cookies: config.issuer.scheme() == "https",
            issuer,
            signer,
            sealer,
            upstreams,
            client_secrets,
            http,
            started_at: now(),
            used_codes: Mutex::default(),
            icon_http: icons::http_client(),
            icons: icons::IconCache::default(),
            boot: keys::random_token(),
            instance_url: config.instance_url.as_ref().map(|u| u.resolve()).transpose()?,
            peer_http: upstream::peer_client(),
            config,
        })
    }

    fn client(&self, id: &str) -> Option<&ClientConfig> {
        self.config.clients.iter().find(|c| c.id == id)
    }

    fn is_confidential(&self, client: &ClientConfig) -> bool {
        self.client_secrets.contains_key(&client.id)
    }

    fn user(&self, id: &str) -> Option<&UserConfig> {
        self.config.users.iter().find(|u| u.id == id)
    }

    /// Matches on `sub` first; falls back to email entries, but only for addresses
    /// the upstream says it verified.
    fn user_by_identity(&self, upstream: &str, id: &UpstreamIdentity) -> Option<(&UserConfig, bool)> {
        let find = |key: IdentityKey| {
            self.config
                .users
                .iter()
                .find(|u| u.identities.iter().any(|i| i.upstream == upstream && i.key() == key))
        };
        if let Some(user) = find(IdentityKey::Sub(&id.sub)) {
            return Some((user, false));
        }
        let email = id.email.as_ref().filter(|_| id.email_verified)?;
        find(IdentityKey::Email(email.to_lowercase())).map(|u| (u, true))
    }

    /// The signed-in user, if the session cookie is valid and they're still in the config.
    fn session(&self, jar: &CookieJar) -> Option<(&UserConfig, u64)> {
        let cookie = jar.get(&self.config.session.cookie_name)?;
        let session: Session = self.sealer.open("session", cookie.value())?;
        Some((self.user(&session.u)?, session.at))
    }

    /// The avatar from the session cookie, if any.
    fn session_picture(&self, jar: &CookieJar) -> Option<String> {
        let cookie = jar.get(&self.config.session.cookie_name)?;
        self.sealer.open::<Session>("session", cookie.value())?.p
    }

    fn session_cookie(&self, user: &UserConfig, picture: Option<String>) -> Cookie<'static> {
        let at = now();
        let ttl = self.config.session.ttl.as_secs();
        let value = self.sealer.seal(
            "session",
            &Session {
                u: user.id.clone(),
                at,
                p: picture,
            },
            at + ttl,
        );
        // Browser-session cookie; the sealed expiry is what actually ends the session.
        self.cookie(self.config.session.cookie_name.clone(), value)
    }

    fn clear_session_cookie(&self) -> Cookie<'static> {
        self.cookie(self.config.session.cookie_name.clone(), String::new())
    }

    fn cookie(&self, name: String, value: String) -> Cookie<'static> {
        let mut cookie = Cookie::build((name, value))
            .path("/")
            .http_only(true)
            .secure(self.secure_cookies)
            .same_site(SameSite::Lax)
            .build();
        if let Some(domain) = &self.config.session.cookie_domain {
            cookie.set_domain(domain.clone());
        }
        cookie
    }

    /// Where we may send the browser after sign-in or sign-out: our own pages,
    /// or a host that has a forward-auth rule. Anything else is an open redirect.
    fn safe_redirect(&self, target: &str) -> Option<Url> {
        let url = Url::parse(target).ok()?;
        if url.origin() == self.config.issuer.origin() {
            return Some(url);
        }
        let host = url.host_str()?;
        let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && is_loopback(&url));
        let known = self
            .config
            .forward_auth
            .iter()
            .any(|r| r.host.eq_ignore_ascii_case(host));
        (scheme_ok && known && url.username().is_empty() && url.password().is_none()).then_some(url)
    }

    /// Records a code as used. Returns false if it was used before.
    fn consume_code(&self, jti: &str, exp: u64) -> bool {
        let mut used = self.used_codes.lock().expect("poisoned");
        let now = now();
        used.retain(|_, e| *e > now);
        used.insert(jti.to_string(), exp).is_none()
    }
}

pub fn in_groups(user: &UserConfig, allowed: &[String]) -> bool {
    user.groups.iter().any(|g| allowed.contains(g))
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(web::index))
        .route("/healthz", get(|| async { "ok" }))
        .route("/icon.svg", get(web::icon))
        .route("/service-icon/{key}", get(web::service_icon))
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/jwks", get(oidc::jwks))
        .route("/authorize", get(oidc::authorize))
        .route("/token", post(oidc::token))
        .route("/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .route("/login", get(web::login))
        .route("/callback", get(web::callback))
        .route("/logout", get(web::logout))
        .route("/forward-auth", any(web::forward_auth))
        .with_state(Arc::new(state))
}
