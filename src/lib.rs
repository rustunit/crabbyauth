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
    http::{HeaderMap, header},
    routing::{any, get, post},
};
use axum_extra::extract::cookie::{Cookie, SameSite};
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

/// Values of the cookies with exactly this name. `CookieJar` percent-decodes names,
/// so `%5F%5FHost-x` set by a sibling host would pass as `__Host-x`.
fn cookies<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    // Byte-wise: one non-ASCII cookie from another app mustn't hide all the others.
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
        .filter_map(|c| std::str::from_utf8(c).ok()?.trim().split_once('='))
        .filter(move |(n, _)| *n == name)
        .map(|(_, v)| v)
}

/// The one cookie of this name; a `__Host-` cookie that shows up twice was tampered with.
fn exact_cookie<'a>(headers: &'a HeaderMap, name: &'a str) -> Option<&'a str> {
    let mut values = cookies(headers, name);
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

// Seal purposes. Distinct, so the shared gate cookie can't be replayed as an issuer session.
const SESSION: &str = "issuer-session";
const GATE_SESSION: &str = "gate-session";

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

    /// The issuer's own session cookie: host-only, so sibling hosts can't read it.
    fn session_cookie_name(&self) -> String {
        self.host_cookie_name(&self.config.session.cookie_name)
    }

    /// The forward-auth cookie: shared with `cookie_domain`, so gated hosts receive it.
    /// It only opens `/forward-auth`, never `/authorize` or the services page.
    fn gate_cookie_name(&self) -> String {
        // `__Secure-`: a plain-http page under the domain can't set it.
        let prefix = if self.secure_cookies { "__Secure-" } else { "" };
        format!("{prefix}{}_gate", self.config.session.cookie_name)
    }

    /// Clears the session cookie older versions shared with `cookie_domain`.
    fn legacy_cookie_removal(&self) -> Option<Cookie<'static>> {
        let name = self.config.session.cookie_name.clone();
        let domain = self.config.session.cookie_domain.clone()?;
        // Over http the name is the issuer session's own.
        (name != self.session_cookie_name()).then(|| {
            let mut cookie = self.cookie(name, String::new());
            cookie.set_domain(domain);
            cookie
        })
    }

    /// `__Host-` where the browser allows it, so sibling hosts can't set the cookie.
    fn host_cookie_name(&self, name: &str) -> String {
        if self.secure_cookies {
            format!("__Host-{name}")
        } else {
            name.to_string()
        }
    }

    /// State kept between sending the browser to the upstream and its return.
    fn login_cookie_name(&self) -> String {
        self.host_cookie_name(LOGIN_COOKIE)
    }

    fn open_session(&self, sealed: &str, purpose: &str) -> Option<(&UserConfig, Session)> {
        let session: Session = self.sealer.open(purpose, sealed)?;
        Some((self.user(&session.u)?, session))
    }

    /// The signed-in user at the issuer, if they're still in the config.
    fn session(&self, headers: &HeaderMap) -> Option<(&UserConfig, Session)> {
        self.open_session(exact_cookie(headers, &self.session_cookie_name())?, SESSION)
    }

    /// The signed-in user on a gated host.
    fn gate_session(&self, headers: &HeaderMap) -> Option<(&UserConfig, Session)> {
        // Any host under `cookie_domain` can add a second one (or an old `cookie_domain`
        // left one behind): take the newest that opens instead of locking the user out.
        cookies(headers, &self.gate_cookie_name())
            .filter_map(|c| self.open_session(c, GATE_SESSION))
            .max_by_key(|(_, session)| session.at)
    }

    /// Both cookies for a fresh sign-in; with an empty `user`, the cookies that clear them.
    fn session_cookies(&self, user: Option<(&UserConfig, Option<String>)>) -> [Cookie<'static>; 2] {
        let at = now();
        let seal = |purpose: &str| match &user {
            Some((user, picture)) => self.sealer.seal(
                purpose,
                &Session {
                    u: user.id.clone(),
                    at,
                    p: picture.clone(),
                },
                at + self.config.session.ttl.as_secs(),
            ),
            None => String::new(),
        };
        // Browser-session cookies; the sealed expiry is what actually ends the session.
        let session = self.cookie(self.session_cookie_name(), seal(SESSION));
        let mut gate = self.cookie(self.gate_cookie_name(), seal(GATE_SESSION));
        if let Some(domain) = &self.config.session.cookie_domain {
            gate.set_domain(domain.clone());
        }
        [session, gate]
    }

    /// A host-only cookie.
    fn cookie(&self, name: String, value: String) -> Cookie<'static> {
        Cookie::build((name, value))
            .path("/")
            .http_only(true)
            .secure(self.secure_cookies)
            .same_site(SameSite::Lax)
            .build()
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
        .route("/token/forwarded", post(oidc::forwarded_token))
        .route("/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .route("/login", get(web::login))
        .route("/callback", get(web::callback))
        .route("/logout", get(web::logout))
        .route("/forward-auth", any(web::forward_auth))
        .with_state(Arc::new(state))
}
