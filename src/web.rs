//! Browser-facing pages: sign-in, sign-out, the services page and Traefik forward-auth.

use axum::{
    extract::{Query, State as AxState},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{AppState, State, config::UserConfig, in_groups, keys::ct_eq, now};

/// What we remember between sending the browser to the upstream and its return.
#[derive(Serialize, Deserialize)]
struct LoginState {
    up: String,
    csrf: String,
    nonce: String,
    pkce: String,
    rd: String,
}

const LOGIN_TTL: u64 = 600;

pub fn to_login(s: &AppState, back: &str) -> Response {
    let mut url = Url::parse(&format!("{}/login", s.issuer)).expect("issuer");
    url.query_pairs_mut().append_pair("rd", back);
    Redirect::to(url.as_str()).into_response()
}

#[derive(Deserialize)]
pub struct LoginParams {
    rd: Option<String>,
    upstream: Option<String>,
}

pub async fn login(AxState(s): AxState<State>, jar: CookieJar, Query(p): Query<LoginParams>) -> Response {
    let rd =
        p.rd.as_deref()
            .and_then(|rd| s.safe_redirect(rd))
            .map(String::from)
            .unwrap_or_else(|| format!("{}/", s.issuer));

    let upstream = match (&p.upstream, s.upstreams.as_slice()) {
        (Some(id), all) => all.iter().find(|u| &u.id == id),
        (None, [only]) => Some(only),
        (None, all) => {
            let links: String = all
                .iter()
                .map(|u| {
                    let mut url = Url::parse(&format!("{}/login", s.issuer)).expect("issuer");
                    url.query_pairs_mut()
                        .append_pair("upstream", &u.id)
                        .append_pair("rd", &rd);
                    format!(
                        r#"<a class="button" href="{}">Sign in with {}</a>"#,
                        esc(url.as_str()),
                        esc(&u.name)
                    )
                })
                .collect();
            return page(StatusCode::OK, "Sign in", &links);
        }
    };
    let Some(upstream) = upstream else {
        return error_page(StatusCode::BAD_REQUEST, "Unknown provider", "");
    };

    let start = upstream.start();
    let state = LoginState {
        up: upstream.id.clone(),
        csrf: start.csrf,
        nonce: start.nonce,
        pkce: start.pkce_verifier,
        rd,
    };
    let sealed = s.sealer.seal("login", &state, now() + LOGIN_TTL);
    let cookie = s.cookie(s.login_cookie_name(), sealed);
    (jar.add(cookie), Redirect::to(start.url.as_str())).into_response()
}

#[derive(Deserialize)]
pub struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    AxState(s): AxState<State>,
    jar: CookieJar,
    headers: HeaderMap,
    Query(p): Query<CallbackParams>,
) -> Response {
    let login: Option<LoginState> =
        crate::exact_cookie(&headers, &s.login_cookie_name()).and_then(|c| s.sealer.open("login", c));
    let Some(login) = login else {
        return error_page(StatusCode::BAD_REQUEST, "Sign-in expired", "Please start again.");
    };
    if !p.state.as_deref().is_some_and(|st| ct_eq(st, &login.csrf)) {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Sign-in failed",
            "State mismatch. Please start again.",
        );
    }
    if let Some(error) = p.error {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Sign-in cancelled",
            &format!("The provider said: {error}"),
        );
    }
    let (Some(code), Some(upstream)) = (p.code, s.upstreams.iter().find(|u| u.id == login.up)) else {
        return error_page(StatusCode::BAD_REQUEST, "Sign-in failed", "");
    };

    let identity = match upstream.finish(code, login.pkce, &login.nonce, &s.http).await {
        Ok(identity) => identity,
        Err(e) => {
            tracing::warn!(upstream = %upstream.id, error = format!("{e:#}"), "upstream sign-in failed");
            return error_page(
                StatusCode::BAD_GATEWAY,
                "Sign-in failed",
                "The provider's answer didn't check out.",
            );
        }
    };
    let Some((user, by_email)) = s.user_by_identity(&upstream.id, &identity) else {
        let email = identity.email.as_deref().unwrap_or("-");
        tracing::warn!(upstream = %upstream.id, sub = %identity.sub, email, "denied: not on the list");
        // Showing the sub lets an admin paste it straight into the config.
        let body = format!(
            "<p>You're not on the list.</p><p>Ask an admin to add this identity:</p>\
             <pre>- upstream: {}\n  sub: \"{}\"</pre><p class=\"muted\">({})</p>",
            esc(&upstream.id),
            esc(&identity.sub),
            esc(email),
        );
        return page(StatusCode::FORBIDDEN, "Access denied", &body);
    };

    if by_email {
        // Log the sub so an admin can pin the entry to it.
        tracing::info!(user = %user.id, upstream = %upstream.id, sub = %identity.sub, "signed in by email; pin with this sub");
    } else {
        tracing::info!(user = %user.id, upstream = %upstream.id, picture = identity.picture.is_some(), "signed in");
    }
    let [session, gate] = s.session_cookies(Some((user, identity.picture.clone())));
    let mut jar = jar
        .remove(s.cookie(s.login_cookie_name(), String::new()))
        .add(session)
        .add(gate);
    if let Some(legacy) = s.legacy_cookie_removal() {
        jar = jar.remove(legacy);
    }
    (jar, Redirect::to(&login.rd)).into_response()
}

#[derive(Deserialize)]
pub struct LogoutParams {
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    rd: Option<String>,
}

pub async fn logout(AxState(s): AxState<State>, jar: CookieJar, Query(p): Query<LogoutParams>) -> Response {
    let [session, gate] = s.session_cookies(None);
    let mut jar = jar.remove(session).remove(gate);
    if let Some(legacy) = s.legacy_cookie_removal() {
        jar = jar.remove(legacy);
    }
    let registered = p
        .post_logout_redirect_uri
        .filter(|uri| {
            s.config
                .clients
                .iter()
                .any(|c| c.post_logout_redirect_uris.contains(uri))
        })
        .and_then(|uri| Url::parse(&uri).ok())
        .map(|mut url| {
            if let Some(state) = &p.state {
                url.query_pairs_mut().append_pair("state", state);
            }
            url
        });
    match registered.or_else(|| p.rd.as_deref().and_then(|rd| s.safe_redirect(rd))) {
        Some(url) => (jar, Redirect::to(url.as_str())).into_response(),
        None => (jar, Redirect::to(&format!("{}/?signed_out", s.issuer))).into_response(),
    }
}

/// Traefik forwardAuth. Traefik sets X-Forwarded-* itself (we don't trust client values there).
pub async fn forward_auth(AxState(s): AxState<State>, headers: HeaderMap) -> Response {
    let h = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let Some(host_port) = h("x-forwarded-host") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let host = host_port.split(':').next().unwrap_or(host_port);
    let Some(rule) = s.config.forward_auth.iter().find(|r| r.host.eq_ignore_ascii_case(host)) else {
        tracing::warn!(host, "forward-auth: no rule for host");
        return error_page(StatusCode::FORBIDDEN, "No access", "This site isn't configured.");
    };
    let proto = h("x-forwarded-proto").unwrap_or("https");
    let uri = h("x-forwarded-uri").unwrap_or("/");
    let requested = format!("{proto}://{host_port}{uri}");
    // Our own icon fetch: through for this one URL, as nobody.
    if h(crate::icons::GRANT_HEADER).is_some_and(|g| s.is_icon_grant(g, h("x-forwarded-method"), &requested)) {
        return StatusCode::OK.into_response();
    }
    let Some((user, session)) = s.gate_session(&headers) else {
        return to_login(&s, &requested);
    };
    if !in_groups(user, &rule.allowed_groups) {
        tracing::warn!(user = %user.id, host, "forward-auth: denied");
        return error_page(
            StatusCode::FORBIDDEN,
            "No access",
            "You don't have access to this site.",
        );
    }
    let mut res = StatusCode::OK.into_response();
    let hdrs = res.headers_mut();
    for (name, value) in [
        ("x-auth-user", user.id.clone()),
        ("x-auth-email", user.email.clone()),
        ("x-auth-groups", user.groups.join(",")),
    ]
    .into_iter()
    .chain(session.p.map(|p| ("x-auth-picture", p)))
    {
        if let Ok(v) = HeaderValue::from_str(&value) {
            hdrs.insert(name, v);
        }
    }
    res
}

struct Service {
    /// Stable id for `/service-icon/{key}`.
    key: String,
    name: String,
    url: String,
    description: Option<String>,
    icon: Option<String>,
}

/// Every service the user may open, from both forward-auth rules and OIDC clients.
fn services_for(s: &AppState, user: &UserConfig) -> Vec<Service> {
    let gated = s
        .config
        .forward_auth
        .iter()
        .filter(|r| in_groups(user, &r.allowed_groups))
        .filter_map(|r| {
            let p = r.portal.as_ref()?;
            let url = p
                .url
                .as_ref()
                .map(|u| u.to_string())
                .unwrap_or_else(|| format!("https://{}/", r.host));
            Some(Service {
                key: format!("h-{}", r.host.to_ascii_lowercase()),
                name: p.name.clone(),
                url,
                description: p.description.clone(),
                icon: p.icon.as_ref().map(|u| u.to_string()),
            })
        });
    let clients = s
        .config
        .clients
        .iter()
        .filter(|c| c.allowed_groups.as_ref().is_none_or(|g| in_groups(user, g)))
        .filter_map(|c| {
            let p = c.portal.as_ref()?;
            Some(Service {
                key: format!("c-{}", c.id),
                name: p.name.clone(),
                url: p.url.as_ref()?.to_string(),
                description: p.description.clone(),
                icon: p.icon.as_ref().map(|u| u.to_string()),
            })
        });
    let mut all: Vec<Service> = gated.chain(clients).collect();
    all.sort_by_key(|x| x.name.to_lowercase());
    all
}

#[derive(Deserialize)]
pub struct IndexParams {
    signed_out: Option<String>,
}

pub async fn index(AxState(s): AxState<State>, headers: HeaderMap, Query(p): Query<IndexParams>) -> Response {
    let Some((user, session)) = s.session(&headers) else {
        return landing(&s, p.signed_out.is_some());
    };
    let name = user.name.as_deref().unwrap_or(&user.id);
    let avatar = match session.p {
        // no-referrer: Google's avatar host refuses some cross-site referrers.
        Some(url) => format!(
            r#"<img class="avatar" src="{}" alt="" referrerpolicy="no-referrer">"#,
            esc(&url)
        ),
        None => {
            let initial = name
                .chars()
                .next()
                .map(|c| c.to_uppercase().to_string())
                .unwrap_or_default();
            format!(r#"<div class="avatar">{}</div>"#, esc(&initial))
        }
    };
    let chips: String = user
        .groups
        .iter()
        .map(|g| format!(r#"<span class="chip">{}</span>"#, esc(g)))
        .collect();
    let me = format!(
        r#"<section class="card me">{}
<div class="who"><div class="name">{}</div><div class="muted">{}</div><div class="chips">{}</div></div>
<a class="btn" href="{}/logout">Sign out</a></section>"#,
        avatar,
        esc(name),
        esc(&user.email),
        chips,
        esc(&s.issuer),
    );

    let services = services_for(&s, user);
    let list = if services.is_empty() {
        r#"<p class="muted">Nothing here yet. Ask an admin for access.</p>"#.to_string()
    } else {
        let cards: String = services
            .iter()
            .map(|x| {
                let host = Url::parse(&x.url)
                    .ok()
                    .and_then(|u| u.host_str().map(String::from))
                    .unwrap_or_default();
                let desc = x
                    .description
                    .as_deref()
                    .map(|d| format!(r#"<div class="muted">{}</div>"#, esc(d)))
                    .unwrap_or_default();
                format!(
                    r#"<a class="card svc" href="{}"><div class="svc-head"><img class="svc-icon" src="/service-icon/{}" alt=""><div class="svc-name">{}</div></div>{}<div class="host">{}</div></a>"#,
                    esc(&x.url),
                    esc(&percent_encode(&x.key)),
                    esc(&x.name),
                    desc,
                    esc(&host)
                )
            })
            .collect();
        format!(r#"<div class="grid">{cards}</div>"#)
    };
    render(
        StatusCode::OK,
        "Your services",
        &format!("{me}<h2>Your services</h2>{list}"),
    )
}

/// Signed out: one button per upstream, landing back on the services page.
fn landing(s: &AppState, signed_out: bool) -> Response {
    let buttons: String = s
        .upstreams
        .iter()
        .map(|u| {
            let mut url = Url::parse(&format!("{}/login", s.issuer)).expect("issuer");
            url.query_pairs_mut()
                .append_pair("upstream", &u.id)
                .append_pair("rd", &format!("{}/", s.issuer));
            format!(
                r#"<a class="primary" href="{}">Sign in with {}</a>"#,
                esc(url.as_str()),
                esc(&u.name)
            )
        })
        .collect();
    let note = if signed_out {
        r#"<p class="note">You're signed out.</p>"#
    } else {
        ""
    };
    render(
        StatusCode::OK,
        "Sign in",
        &format!(
            r#"<section class="card landing">{note}<h1>Sign in</h1><p class="muted">to see the services you have access to.</p><div class="signin">{buttons}</div></section>"#
        ),
    )
}

/// Icons only for services the signed-in user can open.
pub async fn service_icon(
    AxState(s): AxState<State>,
    headers: HeaderMap,
    axum::extract::Path(key): axum::extract::Path<String>,
) -> Response {
    let Some((user, _)) = s.session(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(svc) = services_for(&s, user).into_iter().find(|x| x.key == key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let icon = s.service_icon(&svc.key, &svc.url, svc.icon.as_deref()).await;
    crate::icons::respond(icon, &svc.name)
}

fn percent_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

const ICON: &str = include_str!("../assets/icon.svg");

/// Changes with the icon, so pages never show a cached old one.
static ICON_URL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(ICON.as_bytes());
    format!(
        "/icon.svg?v={:02x}{:02x}{:02x}{:02x}",
        hash[0], hash[1], hash[2], hash[3]
    )
});

/// Also handy as the button icon in apps (e.g. Gitea's `--icon-url`).
pub async fn icon() -> Response {
    let mut res = ICON.into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/svg+xml"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    res
}

pub fn error_page(status: StatusCode, title: &str, msg: &str) -> Response {
    page(status, title, &format!("<p>{}</p>", esc(msg)))
}

/// A titled card, for sign-in, errors and the like.
fn page(status: StatusCode, title: &str, body: &str) -> Response {
    render(
        status,
        title,
        &format!(r#"<section class="card"><h1>{}</h1>{body}</section>"#, esc(title)),
    )
}

// GitHub's mark (Octicons, MIT).
const GITHUB_MARK: &str = r#"<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z"/></svg>"#;

const CSS: &str = r#"
:root{--bg:#f6f5f4;--card:#fff;--fg:#1c1917;--muted:#78716c;--line:#e7e5e4;--accent:#e11d2a;--chip:#fde8e9}
@media (prefers-color-scheme:dark){:root{--bg:#141110;--card:#1f1b19;--fg:#f5f5f4;--muted:#a8a29e;--line:#2f2a27;--chip:#3b1517}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,sans-serif}
.top{display:flex;align-items:center;gap:.6rem;max-width:44rem;margin:0 auto;padding:1.5rem 1rem .5rem;font-weight:700;font-size:1.15rem}
.top img{width:44px;height:44px}
.gh{margin-left:auto;color:var(--muted);display:flex}.gh:hover{color:var(--fg)}.gh svg{width:24px;height:24px}
main{max-width:44rem;margin:0 auto;padding:1rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:1.25rem}
h1{font-size:1.3rem;margin:0 0 .75rem}h2{font-size:1rem;color:var(--muted);font-weight:600;margin:2rem 0 .75rem;text-transform:uppercase;letter-spacing:.06em}
.muted{color:var(--muted);font-size:.92rem}
.me{display:flex;align-items:center;gap:1rem;flex-wrap:wrap}
.avatar{width:52px;height:52px;border-radius:50%;object-fit:cover;background:var(--accent);color:#fff;display:grid;place-items:center;font-weight:700;font-size:1.4rem;flex:none}
.who{flex:1;min-width:12rem}.name{font-weight:700;font-size:1.1rem}
.chips{display:flex;gap:.35rem;flex-wrap:wrap;margin-top:.35rem}
.chip{background:var(--chip);color:var(--accent);border-radius:999px;padding:.05rem .6rem;font-size:.8rem;font-weight:600}
.btn{display:inline-block;padding:.5rem 1rem;border:1px solid var(--line);border-radius:10px;color:inherit;text-decoration:none;font-weight:600}
.btn:hover{border-color:var(--accent);color:var(--accent)}
.button{display:block;margin:.5rem 0;padding:.7rem 1rem;border:1px solid var(--line);border-radius:10px;text-decoration:none;color:inherit;font-weight:600}
.button:hover{border-color:var(--accent)}
.landing{text-align:center;padding:2.5rem 1.25rem}.landing h1{font-size:1.5rem;margin:0}
.signin{display:flex;flex-direction:column;align-items:center;gap:.6rem;margin-top:1.5rem}
.primary{display:inline-block;min-width:16rem;padding:.75rem 1.25rem;border-radius:10px;background:var(--accent);color:#fff;text-decoration:none;font-weight:700}
.primary:hover{filter:brightness(1.1)}
.note{background:var(--chip);color:var(--accent);border-radius:10px;padding:.5rem .75rem;margin:0 0 1.25rem;font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(12rem,1fr));gap:.75rem}
.svc{display:block;text-decoration:none;color:inherit;transition:border-color .15s,transform .15s}
.svc:hover{border-color:var(--accent);transform:translateY(-2px)}
.svc-head{display:flex;align-items:center;gap:.6rem}.svc-icon{width:32px;height:32px;border-radius:8px;object-fit:contain;flex:none}
.svc-name{font-weight:700;font-size:1.05rem}.host{color:var(--muted);font-size:.8rem;margin-top:.5rem;font-family:ui-monospace,monospace}
pre{background:var(--bg);border:1px solid var(--line);padding:.75rem;border-radius:10px;overflow-x:auto}
"#;

fn render(status: StatusCode, title: &str, main: &str) -> Response {
    let html = format!(
        r#"<!doctype html><html lang="en" translate="no"><head><meta charset="utf-8"><meta name="google" content="notranslate"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · crabbyauth</title><link rel="icon" href="{icon}"><style>{CSS}</style></head>
<body><header class="top"><img src="{icon}" alt=""><span>crabbyauth</span><a class="gh" href="https://github.com/rustunit/crabbyauth" title="crabbyauth on GitHub" aria-label="crabbyauth on GitHub">{GITHUB_MARK}</a></header><main>{main}</main></body></html>"#,
        title = esc(title),
        icon = *ICON_URL,
    );
    let mut res = (status, Html(html)).into_response();
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // Mostly names: browsers' language guess goes wrong (Brave said Portuguese).
    h.insert(header::CONTENT_LANGUAGE, HeaderValue::from_static("en"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; img-src 'self' https:; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    res
}

pub(crate) fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
