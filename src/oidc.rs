//! The OpenID Connect provider side: what Grafana, Gitea, kubectl etc. talk to.

use std::collections::HashMap;

use axum::{
    Form, Json,
    extract::{Query, RawQuery, State as AxState},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::{
    State,
    config::{ClientConfig, UserConfig},
    in_groups,
    keys::{ct_eq, pkce_s256, random_token},
    now, web,
};

pub async fn discovery(AxState(s): AxState<State>) -> Json<Value> {
    let i = &s.issuer;
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "userinfo_endpoint": format!("{i}/userinfo"),
        "jwks_uri": format!("{i}/jwks"),
        "end_session_endpoint": format!("{i}/logout"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "email", "profile", "groups", "offline_access"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "email",
            "email_verified", "name", "preferred_username", "groups"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

pub async fn jwks(AxState(s): AxState<State>) -> Json<Value> {
    Json(s.signer.jwks())
}

#[derive(Deserialize)]
pub struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    prompt: Option<String>,
}

/// What an authorization code carries, sealed. Nothing is stored server-side.
#[derive(Serialize, Deserialize)]
struct CodeData {
    c: String,
    r: String,
    u: String,
    s: String,
    n: Option<String>,
    cc: Option<String>,
    at: u64,
    iat: u64,
    j: String,
    /// Issuing replica, so any replica can pass the code back for its single-use check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    o: Option<Owner>,
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Owner {
    url: String,
    boot: String,
}

/// A `/token` request passed to the replica that issued its code. Sealed: by now that
/// address may belong to someone else, and this holds the client's secret.
#[derive(Serialize, Deserialize)]
struct Forwarded {
    auth: Option<String>,
    form: HashMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct ForwardedReply {
    status: u16,
    body: Value,
}

const FORWARDED: &str = "forwarded-token";
/// The code inside expires, and a reply only fits its request. An expiry here would
/// only add failures when the replicas' clocks differ.
const NO_EXPIRY: u64 = u64::MAX;
const MAX_REPLY: usize = 256 * 1024;

/// Ties a reply to its request, so an older reply can't be passed off as this one's.
fn reply_purpose(request: &str) -> String {
    format!("forwarded-token-reply:{request}")
}

#[derive(Serialize, Deserialize)]
struct RefreshData {
    c: String,
    u: String,
    s: String,
    at: u64,
}

pub async fn authorize(
    AxState(s): AxState<State>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    Query(p): Query<AuthorizeParams>,
) -> Response {
    // Until client and redirect_uri check out, errors must not redirect anywhere.
    let Some(client) = p.client_id.as_deref().and_then(|id| s.client(id)) else {
        return web::error_page(
            StatusCode::BAD_REQUEST,
            "Unknown client",
            "The application isn't registered.",
        );
    };
    let Some(redirect_uri) = p.redirect_uri.clone().filter(|r| client.redirect_uris.contains(r)) else {
        return web::error_page(
            StatusCode::BAD_REQUEST,
            "Bad redirect",
            "That redirect_uri isn't registered.",
        );
    };
    let fail = |error: &str, desc: &str| auth_error(&s.issuer, &redirect_uri, p.state.as_deref(), error, desc);

    if p.response_type.as_deref() != Some("code") {
        return fail("unsupported_response_type", "only response_type=code is supported");
    }
    let scope = p.scope.clone().unwrap_or_default();
    if !scope.split(' ').any(|x| x == "openid") {
        return fail("invalid_scope", "scope must include openid");
    }
    match (&p.code_challenge, p.code_challenge_method.as_deref()) {
        (Some(cc), Some("S256")) if cc.len() == 43 => {}
        (Some(_), _) => return fail("invalid_request", "code_challenge must be S256"),
        (None, _) if !s.is_confidential(client) => {
            return fail("invalid_request", "PKCE is required for public clients");
        }
        (None, _) => {}
    }

    let Some((user, crate::Session { at: auth_time, .. })) = s.session(&headers) else {
        if p.prompt.as_deref().is_some_and(|x| x.split(' ').any(|v| v == "none")) {
            return fail("login_required", "no session");
        }
        let back = format!("{}/authorize?{}", s.issuer, raw.unwrap_or_default());
        return web::to_login(&s, &back);
    };
    if let Some(allowed) = &client.allowed_groups
        && !in_groups(user, allowed)
    {
        tracing::warn!(user = %user.id, client = %client.id, "denied: not in allowed_groups");
        return fail("access_denied", "you don't have access to this application");
    }

    let iat = now();
    let data = CodeData {
        c: client.id.clone(),
        r: redirect_uri.clone(),
        u: user.id.clone(),
        s: scope,
        n: p.nonce.clone(),
        cc: p.code_challenge.clone(),
        at: auth_time,
        iat,
        j: random_token(),
        o: s.instance_url.as_ref().map(|url| Owner {
            url: url.clone(),
            boot: s.boot.clone(),
        }),
    };
    let code = s.sealer.seal("code", &data, iat + s.config.tokens.code_ttl.as_secs());
    let mut url = Url::parse(&redirect_uri).expect("validated at startup");
    url.query_pairs_mut().append_pair("code", &code);
    if let Some(state) = &p.state {
        url.query_pairs_mut().append_pair("state", state);
    }
    url.query_pairs_mut().append_pair("iss", &s.issuer);
    Redirect::to(url.as_str()).into_response()
}

fn auth_error(issuer: &str, redirect_uri: &str, state: Option<&str>, error: &str, desc: &str) -> Response {
    let mut url = Url::parse(redirect_uri).expect("validated at startup");
    url.query_pairs_mut()
        .append_pair("error", error)
        .append_pair("error_description", desc);
    if let Some(state) = state {
        url.query_pairs_mut().append_pair("state", state);
    }
    url.query_pairs_mut().append_pair("iss", issuer);
    Redirect::to(url.as_str()).into_response()
}

struct TokenError(StatusCode, &'static str, &'static str);

impl TokenError {
    fn body(&self) -> Value {
        json!({"error": self.1, "error_description": self.2})
    }
}

impl IntoResponse for TokenError {
    fn into_response(self) -> Response {
        let mut res = (self.0, Json(self.body())).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            res.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
        }
        res
    }
}

fn invalid_grant(desc: &'static str) -> TokenError {
    TokenError(StatusCode::BAD_REQUEST, "invalid_grant", desc)
}

pub async fn token(
    AxState(s): AxState<State>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let auth = headers.get(header::AUTHORIZATION).and_then(|h| h.to_str().ok());
    let mut res = match foreign_code_owner(&s, &form) {
        Some(owner) => {
            let req = Forwarded {
                auth: auth.map(str::to_string),
                form,
            };
            match forward_token(&s, &owner, &req).await {
                Some((status, body)) => (status, Json(body)).into_response(),
                None => invalid_grant("code issued by another replica").into_response(),
            }
        }
        None => match grant(&s, auth, &form) {
            Ok(body) => Json(body).into_response(),
            Err(e) => e.into_response(),
        },
    };
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn grant(s: &State, auth: Option<&str>, form: &HashMap<String, String>) -> Result<Value, TokenError> {
    let client = authenticate_client(s, auth, form)?;
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => code_grant(s, client, form),
        Some("refresh_token") => refresh_grant(s, client, form),
        _ => Err(TokenError(StatusCode::BAD_REQUEST, "unsupported_grant_type", "")),
    }
}

/// The other replica that issued this code, if it should handle the request instead.
fn foreign_code_owner(s: &State, form: &HashMap<String, String>) -> Option<Owner> {
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return None;
    }
    let data: CodeData = s.sealer.open("code", form.get("code")?)?;
    data.o.filter(|o| o.boot != s.boot)
}

/// Has the issuing replica handle the request. `None` unless a real replica answered.
async fn forward_token(s: &State, owner: &Owner, req: &Forwarded) -> Option<(StatusCode, Value)> {
    let sealed = s.sealer.seal(FORWARDED, req, NO_EXPIRY);
    let reply = match post_forwarded(s, owner, sealed.clone()).await {
        Ok(reply) => reply,
        Err(err) => {
            tracing::warn!(peer = %owner.url, error = %err, "forwarding code to its replica failed");
            return None;
        }
    };
    let Some(reply) = s.sealer.open::<ForwardedReply>(&reply_purpose(&sealed), &reply) else {
        tracing::warn!(peer = %owner.url, "no valid reply to a forwarded code: not a replica, or an older version");
        return None;
    };
    Some((StatusCode::from_u16(reply.status).ok()?, reply.body))
}

async fn post_forwarded(s: &State, owner: &Owner, sealed: String) -> anyhow::Result<String> {
    let url = format!("{}/token/forwarded", owner.url.trim_end_matches('/'));
    let mut res = s.peer_http.post(url).body(sealed).send().await?;
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        anyhow::ensure!(body.len() + chunk.len() <= MAX_REPLY, "reply too large");
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body)?)
}

/// The receiving end of [`forward_token`]. Answers itself, never forwards again.
pub async fn forwarded_token(AxState(s): AxState<State>, sealed: String) -> Response {
    let Some(req) = s.sealer.open::<Forwarded>(FORWARDED, &sealed) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (status, body) = match grant(&s, req.auth.as_deref(), &req.form) {
        Ok(body) => (StatusCode::OK, body),
        Err(e) => (e.0, e.body()),
    };
    let reply = ForwardedReply {
        status: status.as_u16(),
        body,
    };
    s.sealer
        .seal(&reply_purpose(&sealed), &reply, NO_EXPIRY)
        .into_response()
}

fn authenticate_client<'a>(
    s: &'a State,
    auth: Option<&str>,
    form: &HashMap<String, String>,
) -> Result<&'a ClientConfig, TokenError> {
    let bad = TokenError(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    );
    let (id, secret) = match auth {
        Some(auth) => {
            let b64 = auth.strip_prefix("Basic ").ok_or(TokenError(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "unsupported Authorization scheme",
            ))?;
            let decoded = STANDARD.decode(b64.trim()).ok().and_then(|d| String::from_utf8(d).ok());
            let (id, secret) = decoded.as_deref().and_then(|d| d.split_once(':')).ok_or(bad)?;
            // RFC 6749 §2.3.1: both parts are form-urlencoded.
            (form_decode(id), Some(form_decode(secret)))
        }
        None => (
            form.get("client_id")
                .cloned()
                .ok_or(TokenError(StatusCode::UNAUTHORIZED, "invalid_client", ""))?,
            form.get("client_secret").cloned(),
        ),
    };
    let bad = TokenError(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    );
    let client = s.client(&id).ok_or(bad)?;
    let ok = match (s.client_secrets.get(&client.id), secret) {
        (Some(expected), Some(given)) => ct_eq(expected, &given),
        (None, None) => true,
        _ => false,
    };
    if ok {
        Ok(client)
    } else {
        tracing::warn!(client = %client.id, "client authentication failed");
        Err(TokenError(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client authentication failed",
        ))
    }
}

fn form_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn code_grant(s: &State, client: &ClientConfig, form: &HashMap<String, String>) -> Result<Value, TokenError> {
    let code = form.get("code").ok_or(invalid_grant("missing code"))?;
    let data: CodeData = s
        .sealer
        .open("code", code)
        .ok_or(invalid_grant("invalid or expired code"))?;
    if data.iat < s.started_at {
        return Err(invalid_grant("code issued before restart"));
    }
    if data.o.as_ref().is_some_and(|o| o.boot != s.boot) {
        // Its replica is gone, or forwarding failed: we can't vouch it's unused.
        return Err(invalid_grant("code issued by another replica"));
    }
    if data.c != client.id {
        return Err(invalid_grant("code was issued to another client"));
    }
    if form.get("redirect_uri") != Some(&data.r) {
        return Err(invalid_grant("redirect_uri mismatch"));
    }
    match (&data.cc, form.get("code_verifier")) {
        (Some(cc), Some(v)) if (43..=128).contains(&v.len()) && ct_eq(&pkce_s256(v), cc) => {}
        (None, None) => {}
        _ => return Err(invalid_grant("PKCE verification failed")),
    }
    if !s.consume_code(&data.j, data.iat + s.config.tokens.code_ttl.as_secs()) {
        tracing::warn!(client = %client.id, user = %data.u, "authorization code replayed");
        return Err(invalid_grant("code already used"));
    }
    let user = allowed_user(s, client, &data.u)?;
    Ok(issue(s, client, user, &data.s, data.n.as_deref(), data.at))
}

fn refresh_grant(s: &State, client: &ClientConfig, form: &HashMap<String, String>) -> Result<Value, TokenError> {
    if !s.is_confidential(client) {
        return Err(TokenError(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "public clients get no refresh tokens",
        ));
    }
    let token = form
        .get("refresh_token")
        .ok_or(invalid_grant("missing refresh_token"))?;
    let data: RefreshData = s
        .sealer
        .open("refresh", token)
        .ok_or(invalid_grant("invalid or expired refresh token"))?;
    if data.c != client.id {
        return Err(invalid_grant("refresh token was issued to another client"));
    }
    let user = allowed_user(s, client, &data.u)?;
    Ok(issue(s, client, user, &data.s, None, data.at))
}

/// Re-checked on every grant, so removing someone from the config takes effect at their next refresh.
fn allowed_user<'a>(s: &'a State, client: &ClientConfig, id: &str) -> Result<&'a UserConfig, TokenError> {
    let user = s.user(id).ok_or(invalid_grant("user no longer exists"))?;
    match &client.allowed_groups {
        Some(allowed) if !in_groups(user, allowed) => Err(invalid_grant("user no longer has access")),
        _ => Ok(user),
    }
}

fn user_claims(user: &UserConfig) -> Value {
    json!({
        "sub": user.id,
        "preferred_username": user.id,
        "name": user.name.as_deref().unwrap_or(&user.id),
        "email": user.email,
        // The address comes from our config, not from the user, so it is verified by us.
        "email_verified": true,
        "groups": user.groups,
    })
}

fn issue(
    s: &State,
    client: &ClientConfig,
    user: &UserConfig,
    scope: &str,
    nonce: Option<&str>,
    auth_time: u64,
) -> Value {
    let iat = now();
    let ttl = s.config.tokens.access_ttl.as_secs();
    let exp = iat + ttl;

    let mut id = user_claims(user);
    let extra =
        json!({"iss": s.issuer, "aud": client.id, "azp": client.id, "iat": iat, "exp": exp, "auth_time": auth_time});
    merge(&mut id, extra);
    if let Some(nonce) = nonce {
        id["nonce"] = json!(nonce);
    }
    let access = json!({
        "iss": s.issuer, "sub": user.id, "aud": client.id, "client_id": client.id,
        "iat": iat, "exp": exp, "scope": scope, "jti": random_token(),
    });

    let mut body = json!({
        "token_type": "Bearer",
        "access_token": s.signer.sign("at+jwt", &access),
        "id_token": s.signer.sign("JWT", &id),
        "expires_in": ttl,
        "scope": scope,
    });
    if s.is_confidential(client) {
        // Absolute lifetime from sign-in: refreshing never extends the chain.
        let refresh_exp = auth_time + s.config.tokens.refresh_ttl.as_secs();
        let data = RefreshData {
            c: client.id.clone(),
            u: user.id.clone(),
            s: scope.into(),
            at: auth_time,
        };
        body["refresh_token"] = json!(s.sealer.seal("refresh", &data, refresh_exp));
    }
    body
}

fn merge(into: &mut Value, from: Value) {
    if let (Some(a), Value::Object(b)) = (into.as_object_mut(), from) {
        a.extend(b);
    }
}

pub async fn userinfo(AxState(s): AxState<State>, headers: HeaderMap) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));
    let claims = token
        .and_then(|t| s.signer.verify(t.trim(), "at+jwt"))
        .filter(|c| c["iss"] == s.issuer.as_str());
    let user = claims
        .as_ref()
        .and_then(|c| c["sub"].as_str())
        .and_then(|sub| s.user(sub));
    match user {
        Some(user) => Json(user_claims(user)).into_response(),
        None => {
            let mut res = StatusCode::UNAUTHORIZED.into_response();
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer error=\"invalid_token\""),
            );
            res
        }
    }
}
