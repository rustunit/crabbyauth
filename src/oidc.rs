//! The OpenID Connect provider side: what Grafana, Gitea, kubectl etc. talk to.

use std::collections::HashMap;

use axum::{
    Form, Json,
    extract::{Query, RawQuery, State as AxState},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::CookieJar;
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

/// Marks a `/token` request one replica passed to another, so it's never passed on again.
const FORWARDED: &str = "x-crabbyauth-forwarded";

#[derive(Serialize, Deserialize)]
struct RefreshData {
    c: String,
    u: String,
    s: String,
    at: u64,
}

pub async fn authorize(
    AxState(s): AxState<State>,
    jar: CookieJar,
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

    let Some((user, auth_time)) = s.session(&jar) else {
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

impl IntoResponse for TokenError {
    fn into_response(self) -> Response {
        let mut res = (self.0, Json(json!({"error": self.1, "error_description": self.2}))).into_response();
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
    if let Some(owner) = foreign_code_owner(&s, &headers, &form) {
        return forward_token(&s, &owner, &headers, &form).await;
    }
    let result = match authenticate_client(&s, &headers, &form) {
        Err(e) => Err(e),
        Ok(client) => match form.get("grant_type").map(String::as_str) {
            Some("authorization_code") => code_grant(&s, client, &form),
            Some("refresh_token") => refresh_grant(&s, client, &form),
            _ => Err(TokenError(StatusCode::BAD_REQUEST, "unsupported_grant_type", "")),
        },
    };
    let mut res = match result {
        Ok(body) => Json(body).into_response(),
        Err(e) => e.into_response(),
    };
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// The other replica that issued this code, if it should handle the request instead.
fn foreign_code_owner(s: &State, headers: &HeaderMap, form: &HashMap<String, String>) -> Option<Owner> {
    if headers.contains_key(FORWARDED) || form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return None;
    }
    let data: CodeData = s.sealer.open("code", form.get("code")?)?;
    data.o.filter(|o| o.boot != s.boot)
}

/// Pass the request on unchanged; the issuer authenticates the client and answers.
async fn forward_token(s: &State, owner: &Owner, headers: &HeaderMap, form: &HashMap<String, String>) -> Response {
    let body: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form.iter())
        .finish();
    let mut req = s
        .peer_http
        .post(format!("{}/token", owner.url.trim_end_matches('/')))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(FORWARDED, "1")
        .body(body);
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        req = req.header(header::AUTHORIZATION, auth.clone());
    }
    let res = match req.send().await {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!(peer = %owner.url, error = %err, "forwarding code to its replica failed");
            return TokenError(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "code issued by another replica",
            )
            .into_response();
        }
    };
    let status = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = res.bytes().await.unwrap_or_default();
    let mut out = (status, body).into_response();
    let h = out.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    out
}

fn authenticate_client<'a>(
    s: &'a State,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> Result<&'a ClientConfig, TokenError> {
    let bad = TokenError(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    );
    let (id, secret) = match headers.get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()) {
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
