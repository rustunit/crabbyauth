//! Sign-in through outside OpenID Connect providers (Google, Gitea, Entra, ...).

use std::{
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use anyhow::Context;
use openidconnect::{
    AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, JsonWebKeySet, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, Scope, SignatureVerificationError, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata, CoreUserInfoClaims},
};
use url::Url;

use crate::config::UpstreamConfig;

pub type HttpClient = openidconnect::reqwest::Client;

type Client =
    CoreClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointMaybeSet, EndpointMaybeSet>;

pub struct Upstream {
    pub id: String,
    pub name: String,
    /// Rebuilt when the provider rotates its signing keys.
    client: RwLock<Client>,
    meta: CoreProviderMetadata,
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect: RedirectUrl,
    /// Held across a refetch so concurrent logins share one fetch.
    jwks: tokio::sync::Mutex<JwksState>,
    scopes: Vec<String>,
    algs: Vec<CoreJwsSigningAlgorithm>,
}

struct JwksState {
    /// Last refetch attempt, successful or not.
    attempt: Option<Instant>,
}

/// Background refetch interval, so keys the provider withdrew stop being trusted.
const JWKS_REFRESH_EVERY: Duration = Duration::from_secs(3600);
/// Minimum gap between refetches triggered by an unknown key.
const JWKS_MIN_GAP: Duration = Duration::from_secs(5);

pub struct LoginStart {
    pub url: Url,
    pub csrf: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

pub struct UpstreamIdentity {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    /// Avatar URL, if the provider sends one (Google does).
    pub picture: Option<String>,
}

pub fn http_client() -> HttpClient {
    openidconnect::reqwest::ClientBuilder::new()
        // Following redirects here would open SSRF holes (openidconnect docs).
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client")
}

/// Replica to replica: no redirects, short timeout.
pub fn peer_client() -> HttpClient {
    openidconnect::reqwest::ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("peer http client")
}

impl Upstream {
    pub async fn discover(cfg: &UpstreamConfig, redirect: &Url, http: &HttpClient) -> anyhow::Result<Arc<Self>> {
        let meta = CoreProviderMetadata::discover_async(IssuerUrl::new(cfg.issuer.clone())?, http)
            .await
            .with_context(|| format!("discovering upstream {}", cfg.id))?;
        // Accept whatever asymmetric algorithms the provider advertises; never `none` or HMAC.
        let algs = meta
            .id_token_signing_alg_values_supported()
            .iter()
            .filter(|a| {
                !matches!(
                    a,
                    CoreJwsSigningAlgorithm::None
                        | CoreJwsSigningAlgorithm::HmacSha256
                        | CoreJwsSigningAlgorithm::HmacSha384
                        | CoreJwsSigningAlgorithm::HmacSha512
                )
            })
            .cloned()
            .collect();
        let client_id = ClientId::new(cfg.client_id.clone());
        let client_secret = ClientSecret::new(cfg.client_secret.resolve()?);
        let redirect = RedirectUrl::from_url(redirect.clone());
        let client = build_client(&meta, &client_id, &client_secret, &redirect);
        let upstream = Arc::new(Self {
            id: cfg.id.clone(),
            name: cfg.name.clone().unwrap_or_else(|| cfg.id.clone()),
            client: RwLock::new(client),
            meta,
            client_id,
            client_secret,
            redirect,
            jwks: tokio::sync::Mutex::new(JwksState { attempt: None }),
            scopes: cfg.scopes.clone(),
            algs,
        });
        tokio::spawn(refresh_loop(Arc::downgrade(&upstream), http.clone()));
        Ok(upstream)
    }

    fn client(&self) -> Client {
        self.client.read().expect("client lock").clone()
    }

    /// Refetches the JWKS; with `throttle`, not within JWKS_MIN_GAP of the last attempt
    /// (which covers logins that waited for a concurrent fetch).
    async fn refresh_jwks(&self, http: &HttpClient, throttle: bool) {
        let mut state = self.jwks.lock().await;
        if throttle && state.attempt.is_some_and(|at| at.elapsed() < JWKS_MIN_GAP) {
            return;
        }
        match JsonWebKeySet::fetch_async(self.meta.jwks_uri(), http).await {
            // A glitch serving `{"keys":[]}` must not replace working keys.
            Ok(jwks) if jwks.keys().is_empty() => {
                tracing::warn!(upstream = %self.id, "upstream served an empty key set; keeping the old one")
            }
            Ok(jwks) => {
                let meta = self.meta.clone().set_jwks(jwks);
                *self.client.write().expect("client lock") =
                    build_client(&meta, &self.client_id, &self.client_secret, &self.redirect);
                tracing::info!(upstream = %self.id, "refreshed upstream signing keys");
            }
            Err(err) => tracing::warn!(upstream = %self.id, error = %err, "refreshing upstream signing keys failed"),
        }
        state.attempt = Some(Instant::now());
    }

    pub fn start(&self) -> LoginStart {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let client = self.client();
        let mut req = client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        );
        for scope in self.scopes.iter().filter(|s| *s != "openid") {
            req = req.add_scope(Scope::new(scope.clone()));
        }
        let (url, csrf, nonce) = req.set_pkce_challenge(challenge).url();
        LoginStart {
            url,
            csrf: csrf.into_secret(),
            nonce: nonce.secret().clone(),
            pkce_verifier: verifier.into_secret(),
        }
    }

    pub async fn finish(
        &self,
        code: String,
        pkce_verifier: String,
        nonce: &str,
        http: &HttpClient,
    ) -> anyhow::Result<UpstreamIdentity> {
        let token = self
            .client()
            .exchange_code(AuthorizationCode::new(code))?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier))
            .request_async(http)
            .await
            .context("code exchange")?;
        let id_token = token.id_token().context("upstream sent no id_token")?;
        let nonce = Nonce::new(nonce.to_string());
        let verify = |client: &Client| {
            let verifier = client.id_token_verifier().set_allowed_algs(self.algs.clone());
            id_token.claims(&verifier, &nonce).cloned()
        };
        let mut claims = verify(&self.client());
        // CryptoError / AmbiguousKeyId: a provider without `kid` rotated its key.
        if let Err(ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::NoMatchingKey
            | SignatureVerificationError::CryptoError(_)
            | SignatureVerificationError::AmbiguousKeyId(_),
        )) = claims
        {
            self.refresh_jwks(http, true).await;
            claims = verify(&self.client());
        }
        let claims = claims.context("verifying upstream id_token")?;
        let mut picture = https_picture(claims.picture().and_then(|p| p.get(None)).map(|p| p.as_str()));
        // Google often leaves profile claims out of the ID token; userinfo has them.
        if picture.is_none() {
            picture = self
                .userinfo_picture(token.access_token().clone(), claims.subject().clone(), http)
                .await;
        }
        Ok(UpstreamIdentity {
            sub: claims.subject().to_string(),
            email: claims.email().map(|e| e.to_string()),
            email_verified: claims.email_verified() == Some(true),
            picture,
        })
    }

    /// Best effort: a failure here must not block sign-in.
    async fn userinfo_picture(
        &self,
        token: openidconnect::AccessToken,
        sub: openidconnect::SubjectIdentifier,
        http: &HttpClient,
    ) -> Option<String> {
        let client = self.client();
        let req = client.user_info(token, Some(sub)).ok()?;
        let info: CoreUserInfoClaims = match req.request_async(http).await {
            Ok(info) => info,
            Err(err) => {
                tracing::warn!(upstream = %self.id, error = %err, "userinfo request failed");
                return None;
            }
        };
        https_picture(info.picture().and_then(|p| p.get(None)).map(|p| p.as_str()))
    }
}

/// Ends once the upstream is dropped.
async fn refresh_loop(upstream: std::sync::Weak<Upstream>, http: HttpClient) {
    let mut tick = tokio::time::interval(JWKS_REFRESH_EVERY);
    tick.tick().await; // the first tick is immediate; discovery just fetched the keys
    loop {
        tick.tick().await;
        let Some(upstream) = upstream.upgrade() else { return };
        upstream.refresh_jwks(&http, false).await;
    }
}

fn build_client(meta: &CoreProviderMetadata, id: &ClientId, secret: &ClientSecret, redirect: &RedirectUrl) -> Client {
    CoreClient::from_provider_metadata(meta.clone(), id.clone(), Some(secret.clone()))
        .set_redirect_uri(redirect.clone())
}

fn https_picture(p: Option<&str>) -> Option<String> {
    p.filter(|p| p.starts_with("https://")).map(str::to_string)
}
