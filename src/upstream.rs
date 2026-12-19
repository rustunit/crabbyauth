//! Sign-in through outside OpenID Connect providers (Google, Gitea, Entra, ...).

use anyhow::Context;
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl,
    Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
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
    client: Client,
    scopes: Vec<String>,
    algs: Vec<CoreJwsSigningAlgorithm>,
}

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
        .build()
        .expect("http client")
}

/// Replica to replica: no redirects, short timeout.
pub fn peer_client() -> HttpClient {
    openidconnect::reqwest::ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("peer http client")
}

impl Upstream {
    pub async fn discover(cfg: &UpstreamConfig, redirect: &Url, http: &HttpClient) -> anyhow::Result<Self> {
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
        let client = CoreClient::from_provider_metadata(
            meta,
            ClientId::new(cfg.client_id.clone()),
            Some(ClientSecret::new(cfg.client_secret.resolve()?)),
        )
        .set_redirect_uri(RedirectUrl::from_url(redirect.clone()));
        Ok(Self {
            id: cfg.id.clone(),
            name: cfg.name.clone().unwrap_or_else(|| cfg.id.clone()),
            client,
            scopes: cfg.scopes.clone(),
            algs,
        })
    }

    pub fn start(&self) -> LoginStart {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut req = self.client.authorize_url(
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
            .client
            .exchange_code(AuthorizationCode::new(code))?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier))
            .request_async(http)
            .await
            .context("code exchange")?;
        let id_token = token.id_token().context("upstream sent no id_token")?;
        let verifier = self.client.id_token_verifier().set_allowed_algs(self.algs.clone());
        let claims = id_token
            .claims(&verifier, &Nonce::new(nonce.to_string()))
            .context("verifying upstream id_token")?;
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
        let req = self.client.user_info(token, Some(sub)).ok()?;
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

fn https_picture(p: Option<&str>) -> Option<String> {
    p.filter(|p| p.starts_with("https://")).map(str::to_string)
}
