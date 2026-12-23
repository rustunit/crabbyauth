use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use serde::Deserialize;
use url::Url;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Public base URL, e.g. `https://id.example.com`. No path.
    pub issuer: Url,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// This replica's own address as other replicas reach it, e.g. `http://10.42.0.7:8080`.
    /// With several replicas, `/token` passes codes to the replica that issued them.
    pub instance_url: Option<SecretRef>,
    #[serde(default)]
    pub session: SessionConfig,
    #[serde(default)]
    pub tokens: TokenConfig,
    pub keys: KeysConfig,
    pub upstreams: Vec<UpstreamConfig>,
    #[serde(default)]
    pub clients: Vec<ClientConfig>,
    pub users: Vec<UserConfig>,
    #[serde(default)]
    pub forward_auth: Vec<ForwardAuthRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SessionConfig {
    pub cookie_name: String,
    /// Parent domain (e.g. `example.com`) for the forward-auth cookie, so gated sibling
    /// hosts receive it. The issuer's own session cookie is always host-only.
    pub cookie_domain: Option<String>,
    #[serde(with = "humantime_serde")]
    pub ttl: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            cookie_name: "crabbyauth".into(),
            cookie_domain: None,
            ttl: Duration::from_secs(12 * 3600),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TokenConfig {
    #[serde(with = "humantime_serde")]
    pub code_ttl: Duration,
    #[serde(with = "humantime_serde")]
    pub access_ttl: Duration,
    /// Absolute lifetime of a refresh-token chain, counted from sign-in.
    #[serde(with = "humantime_serde")]
    pub refresh_ttl: Duration,
}

impl Default for TokenConfig {
    fn default() -> Self {
        Self {
            code_ttl: Duration::from_secs(60),
            access_ttl: Duration::from_secs(600),
            refresh_ttl: Duration::from_secs(7 * 24 * 3600),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysConfig {
    /// PKCS#8 PEM P-256 keys. The first signs; all are published in the JWKS.
    pub signing_key_files: Vec<PathBuf>,
    /// File holding 32 random bytes, base64. Encrypts cookies, codes and refresh tokens.
    pub secret_key_file: PathBuf,
}

/// A secret given inline, from an env var, or from a file.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum SecretRef {
    Env { env: String },
    File { file: PathBuf },
    Inline(String),
}

impl SecretRef {
    pub fn resolve(&self) -> anyhow::Result<String> {
        Ok(match self {
            SecretRef::Env { env } => std::env::var(env).with_context(|| format!("env var {env}"))?,
            SecretRef::File { file } => read_trimmed(file)?,
            SecretRef::Inline(s) => s.clone(),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub id: String,
    pub name: Option<String>,
    /// Exactly as the provider publishes it: `iss` is compared as a string.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: SecretRef,
    #[serde(default = "default_upstream_scopes")]
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub id: String,
    /// None makes it a public client (PKCE required, no refresh tokens).
    pub secret: Option<SecretRef>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// If set, only members of one of these groups may sign in to this client.
    pub allowed_groups: Option<Vec<String>>,
    /// Shown on the services page to users allowed in.
    pub portal: Option<PortalEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalEntry {
    pub name: String,
    pub url: Option<Url>,
    pub description: Option<String>,
    /// Image URL; by default the icon the service's page declares, then `/favicon.ico`.
    pub icon: Option<Url>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    /// Stable username; becomes the `sub` and `preferred_username` claims.
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub identities: Vec<IdentityConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    pub upstream: String,
    /// The upstream's `sub` claim: stable for the account's lifetime. Preferred.
    pub sub: Option<String>,
    /// A verified email, for adding people before their first sign-in. Weaker than
    /// `sub`: whoever controls the address later (e.g. a recreated Workspace user) gets in.
    pub email: Option<String>,
}

/// What an identity entry matches on.
#[derive(Debug, PartialEq, Eq, Hash)]
pub enum IdentityKey<'a> {
    Sub(&'a str),
    Email(String),
}

impl IdentityConfig {
    pub fn key(&self) -> IdentityKey<'_> {
        match (&self.sub, &self.email) {
            (Some(sub), _) => IdentityKey::Sub(sub),
            (None, Some(email)) => IdentityKey::Email(email.to_lowercase()),
            (None, None) => unreachable!("validated"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardAuthRule {
    pub host: String,
    pub allowed_groups: Vec<String>,
    /// Shown on the services page; the URL defaults to `https://<host>/`.
    pub portal: Option<PortalEntry>,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().unwrap()
}

fn default_upstream_scopes() -> Vec<String> {
    vec!["openid".into(), "email".into(), "profile".into()]
}

pub fn read_trimmed(path: &Path) -> anyhow::Result<String> {
    Ok(std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?
        .trim()
        .to_string())
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config: Config = serde_yaml_ng::from_str(&raw).context("parsing config")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            matches!(self.issuer.path(), "" | "/") && self.issuer.query().is_none(),
            "issuer must not have a path or query"
        );
        ensure!(
            self.issuer.scheme() == "https" || is_loopback(&self.issuer),
            "issuer must be https (http only on localhost)"
        );
        let name = &self.session.cookie_name;
        ensure!(
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
            "session.cookie_name may only contain letters, digits, `_` and `-`"
        );
        ensure!(
            !self.keys.signing_key_files.is_empty(),
            "keys.signing_key_files is empty"
        );
        ensure!(!self.upstreams.is_empty(), "no upstreams configured");

        unique(self.upstreams.iter().map(|u| &u.id), "upstream id")?;
        unique(self.clients.iter().map(|c| &c.id), "client id")?;
        unique(self.users.iter().map(|u| &u.id), "user id")?;
        unique(self.forward_auth.iter().map(|r| &r.host), "forward_auth host")?;

        let upstream_ids: HashSet<_> = self.upstreams.iter().map(|u| u.id.as_str()).collect();
        let mut identities = HashMap::new();
        for user in &self.users {
            for ident in &user.identities {
                ensure!(
                    upstream_ids.contains(ident.upstream.as_str()),
                    "user {}: unknown upstream {}",
                    user.id,
                    ident.upstream
                );
                ensure!(
                    ident.sub.is_some() != ident.email.is_some(),
                    "user {}: each identity needs exactly one of sub or email",
                    user.id
                );
                if let Some(other) = identities.insert((&ident.upstream, ident.key()), &user.id) {
                    bail!(
                        "identity {:?} on {} used by both {} and {}",
                        ident.key(),
                        ident.upstream,
                        other,
                        user.id
                    );
                }
            }
        }
        for client in &self.clients {
            ensure!(
                !client.redirect_uris.is_empty(),
                "client {}: no redirect_uris",
                client.id
            );
            if let Some(portal) = &client.portal {
                ensure!(portal.url.is_some(), "client {}: portal needs a url", client.id);
            }
            for uri in &client.redirect_uris {
                let parsed =
                    Url::parse(uri).with_context(|| format!("client {}: bad redirect_uri {uri}", client.id))?;
                ensure!(
                    parsed.fragment().is_none(),
                    "client {}: redirect_uri has a fragment",
                    client.id
                );
            }
        }
        Ok(())
    }
}

fn unique<'a>(items: impl Iterator<Item = &'a String>, what: &str) -> anyhow::Result<()> {
    let mut seen = HashSet::new();
    for item in items {
        ensure!(seen.insert(item), "duplicate {what}: {item}");
    }
    Ok(())
}

pub fn is_loopback(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}
