use std::str::FromStr;

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use rand::RngCore;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::now;

/// ES256 keys: the first signs, all verify and are published.
pub struct Signer256 {
    keys: Vec<(String, SigningKey)>,
}

impl Signer256 {
    pub fn from_pems(pems: &[String]) -> anyhow::Result<Self> {
        ensure!(!pems.is_empty(), "no signing keys");
        let keys = pems
            .iter()
            .map(|pem| {
                let key = SigningKey::from_str(pem).map_err(|_| anyhow::anyhow!("not a PKCS#8 PEM P-256 key"))?;
                Ok((kid(key.verifying_key()), key))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self { keys })
    }

    pub fn sign(&self, typ: &str, claims: &Value) -> String {
        let (kid, key) = &self.keys[0];
        let header = json!({"alg": "ES256", "typ": typ, "kid": kid});
        let input = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
        let sig: Signature = key.sign(input.as_bytes());
        format!("{input}.{}", B64.encode(sig.to_bytes()))
    }

    /// Verifies signature and `exp`; returns the claims. Callers check `iss`/`aud`.
    pub fn verify(&self, jwt: &str, typ: &str) -> Option<Value> {
        let (input, sig) = jwt.rsplit_once('.')?;
        let (header, claims) = input.split_once('.')?;
        let header: Value = serde_json::from_slice(&B64.decode(header).ok()?).ok()?;
        if header["alg"] != "ES256" || header["typ"] != typ {
            return None;
        }
        let (_, key) = self.keys.iter().find(|(kid, _)| header["kid"] == kid.as_str())?;
        let sig = Signature::from_slice(&B64.decode(sig).ok()?).ok()?;
        key.verifying_key().verify(input.as_bytes(), &sig).ok()?;
        let claims: Value = serde_json::from_slice(&B64.decode(claims).ok()?).ok()?;
        (claims["exp"].as_u64()? > now()).then_some(claims)
    }

    pub fn jwks(&self) -> Value {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|(kid, key)| {
                let point = key.verifying_key().to_sec1_point(false);
                json!({
                    "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
                    "x": B64.encode(point.x().expect("uncompressed")),
                    "y": B64.encode(point.y().expect("uncompressed")),
                })
            })
            .collect();
        json!({ "keys": keys })
    }
}

fn kid(key: &VerifyingKey) -> String {
    B64.encode(&Sha256::digest(key.to_sec1_bytes())[..12])
}

/// Generates a PKCS#8 PEM P-256 key for `keys.signing_key_files`.
pub fn generate_signing_pem() -> String {
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    loop {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            return key.to_pkcs8_pem(LineEnding::LF).expect("encode").to_string();
        }
    }
}

pub fn generate_secret() -> String {
    STANDARD.encode(random_bytes::<32>())
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn random_token() -> String {
    B64.encode(random_bytes::<24>())
}

/// Authenticated encryption for everything we'd otherwise keep in a database.
/// The purpose is bound as AAD so a code can't be replayed as a refresh token or cookie.
pub struct Sealer {
    cipher: Aes256Gcm,
}

#[derive(Serialize, serde::Deserialize)]
struct Envelope<T> {
    exp: u64,
    #[serde(flatten)]
    data: T,
}

impl Sealer {
    pub fn from_base64(secret: &str) -> anyhow::Result<Self> {
        let key = STANDARD.decode(secret.trim()).context("secret key is not base64")?;
        ensure!(key.len() == 32, "secret key must be 32 bytes");
        Ok(Self {
            cipher: Aes256Gcm::new_from_slice(&key).expect("32 bytes"),
        })
    }

    pub fn seal<T: Serialize>(&self, purpose: &str, data: &T, exp: u64) -> String {
        let nonce = random_bytes::<12>();
        let msg = serde_json::to_vec(&Envelope { exp, data }).expect("serialize");
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &msg,
                    aad: purpose.as_bytes(),
                },
            )
            .expect("encrypt");
        B64.encode([nonce.as_slice(), &ct].concat())
    }

    pub fn open<T: DeserializeOwned>(&self, purpose: &str, sealed: &str) -> Option<T> {
        let raw = B64.decode(sealed).ok()?;
        if raw.len() < 12 {
            return None;
        }
        let (nonce, ct) = raw.split_at(12);
        let msg = self
            .cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: purpose.as_bytes(),
                },
            )
            .ok()?;
        let env: Envelope<T> = serde_json::from_slice(&msg).ok()?;
        (env.exp > now()).then_some(env.data)
    }
}

/// Constant-time string comparison (hashing first hides length differences).
pub fn ct_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    Sha256::digest(a).ct_eq(&Sha256::digest(b)).into()
}

pub fn pkce_s256(verifier: &str) -> String {
    B64.encode(Sha256::digest(verifier.as_bytes()))
}
