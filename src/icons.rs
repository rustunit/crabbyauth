//! Service icons for the services page, fetched server-side and served from our own origin,
//! so gated services work and the browser never talks to them directly.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use openidconnect::reqwest;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{AppState, now};

/// Header carrying a sealed [`FetchGrant`]; forward-auth lets exactly that URL through.
pub const GRANT_HEADER: &str = "x-crabbyauth-icon";
const GRANT_PURPOSE: &str = "icon-fetch";
const MAX_PAGE: usize = 512 * 1024;
const MAX_ICON: usize = 256 * 1024;
const HIT_TTL: Duration = Duration::from_secs(24 * 3600);
const MISS_TTL: Duration = Duration::from_secs(3600);

#[derive(Serialize, Deserialize)]
struct FetchGrant {
    url: String,
}

#[derive(Clone)]
pub struct Icon {
    content_type: &'static str,
    bytes: Vec<u8>,
}

#[derive(Default)]
pub struct IconCache {
    entries: Mutex<HashMap<String, (Instant, Option<Icon>)>>,
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        // Same-origin redirects only: Grafana's `/` goes to `/login`, but the grant
        // header must never follow a request elsewhere.
        .redirect(reqwest::redirect::Policy::custom(|a| {
            let same_origin = a.previous().first().map(|u| u.origin()) == Some(a.url().origin());
            if a.previous().len() > 3 || !same_origin {
                a.stop()
            } else {
                a.follow()
            }
        }))
        .timeout(Duration::from_secs(5))
        .user_agent("crabbyauth-icons")
        .build()
        .expect("icon http client")
}

impl AppState {
    /// The icon for a service, from cache or fetched now; `None` means use the fallback.
    pub(crate) async fn service_icon(&self, key: &str, page: &str, explicit: Option<&str>) -> Option<Icon> {
        if let Some((at, icon)) = self.icons.entries.lock().unwrap().get(key) {
            let ttl = if icon.is_some() { HIT_TTL } else { MISS_TTL };
            if at.elapsed() < ttl {
                return icon.clone();
            }
        }
        let icon = self.find_icon(page, explicit).await;
        if icon.is_none() {
            tracing::info!(service = key, "no usable icon found; using a letter");
        }
        self.icons
            .entries
            .lock()
            .unwrap()
            .insert(key.to_string(), (Instant::now(), icon.clone()));
        icon
    }

    async fn find_icon(&self, page: &str, explicit: Option<&str>) -> Option<Icon> {
        if let Some(url) = explicit.and_then(|u| Url::parse(u).ok()) {
            return self.fetch_icon(url).await;
        }
        let page = Url::parse(page).ok()?;
        let mut candidates = Vec::new();
        if let Some((base, html)) = self.fetch(page.clone(), MAX_PAGE).await.and_then(|(base, ct, body)| {
            ct.starts_with("text/html")
                .then(|| (base, String::from_utf8_lossy(&body).into_owned()))
        }) {
            // The page's HTML isn't ours: only follow links back to its own origin.
            candidates.extend(
                icon_links(&html, &base)
                    .into_iter()
                    .filter(|u| u.origin() == page.origin()),
            );
        }
        candidates.extend(page.join("/favicon.ico").ok());
        for url in candidates {
            if let Some(icon) = self.fetch_icon(url).await {
                return Some(icon);
            }
        }
        None
    }

    async fn fetch_icon(&self, url: Url) -> Option<Icon> {
        let (_, ct, bytes) = self.fetch(url, MAX_ICON).await?;
        let content_type = image_type(&ct, &bytes)?;
        Some(Icon { content_type, bytes })
    }

    /// GET with a size cap; returns the final URL, content type and body of a 200.
    async fn fetch(&self, url: Url, max: usize) -> Option<(Url, String, Vec<u8>)> {
        if !matches!(url.scheme(), "https" | "http") {
            return None;
        }
        let mut req = self.icon_http.get(url.clone());
        // Only for hosts we gate ourselves; anyone else never sees a grant.
        let gated = url
            .host_str()
            .is_some_and(|h| self.config.forward_auth.iter().any(|r| r.host.eq_ignore_ascii_case(h)));
        if gated {
            let grant = FetchGrant { url: url.to_string() };
            req = req.header(GRANT_HEADER, self.sealer.seal(GRANT_PURPOSE, &grant, now() + 30));
        }
        let mut res = req.send().await.ok()?;
        if !res.status().is_success() {
            return None;
        }
        let ct = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let base = res.url().clone();
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await.ok()? {
            if body.len() + chunk.len() > max {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        Some((base, ct, body))
    }

    /// Whether a forward-auth request is our own icon fetch: a GET of exactly this URL.
    pub(crate) fn is_icon_grant(&self, sealed: &str, method: Option<&str>, requested: &str) -> bool {
        // A leaked grant must not open anything but the read it was made for.
        if method != Some("GET") {
            return false;
        }
        let Some(grant) = self.sealer.open::<FetchGrant>(GRANT_PURPOSE, sealed) else {
            return false;
        };
        match (Url::parse(&grant.url), Url::parse(requested)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

/// `<link rel=...icon...>` hrefs, best first: SVG, then apple-touch-icon (180px), then the rest.
fn icon_links(html: &str, base: &Url) -> Vec<Url> {
    let lower = html.to_ascii_lowercase();
    let mut found: Vec<(u8, Url)> = Vec::new();
    let mut rest = lower.as_str();
    let mut offset = 0;
    while let Some(i) = rest.find("<link") {
        let start = offset + i;
        let Some(end) = lower[start..].find('>').map(|e| start + e) else {
            break;
        };
        // Attribute names from the lowercased copy, values from the original.
        let tag = &html[start..end];
        let rel = attr(tag, "rel").unwrap_or_default().to_ascii_lowercase();
        let rels: Vec<&str> = rel.split_whitespace().collect();
        if let Some(href) = attr(tag, "href").filter(|_| !rels.contains(&"mask-icon")) {
            let ty = attr(tag, "type").unwrap_or_default();
            let rank = if rels.contains(&"apple-touch-icon") {
                2
            } else if rels.contains(&"icon") {
                if ty.contains("svg") || href.ends_with(".svg") {
                    3
                } else {
                    1
                }
            } else {
                0
            };
            if let (true, Ok(url)) = (rank > 0, base.join(&href)) {
                found.push((rank, url));
            }
        }
        offset = end;
        rest = &lower[end..];
    }
    found.sort_by_key(|(rank, _)| std::cmp::Reverse(*rank));
    found.into_iter().map(|(_, u)| u).collect()
}

/// A quoted or bare attribute value from a single tag; enough for `<link>` tags.
fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(name) {
        let at = from + i;
        from = at + name.len();
        let before_ok = at > 0 && lower.as_bytes()[at - 1].is_ascii_whitespace();
        let rest = lower[from..].trim_start();
        if !before_ok || !rest.starts_with('=') {
            continue;
        }
        let value_at = tag.len() - rest.len() + 1;
        let value = tag[value_at..].trim_start();
        return Some(match value.chars().next()? {
            q @ ('"' | '\'') => value[1..].split(q).next()?.to_string(),
            _ => value.split(|c: char| c.is_whitespace() || c == '/').next()?.to_string(),
        });
    }
    None
}

/// The served type for an image, checked against its bytes; `None` for anything else.
fn image_type(ct: &str, b: &[u8]) -> Option<&'static str> {
    let svg = ct.starts_with("image/svg+xml")
        && std::str::from_utf8(&b[..b.len().min(1024)]).is_ok_and(|s| s.to_ascii_lowercase().contains("<svg"));
    match b {
        [0x89, b'P', b'N', b'G', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', ..] => Some("image/gif"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some("image/webp"),
        [0, 0, 1, 0, ..] => Some("image/x-icon"),
        _ if svg => Some("image/svg+xml"),
        _ => None,
    }
}

/// A coloured tile with the service's first letter.
pub fn letter_svg(name: &str) -> String {
    const COLORS: [&str; 6] = ["#e11d2a", "#2563eb", "#16a34a", "#9333ea", "#ea580c", "#0891b2"];
    let hash = name
        .bytes()
        .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    let letter: String = name
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_default();
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="{}"/><text x="32" y="43" text-anchor="middle" font-family="system-ui,sans-serif" font-size="30" font-weight="700" fill="#fff">{}</text></svg>"##,
        COLORS[hash as usize % COLORS.len()],
        crate::web::esc(&letter),
    )
}

pub fn respond(icon: Option<Icon>, name: &str) -> Response {
    let (ct, bytes) = match icon {
        Some(i) => (i.content_type, i.bytes),
        None => ("image/svg+xml", letter_svg(name).into_bytes()),
    };
    let mut res = bytes.into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=3600"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    // Another site's SVG on our origin: no scripts, no loads, even if opened directly.
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_icons_in_order() {
        let base = Url::parse("https://g.example/login").unwrap();
        let html = r#"<head><link rel="icon" type="image/png" href="public/fav32.png" />
<LINK REL="apple-touch-icon" href='/touch.png'><link rel="mask-icon" href="/mask.svg">
<link rel=stylesheet href=/x.css><link href="/i.svg" rel="icon"></head>"#;
        let got: Vec<String> = icon_links(html, &base).iter().map(|u| u.to_string()).collect();
        assert_eq!(
            got,
            [
                "https://g.example/i.svg",
                "https://g.example/touch.png",
                "https://g.example/public/fav32.png"
            ]
        );
    }

    #[test]
    fn only_real_images() {
        assert_eq!(image_type("image/png", b"\x89PNG\r\n"), Some("image/png"));
        assert_eq!(image_type("image/png", b"<html>"), None);
        assert_eq!(image_type("image/svg+xml", b"<?xml?><svg>"), Some("image/svg+xml"));
        assert_eq!(image_type("text/html", b"<svg>"), None);
    }

    #[test]
    fn letter_is_plain() {
        assert!(letter_svg("<b").contains(">B<") && !letter_svg("<b").contains("<b"));
        assert!(letter_svg("grafana").contains(">G<"));
    }
}
