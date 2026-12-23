# 🦀 crabbyauth

A stateless OpenID Connect provider: people sign in with Google (or any OIDC
provider), and a config file says who gets in and which groups they're in.

- **Stateless:** no database, no volumes, no Redis.
- **Highly available:** run several replicas; any of them serves any request.
- **Zero-downtime deployments:** rolling updates keep sessions and sign-ins in progress.
- **No local users:** no passwords, no sign-up, no reset flows.
- **One list for every app:** OIDC apps (Grafana, Gitea, Argo CD, kubectl) get a
  `groups` claim; everything else sits behind Traefik `forwardAuth`.
- **Services page:** each user sees the apps they can open.

![The services page after signing in](assets/screenshot.png)

## Run it

```sh
crabbyauth keygen > signing.pem
crabbyauth secret > secret
crabbyauth serve config.yaml
```

All options are in [deploy/example/config.yaml](deploy/example/config.yaml); [deploy/](deploy/)
has a Kustomize base. For `forwardAuth`, don't let Traefik trust client-sent
`X-Forwarded-*` headers. Behind another proxy, send `X-Forwarded-Host`, `-Proto`,
`-Uri` and `-Method`; without `-Method`, icons of gated services don't load.

Try it locally with `cargo run --example demo` (fake Google, two fake apps) on
http://localhost:4400/. The Playwright test in [e2e/](e2e/) signs in through it.

## Why build another one?

We wanted four things together: sign-in only through outside providers, groups
from a config file, no state to run, and high availability with zero-downtime
deployments. Nothing we found (December 2026) does all four:

- **Authelia, Kanidm, Pocket ID:** no sign-in through Google.
- **Authentik, Keycloak, Zitadel:** need Postgres; heavy.
- **Rauthy:** needs a database or a volume.
- **Dex:** groups from config only for local users.
- **Tinyauth:** closest, but groups only come from the upstream provider, and its OIDC provider needs persistence.
- **Ory Hydra, caddy-security, tsidp:** in-memory only for development, OIDC only for local users, or needs Tailscale.
- **oauth2-proxy, Vouch, Pomerium:** protect apps, but aren't login providers for them.

## Trade-offs

- Removing a user takes effect at their next token refresh (10 minutes by default).
- Refresh tokens only for confidential clients; CLIs sign in again.
- Sign-ins are logged to stdout, not stored.
- If a replica crashes, sign-ins it had in progress must be retried; sessions survive.
- Hosts behind `forwardAuth` share one cookie (`cookie_domain`). It can't be used at
  crabbyauth itself (no tokens, no services page), but every host under that domain,
  gated or not, receives it and can set it: it could replay a user's cookie at the
  gated hosts, or plant its own. Trust every host under `cookie_domain`, or give
  crabbyauth and the gated apps a parent domain of their own.
- Browsers treat sibling subdomains as the same site, so `SameSite` doesn't stop one
  from sending requests to a gated app. Apps need their own CSRF protection.

## Status

Proof of concept, not yet security-reviewed.
