# 🦀 crabbyauth

A crabby bouncer for your apps: a **stateless** OpenID Connect provider that lets
people in only through providers they already have (Google, any OIDC provider),
and gives them groups from a config file.

- **Stateless.** No database, no PVC, no Redis, no S3. State lives in your config,
  your Secrets, and signed or encrypted tokens.
- **No local users, ever.** No passwords, no sign-up, no reset flows. People sign in
  with an outside provider; you list who's allowed and which groups they're in.
- **One list for everything.** Apps that speak OIDC (Grafana, Gitea, Argo CD,
  kubectl, Pomerium) get a `groups` claim. Apps that don't sit behind Traefik
  `forwardAuth`.
- **A services page.** Signed-in users see the services their groups give them access to, with links
  and each service's own icon (fetched by crabbyauth, also through its own forward-auth).

Requests for local users, SCIM, or a database will be declined. That's the point.

![The services page after signing in](assets/screenshot.png)

## How it works

| Endpoint | Purpose |
| -- | -- |
| `/.well-known/openid-configuration`, `/jwks` | Discovery and ES256 keys |
| `/authorize`, `/token`, `/userinfo` | Authorization code flow with PKCE; refresh tokens for confidential clients |
| `/login`, `/callback`, `/logout` | Sign-in through an upstream provider; sign-out |
| `/forward-auth` | Traefik forwardAuth; answers `X-Auth-User`, `X-Auth-Email`, `X-Auth-Groups` |
| `/` | The signed-in user's services |

Users are matched on the upstream's `sub`. Someone not on the list sees their
`sub` on the denial page, so you can paste it into the config.

To add someone before their first sign-in, list a verified `email` instead. It's
weaker: whoever controls that address later gets in, for example a recreated user
in a Workspace domain you don't run. Their first sign-in logs the `sub`, so you can
pin the entry afterwards.

### What being stateless costs

- **Codes belong to their replica.** Used authorization codes are remembered in memory. With several replicas, each code names the replica that issued it, and the others pass `/token` requests for it there. Codes from a replica that restarted or went away are rejected; the user just signs in again.
- **No per-session revocation.** Removing a user takes effect at their next token refresh (access tokens last 10 minutes by default). Removing a key from `signing_key_files` invalidates every token it signed.
- **Refresh tokens only for confidential clients.** Public clients (kubectl, CLIs) sign in again instead, because a stateless server can't detect refresh-token reuse ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) §4.14).
- **No stored audit trail.** Sign-ins and denials are logged to stdout.

## Running it

```sh
crabbyauth keygen > signing.pem   # ES256 signing key
crabbyauth secret > secret        # 32-byte key for cookies, codes and refresh tokens
crabbyauth serve config.yaml
```

See [deploy/example/config.yaml](deploy/example/config.yaml) for every option, and
[deploy/](deploy/) for a Kustomize base and an example overlay with a Traefik
middleware.

Before using `forwardAuth`, make sure Traefik doesn't trust client-sent
`X-Forwarded-*` headers (no `forwardedHeaders.insecure`).

## Trying it out

`cargo run --example demo` starts crabbyauth with a fake Google and two fake services;
open http://localhost:4400/. `cd e2e && npm ci && npx playwright test` signs in through it
and refreshes the screenshot above.

## Status

Proof of concept. Not yet security-reviewed.
