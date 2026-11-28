Rhythmeta is the OAuth 2.0 / OpenID Connect provider for accounts at
`https://dash.rhythmeta.org`. Applications are registered in the dashboard
(**Developer** tab) and become usable after an administrator approves them.

- **Issuer**: `https://api.rhythmeta.org/oauth/v1`
- **Authorization page** (browser): `https://dash.rhythmeta.org/oauth/authorize`
- **Device verification page**: `https://dash.rhythmeta.org/oauth/device`
- **Token endpoint**: `POST https://api.rhythmeta.org/oauth/v1/token`
- **UserInfo endpoint**: `GET https://api.rhythmeta.org/oauth/v1/userinfo`
- **Backup data**: `GET/PUT https://api.rhythmeta.org/oauth/v1/backup/{game}/latest...`

This section describes the complete integration flow. All request and response
schemas below are generated from the handlers and validators; use the operation
entries for the exact shapes.

#### OIDC Discovery

Two public, unauthenticated discovery documents expose the provider
configuration. They are identical and derived from `OAUTH_ISSUER` and
`APP_PUBLIC_URL`:

```sh
curl -s https://api.rhythmeta.org/.well-known/openid-configuration
curl -s https://api.rhythmeta.org/oauth/v1/.well-known/openid-configuration
```

The issuer is `https://api.rhythmeta.org/oauth/v1`, so
`https://api.rhythmeta.org/oauth/v1/.well-known/openid-configuration` is also
the OpenID Connect Discovery 1.0 canonical location. Use the `issuer`,
`authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`,
`device_authorization_endpoint`, `jwks_uri`, `scopes_supported`,
`grant_types_supported` and `code_challenge_methods_supported` values instead of
hard-coding them.

`jwks_uri` points to `GET https://api.rhythmeta.org/oauth/v1/jwks.json`, which
publishes the RSA public key (`kty`, `kid`, `use`, `alg`, `n`, `e`) used for
**RS256** id_token signatures. Fetch it with `createLocalJWKSet` / `jwtVerify`
(see step 3); applications never need `client_secret` to verify id_tokens.
`client_secret` is only used for client authentication at the token endpoint.
`claims_supported` includes `nonce` in addition to the standard ID-token claims.

CORS allows these endpoints from the origins of approved application redirect
URIs, so browser apps can bootstrap from discovery.

#### Scopes

| Scope | Grants | Group |
|---|---|---|
| `openid` | Authenticate the user and return a stable `sub` | Sign-in & identity |
| `profile` | Profile claims (`handle`, `username`, `email`, ...) | API access |
| `backup.read.maimaid` | Read player data from the latest maimaid backup | API access |
| `backup.read.chunithmd` | Read player data from the latest chunithmd backup | API access |
| `backup.write.maimaid` | Write player data on top of the latest maimaid backup (implies read) | API access |
| `backup.write.chunithmd` | Write player data on top of the latest chunithmd backup (implies read) | API access |

#### 1. Authorization Code flow with PKCE

PKCE with **S256 is mandatory**. Create a `code_verifier` (43-128 characters,
`[A-Za-z0-9-._~]`), its `code_challenge = BASE64URL(SHA256(verifier))`, and a
random `state`:

```js
const crypto = require("node:crypto");
const verifier = crypto.randomBytes(32).toString("base64url"); // 43 chars
const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
const state = crypto.randomBytes(16).toString("base64url");
```

Redirect the user agent to the authorization page:

```
https://dash.rhythmeta.org/oauth/authorize
  ?client_id=YOUR_CLIENT_ID
  &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback
  &response_type=code
  &scope=openid%20profile%20backup.read.maimaid
  &state=YOUR_STATE
  &nonce=OPTIONAL_NONCE
  &code_challenge=YOUR_CHALLENGE
  &code_challenge_method=S256
```

The user signs in to the dashboard, reviews the requested scopes and may restrict
the backup profiles the application can read.

- Approve: `302 {redirect_uri}?code=...&state=...`
- Deny: `302 {redirect_uri}?error=access_denied&state=...`

The authorization code is single-use and expires after **10 minutes**.
The `redirect_uri` must exactly match a registered callback URI.

`nonce` is optional (1-512 characters). When supplied it is echoed back as the
`nonce` claim of the `id_token` issued by the authorization-code exchange; the
refresh-token exchange never includes `nonce`.

#### 2. Exchange the code for tokens

Send `application/x-www-form-urlencoded` or JSON; client credentials may also use
HTTP Basic.

```bash
curl -X POST https://api.rhythmeta.org/oauth/v1/token \
  -d grant_type=authorization_code \
  -d code="$CODE" \
  -d redirect_uri="$REDIRECT_URI" \
  -d client_id="$CLIENT_ID" \
  -d client_secret="$CLIENT_SECRET" \
  -d code_verifier="$VERIFIER"
```

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "opaque",
  "scope": "openid profile backup.read.maimaid",
  "id_token": "eyJ..."
}
```

`id_token` is returned only when the granted scopes contain `openid`.

#### 3. Validate the ID token

`id_token` is signed with **RS256**. The matching public key is published at
`jwks_uri`; select it by the token header `kid` and verify `iss`, `aud`, `exp`
and `sub`:

```js
import { createLocalJWKSet, jwtVerify } from "jose";

const jwks = createLocalJWKSet(
  await (await fetch("https://api.rhythmeta.org/oauth/v1/jwks.json")).json(),
);
const { payload, protectedHeader } = await jwtVerify(idToken, jwks, {
  issuer: "https://api.rhythmeta.org/oauth/v1",
  audience: clientId,
  algorithms: ["RS256"],
});
// protectedHeader.kid matches the published JWKS entry
// payload.sub -> stable user id
// payload.nonce -> the request nonce (authorization-code / device exchanges only)
// handle, username, username_discriminator, email, email_verified
// (the last five only when the `profile` scope was granted)
```

The signing key rotates by replacing the provider key: a new `kid` appears at
`jwks_uri` and old id_tokens stay verifiable with a cached old key until they
expire. `client_secret` is never a signing key and must not be used for
verification.

Keep `client_secret` on the server. Browser-only applications must exchange tokens
through their backend.

#### 4. UserInfo

```bash
curl https://api.rhythmeta.org/oauth/v1/userinfo \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

```json
{
  "sub": "user-uuid",
  "handle": "Shiko#1234",
  "username": "Shiko",
  "username_discriminator": "1234",
  "usernameDiscriminator": "1234",
  "email": "user@example.com",
  "email_verified": true,
  "emailVerified": true
}
```

`username_discriminator` and `email_verified` use the OIDC claim names. The
camelCase fields are retained as compatibility aliases for existing clients.

Only `sub` is returned without the `profile` scope. The access token is a bearer
token; treat it as opaque unless you need its claims.

#### 5. Refresh tokens

Refresh tokens rotate on every use; persist the new one.

```bash
curl -X POST https://api.rhythmeta.org/oauth/v1/token \
  -d grant_type=refresh_token \
  -d refresh_token="$REFRESH_TOKEN" \
  -d client_id="$CLIENT_ID" \
  -d client_secret="$CLIENT_SECRET"
```

An optional `scope` may request a subset of the granted scopes. Reusing a rotated
token, or using one after the user revoked the authorization, returns
`invalid_grant`.

#### 6. Read the latest backup

Requires `backup.read.{game}`; the convenience endpoints return business-ready
JSON (the server decodes the protobuf snapshot, clients never handle protobuf):

```bash
curl -H "Authorization: Bearer $ACCESS_TOKEN" \
  https://api.rhythmeta.org/oauth/v1/backup/maimaid/latest/summary

curl -H "Authorization: Bearer $ACCESS_TOKEN" \
  "https://api.rhythmeta.org/oauth/v1/backup/maimaid/latest/scores?limit=50&sort=achievement&order=desc"
```

Profile restrictions set by the user are enforced on every read; `collections`
returns `403 scope_restricted` while restrictions are active. Backup `settings`
and third-party service links, credentials and identifiers are never returned.

#### 7. Applications without a callback (device flow)

Applications registered without redirect URIs use RFC 8628 device authorization:

```bash
curl -X POST https://api.rhythmeta.org/oauth/v1/device_authorization \
  -d client_id="$CLIENT_ID" -d client_secret="$CLIENT_SECRET" \
  -d nonce="$OPTIONAL_NONCE"
```

`nonce` is optional (1-512 characters) and is attached to the `id_token`
returned by the device-code exchange.

```json
{
  "device_code": "opaque",
  "user_code": "BCDF-GHJK",
  "verification_uri": "https://dash.rhythmeta.org/oauth/device",
  "verification_uri_complete": "https://dash.rhythmeta.org/oauth/device?user_code=BCDF-GHJK",
  "expires_in": 600,
  "interval": 5
}
```

Show `user_code` and the verification link; poll the token endpoint with
`grant_type=urn:ietf:params:oauth:grant-type:device_code` and `device_code` every
`interval` seconds. `authorization_pending` means keep polling, `slow_down`
increases the interval, `access_denied` and `expired_token` terminate the flow.

#### Errors

Runtime endpoints use the OAuth error envelope
`{"error": "...", "error_description": "..."}`: `invalid_request`,
`invalid_client`, `invalid_grant`, `invalid_scope`, `unsupported_grant_type`,
`authorization_pending`, `slow_down`, `access_denied`, `expired_token`.
Bearer failures return `invalid_token` (401) or `insufficient_scope` (403) with a
`WWW-Authenticate` header.

#### Limits and lifetimes

| Item | Value |
|---|---|
| Authorization code | 10 minutes, single use |
| Device code | 10 minutes, poll interval 5 seconds |
| Access token | 1 hour |
| Refresh token | 30 days, rotated on use |
| Token endpoint | 60 requests/minute per client |
| Device authorization | 20 requests/hour per client |
| Backup reads | 300 requests/hour per authorization |
| Backup writes | 30 requests/hour per authorization |

#### Security notes

- Registered callback URIs must be absolute, must not contain fragments or
  credentials, and may not use `javascript:`, `vbscript:`, `data:`, `blob:`,
  `file:` or `about:` schemes.
- Always verify `state`; always use PKCE; never expose `client_secret` to a
  browser or mobile binary.
- Revoking the authorization in **Account → OAuth apps**, or an administrator
  rejecting the application, invalidates access tokens immediately.

#### Rate-limited / rejected requests

`429` responses carry the standard account or OAuth error body; retry after the
window indicated by the endpoint description.

---
