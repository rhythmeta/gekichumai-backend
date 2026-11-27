# Rhythmeta backend

Shared Rhythmeta accounts, game-scoped community aliases, manual cloud backups for maimaid and chunithmd, and the OAuth developer platform. Runs on Cloudflare Workers, D1 and the dedicated public R2 bucket `gekichumai-backups`.

- `/auth/v1`: OPAQUE/legacy bcrypt login, email verification/reset, MFA/passkeys, refresh tokens and PKCE app handoff.
- `/auth/v1/oauth/*`: developer application registry (0-5 redirect URIs; an empty list means device-code authorization only), administrator review queue with re-review of any status and an append-only `oauth_app_reviews` audit trail (new pending submissions also email every active, verified administrator when `RESEND_API_KEY` is configured; delivery failures never affect the API), (`GET /auth/v1/oauth/reviews/history` supports `status`/`limit`/`offset` and returns `reviews` per application), user authorization management (scopes and per-profile data restrictions) and latest-backup profile summaries.
- `/.well-known/openid-configuration` and `/oauth/v1/.well-known/openid-configuration`: OpenID Connect Discovery 1.0 provider configuration (also mounted at the issuer), plus `/oauth/v1/jwks.json` publishing the RSA public key used to verify **RS256** id_tokens.
- `/oauth/v1`: OAuth 2.0 + OpenID Connect runtime — `authorize` (GET info / POST consent), `token` (authorization code with PKCE S256, rotating refresh tokens, and the RFC 8628 `urn:ietf:params:oauth:grant-type:device_code` grant), `device_authorization`/`device/verify`/`device/authorize` for callback-less CLI and bot apps, `userinfo`, and scope-gated `backup/{game}/latest` reads and merged writes. Device codes are shown as `XXXX-XXXX` user codes, polled with `authorization_pending`/`slow_down` backoff, and expire after `OAUTH_DEVICE_CODE_TTL_SECONDS`. Business-friendly views of the latest backup are available without touching protobuf: `backup/{game}/latest/summary`, `.../profiles/{profileId}`, `.../scores` (paginated, sortable), `.../play-records` (newest first) and `.../collections`; they share the `oauth.backup.read` limit of 300 requests per authorization per hour. Responses expose only whitelisted player data: backup `settings` and third-party identifiers (落雪 LXNS, 水鱼, SGWCMAID, SDGA links/credentials/IDs) are never returned or writable.
- `/{maimaid,chunithmd}/v1/community`: aliases, voting and moderation.
- `/{maimaid,chunithmd}/v1/backups`: signed uploads, checksum-verified commit, latest three snapshots and deletion. Account-only helpers expose the latest snapshot's profiles (`GET .../latest/profiles`, including the owner's `avatarUrl` fallback) and an `avatarDataUrl` for a chosen profile (`GET .../latest/profiles/{profileId}/avatar`, 60 reads/hour/user). The OAuth API never returns `avatarUrl` or other third-party service fields.
- `/health`, `/docs`, `/openapi.json`, `/openapi.zh-Hans.json`: service health and bilingual API documentation. The OpenAPI 3.1 documents are generated from the Hono route table, the TypeScript return types of each handler and the Zod schemas passed to `standardValidator`, so success responses, request bodies, query parameters, bearer security requirements and error envelopes stay aligned with the code. `/docs` offers an English / 中文 switch (`?lang=en`, `?lang=zh-Hans`, Chinese by default); prose lives in `src/openapi-docs/<tag>.<locale>.md` and `components.<locale>.json`. Regenerate both documents with `pnpm openapi:build`.
- Legacy `/v1/*` returns HTTP 410. Profiles, scores, imports, collections and multiplayer no longer live in the backend.

## Development

```sh
pnpm install --frozen-lockfile
cp .dev.vars.example .dev.vars
pnpm db:migrate
pnpm dev
pnpm test
pnpm build
```

Generate a development OPAQUE setup with `@serenity-kit/opaque`; never regenerate the production setup. `.dev.vars.example` contains a development-only RSA signing key for `OAUTH_ID_TOKEN_PRIVATE_JWK`; create a fresh one any time with `node scripts/generate-oidc-signing-key.mjs`. `prepare:worker` extracts the package's WASM to a static Worker module because Workers cannot compile arbitrary WASM at runtime.

## Deploy

The `gekichumai-backend` Worker requires a D1 `DB` binding and an R2 `BACKUP_BUCKET` binding. Public settings and binding IDs are in `wrangler.jsonc`. Set `S3_BUCKET=gekichumai-backups` and `S3_PUBLIC_BASE_URL=https://backups.rhythmeta.org`; the S3 credentials must grant Object Read & Write to this bucket. Set the secrets listed in `.dev.vars.example` with `wrangler secret bulk`. `OAUTH_ID_TOKEN_PRIVATE_JWK` must be a production RSA-2048 private JWK; generate it once with `pnpm --silent generate:oidc-key > /tmp/oidc-jwk.json && wrangler secret put OAUTH_ID_TOKEN_PRIVATE_JWK < /tmp/oidc-jwk.json`, then delete the temporary file. The `kid` in `/oauth/v1/jwks.json` is the RFC 7638 thumbprint of that key, so replacing the secret rotates the published public key. Keep the existing OPAQUE setup and `WEBAUTHN_RP_ID=rhythmeta.org`. The dashboard origin is `https://dash.rhythmeta.org`.

The repository workflow validates every pull request. Production deployment is manually dispatched and requires `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` repository or organization secrets. R2 S3 credentials remain Worker secrets; a narrowly scoped token needs Workers deployment, D1 and R2 access.

The API zone route `api.rhythmeta.org/*` is already provisioned and is managed separately from application deployment. `wrangler.jsonc` intentionally omits production routes so the organization deployment token does not need Zone Routes permission. Keep the existing DNS record proxied. To reprovision the route, use an authorized Cloudflare account and `wrangler deploy --env="" --route "api.rhythmeta.org/*" --x-route-zones --zone-id 3842c59d03b6d2d937b84f679b3bdb8b`.

The minute cron settles closed alias votes and removes deleted/expired snapshots. Upload staging objects use `backup-uploads/`; configure a one-day R2 lifecycle expiry on that prefix, including objects re-uploaded through a still-valid five-minute upload URL. Final objects use `backups/{game}/{random UUID}.pb.gz`. Never cache either prefix at the public domain. All object responses carry `Cache-Control: no-store`.

Public download URLs are bearer links, as selected for this project. They must not appear in invocation logs, analytics or referrers. Authenticated routes control listing, upload, commit and deletion. A staging object and its committed object have different keys, so a reusable upload URL cannot overwrite a committed snapshot.

## PostgreSQL migration

```sh
python3 scripts/import-postgres-backup.py /private/maimaid.dump \
  --env-file /private/.env.docker --output .migration/run-001
```

The script fully reads the archive, selects only accounts/authentication credentials and community data, normalizes PostgreSQL representations, and rehearses all inserts in SQLite with integrity/foreign-key checks. The output contains credentials and is private/ignored. Never commit or upload it as a CI artifact.

Apply `migrations/0001_rhythmeta.sql`, `migrations/0002_oauth_apps.sql` and `migrations/0003_oauth_device_codes.sql` to an empty D1 database, then import the generated `data.sql`. Compare `report.json` counts before assigning production routes. Old sessions are intentionally invalidated. Keep the PostgreSQL archive and the old service available for rollback until the cutover is accepted.

## Snapshot contract

`protocol/backup.proto` is the portable wire contract. Clients gzip the protobuf, authenticate requests for signed upload URLs, and supply SHA-256 plus compressed/uncompressed sizes. Limits are 64 MiB compressed and 512 MiB uncompressed. Clients validate format/game/references, retain a durable local rollback, and replace personal data as one user operation. Static catalog assets and credentials are excluded.

`src/lib/backup-codec.ts` is a dependency-free proto3/gzip codec used by the OAuth runtime: reads are capped at 16 MiB after decompression and writes re-encode the merged snapshot into a new ready backup (`OAuth: <app name>`), keeping the newest three per user and game. Snapshots written this way always include baseline-only data (for example binary avatars and scores of profiles outside the authorization's restrictions) because the merge starts from the latest stored snapshot.

Unknown protobuf fields are preserved verbatim (field number, wire type and raw bytes) and re-emitted in field order, so client-only data such as maimaid's `sgwcmaid_binding` (Profile field 18) survives a decode → merge → encode cycle even though the backend never exposes it. `src/lib/backup-projection.ts` is the single place that builds the public snapshot: profile fields are restricted to `id`, `name`, `server`, `active`, `createdAt`, `playerRating`, `plate`, `b35Count`, `b15Count`, `b35RecLimit`, `b15RecLimit`, `title`, and `settings` is always `[]`. Write requests containing `settings` fail with 400 `settings_not_writable`; profile private fields are ignored and come from the baseline.
