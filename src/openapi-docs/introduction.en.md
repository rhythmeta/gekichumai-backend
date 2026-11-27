`rhythmeta-backend` serves the shared Rhythmeta accounts used by maimaid and chunithmd: account authentication, community aliases, cloud backups and the OAuth 2.0 / OpenID Connect developer platform. It runs on Cloudflare Workers with D1 and a public R2 backup bucket.

- **Base URL**: `https://api.rhythmeta.org`
- **Account authentication**: send a Rhythmeta account access token as `Authorization: Bearer <token>`; obtain one from `/auth/v1/login` (or the MFA/passkey challenges).
- **OAuth authentication**: third-party applications use OAuth access tokens issued by `/oauth/v1/token`; see the `oauth` section for the complete flow.
- **Games**: backup and community routes are game-scoped under `/maimaid/...` and `/chunithmd/...`.
- **Error bodies**: account routes return `{ "code", "message", "details" }`; OAuth runtime endpoints return `{ "error", "error_description" }`.
- **Rate limits**: throttled endpoints return `429`; limits are documented per section.
- **This document**: generated from the Hono route table, TypeScript handler return types and the Zod validators used by each route. The raw document is available at `/openapi.json`, and the JSON viewer at `/docs`.
