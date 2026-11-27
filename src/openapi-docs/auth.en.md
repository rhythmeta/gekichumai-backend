Account authentication and session management for the dashboard and the first-party apps.

**Password protocol.** Passwords use OPAQUE: the client calls `register:start` / `register:finish` to create an account, and `login:start` / `login:finish` to prove the password without sending it. Legacy bcrypt accounts can still use `POST /auth/v1/login` with `{ email, password }`; when MFA is enabled the response contains `mfaRequired` and a `challengeToken` instead of tokens, which must be completed through the MFA challenge endpoints.

**Sessions.** `POST /auth/v1/refresh` rotates a refresh token and returns a new access token. Refresh tokens are single-use; reusing one is rejected. `POST /auth/v1/logout` revokes a refresh token. Access tokens are short-lived JWTs (15 minutes by default) and are invalidated when the account's `authVersion` changes (password reset, MFA change, administrator disabling the account).

**Email verification and password reset.** `GET /auth/v1/verify-email?token=...` completes verification and redirects to the dashboard; `POST /auth/v1/verification:resend` sends a new link. `POST /auth/v1/forgot-password` sends a reset link, and the reset itself uses `reset-password:start` / `reset-password:finish` with OPAQUE (a legacy `POST /auth/v1/password-reset` is also available).

**Profile.** `GET /auth/v1/me` returns the signed-in identity; `PATCH /auth/v1/me` changes the public username and keeps or reallocates the `#xxxx` discriminator.

**First-party app handoff.** A signed-in dashboard session can create a single-use code with `POST /auth/v1/session:create` for `maimaid` or `chunithmd` (exact callback URI plus an S256 PKCE challenge). The app exchanges it with `POST /auth/v1/session:exchange` to receive its own token pair.

**Limits.** Login attempts are limited per IP (10/minute), registrations per IP (5/10 minutes), and password-reset / resend emails per address and IP. Rate limiting returns `429`.
