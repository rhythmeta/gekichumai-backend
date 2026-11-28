Multi-factor authentication for Rhythmeta accounts: TOTP apps, WebAuthn passkeys and one-time recovery codes. Every endpoint in this section requires an account access token except the login challenges, which are driven by a `challengeToken` returned from `/auth/v1/login`.

**Status.** `GET /auth/v1/mfa/status` reports whether MFA is enabled, which methods exist and how many passkeys / recovery codes remain.

**TOTP.** `POST /auth/v1/mfa/totp:startSetup` returns a Base32 secret and `otpauth://` URI; confirm with `POST /auth/v1/mfa/totp:confirmSetup` and the current 6-digit code; disable with `POST /auth/v1/mfa/totp:disable`.

**Passkeys.** `passkeys:startRegistration` returns WebAuthn creation options (relying party `rhythmeta.org`), `passkeys:finishRegistration` stores the credential. `GET /auth/v1/mfa/passkeys` lists credentials, `PATCH /auth/v1/mfa/passkey/{credentialId}` renames one, `DELETE` removes it. For passwordless login, `POST /auth/v1/passkeys:startLogin` and `POST /auth/v1/passkeys:finishLogin` issue a token pair directly.

**Recovery codes.** `GET /auth/v1/mfa/backup-codes` reports how many unused codes remain; `POST /auth/v1/mfa/backup-codes:regenerate` invalidates the old set and returns new plaintext codes exactly once — store them offline.

**Login challenges.** After `/auth/v1/login` responds with `mfaRequired`, finish with one of `challenges:verifyTotp`, `challenges:verifyPasskey` or `challenges:verifyBackupCode`. A `challengeToken` is short-lived and single-use.

All operations require the account to have a verified email address. Enabling or disabling TOTP, adding or removing a passkey, and regenerating recovery codes bump `authVersion`, invalidating existing account and OAuth access tokens. Renaming a passkey only changes its display name and does not invalidate tokens.
