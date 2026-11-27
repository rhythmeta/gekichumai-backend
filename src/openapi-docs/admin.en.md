Administrator-only account management. Every endpoint here requires an administrator access token and returns `403` for ordinary accounts.

- `GET /auth/v1/admin/context` — confirms the caller is an administrator and returns `{ userId, email, isAdmin }`; use it to gate admin UIs.
- `GET /auth/v1/admin/users` — paginated account list (`limit` 1-200, default 30; `offset`). Each row includes handle, email, status, MFA summary and timestamps.
- `POST /auth/v1/admin/users:start` / `users:finish` — creates an account with OPAQUE; the finish step returns the new user and `201`.
- `DELETE /auth/v1/admin/users/{userId}` — disables the account, bumps its `authVersion` and marks its backups for deletion. Community records keep their attribution.

Deleted accounts cannot authenticate; administrators cannot delete their own account through this endpoint.
