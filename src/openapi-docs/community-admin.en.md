Administrator moderation for community aliases. All endpoints require an administrator access token and are scoped per game.

- `GET /{game}/v1/admin/dashboard` — candidate statistics: totals by status, expired voting candidates, candidates closing soon and today's submissions.
- `GET /{game}/v1/admin/candidates` — paginated moderation list. Supports `status`, free-text `search`, `sort` (`newest`, `oldest`, `deadline_asc`, `supports`, `opposes`), `limit` (1-200) and `offset`.
- `POST /{game}/v1/admin/candidates` — create a candidate directly as `voting` (default) or `approved`.
- `POST /{game}/v1/admin/candidates/{candidateId}:setStatus` — force `voting`, `approved` or `rejected`. Manual rejection is recorded as `admin_manual` and prevents the alias from being resubmitted.
- `POST /{game}/v1/admin/candidates/{candidateId}:updateVoteWindow` — change `voteCloseAt` (ISO 8601) for a candidate that is still voting.

Approving or rejecting a candidate keeps the approved-alias export consistent for clients.
