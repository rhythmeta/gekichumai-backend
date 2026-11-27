Community alias suggestions for each game. Aliases are submitted as candidates, voted on by the community and optionally moderated by administrators. All endpoints are scoped to `/maimaid/v1/community` or `/chunithmd/v1/community`.

**Candidate lifecycle.** A submission becomes a `voting` candidate for 72 hours. At settlement a candidate is **approved** when it has at least three support votes and a positive net score (support minus oppose); otherwise it is **rejected**. Settled candidates are exported to the approved alias table used by the clients.

- `POST /{game}/v1/community/candidates` — submit a candidate (`songIdentifier`, `aliasText`, optional `deviceLocalDate` and `tzOffsetMinutes`). Each account may submit at most **5 candidates per game per local day**. Duplicates and aliases rejected manually by an administrator are refused.
- `GET /{game}/v1/community/candidates:votingBoard` — paginated board of active candidates (`limit` 1-200, default 120; `offset`) with vote counts.
- `GET /{game}/v1/community/candidates:my` — the caller's own candidates, optionally filtered by `songIdentifier`.
- `GET /{game}/v1/community/candidates:dailyCount` — remaining daily submission quota for the caller.
- `POST /{game}/v1/community/candidates/{candidateId}:vote` — vote `1` (support) or `-1` (oppose); one vote per account per candidate, changeable while voting is open.
- `GET /{game}/v1/community/aliases:sync` — export of approved aliases for client synchronization (`limit` up to 200). Results include `complete: true`.

Submitting and voting require an account token; the voting board and alias sync are public.
