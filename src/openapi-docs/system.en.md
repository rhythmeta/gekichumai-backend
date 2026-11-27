Health and readiness checks for the Worker and its D1 binding, plus the manual trigger for the community vote settlement cycle.

- `GET /` — service banner (`{ name, status }`).
- `GET /health` — liveness probe returning `{ message, service, timestamp }`.
- `GET /health/database` — executes `SELECT 1` against D1 to prove the binding is reachable.
- `POST /{game}/v1/admin:rollCycle` — settles every community alias candidate whose vote window has closed. The minute cron runs this automatically; the endpoint exists for administrators who need to settle immediately. It requires an administrator account token.

These endpoints are public and intended for uptime monitors. They never expose credentials or configuration.
