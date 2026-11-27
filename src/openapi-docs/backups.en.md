Manual cloud backups of personal data for each game. All endpoints require an account access token and are scoped to `/maimaid/v1/backups` or `/chunithmd/v1/backups`.

**Upload flow.**
1. `POST /{game}/v1/backups` registers an upload and returns `{ id, uploadUrl, expiresIn, headers }`. Send the gzipped protobuf snapshot to `uploadUrl` (R2/S3 presigned `PUT`) with the returned headers; the URL expires after 5 minutes.
2. `POST /{game}/v1/backups/{id}/commit` verifies the SHA-256, compressed size and uncompressed size, then makes the snapshot ready. Commit is idempotent and safe to retry.
3. `GET /{game}/v1/backups` lists the latest ready snapshots (newest first) with download URLs and metadata.
4. `DELETE /{game}/v1/backups/{id}` removes a snapshot.

**Limits and retention.** At most three pending uploads per game may exist at once, and only the newest three ready snapshots are retained. Compressed size must be ≤ 64 MiB and uncompressed size ≤ 512 MiB. Download URLs are bearer links: keep them private and never log or embed them in referrers. Objects are served with `Cache-Control: no-store`.

**Snapshot contract.** `protocol/backup.proto` defines the wire format; clients gzip the protobuf once and hash the compressed bytes. The dashboard and OAuth API expose decoded JSON views; settings and third-party service credentials inside a snapshot are never returned by the OAuth API.
