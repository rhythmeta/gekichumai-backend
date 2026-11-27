CREATE TABLE oauth_device_codes (
 id TEXT PRIMARY KEY,
 appId TEXT NOT NULL REFERENCES oauth_apps(id) ON DELETE CASCADE,
 deviceCodeHash TEXT NOT NULL UNIQUE,
 userCode TEXT NOT NULL UNIQUE,
 scopes TEXT NOT NULL DEFAULT '[]',
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','denied','consumed')),
 userId TEXT REFERENCES users(id) ON DELETE CASCADE,
 authorizationId TEXT REFERENCES oauth_authorizations(id) ON DELETE CASCADE,
 intervalSeconds INTEGER NOT NULL DEFAULT 5,
 lastPolledAt TEXT,
 expiresAt TEXT NOT NULL,
 createdAt TEXT NOT NULL,
 approvedAt TEXT,
 deniedAt TEXT,
 consumedAt TEXT
);
CREATE INDEX oauth_device_expiry ON oauth_device_codes(expiresAt);
CREATE INDEX oauth_device_app ON oauth_device_codes(appId,status);
