CREATE TABLE oauth_apps (
 id TEXT PRIMARY KEY,
 developerId TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 clientId TEXT NOT NULL UNIQUE,
 clientSecret TEXT NOT NULL,
 name TEXT NOT NULL,
 description TEXT NOT NULL DEFAULT '',
 websiteUrl TEXT,
 iconDataUrl TEXT,
 redirectUris TEXT NOT NULL DEFAULT '[]',
 scopes TEXT NOT NULL DEFAULT '[]',
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 reviewNote TEXT,
 reviewedBy TEXT REFERENCES users(id),
 reviewedAt TEXT,
 createdAt TEXT NOT NULL,
 updatedAt TEXT NOT NULL
);
CREATE INDEX oauth_app_owner ON oauth_apps(developerId);
CREATE INDEX oauth_app_status ON oauth_apps(status,createdAt);
CREATE TABLE oauth_authorizations (
 id TEXT PRIMARY KEY,
 appId TEXT NOT NULL REFERENCES oauth_apps(id) ON DELETE CASCADE,
 userId TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 scopes TEXT NOT NULL DEFAULT '[]',
 profileRestrictions TEXT NOT NULL DEFAULT '{}',
 createdAt TEXT NOT NULL,
 updatedAt TEXT NOT NULL,
 lastUsedAt TEXT,
 UNIQUE(appId,userId)
);
CREATE INDEX oauth_auth_user ON oauth_authorizations(userId);
CREATE TABLE oauth_authorization_codes (
 id TEXT PRIMARY KEY,
 appId TEXT NOT NULL REFERENCES oauth_apps(id) ON DELETE CASCADE,
 authorizationId TEXT NOT NULL REFERENCES oauth_authorizations(id) ON DELETE CASCADE,
 userId TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 codeHash TEXT NOT NULL UNIQUE,
 redirectUri TEXT NOT NULL,
 codeChallenge TEXT NOT NULL,
 scopes TEXT NOT NULL DEFAULT '[]',
 profileRestrictions TEXT NOT NULL DEFAULT '{}',
 expiresAt TEXT NOT NULL,
 createdAt TEXT NOT NULL,
 consumedAt TEXT
);
CREATE INDEX oauth_code_expiry ON oauth_authorization_codes(expiresAt);
CREATE TABLE oauth_refresh_tokens (
 id TEXT PRIMARY KEY,
 appId TEXT NOT NULL REFERENCES oauth_apps(id) ON DELETE CASCADE,
 authorizationId TEXT NOT NULL REFERENCES oauth_authorizations(id) ON DELETE CASCADE,
 userId TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 tokenHash TEXT NOT NULL UNIQUE,
 scopes TEXT NOT NULL DEFAULT '[]',
 expiresAt TEXT NOT NULL,
 createdAt TEXT NOT NULL,
 revokedAt TEXT
);
CREATE INDEX oauth_refresh_expiry ON oauth_refresh_tokens(expiresAt);
