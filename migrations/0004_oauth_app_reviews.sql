CREATE TABLE oauth_app_reviews (
 id TEXT PRIMARY KEY,
 appId TEXT NOT NULL REFERENCES oauth_apps(id) ON DELETE CASCADE,
 reviewerId TEXT NOT NULL REFERENCES users(id),
 decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')),
 note TEXT,
 createdAt TEXT NOT NULL
);
CREATE INDEX oauth_app_review_app ON oauth_app_reviews(appId,createdAt);
INSERT INTO oauth_app_reviews(id,appId,reviewerId,decision,note,createdAt)
SELECT lower(hex(randomblob(16))),id,reviewedBy,status,reviewNote,reviewedAt
FROM oauth_apps
WHERE reviewedAt IS NOT NULL
 AND reviewedBy IS NOT NULL
 AND status IN ('approved','rejected');
