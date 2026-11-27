ALTER TABLE oauth_authorization_codes ADD COLUMN nonce TEXT;
ALTER TABLE oauth_device_codes ADD COLUMN nonce TEXT;
