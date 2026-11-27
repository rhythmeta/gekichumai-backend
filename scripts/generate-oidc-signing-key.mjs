#!/usr/bin/env node
/**
 * Generates a fresh RSA-2048 private JWK for OIDC id_token signing.
 *
 * Usage:
 *   pnpm generate:oidc-key                      # print the JSON to stdout
 *   pnpm generate:oidc-key > /tmp/oidc-jwk.json
 *   wrangler secret put OAUTH_ID_TOKEN_PRIVATE_JWK < /tmp/oidc-jwk.json
 *
 * The kid is the RFC 7638 JWK thumbprint (SHA-256, base64url), so rotating the
 * key automatically rotates the kid published at /oauth/v1/jwks.json.
 */
import { createHash, generateKeyPairSync } from "node:crypto";

const { privateKey } = generateKeyPairSync("rsa", {
	modulusLength: 2048,
	publicExponent: 0x10001,
});
const jwk = privateKey.export({ format: "jwk" });
// RFC 7638 canonical JSON for RSA keys: e, kty, n in lexicographic order.
const thumbprint = createHash("sha256")
	.update(JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n }))
	.digest("base64url");
process.stdout.write(
	`${JSON.stringify({ ...jwk, kid: thumbprint, use: "sig", alg: "RS256" })}\n`,
);
