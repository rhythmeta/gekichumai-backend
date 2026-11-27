import { describe, expect, it } from "vitest";
import {
	calculateJwkThumbprint,
	createLocalJWKSet,
	decodeProtectedHeader,
	jwtVerify,
	type JWK,
} from "jose";
import {
	getOidcPublicJwks,
	getOidcSigningKeyId,
	signOidcIdToken,
} from "../src/lib/oidc-signing.js";
import {
	OIDC_OTHER_KID,
	OIDC_OTHER_PRIVATE_JWK,
	OIDC_TEST_KID,
	OIDC_TEST_PRIVATE_JWK,
} from "./support/oidc-signing-key.js";

const withoutKid = (raw: string): { raw: string; jwk: JWK } => {
	const jwk = JSON.parse(raw) as JWK & { kid?: string };
	delete jwk.kid;
	return { raw: JSON.stringify(jwk), jwk };
};

describe("OIDC signing module", () => {
	it("derives a stable RFC 7638 kid when the JWK has none and signs RS256", async () => {
		const { raw, jwk } = withoutKid(OIDC_TEST_PRIVATE_JWK);
		const expectedKid = await calculateJwkThumbprint(jwk, "sha256");
		expect(await getOidcSigningKeyId(raw)).toBe(expectedKid);
		const jwks = await getOidcPublicJwks(raw);
		expect(jwks.keys).toHaveLength(1);
		expect(jwks.keys[0]).toMatchObject({
			kty: "RSA",
			kid: expectedKid,
			use: "sig",
			alg: "RS256",
		});

		const token = await signOidcIdToken({
			privateJwkJson: raw,
			issuer: "https://issuer.example/oauth/v1",
			audience: "client-123",
			subject: "user-123",
			ttlSeconds: 60,
			claims: { email: "user@example.com" },
		});
		expect(decodeProtectedHeader(token)).toMatchObject({
			alg: "RS256",
			typ: "JWT",
			kid: expectedKid,
		});
		const verified = await jwtVerify(
			token,
			createLocalJWKSet({
				keys: jwks.keys as unknown as JWK[],
			}),
			{
				issuer: "https://issuer.example/oauth/v1",
				audience: "client-123",
				algorithms: ["RS256"],
			},
		);
		expect(verified.payload).toMatchObject({
			sub: "user-123",
			email: "user@example.com",
			iss: "https://issuer.example/oauth/v1",
			aud: "client-123",
		});
	});

	it("never publishes private JWK parameters", async () => {
		const jwks = await getOidcPublicJwks(OIDC_TEST_PRIVATE_JWK);
		const key = jwks.keys[0]!;
		expect(key.kid).toBe(OIDC_TEST_KID);
		expect(Object.keys(key).sort()).toEqual([
			"alg",
			"e",
			"kid",
			"kty",
			"n",
			"use",
		]);
		for (const parameter of ["d", "p", "q", "dp", "dq", "qi", "oth"])
			expect(key).not.toHaveProperty(parameter);

		const other = await getOidcPublicJwks(OIDC_OTHER_PRIVATE_JWK);
		expect(other.keys[0]!.kid).toBe(OIDC_OTHER_KID);
	});

	it("rejects malformed or non-RSA private keys", async () => {
		await expect(getOidcPublicJwks("not-json")).rejects.toThrow(
			/OAUTH_ID_TOKEN_PRIVATE_JWK/,
		);
		await expect(
			getOidcPublicJwks(JSON.stringify({ kty: "RSA", n: "abc", e: "AQAB" })),
		).rejects.toThrow(/missing RSA parameter "d"/);
		await expect(
			getOidcPublicJwks(
				JSON.stringify({ kty: "EC", n: "abc", e: "AQAB", d: "secret" }),
			),
		).rejects.toThrow(/kty must be "RSA"/);
	});
});
