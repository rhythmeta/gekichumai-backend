import { calculateJwkThumbprint, importJWK, SignJWT, type JWK } from "jose";

/** Public RSA JWK published through `/oauth/v1/jwks.json`. */
export type OidcPublicJwk = {
	kty: "RSA";
	kid: string;
	use: "sig";
	alg: "RS256";
	n: string;
	e: string;
};

export type OidcJwks = {
	keys: OidcPublicJwk[];
};

type SigningMaterial = {
	kid: string;
	privateKey: CryptoKey;
	publicJwk: OidcPublicJwk;
};

const signingCache = new Map<string, Promise<SigningMaterial>>();

const invalidKey = (detail: string): Error =>
	new Error(`OAUTH_ID_TOKEN_PRIVATE_JWK is invalid: ${detail}`);

type RsaPrivateJwk = JWK & {
	kty: "RSA";
	n: string;
	e: string;
	d: string;
	kid?: string;
};

const parsePrivateJwk = (raw: string): RsaPrivateJwk => {
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		throw invalidKey("must be valid JSON.");
	}
	if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
		throw invalidKey("must be a JWK object.");
	const jwk = parsed as Record<string, unknown>;
	if (jwk.kty !== "RSA")
		throw invalidKey("kty must be \"RSA\".");
	for (const field of ["n", "e", "d"] as const)
		if (typeof jwk[field] !== "string" || jwk[field].length === 0)
			throw invalidKey(`missing RSA parameter "${field}".`);
	if (jwk.kid !== undefined && typeof jwk.kid !== "string")
		throw invalidKey("kid must be a string when present.");
	return jwk as RsaPrivateJwk;
};

const loadSigningMaterial = (privateJwkJson: string): Promise<SigningMaterial> => {
	const cached = signingCache.get(privateJwkJson);
	if (cached) return cached;
	const loading = (async () => {
		const jwk = parsePrivateJwk(privateJwkJson);
		const kid =
			typeof jwk.kid === "string" && jwk.kid.length > 0
				? jwk.kid
				: await calculateJwkThumbprint(jwk, "sha256");
		const privateKey = (await importJWK(
			{ ...jwk, kid, alg: "RS256", use: "sig" },
			"RS256",
		)) as CryptoKey;
		const publicJwk: OidcPublicJwk = {
			kty: "RSA",
			kid,
			use: "sig",
			alg: "RS256",
			n: jwk.n,
			e: jwk.e,
		};
		return { kid, privateKey, publicJwk };
	})();
	signingCache.set(privateJwkJson, loading);
	return loading;
};

/** Public JWKS for `/oauth/v1/jwks.json`; private parameters never leave. */
export const getOidcPublicJwks = async (
	privateJwkJson: string,
): Promise<OidcJwks> => {
	const material = await loadSigningMaterial(privateJwkJson);
	return { keys: [material.publicJwk] };
};

/** Returns the RSA key id used in the JWT header and the JWKS document. */
export const getOidcSigningKeyId = async (
	privateJwkJson: string,
): Promise<string> => (await loadSigningMaterial(privateJwkJson)).kid;

/** Signs an OIDC id_token with RS256 (header: alg/typ/kid). */
export const signOidcIdToken = async (input: {
	privateJwkJson: string;
	issuer: string;
	audience: string;
	subject: string;
	ttlSeconds: number;
	claims?: Record<string, unknown>;
}): Promise<string> => {
	const material = await loadSigningMaterial(input.privateJwkJson);
	return new SignJWT(input.claims ?? {})
		.setProtectedHeader({ alg: "RS256", typ: "JWT", kid: material.kid })
		.setSubject(input.subject)
		.setIssuer(input.issuer)
		.setAudience(input.audience)
		.setIssuedAt()
		.setExpirationTime(`${input.ttlSeconds}s`)
		.sign(material.privateKey);
};
