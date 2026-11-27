import { Hono } from "hono";
import { TOKENS } from "../di/tokens.js";
import type { Env } from "../env.js";
import { OAUTH_SCOPES } from "../lib/oauth-scopes.js";
import { getOidcPublicJwks } from "../lib/oidc-signing.js";
import type { AppEnv } from "../types/hono.js";

/** OpenID Provider Configuration (OpenID Connect Discovery 1.0). */
export type OidcDiscoveryDocument = {
	issuer: string;
	authorization_endpoint: string;
	token_endpoint: string;
	userinfo_endpoint: string;
	jwks_uri: string;
	device_authorization_endpoint: string;
	response_types_supported: string[];
	response_modes_supported: string[];
	grant_types_supported: string[];
	token_endpoint_auth_methods_supported: string[];
	code_challenge_methods_supported: string[];
	scopes_supported: string[];
	subject_types_supported: string[];
	id_token_signing_alg_values_supported: string[];
	claims_supported: string[];
	claims_parameter_supported: boolean;
	request_parameter_supported: boolean;
	request_uri_parameter_supported: boolean;
	require_request_uri_registration: boolean;
	service_documentation: string;
};

/** Public RSA JWK; Rhythmeta signs id_tokens with RS256. */
export type OidcJsonWebKey = {
	kty: "RSA";
	kid: string;
	use: "sig";
	alg: "RS256";
	n: string;
	e: string;
};

export type OidcJwksDocument = {
	keys: OidcJsonWebKey[];
};

const trimTrailingSlash = (value: string) => value.replace(/\/+$/u, "");

export const buildOidcDiscoveryDocument = (
	env: Env,
): OidcDiscoveryDocument => {
	const issuer = trimTrailingSlash(env.OAUTH_ISSUER);
	const appBaseUrl = trimTrailingSlash(env.APP_PUBLIC_URL);
	return {
		issuer,
		authorization_endpoint: `${appBaseUrl}/oauth/authorize`,
		token_endpoint: `${issuer}/token`,
		userinfo_endpoint: `${issuer}/userinfo`,
		jwks_uri: `${issuer}/jwks.json`,
		device_authorization_endpoint: `${issuer}/device_authorization`,
		response_types_supported: ["code"],
		response_modes_supported: ["query"],
		grant_types_supported: [
			"authorization_code",
			"refresh_token",
			"urn:ietf:params:oauth:grant-type:device_code",
		],
		token_endpoint_auth_methods_supported: [
			"client_secret_post",
			"client_secret_basic",
		],
		code_challenge_methods_supported: ["S256"],
		scopes_supported: [...OAUTH_SCOPES],
		subject_types_supported: ["public"],
		id_token_signing_alg_values_supported: ["RS256"],
		claims_supported: [
			"iss",
			"sub",
			"aud",
			"exp",
			"iat",
			"nonce",
			"handle",
			"username",
			"username_discriminator",
			"email",
			"email_verified",
		],
		claims_parameter_supported: false,
		request_parameter_supported: false,
		request_uri_parameter_supported: false,
		require_request_uri_registration: false,
		service_documentation: `${new URL(issuer).origin}/docs`,
	};
};

/** Publishes the RSA public key used to verify RS256 id_tokens. */
export const buildOidcJwksDocument = (
	env: Env,
): Promise<OidcJwksDocument> => getOidcPublicJwks(env.OAUTH_ID_TOKEN_PRIVATE_JWK);

export const oauthDiscoveryRoute = new Hono<AppEnv>();

oauthDiscoveryRoute.get("/openid-configuration", (c) =>
	c.json(buildOidcDiscoveryDocument(c.var.resolve<Env>(TOKENS.Env))),
);

export const oauthJwksRoute = new Hono<AppEnv>();

oauthJwksRoute.get("/jwks.json", async (c) =>
	c.json(
		await buildOidcJwksDocument(c.var.resolve<Env>(TOKENS.Env)),
	),
);
