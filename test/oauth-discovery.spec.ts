import "reflect-metadata";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { Database } from "../src/db/database.js";
import { createApp } from "../src/app.js";
import { parseEnv, type Env } from "../src/env.js";
import { buildOpenApiDocument } from "../src/openapi.js";
import { OAUTH_SCOPES } from "../src/lib/oauth-scopes.js";
import type { AppEnv } from "../src/types/hono.js";
import { applyMigrations } from "./support/d1.js";
import { OIDC_TEST_PRIVATE_JWK } from "./support/oidc-signing-key.js";

const env: Env = parseEnv({
	JWT_ACCESS_SECRET: "testing-only-secret-with-at-least-32-bytes",
	OAUTH_ID_TOKEN_PRIVATE_JWK: OIDC_TEST_PRIVATE_JWK,
	OPAQUE_SERVER_SETUP: "unused",
	S3_ENDPOINT: "https://example.r2.cloudflarestorage.com",
	S3_BUCKET: "test",
	S3_ACCESS_KEY_ID: "test",
	S3_SECRET_ACCESS_KEY: "test",
	S3_PUBLIC_BASE_URL: "https://assets.example.com",
	OAUTH_ISSUER: "https://api.test.rhythmeta.org/oauth/v1",
	APP_PUBLIC_URL: "https://dash.test.rhythmeta.org",
});

let mf: Miniflare;
let db: Database;
let app: ReturnType<typeof createApp>;
let bindings: AppEnv["Bindings"];

const approvedOrigin = "https://app.example.com";

beforeAll(async () => {
	mf = new Miniflare(
		convertV4MiniflareOptions({
			modules: true,
			script: 'export default {fetch(){return new Response("ok")}}',
			compatibilityDate: "2026-10-01",
			d1Databases: ["DB"],
			r2Buckets: ["BACKUP_BUCKET"],
		}),
	);
	db = new Database((await mf.getD1Database("DB")) as unknown as D1Database);
	const bucket = (await mf.getR2Bucket(
		"BACKUP_BUCKET",
	)) as unknown as R2Bucket;
	await applyMigrations(db);
	const now = new Date().toISOString();
	const userId = "10000000-0000-4000-8000-000000000001";
	await db.run(
		"INSERT INTO users(id,email,username,usernameNormalized,usernameDiscriminator,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?)",
		userId,
		"discovery@example.com",
		"Discovery",
		"discovery",
		"0001",
		now,
		now,
	);
	await db.run(
		`INSERT INTO oauth_apps(id,developerId,clientId,clientSecret,name,description,redirectUris,scopes,status,createdAt,updatedAt)
		VALUES(?,?,?,?,?,?,?,?,'approved',?,?)`,
		"20000000-0000-4000-8000-000000000001",
		userId,
		"rhy_discovery",
		"rhys_discovery",
		"Discovery App",
		"",
		JSON.stringify([`${approvedOrigin}/callback`]),
		JSON.stringify(["openid"]),
		now,
		now,
	);
	app = createApp();
	bindings = { ...env, DB: db.binding, BACKUP_BUCKET: bucket };
}, 30000);

afterAll(async () => {
	await mf?.dispose();
});

const request = (path: string, init?: RequestInit) =>
	Promise.resolve(app.request(path, init, bindings));

const json = async <T>(response: Response): Promise<T> =>
	(await response.json()) as T;

type DiscoveryDocument = Record<string, unknown> & {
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

describe("OIDC discovery", () => {
	it("serves the same provider configuration on both discovery URLs", async () => {
		const root = await request("/.well-known/openid-configuration");
		const issuerPath = await request(
			"/oauth/v1/.well-known/openid-configuration",
		);
		expect(root.status).toBe(200);
		expect(issuerPath.status).toBe(200);
		const rootBody = await json<DiscoveryDocument>(root);
		const issuerBody = await json<DiscoveryDocument>(issuerPath);
		expect(rootBody).toEqual(issuerBody);

		const issuer = env.OAUTH_ISSUER.replace(/\/+$/u, "");
		expect(rootBody).toMatchObject({
			issuer,
			authorization_endpoint: `${env.APP_PUBLIC_URL}/oauth/authorize`,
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
			service_documentation: "https://api.test.rhythmeta.org/docs",
		});
	});

	it("publishes the RSA public signing key", async () => {
		const response = await request("/oauth/v1/jwks.json");
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toContain(
			"application/json",
		);
		const jwks = await json<{
			keys: Array<Record<string, unknown>>;
		}>(response);
		expect(jwks.keys).toHaveLength(1);
		const key = jwks.keys[0]!;
		expect(key).toMatchObject({
			kty: "RSA",
			use: "sig",
			alg: "RS256",
			e: "AQAB",
		});
		expect(typeof key.kid).toBe("string");
		expect(typeof key.n).toBe("string");
		for (const privateParameter of [
			"d",
			"p",
			"q",
			"dp",
			"dq",
			"qi",
			"oth",
		])
			expect(key).not.toHaveProperty(privateParameter);
	});

	it("allows approved application origins for discovery", async () => {
		for (const path of [
			"/.well-known/openid-configuration",
			"/oauth/v1/.well-known/openid-configuration",
		]) {
			const allowed = await request(path, {
				method: "OPTIONS",
				headers: {
					Origin: approvedOrigin,
					"Access-Control-Request-Method": "GET",
				},
			});
			expect(
				allowed.headers.get("access-control-allow-origin"),
				path,
			).toBe(approvedOrigin);

			const denied = await request(path, {
				method: "OPTIONS",
				headers: {
					Origin: "https://evil.example",
					"Access-Control-Request-Method": "GET",
				},
			});
			expect(
				denied.headers.get("access-control-allow-origin"),
				path,
			).toBeNull();
		}
	});

	it("is documented in the generated OpenAPI document", () => {
		const document = buildOpenApiDocument(createApp(), env, "en") as unknown as {
			paths: Record<
				string,
				Record<
					string,
					{
						tags: string[];
						security?: unknown;
						responses: Record<
							string,
							{
								content?: Record<
									string,
									{ schema: Record<string, unknown> }
								>;
							}
						>;
					}
				>
			>;
		};
		for (const path of [
			"/.well-known/openid-configuration",
			"/oauth/v1/.well-known/openid-configuration",
			"/oauth/v1/jwks.json",
		]) {
			const operation = document.paths[path]?.get;
			expect(operation, path).toBeTruthy();
			expect(operation?.tags, path).toEqual(["oauth"]);
			expect(operation?.security, path).toBeUndefined();
			const schema =
				operation?.responses["200"]?.content?.["application/json"]
					?.schema;
			expect(schema, path).toBeTruthy();
			expect(
				Object.keys((schema?.properties as object) ?? {}).length,
				path,
			).toBeGreaterThan(0);
		}
	});
});
