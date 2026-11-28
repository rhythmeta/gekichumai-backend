import { Buffer } from "node:buffer";
import { Hono, type Context } from "hono";
import { createMiddleware } from "hono/factory";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { z } from "zod";
import type { AppEnv } from "../types/hono.js";
import { authRequired } from "../middleware/auth.js";
import { ok } from "../http/response.js";
import {
	standardValidator,
	validationHook,
	type ValidationHook,
} from "../http/validation.js";
import { AppError, isAppError } from "../lib/errors.js";
import { parseScopeString } from "../lib/oauth-scopes.js";
import { RateLimitService } from "../services/rate-limit.service.js";
import { OAuthAuthorizationService } from "../services/oauth-authorization.service.js";
import {
	DEVICE_CODE_GRANT_TYPE,
	OAuthDeviceService,
} from "../services/oauth-device.service.js";
import {
	OAuthTokenService,
	type OAuthAccessContext,
} from "../services/oauth-token.service.js";

const BEARER_ERROR_CODES = new Set(["invalid_token", "insufficient_scope"]);

const invalidRequest = (message: string) =>
	new AppError(400, "invalid_request", message);

/** Renders an AppError using the OAuth 2.0 error envelope. */
const respondOAuthError = <E extends AppEnv>(
	c: Context<E>,
	error: AppError,
): Response => {
	if (error.code === "invalid_token")
		c.header("WWW-Authenticate", 'Bearer error="invalid_token"');
	else if (error.code === "insufficient_scope")
		c.header(
			"WWW-Authenticate",
			'Bearer error="insufficient_scope"',
		);
	else if (error.code === "invalid_client")
		c.header("WWW-Authenticate", 'Basic realm="rhythmeta-oauth"');
	return c.json(
		{ error: error.code, error_description: error.message },
		error.status as ContentfulStatusCode,
	);
};

const bearerToken = <E extends AppEnv>(c: Context<E>): string => {
	const header = c.req.header("Authorization");
	if (!header?.startsWith("Bearer "))
		throw new AppError(401, "invalid_token", "Missing bearer token.");
	const token = header.slice(7).trim();
	if (!token) throw new AppError(401, "invalid_token", "Missing bearer token.");
	return token;
};

const oauthContext = <E extends AppEnv>(c: Context<E>): OAuthAccessContext => {
	const context = c.get("oauth");
	if (!context)
		throw new AppError(401, "invalid_token", "Missing bearer token.");
	return context;
};

const safeDecode = (value: string): string => {
	try {
		return decodeURIComponent(value);
	} catch {
		return value;
	}
};

const parseBasicAuth = (
	header: string | undefined,
): { clientId: string; clientSecret: string } | null => {
	if (!header?.startsWith("Basic ")) return null;
	try {
		const decoded = Buffer.from(header.slice(6).trim(), "base64").toString(
			"utf8",
		);
		const separator = decoded.indexOf(":");
		if (separator <= 0) return null;
		return {
			clientId: safeDecode(decoded.slice(0, separator)),
			clientSecret: safeDecode(decoded.slice(separator + 1)),
		};
	} catch {
		return null;
	}
};

const readTokenParams = async <E extends AppEnv>(
	c: Context<E>,
): Promise<Record<string, string>> => {
	const contentType = (c.req.header("content-type") ?? "").toLowerCase();
	// Basic-auth clients may send no body and no content type at all.
	if (!contentType) return {};
	if (
		contentType.includes("application/x-www-form-urlencoded") ||
		contentType.includes("multipart/form-data")
	) {
		const body = await c.req.parseBody();
		const params: Record<string, string> = {};
		for (const [key, value] of Object.entries(body))
			if (typeof value === "string") params[key] = value;
		return params;
	}
	if (contentType.includes("json")) {
		let body: unknown;
		try {
			body = await c.req.json();
		} catch {
			throw invalidRequest("Request body must be valid JSON.");
		}
		if (!body || typeof body !== "object" || Array.isArray(body))
			throw invalidRequest("Request body must be a JSON object.");
		const params: Record<string, string> = {};
		for (const [key, value] of Object.entries(
			body as Record<string, unknown>,
		))
			if (typeof value === "string") params[key] = value;
		return params;
	}
	throw invalidRequest(
		"Use application/json or application/x-www-form-urlencoded.",
	);
};

export const authorizeQuerySchema = z.object({
	client_id: z.string().optional(),
	redirect_uri: z.string().optional(),
	response_type: z.string().optional(),
	scope: z.string().optional(),
	state: z.string().optional(),
	code_challenge: z.string().optional(),
	code_challenge_method: z.string().optional(),
	nonce: z.string().trim().min(1).max(512).optional(),
});

export const consentSchema = z.object({
	clientId: z.string().min(1),
	redirectUri: z.string().min(1),
	scopes: z.array(z.string()),
	state: z.string().nullish(),
	codeChallenge: z.string(),
	codeChallengeMethod: z.string(),
	nonce: z.string().trim().min(1).max(512).nullish(),
	decision: z.enum(["approve", "deny"]),
	profileRestrictions: z
		.record(z.string().max(64), z.array(z.string()))
		.nullish(),
});

export const gameParamSchema = z.object({
	game: z.enum(["maimaid", "chunithmd"]),
});

const backupRecordSchema = z.record(z.string(), z.unknown());

export const scoresQuerySchema = z.object({
	profileId: z.string().min(1).max(128).optional(),
	limit: z.coerce.number().int().min(1).max(500).default(100),
	offset: z.coerce.number().int().min(0).default(0),
	sort: z
		.enum(["achievement", "dxScore", "achievedAt"])
		.default("achievement"),
	order: z.enum(["desc", "asc"]).default("desc"),
});

export const playRecordsQuerySchema = z.object({
	profileId: z.string().min(1).max(128).optional(),
	limit: z.coerce.number().int().min(1).max(500).default(50),
	offset: z.coerce.number().int().min(0).default(0),
});

export const profileParamSchema = z.object({
	game: z.enum(["maimaid", "chunithmd"]),
	profileId: z.string().min(1).max(128),
});

/** Query validation for the convenience read API reports `invalid_query`. */
const invalidQueryHook: ValidationHook<unknown> = (result) => {
	if (!result.success)
		throw new AppError(
			400,
			"invalid_query",
			"Invalid query parameters.",
		);
};

export const deviceVerifyQuerySchema = z.object({
	user_code: z.string().min(1).max(64),
});

export const deviceAuthorizeSchema = z.object({
	userCode: z.string().min(1).max(64),
	decision: z.enum(["approve", "deny"]),
	profileRestrictions: z
		.record(z.string().max(64), z.array(z.string()))
		.nullish(),
});

export const backupWriteSchema = z.object({
	baseBackupId: z.uuid(),
	profiles: z.array(backupRecordSchema).nullish(),
	scores: z.array(backupRecordSchema).nullish(),
	playRecords: z.array(backupRecordSchema).nullish(),
	collections: z.array(backupRecordSchema).nullish(),
	collectionItems: z.array(backupRecordSchema).nullish(),
	favoriteSongIds: z.array(z.string()).nullish(),
	// Kept in the schema so the service can answer 400 settings_not_writable
	// instead of silently dropping a forbidden field.
	settings: z.unknown().optional(),
});

export const oauthRuntimeRoute = new Hono<AppEnv>();

/**
 * Authenticates an OAuth bearer token before any request body is parsed, so an
 * anonymous caller can never force the Worker to parse a 32 MiB backup payload.
 */
export const oauthBearerRequired = createMiddleware<AppEnv>(
	async (c, next) => {
		const context = await c.var
			.resolve(OAuthTokenService)
			.authenticate(bearerToken(c));
		c.set("oauth", context);
		await next();
	},
);

const oauthBackupWriteRateLimit = createMiddleware<AppEnv>(
	async (c, next) => {
		const context = c.get("oauth");
		if (!context)
			throw new AppError(401, "invalid_token", "Missing bearer token.");
		await c.var.resolve(RateLimitService).consume({
			bucket: "oauth.backup.write",
			key: context.authorizationId,
			limit: 30,
			windowSeconds: 3600,
		});
		await next();
	},
);

const oauthBackupReadRateLimit = createMiddleware<AppEnv>(
	async (c, next) => {
		const context = c.get("oauth");
		if (!context)
			throw new AppError(401, "invalid_token", "Missing bearer token.");
		await c.var.resolve(RateLimitService).consume({
			bucket: "oauth.backup.read",
			key: context.authorizationId,
			limit: 300,
			windowSeconds: 3600,
		});
		await next();
	},
);

/**
 * Hono resolves thrown errors at the throwing dispatch level, so error shaping
 * for `/oauth/v1` lives in this sub-application's `onError`. Re-throwing sends
 * the error back to the root handler, which renders the account-style body.
 */
oauthRuntimeRoute.onError((error, c) => {
	if (!isAppError(error)) throw error;
	const path = c.req.path;
	if (
		path.endsWith("/token") ||
		path.endsWith("/device_authorization")
	)
		return respondOAuthError(c, error);
	if (
		BEARER_ERROR_CODES.has(error.code) &&
		(path.endsWith("/userinfo") || path.includes("/backup/"))
	)
		return respondOAuthError(c, error);
	throw error;
});

oauthRuntimeRoute.get(
	"/authorize",
	standardValidator("query", authorizeQuerySchema, validationHook),
	async (c) => {
		const query = c.req.valid("query");
		if (!query.client_id)
			throw invalidRequest("client_id is required.");
		if (!query.redirect_uri)
			throw invalidRequest("redirect_uri is required.");
		const info = await c.var
			.resolve(OAuthAuthorizationService)
			.getAuthorizeInfo({
				clientId: query.client_id,
				redirectUri: query.redirect_uri,
				responseType: query.response_type ?? "",
				scopes: parseScopeString(query.scope ?? ""),
				state: query.state ?? null,
				nonce: query.nonce ?? null,
				codeChallenge: query.code_challenge ?? "",
				codeChallengeMethod: query.code_challenge_method ?? "",
			});
		return ok(c, info);
	},
);

oauthRuntimeRoute.post(
	"/authorize",
	authRequired,
	standardValidator("json", consentSchema, validationHook),
	async (c) => {
		const userId = c.get("auth")!.userId;
		await c.var.resolve(RateLimitService).consume({
			bucket: "oauth.authorize",
			key: userId,
			limit: 30,
			windowSeconds: 3600,
		});
		const body = c.req.valid("json");
		const result = await c.var
			.resolve(OAuthAuthorizationService)
			.consent(userId, {
				clientId: body.clientId,
				redirectUri: body.redirectUri,
				responseType: "code",
				scopes: body.scopes,
				state: body.state ?? null,
				nonce: body.nonce ?? null,
				codeChallenge: body.codeChallenge,
				codeChallengeMethod: body.codeChallengeMethod,
				decision: body.decision,
				profileRestrictions: body.profileRestrictions,
			});
		return ok(c, result);
	},
);

oauthRuntimeRoute.post("/token", async (c) => {
	const params = await readTokenParams(c);
	const basic = parseBasicAuth(c.req.header("Authorization"));
	const clientId = params.client_id ?? basic?.clientId ?? null;
	const clientSecret = params.client_secret ?? basic?.clientSecret ?? null;
	const grantType = params.grant_type ?? null;
	if (clientId)
		await c.var.resolve(RateLimitService).consume({
			bucket: "oauth.token",
			key: clientId,
			limit: 60,
			windowSeconds: 60,
		});
	if (!grantType) throw invalidRequest("grant_type is required.");
	const tokens = c.var.resolve(OAuthTokenService);
	if (grantType === "authorization_code")
		return c.json(
			await tokens.exchangeAuthorizationCode({
				clientId,
				clientSecret,
				code: params.code ?? null,
				redirectUri: params.redirect_uri ?? null,
				codeVerifier: params.code_verifier ?? null,
			}),
		);
	if (grantType === "refresh_token")
		return c.json(
			await tokens.exchangeRefreshToken({
				clientId,
				clientSecret,
				refreshToken: params.refresh_token ?? null,
				scope: params.scope ?? null,
			}),
		);
	if (grantType === DEVICE_CODE_GRANT_TYPE)
		return c.json(
			await c.var.resolve(OAuthDeviceService).exchange({
				clientId,
				clientSecret,
				deviceCode: params.device_code ?? null,
			}),
		);
	throw new AppError(
		400,
		"unsupported_grant_type",
		"Grant type is not supported.",
	);
});

oauthRuntimeRoute.post("/device_authorization", async (c) => {
	const params = await readTokenParams(c);
	const basic = parseBasicAuth(c.req.header("Authorization"));
	const clientId = params.client_id ?? basic?.clientId ?? null;
	const clientSecret = params.client_secret ?? basic?.clientSecret ?? null;
	if (clientId)
		await c.var.resolve(RateLimitService).consume({
			bucket: "oauth.device_authorization",
			key: clientId,
			limit: 20,
			windowSeconds: 3600,
		});
	return c.json(
		await c.var.resolve(OAuthDeviceService).start({
			clientId,
			clientSecret,
			scope: params.scope ?? null,
			nonce: params.nonce ?? null,
		}),
	);
});

oauthRuntimeRoute.get(
	"/device/verify",
	authRequired,
	standardValidator("query", deviceVerifyQuerySchema, validationHook),
	async (c) =>
		ok(
			c,
			await c.var
				.resolve(OAuthDeviceService)
				.verify(c.req.valid("query").user_code),
		),
);

oauthRuntimeRoute.post(
	"/device/authorize",
	authRequired,
	standardValidator("json", deviceAuthorizeSchema, validationHook),
	async (c) => {
		const userId = c.get("auth")!.userId;
		await c.var.resolve(RateLimitService).consume({
			bucket: "oauth.device.authorize",
			key: userId,
			limit: 30,
			windowSeconds: 3600,
		});
		const body = c.req.valid("json");
		return ok(
			c,
			await c.var.resolve(OAuthDeviceService).authorize(userId, {
				userCode: body.userCode,
				decision: body.decision,
				profileRestrictions: body.profileRestrictions,
			}),
		);
	},
);

oauthRuntimeRoute.get("/userinfo", oauthBearerRequired, async (c) => {
	const context = c.get("oauth");
	if (!context)
		throw new AppError(401, "invalid_token", "Missing bearer token.");
	return ok(
		c,
		await c.var.resolve(OAuthAuthorizationService).userinfo(context),
	);
});

oauthRuntimeRoute.get(
	"/backup/:game/latest",
	standardValidator("param", gameParamSchema, validationHook),
	oauthBearerRequired,
	oauthBackupReadRateLimit,
	async (c) => {
		const context = c.get("oauth");
		if (!context)
			throw new AppError(401, "invalid_token", "Missing bearer token.");
		return ok(
			c,
			await c.var
				.resolve(OAuthAuthorizationService)
				.readLatestBackup(context, c.req.valid("param").game),
		);
	},
);

oauthRuntimeRoute.get(
	"/backup/:game/latest/summary",
	standardValidator("param", gameParamSchema, validationHook),
	oauthBearerRequired,
	oauthBackupReadRateLimit,
	async (c) =>
		ok(
			c,
			await c.var
				.resolve(OAuthAuthorizationService)
				.readBackupSummary(
					oauthContext(c),
					c.req.valid("param").game,
				),
		),
);

oauthRuntimeRoute.get(
	"/backup/:game/latest/profiles/:profileId",
	standardValidator("param", profileParamSchema, validationHook),
	oauthBearerRequired,
	oauthBackupReadRateLimit,
	async (c) => {
		const params = c.req.valid("param");
		return ok(
			c,
			await c.var
				.resolve(OAuthAuthorizationService)
				.readBackupProfile(
					oauthContext(c),
					params.game,
					params.profileId,
				),
		);
	},
);

oauthRuntimeRoute.get(
	"/backup/:game/latest/scores",
	standardValidator("param", gameParamSchema, validationHook),
	oauthBearerRequired,
	standardValidator("query", scoresQuerySchema, invalidQueryHook),
	oauthBackupReadRateLimit,
	async (c) => {
		const query = c.req.valid("query");
		return ok(
			c,
			await c.var.resolve(OAuthAuthorizationService).readBackupScores(
				oauthContext(c),
				c.req.valid("param").game,
				{
					profileId: query.profileId,
					limit: query.limit,
					offset: query.offset,
					sort: query.sort,
					order: query.order,
				},
			),
		);
	},
);

oauthRuntimeRoute.get(
	"/backup/:game/latest/play-records",
	standardValidator("param", gameParamSchema, validationHook),
	oauthBearerRequired,
	standardValidator("query", playRecordsQuerySchema, invalidQueryHook),
	oauthBackupReadRateLimit,
	async (c) => {
		const query = c.req.valid("query");
		return ok(
			c,
			await c.var
				.resolve(OAuthAuthorizationService)
				.readBackupPlayRecords(
					oauthContext(c),
					c.req.valid("param").game,
					{
						profileId: query.profileId,
						limit: query.limit,
						offset: query.offset,
					},
				),
		);
	},
);

oauthRuntimeRoute.get(
	"/backup/:game/latest/collections",
	standardValidator("param", gameParamSchema, validationHook),
	oauthBearerRequired,
	oauthBackupReadRateLimit,
	async (c) =>
		ok(
			c,
			await c.var
				.resolve(OAuthAuthorizationService)
				.readBackupCollections(
					oauthContext(c),
					c.req.valid("param").game,
				),
		),
);

// Order matters: cheap path validation, bearer authentication, per-authorization
// rate limiting, and only then the 32 MiB JSON body validation.
oauthRuntimeRoute.put(
	"/backup/:game/latest",
	standardValidator("param", gameParamSchema, validationHook),
	oauthBearerRequired,
	oauthBackupWriteRateLimit,
	standardValidator("json", backupWriteSchema, validationHook),
	async (c) => {
		const context = c.get("oauth");
		if (!context)
			throw new AppError(401, "invalid_token", "Missing bearer token.");
		return ok(
			c,
			await c.var
				.resolve(OAuthAuthorizationService)
				.writeLatestBackup(
					context,
					c.req.valid("param").game,
					c.req.valid("json"),
				),
		);
	},
);
