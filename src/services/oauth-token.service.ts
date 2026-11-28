import { Buffer } from "node:buffer";
import { SignJWT, jwtVerify } from "jose";
import type { Env } from "../env.js";
import { Database, nowISO, type User } from "../db/database.js";
import { AppError } from "../lib/errors.js";
import { signOidcIdToken } from "../lib/oidc-signing.js";
import {
	randomToken,
	secretsMatch,
	sha256Hex,
	timingSafeEqual,
} from "../lib/crypto.js";
import {
	normalizeScopes,
	normalizeStoredScopes,
	parseScopeString,
	scopeString,
	type OAuthScope,
} from "../lib/oauth-scopes.js";
import {
	parseProfileRestrictions,
	type ProfileRestrictions,
} from "../lib/oauth-restrictions.js";
import {
	parseStringArray,
	type OAuthAppStatus,
} from "./oauth-app.service.js";

/** Audience of Rhythmeta OAuth access tokens (never the account API audience). */
export const OAUTH_TOKEN_AUDIENCE = "rhythmeta-oauth";

export type OAuthAuthorizationRow = {
	id: string;
	appId: string;
	userId: string;
	scopes: string;
	profileRestrictions: string;
	createdAt: string;
	updatedAt: string;
	lastUsedAt: string | null;
};

export type OAuthAuthorizationCodeRow = {
	id: string;
	appId: string;
	authorizationId: string;
	userId: string;
	codeHash: string;
	redirectUri: string;
	codeChallenge: string;
	scopes: string;
	profileRestrictions: string;
	nonce: string | null;
	expiresAt: string;
	createdAt: string;
	consumedAt: string | null;
};

export type OAuthRefreshTokenRow = {
	id: string;
	appId: string;
	authorizationId: string;
	userId: string;
	tokenHash: string;
	scopes: string;
	expiresAt: string;
	createdAt: string;
	revokedAt: string | null;
};

type AccessRow = OAuthAuthorizationRow & {
	clientId: string;
	appStatus: OAuthAppStatus;
	appName: string;
	appScopes: string;
	userStatus: string;
	userAuthVersion: number;
	userEmail: string;
};

export type OAuthAccessContext = {
	userId: string;
	clientId: string;
	appId: string;
	appName: string;
	authorizationId: string;
	scopes: OAuthScope[];
	profileRestrictions: ProfileRestrictions;
	authVersion: number;
	/** Last persisted usage timestamp; updates are throttled to once per minute. */
	lastUsedAt: string | null;
};

/** Minimal client record returned by authenticated client lookups. */
export type OAuthClientApp = {
	id: string;
	clientId: string;
	clientSecret: string;
	name: string;
	status: OAuthAppStatus;
	scopes: string;
};

export type OAuthTokenResponse = {
	access_token: string;
	token_type: "Bearer";
	expires_in: number;
	refresh_token: string;
	scope: string;
	id_token?: string;
};

export const invalidToken = (description = "Invalid access token.") =>
	new AppError(401, "invalid_token", description);

export const invalidGrant = (description: string) =>
	new AppError(400, "invalid_grant", description);

export const invalidRequest = (description: string) =>
	new AppError(400, "invalid_request", description);

export const invalidClient = (description = "Client authentication failed.") =>
	new AppError(401, "invalid_client", description);

export const PKCE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43}$/u;
export const PKCE_VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/u;

export class OAuthTokenService {
	private readonly encoder = new TextEncoder();

	constructor(
		private readonly db: Database,
		private readonly env: Env,
	) {}

	private secret(): Uint8Array {
		return this.encoder.encode(this.env.JWT_ACCESS_SECRET);
	}

	async signAccessToken(input: {
		userId: string;
		clientId: string;
		authorizationId: string;
		scopes: readonly OAuthScope[];
		authVersion: number;
	}): Promise<string> {
		return new SignJWT({
			client_id: input.clientId,
			scope: scopeString(input.scopes),
			sid: input.authorizationId,
			authVersion: input.authVersion,
		})
			.setProtectedHeader({ alg: "HS256", typ: "JWT" })
			.setSubject(input.userId)
			.setIssuer(this.env.OAUTH_ISSUER)
			.setAudience(OAUTH_TOKEN_AUDIENCE)
			.setIssuedAt()
			.setExpirationTime(`${this.env.OAUTH_ACCESS_TTL_SECONDS}s`)
			.sign(this.secret());
	}

	/** Signs an RS256 id_token; relying parties verify it via `jwks_uri`. */
	async signIdToken(input: {
		user: User;
		clientId: string;
		scopes: readonly OAuthScope[];
		extraClaims?: Record<string, unknown>;
	}): Promise<string> {
		const claims: Record<string, unknown> = { ...(input.extraClaims ?? {}) };
		if (input.scopes.includes("profile")) {
			claims.handle = `${input.user.username}#${input.user.usernameDiscriminator}`;
			claims.username = input.user.username;
			claims.username_discriminator = input.user.usernameDiscriminator;
			claims.email = input.user.email;
			claims.email_verified = Boolean(input.user.emailVerifiedAt);
		}
		return signOidcIdToken({
			privateJwkJson: this.env.OAUTH_ID_TOKEN_PRIVATE_JWK,
			issuer: this.env.OAUTH_ISSUER,
			audience: input.clientId,
			subject: input.user.id,
			ttlSeconds: this.env.OAUTH_ACCESS_TTL_SECONDS,
			claims,
		});
	}

	/** PKCE S256 only: plain is never accepted. */
	async verifyPkce(verifier: string, challenge: string): Promise<boolean> {
		if (!PKCE_VERIFIER_PATTERN.test(verifier)) return false;
		const digest = await crypto.subtle.digest(
			"SHA-256",
			this.encoder.encode(verifier),
		);
		const computed = Buffer.from(digest).toString("base64url");
		return timingSafeEqual(
			this.encoder.encode(computed),
			this.encoder.encode(challenge),
		);
	}

	async verifyClientSecret(
		provided: string,
		expected: string,
	): Promise<boolean> {
		return secretsMatch(provided, expected);
	}

	async authenticate(
		token: string | null | undefined,
	): Promise<OAuthAccessContext> {
		if (!token) throw invalidToken("Missing bearer token.");
		let payload: Record<string, unknown>;
		try {
			const verified = await jwtVerify(token, this.secret(), {
				issuer: this.env.OAUTH_ISSUER,
				audience: OAUTH_TOKEN_AUDIENCE,
			});
			payload = verified.payload as Record<string, unknown>;
		} catch {
			throw invalidToken();
		}
		const userId = typeof payload.sub === "string" ? payload.sub : null;
		const clientId =
			typeof payload.client_id === "string" ? payload.client_id : null;
		const authorizationId =
			typeof payload.sid === "string" ? payload.sid : null;
		const authVersion =
			typeof payload.authVersion === "number"
				? payload.authVersion
				: Number(payload.authVersion);
		const tokenScopes = normalizeStoredScopes(
			parseScopeString(
				typeof payload.scope === "string" ? payload.scope : "",
			),
		);
		if (!userId || !clientId || !authorizationId || !tokenScopes.length)
			throw invalidToken();

		const row = await this.db.get<AccessRow>(
			`SELECT a.*, app.clientId AS clientId, app.status AS appStatus, app.name AS appName,
			app.scopes AS appScopes,
			u.status AS userStatus, u.authVersion AS userAuthVersion, u.email AS userEmail
			FROM oauth_authorizations a
			JOIN oauth_apps app ON app.id = a.appId
			JOIN users u ON u.id = a.userId
			WHERE a.id=?`,
			authorizationId,
		);
		if (
			!row ||
			row.userId !== userId ||
			row.clientId !== clientId ||
			row.appStatus !== "approved" ||
			row.userStatus !== "active"
		)
			throw invalidToken("The authorization is no longer valid.");
		if (Number.isFinite(authVersion) && row.userAuthVersion !== authVersion)
			throw invalidToken("The authorization is no longer valid.");

		const authorizedScopes = normalizeStoredScopes(
			parseStringArray(row.scopes),
		);
		const appScopes = normalizeStoredScopes(parseStringArray(row.appScopes));
		if (
			!tokenScopes.every(
				(scope) =>
					authorizedScopes.includes(scope) && appScopes.includes(scope),
			)
		)
			throw invalidToken("The token scope exceeds the authorization.");

		return {
			userId,
			clientId,
			appId: row.appId,
			appName: row.appName,
			authorizationId,
			scopes: tokenScopes,
			profileRestrictions: parseProfileRestrictions(
				row.profileRestrictions,
			),
			authVersion: Number.isFinite(authVersion) ? authVersion : 0,
			lastUsedAt: row.lastUsedAt,
		};
	}

	/** Persists `lastUsedAt` at most once per minute. */
	async touchAuthorization(context: OAuthAccessContext) {
		const now = Date.now();
		const last = context.lastUsedAt ? Date.parse(context.lastUsedAt) : 0;
		if (Number.isFinite(last) && now - last < 60_000) return;
		context.lastUsedAt = new Date(now).toISOString();
		await this.db.run(
			"UPDATE oauth_authorizations SET lastUsedAt=? WHERE id=?",
			context.lastUsedAt,
			context.authorizationId,
		);
	}

	/** Loads an active user for a token grant; inactive users cannot get tokens. */
	async requireActiveUser(userId: string): Promise<User> {
		const user = await this.db.get<User>(
			"SELECT * FROM users WHERE id=?",
			userId,
		);
		if (!user || user.status !== "active")
			throw invalidGrant("The user cannot authorize this application.");
		return user;
	}

	/**
	 * Authenticates a client with its secret (constant-time digest compare).
	 * Shared by every grant type, including the device flow.
	 */
	async authenticateClient(
		clientId: string | null,
		clientSecret: string | null,
	): Promise<OAuthClientApp> {
		if (!clientId || !clientSecret) throw invalidClient();
		const app = await this.db.get<OAuthClientApp>(
			"SELECT id,clientId,clientSecret,name,status,scopes FROM oauth_apps WHERE clientId=?",
			clientId,
		);
		if (!app) throw invalidClient();
		if (!(await this.verifyClientSecret(clientSecret, app.clientSecret)))
			throw invalidClient();
		return app;
	}

	private async issueRefreshToken(input: {
		appId: string;
		authorizationId: string;
		userId: string;
		scopes: readonly OAuthScope[];
	}): Promise<string> {
		const token = randomToken(48);
		const now = Date.now();
		await this.db.run(
			`INSERT INTO oauth_refresh_tokens(id,appId,authorizationId,userId,tokenHash,scopes,expiresAt,createdAt,revokedAt)
			VALUES(?,?,?,?,?,?,?,?,NULL)`,
			crypto.randomUUID(),
			input.appId,
			input.authorizationId,
			input.userId,
			await sha256Hex(token),
			JSON.stringify(input.scopes),
			new Date(
				now + this.env.OAUTH_REFRESH_TTL_SECONDS * 1000,
			).toISOString(),
			new Date(now).toISOString(),
		);
		return token;
	}

	/** Issues an access/refresh token pair (plus id_token) for an authorization. */
	async issueTokens(input: {
		appId: string;
		authorizationId: string;
		user: User;
		clientId: string;
		scopes: readonly OAuthScope[];
		idTokenClaims?: Record<string, unknown>;
	}): Promise<OAuthTokenResponse> {
		const accessToken = await this.signAccessToken({
			userId: input.user.id,
			clientId: input.clientId,
			authorizationId: input.authorizationId,
			scopes: input.scopes,
			authVersion: input.user.authVersion,
		});
		const refreshToken = await this.issueRefreshToken({
			appId: input.appId,
			authorizationId: input.authorizationId,
			userId: input.user.id,
			scopes: input.scopes,
		});
		const response: OAuthTokenResponse = {
			access_token: accessToken,
			token_type: "Bearer",
			expires_in: this.env.OAUTH_ACCESS_TTL_SECONDS,
			refresh_token: refreshToken,
			scope: scopeString(input.scopes),
		};
		if (input.scopes.includes("openid"))
			response.id_token = await this.signIdToken({
				user: input.user,
				clientId: input.clientId,
				scopes: input.scopes,
				extraClaims: input.idTokenClaims,
			});
		return response;
	}

	async exchangeAuthorizationCode(input: {
		clientId: string | null;
		clientSecret: string | null;
		code: string | null;
		redirectUri: string | null;
		codeVerifier: string | null;
	}): Promise<OAuthTokenResponse> {
		const app = await this.authenticateClient(
			input.clientId,
			input.clientSecret,
		);
		if (!input.code || !input.redirectUri || !input.codeVerifier)
			throw invalidRequest(
				"code, redirect_uri and code_verifier are required.",
			);
		const row = await this.db.get<OAuthAuthorizationCodeRow>(
			"SELECT * FROM oauth_authorization_codes WHERE codeHash=?",
			await sha256Hex(input.code),
		);
		const invalid = invalidGrant(
			"Authorization code is invalid or expired.",
		);
		if (!row || row.consumedAt) throw invalid;
		if (Date.parse(row.expiresAt) <= Date.now()) throw invalid;
		if (row.appId !== app.id) throw invalid;
		if (row.redirectUri !== input.redirectUri)
			throw invalidGrant("redirect_uri does not match the request.");
		if (app.status !== "approved")
			throw invalidGrant("Application is not approved.");
		if (!(await this.verifyPkce(input.codeVerifier, row.codeChallenge)))
			throw invalidGrant("PKCE verification failed.");

		const authorization = await this.db.get<OAuthAuthorizationRow>(
			"SELECT * FROM oauth_authorizations WHERE id=?",
			row.authorizationId,
		);
		if (
			!authorization ||
			authorization.userId !== row.userId ||
			authorization.appId !== row.appId
		)
			throw invalidGrant("The authorization was revoked.");
		const user = await this.requireActiveUser(row.userId);
		const scopes = this.intersectScopes(
			this.intersectScopes(
				parseStringArray(row.scopes),
				parseStringArray(authorization.scopes),
			),
			parseStringArray(app.scopes),
		);
		if (!scopes.length) throw invalidGrant("The authorization was revoked.");

		const consumed = await this.db.run(
			"UPDATE oauth_authorization_codes SET consumedAt=? WHERE id=? AND consumedAt IS NULL",
			nowISO(),
			row.id,
		);
		if (!consumed.meta.changes)
			throw invalidGrant("Authorization code has already been used.");
		return this.issueTokens({
			appId: app.id,
			authorizationId: authorization.id,
			user,
			clientId: app.clientId,
			scopes,
			...(row.nonce ? { idTokenClaims: { nonce: row.nonce } } : {}),
		});
	}

	async exchangeRefreshToken(input: {
		clientId: string | null;
		clientSecret: string | null;
		refreshToken: string | null;
		scope: string | null;
	}): Promise<OAuthTokenResponse> {
		const app = await this.authenticateClient(
			input.clientId,
			input.clientSecret,
		);
		if (!input.refreshToken)
			throw invalidRequest("refresh_token is required.");
		const row = await this.db.get<OAuthRefreshTokenRow>(
			"SELECT * FROM oauth_refresh_tokens WHERE tokenHash=?",
			await sha256Hex(input.refreshToken),
		);
		const invalid = invalidGrant("Refresh token is invalid or expired.");
		if (!row || row.revokedAt || row.appId !== app.id) throw invalid;
		if (Date.parse(row.expiresAt) <= Date.now()) throw invalid;
		if (app.status !== "approved")
			throw invalidGrant("Application is not approved.");
		const authorization = await this.db.get<OAuthAuthorizationRow>(
			"SELECT * FROM oauth_authorizations WHERE id=?",
			row.authorizationId,
		);
		if (
			!authorization ||
			authorization.userId !== row.userId ||
			authorization.appId !== row.appId
		)
			throw invalidGrant("The authorization was revoked.");
		const user = await this.requireActiveUser(row.userId);

		const authorizedScopes = this.intersectScopes(
			this.intersectScopes(
				parseStringArray(row.scopes),
				parseStringArray(authorization.scopes),
			),
			parseStringArray(app.scopes),
		);
		const requestedScopes = input.scope
			? normalizeScopes(parseScopeString(input.scope))
			: authorizedScopes;
		if (!requestedScopes.length)
			throw invalidGrant("The authorization was revoked.");
		if (!requestedScopes.every((scope) => authorizedScopes.includes(scope)))
			throw new AppError(
				400,
				"invalid_scope",
				"The requested scope exceeds the authorization.",
			);

		const revoked = await this.db.run(
			"UPDATE oauth_refresh_tokens SET revokedAt=? WHERE id=? AND revokedAt IS NULL",
			nowISO(),
			row.id,
		);
		if (!revoked.meta.changes)
			throw invalidGrant("Refresh token has already been used.");
		return this.issueTokens({
			appId: app.id,
			authorizationId: authorization.id,
			user,
			clientId: app.clientId,
			scopes: requestedScopes,
		});
	}

	/** Canonical intersection of two scope lists. */
	intersectScopes(a: readonly string[], b: readonly string[]): OAuthScope[] {
		const allowed = new Set(b.map((scope) => scope.trim()));
		return normalizeScopes(a.filter((scope) => allowed.has(scope.trim())));
	}
}
