import type { Env } from "../env.js";
import { Database, nowISO, type User } from "../db/database.js";
import { AppError } from "../lib/errors.js";
import { randomToken, sha256Hex } from "../lib/crypto.js";
import {
	authorizeScopes,
	normalizeStoredScopes,
	parseScopeString,
	type OAuthScope,
} from "../lib/oauth-scopes.js";
import {
	normalizeProfileRestrictionsInput,
	serializeProfileRestrictions,
} from "../lib/oauth-restrictions.js";
import {
	parseStringArray,
	OAuthAppService,
	type OAuthAppRow,
} from "./oauth-app.service.js";
import { OAuthAuthorizationService } from "./oauth-authorization.service.js";
import {
	invalidGrant,
	invalidRequest,
	OAuthTokenService,
	type OAuthAuthorizationRow,
	type OAuthTokenResponse,
} from "./oauth-token.service.js";

/** RFC 8628 device-code grant type identifier. */
export const DEVICE_CODE_GRANT_TYPE =
	"urn:ietf:params:oauth:grant-type:device_code";

/** No I/O/0/1 so codes stay readable when typed from a screen. */
const USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const USER_CODE_LENGTH = 8;
const MAX_INTERVAL_SECONDS = 60;
const INTERVAL_BACKOFF_SECONDS = 5;
const CLEANUP_GRACE_MS = 86_400_000;
const MAX_USER_CODE_ATTEMPTS = 10;

export type OAuthDeviceStatus = "pending" | "approved" | "denied";

export type OAuthDeviceCodeRow = {
	id: string;
	appId: string;
	deviceCodeHash: string;
	userCode: string;
	scopes: string;
	nonce: string | null;
	status: "pending" | "approved" | "denied" | "consumed";
	userId: string | null;
	authorizationId: string | null;
	intervalSeconds: number;
	lastPolledAt: string | null;
	expiresAt: string;
	createdAt: string;
	approvedAt: string | null;
	deniedAt: string | null;
	consumedAt: string | null;
};

export type OAuthDeviceAuthorizationResponse = {
	device_code: string;
	user_code: string;
	verification_uri: string;
	verification_uri_complete: string;
	expires_in: number;
	interval: number;
};

export type OAuthDeviceVerification = {
	userCode: string;
	status: OAuthDeviceStatus;
	expiresAt: string;
	createdAt: string;
	app: {
		clientId: string;
		name: string;
		description: string;
		websiteUrl: string | null;
		iconDataUrl: string | null;
		developerHandle: string;
	};
	scopes: OAuthScope[];
};

export type OAuthDeviceAuthorizeResult = {
	status: "approved" | "denied";
	userCode: string;
};

const formatUserCode = (compact: string): string =>
	`${compact.slice(0, 4)}-${compact.slice(4)}`;

/**
 * Normalizes user input for lookups: strips spaces/hyphens, upper-cases, then
 * re-formats as `XXXX-XXXX`. Returns null for malformed input.
 */
export const normalizeUserCode = (input: string): string | null => {
	const compact = input.replace(/[\s-]+/gu, "").toUpperCase();
	if (compact.length !== USER_CODE_LENGTH) return null;
	for (const char of compact)
		if (!USER_CODE_ALPHABET.includes(char)) return null;
	return formatUserCode(compact);
};

const generateUserCode = (): string => {
	const bytes = crypto.getRandomValues(new Uint8Array(USER_CODE_LENGTH));
	let compact = "";
	for (const byte of bytes)
		compact += USER_CODE_ALPHABET[byte % USER_CODE_ALPHABET.length];
	return formatUserCode(compact);
};

const isUniqueConstraintError = (error: unknown): boolean =>
	error instanceof Error && /UNIQUE constraint failed/iu.test(error.message);

export class OAuthDeviceService {
	constructor(
		private readonly db: Database,
		private readonly env: Env,
		private readonly tokens: OAuthTokenService,
		private readonly apps: OAuthAppService,
		private readonly authorizations: OAuthAuthorizationService,
	) {}

	private verificationUri(): string {
		return `${this.env.APP_PUBLIC_URL.replace(/\/+$/u, "")}/oauth/device`;
	}

	private async loadRowByUserCode(
		userCodeInput: string,
	): Promise<OAuthDeviceCodeRow> {
		const normalized = normalizeUserCode(userCodeInput);
		if (!normalized)
			throw new AppError(
				404,
				"device_code_not_found",
				"Device code not found.",
			);
		const row = await this.db.get<OAuthDeviceCodeRow>(
			"SELECT * FROM oauth_device_codes WHERE userCode=?",
			normalized,
		);
		if (!row)
			throw new AppError(
				404,
				"device_code_not_found",
				"Device code not found.",
			);
		return row;
	}

	private async requireApprovedApp(
		appId: string,
	): Promise<{ app: OAuthAppRow; developerHandle: string }> {
		const found = await this.apps.findByIdWithDeveloper(appId);
		if (!found)
			throw new AppError(
				404,
				"device_code_not_found",
				"Device code not found.",
			);
		if (found.app.status !== "approved")
			throw new AppError(
				400,
				"app_not_available",
				"Application is not approved.",
			);
		return found;
	}

	private assertNotExpired(row: OAuthDeviceCodeRow) {
		if (Date.parse(row.expiresAt) <= Date.now())
			throw new AppError(
				400,
				"device_code_expired",
				"This device code has expired.",
			);
	}

	private async insertDeviceCode(input: {
		appId: string;
		deviceCodeHash: string;
		scopes: readonly OAuthScope[];
		nonce: string | null;
		intervalSeconds: number;
		expiresAt: string;
		createdAt: string;
	}): Promise<string> {
		for (let attempt = 0; attempt < MAX_USER_CODE_ATTEMPTS; attempt += 1) {
			const userCode = generateUserCode();
			try {
				await this.db.run(
					`INSERT INTO oauth_device_codes(id,appId,deviceCodeHash,userCode,scopes,nonce,status,intervalSeconds,expiresAt,createdAt)
					VALUES(?,?,?,?,?,?,'pending',?,?,?)`,
					crypto.randomUUID(),
					input.appId,
					input.deviceCodeHash,
					userCode,
					JSON.stringify(input.scopes),
					input.nonce,
					input.intervalSeconds,
					input.expiresAt,
					input.createdAt,
				);
				return userCode;
			} catch (error) {
				if (!isUniqueConstraintError(error)) throw error;
			}
		}
		throw new AppError(
			500,
			"internal_error",
			"Could not allocate a unique device code.",
		);
	}

	async start(input: {
		clientId: string | null;
		clientSecret: string | null;
		scope: string | null;
		nonce?: string | null;
	}): Promise<OAuthDeviceAuthorizationResponse> {
		const nonce = input.nonce?.trim() ?? null;
		if (nonce !== null && nonce.length === 0)
			throw invalidRequest("nonce must be 1-512 characters.");
		if (nonce !== null && nonce.length > 512)
			throw invalidRequest("nonce must be 1-512 characters.");
		const app = await this.tokens.authenticateClient(
			input.clientId,
			input.clientSecret,
		);
		if (app.status !== "approved")
			throw new AppError(
				400,
				"app_not_available",
				"Application is not approved.",
			);
		const appScopes = normalizeStoredScopes(parseStringArray(app.scopes));
		const scopes = input.scope
			? authorizeScopes(parseScopeString(input.scope), appScopes)
			: appScopes;
		if (scopes.length === 0)
			throw new AppError(
				400,
				"invalid_scope",
				"The application has no approved scopes.",
			);
		const deviceCode = randomToken(48);
		const createdAt = nowISO();
		const expiresIn = this.env.OAUTH_DEVICE_CODE_TTL_SECONDS;
		const interval = this.env.OAUTH_DEVICE_INTERVAL_SECONDS;
		const userCode = await this.insertDeviceCode({
			appId: app.id,
			deviceCodeHash: await sha256Hex(deviceCode),
			scopes,
			nonce,
			intervalSeconds: interval,
			expiresAt: new Date(
				Date.now() + expiresIn * 1000,
			).toISOString(),
			createdAt,
		});
		const verificationUri = this.verificationUri();
		return {
			device_code: deviceCode,
			user_code: userCode,
			verification_uri: verificationUri,
			verification_uri_complete: `${verificationUri}?user_code=${encodeURIComponent(userCode)}`,
			expires_in: expiresIn,
			interval,
		};
	}

	async verify(userCodeInput: string): Promise<OAuthDeviceVerification> {
		const row = await this.loadRowByUserCode(userCodeInput);
		if (row.status === "consumed")
			throw new AppError(
				409,
				"device_code_already_used",
				"This device code has already been used.",
			);
		this.assertNotExpired(row);
		const { app, developerHandle } = await this.requireApprovedApp(row.appId);
		return {
			userCode: row.userCode,
			status: row.status,
			expiresAt: row.expiresAt,
			createdAt: row.createdAt,
			app: {
				clientId: app.clientId,
				name: app.name,
				description: app.description,
				websiteUrl: app.websiteUrl,
				iconDataUrl: app.iconDataUrl,
				developerHandle,
			},
			scopes: normalizeStoredScopes(parseStringArray(row.scopes)),
		};
	}

	async authorize(
		userId: string,
		input: {
			userCode: string;
			decision: "approve" | "deny";
			profileRestrictions?: unknown;
		},
	): Promise<OAuthDeviceAuthorizeResult> {
		const row = await this.loadRowByUserCode(input.userCode);
		if (row.status === "consumed")
			throw new AppError(
				409,
				"device_code_already_used",
				"This device code has already been used.",
			);
		if (row.status !== "pending")
			throw new AppError(
				409,
				"device_code_already_used",
				"This device code has already been processed.",
			);
		this.assertNotExpired(row);
		const { app } = await this.requireApprovedApp(row.appId);
		const now = nowISO();
		if (input.decision === "deny") {
			const denied = await this.db.run(
				"UPDATE oauth_device_codes SET status='denied',deniedAt=? WHERE id=? AND status='pending'",
				now,
				row.id,
			);
			if (!denied.meta.changes)
				throw new AppError(
					409,
					"device_code_already_used",
					"This device code has already been processed.",
				);
			return { status: "denied", userCode: row.userCode };
		}
		const restrictions = normalizeProfileRestrictionsInput(
			input.profileRestrictions,
		);
		await this.authorizations.validateProfileRestrictions(
			userId,
			restrictions,
		);
		const appScopes = normalizeStoredScopes(parseStringArray(app.scopes));
		const scopes = this.tokens.intersectScopes(
			parseStringArray(row.scopes),
			appScopes,
		);
		if (scopes.length === 0)
			throw new AppError(
				400,
				"invalid_scope",
				"The application no longer approves the requested scopes.",
			);
		// Claim the code first: only one concurrent approver may win, and a loser
		// must not create or overwrite an authorization row.
		const claimed = await this.db.run(
			"UPDATE oauth_device_codes SET status='approved',userId=?,approvedAt=? WHERE id=? AND status='pending'",
			userId,
			now,
			row.id,
		);
		if (claimed.meta.changes !== 1)
			throw new AppError(
				409,
				"device_code_already_used",
				"This device code has already been processed.",
			);
		try {
			await this.db.run(
				`INSERT INTO oauth_authorizations(id,appId,userId,scopes,profileRestrictions,createdAt,updatedAt,lastUsedAt)
				VALUES(?,?,?,?,?,?,?,NULL)
				ON CONFLICT(appId,userId) DO UPDATE SET scopes=excluded.scopes,profileRestrictions=excluded.profileRestrictions,updatedAt=excluded.updatedAt`,
				crypto.randomUUID(),
				row.appId,
				userId,
				JSON.stringify(scopes),
				serializeProfileRestrictions(restrictions),
				now,
				now,
			);
			const authorization = await this.db.get<OAuthAuthorizationRow>(
				"SELECT * FROM oauth_authorizations WHERE appId=? AND userId=?",
				row.appId,
				userId,
			);
			if (!authorization)
				throw new AppError(
					500,
					"internal_error",
					"Authorization failed.",
				);
			await this.db.run(
				"UPDATE oauth_device_codes SET authorizationId=? WHERE id=? AND status='approved' AND userId=?",
				authorization.id,
				row.id,
				userId,
			);
		} catch (error) {
			// Best effort: release the claim so the user (or another user) can
			// retry the confirmation instead of leaving a half-approved code.
			await this.db
				.run(
					"UPDATE oauth_device_codes SET status='pending',userId=NULL,authorizationId=NULL,approvedAt=NULL WHERE id=? AND status='approved' AND userId=?",
					row.id,
					userId,
				)
				.catch(() => undefined);
			throw error;
		}
		return { status: "approved", userCode: row.userCode };
	}

	async exchange(input: {
		clientId: string | null;
		clientSecret: string | null;
		deviceCode: string | null;
	}): Promise<OAuthTokenResponse> {
		const app = await this.tokens.authenticateClient(
			input.clientId,
			input.clientSecret,
		);
		if (!input.deviceCode)
			throw invalidRequest("device_code is required.");
		const row = await this.db.get<OAuthDeviceCodeRow>(
			"SELECT * FROM oauth_device_codes WHERE deviceCodeHash=?",
			await sha256Hex(input.deviceCode),
		);
		if (!row || row.appId !== app.id)
			throw invalidGrant("Device code is invalid.");
		if (app.status !== "approved")
			throw invalidGrant("Application is not approved.");
		if (row.status === "consumed")
			throw invalidGrant("Device code has already been used.");
		if (Date.parse(row.expiresAt) <= Date.now())
			throw new AppError(400, "expired_token", "Device code has expired.");
		if (row.status === "denied")
			throw new AppError(
				400,
				"access_denied",
				"The user denied the authorization request.",
			);
		if (row.status === "pending") {
			const now = Date.now();
			const lastPolled = row.lastPolledAt
				? Date.parse(row.lastPolledAt)
				: 0;
			const polledAt = new Date(now).toISOString();
			if (lastPolled && now - lastPolled < row.intervalSeconds * 1000) {
				const nextInterval = Math.min(
					row.intervalSeconds + INTERVAL_BACKOFF_SECONDS,
					MAX_INTERVAL_SECONDS,
				);
				await this.db.run(
					"UPDATE oauth_device_codes SET intervalSeconds=?,lastPolledAt=? WHERE id=?",
					nextInterval,
					polledAt,
					row.id,
				);
				throw new AppError(
					400,
					"slow_down",
					"Polling is too frequent; slow down.",
				);
			}
			await this.db.run(
				"UPDATE oauth_device_codes SET lastPolledAt=? WHERE id=?",
				polledAt,
				row.id,
			);
			throw new AppError(
				400,
				"authorization_pending",
				"The user has not approved the request yet.",
			);
		}
		// The code is claimed slightly before its authorization id is written back;
		// report that millisecond window as "pending" instead of a terminal error.
		if (row.status === "approved" && !row.authorizationId)
			throw new AppError(
				400,
				"authorization_pending",
				"The user has not approved the request yet.",
			);
		assertApprovedWithAuthorization(row);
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
		const user: User = await this.tokens.requireActiveUser(row.userId);
		const scopes = this.tokens.intersectScopes(
			this.tokens.intersectScopes(
				parseStringArray(row.scopes),
				parseStringArray(authorization.scopes),
			),
			parseStringArray(app.scopes),
		);
		if (scopes.length === 0)
			throw invalidGrant("The authorization was revoked.");
		const consumed = await this.db.run(
			"UPDATE oauth_device_codes SET status='consumed',consumedAt=? WHERE id=? AND status='approved'",
			nowISO(),
			row.id,
		);
		if (!consumed.meta.changes)
			throw invalidGrant("Device code has already been used.");
		return this.tokens.issueTokens({
			appId: app.id,
			authorizationId: authorization.id,
			user,
			clientId: app.clientId,
			scopes,
			...(row.nonce ? { idTokenClaims: { nonce: row.nonce } } : {}),
		});
	}

	/** Deletes device codes that expired more than a day ago. */
	async cleanup(): Promise<{ deleted: number }> {
		const cutoff = new Date(Date.now() - CLEANUP_GRACE_MS).toISOString();
		const result = await this.db.run(
			"DELETE FROM oauth_device_codes WHERE expiresAt<?",
			cutoff,
		);
		return { deleted: result.meta.changes };
	}
}

/** Narrowing helper: approved device rows must reference user + authorization. */
function assertApprovedWithAuthorization(
	row: OAuthDeviceCodeRow,
): asserts row is OAuthDeviceCodeRow & {
	status: "approved";
	userId: string;
	authorizationId: string;
} {
	if (row.status !== "approved" || !row.userId || !row.authorizationId)
		throw invalidGrant("Device code is not approved.");
}
