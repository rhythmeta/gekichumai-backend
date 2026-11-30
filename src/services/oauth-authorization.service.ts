import type { Env } from "../env.js";
import { Database, nowISO } from "../db/database.js";
import { AppError, isBackupCodecError } from "../lib/errors.js";
import { randomToken, sha256Hex, sha256HexBytes } from "../lib/crypto.js";
import {
	authorizeScopes,
	backupReadScope,
	backupWriteScope,
	hasScope,
	normalizeStoredScopes,
	OAUTH_GAMES,
	type OAuthGame,
	type OAuthScope,
} from "../lib/oauth-scopes.js";
import {
	allowedProfileIds,
	hasProfileRestriction,
	normalizeProfileRestrictionsInput,
	parseProfileRestrictions,
	serializeProfileRestrictions,
	type ProfileRestrictions,
} from "../lib/oauth-restrictions.js";
import {
	createEmptyCollection,
	createEmptyCollectionItem,
	createEmptyPlayRecord,
	createEmptyProfile,
	createEmptyScore,
	decodeSnapshot,
	encodeSnapshot,
	gzipBytes,
	gunzipBytes,
	type BackupCollectionItemJson,
	type BackupCollectionJson,
	type BackupPlayRecordJson,
	type BackupScoreJson,
	type BackupSnapshotJson,
} from "../lib/backup-codec.js";
import {
	projectProfile,
	projectSnapshot,
	type BackupProfileProjection,
	type BackupSnapshotProjection,
} from "../lib/backup-projection.js";
import {
	isOobRedirectUri,
	isSafeRedirectUri,
} from "../lib/oauth-redirect-uri.js";
import {
	buildHandle,
	OAuthAppService,
	parseStringArray,
	type OAuthAppRow,
	type OAuthPublicApp,
} from "./oauth-app.service.js";
import {
	OAuthTokenService,
	PKCE_CHALLENGE_PATTERN,
	type OAuthAccessContext,
	type OAuthAuthorizationRow,
} from "./oauth-token.service.js";
import { StorageService } from "./storage.service.js";

/** Matches the read limit enforced by the OAuth backup endpoints. */
export const MAX_UNCOMPRESSED_BACKUP_BYTES = 16 * 1024 * 1024;
export const MAX_BACKUP_OBJECT_BYTES = 64 * 1024 * 1024;
export const CODE_TTL_SECONDS_FALLBACK = 600;

export type OAuthConsentApp = {
	clientId: string;
	name: string;
	description: string;
	websiteUrl: string | null;
	iconDataUrl: string | null;
	developerHandle: string;
};

export type OAuthAuthorizeInfo = {
	app: OAuthConsentApp;
	redirectUri: string;
	scopes: OAuthScope[];
	state: string | null;
	nonce: string | null;
};

export type OAuthAuthorizeQuery = {
	clientId: string;
	redirectUri: string;
	responseType: string;
	scopes: string[];
	state: string | null;
	nonce: string | null;
	codeChallenge: string;
	codeChallengeMethod: string;
};

export type OAuthConsentInput = OAuthAuthorizeQuery & {
	decision: "approve" | "deny";
	profileRestrictions?: unknown;
};

export type OAuthAuthorization = {
	id: string;
	scopes: OAuthScope[];
	profileRestrictions: ProfileRestrictions;
	createdAt: string;
	updatedAt: string;
	lastUsedAt: string | null;
	app: OAuthPublicApp;
};

export type OAuthLatestBackupProfiles = {
	game: OAuthGame;
	backupId: string;
	committedAt: string | null;
	profiles: Array<{
		id: string;
		name: string;
		playerRating: number;
		active: boolean;
	}>;
};

export type OAuthUserInfo = {
	sub: string;
	handle?: string;
	username?: string;
	username_discriminator?: string;
	/** @deprecated Use the OIDC-standard `username_discriminator` claim. */
	usernameDiscriminator?: string;
	email?: string;
	email_verified?: boolean;
	/** @deprecated Use the OIDC-standard `email_verified` claim. */
	emailVerified?: boolean;
};

export type OAuthBackupMetadata = {
	id: string;
	game: OAuthGame;
	formatVersion: number;
	size: number;
	uncompressedSize: number;
	sha256: string;
	profileCount: number;
	clientVersion: string;
	deviceName: string;
	createdAt: string;
	committedAt: string | null;
};

export type OAuthBackupSnapshotResponse = {
	backup: OAuthBackupMetadata;
	snapshot: BackupSnapshotProjection;
};

/** Summary row: public profile fields plus per-profile activity counts. */
export type OAuthBackupSummaryProfile = BackupProfileProjection & {
	scoreCount: number;
	playRecordCount: number;
	lastPlayedAt: number | null;
};

export type OAuthBackupSummaryResponse = {
	backup: OAuthBackupMetadata;
	profiles: OAuthBackupSummaryProfile[];
	collections: { collectionCount: number; itemCount: number };
};

export type OAuthBackupProfileResponse = {
	profile: BackupProfileProjection;
	scores: BackupScoreJson[];
	playRecords: BackupPlayRecordJson[];
};

export type OAuthBackupPage<T> = {
	total: number;
	limit: number;
	offset: number;
	items: T[];
};

export const OAUTH_BACKUP_SCORE_SORTS = [
	"achievement",
	"dxScore",
	"achievedAt",
] as const;
export type OAuthBackupScoreSort =
	(typeof OAUTH_BACKUP_SCORE_SORTS)[number];

export type OAuthBackupScoresQuery = {
	profileId?: string;
	limit: number;
	offset: number;
	sort: OAuthBackupScoreSort;
	order: "desc" | "asc";
};

export type OAuthBackupPlayRecordsQuery = {
	profileId?: string;
	limit: number;
	offset: number;
};

export type OAuthBackupCollectionsResponse = {
	collections: BackupCollectionJson[];
	items: BackupCollectionItemJson[];
};

export type OAuthBackupWriteInput = {
	baseBackupId: string;
	profiles?: Record<string, unknown>[] | null;
	scores?: Record<string, unknown>[] | null;
	playRecords?: Record<string, unknown>[] | null;
	collections?: Record<string, unknown>[] | null;
	collectionItems?: Record<string, unknown>[] | null;
	favoriteSongIds?: string[] | null;
	/** Never writable; any present value is rejected with `settings_not_writable`. */
	settings?: unknown;
};

type BackupRow = {
	id: string;
	userId: string;
	game: OAuthGame;
	objectKey: string;
	uploadKey: string;
	state: "pending" | "committing" | "ready" | "deleting";
	formatVersion: number;
	size: number;
	uncompressedSize: number;
	sha256: string;
	deviceName: string;
	clientVersion: string;
	profileCount: number;
	createdAt: string;
	committedAt: string | null;
	leaseUntil: string | null;
	leaseToken: string | null;
};

type AuthorizationJoinRow = OAuthAuthorizationRow & {
	clientId: string;
	appName: string;
	appDescription: string;
	appWebsiteUrl: string | null;
	appIconDataUrl: string | null;
	developerUsername: string;
	developerUsernameDiscriminator: string;
};

const AUTHORIZATION_SELECT = `SELECT a.*,
	app.clientId AS clientId,
	app.name AS appName,
	app.description AS appDescription,
	app.websiteUrl AS appWebsiteUrl,
	app.iconDataUrl AS appIconDataUrl,
	u.username AS developerUsername,
	u.usernameDiscriminator AS developerUsernameDiscriminator
	FROM oauth_authorizations a
	JOIN oauth_apps app ON app.id = a.appId
	JOIN users u ON u.id = app.developerId`;

const invalidRequest = (message: string) =>
	new AppError(400, "invalid_request", message);

const scopeRestricted = (message: string) =>
	new AppError(403, "scope_restricted", message);

const invalidProfileRestriction = (message: string) =>
	new AppError(400, "invalid_profile_restriction", message);

const buildRedirectUrl = (
	redirectUri: string,
	params: Record<string, string | null | undefined>,
): string => {
	const search = new URLSearchParams();
	for (const [key, value] of Object.entries(params))
		if (typeof value === "string") search.set(key, value);
	const query = search.toString();
	if (!query) return redirectUri;
	return `${redirectUri}${redirectUri.includes("?") ? "&" : "?"}${query}`;
};

type FieldKind = "string" | "number" | "int" | "boolean" | "stringArray";

/**
 * Whitelisted profile fields a third-party may write. Third-party service
 * identifiers (`dfUsername`, `lastImport*`, `avatarUrl`, `avatar`,
 * `sgwcmaidBinding`) are never writable and always come from the baseline.
 */
const PROFILE_FIELDS: Record<string, FieldKind> = {
	id: "string",
	name: "string",
	server: "string",
	active: "boolean",
	createdAt: "int",
	playerRating: "int",
	plate: "string",
	b35Count: "int",
	b15Count: "int",
	b35RecLimit: "int",
	b15RecLimit: "int",
	title: "string",
};

const SCORE_FIELDS: Record<string, FieldKind> = {
	profileId: "string",
	chartKey: "string",
	achievement: "number",
	rank: "string",
	dxScore: "int",
	fc: "string",
	fs: "string",
	achievedAt: "int",
	score: "int",
	clear: "string",
	songId: "string",
};

const COLLECTION_FIELDS: Record<string, FieldKind> = {
	id: "string",
	name: "string",
	sortIndex: "int",
	createdAt: "int",
	updatedAt: "int",
};

const COLLECTION_ITEM_FIELDS: Record<string, FieldKind> = {
	id: "string",
	collectionId: "string",
	songId: "string",
	chartType: "string",
	difficulty: "string",
	position: "int",
	createdAt: "int",
	updatedAt: "int",
};

const asRecord = (
	value: unknown,
	label: string,
): Record<string, unknown> => {
	if (!value || typeof value !== "object" || Array.isArray(value))
		throw invalidRequest(`${label} must be an object.`);
	return value as Record<string, unknown>;
};

const isProvided = (value: unknown): boolean =>
	value !== undefined && value !== null;

const applyFields = <T extends object>(
	target: T,
	source: Record<string, unknown>,
	spec: Record<string, FieldKind>,
	label: string,
): T => {
	const record = target as unknown as Record<string, unknown>;
	for (const [key, kind] of Object.entries(spec)) {
		if (!Object.prototype.hasOwnProperty.call(source, key)) continue;
		const value = source[key];
		if (value === undefined) continue;
		if (kind === "stringArray") {
			if (
				!Array.isArray(value) ||
				value.some((item) => typeof item !== "string")
			)
				throw invalidRequest(`${label}.${key} must be an array of strings.`);
			record[key] = [...(value as string[])];
			continue;
		}
		if (kind === "string") {
			if (typeof value !== "string")
				throw invalidRequest(`${label}.${key} must be a string.`);
			record[key] = value;
			continue;
		}
		if (kind === "boolean") {
			if (typeof value !== "boolean")
				throw invalidRequest(`${label}.${key} must be a boolean.`);
			record[key] = value;
			continue;
		}
		if (typeof value !== "number" || !Number.isFinite(value))
			throw invalidRequest(`${label}.${key} must be a number.`);
		record[key] = kind === "int" ? Math.trunc(value) : value;
	}
	return target;
};

export class OAuthAuthorizationService {
	constructor(
		private readonly db: Database,
		private readonly env: Env,
		private readonly storage: StorageService,
		private readonly apps: OAuthAppService,
		private readonly tokens: OAuthTokenService,
	) {}

	private async resolveConsentApp(
		clientId: string,
	): Promise<{ app: OAuthAppRow; developerHandle: string }> {
		const found = await this.apps.findByClientIdWithDeveloper(clientId);
		if (!found)
			throw new AppError(404, "app_not_found", "Application not found.");
		if (found.app.status !== "approved")
			throw new AppError(
				400,
				"app_not_available",
				"Application is not approved.",
			);
		return found;
	}

	private assertRedirectUri(app: OAuthAppRow, redirectUri: string) {
		if (!parseStringArray(app.redirectUris).includes(redirectUri))
			throw new AppError(
				400,
				"invalid_redirect_uri",
				"redirect_uri does not match a registered redirect URI.",
			);
		// Defence in depth: never hand an executable scheme to the dashboard,
		// even if such a URI predates the registration-time validation.
		if (!isSafeRedirectUri(redirectUri))
			throw new AppError(
				400,
				"invalid_redirect_uri",
				"redirect_uri uses an unsupported scheme.",
			);
	}

	private assertPkce(codeChallenge: string, method: string) {
		if (method !== "S256")
			throw invalidRequest("Only the S256 PKCE method is supported.");
		if (!PKCE_CHALLENGE_PATTERN.test(codeChallenge))
			throw invalidRequest(
				"code_challenge must be a 43-character base64url string.",
			);
	}

	private async validateConsent(
		input: OAuthAuthorizeQuery,
	): Promise<{
		app: OAuthAppRow;
		developerHandle: string;
		scopes: OAuthScope[];
	}> {
		if (input.responseType !== "code")
			throw invalidRequest("response_type must be code.");
		const { app, developerHandle } = await this.resolveConsentApp(
			input.clientId,
		);
		this.assertRedirectUri(app, input.redirectUri);
		const scopes = authorizeScopes(
			input.scopes,
			parseStringArray(app.scopes),
		);
		this.assertPkce(input.codeChallenge, input.codeChallengeMethod);
		return { app, developerHandle, scopes };
	}

	async getAuthorizeInfo(
		input: OAuthAuthorizeQuery,
	): Promise<OAuthAuthorizeInfo> {
		const { app, developerHandle, scopes } =
			await this.validateConsent(input);
		return {
			app: {
				clientId: app.clientId,
				name: app.name,
				description: app.description,
				websiteUrl: app.websiteUrl,
				iconDataUrl: app.iconDataUrl,
				developerHandle,
			},
			redirectUri: input.redirectUri,
			scopes,
			state: input.state,
			nonce: input.nonce,
		};
	}

	async consent(
		userId: string,
		input: OAuthConsentInput,
	): Promise<{ redirectUrl: string | null; code?: string }> {
		const { app, scopes } = await this.validateConsent(input);
		// OOB：不跳转，把授权码直接交给调用方（dashboard 展示给用户手动复制）
		const oob = isOobRedirectUri(input.redirectUri);
		if (input.decision === "deny")
			return oob
				? { redirectUrl: null }
				: {
						redirectUrl: buildRedirectUrl(input.redirectUri, {
							error: "access_denied",
							state: input.state,
						}),
					};
		const restrictions = normalizeProfileRestrictionsInput(
			input.profileRestrictions,
		);
		await this.validateProfileRestrictions(userId, restrictions);
		const now = nowISO();
		await this.db.run(
			`INSERT INTO oauth_authorizations(id,appId,userId,scopes,profileRestrictions,createdAt,updatedAt,lastUsedAt)
			VALUES(?,?,?,?,?,?,?,NULL)
			ON CONFLICT(appId,userId) DO UPDATE SET scopes=excluded.scopes,profileRestrictions=excluded.profileRestrictions,updatedAt=excluded.updatedAt`,
			crypto.randomUUID(),
			app.id,
			userId,
			JSON.stringify(scopes),
			serializeProfileRestrictions(restrictions),
			now,
			now,
		);
		const authorization = await this.db.get<OAuthAuthorizationRow>(
			"SELECT * FROM oauth_authorizations WHERE appId=? AND userId=?",
			app.id,
			userId,
		);
		if (!authorization)
			throw new AppError(500, "internal_error", "Authorization failed.");
		const code = randomToken(32);
		const ttl = this.env.OAUTH_CODE_TTL_SECONDS;
		await this.db.run(
			`INSERT INTO oauth_authorization_codes(id,appId,authorizationId,userId,codeHash,redirectUri,codeChallenge,scopes,profileRestrictions,nonce,expiresAt,createdAt,consumedAt)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL)`,
			crypto.randomUUID(),
			app.id,
			authorization.id,
			userId,
			await sha256Hex(code),
			input.redirectUri,
			input.codeChallenge,
			JSON.stringify(scopes),
			serializeProfileRestrictions(restrictions),
			input.nonce,
			new Date(Date.now() + ttl * 1000).toISOString(),
			now,
		);
		if (oob) return { redirectUrl: null, code };
		return {
			redirectUrl: buildRedirectUrl(input.redirectUri, {
				code,
				state: input.state,
			}),
		};
	}

	async listAuthorizations(
		userId: string,
	): Promise<{ authorizations: OAuthAuthorization[] }> {
		const rows = await this.db.all<AuthorizationJoinRow>(
			`${AUTHORIZATION_SELECT} WHERE a.userId=? ORDER BY a.createdAt DESC, a.id DESC`,
			userId,
		);
		return { authorizations: rows.map(serializeAuthorization) };
	}

	private async ownedAuthorization(
		userId: string,
		authorizationId: string,
	): Promise<OAuthAuthorizationRow> {
		const row = await this.db.get<OAuthAuthorizationRow>(
			"SELECT * FROM oauth_authorizations WHERE id=? AND userId=?",
			authorizationId,
			userId,
		);
		if (!row)
			throw new AppError(
				404,
				"authorization_not_found",
				"Authorization not found.",
			);
		return row;
	}

	private async serializeAuthorizationById(
		userId: string,
		authorizationId: string,
	): Promise<OAuthAuthorization> {
		const row = await this.db.get<AuthorizationJoinRow>(
			`${AUTHORIZATION_SELECT} WHERE a.id=? AND a.userId=?`,
			authorizationId,
			userId,
		);
		if (!row)
			throw new AppError(
				404,
				"authorization_not_found",
				"Authorization not found.",
			);
		return serializeAuthorization(row);
	}

	async updateProfileRestrictions(
		userId: string,
		authorizationId: string,
		input: unknown,
	): Promise<{ authorization: OAuthAuthorization }> {
		await this.ownedAuthorization(userId, authorizationId);
		const restrictions = normalizeProfileRestrictionsInput(input);
		await this.validateProfileRestrictions(userId, restrictions);
		await this.db.run(
			"UPDATE oauth_authorizations SET profileRestrictions=?,updatedAt=? WHERE id=? AND userId=?",
			serializeProfileRestrictions(restrictions),
			nowISO(),
			authorizationId,
			userId,
		);
		return {
			authorization: await this.serializeAuthorizationById(
				userId,
				authorizationId,
			),
		};
	}

	async revoke(
		userId: string,
		authorizationId: string,
	): Promise<{ revoked: true }> {
		await this.ownedAuthorization(userId, authorizationId);
		await this.db.batch([
			this.db.statement(
				"DELETE FROM oauth_refresh_tokens WHERE authorizationId=?",
				authorizationId,
			),
			this.db.statement(
				"DELETE FROM oauth_authorization_codes WHERE authorizationId=?",
				authorizationId,
			),
			this.db.statement(
				"DELETE FROM oauth_authorizations WHERE id=? AND userId=?",
				authorizationId,
				userId,
			),
		]);
		return { revoked: true };
	}

	async latestBackupProfiles(
		userId: string,
		game: OAuthGame,
	): Promise<OAuthLatestBackupProfiles> {
		const latest = await this.loadLatestBackup(userId, game);
		if (!latest)
			throw new AppError(404, "backup_not_found", "Backup not found.");
		return {
			game,
			backupId: latest.row.id,
			committedAt: latest.row.committedAt,
			profiles: latest.snapshot.profiles.map((profile) => ({
				id: profile.id,
				name: profile.name,
				playerRating: profile.playerRating,
				active: profile.active,
			})),
		};
	}

	/** Validates restriction ids against the user's latest backups. */
	async validateProfileRestrictions(
		userId: string,
		restrictions: ProfileRestrictions,
	) {
		for (const game of OAUTH_GAMES) {
			const ids = restrictions[game];
			if (!ids || ids.length === 0) continue;
			const latest = await this.loadLatestBackup(userId, game);
			if (!latest)
				throw invalidProfileRestriction(
					`No ${game} backup exists to validate the profile restriction.`,
				);
			const available = new Set(
				latest.snapshot.profiles.map((profile) => profile.id),
			);
			for (const id of ids)
				if (!available.has(id))
					throw invalidProfileRestriction(
						`Profile ${id} does not exist in the latest ${game} backup.`,
					);
		}
	}

	async userinfo(context: OAuthAccessContext): Promise<OAuthUserInfo> {
		const canOpenId = hasScope(context.scopes, "openid");
		const canProfile = hasScope(context.scopes, "profile");
		if (!canOpenId && !canProfile)
			throw new AppError(
				403,
				"insufficient_scope",
				"The openid or profile scope is required.",
			);
		const user = await this.db.get<{
			id: string;
			email: string;
			username: string;
			usernameDiscriminator: string;
			emailVerifiedAt: string | null;
		}>(
			"SELECT id,email,username,usernameDiscriminator,emailVerifiedAt FROM users WHERE id=?",
			context.userId,
		);
		if (!user)
			throw new AppError(401, "invalid_token", "The user no longer exists.");
		await this.tokens.touchAuthorization(context);
		if (!canProfile) return { sub: user.id };
		return {
			sub: user.id,
			handle: buildHandle(user.username, user.usernameDiscriminator),
			username: user.username,
			username_discriminator: user.usernameDiscriminator,
			usernameDiscriminator: user.usernameDiscriminator,
			email: user.email,
			email_verified: Boolean(user.emailVerifiedAt),
			emailVerified: Boolean(user.emailVerifiedAt),
		};
	}

	/**
	 * Shared read path for every backup read endpoint: scope check, latest ready
	 * backup decode (16 MiB cap) and the authorization's profile allow-list.
	 */
	private async loadReadableBackup(
		context: OAuthAccessContext,
		game: OAuthGame,
	): Promise<{
		row: BackupRow;
		snapshot: BackupSnapshotJson;
		allowed: Set<string> | null;
	}> {
		const scope = backupReadScope(game);
		if (!hasScope(context.scopes, scope))
			throw new AppError(
				403,
				"insufficient_scope",
				`The ${scope} scope is required.`,
			);
		const latest = await this.loadLatestBackup(context.userId, game);
		if (!latest)
			throw new AppError(404, "backup_not_found", "Backup not found.");
		await this.tokens.touchAuthorization(context);
		return {
			row: latest.row,
			snapshot: latest.snapshot,
			allowed: allowedProfileIds(context.profileRestrictions, game),
		};
	}

	async readLatestBackup(
		context: OAuthAccessContext,
		game: OAuthGame,
	): Promise<OAuthBackupSnapshotResponse> {
		const { row, snapshot, allowed } = await this.loadReadableBackup(
			context,
			game,
		);
		// Settings and third-party service identifiers never leave the backend.
		return {
			backup: serializeBackup(row),
			snapshot: projectSnapshot(snapshot, allowed),
		};
	}

	async readBackupSummary(
		context: OAuthAccessContext,
		game: OAuthGame,
	): Promise<OAuthBackupSummaryResponse> {
		const { row, snapshot, allowed } = await this.loadReadableBackup(
			context,
			game,
		);
		const scoreCounts = new Map<string, number>();
		for (const score of snapshot.scores)
			scoreCounts.set(
				score.profileId,
				(scoreCounts.get(score.profileId) ?? 0) + 1,
			);
		const playRecordCounts = new Map<string, number>();
		const lastPlayedAt = new Map<string, number>();
		for (const record of snapshot.playRecords) {
			const profileId = record.result.profileId;
			playRecordCounts.set(
				profileId,
				(playRecordCounts.get(profileId) ?? 0) + 1,
			);
			const achievedAt = record.result.achievedAt;
			const previous = lastPlayedAt.get(profileId);
			if (previous === undefined || achievedAt > previous)
				lastPlayedAt.set(profileId, achievedAt);
		}
		return {
			backup: serializeBackup(row),
			profiles: snapshot.profiles
				.filter((profile) => !allowed || allowed.has(profile.id))
				.map((profile) => ({
					...projectProfile(profile),
					scoreCount: scoreCounts.get(profile.id) ?? 0,
					playRecordCount: playRecordCounts.get(profile.id) ?? 0,
					lastPlayedAt: lastPlayedAt.get(profile.id) ?? null,
				})),
			collections: allowed
				? { collectionCount: 0, itemCount: 0 }
				: {
						collectionCount: snapshot.collections.length,
						itemCount: snapshot.collectionItems.length,
					},
		};
	}

	async readBackupProfile(
		context: OAuthAccessContext,
		game: OAuthGame,
		profileId: string,
	): Promise<OAuthBackupProfileResponse> {
		const { snapshot, allowed } = await this.loadReadableBackup(
			context,
			game,
		);
		this.assertReadableProfile(snapshot, allowed, profileId);
		const profile = snapshot.profiles.find((item) => item.id === profileId);
		if (!profile)
			throw new AppError(
				404,
				"profile_not_found",
				"Profile not found.",
			);
		return {
			profile: projectProfile(profile),
			scores: snapshot.scores.filter(
				(score) => score.profileId === profileId,
			),
			playRecords: snapshot.playRecords.filter(
				(record) => record.result.profileId === profileId,
			),
		};
	}

	async readBackupScores(
		context: OAuthAccessContext,
		game: OAuthGame,
		query: OAuthBackupScoresQuery,
	): Promise<OAuthBackupPage<BackupScoreJson>> {
		const { snapshot, allowed } = await this.loadReadableBackup(
			context,
			game,
		);
		this.assertReadableProfile(snapshot, allowed, query.profileId);
		const scores = snapshot.scores.filter(
			(score) =>
				(query.profileId === undefined ||
					score.profileId === query.profileId) &&
				(allowed === null || allowed.has(score.profileId)),
		);
		const direction = query.order === "asc" ? 1 : -1;
		const sortKey = query.sort;
		scores.sort(
			(a, b) => (a[sortKey] - b[sortKey]) * direction,
		);
		return {
			total: scores.length,
			limit: query.limit,
			offset: query.offset,
			items: scores.slice(query.offset, query.offset + query.limit),
		};
	}

	async readBackupPlayRecords(
		context: OAuthAccessContext,
		game: OAuthGame,
		query: OAuthBackupPlayRecordsQuery,
	): Promise<OAuthBackupPage<BackupPlayRecordJson>> {
		const { snapshot, allowed } = await this.loadReadableBackup(
			context,
			game,
		);
		this.assertReadableProfile(snapshot, allowed, query.profileId);
		const records = snapshot.playRecords
			.filter(
				(record) =>
					(query.profileId === undefined ||
						record.result.profileId === query.profileId) &&
					(allowed === null ||
						allowed.has(record.result.profileId)),
			)
			.sort((a, b) => b.result.achievedAt - a.result.achievedAt);
		return {
			total: records.length,
			limit: query.limit,
			offset: query.offset,
			items: records.slice(
				query.offset,
				query.offset + query.limit,
			),
		};
	}

	async readBackupCollections(
		context: OAuthAccessContext,
		game: OAuthGame,
	): Promise<OAuthBackupCollectionsResponse> {
		const { snapshot, allowed } = await this.loadReadableBackup(
			context,
			game,
		);
		if (allowed)
			throw new AppError(
				403,
				"scope_restricted",
				"Collections are not available while profile restrictions are active.",
			);
		return {
			collections: snapshot.collections,
			items: snapshot.collectionItems,
		};
	}

	/** Rejects profiles outside the authorization before leaking existence. */
	private assertReadableProfile(
		snapshot: BackupSnapshotJson,
		allowed: Set<string> | null,
		profileId: string | undefined,
	) {
		if (profileId === undefined) return;
		if (allowed !== null && !allowed.has(profileId))
			throw new AppError(
				403,
				"profile_not_authorized",
				"This profile is outside the authorization scope.",
			);
		if (!snapshot.profiles.some((profile) => profile.id === profileId))
			throw new AppError(
				404,
				"profile_not_found",
				"Profile not found.",
			);
	}

	async writeLatestBackup(
		context: OAuthAccessContext,
		game: OAuthGame,
		input: OAuthBackupWriteInput,
	): Promise<{ backup: OAuthBackupMetadata }> {
		const scope = backupWriteScope(game);
		if (!hasScope(context.scopes, scope))
			throw new AppError(
				403,
				"insufficient_scope",
				`The ${scope} scope is required.`,
			);
		if (input.settings !== undefined)
			throw new AppError(
				400,
				"settings_not_writable",
				"Backup settings are never writable through the OAuth API.",
			);
		const latest = await this.loadLatestBackup(context.userId, game);
		if (!latest || latest.row.id !== input.baseBackupId)
			throw new AppError(
				409,
				"backup_conflict",
				"Latest backup changed; reload.",
			);
		const snapshot = latest.snapshot;
		const allowed = allowedProfileIds(
			context.profileRestrictions,
			game,
		);
		const restricted = hasProfileRestriction(
			context.profileRestrictions,
			game,
		);
		if (restricted) {
			const restrictedFields: Array<[string, unknown]> = [
				["collections", input.collections],
				["collectionItems", input.collectionItems],
				["favoriteSongIds", input.favoriteSongIds],
			];
			for (const [name, value] of restrictedFields)
				if (isProvided(value))
					throw scopeRestricted(
						`${name} cannot be written while profile restrictions are active.`,
					);
		}
		if (isProvided(input.profiles))
			this.mergeProfiles(snapshot, input.profiles!, allowed);
		if (isProvided(input.scores))
			this.mergeScores(snapshot, input.scores!, allowed);
		if (isProvided(input.playRecords))
			this.mergePlayRecords(snapshot, input.playRecords!, allowed);
		if (!restricted) {
			if (isProvided(input.collections))
				snapshot.collections = (input.collections ?? []).map((value) =>
					applyFields(
						createEmptyCollection(),
						asRecord(value, "collections[]"),
						COLLECTION_FIELDS,
						"collections[]",
					),
				);
			if (isProvided(input.collectionItems))
				snapshot.collectionItems = (input.collectionItems ?? []).map(
					(value) =>
						applyFields(
							createEmptyCollectionItem(),
							asRecord(value, "collectionItems[]"),
							COLLECTION_ITEM_FIELDS,
							"collectionItems[]",
						),
				);
			if (isProvided(input.favoriteSongIds))
				snapshot.favoriteSongIds = [...(input.favoriteSongIds ?? [])];
			// `snapshot.settings` is intentionally untouched: it always comes
			// from the baseline and is never exposed or writable via OAuth.
		}
		const encoded = encodeSnapshot(snapshot);
		if (encoded.length > MAX_UNCOMPRESSED_BACKUP_BYTES)
			throw new AppError(
				413,
				"backup_too_large",
				"Backup is too large to process.",
			);
		const compressed = await gzipBytes(encoded);
		if (compressed.length > MAX_BACKUP_OBJECT_BYTES)
			throw new AppError(413, "backup_too_large", "Backup is too large.");
		const sha256 = await sha256HexBytes(compressed);
		const now = nowISO();
		const previousCommittedAt = latest.row.committedAt
			? Date.parse(latest.row.committedAt)
			: Number.NaN;
		const committedAt = new Date(
			Math.max(
				Date.now(),
				Number.isFinite(previousCommittedAt)
					? previousCommittedAt + 1
					: Date.now(),
			),
		).toISOString();
		const id = crypto.randomUUID();
		const objectKey = `backups/${game}/${crypto.randomUUID()}.pb.gz`;
		const uploadKey = `backup-uploads/${crypto.randomUUID()}`;
		await this.storage.putBytes(objectKey, compressed, sha256);
		const deviceName = `OAuth: ${context.appName}`.slice(0, 128);
		const clientVersion = latest.snapshot.clientVersion || "oauth";
		const profileCount = snapshot.profiles.length;
		const inserted = await this.db.run(
			`INSERT INTO backups(id,userId,game,objectKey,uploadKey,state,formatVersion,size,uncompressedSize,sha256,deviceName,clientVersion,profileCount,createdAt,committedAt)
			SELECT ?,?,?,?,?,'ready',?,?,?,?,?,?,?,?,?
			WHERE (
				SELECT id FROM backups
				WHERE userId=? AND game=? AND state='ready'
				ORDER BY committedAt DESC, id DESC LIMIT 1
			)=?`,
			id,
			context.userId,
			game,
			objectKey,
			uploadKey,
			1,
			compressed.length,
			encoded.length,
			sha256,
			deviceName,
			clientVersion,
			profileCount,
			now,
			committedAt,
			context.userId,
			game,
			input.baseBackupId,
		);
		if (!inserted.meta.changes) {
			await this.storage.delete(objectKey).catch(() => undefined);
			throw new AppError(
				409,
				"backup_conflict",
				"Latest backup changed; reload.",
			);
		}
		await this.pruneReadyBackups(context.userId, game);
		const row = await this.db.get<BackupRow>(
			"SELECT * FROM backups WHERE id=?",
			id,
		);
		if (!row)
			throw new AppError(500, "internal_error", "Backup write failed.");
		await this.tokens.touchAuthorization(context);
		return { backup: serializeBackup(row) };
	}

	private mergeProfiles(
		snapshot: BackupSnapshotJson,
		provided: Record<string, unknown>[],
		allowed: Set<string> | null,
	) {
		const positions = new Map<string, number>(
			snapshot.profiles.map((profile, index) => [profile.id, index]),
		);
		for (const value of provided) {
			const source = asRecord(value, "profiles[]");
			const id = source.id;
			if (typeof id !== "string" || id.length === 0)
				throw invalidRequest("Each profile requires a string id.");
			if (allowed && !allowed.has(id))
				throw scopeRestricted(
					`Profile ${id} is outside the authorized profile list.`,
				);
			const position = positions.get(id);
			if (position === undefined) {
				if (typeof source.name !== "string" || source.name.length === 0)
					throw invalidRequest("New profiles require an id and a name.");
				const profile = applyFields(
					createEmptyProfile(),
					source,
					PROFILE_FIELDS,
					"profiles[]",
				);
				profile.id = id;
				snapshot.profiles.push(profile);
				positions.set(id, snapshot.profiles.length - 1);
			} else {
				applyFields(
					snapshot.profiles[position]!,
					source,
					PROFILE_FIELDS,
					"profiles[]",
				);
			}
		}
	}

	private mergeScores(
		snapshot: BackupSnapshotJson,
		provided: Record<string, unknown>[],
		allowed: Set<string> | null,
	) {
		const authorized = (profileId: string) =>
			allowed === null || allowed.has(profileId);
		snapshot.scores = snapshot.scores.filter(
			(score) => !authorized(score.profileId),
		);
		for (const value of provided) {
			const source = asRecord(value, "scores[]");
			const profileId = source.profileId;
			if (typeof profileId !== "string" || profileId.length === 0)
				throw invalidRequest("Each score requires a profileId.");
			if (!authorized(profileId))
				throw scopeRestricted(
					`Profile ${profileId} is outside the authorized profile list.`,
				);
			const score = applyFields(
				createEmptyScore(),
				source,
				SCORE_FIELDS,
				"scores[]",
			);
			score.profileId = profileId;
			snapshot.scores.push(score);
		}
	}

	private mergePlayRecords(
		snapshot: BackupSnapshotJson,
		provided: Record<string, unknown>[],
		allowed: Set<string> | null,
	) {
		const authorized = (profileId: string) =>
			allowed === null || allowed.has(profileId);
		snapshot.playRecords = snapshot.playRecords.filter(
			(record) => !authorized(record.result.profileId),
		);
		for (const value of provided) {
			const source = asRecord(value, "playRecords[]");
			const resultSource = asRecord(
				source.result,
				"playRecords[].result",
			);
			const profileId = resultSource.profileId;
			if (typeof profileId !== "string" || profileId.length === 0)
				throw invalidRequest(
					"Each play record requires result.profileId.",
				);
			if (!authorized(profileId))
				throw scopeRestricted(
					`Profile ${profileId} is outside the authorized profile list.`,
				);
			const record: BackupPlayRecordJson = createEmptyPlayRecord();
			if (typeof source.id === "string") record.id = source.id;
			record.result = applyFields(
				createEmptyScore(),
				resultSource,
				SCORE_FIELDS,
				"playRecords[].result",
			);
			record.result.profileId = profileId;
			snapshot.playRecords.push(record);
		}
	}

	private async loadLatestBackup(
		userId: string,
		game: OAuthGame,
	): Promise<{ row: BackupRow; snapshot: BackupSnapshotJson } | null> {
		const row = await this.db.get<BackupRow>(
			"SELECT * FROM backups WHERE userId=? AND game=? AND state='ready' ORDER BY committedAt DESC, id DESC LIMIT 1",
			userId,
			game,
		);
		if (!row) return null;
		const bytes = await this.storage.getBytes(row.objectKey);
		if (!bytes) return null;
		return { row, snapshot: await this.decodeBackupObject(bytes) };
	}

	private async decodeBackupObject(
		bytes: Uint8Array,
	): Promise<BackupSnapshotJson> {
		try {
			const raw = await gunzipBytes(bytes, MAX_UNCOMPRESSED_BACKUP_BYTES);
			return decodeSnapshot(raw);
		} catch (error) {
			if (isBackupCodecError(error)) {
				if (error.code === "backup_too_large")
					throw new AppError(
						413,
						"backup_too_large",
						"Backup is too large to process.",
					);
				throw new AppError(
					400,
					"invalid_backup",
					"Backup could not be decoded.",
				);
			}
			throw error;
		}
	}

	private async pruneReadyBackups(userId: string, game: OAuthGame) {
		const marked = await this.db.run(
			`UPDATE backups SET state='deleting' WHERE id IN (
				SELECT id FROM backups WHERE userId=? AND game=? AND state='ready'
				ORDER BY committedAt DESC, id DESC LIMIT -1 OFFSET 3)`,
			userId,
			game,
		);
		if (!marked.meta.changes) return;
		const rows = await this.db.all<BackupRow>(
			"SELECT * FROM backups WHERE userId=? AND game=? AND state='deleting'",
			userId,
			game,
		);
		for (const row of rows) {
			await this.storage.delete(row.objectKey);
			await this.db.run(
				"DELETE FROM backups WHERE id=? AND state='deleting'",
				row.id,
			);
		}
	}
}

const serializeAuthorization = (
	row: AuthorizationJoinRow,
): OAuthAuthorization => ({
	id: row.id,
	scopes: normalizeStoredScopes(parseStringArray(row.scopes)),
	profileRestrictions: parseProfileRestrictions(row.profileRestrictions),
	createdAt: row.createdAt,
	updatedAt: row.updatedAt,
	lastUsedAt: row.lastUsedAt,
	app: {
		id: row.appId,
		clientId: row.clientId,
		name: row.appName,
		description: row.appDescription,
		websiteUrl: row.appWebsiteUrl,
		iconDataUrl: row.appIconDataUrl,
		developerHandle: buildHandle(
			row.developerUsername,
			row.developerUsernameDiscriminator,
		),
	},
});

const serializeBackup = (row: BackupRow): OAuthBackupMetadata => ({
	id: row.id,
	game: row.game,
	formatVersion: row.formatVersion,
	size: row.size,
	uncompressedSize: row.uncompressedSize,
	sha256: row.sha256,
	profileCount: row.profileCount,
	clientVersion: row.clientVersion,
	deviceName: row.deviceName,
	createdAt: row.createdAt,
	committedAt: row.committedAt,
});
