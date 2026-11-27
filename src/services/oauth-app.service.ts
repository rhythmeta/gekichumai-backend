import { Database, nowISO, type SqlValue } from "../db/database.js";
import { randomToken } from "../lib/crypto.js";
import { AppError } from "../lib/errors.js";
import {
	normalizeScopes,
	type OAuthScope,
} from "../lib/oauth-scopes.js";

export const MAX_APPS_PER_DEVELOPER = 5;
export const MAX_REDIRECT_URIS = 5;

export type OAuthAppStatus = "pending" | "approved" | "rejected";

export type OAuthAppRow = {
	id: string;
	developerId: string;
	clientId: string;
	clientSecret: string;
	name: string;
	description: string;
	websiteUrl: string | null;
	iconDataUrl: string | null;
	redirectUris: string;
	scopes: string;
	status: OAuthAppStatus;
	reviewNote: string | null;
	reviewedBy: string | null;
	reviewedAt: string | null;
	createdAt: string;
	updatedAt: string;
};

export type OAuthApp = {
	id: string;
	clientId: string;
	clientSecret: string;
	name: string;
	description: string;
	websiteUrl: string | null;
	iconDataUrl: string | null;
	redirectUris: string[];
	scopes: OAuthScope[];
	status: OAuthAppStatus;
	reviewNote: string | null;
	reviewedAt: string | null;
	createdAt: string;
	updatedAt: string;
};

export type OAuthAppReviewEntry = {
	decision: "approved" | "rejected";
	note: string | null;
	reviewerHandle: string | null;
	createdAt: string;
};

export type OAuthAdminReviewApp = Omit<OAuthApp, "clientSecret"> & {
	developer: { id: string; handle: string; email: string };
	reviewedByHandle: string | null;
	/** Latest 10 review records for this application, newest first. */
	reviews: OAuthAppReviewEntry[];
};

export type OAuthReviewHistoryQuery = {
	status: "all" | "approved" | "rejected";
	limit: number;
	offset: number;
};

export type OAuthReviewHistory = {
	apps: OAuthAdminReviewApp[];
	total: number;
};

export type OAuthPublicApp = {
	id: string;
	clientId: string;
	name: string;
	description: string;
	websiteUrl: string | null;
	iconDataUrl: string | null;
	developerHandle: string;
};

export type OAuthAppInput = {
	name: string;
	description: string;
	websiteUrl: string | null;
	iconDataUrl: string | null;
	redirectUris: string[];
	scopes: string[];
};

type AdminAppRow = OAuthAppRow & {
	developerEmail: string;
	developerUsername: string;
	developerUsernameDiscriminator: string;
	reviewerUsername: string | null;
	reviewerUsernameDiscriminator: string | null;
};

export const parseStringArray = (raw: string | null | undefined): string[] => {
	if (!raw) return [];
	try {
		const parsed: unknown = JSON.parse(raw);
		return Array.isArray(parsed)
			? parsed.filter((item): item is string => typeof item === "string")
			: [];
	} catch {
		return [];
	}
};

const sameStrings = (a: readonly string[], b: readonly string[]): boolean =>
	a.length === b.length && a.every((value, index) => value === b[index]);

const dedupe = (values: readonly string[]): string[] => [
	...new Set(values),
];

const normalizeWebUrl = (value: string | null | undefined): string | null => {
	const trimmed = value?.trim();
	return trimmed ? trimmed : null;
};

export const buildHandle = (
	username: string,
	discriminator: string,
): string => `${username}#${discriminator}`;

const serializeApp = (row: OAuthAppRow): OAuthApp => ({
	id: row.id,
	clientId: row.clientId,
	clientSecret: row.clientSecret,
	name: row.name,
	description: row.description,
	websiteUrl: row.websiteUrl,
	iconDataUrl: row.iconDataUrl,
	redirectUris: parseStringArray(row.redirectUris),
	scopes: normalizeScopes(parseStringArray(row.scopes)),
	status: row.status,
	reviewNote: row.reviewNote,
	reviewedAt: row.reviewedAt,
	createdAt: row.createdAt,
	updatedAt: row.updatedAt,
});

const serializeAdminApp = (
	row: AdminAppRow,
	reviews: OAuthAppReviewEntry[],
): OAuthAdminReviewApp => ({
	// Deliberately omits clientSecret: only the owning developer sees it.
	id: row.id,
	clientId: row.clientId,
	name: row.name,
	description: row.description,
	websiteUrl: row.websiteUrl,
	iconDataUrl: row.iconDataUrl,
	redirectUris: parseStringArray(row.redirectUris),
	scopes: normalizeScopes(parseStringArray(row.scopes)),
	status: row.status,
	reviewNote: row.reviewNote,
	reviewedAt: row.reviewedAt,
	createdAt: row.createdAt,
	updatedAt: row.updatedAt,
	developer: {
		id: row.developerId,
		handle: buildHandle(
			row.developerUsername,
			row.developerUsernameDiscriminator,
		),
		email: row.developerEmail,
	},
	reviewedByHandle:
		row.reviewerUsername && row.reviewerUsernameDiscriminator
			? buildHandle(
					row.reviewerUsername,
					row.reviewerUsernameDiscriminator,
				)
			: null,
	reviews,
});

type AppWithDeveloperRow = OAuthAppRow & {
	developerUsername: string;
	developerUsernameDiscriminator: string;
};

const APP_WITH_DEVELOPER_SELECT = `SELECT app.*,
	u.username AS developerUsername,
	u.usernameDiscriminator AS developerUsernameDiscriminator
	FROM oauth_apps app
	JOIN users u ON u.id = app.developerId`;

const ADMIN_APP_SELECT = `SELECT app.*,
	u.email AS developerEmail,
	u.username AS developerUsername,
	u.usernameDiscriminator AS developerUsernameDiscriminator,
	r.username AS reviewerUsername,
	r.usernameDiscriminator AS reviewerUsernameDiscriminator
	FROM oauth_apps app
	JOIN users u ON u.id = app.developerId
	LEFT JOIN users r ON r.id = app.reviewedBy`;

const normalizeInputScopes = (scopes: readonly string[]): OAuthScope[] => {
	const normalized = normalizeScopes(scopes);
	if (normalized.length === 0)
		throw new AppError(
			400,
			"invalid_scope",
			"At least one scope must be granted.",
		);
	return normalized;
};

export class OAuthAppService {
	constructor(private readonly db: Database) {}

	async listOwned(developerId: string): Promise<{ apps: OAuthApp[] }> {
		const rows = await this.db.all<OAuthAppRow>(
			"SELECT * FROM oauth_apps WHERE developerId=? ORDER BY createdAt DESC, id DESC",
			developerId,
		);
		return { apps: rows.map(serializeApp) };
	}

	async create(developerId: string, input: OAuthAppInput): Promise<OAuthApp> {
		const count = await this.db.get<{ n: number }>(
			"SELECT COUNT(*) AS n FROM oauth_apps WHERE developerId=?",
			developerId,
		);
		if ((count?.n ?? 0) >= MAX_APPS_PER_DEVELOPER)
			throw new AppError(
				429,
				"app_limit",
				`Each developer can register at most ${MAX_APPS_PER_DEVELOPER} applications.`,
			);
		const scopes = normalizeInputScopes(input.scopes);
		const now = nowISO();
		const row: OAuthAppRow = {
			id: crypto.randomUUID(),
			developerId,
			clientId: `rhy_${randomToken(16)}`,
			clientSecret: `rhys_${randomToken(32)}`,
			name: input.name,
			description: input.description,
			websiteUrl: normalizeWebUrl(input.websiteUrl),
			iconDataUrl: input.iconDataUrl,
			redirectUris: JSON.stringify(dedupe(input.redirectUris)),
			scopes: JSON.stringify(scopes),
			status: "pending",
			reviewNote: null,
			reviewedBy: null,
			reviewedAt: null,
			createdAt: now,
			updatedAt: now,
		};
		await this.db.run(
			`INSERT INTO oauth_apps(id,developerId,clientId,clientSecret,name,description,websiteUrl,iconDataUrl,redirectUris,scopes,status,reviewNote,reviewedBy,reviewedAt,createdAt,updatedAt)
			VALUES(?,?,?,?,?,?,?,?,?,?,'pending',NULL,NULL,NULL,?,?)`,
			row.id,
			row.developerId,
			row.clientId,
			row.clientSecret,
			row.name,
			row.description,
			row.websiteUrl,
			row.iconDataUrl,
			row.redirectUris,
			row.scopes,
			row.createdAt,
			row.updatedAt,
		);
		return serializeApp(row);
	}

	private async owned(developerId: string, appId: string): Promise<OAuthAppRow> {
		const row = await this.db.get<OAuthAppRow>(
			"SELECT * FROM oauth_apps WHERE id=? AND developerId=?",
			appId,
			developerId,
		);
		if (!row)
			throw new AppError(404, "app_not_found", "Application not found.");
		return row;
	}

	async update(
		developerId: string,
		appId: string,
		input: OAuthAppInput,
	): Promise<{ app: OAuthApp; submittedForReview: boolean }> {
		const row = await this.owned(developerId, appId);
		const scopes = normalizeInputScopes(input.scopes);
		const redirectUris = dedupe(input.redirectUris);
		const sensitiveChanged =
			!sameStrings(parseStringArray(row.redirectUris), redirectUris) ||
			!sameStrings(parseStringArray(row.scopes), scopes);
		const requiresReview = row.status !== "approved" || sensitiveChanged;
		const nextStatus: OAuthAppStatus = requiresReview ? "pending" : "approved";
		// Notify administrators only when this edit produces a new pending
		// submission, not on every edit of an already-pending application.
		const submittedForReview =
			nextStatus === "pending" && row.status !== "pending";
		const now = nowISO();
		await this.db.run(
			`UPDATE oauth_apps SET name=?,description=?,websiteUrl=?,iconDataUrl=?,redirectUris=?,scopes=?,status=?,
			reviewNote=CASE WHEN ? THEN NULL ELSE reviewNote END,
			reviewedBy=CASE WHEN ? THEN NULL ELSE reviewedBy END,
			reviewedAt=CASE WHEN ? THEN NULL ELSE reviewedAt END,
			updatedAt=? WHERE id=? AND developerId=?`,
			input.name,
			input.description,
			normalizeWebUrl(input.websiteUrl),
			input.iconDataUrl,
			JSON.stringify(redirectUris),
			JSON.stringify(scopes),
			nextStatus,
			requiresReview ? 1 : 0,
			requiresReview ? 1 : 0,
			requiresReview ? 1 : 0,
			now,
			appId,
			developerId,
		);
		return {
			app: serializeApp(await this.owned(developerId, appId)),
			submittedForReview,
		};
	}

	async remove(
		developerId: string,
		appId: string,
	): Promise<{ deleted: true }> {
		await this.owned(developerId, appId);
		await this.db.run(
			"DELETE FROM oauth_apps WHERE id=? AND developerId=?",
			appId,
			developerId,
		);
		return { deleted: true };
	}

	private static readonly MAX_REVIEWS_PER_APP = 10;

	async listPending(): Promise<{ apps: OAuthAdminReviewApp[] }> {
		const rows = await this.db.all<AdminAppRow>(
			`${ADMIN_APP_SELECT} WHERE app.status='pending' ORDER BY app.createdAt ASC, app.id ASC`,
		);
		return { apps: await this.withReviews(rows) };
	}

	async listHistory(
		query: OAuthReviewHistoryQuery = {
			status: "all",
			limit: 20,
			offset: 0,
		},
	): Promise<OAuthReviewHistory> {
		const conditions = ["app.reviewedAt IS NOT NULL"];
		const values: SqlValue[] = [];
		if (query.status !== "all") {
			conditions.push("app.status=?");
			values.push(query.status);
		}
		const where = conditions.join(" AND ");
		const total = await this.db.get<{ n: number }>(
			`SELECT COUNT(*) AS n FROM oauth_apps app WHERE ${where}`,
			...values,
		);
		const rows = await this.db.all<AdminAppRow>(
			`${ADMIN_APP_SELECT} WHERE ${where} ORDER BY app.reviewedAt DESC, app.id DESC LIMIT ? OFFSET ?`,
			...values,
			query.limit,
			query.offset,
		);
		return { apps: await this.withReviews(rows), total: total?.n ?? 0 };
	}

	/**
	 * Records an administrator decision. Any current status may be re-reviewed;
	 * the app row keeps the latest outcome and every decision is appended to
	 * `oauth_app_reviews` as an audit trail.
	 */
	async review(
		adminId: string,
		appId: string,
		decision: "approve" | "reject",
		note: string | null,
	): Promise<OAuthAdminReviewApp> {
		const status: OAuthAppStatus =
			decision === "approve" ? "approved" : "rejected";
		const reviewNote = note?.trim() ? note.trim() : null;
		const now = nowISO();
		const result = await this.db.run(
			"UPDATE oauth_apps SET status=?,reviewNote=?,reviewedBy=?,reviewedAt=?,updatedAt=? WHERE id=?",
			status,
			reviewNote,
			adminId,
			now,
			now,
			appId,
		);
		if (!result.meta.changes)
			throw new AppError(404, "app_not_found", "Application not found.");
		await this.db.run(
			`INSERT INTO oauth_app_reviews(id,appId,reviewerId,decision,note,createdAt)
			VALUES(?,?,?,?,?,?)`,
			crypto.randomUUID(),
			appId,
			adminId,
			status,
			reviewNote,
			now,
		);
		const row = await this.db.get<AdminAppRow>(
			`${ADMIN_APP_SELECT} WHERE app.id=?`,
			appId,
		);
		if (!row)
			throw new AppError(404, "app_not_found", "Application not found.");
		const reviews = await this.loadReviews([appId]);
		return serializeAdminApp(row, reviews.get(appId) ?? []);
	}

	private async withReviews(
		rows: readonly AdminAppRow[],
	): Promise<OAuthAdminReviewApp[]> {
		const reviews = await this.loadReviews(rows.map((row) => row.id));
		return rows.map((row) =>
			serializeAdminApp(row, reviews.get(row.id) ?? []),
		);
	}

	/** Loads the newest reviews for the given apps, capped per application. */
	private async loadReviews(
		appIds: readonly string[],
	): Promise<Map<string, OAuthAppReviewEntry[]>> {
		const result = new Map<string, OAuthAppReviewEntry[]>();
		if (appIds.length === 0) return result;
		const placeholders = appIds.map(() => "?").join(",");
		const rows = await this.db.all<{
			appId: string;
			decision: "approved" | "rejected";
			note: string | null;
			createdAt: string;
			reviewerUsername: string | null;
			reviewerUsernameDiscriminator: string | null;
		}>(
			`SELECT r.appId AS appId,r.decision AS decision,r.note AS note,r.createdAt AS createdAt,
			u.username AS reviewerUsername,u.usernameDiscriminator AS reviewerUsernameDiscriminator
			FROM oauth_app_reviews r
			LEFT JOIN users u ON u.id = r.reviewerId
			WHERE r.appId IN (${placeholders})
			ORDER BY r.createdAt DESC, r.rowid DESC`,
			...appIds,
		);
		for (const row of rows) {
			const entries = result.get(row.appId) ?? [];
			if (entries.length >= OAuthAppService.MAX_REVIEWS_PER_APP) continue;
			entries.push({
				decision: row.decision,
				note: row.note,
				reviewerHandle:
					row.reviewerUsername &&
					row.reviewerUsernameDiscriminator
						? buildHandle(
								row.reviewerUsername,
								row.reviewerUsernameDiscriminator,
							)
						: null,
				createdAt: row.createdAt,
			});
			result.set(row.appId, entries);
		}
		return result;
	}

	async findByClientId(clientId: string): Promise<OAuthAppRow | null> {
		return this.db.get<OAuthAppRow>(
			"SELECT * FROM oauth_apps WHERE clientId=?",
			clientId,
		);
	}

	async requireApprovedByClientId(clientId: string): Promise<OAuthAppRow> {
		const row = await this.findByClientId(clientId);
		if (!row)
			throw new AppError(404, "app_not_found", "Application not found.");
		if (row.status !== "approved")
			throw new AppError(
				400,
				"app_not_available",
				"Application is not approved.",
			);
		return row;
	}

	async findByClientIdWithDeveloper(
		clientId: string,
	): Promise<{ app: OAuthAppRow; developerHandle: string } | null> {
		return this.findWithDeveloper("app.clientId", clientId);
	}

	async findByIdWithDeveloper(
		appId: string,
	): Promise<{ app: OAuthAppRow; developerHandle: string } | null> {
		return this.findWithDeveloper("app.id", appId);
	}

	private async findWithDeveloper(
		column: "app.id" | "app.clientId",
		value: string,
	): Promise<{ app: OAuthAppRow; developerHandle: string } | null> {
		const row = await this.db.get<AppWithDeveloperRow>(
			`${APP_WITH_DEVELOPER_SELECT} WHERE ${column}=?`,
			value,
		);
		if (!row) return null;
		return {
			app: row,
			developerHandle: buildHandle(
				row.developerUsername,
				row.developerUsernameDiscriminator,
			),
		};
	}

	/** CORS helper: is this browser origin registered by an approved app? */
	async isApprovedRedirectOrigin(origin: string): Promise<boolean> {
		const rows = await this.db.all<{ redirectUris: string }>(
			"SELECT redirectUris FROM oauth_apps WHERE status='approved'",
		);
		for (const row of rows)
			for (const uri of parseStringArray(row.redirectUris))
				if (uriOrigin(uri) === origin) return true;
		return false;
	}
}

/** Only http(s) origins ever appear in a browser `Origin` header. */
export const uriOrigin = (uri: string): string | null => {
	try {
		const url = new URL(uri);
		return url.protocol === "http:" || url.protocol === "https:"
			? url.origin
			: null;
	} catch {
		return null;
	}
};
