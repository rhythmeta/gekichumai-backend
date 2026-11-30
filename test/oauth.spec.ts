import "reflect-metadata";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { readFile } from "node:fs/promises";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import {
	createLocalJWKSet,
	decodeProtectedHeader,
	jwtVerify,
	type JWK,
} from "jose";
import {
	OIDC_OTHER_KID,
	OIDC_OTHER_PRIVATE_JWK,
	OIDC_TEST_KID,
} from "./support/oidc-signing-key.js";
import { Database } from "../src/db/database.js";
import { createApp } from "../src/app.js";
import { parseEnv, type Env } from "../src/env.js";
import { JwtService } from "../src/services/jwt.service.js";
import { OAuthAppService } from "../src/services/oauth-app.service.js";
import { OAuthAuthorizationService } from "../src/services/oauth-authorization.service.js";
import { OAuthTokenService } from "../src/services/oauth-token.service.js";
import { StorageService } from "../src/services/storage.service.js";
import { applyMigrations, clearTables } from "./support/d1.js";
import {
	AVATAR_BYTES,
	createEmptyCollection,
	createEmptyCollectionItem,
	createEmptyPlayRecord,
	createEmptyProfile,
	createEmptyScore,
	createEmptySetting,
	decodeSnapshot,
	emptySnapshot,
	encodeSnapshot,
	gunzipBytes,
	gzipBytes,
	readHiddenBytes,
	readUnknownFields,
	SGWCMAID_BINDING,
	type BackupSnapshotJson,
} from "../src/lib/backup-codec.js";
import type { AppEnv } from "../src/types/hono.js";
import type {
	OAuthAdminReviewApp,
	OAuthApp,
} from "../src/services/oauth-app.service.js";
import type { OAuthAuthorization } from "../src/services/oauth-authorization.service.js";
import type { OAuthTokenResponse } from "../src/services/oauth-token.service.js";
import worker from "../src/worker.js";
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
});

let mf: Miniflare;
let db: Database;
let bucket: R2Bucket;
let app: ReturnType<typeof createApp>;
let bindings: AppEnv["Bindings"];
let jwt: JwtService;

type TestUser = {
	id: string;
	email: string;
	username: string;
	discriminator: string;
	isAdmin: boolean;
	token: string;
};

type ApiError = {
	code?: string;
	message?: string;
	error?: string;
	error_description?: string;
};

let userSequence = 0;

const createUser = async (
	options: { isAdmin?: boolean; emailVerified?: boolean } = {},
): Promise<TestUser> => {
	userSequence += 1;
	const id = crypto.randomUUID();
	const email = `user${userSequence}@example.com`;
	const username = `User${userSequence}`;
	const discriminator = String(1000 + userSequence);
	const now = new Date().toISOString();
	await db.run(
		"INSERT INTO users(id,email,username,usernameNormalized,usernameDiscriminator,isAdmin,emailVerifiedAt,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?,?,?)",
		id,
		email,
		username,
		username.toLowerCase(),
		discriminator,
		options.isAdmin ? 1 : 0,
		options.emailVerified === false ? null : now,
		now,
		now,
	);
	const token = await jwt.signAccessToken({
		sub: id,
		email,
		isAdmin: Boolean(options.isAdmin),
		authVersion: 0,
	});
	return {
		id,
		email,
		username,
		discriminator,
		isAdmin: Boolean(options.isAdmin),
		token,
	};
};

type RequestOptions = {
	token?: string;
	json?: unknown;
	form?: Record<string, string>;
	headers?: Record<string, string>;
	body?: string;
	contentType?: string;
};

const api = (
	method: string,
	path: string,
	options: RequestOptions = {},
): Promise<Response> => {
	const headers: Record<string, string> = { ...(options.headers ?? {}) };
	if (options.token) headers.Authorization = `Bearer ${options.token}`;
	let body: string | undefined;
	if (options.json !== undefined) {
		headers["Content-Type"] = "application/json";
		body = JSON.stringify(options.json);
	} else if (options.form !== undefined) {
		headers["Content-Type"] = "application/x-www-form-urlencoded";
		body = new URLSearchParams(options.form).toString();
	} else if (options.body !== undefined) {
		if (options.contentType)
			headers["Content-Type"] = options.contentType;
		body = options.body;
	}
	return Promise.resolve(
		app.request(path, { method, headers, body }, bindings),
	);
};

const json = async <T>(response: Response): Promise<T> =>
	(await response.json()) as T;

const errorBody = async (response: Response): Promise<ApiError> =>
	json<ApiError>(response.clone());

const createPkce = async (): Promise<{
	verifier: string;
	challenge: string;
}> => {
	const verifier = `${crypto.randomUUID().replace(/-/g, "")}${crypto
		.randomUUID()
		.replace(/-/g, "")}`;
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(verifier),
	);
	return {
		verifier,
		challenge: Buffer.from(digest).toString("base64url"),
	};
};

const APP_INPUT = {
	name: "Example App",
	description: "An example application",
	websiteUrl: "https://app.example.com",
	redirectUris: ["https://app.example.com/callback"],
	scopes: [
		"openid",
		"profile",
		"backup.read.maimaid",
		"backup.write.maimaid",
	],
};

const createAppRecord = async (
	developer: TestUser,
	overrides: Partial<typeof APP_INPUT> = {},
): Promise<OAuthApp> => {
	const response = await api("POST", "/auth/v1/oauth/apps", {
		token: developer.token,
		json: { ...APP_INPUT, ...overrides },
	});
	expect(response.status).toBe(201);
	return (await json<{ app: OAuthApp }>(response)).app;
};

const approveApp = (
	admin: TestUser,
	appId: string,
	note?: string,
): Promise<Response> =>
	api("POST", `/auth/v1/oauth/reviews/${appId}`, {
		token: admin.token,
		json: { decision: "approve", ...(note ? { note } : {}) },
	});

const rejectApp = (
	admin: TestUser,
	appId: string,
	note?: string,
): Promise<Response> =>
	api("POST", `/auth/v1/oauth/reviews/${appId}`, {
		token: admin.token,
		json: { decision: "reject", ...(note ? { note } : {}) },
	});

const createApprovedApp = async (
	developer: TestUser,
	admin: TestUser,
	overrides: Partial<typeof APP_INPUT> = {},
): Promise<OAuthApp> => {
	const record = await createAppRecord(developer, overrides);
	const response = await approveApp(admin, record.id);
	expect(response.status).toBe(200);
	const { app: approved } = await json<{ app: OAuthAdminReviewApp }>(
		response,
	);
	expect(approved.status).toBe("approved");
	const list = await api("GET", "/auth/v1/oauth/apps", {
		token: developer.token,
	});
	const { apps } = await json<{ apps: OAuthApp[] }>(list);
	const refreshed = apps.find((item) => item.id === record.id);
	if (!refreshed) throw new Error("Approved application vanished.");
	return refreshed;
};

type ConsentOptions = {
	scopes?: string[];
	state?: string | null;
	nonce?: string | null;
	decision?: "approve" | "deny";
	profileRestrictions?: Record<string, string[]>;
	pkce?: { verifier: string; challenge: string };
};

const consent = async (
	user: TestUser,
	record: OAuthApp,
	options: ConsentOptions = {},
): Promise<Response> => {
	const pkce = options.pkce ?? (await createPkce());
	return api("POST", "/oauth/v1/authorize", {
		token: user.token,
		json: {
			clientId: record.clientId,
			redirectUri: record.redirectUris[0],
			scopes: options.scopes ?? record.scopes,
			state: options.state ?? "state-123",
			codeChallenge: pkce.challenge,
			codeChallengeMethod: "S256",
			nonce: options.nonce ?? null,
			decision: options.decision ?? "approve",
			...(options.profileRestrictions
				? { profileRestrictions: options.profileRestrictions }
				: {}),
		},
	});
};

const authorizeCode = async (
	user: TestUser,
	record: OAuthApp,
	options: ConsentOptions = {},
): Promise<{ code: string; verifier: string; redirectUri: string }> => {
	const pkce = options.pkce ?? (await createPkce());
	const response = await consent(user, record, { ...options, pkce });
	expect(response.status).toBe(200);
	const { redirectUrl } = await json<{ redirectUrl: string }>(response);
	const url = new URL(redirectUrl);
	const code = url.searchParams.get("code");
	if (!code) throw new Error("No authorization code returned.");
	return {
		code,
		verifier: pkce.verifier,
		redirectUri: record.redirectUris[0],
	};
};

const exchangeCode = (
	record: OAuthApp,
	code: string,
	verifier: string,
	overrides: Record<string, string> = {},
): Promise<Response> =>
	api("POST", "/oauth/v1/token", {
		form: {
			grant_type: "authorization_code",
			code,
			redirect_uri: record.redirectUris[0],
			client_id: record.clientId,
			client_secret: record.clientSecret,
			code_verifier: verifier,
			...overrides,
		},
	});

const obtainTokens = async (
	user: TestUser,
	record: OAuthApp,
	options: ConsentOptions = {},
): Promise<OAuthTokenResponse> => {
	const { code, verifier } = await authorizeCode(user, record, options);
	const response = await exchangeCode(record, code, verifier);
	expect(response.status).toBe(200);
	return json<OAuthTokenResponse>(response);
};

const refreshTokens = (
	record: OAuthApp,
	refreshToken: string,
	overrides: Record<string, string> = {},
): Promise<Response> =>
	api("POST", "/oauth/v1/token", {
		form: {
			grant_type: "refresh_token",
			refresh_token: refreshToken,
			client_id: record.clientId,
			client_secret: record.clientSecret,
			...overrides,
		},
	});

const buildSnapshot = (): BackupSnapshotJson => {
	const alpha = createEmptyProfile();
	alpha.id = "profile-a";
	alpha.name = "Alpha";
	alpha.playerRating = 15000;
	alpha.active = true;
	alpha.createdAt = 1_700_000_000_000;
	alpha.plate = "MASTER";
	alpha.title = "Alpha Title";
	// Private third-party identifiers: must never leave the backend.
	alpha.dfUsername = "lxns-user";
	alpha.avatarUrl = "https://assets2.lxns.net/avatar/alpha.png";
	alpha.lastImportDf = 111;
	alpha.lastImportLxns = 222;
	Object.defineProperty(alpha, AVATAR_BYTES, {
		value: new TextEncoder().encode("avatar-a-bytes"),
		enumerable: false,
	});
	Object.defineProperty(alpha, SGWCMAID_BINDING, {
		value: new TextEncoder().encode("sgw-secret"),
		enumerable: false,
	});
	const beta = createEmptyProfile();
	beta.id = "profile-b";
	beta.name = "Beta";
	beta.playerRating = 12000;

	const alphaScore = createEmptyScore();
	alphaScore.profileId = "profile-a";
	alphaScore.chartKey = "1:dx:master";
	alphaScore.achievement = 100.5;
	alphaScore.rank = "sss";
	const betaScore = createEmptyScore();
	betaScore.profileId = "profile-b";
	betaScore.chartKey = "2:dx:expert";
	betaScore.achievement = 99.1;

	const collection = createEmptyCollection();
	collection.id = "collection-1";
	collection.name = "Favourites";

	const setting = createEmptySetting();
	setting.key = "android.maimaid.catalog_sort_ascending";
	setting.kind = "bool";
	setting.boolValue = true;

	return {
		...emptySnapshot(),
		magic: "RHYTHMETA_BACKUP",
		formatVersion: 1,
		game: "maimaid",
		createdAt: 1_700_000_000_000,
		clientVersion: "12.0.0",
		profiles: [alpha, beta],
		scores: [alphaScore, betaScore],
		collections: [collection],
		favoriteSongIds: ["song-1"],
		settings: [setting],
	};
};

const buildConvenienceSnapshot = (): BackupSnapshotJson => {
	const alpha = createEmptyProfile();
	alpha.id = "profile-a";
	alpha.name = "Alpha";
	alpha.server = "jp";
	alpha.active = true;
	alpha.createdAt = 1000;
	alpha.playerRating = 15000;
	alpha.plate = "MASTER";
	alpha.title = "Alpha Title";
	alpha.dfUsername = "lxns-user";
	alpha.avatarUrl = "https://assets2.lxns.net/alpha.png";
	Object.defineProperty(alpha, AVATAR_BYTES, {
		value: new TextEncoder().encode("avatar-a-bytes"),
		enumerable: false,
	});
	Object.defineProperty(alpha, SGWCMAID_BINDING, {
		value: new TextEncoder().encode("sgw-secret"),
		enumerable: false,
	});
	const beta = createEmptyProfile();
	beta.id = "profile-b";
	beta.name = "Beta";
	beta.server = "jp";
	beta.active = false;
	beta.createdAt = 2000;
	beta.playerRating = 12000;
	const gamma = createEmptyProfile();
	gamma.id = "profile-c";
	gamma.name = "Gamma";
	gamma.server = "cn";
	gamma.createdAt = 3000;

	const score = (
		profileId: string,
		chartKey: string,
		achievement: number,
		dxScore: number,
		achievedAt: number,
	): BackupSnapshotJson["scores"][number] => {
		const value = createEmptyScore();
		value.profileId = profileId;
		value.chartKey = chartKey;
		value.achievement = achievement;
		value.dxScore = dxScore;
		value.achievedAt = achievedAt;
		return value;
	};
	const scores = [
		score("profile-a", "alpha-1", 100.5, 1200, 3000),
		score("profile-a", "alpha-2", 99.1, 1500, 1000),
		score("profile-a", "alpha-3", 98.0, 900, 2000),
		score("profile-b", "beta-1", 97.5, 1100, 1500),
		score("profile-b", "beta-2", 101.0, 1300, 2500),
	];
	const record = (
		id: string,
		result: BackupSnapshotJson["scores"][number],
	): BackupSnapshotJson["playRecords"][number] => {
		const value = createEmptyPlayRecord();
		value.id = id;
		value.result = result;
		return value;
	};
	const playRecords = [
		record("rec-a1", scores[0]!),
		record("rec-b1", scores[3]!),
		record("rec-a2", scores[1]!),
		record("rec-a3", scores[2]!),
	];
	const collection = (id: string, name: string) => {
		const value = createEmptyCollection();
		value.id = id;
		value.name = name;
		return value;
	};
	const item = (id: string, collectionId: string, songId: string) => {
		const value = createEmptyCollectionItem();
		value.id = id;
		value.collectionId = collectionId;
		value.songId = songId;
		return value;
	};
	const setting = createEmptySetting();
	setting.key = "android.maimaid.catalog_sort_ascending";
	setting.kind = "bool";
	setting.boolValue = true;

	return {
		...emptySnapshot(),
		magic: "RHYTHMETA_BACKUP",
		formatVersion: 1,
		game: "maimaid",
		createdAt: 1_700_000_000_000,
		clientVersion: "12.1.0",
		profiles: [alpha, beta, gamma],
		scores,
		playRecords,
		collections: [
			collection("collection-1", "Favourites"),
			collection("collection-2", "Wishlist"),
		],
		collectionItems: [
			item("item-1", "collection-1", "song-1"),
			item("item-2", "collection-1", "song-2"),
			item("item-3", "collection-2", "song-3"),
			item("item-4", "collection-2", "song-4"),
		],
		favoriteSongIds: ["song-1"],
		settings: [setting],
	};
};

const sha256Hex = async (bytes: Uint8Array): Promise<string> =>
	Buffer.from(
		await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource),
	).toString("hex");

const seedBackup = async (
	userId: string,
	game: "maimaid" | "chunithmd" = "maimaid",
	snapshot: BackupSnapshotJson = buildSnapshot(),
	committedAt: string = new Date().toISOString(),
): Promise<{ id: string; objectKey: string }> =>
	seedEncodedBackup(
		userId,
		encodeSnapshot(snapshot),
		game,
		committedAt,
		snapshot.profiles.length,
		snapshot.clientVersion,
	);

const seedEncodedBackup = async (
	userId: string,
	encoded: Uint8Array,
	game: "maimaid" | "chunithmd" = "maimaid",
	committedAt: string = new Date().toISOString(),
	profileCount = 1,
	clientVersion = "seed",
): Promise<{ id: string; objectKey: string }> => {
	const compressed = await gzipBytes(encoded);
	const id = crypto.randomUUID();
	const objectKey = `backups/${game}/${crypto.randomUUID()}.pb.gz`;
	const uploadKey = `backup-uploads/${crypto.randomUUID()}`;
	await bucket.put(objectKey, compressed);
	await db.run(
		`INSERT INTO backups(id,userId,game,objectKey,uploadKey,state,formatVersion,size,uncompressedSize,sha256,deviceName,clientVersion,profileCount,createdAt,committedAt)
		VALUES(?,?,?,?,?,'ready',1,?,?,?,?,?,?,?,?)`,
		id,
		userId,
		game,
		objectKey,
		uploadKey,
		compressed.length,
		encoded.length,
		await sha256Hex(compressed),
		"seed",
		clientVersion || "seed",
		profileCount,
		committedAt,
		committedAt,
	);
	return { id, objectKey };
};

const loadStoredProtobuf = async (
	backupId: string,
): Promise<Uint8Array> => {
	const row = await db.get<{ objectKey: string }>(
		"SELECT objectKey FROM backups WHERE id=?",
		backupId,
	);
	if (!row) throw new Error("Backup row is missing.");
	const object = await bucket.get(row.objectKey);
	if (!object) throw new Error("Backup object is missing.");
	return gunzipBytes(new Uint8Array(await object.arrayBuffer()));
};

const ascii = (value: string): number[] => [
	...new TextEncoder().encode(value),
];

const varint = (value: number): number[] => {
	const bytes: number[] = [];
	let remaining = value;
	while (remaining > 0x7f) {
		bytes.push((remaining & 0x7f) | 0x80);
		remaining = Math.floor(remaining / 128);
	}
	bytes.push(remaining);
	return bytes;
};

const lengthDelimited = (field: number, payload: number[]): number[] => [
	...varint(field * 8 + 2),
	...varint(payload.length),
	...payload,
];

/** Builds raw Snapshot bytes so tests can inject client-only fields. */
const rawSnapshotBytes = (input: {
	profiles?: number[][];
	settings?: number[][];
	extra?: number[];
}): Uint8Array =>
	new Uint8Array([
		...lengthDelimited(1, ascii("RHYTHMETA_BACKUP")),
		...varint(2 * 8 + 0),
		...varint(1),
		...lengthDelimited(3, ascii("maimaid")),
		...lengthDelimited(5, ascii("12.0.0")),
		...(input.profiles ?? []).flatMap((profile) =>
			lengthDelimited(6, profile),
		),
		...(input.settings ?? []).flatMap((setting) =>
			lengthDelimited(12, setting),
		),
		...(input.extra ?? []),
	]);

const loadStoredSnapshot = async (
	backupId: string,
): Promise<BackupSnapshotJson> => {
	const row = await db.get<{ objectKey: string }>(
		"SELECT objectKey FROM backups WHERE id=?",
		backupId,
	);
	if (!row) throw new Error("Backup row is missing.");
	const object = await bucket.get(row.objectKey);
	if (!object) throw new Error("Backup object is missing.");
	return decodeSnapshot(
		await gunzipBytes(new Uint8Array(await object.arrayBuffer())),
	);
};

const DEVICE_GRANT_TYPE =
	"urn:ietf:params:oauth:grant-type:device_code";

type DeviceAuthorization = {
	device_code: string;
	user_code: string;
	verification_uri: string;
	verification_uri_complete: string;
	expires_in: number;
	interval: number;
};

const startDevice = (
	record: OAuthApp,
	scope?: string,
	nonce?: string,
): Promise<Response> =>
	api("POST", "/oauth/v1/device_authorization", {
		form: {
			client_id: record.clientId,
			client_secret: record.clientSecret,
			...(scope !== undefined ? { scope } : {}),
			...(nonce !== undefined ? { nonce } : {}),
		},
	});

const startDeviceOk = async (
	record: OAuthApp,
	scope?: string,
): Promise<DeviceAuthorization> => {
	const response = await startDevice(record, scope);
	expect(response.status).toBe(200);
	return json<DeviceAuthorization>(response);
};

const pollDevice = (
	record: OAuthApp,
	deviceCode: string,
): Promise<Response> =>
	api("POST", "/oauth/v1/token", {
		form: {
			grant_type: DEVICE_GRANT_TYPE,
			device_code: deviceCode,
			client_id: record.clientId,
			client_secret: record.clientSecret,
		},
	});

const verifyDevice = (
	user: TestUser,
	userCode: string,
): Promise<Response> =>
	api(
		"GET",
		`/oauth/v1/device/verify?user_code=${encodeURIComponent(userCode)}`,
		{ token: user.token },
	);

const authorizeDevice = (
	user: TestUser,
	body: Record<string, unknown>,
): Promise<Response> =>
	api("POST", "/oauth/v1/device/authorize", {
		token: user.token,
		json: body,
	});

const putBackup = (
	accessToken: string,
	body: Record<string, unknown>,
	game: "maimaid" | "chunithmd" = "maimaid",
): Promise<Response> =>
	api("PUT", `/oauth/v1/backup/${game}/latest`, {
		token: accessToken,
		json: body,
	});

const insertSeededApp = async (
	developerId: string,
	index: number,
): Promise<string> => {
	const id = crypto.randomUUID();
	const now = new Date().toISOString();
	await db.run(
		`INSERT INTO oauth_apps(id,developerId,clientId,clientSecret,name,description,redirectUris,scopes,status,createdAt,updatedAt)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id,
		developerId,
		`rhy_seeded_${index}_${id}`,
		`rhys_seeded_${index}`,
		`Seeded ${index}`,
		"",
		'["https://seed.example.com/cb"]',
		'["openid"]',
		"pending",
		now,
		now,
	);
	return id;
};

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
	bucket = (await mf.getR2Bucket("BACKUP_BUCKET")) as unknown as R2Bucket;
	await applyMigrations(db);
	app = createApp();
	bindings = { ...env, DB: db.binding, BACKUP_BUCKET: bucket };
	jwt = new JwtService(env);
}, 30000);

afterAll(async () => {
	await mf?.dispose();
});

beforeEach(async () => {
	await clearTables(db, [
		"oauth_app_reviews",
		"oauth_device_codes",
		"oauth_refresh_tokens",
		"oauth_authorization_codes",
		"oauth_authorizations",
		"oauth_apps",
		"rate_limit_counters",
		"backups",
		"refresh_tokens",
		"auth_challenges",
		"users",
	]);
});

describe("OAuth application registry", () => {
	it("registers a pending application with normalized scopes and a secret", async () => {
		const developer = await createUser();
		const response = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: {
				name: "  Player Hub  ",
				description: "Track scores",
				websiteUrl: "https://hub.example.com",
				iconDataUrl:
					"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==",
				redirectUris: [
					"https://hub.example.com/callback",
					"https://hub.example.com/callback",
					"playerhub://auth",
				],
				scopes: ["backup.write.chunithmd", "profile"],
			},
		});
		expect(response.status).toBe(201);
		const { app: created } = await json<{ app: OAuthApp }>(response);
		expect(created.status).toBe("pending");
		expect(created.clientId).toMatch(/^rhy_[\w-]{20,}$/u);
		expect(created.clientSecret).toMatch(/^rhys_[\w-]{40,}$/u);
		expect(created.name).toBe("Player Hub");
		expect(created.redirectUris).toEqual([
			"https://hub.example.com/callback",
			"playerhub://auth",
		]);
		expect(created.scopes).toEqual([
			"profile",
			"backup.read.chunithmd",
			"backup.write.chunithmd",
		]);
		expect(created.reviewNote).toBeNull();
		expect(created.reviewedAt).toBeNull();

		const list = await api("GET", "/auth/v1/oauth/apps", {
			token: developer.token,
		});
		expect(list.status).toBe(200);
		const { apps } = await json<{ apps: OAuthApp[] }>(list);
		expect(apps.map((item) => item.id)).toEqual([created.id]);

		const other = await createUser();
		const hidden = await api("GET", "/auth/v1/oauth/apps", {
			token: other.token,
		});
		expect(await json<{ apps: OAuthApp[] }>(hidden)).toEqual({
			apps: [],
		});
		expect(
			(await api("GET", "/auth/v1/oauth/apps")).status,
		).toBe(401);
	});

	it("rejects invalid application input with contract error codes", async () => {
		const developer = await createUser();
		const unknownScope = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: { ...APP_INPUT, scopes: ["openid", "admin.everything"] },
		});
		expect(unknownScope.status).toBe(400);
		expect((await errorBody(unknownScope)).code).toBe("invalid_scope");

		const fragment = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: {
				...APP_INPUT,
				redirectUris: ["https://app.example.com/callback#frag"],
			},
		});
		expect(fragment.status).toBe(400);

		const userInfo = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: {
				...APP_INPUT,
				redirectUris: ["https://user:pass@app.example.com/callback"],
			},
		});
		expect(userInfo.status).toBe(400);

		const tooMany = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: {
				...APP_INPUT,
				redirectUris: Array.from(
					{ length: 6 },
					(_, index) => `https://app.example.com/cb${index}`,
				),
			},
		});
		expect(tooMany.status).toBe(400);

		const longName = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: { ...APP_INPUT, name: "x".repeat(61) },
		});
		expect(longName.status).toBe(400);

		const badWebsite = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: { ...APP_INPUT, websiteUrl: "javascript:alert(1)" },
		});
		expect(badWebsite.status).toBe(400);

		expect(
			(
				await api("GET", "/auth/v1/oauth/apps", {
					token: developer.token,
				})
			).status,
		).toBe(200);
	});

	it("lets administrators review applications and rejects invalid review states", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const first = await createAppRecord(developer);
		const second = await createAppRecord(developer, {
			name: "Second App",
		});

		const forbidden = await api(
			"GET",
			"/auth/v1/oauth/reviews/pending",
			{ token: developer.token },
		);
		expect(forbidden.status).toBe(403);

		const pending = await api("GET", "/auth/v1/oauth/reviews/pending", {
			token: admin.token,
		});
		expect(pending.status).toBe(200);
		const pendingApps = (await json<{ apps: OAuthAdminReviewApp[] }>(
			pending,
		)).apps;
		expect(pendingApps.map((item) => item.id).sort()).toEqual(
			[first.id, second.id].sort(),
		);
		const reviewShape = pendingApps.find(
			(item) => item.id === first.id,
		)!;
		expect(reviewShape.developer.handle).toBe(
			`${developer.username}#${developer.discriminator}`,
		);
		expect(reviewShape.developer.email).toBe(developer.email);
		expect(reviewShape).not.toHaveProperty("clientSecret");
		expect(reviewShape.reviewedByHandle).toBeNull();

		const approved = await approveApp(admin, first.id, "Looks good");
		expect(approved.status).toBe(200);
		const approvedApp = (await json<{ app: OAuthAdminReviewApp }>(
			approved,
		)).app;
		expect(approvedApp.status).toBe("approved");
		expect(approvedApp.reviewNote).toBe("Looks good");
		expect(approvedApp.reviewedAt).not.toBeNull();
		expect(approvedApp.reviewedByHandle).toBe(
			`${admin.username}#${admin.discriminator}`,
		);

		const twice = await approveApp(admin, first.id, "Second look");
		expect(twice.status).toBe(200);
		const twiceApp = (await json<{ app: OAuthAdminReviewApp }>(twice)).app;
		expect(twiceApp.status).toBe("approved");
		expect(twiceApp.reviewNote).toBe("Second look");
		expect(twiceApp.reviews).toHaveLength(2);

		const rejected = await rejectApp(
			admin,
			second.id,
			"Please describe the data usage.",
		);
		expect(rejected.status).toBe(200);
		const rejectedApp = (await json<{ app: OAuthAdminReviewApp }>(
			rejected,
		)).app;
		expect(rejectedApp.status).toBe("rejected");
		expect(rejectedApp.reviewNote).toBe(
			"Please describe the data usage.",
		);

		const history = await api("GET", "/auth/v1/oauth/reviews/history", {
			token: admin.token,
		});
		const historyApps = (await json<{ apps: OAuthAdminReviewApp[] }>(
			history,
		)).apps;
		expect(historyApps.map((item) => item.id).sort()).toEqual(
			[first.id, second.id].sort(),
		);
		for (let index = 1; index < historyApps.length; index += 1)
			expect(
				historyApps[index - 1]!.reviewedAt!.localeCompare(
					historyApps[index]!.reviewedAt!,
				),
			).toBeGreaterThanOrEqual(0);

		const ownList = await api("GET", "/auth/v1/oauth/apps", {
			token: developer.token,
		});
		const ownApps = (await json<{ apps: OAuthApp[] }>(ownList)).apps;
		expect(
			ownApps.find((item) => item.id === second.id)?.reviewNote,
		).toBe("Please describe the data usage.");
	});

	it("returns approved applications to review only after sensitive edits", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const record = await createApprovedApp(developer, admin);

		const cosmetic = await api(
			"PATCH",
			`/auth/v1/oauth/apps/${record.id}`,
			{
				token: developer.token,
				json: {
					...APP_INPUT,
					name: "Renamed App",
					description: "New description",
				},
			},
		);
		expect(cosmetic.status).toBe(200);
		const cosmeticApp = (await json<{ app: OAuthApp }>(cosmetic)).app;
		expect(cosmeticApp.name).toBe("Renamed App");
		expect(cosmeticApp.status).toBe("approved");

		const sensitive = await api(
			"PATCH",
			`/auth/v1/oauth/apps/${record.id}`,
			{
				token: developer.token,
				json: {
					...APP_INPUT,
					redirectUris: ["https://app.example.com/other-callback"],
				},
			},
		);
		expect(sensitive.status).toBe(200);
		const sensitiveApp = (await json<{ app: OAuthApp }>(sensitive)).app;
		expect(sensitiveApp.status).toBe("pending");
		expect(sensitiveApp.reviewNote).toBeNull();
		expect(sensitiveApp.reviewedAt).toBeNull();

		const other = await createUser();
		const forbidden = await api(
			"PATCH",
			`/auth/v1/oauth/apps/${record.id}`,
			{ token: other.token, json: APP_INPUT },
		);
		expect(forbidden.status).toBe(404);
		expect((await errorBody(forbidden)).code).toBe("app_not_found");

		const rejected = await createAppRecord(developer, {
			name: "Rejected App",
		});
		expect((await rejectApp(admin, rejected.id)).status).toBe(200);
		const resubmitted = await api(
			"PATCH",
			`/auth/v1/oauth/apps/${rejected.id}`,
			{
				token: developer.token,
				json: { ...APP_INPUT, name: "Rejected App v2" },
			},
		);
		expect(resubmitted.status).toBe(200);
		const resubmittedApp = (await json<{ app: OAuthApp }>(resubmitted)).app;
		expect(resubmittedApp.status).toBe("pending");
		expect(resubmittedApp.reviewNote).toBeNull();
	});

	it("caps applications per developer and cascades deletion", async () => {
		const limitedDeveloper = await createUser();
		for (let index = 0; index < 5; index += 1)
			await insertSeededApp(limitedDeveloper.id, index);
		const limited = await api("POST", "/auth/v1/oauth/apps", {
			token: limitedDeveloper.token,
			json: APP_INPUT,
		});
		expect(limited.status).toBe(429);
		expect((await errorBody(limited)).code).toBe("app_limit");

		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const record = await createApprovedApp(developer, admin);
		await obtainTokens(developer, record, {
			scopes: ["openid", "profile"],
		});
		expect(
			(
				await db.get<{ n: number }>(
					"SELECT COUNT(*) AS n FROM oauth_authorizations",
				)
			)!.n,
		).toBe(1);
		const deleted = await api(
			"DELETE",
			`/auth/v1/oauth/apps/${record.id}`,
			{ token: developer.token },
		);
		expect(deleted.status).toBe(200);
		expect(await json(deleted)).toEqual({ deleted: true });
		expect(
			(
				await db.get<{ n: number }>(
					"SELECT COUNT(*) AS n FROM oauth_authorizations",
				)
			)!.n,
		).toBe(0);
		expect(
			(
				await db.get<{ n: number }>(
					"SELECT COUNT(*) AS n FROM oauth_refresh_tokens",
				)
			)!.n,
		).toBe(0);
	});
});

describe("OAuth authorize request", () => {
	const authorizeQuery = (params: Record<string, string>): string =>
		`/oauth/v1/authorize?${new URLSearchParams(params).toString()}`;

	it("returns public application details for a valid request", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const record = await createApprovedApp(developer, admin);
		const pkce = await createPkce();
		const response = await api(
			"GET",
			authorizeQuery({
				client_id: record.clientId,
				redirect_uri: record.redirectUris[0]!,
				response_type: "code",
				scope: "openid profile",
				state: "opaque-state",
				code_challenge: pkce.challenge,
				code_challenge_method: "S256",
			}),
		);
		expect(response.status).toBe(200);
		const info = await json<{
			app: Record<string, unknown>;
			redirectUri: string;
			scopes: string[];
			state: string | null;
		}>(response);
		expect(info.app).toMatchObject({
			clientId: record.clientId,
			name: record.name,
			description: record.description,
			websiteUrl: record.websiteUrl,
			developerHandle: `${developer.username}#${developer.discriminator}`,
		});
		expect(info.app).not.toHaveProperty("clientSecret");
		expect(info.redirectUri).toBe(record.redirectUris[0]);
		expect(info.scopes).toEqual(["openid", "profile"]);
		expect(info.state).toBe("opaque-state");
	});

	it("rejects mismatched redirect URIs, scope escalation and unapproved apps", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const record = await createApprovedApp(developer, admin);
		const pkce = await createPkce();
		const base = {
			client_id: record.clientId,
			redirect_uri: record.redirectUris[0]!,
			response_type: "code",
			scope: "openid",
			code_challenge: pkce.challenge,
			code_challenge_method: "S256",
		};

		const redirect = await api(
			"GET",
			authorizeQuery({
				...base,
				redirect_uri: "https://attacker.example/callback",
			}),
		);
		expect(redirect.status).toBe(400);
		expect((await errorBody(redirect)).code).toBe("invalid_redirect_uri");

		const escalation = await api(
			"GET",
			authorizeQuery({
				...base,
				scope: "openid backup.read.chunithmd",
			}),
		);
		expect(escalation.status).toBe(400);
		expect((await errorBody(escalation)).code).toBe("invalid_scope");

		const unknownScope = await api(
			"GET",
			authorizeQuery({ ...base, scope: "openid everything" }),
		);
		expect((await errorBody(unknownScope)).code).toBe("invalid_scope");

		const pending = await createAppRecord(developer, {
			name: "Pending App",
		});
		const unavailable = await api(
			"GET",
			authorizeQuery({ ...base, client_id: pending.clientId }),
		);
		expect(unavailable.status).toBe(400);
		expect((await errorBody(unavailable)).code).toBe("app_not_available");

		const missing = await api(
			"GET",
			authorizeQuery({ ...base, client_id: "rhy_unknown" }),
		);
		expect(missing.status).toBe(404);
		expect((await errorBody(missing)).code).toBe("app_not_found");

		const plain = await api(
			"GET",
			authorizeQuery({
				...base,
				code_challenge: pkce.verifier,
				code_challenge_method: "plain",
			}),
		);
		expect(plain.status).toBe(400);
		expect((await errorBody(plain)).code).toBe("invalid_request");

		const wrongType = await api(
			"GET",
			authorizeQuery({ ...base, response_type: "token" }),
		);
		expect((await errorBody(wrongType)).code).toBe("invalid_request");
	});
});

describe("OAuth consent and token exchange", () => {
	it("issues a single-use authorization code and exchanges it with PKCE", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const pkce = await createPkce();
		const scopes = ["openid", "profile", "backup.read.maimaid"];
		const consentResponse = await consent(user, record, {
			scopes,
			state: "state-1",
			pkce,
		});
		expect(consentResponse.status).toBe(200);
		const { redirectUrl } = await json<{ redirectUrl: string }>(
			consentResponse,
		);
		const redirect = new URL(redirectUrl);
		expect(redirect.origin + redirect.pathname).toBe(
			record.redirectUris[0],
		);
		expect(redirect.searchParams.get("state")).toBe("state-1");
		const code = redirect.searchParams.get("code");
		expect(code).toBeTruthy();

		const storedCode = await db.get<{ codeHash: string }>(
			"SELECT codeHash FROM oauth_authorization_codes",
		);
		expect(storedCode!.codeHash).toMatch(/^[a-f0-9]{64}$/u);
		expect(storedCode!.codeHash).not.toBe(code);

		const wrongVerifier = await exchangeCode(
			record,
			code!,
			"x".repeat(64),
		);
		expect(wrongVerifier.status).toBe(400);
		expect((await errorBody(wrongVerifier)).error).toBe("invalid_grant");

		const wrongSecret = await exchangeCode(record, code!, pkce.verifier, {
			client_secret: "rhys_wrong",
		});
		expect(wrongSecret.status).toBe(401);
		expect((await errorBody(wrongSecret)).error).toBe("invalid_client");
		expect(wrongSecret.headers.get("WWW-Authenticate")).toContain(
			"Basic",
		);

		const wrongRedirect = await exchangeCode(
			record,
			code!,
			pkce.verifier,
			{ redirect_uri: "https://app.example.com/other" },
		);
		expect((await errorBody(wrongRedirect)).error).toBe("invalid_grant");

		const success = await exchangeCode(record, code!, pkce.verifier);
		expect(success.status).toBe(200);
		const tokens = await json<OAuthTokenResponse>(success);
		expect(tokens.token_type).toBe("Bearer");
		expect(tokens.expires_in).toBe(3600);
		expect(tokens.scope).toBe("openid profile backup.read.maimaid");
		expect(tokens.id_token).toBeTruthy();

		const claims = JSON.parse(
			Buffer.from(
				tokens.access_token.split(".")[1]!,
				"base64url",
			).toString("utf8"),
		) as Record<string, unknown>;
		expect(claims).toMatchObject({
			sub: user.id,
			client_id: record.clientId,
			scope: "openid profile backup.read.maimaid",
			aud: "rhythmeta-oauth",
			iss: env.OAUTH_ISSUER,
			authVersion: 0,
		});
		const idClaims = JSON.parse(
			Buffer.from(tokens.id_token!.split(".")[1]!, "base64url").toString(
				"utf8",
			),
		) as Record<string, unknown>;
		expect(idClaims).toMatchObject({
			sub: user.id,
			aud: record.clientId,
			iss: env.OAUTH_ISSUER,
			username: user.username,
			email: user.email,
		});

		const reused = await exchangeCode(record, code!, pkce.verifier);
		expect(reused.status).toBe(400);
		expect((await errorBody(reused)).error).toBe("invalid_grant");
	});

	it("accepts form bodies with HTTP Basic client authentication", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const { code, verifier } = await authorizeCode(user, record, {
			scopes: ["openid"],
		});
		const basic = Buffer.from(
			`${record.clientId}:${record.clientSecret}`,
		).toString("base64");
		const response = await api("POST", "/oauth/v1/token", {
			headers: { Authorization: `Basic ${basic}` },
			form: {
				grant_type: "authorization_code",
				code,
				redirect_uri: record.redirectUris[0]!,
				code_verifier: verifier,
			},
		});
		expect(response.status).toBe(200);
		const tokens = await json<OAuthTokenResponse>(response);
		expect(tokens.access_token.split(".")).toHaveLength(3);
		expect(tokens.scope).toBe("openid");
	});

	it("supports JSON token requests and reports OAuth error codes", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const { code, verifier } = await authorizeCode(user, record, {
			scopes: ["openid"],
		});
		const response = await api("POST", "/oauth/v1/token", {
			json: {
				grant_type: "authorization_code",
				code,
				redirect_uri: record.redirectUris[0],
				client_id: record.clientId,
				client_secret: record.clientSecret,
				code_verifier: verifier,
			},
		});
		expect(response.status).toBe(200);

		const unsupported = await api("POST", "/oauth/v1/token", {
			json: {
				grant_type: "client_credentials",
				client_id: record.clientId,
				client_secret: record.clientSecret,
			},
		});
		expect(unsupported.status).toBe(400);
		expect((await errorBody(unsupported)).error).toBe(
			"unsupported_grant_type",
		);

		const missingGrant = await api("POST", "/oauth/v1/token", {
			json: { client_id: record.clientId },
		});
		expect((await errorBody(missingGrant)).error).toBe(
			"invalid_request",
		);

		const unknownClient = await api("POST", "/oauth/v1/token", {
			json: {
				grant_type: "authorization_code",
				client_id: "rhy_missing",
				client_secret: "rhys_missing",
			},
		});
		expect(unknownClient.status).toBe(401);
		expect((await errorBody(unknownClient)).error).toBe("invalid_client");
	});

	it("rotates refresh tokens and invalidates access tokens after revocation", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "profile"],
		});

		const refreshed = await refreshTokens(record, tokens.refresh_token);
		expect(refreshed.status).toBe(200);
		const next = await json<OAuthTokenResponse>(refreshed);
		expect(next.refresh_token).not.toBe(tokens.refresh_token);
		expect(next.id_token).toBeTruthy();

		const replay = await refreshTokens(record, tokens.refresh_token);
		expect(replay.status).toBe(400);
		expect((await errorBody(replay)).error).toBe("invalid_grant");

		const info = await api("GET", "/oauth/v1/userinfo", {
			token: next.access_token,
		});
		expect(info.status).toBe(200);

		const authorizations = await api(
			"GET",
			"/auth/v1/oauth/authorizations",
			{ token: user.token },
		);
		const { authorizations: list } = await json<{
			authorizations: OAuthAuthorization[];
		}>(authorizations);
		expect(list).toHaveLength(1);
		const authorizationId = list[0]!.id;

		const revoked = await api(
			"DELETE",
			`/auth/v1/oauth/authorizations/${authorizationId}`,
			{ token: user.token },
		);
		expect(revoked.status).toBe(200);
		expect(await json(revoked)).toEqual({ revoked: true });

		const rejected = await api("GET", "/oauth/v1/userinfo", {
			token: next.access_token,
		});
		expect(rejected.status).toBe(401);
		expect(rejected.headers.get("WWW-Authenticate")).toContain(
			'invalid_token',
		);
		expect((await errorBody(rejected)).error).toBe("invalid_token");

		const refreshAfterRevoke = await refreshTokens(
			record,
			next.refresh_token,
		);
		expect((await errorBody(refreshAfterRevoke)).error).toBe(
			"invalid_grant",
		);
	});

	it("denies consent without creating an authorization", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const pkce = await createPkce();
		const response = await consent(user, record, {
			decision: "deny",
			pkce,
			state: "deny-state",
		});
		expect(response.status).toBe(200);
		const { redirectUrl } = await json<{ redirectUrl: string }>(response);
		const url = new URL(redirectUrl);
		expect(url.searchParams.get("error")).toBe("access_denied");
		expect(url.searchParams.get("state")).toBe("deny-state");
		expect(
			await db.get<{ n: number }>(
				"SELECT COUNT(*) AS n FROM oauth_authorizations",
			),
		).toEqual({ n: 0 });
	});

	it("validates userinfo scopes and records last usage", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);

		const backupOnly = await obtainTokens(user, record, {
			scopes: ["backup.read.maimaid"],
		});
		const insufficient = await api("GET", "/oauth/v1/userinfo", {
			token: backupOnly.access_token,
		});
		expect(insufficient.status).toBe(403);
		expect(insufficient.headers.get("WWW-Authenticate")).toContain(
			"insufficient_scope",
		);
		expect((await errorBody(insufficient)).error).toBe(
			"insufficient_scope",
		);

		const openidOnly = await obtainTokens(user, record, {
			scopes: ["openid"],
		});
		const openidInfo = await api("GET", "/oauth/v1/userinfo", {
			token: openidOnly.access_token,
		});
		expect(await json(openidInfo)).toEqual({ sub: user.id });

		const profileScopes = ["openid", "profile"];
		const profileTokens = await obtainTokens(user, record, {
			scopes: profileScopes,
		});
		const profileInfo = await api("GET", "/oauth/v1/userinfo", {
			token: profileTokens.access_token,
		});
		const profileBody = await json<Record<string, unknown>>(profileInfo);
		expect(profileBody).toEqual({
			sub: user.id,
			handle: `${user.username}#${user.discriminator}`,
			username: user.username,
			username_discriminator: user.discriminator,
			usernameDiscriminator: user.discriminator,
			email: user.email,
			email_verified: true,
			emailVerified: true,
		});

		const authorizations = await api(
			"GET",
			"/auth/v1/oauth/authorizations",
			{ token: user.token },
		);
		const list = (await json<{ authorizations: OAuthAuthorization[] }>(
			authorizations,
		)).authorizations;
		expect(list[0]!.lastUsedAt).not.toBeNull();
	});

	it("rejects tokens whose authorization is no longer approved", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid"],
		});
		await db.run(
			"UPDATE oauth_apps SET status='pending' WHERE id=?",
			record.id,
		);
		const response = await api("GET", "/oauth/v1/userinfo", {
			token: tokens.access_token,
		});
		expect(response.status).toBe(401);
		expect((await errorBody(response)).error).toBe("invalid_token");
	});

	it("applies the current approved app scopes to existing grants", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const oldScopes = ["openid", "profile", "backup.read.maimaid"];
		const oldTokens = await obtainTokens(user, record, { scopes: oldScopes });
		const oldCode = await authorizeCode(user, record, { scopes: oldScopes });
		const device = await startDeviceOk(record, oldScopes.join(" "));
		expect(
			(
				await authorizeDevice(user, {
					userCode: device.user_code,
					decision: "approve",
				})
			).status,
		).toBe(200);

		const update = await api("PATCH", `/auth/v1/oauth/apps/${record.id}`, {
			token: developer.token,
			json: { ...APP_INPUT, scopes: ["openid"] },
		});
		expect(update.status).toBe(200);
		expect((await json<{ app: OAuthApp }>(update)).app.status).toBe("pending");
		expect((await approveApp(admin, record.id)).status).toBe(200);

		const oldAccess = await api("GET", "/oauth/v1/userinfo", {
			token: oldTokens.access_token,
		});
		expect(oldAccess.status).toBe(401);
		expect((await errorBody(oldAccess)).error).toBe("invalid_token");

		const refreshed = await refreshTokens(record, oldTokens.refresh_token);
		expect(refreshed.status).toBe(200);
		expect((await json<OAuthTokenResponse>(refreshed)).scope).toBe("openid");

		const codeResponse = await exchangeCode(
			record,
			oldCode.code,
			oldCode.verifier,
		);
		expect(codeResponse.status).toBe(200);
		expect((await json<OAuthTokenResponse>(codeResponse)).scope).toBe("openid");

		const deviceResponse = await pollDevice(record, device.device_code);
		expect(deviceResponse.status).toBe(200);
		expect((await json<OAuthTokenResponse>(deviceResponse)).scope).toBe(
			"openid",
		);
	});
});

describe("OAuth authorizations API", () => {
	it("lists authorizations with public app details and latest backup profiles", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const seeded = await seedBackup(user.id, "maimaid", buildSnapshot());
		await obtainTokens(user, record, {
			scopes: ["openid", "backup.read.maimaid"],
		});

		const response = await api("GET", "/auth/v1/oauth/authorizations", {
			token: user.token,
		});
		expect(response.status).toBe(200);
		const { authorizations } = await json<{
			authorizations: OAuthAuthorization[];
		}>(response);
		expect(authorizations).toHaveLength(1);
		const authorization = authorizations[0]!;
		expect(authorization.scopes).toEqual([
			"openid",
			"backup.read.maimaid",
		]);
		expect(authorization.profileRestrictions).toEqual({});
		expect(authorization.app).toMatchObject({
			id: record.id,
			clientId: record.clientId,
			name: record.name,
			description: record.description,
			developerHandle: `${developer.username}#${developer.discriminator}`,
		});
		expect(authorization.app).not.toHaveProperty("clientSecret");

		const profilesResponse = await api(
			"GET",
			"/auth/v1/oauth/latest-backup-profiles?game=maimaid",
			{ token: user.token },
		);
		expect(profilesResponse.status).toBe(200);
		const profiles = await json<{
			game: string;
			backupId: string;
			committedAt: string;
			profiles: Array<Record<string, unknown>>;
		}>(profilesResponse);
		expect(profiles.game).toBe("maimaid");
		expect(profiles.backupId).toBe(seeded.id);
		expect(profiles.profiles).toEqual([
			{
				id: "profile-a",
				name: "Alpha",
				playerRating: 15000,
				active: true,
			},
			{
				id: "profile-b",
				name: "Beta",
				playerRating: 12000,
				active: false,
			},
		]);

		const invalidGame = await api(
			"GET",
			"/auth/v1/oauth/latest-backup-profiles?game=invalid",
			{ token: user.token },
		);
		expect(invalidGame.status).toBe(400);

		const missing = await api(
			"GET",
			"/auth/v1/oauth/latest-backup-profiles?game=chunithmd",
			{ token: user.token },
		);
		expect(missing.status).toBe(404);
		expect((await errorBody(missing)).code).toBe("backup_not_found");

		const other = await createUser();
		expect(
			await json(
				await api("GET", "/auth/v1/oauth/authorizations", {
					token: other.token,
				}),
			),
		).toEqual({ authorizations: [] });
	});

	it("updates and validates profile restrictions", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		await seedBackup(user.id, "maimaid", buildSnapshot());
		await obtainTokens(user, record, {
			scopes: ["openid", "backup.read.maimaid"],
		});
		const list = await json<{ authorizations: OAuthAuthorization[] }>(
			await api("GET", "/auth/v1/oauth/authorizations", {
				token: user.token,
			}),
		);
		const authorizationId = list.authorizations[0]!.id;
		const path = `/auth/v1/oauth/authorizations/${authorizationId}`;

		const patched = await api("PATCH", path, {
			token: user.token,
			json: {
				profileRestrictions: {
					maimaid: ["profile-a"],
					chunithmd: [],
				},
			},
		});
		expect(patched.status).toBe(200);
		const { authorization: updated } = await json<{
			authorization: OAuthAuthorization;
		}>(patched);
		expect(updated.profileRestrictions).toEqual({
			maimaid: ["profile-a"],
		});
		expect(updated.updatedAt >= updated.createdAt).toBe(true);

		const missingProfile = await api("PATCH", path, {
			token: user.token,
			json: { profileRestrictions: { maimaid: ["profile-z"] } },
		});
		expect(missingProfile.status).toBe(400);
		expect((await errorBody(missingProfile)).code).toBe(
			"invalid_profile_restriction",
		);

		const unknownGame = await api("PATCH", path, {
			token: user.token,
			json: { profileRestrictions: { chunithm: ["profile-a"] } },
		});
		expect(unknownGame.status).toBe(400);
		expect((await errorBody(unknownGame)).code).toBe(
			"invalid_profile_restriction",
		);

		const oversizedId = await api("PATCH", path, {
			token: user.token,
			json: { profileRestrictions: { maimaid: ["x".repeat(65)] } },
		});
		expect(oversizedId.status).toBe(400);

		const other = await createUser();
		const forbidden = await api("PATCH", path, {
			token: other.token,
			json: { profileRestrictions: {} },
		});
		expect(forbidden.status).toBe(404);
		expect((await errorBody(forbidden)).code).toBe(
			"authorization_not_found",
		);
	});
});

describe("OAuth backup access", () => {
	it("reads the latest backup and filters it by profile restrictions", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const seeded = await seedBackup(user.id, "maimaid", buildSnapshot());
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.read.maimaid"],
		});

		const response = await api("GET", "/oauth/v1/backup/maimaid/latest", {
			token: tokens.access_token,
		});
		expect(response.status).toBe(200);
		const body = await json<{
			backup: Record<string, unknown>;
			snapshot: BackupSnapshotJson;
		}>(response);
		expect(body.backup).toMatchObject({
			id: seeded.id,
			game: "maimaid",
			formatVersion: 1,
			clientVersion: "12.0.0",
			profileCount: 2,
		});
		expect(body.snapshot.profiles).toHaveLength(2);
		expect(body.snapshot.scores).toHaveLength(2);
		expect(body.snapshot.collections).toHaveLength(1);
		expect(body.snapshot.favoriteSongIds).toEqual(["song-1"]);
		// Privacy projection: settings are always empty and private profile
		// fields never appear, even without profile restrictions.
		expect(body.snapshot.settings).toEqual([]);
		const projectedProfile = body.snapshot.profiles[0]!;
		expect(Object.keys(projectedProfile).sort()).toEqual(
			[
				"active",
				"b15Count",
				"b15RecLimit",
				"b35Count",
				"b35RecLimit",
				"createdAt",
				"id",
				"name",
				"plate",
				"playerRating",
				"server",
				"title",
			].sort(),
		);
		expect(projectedProfile).toMatchObject({
			id: "profile-a",
			name: "Alpha",
			playerRating: 15000,
			active: true,
			plate: "MASTER",
			title: "Alpha Title",
		});
		// Owner-only third-party avatar links stay out of the OAuth projection.
		expect(projectedProfile).not.toHaveProperty("avatarUrl");
		expect(projectedProfile).not.toHaveProperty("dfUsername");
		const serialized = JSON.stringify(body);
		expect(serialized).not.toContain("avatar-a-bytes");
		expect(serialized).not.toContain("sgw-secret");
		expect(serialized).not.toContain("lxns-user");
		expect(serialized).not.toContain("assets2.lxns.net");
		expect(serialized).not.toContain("catalog_sort_ascending");

		const restricted = await obtainTokens(user, record, {
			scopes: ["openid", "backup.read.maimaid"],
			profileRestrictions: { maimaid: ["profile-a"] },
		});
		const filtered = await api("GET", "/oauth/v1/backup/maimaid/latest", {
			token: restricted.access_token,
		});
		expect(filtered.status).toBe(200);
		const filteredBody = await json<{ snapshot: BackupSnapshotJson }>(
			filtered,
		);
		expect(filteredBody.snapshot.profiles.map((item) => item.id)).toEqual([
			"profile-a",
		]);
		expect(
			filteredBody.snapshot.scores.map((item) => item.profileId),
		).toEqual(["profile-a"]);
		expect(filteredBody.snapshot.collections).toEqual([]);
		expect(filteredBody.snapshot.collectionItems).toEqual([]);
		expect(filteredBody.snapshot.favoriteSongIds).toEqual([]);
		expect(filteredBody.snapshot.settings).toEqual([]);

		const noScope = await obtainTokens(user, record, {
			scopes: ["openid"],
		});
		const insufficient = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest",
			{ token: noScope.access_token },
		);
		expect(insufficient.status).toBe(403);
		expect(insufficient.headers.get("WWW-Authenticate")).toContain(
			"insufficient_scope",
		);
		expect((await errorBody(insufficient)).error).toBe(
			"insufficient_scope",
		);

		const other = await createUser();
		const otherTokens = await obtainTokens(other, record, {
			scopes: ["openid", "backup.read.maimaid"],
		});
		const none = await api("GET", "/oauth/v1/backup/maimaid/latest", {
			token: otherTokens.access_token,
		});
		expect(none.status).toBe(404);
		expect((await errorBody(none)).code).toBe("backup_not_found");

		const invalidGame = await api("GET", "/oauth/v1/backup/invalid/latest", {
			token: tokens.access_token,
		});
		expect(invalidGame.status).toBe(400);
	});

	it("shares the backup read limit with full snapshot reads", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		await seedBackup(user.id, "maimaid", buildSnapshot());
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.read.maimaid"],
		});
		const authorizationResponse = await api(
			"GET",
			"/auth/v1/oauth/authorizations",
			{ token: user.token },
		);
		const authorizationId = (
			await json<{ authorizations: OAuthAuthorization[] }>(
				authorizationResponse,
			)
		).authorizations[0]!.id;
		const keyHash = Buffer.from(
			await crypto.subtle.digest(
				"SHA-256",
				new TextEncoder().encode(authorizationId),
			),
		).toString("hex");
		const windowMs = 3600 * 1000;
		const windowStart = Math.floor(Date.now() / windowMs) * windowMs;
		await db.run(
			"INSERT INTO rate_limit_counters(bucket,keyHash,windowStart,windowEnd,count) VALUES('oauth.backup.read',?,?,?,299)",
			keyHash,
			windowStart,
			windowStart + windowMs,
		);

		const lastAllowed = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest",
			{ token: tokens.access_token },
		);
		expect(lastAllowed.status).toBe(200);
		const fullSnapshotLimited = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest",
			{ token: tokens.access_token },
		);
		expect(fullSnapshotLimited.status).toBe(429);
		expect((await errorBody(fullSnapshotLimited)).code).toBe("rate_limited");
		const summaryLimited = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/summary",
			{ token: tokens.access_token },
		);
		expect(summaryLimited.status).toBe(429);
		expect((await errorBody(summaryLimited)).code).toBe("rate_limited");
	});

	it("writes a merged backup, keeps unauthorized profiles and prunes old snapshots", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const oldest = await seedBackup(
			user.id,
			"maimaid",
			buildSnapshot(),
			new Date(Date.now() - 3000).toISOString(),
		);
		await seedBackup(
			user.id,
			"maimaid",
			buildSnapshot(),
			new Date(Date.now() - 2000).toISOString(),
		);
		const latest = await seedBackup(
			user.id,
			"maimaid",
			buildSnapshot(),
			new Date(Date.now() - 1000).toISOString(),
		);
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.write.maimaid"],
		});

		const response = await putBackup(tokens.access_token, {
			baseBackupId: latest.id,
			profiles: [
				{
					id: "profile-a",
					name: "Alpha Updated",
					playerRating: 16000,
					// Private fields are not writable and must be ignored.
					dfUsername: "hijacked",
					avatarUrl: "https://evil.example/avatar.png",
					lastImportDf: 999,
				},
			],
			scores: [
				{
					profileId: "profile-a",
					chartKey: "new-chart",
					achievement: 101,
				},
			],
		});
		expect(response.status).toBe(200);
		const { backup } = await json<{
			backup: Record<string, unknown>;
		}>(response);
		expect(backup.id).not.toBe(latest.id);
		expect(backup).toMatchObject({
			game: "maimaid",
			formatVersion: 1,
			profileCount: 2,
			deviceName: `OAuth: ${record.name}`,
			clientVersion: "12.0.0",
		});

		const stored = await loadStoredSnapshot(String(backup.id));
		expect(stored.profiles.map((profile) => profile.id)).toEqual([
			"profile-a",
			"profile-b",
		]);
		expect(stored.profiles[0]).toMatchObject({
			id: "profile-a",
			name: "Alpha Updated",
			playerRating: 16000,
			active: true,
		});
		expect(
			new TextDecoder().decode(
				readHiddenBytes(stored.profiles[0], AVATAR_BYTES)!,
			),
		).toBe("avatar-a-bytes");
		expect(stored.profiles[1]!.name).toBe("Beta");
		// Private profile data and settings come from the baseline untouched.
		expect(stored.profiles[0]).toMatchObject({
			dfUsername: "lxns-user",
			avatarUrl: "https://assets2.lxns.net/avatar/alpha.png",
			lastImportDf: 111,
			lastImportLxns: 222,
		});
		expect(
			new TextDecoder().decode(
				readHiddenBytes(stored.profiles[0], SGWCMAID_BINDING)!,
			),
		).toBe("sgw-secret");
		expect(stored.settings).toHaveLength(1);
		expect(stored.settings[0]).toMatchObject({
			key: "android.maimaid.catalog_sort_ascending",
			boolValue: true,
		});
		expect(stored.scores).toHaveLength(1);
		expect(stored.scores[0]).toMatchObject({
			profileId: "profile-a",
			chartKey: "new-chart",
			achievement: 101,
		});
		expect(stored.collections).toHaveLength(1);

		const readyRows = await db.all<{ id: string }>(
			"SELECT id FROM backups WHERE userId=? AND game='maimaid' AND state='ready'",
			user.id,
		);
		expect(readyRows).toHaveLength(3);
		expect(readyRows.map((row) => row.id)).not.toContain(oldest.id);
		expect(await bucket.head(oldest.objectKey)).toBeNull();

		const conflict = await putBackup(tokens.access_token, {
			baseBackupId: oldest.id,
			favoriteSongIds: [],
		});
		expect(conflict.status).toBe(409);
		expect((await errorBody(conflict)).code).toBe("backup_conflict");
		expect((await errorBody(conflict)).message).toBe(
			"Latest backup changed; reload.",
		);

		const wrongGame = await putBackup(
			tokens.access_token,
			{ baseBackupId: String(backup.id) },
			"chunithmd",
		);
		expect(wrongGame.status).toBe(403);
		expect((await errorBody(wrongGame)).error).toBe("insufficient_scope");

		// Re-consenting narrows the stored authorization, so the write token
		// above is invalidated by design and a read-only token cannot write.
		const readOnly = await obtainTokens(user, record, {
			scopes: ["openid", "backup.read.maimaid"],
		});
		const forbidden = await putBackup(readOnly.access_token, {
			baseBackupId: String(backup.id),
		});
		expect(forbidden.status).toBe(403);
		expect((await errorBody(forbidden)).error).toBe("insufficient_scope");
	});

	it("allows only one concurrent OAuth write against a backup baseline", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const seeded = await seedBackup(user.id, "maimaid", buildSnapshot());
		const tokenResponse = await obtainTokens(user, record, {
			scopes: ["openid", "backup.write.maimaid"],
		});
		const tokens = new OAuthTokenService(db, env);
		const context = await tokens.authenticate(tokenResponse.access_token);
		const storage = new StorageService(env, bucket);
		const readObject = storage.getBytes.bind(storage);
		let waitingReaders = 0;
		let releaseReaders!: () => void;
		const bothReadersReady = new Promise<void>((resolve) => {
			releaseReaders = resolve;
		});
		storage.getBytes = async (key) => {
			if (key === seeded.objectKey && waitingReaders < 2) {
				waitingReaders += 1;
				if (waitingReaders === 2) releaseReaders();
				await bothReadersReady;
			}
			return readObject(key);
		};
		const authorizations = new OAuthAuthorizationService(
			db,
			env,
			storage,
			new OAuthAppService(db),
			tokens,
		);
		const writes = await Promise.allSettled([
			authorizations.writeLatestBackup(
				{ ...context },
				"maimaid",
				{
					baseBackupId: seeded.id,
					profiles: [{ id: "profile-a", name: "First writer" }],
				},
			),
			authorizations.writeLatestBackup(
				{ ...context },
				"maimaid",
				{
					baseBackupId: seeded.id,
					profiles: [{ id: "profile-a", name: "Second writer" }],
				},
			),
		]);
		const succeeded = writes.filter((result) => result.status === "fulfilled");
		const failed = writes.filter((result) => result.status === "rejected");
		expect(succeeded).toHaveLength(1);
		expect(failed).toHaveLength(1);
		if (failed[0]?.status === "rejected") {
			expect(failed[0].reason).toMatchObject({
				status: 409,
				code: "backup_conflict",
			});
		}
		expect(
			await db.get<{ n: number }>(
				"SELECT COUNT(*) AS n FROM backups WHERE userId=? AND game='maimaid' AND state='ready'",
				user.id,
			),
		).toEqual({ n: 2 });
	});

	it("enforces profile restrictions on writes", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const seeded = await seedBackup(user.id, "maimaid", buildSnapshot());
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.write.maimaid"],
			profileRestrictions: { maimaid: ["profile-a"] },
		});

		const otherProfile = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [{ id: "profile-b", name: "Beta Hijack" }],
		});
		expect(otherProfile.status).toBe(403);
		expect((await errorBody(otherProfile)).code).toBe("scope_restricted");

		const scores = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			scores: [{ profileId: "profile-b", chartKey: "hijack" }],
		});
		expect(scores.status).toBe(403);
		expect((await errorBody(scores)).code).toBe("scope_restricted");

		const collections = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			collections: [],
		});
		expect(collections.status).toBe(403);
		expect((await errorBody(collections)).code).toBe("scope_restricted");

		const newProfile = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [{ id: "profile-c", name: "Gamma" }],
		});
		expect(newProfile.status).toBe(403);

		const updated = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [{ id: "profile-a", name: "Alpha Renamed" }],
			scores: [
				{ profileId: "profile-a", chartKey: "fresh", achievement: 100 },
			],
		});
		expect(updated.status).toBe(200);
		const { backup } = await json<{ backup: Record<string, unknown> }>(
			updated,
		);
		const stored = await loadStoredSnapshot(String(backup.id));
		expect(
			stored.profiles.find((profile) => profile.id === "profile-a")!
				.name,
		).toBe("Alpha Renamed");
		expect(
			stored.profiles.find((profile) => profile.id === "profile-b")!
				.name,
		).toBe("Beta");
		expect(
			stored.scores.filter((score) => score.profileId === "profile-a"),
		).toHaveLength(1);
		expect(
			stored.scores.filter((score) => score.profileId === "profile-b"),
		).toHaveLength(1);
		expect(stored.collections).toHaveLength(1);
	});

	it("rejects malformed writes and missing baselines", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.write.maimaid"],
		});
		const noBackup = await putBackup(tokens.access_token, {
			baseBackupId: crypto.randomUUID(),
		});
		expect(noBackup.status).toBe(409);
		expect((await errorBody(noBackup)).code).toBe("backup_conflict");

		const seeded = await seedBackup(user.id, "maimaid", buildSnapshot());
		const badUuid = await putBackup(tokens.access_token, {
			baseBackupId: "not-a-uuid",
		});
		expect(badUuid.status).toBe(400);

		const missingId = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [{ name: "No id" }],
		});
		expect(missingId.status).toBe(400);
		expect((await errorBody(missingId)).code).toBe("invalid_request");

		const newWithoutName = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [{ id: "profile-new" }],
		});
		expect(newWithoutName.status).toBe(400);
		expect((await errorBody(newWithoutName)).code).toBe(
			"invalid_request",
		);

		const badField = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [{ id: "profile-a", playerRating: "high" }],
		});
		expect(badField.status).toBe(400);

		const ok = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [
				{
					id: "profile-new",
					name: "Gamma",
					playerRating: 9000,
					active: true,
				},
			],
		});
		expect(ok.status).toBe(200);
		const { backup } = await json<{ backup: Record<string, unknown> }>(ok);
		const stored = await loadStoredSnapshot(String(backup.id));
		expect(stored.profiles.map((profile) => profile.id)).toEqual([
			"profile-a",
			"profile-b",
			"profile-new",
		]);
		expect(stored.profiles[2]).toMatchObject({
			id: "profile-new",
			name: "Gamma",
			playerRating: 9000,
			active: true,
			dfUsername: "",
			avatarUrl: "",
			lastImportDf: 0,
			lastImportLxns: 0,
		});
		expect(
			readHiddenBytes(stored.profiles[2], SGWCMAID_BINDING),
		).toBeUndefined();
		expect(backup.profileCount).toBe(3);
	});
});

describe("OAuth request limits", () => {
	it("accepts large backup writes while other routes keep the 64 KiB cap", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const seeded = await seedBackup(user.id, "maimaid", buildSnapshot());
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.write.maimaid"],
		});
		const bigTitle = "x".repeat(96 * 1024);
		const write = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [{ id: "profile-a", title: bigTitle }],
		});
		expect(write.status).toBe(200);
		const { backup } = await json<{ backup: Record<string, unknown> }>(
			write,
		);
		const stored = await loadStoredSnapshot(String(backup.id));
		expect(stored.profiles[0]!.title).toHaveLength(bigTitle.length);

		const oversized = await putBackup(tokens.access_token, {
			baseBackupId: String(backup.id),
			profiles: [{ id: "profile-a", name: "x".repeat(17 * 1024 * 1024) }],
		});
		expect(oversized.status).toBe(413);
		expect((await errorBody(oversized)).code).toBe("backup_too_large");

		const limited = await api(
			"PATCH",
			`/auth/v1/oauth/authorizations/${crypto.randomUUID()}`,
			{
				token: user.token,
				headers: { Origin: "https://dash.rhythmeta.org" },
				json: { profileRestrictions: {}, padding: "x".repeat(96 * 1024) },
			},
		);
		expect(limited.status).toBe(413);
		expect((await errorBody(limited)).code).toBe("payload_too_large");
		// A 413 must stay readable cross-origin; without CORS headers the
		// dashboard can only report a network failure.
		expect(limited.headers.get("access-control-allow-origin")).toBe(
			"https://dash.rhythmeta.org",
		);

		// Icons are inlined into the JSON body, so the app registry accepts a
		// contract-sized icon instead of the 64 KiB default.
		const icon = `data:image/png;base64,${"A".repeat(262144 - 22)}`;
		const withIcon = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: { ...APP_INPUT, iconDataUrl: icon },
		});
		expect(withIcon.status).toBe(201);
		const { app: iconApp } = await json<{ app: OAuthApp }>(withIcon);
		expect(iconApp.iconDataUrl).toBe(icon);
	});
});

describe("OAuth CORS", () => {
	it("allows approved application origins for /oauth while keeping the allowlist", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		await createApprovedApp(developer, admin);
		const preflight = await api("OPTIONS", "/oauth/v1/token", {
			headers: {
				Origin: "https://app.example.com",
				"Access-Control-Request-Method": "POST",
			},
		});
		expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe(
			"https://app.example.com",
		);
		const allowedMethods = preflight.headers.get(
			"Access-Control-Allow-Methods",
		);
		expect(allowedMethods).toContain("POST");
		expect(allowedMethods).toContain("PUT");
		expect(
			preflight.headers.get("Access-Control-Allow-Headers"),
		).toContain("Authorization");

		const denied = await api("OPTIONS", "/oauth/v1/token", {
			headers: {
				Origin: "https://evil.example",
				"Access-Control-Request-Method": "POST",
			},
		});
		expect(
			denied.headers.get("Access-Control-Allow-Origin"),
		).toBeNull();

		const dashboard = await api("OPTIONS", "/auth/v1/oauth/apps", {
			headers: {
				Origin: "https://dash.rhythmeta.org",
				"Access-Control-Request-Method": "GET",
			},
		});
		expect(dashboard.headers.get("Access-Control-Allow-Origin")).toBe(
			"https://dash.rhythmeta.org",
		);
	});
});

describe("OAuth backup privacy", () => {
	it("rejects any settings field on writes", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const seeded = await seedBackup(user.id, "maimaid", buildSnapshot());
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.write.maimaid"],
		});
		for (const settings of [[], null, { key: "value" }]) {
			const response = await putBackup(tokens.access_token, {
				baseBackupId: seeded.id,
				settings,
			});
			expect(response.status).toBe(400);
			expect((await errorBody(response)).code).toBe(
				"settings_not_writable",
			);
		}
		expect(
			await db.get<{ n: number }>(
				"SELECT COUNT(*) AS n FROM backups WHERE userId=? AND game='maimaid'",
				user.id,
			),
		).toEqual({ n: 1 });
	});

	it("preserves unknown protobuf fields and settings across a merge write", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const binding = [21, 22, 23, 24, 25];
		const profileBytes = [
			...lengthDelimited(1, ascii("profile-a")),
			...lengthDelimited(2, ascii("Alpha")),
			...lengthDelimited(8, ascii("df-secret")),
			...lengthDelimited(18, binding),
		];
		const settingBytes = [
			...lengthDelimited(1, ascii("settings.secret")),
			...lengthDelimited(2, ascii("string")),
			...lengthDelimited(3, ascii("hidden")),
		];
		const seeded = await seedEncodedBackup(
			user.id,
			rawSnapshotBytes({
				profiles: [profileBytes],
				settings: [settingBytes],
				extra: [...varint(99 * 8 + 0), ...varint(7)],
			}),
		);
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.write.maimaid"],
		});

		const read = await api("GET", "/oauth/v1/backup/maimaid/latest", {
			token: tokens.access_token,
		});
		expect(read.status).toBe(200);
		const readBody = await json<{
			snapshot: {
				settings: unknown[];
				profiles: Record<string, unknown>[];
			};
		}>(read);
		expect(readBody.snapshot.settings).toEqual([]);
		expect(
			Object.keys(readBody.snapshot.profiles[0]!).sort(),
		).toEqual(
			[
				"active",
				"b15Count",
				"b15RecLimit",
				"b35Count",
				"b35RecLimit",
				"createdAt",
				"id",
				"name",
				"plate",
				"playerRating",
				"server",
				"title",
			].sort(),
		);
		const serializedRead = JSON.stringify(readBody);
		expect(serializedRead).not.toContain("df-secret");
		expect(serializedRead).not.toContain("hidden");
		expect(serializedRead).not.toContain("settings.secret");

		const write = await putBackup(tokens.access_token, {
			baseBackupId: seeded.id,
			profiles: [{ id: "profile-a", name: "Alpha Renamed" }],
		});
		expect(write.status).toBe(200);
		const { backup } = await json<{ backup: Record<string, unknown> }>(
			write,
		);
		const stored = await loadStoredSnapshot(String(backup.id));
		expect(stored.profiles[0]!.name).toBe("Alpha Renamed");
		expect(stored.profiles[0]!.dfUsername).toBe("df-secret");
		expect(
			readHiddenBytes(stored.profiles[0], SGWCMAID_BINDING),
		).toEqual(new Uint8Array(binding));
		expect(stored.settings).toHaveLength(1);
		expect(stored.settings[0]).toMatchObject({
			key: "settings.secret",
			stringValue: "hidden",
		});
		expect(readUnknownFields(stored).map((field) => field.field)).toEqual([
			99,
		]);
		const protobuf = await loadStoredProtobuf(String(backup.id));
		expect(
			Buffer.from(protobuf).indexOf(
				Buffer.from(lengthDelimited(18, binding)),
			),
		).toBeGreaterThan(-1);
		expect(
			Buffer.from(protobuf).indexOf(
				Buffer.from(lengthDelimited(8, ascii("df-secret"))),
			),
		).toBeGreaterThan(-1);
		expect(stored.settings).toHaveLength(1);
	});
});

describe("OAuth redirect URI safety", () => {
	it("rejects executable redirect URI schemes", async () => {
		const developer = await createUser();
		const maliciousUris = [
			"javascript://example.com/%0aalert(1)",
			"JaVaScRiPt://example.com/%0aalert(1)",
			"vbscript://example.com/x",
			"data://text/html,<script>alert(1)</script>",
			"blob://example.com/0b6c1a2d",
			"file://server/share/callback",
			"java%73cript://example.com/%0aalert(1)",
			"java%2573cript://example.com/%0aalert(1)",
			"about://config",
		];
		for (const redirectUri of maliciousUris) {
			const response = await api("POST", "/auth/v1/oauth/apps", {
				token: developer.token,
				json: { ...APP_INPUT, redirectUris: [redirectUri] },
			});
			expect(response.status, redirectUri).toBe(400);
		}
		const apps = await api("GET", "/auth/v1/oauth/apps", {
			token: developer.token,
		});
		expect(
			(await json<{ apps: OAuthApp[] }>(apps)).apps,
		).toHaveLength(0);
	});

	it("accepts custom native-app schemes through consent and token exchange", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin, {
			redirectUris: [
				"com.example.app://callback",
				"https://app.example.com/callback",
			],
		});
		expect(record.redirectUris[0]).toBe("com.example.app://callback");
		const pkce = await createPkce();
		const info = await api(
			"GET",
			`/oauth/v1/authorize?${new URLSearchParams({
				client_id: record.clientId,
				redirect_uri: "com.example.app://callback",
				response_type: "code",
				scope: "openid",
				state: "native-state",
				code_challenge: pkce.challenge,
				code_challenge_method: "S256",
			}).toString()}`,
		);
		expect(info.status).toBe(200);
		expect(
			(await json<{ redirectUri: string }>(info)).redirectUri,
		).toBe("com.example.app://callback");

		const tokens = await obtainTokens(user, record, {
			scopes: ["openid"],
		});
		expect(tokens.access_token.split(".")).toHaveLength(3);
	});

	it("deduplicates redirect URIs before enforcing the five-URI limit", async () => {
		const developer = await createUser();
		const response = await api("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: {
				...APP_INPUT,
				redirectUris: [
					"https://app.example.com/callback",
					"https://app.example.com/callback",
					"https://b.example.com/callback",
					"https://c.example.com/callback",
					"https://d.example.com/callback",
					"https://e.example.com/callback",
				],
			},
		});
		expect(response.status).toBe(201);
		const { app: created } = await json<{ app: OAuthApp }>(response);
		expect(created.redirectUris).toHaveLength(5);
	});
});

describe("OAuth authentication ordering", () => {
	it("rejects anonymous backup and userinfo requests before body parsing", async () => {
		const user = await createUser();
		const seeded = await seedBackup(user.id, "maimaid", buildSnapshot());

		const validJson = await api(
			"PUT",
			"/oauth/v1/backup/maimaid/latest",
			{ json: { baseBackupId: seeded.id } },
		);
		expect(validJson.status).toBe(401);
		expect(validJson.headers.get("WWW-Authenticate")).toContain(
			"invalid_token",
		);
		expect((await errorBody(validJson)).error).toBe("invalid_token");

		const malformedJson = await api(
			"PUT",
			"/oauth/v1/backup/maimaid/latest",
			{
				body: "{this is not json",
				contentType: "application/json",
			},
		);
		expect(malformedJson.status).toBe(401);
		expect((await errorBody(malformedJson)).error).toBe("invalid_token");

		const largeJson = await api(
			"PUT",
			"/oauth/v1/backup/maimaid/latest",
			{
				body: JSON.stringify({
					baseBackupId: crypto.randomUUID(),
					favoriteSongIds: ["x".repeat(200_000)],
				}),
				contentType: "application/json",
			},
		);
		expect(largeJson.status).toBe(401);
		expect((await errorBody(largeJson)).error).toBe("invalid_token");

		const settingsJson = await api(
			"PUT",
			"/oauth/v1/backup/maimaid/latest",
			{ json: { baseBackupId: seeded.id, settings: [] } },
		);
		expect(settingsJson.status).toBe(401);
		expect((await errorBody(settingsJson)).error).toBe("invalid_token");

		const getBackup = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest",
		);
		expect(getBackup.status).toBe(401);
		expect((await errorBody(getBackup)).error).toBe("invalid_token");

		const userinfo = await api("GET", "/oauth/v1/userinfo");
		expect(userinfo.status).toBe(401);
		expect((await errorBody(userinfo)).error).toBe("invalid_token");

		const invalidToken = await api(
			"PUT",
			"/oauth/v1/backup/maimaid/latest",
			{
				token: "not-a-jwt",
				json: { baseBackupId: seeded.id },
			},
		);
		expect(invalidToken.status).toBe(401);
		expect((await errorBody(invalidToken)).error).toBe("invalid_token");
	});
});

describe("OAuth device authorization (RFC 8628)", () => {
	it("completes the device flow for a callback-less application", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin, {
			name: "CLI App",
			redirectUris: [],
			scopes: ["openid", "profile", "backup.read.maimaid"],
		});
		expect(record.redirectUris).toEqual([]);

		const started = await startDeviceOk(record, "openid profile");
		expect(started.user_code).toMatch(/^[A-Z0-9]{4}-[A-Z0-9]{4}$/u);
		expect(started.user_code).not.toMatch(/[IO01]/u);
		expect(started.device_code.length).toBeGreaterThanOrEqual(60);
		expect(started.verification_uri).toBe(
			`${env.APP_PUBLIC_URL}/oauth/device`,
		);
		expect(started.verification_uri_complete).toBe(
			`${started.verification_uri}?user_code=${encodeURIComponent(started.user_code)}`,
		);
		expect(started.expires_in).toBe(600);
		expect(started.interval).toBe(5);

		// Lookup is case-insensitive and tolerates spaces around the code.
		const verify = await verifyDevice(
			user,
			` ${started.user_code.toLowerCase().replace("-", " - ")} `,
		);
		expect(verify.status).toBe(200);
		const info = await json<{
			userCode: string;
			status: string;
			expiresAt: string;
			createdAt: string;
			app: Record<string, unknown>;
			scopes: string[];
		}>(verify);
		expect(info.userCode).toBe(started.user_code);
		expect(info.status).toBe("pending");
		expect(info.expiresAt).toBeTruthy();
		expect(info.createdAt).toBeTruthy();
		expect(info.scopes).toEqual(["openid", "profile"]);
		expect(info.app).toMatchObject({
			clientId: record.clientId,
			name: "CLI App",
			developerHandle: `${developer.username}#${developer.discriminator}`,
		});
		expect(info.app).not.toHaveProperty("clientSecret");

		const approve = await authorizeDevice(user, {
			userCode: started.user_code,
			decision: "approve",
		});
		expect(approve.status).toBe(200);
		expect(await json(approve)).toEqual({
			status: "approved",
			userCode: started.user_code,
		});
		expect(
			(
				await json<{ status: string }>(
					await verifyDevice(user, started.user_code),
				)
			).status,
		).toBe("approved");

		const tokenResponse = await pollDevice(
			record,
			started.device_code,
		);
		expect(tokenResponse.status).toBe(200);
		const tokens = await json<OAuthTokenResponse>(tokenResponse);
		expect(tokens.scope).toBe("openid profile");
		expect(tokens.refresh_token).toBeTruthy();
		expect(tokens.id_token).toBeTruthy();
		const claims = JSON.parse(
			Buffer.from(
				tokens.access_token.split(".")[1]!,
				"base64url",
			).toString("utf8"),
		) as Record<string, unknown>;
		expect(claims).toMatchObject({
			sub: user.id,
			client_id: record.clientId,
			scope: "openid profile",
			aud: "rhythmeta-oauth",
		});
		expect(
			(
				await api("GET", "/oauth/v1/userinfo", {
					token: tokens.access_token,
				})
			).status,
		).toBe(200);

		const replay = await pollDevice(record, started.device_code);
		expect(replay.status).toBe(400);
		expect((await errorBody(replay)).error).toBe("invalid_grant");

		const consumedVerify = await verifyDevice(
			user,
			started.user_code,
		);
		expect(consumedVerify.status).toBe(409);
		expect((await errorBody(consumedVerify)).code).toBe(
			"device_code_already_used",
		);

		const authorizations = await json<{
			authorizations: OAuthAuthorization[];
		}>(
			await api("GET", "/auth/v1/oauth/authorizations", {
				token: user.token,
			}),
		);
		expect(authorizations.authorizations).toHaveLength(1);
		expect(authorizations.authorizations[0]).toMatchObject({
			scopes: ["openid", "profile"],
			app: { id: record.id },
		});
	});

	it("consumes an approved device code exactly once under concurrency", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const started = await startDeviceOk(record, "openid");
		expect(
			(
				await authorizeDevice(user, {
					userCode: started.user_code,
					decision: "approve",
				})
			).status,
		).toBe(200);
		const responses = await Promise.all([
			pollDevice(record, started.device_code),
			pollDevice(record, started.device_code),
		]);
		expect(responses.map((response) => response.status).sort()).toEqual([
			200, 400,
		]);
		const failed = responses.find((response) => response.status === 400);
		expect((await errorBody(failed!)).error).toBe("invalid_grant");
	});

	it("lets only one user claim a device code under concurrent approvals", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const first = await createUser();
		const second = await createUser();
		const record = await createApprovedApp(developer, admin);
		const started = await startDeviceOk(record, "openid");

		const responses = await Promise.all([
			authorizeDevice(first, {
				userCode: started.user_code,
				decision: "approve",
			}),
			authorizeDevice(second, {
				userCode: started.user_code,
				decision: "approve",
			}),
		]);
		expect(responses.map((response) => response.status).sort()).toEqual([
			200, 409,
		]);
		const winnerIndex = responses.findIndex(
			(response) => response.status === 200,
		);
		expect(winnerIndex).toBeGreaterThanOrEqual(0);
		const winner = winnerIndex === 0 ? first : second;
		const loser = winnerIndex === 0 ? second : first;
		const failed = responses[winnerIndex === 0 ? 1 : 0]!;
		expect((await errorBody(failed)).code).toBe(
			"device_code_already_used",
		);

		// The losing user never got an authorization row for this application.
		expect(
			await db.get(
				"SELECT id FROM oauth_authorizations WHERE appId=? AND userId=?",
				record.id,
				loser.id,
			),
		).toBeNull();
		const winnerAuthorization = await db.get<{ id: string }>(
			"SELECT id FROM oauth_authorizations WHERE appId=? AND userId=?",
			record.id,
			winner.id,
		);
		expect(winnerAuthorization).not.toBeNull();
		expect(
			await db.get<{
				status: string;
				userId: string | null;
				authorizationId: string | null;
			}>(
				"SELECT status,userId,authorizationId FROM oauth_device_codes WHERE userCode=?",
				started.user_code,
			),
		).toEqual({
			status: "approved",
			userId: winner.id,
			authorizationId: winnerAuthorization!.id,
		});

		// The winning confirmation can be exchanged for tokens.
		const tokenResponse = await pollDevice(record, started.device_code);
		expect(tokenResponse.status).toBe(200);
		const tokens = await json<OAuthTokenResponse>(tokenResponse);
		expect(tokens.scope).toBe("openid");
		const claims = JSON.parse(
			Buffer.from(
				tokens.access_token.split(".")[1]!,
				"base64url",
			).toString("utf8"),
		) as Record<string, unknown>;
		expect(claims.sub).toBe(winner.id);
	});

	it("defaults to every approved scope when none is requested", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin, {
			redirectUris: [],
			scopes: ["backup.write.maimaid", "profile"],
		});
		const started = await startDeviceOk(record);
		const info = await json<{ scopes: string[] }>(
			await verifyDevice(user, started.user_code),
		);
		expect(info.scopes).toEqual([
			"profile",
			"backup.read.maimaid",
			"backup.write.maimaid",
		]);
	});

	it("polls with authorization_pending, backs off on slow_down and then issues tokens", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const started = await startDeviceOk(record, "openid");

		const first = await pollDevice(record, started.device_code);
		expect(first.status).toBe(400);
		expect((await errorBody(first)).error).toBe("authorization_pending");
		const afterFirst = await db.get<{
			intervalSeconds: number;
			lastPolledAt: string | null;
		}>(
			"SELECT intervalSeconds,lastPolledAt FROM oauth_device_codes WHERE userCode=?",
			started.user_code,
		);
		expect(afterFirst!.lastPolledAt).not.toBeNull();

		const second = await pollDevice(record, started.device_code);
		expect((await errorBody(second)).error).toBe("slow_down");
		expect(
			(
				await db.get<{ intervalSeconds: number }>(
					"SELECT intervalSeconds FROM oauth_device_codes WHERE userCode=?",
					started.user_code,
				)
			)!.intervalSeconds,
		).toBe(10);

		await db.run(
			"UPDATE oauth_device_codes SET intervalSeconds=55 WHERE userCode=?",
			started.user_code,
		);
		const third = await pollDevice(record, started.device_code);
		expect((await errorBody(third)).error).toBe("slow_down");
		expect(
			(
				await db.get<{ intervalSeconds: number }>(
					"SELECT intervalSeconds FROM oauth_device_codes WHERE userCode=?",
					started.user_code,
				)
			)!.intervalSeconds,
		).toBe(60);

		await db.run(
			"UPDATE oauth_device_codes SET intervalSeconds=60 WHERE userCode=?",
			started.user_code,
		);
		const fourth = await pollDevice(record, started.device_code);
		expect((await errorBody(fourth)).error).toBe("slow_down");
		expect(
			(
				await db.get<{ intervalSeconds: number }>(
					"SELECT intervalSeconds FROM oauth_device_codes WHERE userCode=?",
					started.user_code,
				)
			)!.intervalSeconds,
		).toBe(60);

		// An approved code is exchanged even right after a throttled poll.
		expect(
			(
				await authorizeDevice(user, {
					userCode: started.user_code,
					decision: "approve",
				})
			).status,
		).toBe(200);
		const tokens = await pollDevice(record, started.device_code);
		expect(tokens.status).toBe(200);
		expect((await json<OAuthTokenResponse>(tokens)).scope).toBe("openid");
	});

	it("returns access_denied after the user denies the request", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const started = await startDeviceOk(record, "openid");
		const deny = await authorizeDevice(user, {
			userCode: started.user_code,
			decision: "deny",
		});
		expect(deny.status).toBe(200);
		expect(await json(deny)).toEqual({
			status: "denied",
			userCode: started.user_code,
		});
		expect(
			(
				await json<{ status: string }>(
					await verifyDevice(user, started.user_code),
				)
			).status,
		).toBe("denied");
		const polled = await pollDevice(record, started.device_code);
		expect(polled.status).toBe(400);
		expect((await errorBody(polled)).error).toBe("access_denied");
		const again = await authorizeDevice(user, {
			userCode: started.user_code,
			decision: "approve",
		});
		expect(again.status).toBe(409);
		expect((await errorBody(again)).code).toBe(
			"device_code_already_used",
		);
	});

	it("rejects expired and unknown device codes", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const started = await startDeviceOk(record, "openid");
		await db.run(
			"UPDATE oauth_device_codes SET expiresAt=? WHERE userCode=?",
			new Date(Date.now() - 1000).toISOString(),
			started.user_code,
		);
		const verify = await verifyDevice(user, started.user_code);
		expect(verify.status).toBe(400);
		expect((await errorBody(verify)).code).toBe("device_code_expired");
		const approve = await authorizeDevice(user, {
			userCode: started.user_code,
			decision: "approve",
		});
		expect(approve.status).toBe(400);
		expect((await errorBody(approve)).code).toBe("device_code_expired");
		const polled = await pollDevice(record, started.device_code);
		expect(polled.status).toBe(400);
		expect((await errorBody(polled)).error).toBe("expired_token");

		const missing = await verifyDevice(user, "ZZZZ-ZZZZ");
		expect(missing.status).toBe(404);
		expect((await errorBody(missing)).code).toBe(
			"device_code_not_found",
		);
		const malformed = await verifyDevice(user, "not-a-code");
		expect(malformed.status).toBe(404);
		const unknownPoll = await pollDevice(record, "nonexistent-code");
		expect(unknownPoll.status).toBe(400);
		expect((await errorBody(unknownPoll)).error).toBe("invalid_grant");
	});

	it("validates client credentials and application status", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const wrongSecret = await api(
			"POST",
			"/oauth/v1/device_authorization",
			{
				form: {
					client_id: record.clientId,
					client_secret: "rhys_wrong",
				},
			},
		);
		expect(wrongSecret.status).toBe(401);
		expect((await errorBody(wrongSecret)).error).toBe("invalid_client");
		const unknownClient = await api(
			"POST",
			"/oauth/v1/device_authorization",
			{
				form: {
					client_id: "rhy_missing",
					client_secret: "rhys_missing",
				},
			},
		);
		expect(unknownClient.status).toBe(401);
		expect((await errorBody(unknownClient)).error).toBe(
			"invalid_client",
		);

		const escalation = await startDevice(record, "backup.read.chunithmd");
		expect(escalation.status).toBe(400);
		expect((await errorBody(escalation)).error).toBe("invalid_scope");

		const jsonStart = await api(
			"POST",
			"/oauth/v1/device_authorization",
			{
				json: {
					client_id: record.clientId,
					client_secret: record.clientSecret,
					scope: "openid",
				},
			},
		);
		expect(jsonStart.status).toBe(200);

		// Basic authentication works without any request body or content type.
		const basicStart = await api(
			"POST",
			"/oauth/v1/device_authorization",
			{
				headers: {
					Authorization: `Basic ${Buffer.from(
						`${record.clientId}:${record.clientSecret}`,
					).toString("base64")}`,
				},
			},
		);
		expect(basicStart.status).toBe(200);
		expect(
			(await json<DeviceAuthorization>(basicStart)).interval,
		).toBe(5);

		const started = await startDeviceOk(record, "openid");
		const wrongPollSecret = await api("POST", "/oauth/v1/token", {
			form: {
				grant_type: DEVICE_GRANT_TYPE,
				device_code: started.device_code,
				client_id: record.clientId,
				client_secret: "rhys_wrong",
			},
		});
		expect(wrongPollSecret.status).toBe(401);
		expect((await errorBody(wrongPollSecret)).error).toBe(
			"invalid_client",
		);
		const missingCode = await api("POST", "/oauth/v1/token", {
			form: {
				grant_type: DEVICE_GRANT_TYPE,
				client_id: record.clientId,
				client_secret: record.clientSecret,
			},
		});
		expect(missingCode.status).toBe(400);
		expect((await errorBody(missingCode)).error).toBe(
			"invalid_request",
		);

		const pendingApp = await createAppRecord(developer, {
			name: "Pending Device App",
			redirectUris: [],
		});
		const unavailable = await startDevice(pendingApp, "openid");
		expect(unavailable.status).toBe(400);
		expect((await errorBody(unavailable)).error).toBe(
			"app_not_available",
		);

		// An application that is no longer approved cannot complete the flow.
		await db.run(
			"UPDATE oauth_apps SET status='pending' WHERE id=?",
			record.id,
		);
		const verifyAfterDowngrade = await verifyDevice(
			user,
			started.user_code,
		);
		expect(verifyAfterDowngrade.status).toBe(400);
		expect((await errorBody(verifyAfterDowngrade)).code).toBe(
			"app_not_available",
		);
		const pollAfterDowngrade = await pollDevice(
			record,
			started.device_code,
		);
		expect(pollAfterDowngrade.status).toBe(400);
		expect((await errorBody(pollAfterDowngrade)).error).toBe(
			"invalid_grant",
		);
	});

	it("rejects callback authorization for applications without redirect URIs", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin, {
			redirectUris: [],
		});
		const pkce = await createPkce();
		const authorizeQuery = new URLSearchParams({
			client_id: record.clientId,
			redirect_uri: "https://app.example.com/callback",
			response_type: "code",
			scope: "openid",
			code_challenge: pkce.challenge,
			code_challenge_method: "S256",
		});
		const get = await api(
			"GET",
			`/oauth/v1/authorize?${authorizeQuery.toString()}`,
		);
		expect(get.status).toBe(400);
		expect((await errorBody(get)).code).toBe("invalid_redirect_uri");
		const post = await api("POST", "/oauth/v1/authorize", {
			token: user.token,
			json: {
				clientId: record.clientId,
				redirectUri: "https://app.example.com/callback",
				scopes: ["openid"],
				codeChallenge: pkce.challenge,
				codeChallengeMethod: "S256",
				decision: "approve",
			},
		});
		expect(post.status).toBe(400);
		expect((await errorBody(post)).code).toBe("invalid_redirect_uri");
	});

	it("lets applications with redirect URIs use the device flow too", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const started = await startDeviceOk(record, "openid");
		expect(
			(
				await authorizeDevice(user, {
					userCode: started.user_code,
					decision: "approve",
				})
			).status,
		).toBe(200);
		const tokens = await pollDevice(record, started.device_code);
		expect(tokens.status).toBe(200);
		expect((await json<OAuthTokenResponse>(tokens)).scope).toBe("openid");
	});

	it("applies profile restrictions approved on the device page", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		await seedBackup(user.id, "maimaid", buildSnapshot());

		const started = await startDeviceOk(
			record,
			"openid backup.read.maimaid",
		);
		const invalid = await authorizeDevice(user, {
			userCode: started.user_code,
			decision: "approve",
			profileRestrictions: { maimaid: ["profile-missing"] },
		});
		expect(invalid.status).toBe(400);
		expect((await errorBody(invalid)).code).toBe(
			"invalid_profile_restriction",
		);
		expect(
			(
				await json<{ status: string }>(
					await verifyDevice(user, started.user_code),
				)
			).status,
		).toBe("pending");

		const approve = await authorizeDevice(user, {
			userCode: started.user_code,
			decision: "approve",
			profileRestrictions: { maimaid: ["profile-a"] },
		});
		expect(approve.status).toBe(200);

		const authorizations = await json<{
			authorizations: OAuthAuthorization[];
		}>(
			await api("GET", "/auth/v1/oauth/authorizations", {
				token: user.token,
			}),
		);
		expect(authorizations.authorizations[0]).toMatchObject({
			scopes: ["openid", "backup.read.maimaid"],
			profileRestrictions: { maimaid: ["profile-a"] },
		});

		const tokens = await json<OAuthTokenResponse>(
			await pollDevice(record, started.device_code),
		);
		const backup = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest",
			{ token: tokens.access_token },
		);
		expect(backup.status).toBe(200);
		const backupBody = await json<{
			snapshot: { profiles: Array<{ id: string }> };
		}>(backup);
		expect(backupBody.snapshot.profiles.map((item) => item.id)).toEqual([
			"profile-a",
		]);
	});

	it("cleans up device codes that expired more than a day ago", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const record = await createApprovedApp(developer, admin);
		const fresh = await startDeviceOk(record, "openid");
		const longExpired = new Date(Date.now() - 2 * 86_400_000).toISOString();
		await db.run(
			`INSERT INTO oauth_device_codes(id,appId,deviceCodeHash,userCode,scopes,status,intervalSeconds,expiresAt,createdAt)
			VALUES(?,?,?,?,'[]','pending',5,?,?)`,
			crypto.randomUUID(),
			record.id,
			"f".repeat(64),
			"ZZZZ-ZZZZ",
			longExpired,
			longExpired,
		);
		expect(
			await db.get(
				"SELECT id FROM oauth_device_codes WHERE userCode='ZZZZ-ZZZZ'",
			),
		).toBeTruthy();

		await worker.scheduled(
			{ scheduledTime: Date.UTC(2026, 10, 28, 0, 0, 0) } as never,
			bindings,
		);
		expect(
			await db.get(
				"SELECT id FROM oauth_device_codes WHERE userCode='ZZZZ-ZZZZ'",
			),
		).toBeNull();
		expect(
			await db.get(
				"SELECT id FROM oauth_device_codes WHERE userCode=?",
				fresh.user_code,
			),
		).toBeTruthy();
	});
});

describe("OAuth backup convenience API", () => {
	type Page = {
		total: number;
		limit: number;
		offset: number;
		items: Array<Record<string, unknown>>;
	};

	it("serves summary, profile detail, scores, play records and collections", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const seeded = await seedBackup(
			user.id,
			"maimaid",
			buildConvenienceSnapshot(),
		);
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.read.maimaid"],
		});
		const auth = { token: tokens.access_token };

		const summaryResponse = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/summary",
			auth,
		);
		expect(summaryResponse.status).toBe(200);
		const summary = await json<{
			backup: Record<string, unknown>;
			profiles: Array<Record<string, unknown>>;
			collections: { collectionCount: number; itemCount: number };
		}>(summaryResponse);
		expect(summary.backup).toMatchObject({
			id: seeded.id,
			game: "maimaid",
			clientVersion: "12.1.0",
			profileCount: 3,
		});
		expect(summary.profiles).toHaveLength(3);
		expect(summary.profiles[0]).toMatchObject({
			id: "profile-a",
			name: "Alpha",
			server: "jp",
			active: true,
			createdAt: 1000,
			playerRating: 15000,
			plate: "MASTER",
			title: "Alpha Title",
			scoreCount: 3,
			playRecordCount: 3,
			lastPlayedAt: 3000,
		});
		expect(summary.profiles[1]).toMatchObject({
			id: "profile-b",
			scoreCount: 2,
			playRecordCount: 1,
			lastPlayedAt: 1500,
		});
		expect(summary.profiles[2]).toMatchObject({
			id: "profile-c",
			scoreCount: 0,
			playRecordCount: 0,
			lastPlayedAt: null,
		});
		expect(summary.collections).toEqual({
			collectionCount: 2,
			itemCount: 4,
		});
		const summaryJson = JSON.stringify(summary);
		for (const secret of [
			"lxns-user",
			"assets2.lxns.net",
			"avatar-a-bytes",
			"sgw-secret",
			"settings",
		])
			expect(summaryJson).not.toContain(secret);

		const alphaDetail = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/profiles/profile-a",
			auth,
		);
		expect(alphaDetail.status).toBe(200);
		const detail = await json<{
			profile: Record<string, unknown>;
			scores: Array<Record<string, unknown>>;
			playRecords: Array<Record<string, unknown>>;
		}>(alphaDetail);
		expect(detail.profile).toEqual({
			id: "profile-a",
			name: "Alpha",
			server: "jp",
			active: true,
			createdAt: 1000,
			playerRating: 15000,
			plate: "MASTER",
			b35Count: 0,
			b15Count: 0,
			b35RecLimit: 0,
			b15RecLimit: 0,
			title: "Alpha Title",
		});
		expect(detail.scores).toHaveLength(3);
		expect(
			detail.scores.every((item) => item.profileId === "profile-a"),
		).toBe(true);
		expect(detail.playRecords).toHaveLength(3);
		const detailJson = JSON.stringify(detail);
		expect(detailJson).not.toContain("lxns-user");
		expect(detailJson).not.toContain("settings");
		expect(detailJson).not.toContain("avatar-a-bytes");

		const missingDetail = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/profiles/profile-missing",
			auth,
		);
		expect(missingDetail.status).toBe(404);
		expect((await errorBody(missingDetail)).code).toBe(
			"profile_not_found",
		);
		const betaDetail = await json<{
			profile: Record<string, unknown>;
			scores: unknown[];
			playRecords: unknown[];
		}>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/profiles/profile-b",
				auth,
			),
		);
		expect(betaDetail.profile).toMatchObject({
			id: "profile-b",
			name: "Beta",
			active: false,
		});
		expect(betaDetail.scores).toHaveLength(2);
		expect(betaDetail.playRecords).toHaveLength(1);

		const defaultScores = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/scores",
			auth,
		);
		expect(defaultScores.status).toBe(200);
		const defaultPage = await json<Page>(defaultScores);
		expect(defaultPage).toMatchObject({
			total: 5,
			limit: 100,
			offset: 0,
		});
		expect(defaultPage.items.map((item) => item.chartKey)).toEqual([
			"beta-2",
			"alpha-1",
			"alpha-2",
			"alpha-3",
			"beta-1",
		]);

		const paged = await json<Page>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/scores?limit=2&offset=1",
				auth,
			),
		);
		expect(paged).toMatchObject({ total: 5, limit: 2, offset: 1 });
		expect(paged.items.map((item) => item.chartKey)).toEqual([
			"alpha-1",
			"alpha-2",
		]);

		const byDxScore = await json<Page>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/scores?sort=dxScore&order=asc",
				auth,
			),
		);
		expect(byDxScore.items.map((item) => item.chartKey)).toEqual([
			"alpha-3",
			"beta-1",
			"alpha-1",
			"beta-2",
			"alpha-2",
		]);

		const byAchievedAt = await json<Page>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/scores?sort=achievedAt",
				auth,
			),
		);
		expect(byAchievedAt.items.map((item) => item.chartKey)).toEqual([
			"alpha-1",
			"beta-2",
			"alpha-3",
			"beta-1",
			"alpha-2",
		]);

		const filteredScores = await json<Page>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/scores?profileId=profile-a",
				auth,
			),
		);
		expect(filteredScores.total).toBe(3);
		expect(
			filteredScores.items.every(
				(item) => item.profileId === "profile-a",
			),
		).toBe(true);

		const defaultRecords = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/play-records",
			auth,
		);
		expect(defaultRecords.status).toBe(200);
		const recordsPage = await json<Page>(defaultRecords);
		expect(recordsPage).toMatchObject({
			total: 4,
			limit: 50,
			offset: 0,
		});
		expect(recordsPage.items.map((item) => item.id)).toEqual([
			"rec-a1",
			"rec-a3",
			"rec-b1",
			"rec-a2",
		]);
		const pagedRecords = await json<Page>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/play-records?limit=2&offset=1",
				auth,
			),
		);
		expect(pagedRecords.items.map((item) => item.id)).toEqual([
			"rec-a3",
			"rec-b1",
		]);
		const filteredRecords = await json<Page>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/play-records?profileId=profile-a",
				auth,
			),
		);
		expect(filteredRecords.total).toBe(3);
		expect(filteredRecords.items.map((item) => item.id)).toEqual([
			"rec-a1",
			"rec-a3",
			"rec-a2",
		]);

		const collectionsResponse = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/collections",
			auth,
		);
		expect(collectionsResponse.status).toBe(200);
		const collections = await json<{
			collections: Array<Record<string, unknown>>;
			items: Array<Record<string, unknown>>;
		}>(collectionsResponse);
		expect(collections.collections).toHaveLength(2);
		expect(collections.items).toHaveLength(4);
		expect(collections.collections[0]).toMatchObject({
			id: "collection-1",
			name: "Favourites",
		});
	});

	it("applies profile restrictions to every convenience endpoint", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		await seedBackup(user.id, "maimaid", buildConvenienceSnapshot());
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.read.maimaid"],
			profileRestrictions: { maimaid: ["profile-a"] },
		});
		const auth = { token: tokens.access_token };

		const summary = await json<{
			profiles: Array<{ id: string }>;
			collections: { collectionCount: number; itemCount: number };
		}>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/summary",
				auth,
			),
		);
		expect(summary.profiles.map((item) => item.id)).toEqual([
			"profile-a",
		]);
		expect(summary.collections).toEqual({
			collectionCount: 0,
			itemCount: 0,
		});

		expect(
			(
				await api(
					"GET",
					"/oauth/v1/backup/maimaid/latest/profiles/profile-a",
					auth,
				)
			).status,
		).toBe(200);
		for (const profileId of ["profile-b", "profile-missing"]) {
			const denied = await api(
				"GET",
				`/oauth/v1/backup/maimaid/latest/profiles/${profileId}`,
				auth,
			);
			expect(denied.status, profileId).toBe(403);
			expect((await errorBody(denied)).code).toBe(
				"profile_not_authorized",
			);
		}

		const scores = await json<Page>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/scores",
				auth,
			),
		);
		expect(scores.total).toBe(3);
		expect(
			scores.items.every((item) => item.profileId === "profile-a"),
		).toBe(true);
		const deniedScores = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/scores?profileId=profile-b",
			auth,
		);
		expect(deniedScores.status).toBe(403);
		expect((await errorBody(deniedScores)).code).toBe(
			"profile_not_authorized",
		);

		const records = await json<Page>(
			await api(
				"GET",
				"/oauth/v1/backup/maimaid/latest/play-records",
				auth,
			),
		);
		expect(records.total).toBe(3);

		const collections = await api(
			"GET",
			"/oauth/v1/backup/maimaid/latest/collections",
			auth,
		);
		expect(collections.status).toBe(403);
		expect((await errorBody(collections)).code).toBe("scope_restricted");
	});

	it("enforces scopes, query validation and missing backups", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		await seedBackup(user.id, "maimaid", buildConvenienceSnapshot());

		const noScope = await obtainTokens(user, record, {
			scopes: ["openid"],
		});
		for (const path of [
			"summary",
			"scores",
			"play-records",
			"collections",
			"profiles/profile-a",
		]) {
			const response = await api(
				"GET",
				`/oauth/v1/backup/maimaid/latest/${path}`,
				{ token: noScope.access_token },
			);
			expect(response.status, path).toBe(403);
			expect(
				response.headers.get("WWW-Authenticate"),
				path,
			).toContain("insufficient_scope");
			expect((await errorBody(response)).error, path).toBe(
				"insufficient_scope",
			);
		}

		const writeTokens = await obtainTokens(user, record, {
			scopes: ["openid", "backup.write.maimaid"],
		});
		expect(
			(
				await api(
					"GET",
					"/oauth/v1/backup/maimaid/latest/summary",
					{ token: writeTokens.access_token },
				)
			).status,
		).toBe(200);

		for (const query of [
			"limit=0",
			"limit=501",
			"offset=-1",
			"sort=bogus",
			"order=sideways",
			"limit=abc",
			"limit=",
		]) {
			const response = await api(
				"GET",
				`/oauth/v1/backup/maimaid/latest/scores?${query}`,
				{ token: writeTokens.access_token },
			);
			expect(response.status, query).toBe(400);
			expect((await errorBody(response)).code, query).toBe(
				"invalid_query",
			);
		}
		for (const query of ["limit=0", "limit=501", "offset=-1"]) {
			const response = await api(
				"GET",
				`/oauth/v1/backup/maimaid/latest/play-records?${query}`,
				{ token: writeTokens.access_token },
			);
			expect(response.status, query).toBe(400);
			expect((await errorBody(response)).code, query).toBe(
				"invalid_query",
			);
		}

		const emptyUser = await createUser();
		const emptyTokens = await obtainTokens(emptyUser, record, {
			scopes: ["openid", "backup.read.maimaid"],
		});
		for (const path of [
			"summary",
			"scores",
			"play-records",
			"collections",
			"profiles/profile-a",
		]) {
			const response = await api(
				"GET",
				`/oauth/v1/backup/maimaid/latest/${path}`,
				{ token: emptyTokens.access_token },
			);
			expect(response.status, path).toBe(404);
			expect((await errorBody(response)).code, path).toBe(
				"backup_not_found",
			);
		}
	});
});

describe("OAuth admin re-review", () => {
	it("allows re-reviewing any status and appends an audit trail", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const record = await createAppRecord(developer);
		const adminHandle = `${admin.username}#${admin.discriminator}`;

		const first = await approveApp(admin, record.id, "First approval");
		expect(first.status).toBe(200);
		const firstApp = (await json<{ app: OAuthAdminReviewApp }>(first)).app;
		expect(firstApp.status).toBe("approved");
		expect(firstApp.reviewNote).toBe("First approval");
		expect(firstApp.reviews).toHaveLength(1);
		expect(firstApp.reviews[0]).toMatchObject({
			decision: "approved",
			note: "First approval",
			reviewerHandle: adminHandle,
		});
		expect(typeof firstApp.reviews[0]!.createdAt).toBe("string");

		const second = await rejectApp(
			admin,
			record.id,
			"Policy violation",
		);
		expect(second.status).toBe(200);
		const secondApp = (await json<{ app: OAuthAdminReviewApp }>(
			second,
		)).app;
		expect(secondApp.status).toBe("rejected");
		expect(secondApp.reviewNote).toBe("Policy violation");
		expect(secondApp.reviews).toHaveLength(2);
		expect(secondApp.reviews.map((entry) => entry.decision)).toEqual([
			"rejected",
			"approved",
		]);
		expect(secondApp.reviews[0]!.note).toBe("Policy violation");
		expect(secondApp.reviewedAt! >= firstApp.reviewedAt!).toBe(true);

		const stored = await db.all<{ decision: string; note: string | null }>(
			"SELECT decision,note FROM oauth_app_reviews WHERE appId=? ORDER BY rowid ASC",
			record.id,
		);
		expect(stored).toEqual([
			{ decision: "approved", note: "First approval" },
			{ decision: "rejected", note: "Policy violation" },
		]);

		const third = await approveApp(admin, record.id);
		const thirdApp = (await json<{ app: OAuthAdminReviewApp }>(third)).app;
		expect(thirdApp.status).toBe("approved");
		expect(thirdApp.reviewNote).toBeNull();
		expect(thirdApp.reviews).toHaveLength(3);
		expect(thirdApp.reviews[0]).toMatchObject({
			decision: "approved",
			note: null,
			reviewerHandle: adminHandle,
		});
		expect(
			await db.get<{ n: number }>(
				"SELECT COUNT(*) AS n FROM oauth_app_reviews WHERE appId=?",
				record.id,
			),
		).toEqual({ n: 3 });

		// The response embeds at most the latest 10 review records per app.
		for (let index = 0; index < 9; index += 1)
			expect(
				(await approveApp(admin, record.id, `extra ${index}`)).status,
			).toBe(200);
		const capped = await json<{
			apps: OAuthAdminReviewApp[];
			total: number;
		}>(
			await api(
				"GET",
				"/auth/v1/oauth/reviews/history?status=approved",
				{ token: admin.token },
			),
		);
		expect(
			capped.apps.find((entry) => entry.id === record.id)?.reviews,
		).toHaveLength(10);

		const ownList = await api("GET", "/auth/v1/oauth/apps", {
			token: developer.token,
		});
		const ownApps = (await json<{ apps: OAuthApp[] }>(ownList)).apps;
		expect(ownApps[0]).not.toHaveProperty("reviews");

		const missing = await approveApp(admin, crypto.randomUUID());
		expect(missing.status).toBe(404);
		expect((await errorBody(missing)).code).toBe("app_not_found");

		const forbidden = await approveApp(developer, record.id);
		expect(forbidden.status).toBe(403);
	});

	it("applies re-review decisions to existing tokens immediately", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid"],
		});
		expect(
			(
				await api("GET", "/oauth/v1/userinfo", {
					token: tokens.access_token,
				})
			).status,
		).toBe(200);

		expect(
			(await rejectApp(admin, record.id, "Administrative hold")).status,
		).toBe(200);

		const blocked = await api("GET", "/oauth/v1/userinfo", {
			token: tokens.access_token,
		});
		expect(blocked.status).toBe(401);
		expect((await errorBody(blocked)).error).toBe("invalid_token");
		const refreshBlocked = await refreshTokens(
			record,
			tokens.refresh_token,
		);
		expect(refreshBlocked.status).toBe(400);
		expect((await errorBody(refreshBlocked)).error).toBe("invalid_grant");
		const pkce = await createPkce();
		const authorizeBlocked = await api(
			"GET",
			`/oauth/v1/authorize?${new URLSearchParams({
				client_id: record.clientId,
				redirect_uri: record.redirectUris[0]!,
				response_type: "code",
				scope: "openid",
				code_challenge: pkce.challenge,
				code_challenge_method: "S256",
			}).toString()}`,
		);
		expect(authorizeBlocked.status).toBe(400);
		expect((await errorBody(authorizeBlocked)).code).toBe(
			"app_not_available",
		);

		expect((await approveApp(admin, record.id)).status).toBe(200);
		expect(
			(
				await api("GET", "/oauth/v1/userinfo", {
					token: tokens.access_token,
				})
			).status,
		).toBe(200);
		const refreshed = await refreshTokens(record, tokens.refresh_token);
		expect(refreshed.status).toBe(200);
		expect((await json<OAuthTokenResponse>(refreshed)).access_token).toBeTruthy();
	});

	it("filters and paginates the review history", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const first = await createAppRecord(developer, { name: "First app" });
		const second = await createAppRecord(developer, {
			name: "Second app",
		});
		const third = await createAppRecord(developer, { name: "Third app" });
		const pending = await createAppRecord(developer, {
			name: "Unreviewed app",
		});
		await approveApp(admin, first.id, "first");
		await rejectApp(admin, second.id, "second");
		await approveApp(admin, third.id, "third");
		const base = Date.parse("2026-11-01T00:00:00.000Z");
		await db.run(
			"UPDATE oauth_apps SET reviewedAt=? WHERE id=?",
			new Date(base + 1000).toISOString(),
			first.id,
		);
		await db.run(
			"UPDATE oauth_apps SET reviewedAt=? WHERE id=?",
			new Date(base + 2000).toISOString(),
			second.id,
		);
		await db.run(
			"UPDATE oauth_apps SET reviewedAt=? WHERE id=?",
			new Date(base + 3000).toISOString(),
			third.id,
		);

		const all = await api(
			"GET",
			"/auth/v1/oauth/reviews/history",
			{ token: admin.token },
		);
		expect(all.status).toBe(200);
		const allBody = await json<{
			apps: OAuthAdminReviewApp[];
			total: number;
		}>(all);
		expect(allBody.total).toBe(3);
		expect(allBody.apps.map((entry) => entry.id)).toEqual([
			third.id,
			second.id,
			first.id,
		]);
		expect(allBody.apps.some((entry) => entry.id === pending.id)).toBe(
			false,
		);
		expect(allBody.apps[0]!.reviews).toHaveLength(1);

		const approved = await json<{
			apps: OAuthAdminReviewApp[];
			total: number;
		}>(
			await api(
				"GET",
				"/auth/v1/oauth/reviews/history?status=approved",
				{ token: admin.token },
			),
		);
		expect(approved.total).toBe(2);
		expect(approved.apps.map((entry) => entry.id)).toEqual([
			third.id,
			first.id,
		]);

		const rejected = await json<{
			apps: OAuthAdminReviewApp[];
			total: number;
		}>(
			await api(
				"GET",
				"/auth/v1/oauth/reviews/history?status=rejected",
				{ token: admin.token },
			),
		);
		expect(rejected.total).toBe(1);
		expect(rejected.apps.map((entry) => entry.id)).toEqual([second.id]);

		const paged = await json<{
			apps: OAuthAdminReviewApp[];
			total: number;
		}>(
			await api(
				"GET",
				"/auth/v1/oauth/reviews/history?limit=1&offset=1",
				{ token: admin.token },
			),
		);
		expect(paged.total).toBe(3);
		expect(paged.apps.map((entry) => entry.id)).toEqual([second.id]);

		const lastPage = await json<{ apps: OAuthAdminReviewApp[] }>(
			await api(
				"GET",
				"/auth/v1/oauth/reviews/history?limit=1&offset=2",
				{ token: admin.token },
			),
		);
		expect(lastPage.apps.map((entry) => entry.id)).toEqual([first.id]);

		for (const query of [
			"status=bogus",
			"limit=0",
			"limit=101",
			"offset=-1",
		]) {
			const invalid = await api(
				"GET",
				`/auth/v1/oauth/reviews/history?${query}`,
				{ token: admin.token },
			);
			expect(invalid.status, query).toBe(400);
		}

		const forbidden = await api(
			"GET",
			"/auth/v1/oauth/reviews/history",
			{ token: developer.token },
		);
		expect(forbidden.status).toBe(403);
	});

	it("backfills existing review history from oauth_apps", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const reviewedId = await insertSeededApp(developer.id, 90);
		const dirtyId = await insertSeededApp(developer.id, 91);
		const reviewedAt = "2026-10-01T00:00:00.000Z";
		await db.run(
			"UPDATE oauth_apps SET status='approved',reviewedBy=?,reviewedAt=?,reviewNote='legacy note' WHERE id=?",
			admin.id,
			reviewedAt,
			reviewedId,
		);
		await db.run(
			"UPDATE oauth_apps SET status='pending',reviewedBy=?,reviewedAt=?,reviewNote='dirty' WHERE id=?",
			admin.id,
			reviewedAt,
			dirtyId,
		);

		// Execute the real backfill statement from the migration file so the
		// CHECK constraint stays satisfied on historical dirty rows too.
		const migration = await readFile(
			new URL(
				"../migrations/0004_oauth_app_reviews.sql",
				import.meta.url,
			),
			"utf8",
		);
		const backfills = migration
			.split(";")
			.map((statement) => statement.trim())
			.filter((statement) => statement.startsWith("INSERT"));
		expect(backfills).toHaveLength(1);
		await db.run(backfills[0]!);
		expect(
			await db.get<{ n: number }>(
				"SELECT COUNT(*) AS n FROM oauth_app_reviews WHERE appId=?",
				reviewedId,
			),
		).toEqual({ n: 1 });
		expect(
			await db.get<{ n: number }>(
				"SELECT COUNT(*) AS n FROM oauth_app_reviews WHERE appId=?",
				dirtyId,
			),
		).toEqual({ n: 0 });

		const history = await json<{
			apps: OAuthAdminReviewApp[];
			total: number;
		}>(
			await api(
				"GET",
				"/auth/v1/oauth/reviews/history?status=approved",
				{ token: admin.token },
			),
		);
		const backfilled = history.apps.find(
			(entry) => entry.id === reviewedId,
		);
		expect(backfilled?.reviews[0]).toMatchObject({
			decision: "approved",
			note: "legacy note",
		});
		expect(history.apps.some((entry) => entry.id === dirtyId)).toBe(false);
	});
});

describe("OIDC id_token signing", () => {
	type JwksDocument = { keys: Array<Record<string, unknown>> };

	const loadJwks = async (): Promise<JwksDocument> => {
		const response = await api("GET", "/oauth/v1/jwks.json");
		expect(response.status).toBe(200);
		return json<JwksDocument>(response);
	};

	const verifierFor = (keys: Array<Record<string, unknown>>) =>
		createLocalJWKSet({ keys: keys as unknown as JWK[] });

	const verifyIdToken = (
		token: string,
		keys: Array<Record<string, unknown>>,
		audience: string,
	) =>
		jwtVerify(token, verifierFor(keys), {
			issuer: env.OAUTH_ISSUER,
			audience,
			algorithms: ["RS256"],
		});

	const otherPublicKeys = () => {
		const other = JSON.parse(OIDC_OTHER_PRIVATE_JWK) as {
			n: string;
			e: string;
		};
		return [
			{
				kty: "RSA",
				kid: OIDC_OTHER_KID,
				use: "sig",
				alg: "RS256",
				n: other.n,
				e: other.e,
			},
		];
	};

	it("publishes an RSA public JWKS without private parameters", async () => {
		const jwks = await loadJwks();
		expect(jwks.keys).toHaveLength(1);
		const key = jwks.keys[0]!;
		expect(key).toMatchObject({
			kty: "RSA",
			kid: OIDC_TEST_KID,
			use: "sig",
			alg: "RS256",
			e: "AQAB",
		});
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

	it("signs id_tokens with RS256 on every grant path and verifies them via JWKS", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin, {
			name: "OIDC Client",
		});
		const jwks = await loadJwks();
		const publishedKid = jwks.keys[0]!.kid;

		// 1) authorization_code
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid", "profile"],
		});
		expect(tokens.id_token).toBeTruthy();
		const header = decodeProtectedHeader(tokens.id_token!);
		expect(header).toMatchObject({
			alg: "RS256",
			typ: "JWT",
			kid: publishedKid,
		});
		const verified = await verifyIdToken(
			tokens.id_token!,
			jwks.keys,
			record.clientId,
		);
		expect(verified.payload).toMatchObject({
			sub: user.id,
			aud: record.clientId,
			iss: env.OAUTH_ISSUER,
			handle: `${user.username}#${user.discriminator}`,
			username: user.username,
			username_discriminator: user.discriminator,
			email: user.email,
			email_verified: true,
		});
		expect(verified.payload.iat).toBeTypeOf("number");
		expect(verified.payload.exp).toBeTypeOf("number");

		// Refresh tokens keep the same signing key/kid.
		const refreshed = await json<OAuthTokenResponse>(
			await refreshTokens(record, tokens.refresh_token),
		);
		expect(decodeProtectedHeader(refreshed.id_token!)).toMatchObject({
			alg: "RS256",
			kid: publishedKid,
		});
		expect(
			(await verifyIdToken(refreshed.id_token!, jwks.keys, record.clientId))
				.payload.sub,
		).toBe(user.id);

		// Device-code tokens are signed the same way.
		const started = await startDeviceOk(record, "openid");
		expect(
			(
				await authorizeDevice(user, {
					userCode: started.user_code,
					decision: "approve",
				})
			).status,
		).toBe(200);
		const deviceTokens = await json<OAuthTokenResponse>(
			await pollDevice(record, started.device_code),
		);
		expect(deviceTokens.id_token).toBeTruthy();
		expect(decodeProtectedHeader(deviceTokens.id_token!)).toMatchObject({
			alg: "RS256",
			kid: publishedKid,
		});
		expect(
			(
				await verifyIdToken(
					deviceTokens.id_token!,
					jwks.keys,
					record.clientId,
				)
			).payload.sub,
		).toBe(user.id);

		// Another RSA key must not verify these tokens.
		await expect(
			verifyIdToken(
				tokens.id_token!,
				otherPublicKeys(),
				record.clientId,
			),
		).rejects.toThrow();
		// client_secret is for client authentication only, never a signing key.
		await expect(
			jwtVerify(
				tokens.id_token!,
				new TextEncoder().encode(record.clientSecret),
				{
					issuer: env.OAUTH_ISSUER,
					audience: record.clientId,
					algorithms: ["HS256"],
				},
			),
		).rejects.toThrow();

		// No openid scope means no id_token at all.
		const profileOnly = await obtainTokens(user, record, {
			scopes: ["profile"],
		});
		expect(profileOnly.id_token).toBeUndefined();
	});

	it("keeps profile claims out of id_tokens without the profile scope", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);
		const tokens = await obtainTokens(user, record, {
			scopes: ["openid"],
		});
		expect(tokens.id_token).toBeTruthy();
		const jwks = await loadJwks();
		const verified = await verifyIdToken(
			tokens.id_token!,
			jwks.keys,
			record.clientId,
		);
		expect(verified.payload.sub).toBe(user.id);
		expect(verified.payload).not.toHaveProperty("email");
		expect(verified.payload).not.toHaveProperty("handle");
	});
});

describe("OIDC nonce", () => {
	type JwksDocument = { keys: Array<Record<string, unknown>> };

	const loadJwks = async (): Promise<JwksDocument> => {
		const response = await api("GET", "/oauth/v1/jwks.json");
		expect(response.status).toBe(200);
		return json<JwksDocument>(response);
	};

	const verifyIdToken = async (token: string, audience: string) => {
		const jwks = await loadJwks();
		return jwtVerify(
			token,
			createLocalJWKSet({
				keys: jwks.keys as unknown as JWK[],
			}),
			{
				issuer: env.OAUTH_ISSUER,
				audience,
				algorithms: ["RS256"],
			},
		);
	};

	const authorizeUrl = (params: Record<string, string>): string =>
		`/oauth/v1/authorize?${new URLSearchParams(params).toString()}`;

	it("echoes a valid nonce on the authorize info and rejects invalid lengths", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const record = await createApprovedApp(developer, admin);
		const pkce = await createPkce();
		const base = {
			client_id: record.clientId,
			redirect_uri: record.redirectUris[0]!,
			response_type: "code",
			scope: "openid",
			code_challenge: pkce.challenge,
			code_challenge_method: "S256",
		};

		const withNonce = await api(
			"GET",
			authorizeUrl({ ...base, nonce: "nonce-123" }),
		);
		expect(withNonce.status).toBe(200);
		expect(
			(await json<{ nonce: string | null }>(withNonce)).nonce,
		).toBe("nonce-123");

		const withoutNonce = await api("GET", authorizeUrl(base));
		expect(
			(await json<{ nonce: string | null }>(withoutNonce)).nonce,
		).toBeNull();

		expect(
			(
				await api(
					"GET",
					authorizeUrl({ ...base, nonce: "x".repeat(513) }),
				)
			).status,
		).toBe(400);
		expect(
			(await api("GET", authorizeUrl({ ...base, nonce: "" }))).status,
		).toBe(400);
	});

	it("adds the code-flow nonce to id_tokens but not to refreshed id_tokens", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);

		const tokens = await obtainTokens(user, record, {
			scopes: ["openid"],
			nonce: "nonce-code",
		});
		const verified = await verifyIdToken(
			tokens.id_token!,
			record.clientId,
		);
		expect(verified.payload.nonce).toBe("nonce-code");

		const refreshed = await json<OAuthTokenResponse>(
			await refreshTokens(record, tokens.refresh_token),
		);
		const refreshedVerified = await verifyIdToken(
			refreshed.id_token!,
			record.clientId,
		);
		expect(refreshedVerified.payload).not.toHaveProperty("nonce");

		const withoutNonce = await obtainTokens(user, record, {
			scopes: ["openid"],
		});
		const plainVerified = await verifyIdToken(
			withoutNonce.id_token!,
			record.clientId,
		);
		expect(plainVerified.payload).not.toHaveProperty("nonce");

		const tooLong = await consent(user, record, {
			scopes: ["openid"],
			nonce: "x".repeat(513),
		});
		expect(tooLong.status).toBe(400);
	});

	it("carries the device authorization nonce into the device id_token", async () => {
		const developer = await createUser();
		const admin = await createUser({ isAdmin: true });
		const user = await createUser();
		const record = await createApprovedApp(developer, admin);

		const started = await startDevice(record, "openid", "nonce-device");
		expect(started.status).toBe(200);
		const device = await json<{
			device_code: string;
			user_code: string;
		}>(started);
		expect(
			(
				await authorizeDevice(user, {
					userCode: device.user_code,
					decision: "approve",
				})
			).status,
		).toBe(200);
		const tokens = await json<OAuthTokenResponse>(
			await pollDevice(record, device.device_code),
		);
		const verified = await verifyIdToken(
			tokens.id_token!,
			record.clientId,
		);
		expect(verified.payload.nonce).toBe("nonce-device");

		const tooLong = await startDevice(
			record,
			"openid",
			"x".repeat(513),
		);
		expect(tooLong.status).toBe(400);
		expect((await errorBody(tooLong)).error).toBe("invalid_request");
	});
});
