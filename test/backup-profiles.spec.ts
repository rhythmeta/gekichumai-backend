import "reflect-metadata";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { Database } from "../src/db/database.js";
import { createApp } from "../src/app.js";
import { JwtService } from "../src/services/jwt.service.js";
import { parseEnv, type Env } from "../src/env.js";
import { sha256Hex } from "../src/lib/crypto.js";
import type { AppEnv } from "../src/types/hono.js";
import {
	AVATAR_BYTES,
	createEmptyProfile,
	emptySnapshot,
	encodeSnapshot,
	gzipBytes,
	type BackupSnapshotJson,
} from "../src/lib/backup-codec.js";
import { applyMigrations, clearTables } from "./support/d1.js";
import { OIDC_TEST_PRIVATE_JWK } from "./support/oidc-signing-key.js";

const env: Env = parseEnv({
	JWT_ACCESS_SECRET: "testing-only-secret-with-at-least-32-bytes",
	OPAQUE_SERVER_SETUP: "unused",
	S3_ENDPOINT: "https://example.r2.cloudflarestorage.com",
	S3_BUCKET: "test",
	S3_ACCESS_KEY_ID: "test",
	S3_SECRET_ACCESS_KEY: "test",
	S3_PUBLIC_BASE_URL: "https://assets.example.com",
	OAUTH_ID_TOKEN_PRIVATE_JWK: OIDC_TEST_PRIVATE_JWK,
});

const avatarBytes = new Uint8Array([
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02, 0x03,
]);

let mf: Miniflare;
let db: Database;
let bucket: R2Bucket;
let app: ReturnType<typeof createApp>;
let bindings: AppEnv["Bindings"];
let jwt: JwtService;
let ownerId: string;
let ownerToken: string;
let otherToken: string;
let backupId: string;

const buildSnapshot = (): BackupSnapshotJson => {
	const alpha = createEmptyProfile();
	alpha.id = "profile-a";
	alpha.name = "Alpha";
	alpha.server = "jp";
	alpha.active = true;
	alpha.createdAt = 1_700_000_000_000;
	alpha.playerRating = 15234;
	alpha.plate = "MASTER";
	alpha.title = "Alpha Title";
	alpha.avatarUrl = "https://assets.example.com/avatar.png";
	Object.defineProperty(alpha, AVATAR_BYTES, {
		value: avatarBytes,
		enumerable: false,
	});
	const beta = createEmptyProfile();
	beta.id = "profile-b";
	beta.name = "Beta";
	beta.server = "cn";
	return {
		...emptySnapshot(),
		magic: "RHYTHMETA_BACKUP",
		formatVersion: 1,
		game: "maimaid",
		createdAt: 1_700_000_000_000,
		clientVersion: "12.0.0",
		profiles: [alpha, beta],
	};
};

const seedBackup = async (userId: string): Promise<string> => {
	const encoded = encodeSnapshot(buildSnapshot());
	const compressed = await gzipBytes(encoded);
	const sha256 = Buffer.from(
		await crypto.subtle.digest(
			"SHA-256",
			compressed as unknown as BufferSource,
		),
	).toString("hex");
	const id = crypto.randomUUID();
	const objectKey = `backups/maimaid/${crypto.randomUUID()}.pb.gz`;
	const uploadKey = `backup-uploads/${crypto.randomUUID()}`;
	await bucket.put(objectKey, compressed);
	const now = new Date().toISOString();
	await db.run(
		`INSERT INTO backups(id,userId,game,objectKey,uploadKey,state,formatVersion,size,uncompressedSize,sha256,deviceName,clientVersion,profileCount,createdAt,committedAt)
		VALUES(?,?,'maimaid',?,?,'ready',1,?,?,?,'Phone','12.0.0',2,?,?)`,
		id,
		userId,
		objectKey,
		uploadKey,
		compressed.length,
		encoded.length,
		sha256,
		now,
		now,
	);
	return id;
};

const insertUser = async (email: string): Promise<string> => {
	const id = crypto.randomUUID();
	const now = new Date().toISOString();
	await db.run(
		`INSERT INTO users(id,email,username,usernameNormalized,usernameDiscriminator,emailVerifiedAt,createdAt,updatedAt)
		VALUES(?,?,?,?,?,?,?,?)`,
		id,
		email,
		email.split("@")[0]!,
		email.split("@")[0]!.toLowerCase(),
		"0001",
		now,
		now,
		now,
	);
	return id;
};

const request = (path: string, token?: string) =>
	Promise.resolve(
		app.request(
			path,
			{
				headers: token ? { Authorization: `Bearer ${token}` } : {},
			},
			bindings,
		),
	);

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
	ownerId = await insertUser("owner@example.com");
	const otherId = await insertUser("other@example.com");
	ownerToken = await jwt.signAccessToken({
		sub: ownerId,
		email: "owner@example.com",
		isAdmin: false,
		authVersion: 0,
	});
	otherToken = await jwt.signAccessToken({
		sub: otherId,
		email: "other@example.com",
		isAdmin: false,
		authVersion: 0,
	});
	backupId = await seedBackup(ownerId);
}, 30000);

afterAll(async () => {
	await mf?.dispose();
});

describe("Account backup profiles", () => {
	it("lists latest backup profiles with active and avatar metadata", async () => {
		const response = await request(
			"/maimaid/v1/backups/latest/profiles",
			ownerToken,
		);
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			backup: { id: string; game: string };
			profiles: Array<Record<string, unknown>>;
		};
		expect(body.backup).toMatchObject({ id: backupId, game: "maimaid" });
		expect(body.profiles).toEqual([
			{
				id: "profile-a",
				name: "Alpha",
				server: "jp",
				active: true,
				createdAt: 1_700_000_000_000,
				playerRating: 15234,
				plate: "MASTER",
				title: "Alpha Title",
				avatarUrl: "https://assets.example.com/avatar.png",
				hasAvatar: true,
			},
			{
				id: "profile-b",
				name: "Beta",
				server: "cn",
				active: false,
				createdAt: 0,
				playerRating: 0,
				plate: "",
				title: "",
				avatarUrl: null,
				hasAvatar: false,
			},
		]);
	});

	it("returns a profile avatar as a data URL", async () => {
		const response = await request(
			"/maimaid/v1/backups/latest/profiles/profile-a/avatar",
			ownerToken,
		);
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			profileId: string;
			contentType: string;
			avatarDataUrl: string;
		};
		expect(body.profileId).toBe("profile-a");
		expect(body.contentType).toBe("image/png");
		expect(body.avatarDataUrl).toBe(
			`data:image/png;base64,${Buffer.from(avatarBytes).toString("base64")}`,
		);
	});

	it("returns 404 for profiles without avatars and unknown profile ids", async () => {
		const noAvatar = await request(
			"/maimaid/v1/backups/latest/profiles/profile-b/avatar",
			ownerToken,
		);
		expect(noAvatar.status).toBe(404);
		expect(await noAvatar.json()).toMatchObject({
			code: "avatar_not_found",
		});
		const missing = await request(
			"/maimaid/v1/backups/latest/profiles/profile-z/avatar",
			ownerToken,
		);
		expect(missing.status).toBe(404);
		expect(await missing.json()).toMatchObject({
			code: "profile_not_found",
		});
	});

	it("requires authentication and only exposes the caller's own backup", async () => {
		expect(
			(await request("/maimaid/v1/backups/latest/profiles")).status,
		).toBe(401);
		const other = await request(
			"/maimaid/v1/backups/latest/profiles",
			otherToken,
		);
		expect(other.status).toBe(404);
		expect(await other.json()).toMatchObject({ code: "backup_not_found" });
	});

	it("rate limits profile reads per user", async () => {
		const windowMs = 3600_000;
		const windowStart = Math.floor(Date.now() / windowMs) * windowMs;
		await db.run(
			`INSERT INTO rate_limit_counters(bucket,keyHash,windowStart,windowEnd,count)
			VALUES('backup.profiles.read',?,?,?,60)
			ON CONFLICT(bucket,keyHash,windowStart) DO UPDATE SET count=excluded.count`,
			await sha256Hex(ownerId),
			windowStart,
			windowStart + windowMs,
		);
		const response = await request(
			"/maimaid/v1/backups/latest/profiles",
			ownerToken,
		);
		expect(response.status).toBe(429);
		expect(await response.json()).toMatchObject({ code: "rate_limited" });
	});

	it("returns 404 when no ready backup exists", async () => {
		await clearTables(db, ["backups"]);
		const response = await request(
			"/maimaid/v1/backups/latest/profiles",
			otherToken,
		);
		expect(response.status).toBe(404);
		expect(await response.json()).toMatchObject({
			code: "backup_not_found",
		});
	});
});
