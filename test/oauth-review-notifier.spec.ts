import "reflect-metadata";
import {
	afterAll,
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { Database } from "../src/db/database.js";
import { createApp } from "../src/app.js";
import { AuthService } from "../src/services/auth.service.js";
import { JwtService } from "../src/services/jwt.service.js";
import { parseEnv, type Env } from "../src/env.js";
import type { AppEnv } from "../src/types/hono.js";
import { clearTables, applyMigrations } from "./support/d1.js";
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
	RESEND_API_KEY: "re_test_key",
	RESEND_FROM_EMAIL: "no-reply@rhythmeta.org",
	APP_PUBLIC_URL: "https://dash.rhythmeta.org",
});

let mf: Miniflare;
let db: Database;
let app: ReturnType<typeof createApp>;
let bindings: AppEnv["Bindings"];
let jwt: JwtService;
let fetchMock: ReturnType<typeof vi.fn>;

const APP_INPUT = {
	name: "Mailer App",
	description: "Tracks scores safely",
	websiteUrl: "https://app.example.com",
	redirectUris: ["https://app.example.com/callback"],
	scopes: ["openid", "profile", "backup.read.maimaid"],
};

type SeededUser = { id: string; email: string; token: string };
type Seeded = {
	developer: SeededUser;
	admins: string[];
	ignored: string[];
};

let sequence = 0;

const insertUser = async (options: {
	email?: string;
	isAdmin?: boolean;
	status?: "active" | "disabled";
	verified?: boolean;
}): Promise<{ id: string; email: string; handle: string }> => {
	sequence += 1;
	const id = crypto.randomUUID();
	const email = options.email ?? `user${sequence}@example.com`;
	const username = `User${sequence}`;
	const discriminator = String(1000 + sequence);
	const now = new Date().toISOString();
	await db.run(
		`INSERT INTO users(id,email,username,usernameNormalized,usernameDiscriminator,isAdmin,status,emailVerifiedAt,createdAt,updatedAt)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		id,
		email,
		username,
		username.toLowerCase(),
		discriminator,
		options.isAdmin ? 1 : 0,
		options.status ?? "active",
		options.verified === false ? null : now,
		now,
		now,
	);
	return { id, email, handle: `${username}#${discriminator}` };
};

const seedUsers = async (): Promise<Seeded> => {
	const developer = await insertUser({ email: "dev@example.com" });
	const adminA = await insertUser({
		email: "admin-a@example.com",
		isAdmin: true,
	});
	const adminB = await insertUser({
		email: "admin-b@example.com",
		isAdmin: true,
	});
	const unverifiedAdmin = await insertUser({
		email: "admin-unverified@example.com",
		isAdmin: true,
		verified: false,
	});
	const disabledAdmin = await insertUser({
		email: "admin-disabled@example.com",
		isAdmin: true,
		status: "disabled",
	});
	const normalUser = await insertUser({ email: "member@example.com" });
	return {
		developer: {
			id: developer.id,
			email: developer.email,
			token: await jwt.signAccessToken({
				sub: developer.id,
				email: developer.email,
				isAdmin: false,
				authVersion: 0,
			}),
		},
		admins: [adminA.email, adminB.email],
		ignored: [
			unverifiedAdmin.email,
			disabledAdmin.email,
			normalUser.email,
		],
	};
};

type RequestOptions = {
	token?: string;
	json?: unknown;
};

const request = async (
	method: string,
	path: string,
	options: RequestOptions = {},
): Promise<{ response: Response; background: PromiseSettledResult<unknown>[] }> => {
	const headers: Record<string, string> = {};
	if (options.token) headers.Authorization = `Bearer ${options.token}`;
	const body =
		options.json === undefined ? undefined : JSON.stringify(options.json);
	if (body) headers["Content-Type"] = "application/json";
	const tasks: Promise<unknown>[] = [];
	const executionCtx = {
		waitUntil: (promise: Promise<unknown>) => {
			tasks.push(promise);
		},
		passThroughOnException: () => undefined,
	} as unknown as ExecutionContext;
	const response = await app.request(
		path,
		{ method, headers, body },
		bindings,
		executionCtx,
	);
	const background = await Promise.allSettled(tasks);
	return { response, background };
};

const sentEmails = () =>
	fetchMock.mock.calls.map((call) => {
		const init = call[1] as RequestInit;
		return JSON.parse(String(init.body)) as {
			from: string;
			to: string[];
			subject: string;
			html: string;
			text?: string;
		};
	});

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
		"auth_challenges",
		"users",
	]);
	fetchMock = vi.fn(async () => new Response(null, { status: 200 }));
	vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe("OAuth review notifications", () => {
	it("emails every active verified administrator when an application is created", async () => {
		const { developer, admins, ignored } = await seedUsers();
		const { response } = await request("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: APP_INPUT,
		});
		expect(response.status).toBe(201);
		const created = (await response.json()) as {
			app: { clientSecret: string };
		};

		expect(fetchMock).toHaveBeenCalledTimes(admins.length);
		const emails = sentEmails();
		expect(emails.map((mail) => mail.to[0]).sort()).toEqual(
			[...admins].sort(),
		);
		for (const email of ignored)
			expect(emails.some((mail) => mail.to[0] === email)).toBe(false);
		for (const email of emails) {
			expect(email.to).toHaveLength(1);
			expect(email.from).toBe("no-reply@rhythmeta.org");
			expect(email.subject).toBe(
				`[Rhythmeta] 新的 OAuth 应用待审核: ${APP_INPUT.name}`,
			);
			const content = `${email.html}\n${email.text ?? ""}`;
			expect(content).toContain(APP_INPUT.name);
			expect(content).toContain("dev@example.com");
			expect(content).toContain(APP_INPUT.description);
			expect(content).toContain(APP_INPUT.websiteUrl);
			expect(content).toContain("https://app.example.com/callback");
			expect(content).toContain("backup.read.maimaid");
			expect(content).toContain("https://dash.rhythmeta.org/");
			expect(content).toContain("开发者 → 待审核应用");
			expect(content).not.toContain(created.app.clientSecret);
			expect(content).not.toContain("rhys_");
		}
	});

	it("uses 设备码（无回调） for applications without redirect URIs", async () => {
		const { developer } = await seedUsers();
		const { response } = await request("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: { ...APP_INPUT, name: "Device App", redirectUris: [] },
		});
		expect(response.status).toBe(201);
		const deviceMail = sentEmails().find((mail) =>
			mail.subject.includes("Device App"),
		);
		expect(deviceMail).toBeTruthy();
		expect(`${deviceMail!.html}${deviceMail!.text ?? ""}`).toContain(
			"设备码（无回调）",
		);
	});

	it("notifies only when an edit produces a new pending submission", async () => {
		const { developer } = await seedUsers();
		const created = (await (
			await request("POST", "/auth/v1/oauth/apps", {
				token: developer.token,
				json: APP_INPUT,
			})
		).response.json()) as { app: { id: string } };
		expect(fetchMock).toHaveBeenCalledTimes(2);

		// pending -> pending (sensitive or cosmetic) must not notify again.
		const pendingEdit = await request(
			"PATCH",
			`/auth/v1/oauth/apps/${created.app.id}`,
			{
				token: developer.token,
				json: {
					...APP_INPUT,
					redirectUris: ["https://app.example.com/other"],
				},
			},
		);
		expect(pendingEdit.response.status).toBe(200);
		expect(fetchMock).toHaveBeenCalledTimes(2);

		// approved -> pending through a sensitive edit notifies once.
		await db.run(
			"UPDATE oauth_apps SET status='approved' WHERE id=?",
			created.app.id,
		);
		fetchMock.mockClear();
		const approvedEdit = await request(
			"PATCH",
			`/auth/v1/oauth/apps/${created.app.id}`,
			{
				token: developer.token,
				json: {
					...APP_INPUT,
					redirectUris: ["https://app.example.com/third"],
				},
			},
		);
		expect(approvedEdit.response.status).toBe(200);
		expect(fetchMock).toHaveBeenCalledTimes(2);

		// Cosmetic edits of an approved app keep it approved and stay silent.
		await db.run(
			"UPDATE oauth_apps SET status='approved' WHERE id=?",
			created.app.id,
		);
		fetchMock.mockClear();
		const cosmetic = await request(
			"PATCH",
			`/auth/v1/oauth/apps/${created.app.id}`,
			{
				token: developer.token,
				json: {
					...APP_INPUT,
					name: "Mailer App Renamed",
					redirectUris: ["https://app.example.com/third"],
				},
			},
		);
		const cosmeticBody = (await cosmetic.response.json()) as {
			app: { status: string };
		};
		expect(cosmeticBody.app.status).toBe("approved");
		expect(fetchMock).not.toHaveBeenCalled();

		// rejected -> pending notifies again.
		const rejectedApp = (await (
			await request("POST", "/auth/v1/oauth/apps", {
				token: developer.token,
				json: { ...APP_INPUT, name: "Rejected App" },
			})
		).response.json()) as { app: { id: string } };
		await db.run(
			"UPDATE oauth_apps SET status='rejected' WHERE id=?",
			rejectedApp.app.id,
		);
		fetchMock.mockClear();
		const reopened = await request(
			"PATCH",
			`/auth/v1/oauth/apps/${rejectedApp.app.id}`,
			{
				token: developer.token,
				json: { ...APP_INPUT, name: "Reopened App" },
			},
		);
		const reopenedBody = (await reopened.response.json()) as {
			app: { status: string };
		};
		expect(reopenedBody.app.status).toBe("pending");
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it("skips silently when no administrator is eligible", async () => {
		const developer = await insertUser({ email: "solo-dev@example.com" });
		const token = await jwt.signAccessToken({
			sub: developer.id,
			email: developer.email,
			isAdmin: false,
			authVersion: 0,
		});
		const { response } = await request("POST", "/auth/v1/oauth/apps", {
			token,
			json: APP_INPUT,
		});
		expect(response.status).toBe(201);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("does not send anything when Resend is not configured", async () => {
		await seedUsers();
		const developer = await db.get<{ id: string; email: string }>(
			"SELECT id,email FROM users WHERE email='dev@example.com'",
		);
		if (!developer) throw new Error("developer missing");
		const token = await jwt.signAccessToken({
			sub: developer.id,
			email: developer.email,
			isAdmin: false,
			authVersion: 0,
		});
		const withoutEmail = {
			...bindings,
			RESEND_API_KEY: undefined,
		} as AppEnv["Bindings"];
		const tasks: Promise<unknown>[] = [];
		const response = await app.request(
			"/auth/v1/oauth/apps",
			{
				method: "POST",
				headers: {
					Authorization: `Bearer ${token}`,
					"Content-Type": "application/json",
				},
				body: JSON.stringify(APP_INPUT),
			},
			withoutEmail,
			{
				waitUntil: (promise: Promise<unknown>) => {
					tasks.push(promise);
				},
				passThroughOnException: () => undefined,
			} as unknown as ExecutionContext,
		);
		expect(response.status).toBe(201);
		await Promise.allSettled(tasks);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("keeps the API successful when Resend fails or throws", async () => {
		const { developer } = await seedUsers();
		fetchMock.mockResolvedValue(new Response(null, { status: 500 }));
		const failed = await request("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: { ...APP_INPUT, name: "Failing Mail App" },
		});
		expect(failed.response.status).toBe(201);
		expect(failed.background.every((item) => item.status === "fulfilled")).toBe(true);

		fetchMock.mockRejectedValue(new Error("network down"));
		const thrown = await request("POST", "/auth/v1/oauth/apps", {
			token: developer.token,
			json: { ...APP_INPUT, name: "Throwing Mail App" },
		});
		expect(thrown.response.status).toBe(201);
		expect(thrown.background.every((item) => item.status === "fulfilled")).toBe(true);
	});

	it("degrades safely without an execution context", async () => {
		const { developer } = await seedUsers();
		const response = await app.request(
			"/auth/v1/oauth/apps",
			{
				method: "POST",
				headers: {
					Authorization: `Bearer ${developer.token}`,
					"Content-Type": "application/json",
				},
				body: JSON.stringify({ ...APP_INPUT, name: "No Context App" }),
			},
			bindings,
		);
		expect(response.status).toBe(201);
		await vi.waitFor(
			() => expect(fetchMock).toHaveBeenCalledTimes(2),
			{ interval: 25, timeout: 5_000 },
		);
	});

	it("leaves AuthService verification and reset emails unchanged", async () => {
		const auth = new AuthService(db, jwt, env);
		const unverified = await insertUser({
			email: "verify-me@example.com",
			verified: false,
		});
		const sent = await auth.resendVerification(unverified.email);
		expect(sent.verificationEmailSent).toBe(true);
		const verifyMail = sentEmails()[0]!;
		expect(verifyMail.to).toEqual([unverified.email]);
		expect(verifyMail.subject).toBe("Rhythmeta — Verify your email");
		expect(verifyMail.html).toContain("Verify your email");

		fetchMock.mockClear();
		const resetSent = await auth.forgotPassword(unverified.email);
		expect(resetSent.resetEmailSent).toBe(true);
		const resetMail = sentEmails()[0]!;
		expect(resetMail.subject).toBe("Rhythmeta — Reset your password");
		expect(resetMail.html).toContain("Reset your password");
	});
});
