import "reflect-metadata";
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import * as OTPAuth from "otpauth";
import { Database } from "../src/db/database.js";
import { parseEnv } from "../src/env.js";
import { createApp } from "../src/app.js";
import { AuthService } from "../src/services/auth.service.js";
import { JwtService } from "../src/services/jwt.service.js";
import { OAuthTokenService } from "../src/services/oauth-token.service.js";
import { applyMigrations } from "./support/d1.js";
import { OIDC_TEST_PRIVATE_JWK } from "./support/oidc-signing-key.js";

const webauthn = vi.hoisted(() => ({
  generateRegistrationOptions: vi.fn(async () => ({
    challenge: "test-registration-challenge",
  })),
  verifyRegistrationResponse: vi.fn(async () => ({
    verified: true,
    registrationInfo: {
      credential: {
        id: "test-passkey-credential",
        publicKey: new Uint8Array([1, 2, 3]),
        counter: 0,
        transports: [],
      },
    },
  })),
}));

vi.mock("@simplewebauthn/server", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@simplewebauthn/server")>();
  return {
    ...actual,
    generateRegistrationOptions: webauthn.generateRegistrationOptions,
    verifyRegistrationResponse: webauthn.verifyRegistrationResponse,
  };
});

const userId = "10000000-0000-4000-8000-000000000001";
const appId = "20000000-0000-4000-8000-000000000001";
const authorizationId = "30000000-0000-4000-8000-000000000001";
const clientId = "rhy_test_client";
const env = parseEnv({
  JWT_ACCESS_SECRET: "testing-only-secret-with-at-least-32-bytes",
  OAUTH_ID_TOKEN_PRIVATE_JWK: OIDC_TEST_PRIVATE_JWK,
  OPAQUE_SERVER_SETUP: "test-opaque-setup",
  S3_ENDPOINT: "https://example.r2.cloudflarestorage.com",
  S3_BUCKET: "test",
  S3_ACCESS_KEY_ID: "test",
  S3_SECRET_ACCESS_KEY: "test",
  S3_PUBLIC_BASE_URL: "https://assets.example.com",
});

let mf: Miniflare;
let d1: D1Database;
let bucket: R2Bucket;
let db: Database;
let auth: AuthService;
let oauth: OAuthTokenService;
let app: ReturnType<typeof createApp>;
let bindings: Record<string, unknown>;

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
  d1 = (await mf.getD1Database("DB")) as unknown as D1Database;
  bucket = (await mf.getR2Bucket("BACKUP_BUCKET")) as unknown as R2Bucket;
  db = new Database(d1);
  await applyMigrations(db);
  auth = new AuthService(db, new JwtService(env), env);
  oauth = new OAuthTokenService(db, env);
  app = createApp();
  bindings = { ...env, DB: d1, BACKUP_BUCKET: bucket };
}, 30000);

afterAll(async () => {
  await mf?.dispose();
});

beforeEach(async () => {
  for (const table of [
    "oauth_refresh_tokens",
    "oauth_authorization_codes",
    "oauth_authorizations",
    "oauth_apps",
    "auth_challenges",
    "refresh_tokens",
    "user_passkey_credentials",
    "user_totp_credentials",
    "user_mfa_backup_codes",
    "users",
  ])
    await db.run(`DELETE FROM ${table}`);

  const now = new Date().toISOString();
  await db.run(
    "INSERT INTO users(id,email,username,usernameNormalized,usernameDiscriminator,emailVerifiedAt,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?,?)",
    userId,
    "mfa-test@example.com",
    "MfaTest",
    "mfatest",
    "0001",
    now,
    now,
    now,
  );
  await db.run(
    `INSERT INTO oauth_apps(id,developerId,clientId,clientSecret,name,redirectUris,scopes,status,createdAt,updatedAt)
    VALUES(?,?,?,?,?,?,?,?,?,?)`,
    appId,
    userId,
    clientId,
    "test-secret",
    "MFA test app",
    JSON.stringify(["https://app.example.com/callback"]),
    JSON.stringify(["profile"]),
    "approved",
    now,
    now,
  );
  await db.run(
    `INSERT INTO oauth_authorizations(id,appId,userId,scopes,profileRestrictions,createdAt,updatedAt)
    VALUES(?,?,?,?,?,?,?)`,
    authorizationId,
    appId,
    userId,
    JSON.stringify(["profile"]),
    "{}",
    now,
    now,
  );
});

const api = (method: string, path: string, token: string, body?: unknown) =>
  app.request(
    `https://api.example.com/auth/v1${path}`,
    {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    },
    bindings,
  );

const accountToken = async () => {
  const user = await auth.findActiveUserById(userId);
  return (await auth.issueTokensForUser(user)).accessToken;
};

const oauthToken = async () => {
  const user = await auth.findActiveUserById(userId);
  return oauth.signAccessToken({
    userId,
    clientId,
    authorizationId,
    scopes: ["profile"],
    authVersion: user.authVersion,
  });
};

const expectVersion = async (expected: number) => {
  const user = await db.get<{ authVersion: number }>(
    "SELECT authVersion FROM users WHERE id=?",
    userId,
  );
  expect(user!.authVersion).toBe(expected);
};

const expectTokensInvalidated = async (
  accountAccessToken: string,
  oauthAccessToken: string,
) => {
  expect((await api("GET", "/me", accountAccessToken)).status).toBe(401);
  await expect(oauth.authenticate(oauthAccessToken)).rejects.toMatchObject({
    code: "invalid_token",
  });
};

describe("MFA factor changes invalidate access tokens", () => {
  it("bumps authVersion for factor changes but not passkey renames", async () => {
    const account0 = await accountToken();
    const oauth0 = await oauthToken();
    const startTotp = await api("POST", "/mfa/totp:startSetup", account0);
    expect(startTotp.status).toBe(200);
    expect((await api("GET", "/me", account0)).status).toBe(200);
    const { secretBase32 } = (await startTotp.json()) as {
      secretBase32: string;
    };
    const code = new OTPAuth.TOTP({
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(secretBase32),
    }).generate();

    const enableTotp = await api("POST", "/mfa/totp:confirmSetup", account0, {
      code,
    });
    expect(enableTotp.status).toBe(200);
    await expectVersion(1);
    await expectTokensInvalidated(account0, oauth0);

    const account1 = await accountToken();
    const oauth1 = await oauthToken();
    const confirmAgain = await api("POST", "/mfa/totp:confirmSetup", account1, {
      code,
    });
    expect(confirmAgain.status).toBe(200);
    await expectVersion(1);
    expect((await api("GET", "/me", account1)).status).toBe(200);
    await expect(oauth.authenticate(oauth1)).resolves.toMatchObject({
      userId,
      authVersion: 1,
    });

    const regenerate = await api(
      "POST",
      "/mfa/backup-codes:regenerate",
      account1,
    );
    expect(regenerate.status).toBe(200);
    expect(
      ((await regenerate.json()) as { activeCount: number }).activeCount,
    ).toBe(10);
    await expectVersion(2);
    await expectTokensInvalidated(account1, oauth1);

    const account2 = await accountToken();
    const oauth2 = await oauthToken();
    const startPasskey = await api(
      "POST",
      "/mfa/passkeys:startRegistration",
      account2,
    );
    expect(startPasskey.status).toBe(200);
    const finishPasskey = await api(
      "POST",
      "/mfa/passkeys:finishRegistration",
      account2,
      { response: { id: "test-passkey-credential" } },
    );
    expect(finishPasskey.status).toBe(200);
    await expectVersion(3);
    await expectTokensInvalidated(account2, oauth2);

    const account3 = await accountToken();
    const oauth3 = await oauthToken();
    const rename = await api(
      "PATCH",
      "/mfa/passkey/test-passkey-credential",
      account3,
      { name: "My phone" },
    );
    expect(rename.status).toBe(200);
    await expectVersion(3);
    expect((await api("GET", "/me", account3)).status).toBe(200);
    await expect(oauth.authenticate(oauth3)).resolves.toMatchObject({
      userId,
      authVersion: 3,
    });

    const removePasskey = await api(
      "DELETE",
      "/mfa/passkey/test-passkey-credential",
      account3,
    );
    expect(removePasskey.status).toBe(200);
    await expectVersion(4);
    await expectTokensInvalidated(account3, oauth3);

    const account4 = await accountToken();
    const oauth4 = await oauthToken();
    const disableTotp = await api("POST", "/mfa/totp:disable", account4);
    expect(disableTotp.status).toBe(200);
    await expectVersion(5);
    await expectTokensInvalidated(account4, oauth4);

    const account5 = await accountToken();
    const oauth5 = await oauthToken();
    expect((await api("POST", "/mfa/totp:disable", account5)).status).toBe(200);
    const missingPasskey = await api(
      "DELETE",
      "/mfa/passkey/test-passkey-credential",
      account5,
    );
    expect(missingPasskey.status).toBe(200);
    expect(
      ((await missingPasskey.json()) as { deleted: boolean }).deleted,
    ).toBe(false);
    await expectVersion(5);
    expect((await api("GET", "/me", account5)).status).toBe(200);
    await expect(oauth.authenticate(oauth5)).resolves.toMatchObject({
      userId,
      authVersion: 5,
    });
  });
});
