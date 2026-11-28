import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { Database } from "../src/db/database.js";
import { BackupService } from "../src/services/backup.service.js";
import type { StorageService } from "../src/services/storage.service.js";
import { applyMigrations } from "./support/d1.js";

let mf: Miniflare;
let db: Database;
const userId = "10000000-0000-4000-8000-000000000001";
const deletedKeys: string[] = [];
const storage = {
  delete: async (key: string) => {
    deletedKeys.push(key);
  },
  publicUrl: (key: string) => key,
} as unknown as StorageService;

beforeAll(async () => {
  mf = new Miniflare(
    convertV4MiniflareOptions({
      modules: true,
      script: 'export default {fetch(){return new Response("ok")}}',
      compatibilityDate: "2026-10-01",
      d1Databases: ["DB"],
    }),
  );
  db = new Database((await mf.getD1Database("DB")) as unknown as D1Database);
  await applyMigrations(db);
  const now = new Date().toISOString();
  await db.run(
    "INSERT INTO users(id,email,username,usernameNormalized,usernameDiscriminator,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?)",
    userId,
    "owner@example.com",
    "Owner",
    "owner",
    "0001",
    now,
    now,
  );
}, 30000);

afterAll(async () => {
  await mf?.dispose();
});

beforeEach(async () => {
  await db.run("DELETE FROM backups");
  deletedKeys.length = 0;
});

describe("backup deletion hardening", () => {
  it("deletes the requested object even when the compensation queue is backed up", async () => {
    const oldRows = 51;
    for (let index = 0; index < oldRows; index += 1) {
      const objectKey = `backups/maimaid/${crypto.randomUUID()}.pb.gz`;
      const uploadKey = `backup-uploads/${crypto.randomUUID()}`;
      await db.run(
        `INSERT INTO backups(id,userId,game,objectKey,uploadKey,state,formatVersion,size,uncompressedSize,sha256,deviceName,clientVersion,profileCount,createdAt)
				VALUES(?,?,'maimaid',?,?,'deleting',1,1,1,?,'phone','1',1,'2020-01-01T00:00:00.000Z')`,
        `old-${index}`,
        userId,
        objectKey,
        uploadKey,
        "0".repeat(64),
      );
    }

    const targetId = crypto.randomUUID();
    const targetObjectKey = `backups/maimaid/${crypto.randomUUID()}.pb.gz`;
    const targetUploadKey = `backup-uploads/${crypto.randomUUID()}`;
    await db.run(
      `INSERT INTO backups(id,userId,game,objectKey,uploadKey,state,formatVersion,size,uncompressedSize,sha256,deviceName,clientVersion,profileCount,createdAt,committedAt)
			VALUES(?,?,'maimaid',?,?,'ready',1,1,1,?,'phone','1',1,?,?)`,
      targetId,
      userId,
      targetObjectKey,
      targetUploadKey,
      "0".repeat(64),
      new Date().toISOString(),
      new Date().toISOString(),
    );

    const backups = new BackupService(db, storage);
    expect(await backups.delete(userId, "maimaid", targetId)).toEqual({
      deleted: true,
    });
    expect(
      await db.get("SELECT id FROM backups WHERE id=?", targetId),
    ).toBeNull();
    expect(deletedKeys).toEqual([targetObjectKey, targetUploadKey]);
    expect(
      (await db.get<{ count: number }>(
        "SELECT COUNT(*) AS count FROM backups WHERE state='deleting'",
      ))!.count,
    ).toBe(oldRows);

    // The scheduled cleanup remains a bounded, retryable compensation path.
    await backups.cleanup();
    expect(
      (await db.get<{ count: number }>(
        "SELECT COUNT(*) AS count FROM backups WHERE state='deleting'",
      ))!.count,
    ).toBe(1);
    expect(deletedKeys).toHaveLength(2 + 50 * 2);
  });
});
