import { Buffer } from "node:buffer";
import { z } from "zod";
import { Database, nowISO, type Game } from "../db/database.js";
import { StorageService } from "./storage.service.js";
import { AppError, isBackupCodecError } from "../lib/errors.js";
import {
  AVATAR_BYTES,
  decodeSnapshot,
  gunzipBytes,
  readHiddenBytes,
  type BackupSnapshotJson,
} from "../lib/backup-codec.js";

/** Account endpoints decode the latest snapshot in memory with this cap. */
export const MAX_ACCOUNT_BACKUP_BYTES = 16 * 1024 * 1024;
export const createBackupSchema = z.object({
  formatVersion: z.literal(1),
  size: z
    .number()
    .int()
    .min(1)
    .max(64 * 1024 * 1024),
  uncompressedSize: z
    .number()
    .int()
    .min(1)
    .max(512 * 1024 * 1024),
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
  deviceName: z.string().trim().min(1).max(128),
  clientVersion: z.string().min(1).max(64),
  profileCount: z.number().int().min(0).max(10000),
});
export type BackupMetadata = {
  id: string;
  game: Game;
  formatVersion: number;
  size: number;
  uncompressedSize: number;
  sha256: string;
  deviceName: string;
  clientVersion: string;
  profileCount: number;
  createdAt: string;
  committedAt: string | null;
  downloadUrl: string;
};

/** Owner-visible profile summary decoded from the latest ready backup. */
export type BackupProfileSummary = {
  id: string;
  name: string;
  server: string;
  active: boolean;
  createdAt: number;
  playerRating: number;
  plate: string;
  title: string;
  /**
   * Owner-only third-party avatar link (e.g. LXNS). The OAuth API never
   * exposes this field; the account dashboard may use it as a fallback.
   */
  avatarUrl: string | null;
  /** True when the snapshot stores raw avatar bytes for this profile. */
  hasAvatar: boolean;
};

export type LatestBackupProfiles = {
  backup: BackupMetadata;
  profiles: BackupProfileSummary[];
};

export type BackupProfileAvatar = {
  profileId: string;
  contentType: string;
  avatarDataUrl: string;
};

type Backup = {
  id: string;
  userId: string;
  game: Game;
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
export class BackupService {
  constructor(
    private readonly db: Database,
    private readonly storage: StorageService,
  ) {}
  async create(
    userId: string,
    game: Game,
    input: z.infer<typeof createBackupSchema>,
  ) {
    const id = crypto.randomUUID(),
      objectKey = `backups/${game}/${crypto.randomUUID()}.pb.gz`,
      uploadKey = `backup-uploads/${crypto.randomUUID()}`;
    const count = await this.db.get<{ n: number }>(
      "SELECT COUNT(*) AS n FROM backups WHERE userId=? AND game=? AND state IN ('pending','committing')",
      userId,
      game,
    );
    if (count!.n >= 3)
      throw new AppError(
        429,
        "upload_limit",
        "Complete or cancel an existing upload first.",
      );
    const uploadUrl = await this.storage.uploadUrl(uploadKey, input.size);
    const result = await this.db.run(
      `INSERT INTO backups(id,userId,game,objectKey,uploadKey,formatVersion,size,uncompressedSize,sha256,deviceName,clientVersion,profileCount,createdAt)
   SELECT ?,?,?,?,?,?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM backups WHERE userId=? AND game=? AND state IN ('pending','committing'))<3`,
      id,
      userId,
      game,
      objectKey,
      uploadKey,
      input.formatVersion,
      input.size,
      input.uncompressedSize,
      input.sha256,
      input.deviceName,
      input.clientVersion,
      input.profileCount,
      nowISO(),
      userId,
      game,
    );
    if (!result.meta.changes)
      throw new AppError(429, "upload_limit", "Too many pending uploads.");
    return {
      id,
      uploadUrl,
      expiresIn: 300,
      headers: {
        "Content-Type": "application/octet-stream",
        "Cache-Control": "no-store",
      },
    };
  }
  private async owned(userId: string, game: Game, id: string) {
    const row = await this.db.get<Backup>(
      "SELECT * FROM backups WHERE id=? AND userId=? AND game=?",
      id,
      userId,
      game,
    );
    if (!row) throw new AppError(404, "backup_not_found", "Backup not found.");
    return row;
  }
  private serialize(row: Backup): BackupMetadata {
    return {
      id: row.id,
      game: row.game,
      formatVersion: row.formatVersion,
      size: row.size,
      uncompressedSize: row.uncompressedSize,
      sha256: row.sha256,
      deviceName: row.deviceName,
      clientVersion: row.clientVersion,
      profileCount: row.profileCount,
      createdAt: row.createdAt,
      committedAt: row.committedAt,
      downloadUrl: this.storage.publicUrl(row.objectKey),
    };
  }
  private async latestReady(userId: string, game: Game): Promise<Backup> {
    const row = await this.db.get<Backup>(
      "SELECT * FROM backups WHERE userId=? AND game=? AND state='ready' ORDER BY committedAt DESC,id DESC LIMIT 1",
      userId,
      game,
    );
    if (!row) throw new AppError(404, "backup_not_found", "Backup not found.");
    return row;
  }

  /** Decodes the latest ready snapshot for the owner's own account UI. */
  private async loadLatestSnapshot(
    userId: string,
    game: Game,
  ): Promise<{ row: Backup; snapshot: BackupSnapshotJson }> {
    const row = await this.latestReady(userId, game);
    const bytes = await this.storage.getBytes(row.objectKey);
    if (!bytes)
      throw new AppError(404, "backup_not_found", "Backup not found.");
    try {
      const raw = await gunzipBytes(bytes, MAX_ACCOUNT_BACKUP_BYTES);
      return { row, snapshot: decodeSnapshot(raw) };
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

  async latestProfiles(
    userId: string,
    game: Game,
  ): Promise<LatestBackupProfiles> {
    const { row, snapshot } = await this.loadLatestSnapshot(userId, game);
    return {
      backup: this.serialize(row),
      profiles: snapshot.profiles.map((profile) => ({
        id: profile.id,
        name: profile.name,
        server: profile.server,
        active: profile.active,
        createdAt: profile.createdAt,
        playerRating: profile.playerRating,
        plate: profile.plate,
        title: profile.title,
        avatarUrl: profile.avatarUrl || null,
        hasAvatar: Boolean(readHiddenBytes(profile, AVATAR_BYTES)?.length),
      })),
    };
  }

  async latestProfileAvatar(
    userId: string,
    game: Game,
    profileId: string,
  ): Promise<BackupProfileAvatar> {
    const { snapshot } = await this.loadLatestSnapshot(userId, game);
    const profile = snapshot.profiles.find((item) => item.id === profileId);
    if (!profile)
      throw new AppError(404, "profile_not_found", "Profile not found.");
    const avatar = readHiddenBytes(profile, AVATAR_BYTES);
    if (!avatar || avatar.length === 0)
      throw new AppError(
        404,
        "avatar_not_found",
        "This profile has no stored avatar.",
      );
    const contentType = sniffImageContentType(avatar);
    return {
      profileId,
      contentType,
      avatarDataUrl: `data:${contentType};base64,${Buffer.from(avatar).toString("base64")}`,
    };
  }

  async list(userId: string, game: Game) {
    const rows = await this.db.all<Backup>(
      "SELECT * FROM backups WHERE userId=? AND game=? AND state='ready' ORDER BY committedAt DESC,id DESC LIMIT 3",
      userId,
      game,
    );
    return { backups: rows.map((row) => this.serialize(row)) };
  }
  async commit(userId: string, game: Game, id: string) {
    let row = await this.owned(userId, game, id);
    if (row.state === "ready") return this.serialize(row);
    const lease = crypto.randomUUID(),
      now = nowISO();
    const claimed = await this.db.run(
      "UPDATE backups SET state='committing',leaseUntil=?,leaseToken=? WHERE id=? AND userId=? AND game=? AND (state='pending' OR (state='committing' AND leaseUntil<?))",
      new Date(Date.now() + 300_000).toISOString(),
      lease,
      id,
      userId,
      game,
      now,
    );
    if (!claimed.meta.changes)
      throw new AppError(
        409,
        "backup_busy",
        "Backup is already being committed or deleted.",
      );
    try {
      await this.storage.finalize(
        row.uploadKey,
        row.objectKey,
        row.size,
        row.sha256,
      );
      const result = await this.db.batch([
        this.db.statement(
          "UPDATE backups SET state='ready',committedAt=?,leaseUntil=NULL,leaseToken=NULL WHERE id=? AND state='committing' AND leaseToken=?",
          nowISO(),
          id,
          lease,
        ),
        this.db.statement(
          "UPDATE backups SET state='deleting' WHERE id IN (SELECT id FROM backups WHERE userId=? AND game=? AND state='ready' ORDER BY committedAt DESC,id DESC LIMIT -1 OFFSET 3)",
          userId,
          game,
        ),
      ]);
      if (result[0].meta.changes !== 1)
        throw new AppError(
          409,
          "backup_commit_conflict",
          "Backup commit lease expired.",
        );
      await this.storage.delete(row.uploadKey);
      row = await this.owned(userId, game, id);
      return this.serialize(row);
    } catch (error) {
      await this.db.run(
        "UPDATE backups SET state='pending',leaseUntil=NULL,leaseToken=NULL WHERE id=? AND state='committing' AND leaseToken=?",
        id,
        lease,
      );
      throw error;
    }
  }
  async delete(userId: string, game: Game, id: string) {
    const row = await this.owned(userId, game, id);
    const result = await this.db.run(
      "UPDATE backups SET state='deleting' WHERE id=? AND userId=? AND game=? AND state<>'committing'",
      id,
      userId,
      game,
    );
    if (!result.meta.changes)
      throw new AppError(409, "backup_busy", "Wait for the upload to finish.");
    await this.deleteMarked(row);
    return { deleted: true };
  }

  private async deleteMarked(row: Backup) {
    await this.storage.delete(row.objectKey);
    await this.storage.delete(row.uploadKey);
    await this.db.run(
      "DELETE FROM backups WHERE id=? AND state='deleting'",
      row.id,
    );
  }

  async cleanup() {
    const expired = new Date(Date.now() - 86400_000).toISOString();
    await this.db.run(
      "UPDATE backups SET state='deleting' WHERE createdAt<? AND (state='pending' OR (state='committing' AND leaseUntil<?))",
      expired,
      nowISO(),
    );
    const rows = await this.db.all<Backup>(
      "SELECT * FROM backups WHERE state='deleting' ORDER BY createdAt LIMIT 50",
    );
    for (const row of rows) {
      await this.deleteMarked(row);
    }
  }
}

/** Best-effort sniffing so the account UI gets a usable data URL. */
const sniffImageContentType = (bytes: Uint8Array): string => {
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  )
    return "image/png";
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8)
    return "image/jpeg";
  if (
    bytes.length >= 6 &&
    Buffer.from(bytes.subarray(0, 3)).toString("ascii") === "GIF"
  )
    return "image/gif";
  if (
    bytes.length >= 12 &&
    Buffer.from(bytes.subarray(0, 4)).toString("ascii") === "RIFF" &&
    Buffer.from(bytes.subarray(8, 12)).toString("ascii") === "WEBP"
  )
    return "image/webp";
  const head = Buffer.from(bytes.subarray(0, 256)).toString("utf8").trim();
  if (
    head.startsWith("<svg") ||
    (head.startsWith("<?xml") && head.includes("<svg"))
  )
    return "image/svg+xml";
  return "application/octet-stream";
};
