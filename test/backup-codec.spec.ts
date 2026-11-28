import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import {
	createEmptyCollection,
	createEmptyCollectionItem,
	createEmptyPlayRecord,
	createEmptyProfile,
	createEmptyScore,
	createEmptySetting,
	decodeSnapshot,
	emptySnapshot,
	encodeSnapshot,
	gzipBytes,
	gunzipBytes,
	readHiddenBytes,
	readUnknownFields,
	AVATAR_BYTES,
	SETTING_BYTES,
	SGWCMAID_BINDING,
	BackupCodecError,
	MAX_DECODED_BACKUP_PROFILES,
	MAX_DECODED_BACKUP_STRING_BYTES,
	MAX_DECODED_BACKUP_BINARY_BYTES,
	type BackupSnapshotJson,
} from "../src/lib/backup-codec.js";
import { projectSnapshot } from "../src/lib/backup-projection.js";

const fixtureUrl = new URL("./fixtures/maimaid-v1.pb.gz", import.meta.url);

const loadFixture = async (): Promise<Uint8Array> =>
	new Uint8Array(await readFile(fixtureUrl));

/** Minimal proto writer used to prove unknown fields are skipped. */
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

const lengthDelimitedBytes = (field: number, payload: Uint8Array) => {
	const prefix = Uint8Array.from([
		...varint(field * 8 + 2),
		...varint(payload.length),
	]);
	const encoded = new Uint8Array(prefix.length + payload.length);
	encoded.set(prefix);
	encoded.set(payload, prefix.length);
	return encoded;
};

const snapshotHeader = () =>
	encodeSnapshot({
		...emptySnapshot(),
		magic: "RHYTHMETA_BACKUP",
		formatVersion: 1,
		game: "maimaid",
	});

const append = (...parts: Uint8Array[]) => {
	const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		bytes.set(part, offset);
		offset += part.length;
	}
	return bytes;
};

describe("backup protobuf codec", () => {
	it("decodes the maimaid fixture and round-trips it losslessly", async () => {
		const compressed = await loadFixture();
		const snapshot = decodeSnapshot(await gunzipBytes(compressed));
		expect(snapshot.magic).toBe("RHYTHMETA_BACKUP");
		expect(snapshot.game).toBe("maimaid");
		expect(snapshot.formatVersion).toBe(1);
		expect(snapshot.clientVersion).toBe("fixture-1");
		expect(snapshot.profiles).toHaveLength(1);
		expect(snapshot.profiles[0]).toMatchObject({
			id: "10000000-0000-4000-8000-000000000001",
			name: "Test 玩家",
			server: "jp",
			active: true,
			b35Count: 35,
			b15Count: 15,
		});
		expect(snapshot.scores).toHaveLength(1);
		expect(snapshot.scores[0]).toMatchObject({
			chartKey: "4:Test|dx|master",
			achievement: 100.1234,
			rank: "sssp",
			dxScore: 1500,
		});
		expect(snapshot.settings).toHaveLength(1);
		expect(snapshot.settings[0]).toMatchObject({
			key: "android.maimaid.catalog_sort_ascending",
			kind: "bool",
			boolValue: true,
		});

		// The hidden binary fields survive a full decode -> encode -> decode cycle.
		const roundTripped = decodeSnapshot(
			await gunzipBytes(await gzipBytes(encodeSnapshot(snapshot))),
		);
		expect(roundTripped).toEqual(snapshot);
		expect(
			Buffer.from(encodeSnapshot(snapshot)).equals(
				Buffer.from(await gunzipBytes(compressed)),
			),
		).toBe(true);
	});

	it("keeps binary avatar and setting bytes out of JSON but preserves them", async () => {
		const snapshot = decodeSnapshot(
			await gunzipBytes(await loadFixture()),
		);
		const avatar = readHiddenBytes(snapshot.profiles[0], AVATAR_BYTES);
		expect(avatar).toBeInstanceOf(Uint8Array);
		expect(new TextDecoder().decode(avatar)).toBe("fake-avatar-bytes");
		expect(JSON.stringify(snapshot)).not.toContain("fake-avatar-bytes");

		const setting = createEmptySetting();
		setting.key = "binary.setting";
		setting.kind = "bytes";
		Object.defineProperty(setting, SETTING_BYTES, {
			value: new Uint8Array([1, 2, 3, 4]),
			enumerable: false,
		});
		snapshot.settings.push(setting);
		const decoded = decodeSnapshot(encodeSnapshot(snapshot));
		expect(readHiddenBytes(decoded.settings.at(-1), SETTING_BYTES)).toEqual(
			new Uint8Array([1, 2, 3, 4]),
		);
	});

	it("preserves unknown fields of every supported wire type in field order", async () => {
		const base = encodeSnapshot({
			...emptySnapshot(),
			magic: "RHYTHMETA_BACKUP",
			formatVersion: 1,
			game: "chunithmd",
		});
		const unknownFields = [
			...lengthDelimited(96, [1, 2, 3]),
			...varint(97 * 8 + 5),
			...Array.from({ length: 4 }, () => 0),
			...varint(98 * 8 + 1),
			...Array.from({ length: 8 }, () => 0),
			...varint(99 * 8 + 0),
			...varint(12345),
		];
		const combined = new Uint8Array(base.length + unknownFields.length);
		combined.set(base, 0);
		combined.set(new Uint8Array(unknownFields), base.length);
		const decoded = decodeSnapshot(combined);
		expect(decoded.magic).toBe("RHYTHMETA_BACKUP");
		expect(decoded.game).toBe("chunithmd");
		expect(decoded.formatVersion).toBe(1);
		expect(readUnknownFields(decoded).map((item) => item.field)).toEqual([
			96, 97, 98, 99,
		]);
		const reencoded = encodeSnapshot(decoded);
		// Unknown bytes are re-emitted verbatim after the known fields.
		expect(Buffer.from(reencoded).indexOf(Buffer.from(unknownFields))).toBe(
			base.length,
		);
		expect(decodeSnapshot(reencoded)).toEqual(decoded);
	});

	it("preserves profile field 18 (sgwcmaid_binding) and settings through a cycle", () => {
		const binding = [9, 8, 7, 6];
		const profileBytes = [
			...lengthDelimited(1, [...new TextEncoder().encode("profile-a")]),
			...lengthDelimited(2, [...new TextEncoder().encode("Alpha")]),
			...lengthDelimited(18, binding),
		];
		const settingBytes = [
			...lengthDelimited(
				1,
				[...new TextEncoder().encode("android.maimaid.catalog_sort_ascending")],
			),
			...lengthDelimited(2, [...new TextEncoder().encode("bool")]),
			...varint(6 * 8 + 0),
			1,
		];
		const raw = new Uint8Array([
			...lengthDelimited(
				1,
				[...new TextEncoder().encode("RHYTHMETA_BACKUP")],
			),
			...varint(2 * 8 + 0),
			1,
			...lengthDelimited(3, [...new TextEncoder().encode("maimaid")]),
			...lengthDelimited(6, profileBytes),
			...lengthDelimited(12, settingBytes),
		]);
		const snapshot = decodeSnapshot(raw);
		expect(snapshot.profiles).toHaveLength(1);
		expect(snapshot.settings).toHaveLength(1);
		expect(snapshot.settings[0]).toMatchObject({
			key: "android.maimaid.catalog_sort_ascending",
			kind: "bool",
			boolValue: true,
		});
		expect(
			readHiddenBytes(snapshot.profiles[0], SGWCMAID_BINDING),
		).toEqual(new Uint8Array(binding));

		const encoded = encodeSnapshot(snapshot);
		expect(
			Buffer.from(encoded).indexOf(
				Buffer.from(lengthDelimited(18, binding)),
			),
		).toBeGreaterThan(-1);
		const roundTripped = decodeSnapshot(encoded);
		expect(roundTripped).toEqual(snapshot);
		expect(
			readHiddenBytes(roundTripped.profiles[0], SGWCMAID_BINDING),
		).toEqual(new Uint8Array(binding));
		expect(roundTripped.settings).toHaveLength(1);

		// The public projection never exposes settings or private profile data.
		const projection = projectSnapshot(snapshot, null);
		expect(projection.settings).toEqual([]);
		expect(projection.profiles[0]).toEqual({
			id: "profile-a",
			name: "Alpha",
			server: "",
			active: false,
			createdAt: 0,
			playerRating: 0,
			plate: "",
			b35Count: 0,
			b15Count: 0,
			b35RecLimit: 0,
			b15RecLimit: 0,
			title: "",
		});
		expect(JSON.stringify(projection)).not.toContain("catalog_sort");
	});

	it("omits proto3 defaults and round-trips repeated, nested and string fields", async () => {
		const empty = emptySnapshot();
		expect(encodeSnapshot(empty)).toHaveLength(0);
		expect(decodeSnapshot(encodeSnapshot(empty))).toEqual(empty);

		const profile = createEmptyProfile();
		profile.id = "p1";
		profile.name = "Player";
		profile.active = true;
		profile.title = "Master";

		const score = createEmptyScore();
		score.profileId = "p1";
		score.chartKey = "1:dx:master";
		score.achievement = 101.5;
		score.fc = "ap";

		const record = createEmptyPlayRecord();
		record.id = "rec-1";
		record.result = score;

		const collection = createEmptyCollection();
		collection.id = "c1";
		collection.name = "Favourites";
		collection.sortIndex = 2;

		const item = createEmptyCollectionItem();
		item.id = "i1";
		item.collectionId = "c1";
		item.songId = "song-1";
		item.chartType = "dx";
		item.difficulty = "master";

		const setting = createEmptySetting();
		setting.key = "list.setting";
		setting.kind = "strings";
		setting.stringValues = ["a", "b", ""];

		const snapshot: BackupSnapshotJson = {
			...emptySnapshot(),
			magic: "RHYTHMETA_BACKUP",
			formatVersion: 1,
			game: "maimaid",
			createdAt: 1_700_000_000_000,
			clientVersion: "12.0.0",
			profiles: [profile],
			scores: [score],
			playRecords: [record],
			collections: [collection],
			collectionItems: [item],
			favoriteSongIds: ["song-1", "song-2", ""],
			settings: [setting],
		};
		expect(decodeSnapshot(encodeSnapshot(snapshot))).toEqual(snapshot);
	});

	it("round-trips gzip and rejects oversized decompressed payloads", async () => {
		const payload = new TextEncoder().encode("x".repeat(1024));
		const compressed = await gzipBytes(payload);
		expect(await gunzipBytes(compressed)).toEqual(payload);
		await expect(gunzipBytes(compressed, 128)).rejects.toThrow(
			BackupCodecError,
		);
		await expect(gunzipBytes(new Uint8Array([0, 1, 2, 3]))).rejects.toThrow(
			BackupCodecError,
		);
	});

	it("rejects excessive repeated objects before building the snapshot graph", () => {
		const header = snapshotHeader();
		const profileCount = MAX_DECODED_BACKUP_PROFILES + 1;
		const profiles = new Uint8Array(profileCount * 2);
		for (let index = 0; index < profileCount; index += 1) {
			profiles[index * 2] = 0x32; // Snapshot.profiles, length-delimited.
			profiles[index * 2 + 1] = 0; // Empty Profile.
		}

		expect(() => decodeSnapshot(append(header, profiles))).toThrow(
			"too many repeated protobuf values",
		);
	});

	it("caps the total number of repeated scalar entries", () => {
		const header = snapshotHeader();
		const itemCount = 50_001;
		const favorites = new Uint8Array(itemCount * 2);
		for (let index = 0; index < itemCount; index += 1) {
			favorites[index * 2] = 0x5a; // Snapshot.favoriteSongIds.
			favorites[index * 2 + 1] = 0; // Empty string.
		}

		expect(() => decodeSnapshot(append(header, favorites))).toThrow(
			"too many repeated protobuf values",
		);
	});

	it("enforces cumulative string and binary budgets before decoding or copying", () => {
		const header = snapshotHeader();
		const makeProfile = (field: number, first: number, second: number) => {
			const firstBytes = new Uint8Array(first);
			const secondBytes = new Uint8Array(second);
			const profile = append(
				lengthDelimitedBytes(field, firstBytes),
				lengthDelimitedBytes(field, secondBytes),
			);
			return append(header, lengthDelimitedBytes(6, profile));
		};
		const half = Math.floor(MAX_DECODED_BACKUP_STRING_BYTES / 2);
		expect(() => decodeSnapshot(makeProfile(2, half, half + 1))).toThrow(
			"too much string data",
		);

		const halfBinary = Math.floor(MAX_DECODED_BACKUP_BINARY_BYTES / 2);
		expect(
			() => decodeSnapshot(makeProfile(4, halfBinary, halfBinary + 1)),
		).toThrow("too much binary data");
	});
});
