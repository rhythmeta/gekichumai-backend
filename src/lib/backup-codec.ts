/**
 * Hand-written proto3 codec for `protocol/backup.proto`.
 *
 * The Worker only needs a small, stable subset of protobuf, so this module
 * implements the wire format directly instead of pulling `protobufjs` (which
 * would add hundreds of KB to every cold start). Supported semantics:
 *
 * - varint (wire type 0), fixed64/double (1), length-delimited (2) and
 *   fixed32 (5).
 * - **unknown fields are preserved**: their `field number + wire type + raw
 *   bytes` are captured while decoding and re-emitted in field-number order
 *   while encoding. This keeps client-only data such as the maimaid
 *   `sgwcmaid_binding` blob (Profile field 18) alive across a server-side
 *   decode -> merge -> encode cycle.
 * - proto3 default values (empty string, 0, false, empty arrays) are omitted.
 * - nested messages and repeated fields are supported.
 * - binary fields (`Profile.avatar`, `Profile.sgwcmaid_binding`,
 *   `Setting.bytes_value`) are retained in hidden non-enumerable properties so
 *   they never appear in the JSON model but survive re-encoding.
 */
import { BackupCodecError } from "./errors.js";

export type { BackupCodecFailureCode } from "./errors.js";
export { BackupCodecError };

export type BackupProfileJson = {
	id: string;
	name: string;
	server: string;
	avatarUrl: string;
	active: boolean;
	createdAt: number;
	dfUsername: string;
	playerRating: number;
	plate: string;
	lastImportDf: number;
	lastImportLxns: number;
	b35Count: number;
	b15Count: number;
	b35RecLimit: number;
	b15RecLimit: number;
	title: string;
};

export type BackupScoreJson = {
	profileId: string;
	chartKey: string;
	achievement: number;
	rank: string;
	dxScore: number;
	fc: string;
	fs: string;
	achievedAt: number;
	score: number;
	clear: string;
	songId: string;
};

export type BackupPlayRecordJson = {
	id: string;
	result: BackupScoreJson;
};

export type BackupCollectionJson = {
	id: string;
	name: string;
	sortIndex: number;
	createdAt: number;
	updatedAt: number;
};

export type BackupCollectionItemJson = {
	id: string;
	collectionId: string;
	songId: string;
	chartType: string;
	difficulty: string;
	position: number;
	createdAt: number;
	updatedAt: number;
};

export type BackupSettingJson = {
	key: string;
	kind: string;
	stringValue: string;
	integerValue: number;
	doubleValue: number;
	boolValue: boolean;
	stringValues: string[];
};

export type BackupSnapshotJson = {
	magic: string;
	formatVersion: number;
	game: string;
	createdAt: number;
	clientVersion: string;
	profiles: BackupProfileJson[];
	scores: BackupScoreJson[];
	playRecords: BackupPlayRecordJson[];
	collections: BackupCollectionJson[];
	collectionItems: BackupCollectionItemJson[];
	favoriteSongIds: string[];
	settings: BackupSettingJson[];
};

/** Binary `Profile.avatar` bytes, intentionally excluded from the JSON model. */
export const AVATAR_BYTES: unique symbol = Symbol("rhythmeta.avatarBytes");
/** Binary `Setting.bytes_value`, intentionally excluded from the JSON model. */
export const SETTING_BYTES: unique symbol = Symbol("rhythmeta.settingBytes");
/** Binary `Profile.sgwcmaid_binding` (field 18), excluded from the JSON model. */
export const SGWCMAID_BINDING: unique symbol = Symbol(
	"rhythmeta.sgwcmaidBinding",
);
/** Unknown protobuf fields captured while decoding, re-emitted while encoding. */
export const UNKNOWN_FIELDS: unique symbol = Symbol(
	"rhythmeta.unknownFields",
);

export type BackupUnknownField = {
	field: number;
	wire: number;
	/** Complete raw field encoding, including the tag. */
	bytes: Uint8Array;
};

type HiddenBytes = {
	[AVATAR_BYTES]?: Uint8Array;
	[SETTING_BYTES]?: Uint8Array;
	[SGWCMAID_BINDING]?: Uint8Array;
	[UNKNOWN_FIELDS]?: BackupUnknownField[];
};

type HiddenBytesKey =
	| typeof AVATAR_BYTES
	| typeof SETTING_BYTES
	| typeof SGWCMAID_BINDING;

const attachHiddenBytes = (
	target: object,
	key: HiddenBytesKey,
	value: Uint8Array,
) => {
	Object.defineProperty(target, key, {
		value,
		enumerable: false,
		writable: true,
		configurable: true,
	});
};

export const readHiddenBytes = (
	target: unknown,
	key: HiddenBytesKey,
): Uint8Array | undefined => {
	if (typeof target !== "object" || target === null) return undefined;
	return (target as HiddenBytes)[key];
};

const attachUnknownFields = (
	target: object,
	fields: BackupUnknownField[],
) => {
	if (fields.length === 0) return;
	fields.sort((a, b) => a.field - b.field);
	Object.defineProperty(target, UNKNOWN_FIELDS, {
		value: fields,
		enumerable: false,
		writable: true,
		configurable: true,
	});
};

/** Unknown fields captured on a decoded message, sorted by field number. */
export const readUnknownFields = (target: unknown): BackupUnknownField[] => {
	if (typeof target !== "object" || target === null) return [];
	return (target as HiddenBytes)[UNKNOWN_FIELDS] ?? [];
};

/**
 * Re-emits captured unknown fields interleaved with known fields so the output
 * keeps a strictly ascending field-number order.
 */
class UnknownFieldEmitter {
	private index = 0;

	constructor(
		private readonly writer: ProtoWriter,
		private readonly fields: readonly BackupUnknownField[],
	) {}

	before(fieldNumber: number) {
		while (
			this.index < this.fields.length &&
			this.fields[this.index]!.field < fieldNumber
		)
			this.writer.raw(this.fields[this.index++]!.bytes);
	}

	finish() {
		while (this.index < this.fields.length)
			this.writer.raw(this.fields[this.index++]!.bytes);
	}
}

const WIRE_VARINT = 0;
const WIRE_FIXED64 = 1;
const WIRE_LENGTH = 2;
const WIRE_FIXED32 = 5;

/** Bounds the JavaScript object graph produced from an otherwise small protobuf. */
export const MAX_DECODED_BACKUP_OBJECTS = 50_000;
export const MAX_DECODED_BACKUP_STRING_BYTES = 8 * 1024 * 1024;
export const MAX_DECODED_BACKUP_BINARY_BYTES = 8 * 1024 * 1024;
export const MAX_DECODED_BACKUP_PROFILES = 10_000;

class DecodeBudget {
	private objects = 0;
	private stringBytes = 0;
	private binaryBytes = 0;
	private totalRepeatedItems = 0;
	private readonly repeatedItems = new Map<string, number>();

	consumeObject() {
		this.objects += 1;
		if (this.objects > MAX_DECODED_BACKUP_OBJECTS)
			throw new BackupCodecError(
				"backup_too_large",
				"Backup contains too many protobuf objects.",
			);
	}

	consumeRepeated(kind: string, perKindLimit = MAX_DECODED_BACKUP_OBJECTS) {
		const count = (this.repeatedItems.get(kind) ?? 0) + 1;
		this.totalRepeatedItems += 1;
		if (
			count > perKindLimit ||
			this.totalRepeatedItems > MAX_DECODED_BACKUP_OBJECTS
		)
			throw new BackupCodecError(
				"backup_too_large",
				"Backup contains too many repeated protobuf values.",
			);
		this.repeatedItems.set(kind, count);
	}

	consumeString(byteLength: number) {
		this.stringBytes += byteLength;
		if (this.stringBytes > MAX_DECODED_BACKUP_STRING_BYTES)
			throw new BackupCodecError(
				"backup_too_large",
				"Backup contains too much string data.",
			);
	}

	consumeBinary(byteLength: number) {
		this.binaryBytes += byteLength;
		if (this.binaryBytes > MAX_DECODED_BACKUP_BINARY_BYTES)
			throw new BackupCodecError(
				"backup_too_large",
				"Backup contains too much binary data.",
			);
	}
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const ascii = (value: string): Uint8Array => {
	const bytes = new Uint8Array(value.length);
	for (let index = 0; index < value.length; index += 1)
		bytes[index] = value.charCodeAt(index);
	return bytes;
};

const MAGIC = ascii("RHYTHMETA_BACKUP");

class ProtoWriter {
	private buffer = new Uint8Array(512);
	private view = new DataView(this.buffer.buffer);
	private length = 0;

	private ensure(extra: number) {
		const required = this.length + extra;
		if (required <= this.buffer.length) return;
		let capacity = this.buffer.length * 2;
		while (capacity < required) capacity *= 2;
		const next = new Uint8Array(capacity);
		next.set(this.buffer.subarray(0, this.length));
		this.buffer = next;
		this.view = new DataView(next.buffer);
	}

	byte(value: number) {
		this.ensure(1);
		this.buffer[this.length++] = value & 0xff;
	}

	raw(bytes: Uint8Array) {
		this.ensure(bytes.length);
		this.buffer.set(bytes, this.length);
		this.length += bytes.length;
	}

	tag(field: number, wire: number) {
		this.varint(field * 8 + wire);
	}

	varint(input: number | bigint) {
		let value = typeof input === "bigint" ? input : BigInt(Math.trunc(input));
		if (value < 0n) value = (1n << 64n) + value;
		while (value > 0x7fn) {
			this.byte(Number((value & 0x7fn) | 0x80n));
			value >>= 7n;
		}
		this.byte(Number(value));
	}

	varintField(field: number, value: number | bigint) {
		this.tag(field, WIRE_VARINT);
		this.varint(value);
	}

	doubleField(field: number, value: number) {
		this.tag(field, WIRE_FIXED64);
		this.ensure(8);
		this.view.setFloat64(this.length, value, true);
		this.length += 8;
	}

	bytesField(field: number, value: Uint8Array) {
		this.tag(field, WIRE_LENGTH);
		this.varint(value.length);
		this.raw(value);
	}

	stringField(field: number, value: string) {
		const bytes = textEncoder.encode(value);
		this.tag(field, WIRE_LENGTH);
		this.varint(bytes.length);
		this.raw(bytes);
	}

	finish(): Uint8Array {
		return this.buffer.slice(0, this.length);
	}
}

class ProtoReader {
	private view: DataView;
	private pos = 0;

	constructor(
		private readonly bytes: Uint8Array,
		private readonly end: number = bytes.length,
	) {
		this.view = new DataView(
			bytes.buffer,
			bytes.byteOffset,
			bytes.byteLength,
		);
	}

	get done() {
		return this.pos >= this.end;
	}

	private fail(message: string): never {
		throw new BackupCodecError("invalid_backup", message);
	}

	varintBig(): bigint {
		let result = 0n;
		let shift = 0n;
		for (let index = 0; index < 10; index += 1) {
			if (this.pos >= this.end) this.fail("Truncated varint.");
			const byte = this.bytes[this.pos++]!;
			result |= BigInt(byte & 0x7f) << shift;
			if ((byte & 0x80) === 0) return result;
			shift += 7n;
		}
		this.fail("Varint is too long.");
	}

	varint(): number {
		return Number(this.varintBig());
	}

	int32(): number {
		return Number(BigInt.asIntN(32, this.varintBig()));
	}

	uint32(): number {
		return Number(BigInt.asUintN(32, this.varintBig()));
	}

	int64(): number {
		return Number(BigInt.asIntN(64, this.varintBig()));
	}

	boolean(): boolean {
		return this.varintBig() !== 0n;
	}

	tag(): { field: number; wire: number; start: number } {
		const start = this.pos;
		const key = this.varint();
		return { field: key >>> 3, wire: key & 0x7, start };
	}

	get position(): number {
		return this.pos;
	}

	/** Raw bytes consumed since `start`, used to preserve unknown fields. */
	sliceFrom(start: number): Uint8Array {
		return this.bytes.subarray(start, this.pos);
	}

	double(): number {
		if (this.pos + 8 > this.end) this.fail("Truncated double.");
		const value = this.view.getFloat64(this.pos, true);
		this.pos += 8;
		return value;
	}

	lengthDelimited(): Uint8Array {
		const length = this.varint();
		if (length < 0) this.fail("Invalid length.");
		const start = this.pos;
		const stop = start + length;
		if (stop > this.end) this.fail("Truncated length-delimited field.");
		this.pos = stop;
		return this.bytes.subarray(start, stop);
	}

	string(budget: DecodeBudget): string {
		const bytes = this.lengthDelimited();
		budget.consumeString(bytes.byteLength);
		return textDecoder.decode(bytes);
	}

	skip(wire: number) {
		switch (wire) {
			case WIRE_VARINT:
				this.varintBig();
				return;
			case WIRE_FIXED64:
				if (this.pos + 8 > this.end) this.fail("Truncated fixed64.");
				this.pos += 8;
				return;
			case WIRE_LENGTH:
				this.lengthDelimited();
				return;
			case WIRE_FIXED32:
				if (this.pos + 4 > this.end) this.fail("Truncated fixed32.");
				this.pos += 4;
				return;
			default:
				this.fail(`Unsupported wire type ${wire}.`);
		}
	}
}

export const createEmptyProfile = (): BackupProfileJson => ({
	id: "",
	name: "",
	server: "",
	avatarUrl: "",
	active: false,
	createdAt: 0,
	dfUsername: "",
	playerRating: 0,
	plate: "",
	lastImportDf: 0,
	lastImportLxns: 0,
	b35Count: 0,
	b15Count: 0,
	b35RecLimit: 0,
	b15RecLimit: 0,
	title: "",
});

export const createEmptyScore = (): BackupScoreJson => ({
	profileId: "",
	chartKey: "",
	achievement: 0,
	rank: "",
	dxScore: 0,
	fc: "",
	fs: "",
	achievedAt: 0,
	score: 0,
	clear: "",
	songId: "",
});

export const createEmptyPlayRecord = (): BackupPlayRecordJson => ({
	id: "",
	result: createEmptyScore(),
});

export const createEmptyCollection = (): BackupCollectionJson => ({
	id: "",
	name: "",
	sortIndex: 0,
	createdAt: 0,
	updatedAt: 0,
});

export const createEmptyCollectionItem = (): BackupCollectionItemJson => ({
	id: "",
	collectionId: "",
	songId: "",
	chartType: "",
	difficulty: "",
	position: 0,
	createdAt: 0,
	updatedAt: 0,
});

export const createEmptySetting = (): BackupSettingJson => ({
	key: "",
	kind: "",
	stringValue: "",
	integerValue: 0,
	doubleValue: 0,
	boolValue: false,
	stringValues: [],
});

export const emptySnapshot = (): BackupSnapshotJson => ({
	magic: "",
	formatVersion: 0,
	game: "",
	createdAt: 0,
	clientVersion: "",
	profiles: [],
	scores: [],
	playRecords: [],
	collections: [],
	collectionItems: [],
	favoriteSongIds: [],
	settings: [],
});

const decodeProfile = (
	bytes: Uint8Array,
	budget: DecodeBudget,
): BackupProfileJson => {
	budget.consumeObject();
	const profile = createEmptyProfile();
	const reader = new ProtoReader(bytes);
	const unknowns: BackupUnknownField[] = [];
	while (!reader.done) {
		const { field, wire, start } = reader.tag();
		switch (field) {
			case 1:
				profile.id = reader.string(budget);
				break;
			case 2:
				profile.name = reader.string(budget);
				break;
			case 3:
				profile.server = reader.string(budget);
				break;
			case 4: {
				const avatar = reader.lengthDelimited();
					if (avatar.length > 0) {
						budget.consumeBinary(avatar.length);
					attachHiddenBytes(profile, AVATAR_BYTES, avatar.slice());
					}
				break;
			}
			case 5:
				profile.avatarUrl = reader.string(budget);
				break;
			case 6:
				profile.active = reader.boolean();
				break;
			case 7:
				profile.createdAt = reader.int64();
				break;
			case 8:
				profile.dfUsername = reader.string(budget);
				break;
			case 9:
				profile.playerRating = reader.int32();
				break;
			case 10:
				profile.plate = reader.string(budget);
				break;
			case 11:
				profile.lastImportDf = reader.int64();
				break;
			case 12:
				profile.lastImportLxns = reader.int64();
				break;
			case 13:
				profile.b35Count = reader.int32();
				break;
			case 14:
				profile.b15Count = reader.int32();
				break;
			case 15:
				profile.b35RecLimit = reader.int32();
				break;
			case 16:
				profile.b15RecLimit = reader.int32();
				break;
			case 17:
				profile.title = reader.string(budget);
				break;
			case 18: {
				const binding = reader.lengthDelimited();
					if (binding.length > 0) {
						budget.consumeBinary(binding.length);
					attachHiddenBytes(
						profile,
						SGWCMAID_BINDING,
						binding.slice(),
					);
					}
				break;
			}
			default:
				reader.skip(wire);
					budget.consumeRepeated("unknownFields");
					budget.consumeObject();
				unknowns.push({
					field,
					wire,
					bytes: reader.sliceFrom(start),
				});
		}
	}
	attachUnknownFields(profile, unknowns);
	return profile;
};

const decodeScore = (
	bytes: Uint8Array,
	budget: DecodeBudget,
): BackupScoreJson => {
	budget.consumeObject();
	const score = createEmptyScore();
	const reader = new ProtoReader(bytes);
	const unknowns: BackupUnknownField[] = [];
	while (!reader.done) {
		const { field, wire, start } = reader.tag();
		switch (field) {
			case 1:
				score.profileId = reader.string(budget);
				break;
			case 2:
				score.chartKey = reader.string(budget);
				break;
			case 3:
				score.achievement = reader.double();
				break;
			case 4:
				score.rank = reader.string(budget);
				break;
			case 5:
				score.dxScore = reader.int32();
				break;
			case 6:
				score.fc = reader.string(budget);
				break;
			case 7:
				score.fs = reader.string(budget);
				break;
			case 8:
				score.achievedAt = reader.int64();
				break;
			case 9:
				score.score = reader.int32();
				break;
			case 10:
				score.clear = reader.string(budget);
				break;
			case 11:
				score.songId = reader.string(budget);
				break;
			default:
				reader.skip(wire);
				budget.consumeRepeated("unknownFields");
				budget.consumeObject();
				unknowns.push({
					field,
					wire,
					bytes: reader.sliceFrom(start),
				});
		}
	}
	attachUnknownFields(score, unknowns);
	return score;
};

const decodePlayRecord = (
	bytes: Uint8Array,
	budget: DecodeBudget,
): BackupPlayRecordJson => {
	budget.consumeObject();
	const record = createEmptyPlayRecord();
	const reader = new ProtoReader(bytes);
	const unknowns: BackupUnknownField[] = [];
	while (!reader.done) {
		const { field, wire, start } = reader.tag();
		if (field === 1) record.id = reader.string(budget);
		else if (field === 2)
			record.result = decodeScore(reader.lengthDelimited(), budget);
		else {
			reader.skip(wire);
			budget.consumeRepeated("unknownFields");
			budget.consumeObject();
			unknowns.push({ field, wire, bytes: reader.sliceFrom(start) });
		}
	}
	attachUnknownFields(record, unknowns);
	return record;
};

const decodeCollection = (
	bytes: Uint8Array,
	budget: DecodeBudget,
): BackupCollectionJson => {
	budget.consumeObject();
	const collection = createEmptyCollection();
	const reader = new ProtoReader(bytes);
	const unknowns: BackupUnknownField[] = [];
	while (!reader.done) {
		const { field, wire, start } = reader.tag();
		switch (field) {
			case 1:
				collection.id = reader.string(budget);
				break;
			case 2:
				collection.name = reader.string(budget);
				break;
			case 3:
				collection.sortIndex = reader.int32();
				break;
			case 4:
				collection.createdAt = reader.int64();
				break;
			case 5:
				collection.updatedAt = reader.int64();
				break;
			default:
				reader.skip(wire);
				budget.consumeRepeated("unknownFields");
				budget.consumeObject();
				unknowns.push({
					field,
					wire,
					bytes: reader.sliceFrom(start),
				});
		}
	}
	attachUnknownFields(collection, unknowns);
	return collection;
};

const decodeCollectionItem = (
	bytes: Uint8Array,
	budget: DecodeBudget,
): BackupCollectionItemJson => {
	budget.consumeObject();
	const item = createEmptyCollectionItem();
	const reader = new ProtoReader(bytes);
	const unknowns: BackupUnknownField[] = [];
	while (!reader.done) {
		const { field, wire, start } = reader.tag();
		switch (field) {
			case 1:
				item.id = reader.string(budget);
				break;
			case 2:
				item.collectionId = reader.string(budget);
				break;
			case 3:
				item.songId = reader.string(budget);
				break;
			case 4:
				item.chartType = reader.string(budget);
				break;
			case 5:
				item.difficulty = reader.string(budget);
				break;
			case 6:
				item.position = reader.int32();
				break;
			case 7:
				item.createdAt = reader.int64();
				break;
			case 8:
				item.updatedAt = reader.int64();
				break;
			default:
				reader.skip(wire);
				budget.consumeRepeated("unknownFields");
				budget.consumeObject();
				unknowns.push({
					field,
					wire,
					bytes: reader.sliceFrom(start),
				});
		}
	}
	attachUnknownFields(item, unknowns);
	return item;
};

const decodeSetting = (
	bytes: Uint8Array,
	budget: DecodeBudget,
): BackupSettingJson => {
	budget.consumeObject();
	const setting = createEmptySetting();
	const reader = new ProtoReader(bytes);
	const unknowns: BackupUnknownField[] = [];
	while (!reader.done) {
		const { field, wire, start } = reader.tag();
		switch (field) {
			case 1:
				setting.key = reader.string(budget);
				break;
			case 2:
				setting.kind = reader.string(budget);
				break;
			case 3:
				setting.stringValue = reader.string(budget);
				break;
			case 4:
				setting.integerValue = reader.int64();
				break;
			case 5:
				setting.doubleValue = reader.double();
				break;
			case 6:
				setting.boolValue = reader.boolean();
				break;
			case 7:
				budget.consumeRepeated("setting.stringValues");
				setting.stringValues.push(reader.string(budget));
				break;
			case 8: {
				const value = reader.lengthDelimited();
				if (value.length > 0) {
					budget.consumeBinary(value.length);
					attachHiddenBytes(setting, SETTING_BYTES, value.slice());
				}
				break;
			}
			default:
				reader.skip(wire);
				budget.consumeRepeated("unknownFields");
				budget.consumeObject();
				unknowns.push({
					field,
					wire,
					bytes: reader.sliceFrom(start),
				});
		}
	}
	attachUnknownFields(setting, unknowns);
	return setting;
};

/** Decodes an uncompressed `Snapshot` protobuf message. */
export const decodeSnapshot = (bytes: Uint8Array): BackupSnapshotJson => {
	const budget = new DecodeBudget();
	budget.consumeObject();
	const snapshot = emptySnapshot();
	const reader = new ProtoReader(bytes);
	const unknowns: BackupUnknownField[] = [];
	while (!reader.done) {
		const { field, wire, start } = reader.tag();
		switch (field) {
			case 1:
				snapshot.magic = reader.string(budget);
				break;
			case 2:
				snapshot.formatVersion = reader.uint32();
				break;
			case 3:
				snapshot.game = reader.string(budget);
				break;
			case 4:
				snapshot.createdAt = reader.int64();
				break;
			case 5:
				snapshot.clientVersion = reader.string(budget);
				break;
			case 6:
				budget.consumeRepeated("profiles", MAX_DECODED_BACKUP_PROFILES);
				snapshot.profiles.push(
					decodeProfile(reader.lengthDelimited(), budget),
				);
				break;
			case 7:
				budget.consumeRepeated("scores");
				snapshot.scores.push(decodeScore(reader.lengthDelimited(), budget));
				break;
			case 8:
				budget.consumeRepeated("playRecords");
				snapshot.playRecords.push(
					decodePlayRecord(reader.lengthDelimited(), budget),
				);
				break;
			case 9:
				budget.consumeRepeated("collections");
				snapshot.collections.push(
					decodeCollection(reader.lengthDelimited(), budget),
				);
				break;
			case 10:
				budget.consumeRepeated("collectionItems");
				snapshot.collectionItems.push(
					decodeCollectionItem(reader.lengthDelimited(), budget),
				);
				break;
			case 11:
				budget.consumeRepeated("favoriteSongIds");
				snapshot.favoriteSongIds.push(reader.string(budget));
				break;
			case 12:
				budget.consumeRepeated("settings", 10_000);
				snapshot.settings.push(decodeSetting(reader.lengthDelimited(), budget));
				break;
			default:
				reader.skip(wire);
				budget.consumeRepeated("unknownFields");
				budget.consumeObject();
				unknowns.push({
					field,
					wire,
					bytes: reader.sliceFrom(start),
				});
		}
	}
	attachUnknownFields(snapshot, unknowns);
	return snapshot;
};

const writeProfile = (writer: ProtoWriter, profile: BackupProfileJson) => {
	const unknown = new UnknownFieldEmitter(
		writer,
		readUnknownFields(profile),
	);
	unknown.before(1);
	if (profile.id) writer.stringField(1, profile.id);
	unknown.before(2);
	if (profile.name) writer.stringField(2, profile.name);
	unknown.before(3);
	if (profile.server) writer.stringField(3, profile.server);
	unknown.before(4);
	const avatar = readHiddenBytes(profile, AVATAR_BYTES);
	if (avatar && avatar.length > 0) writer.bytesField(4, avatar);
	unknown.before(5);
	if (profile.avatarUrl) writer.stringField(5, profile.avatarUrl);
	unknown.before(6);
	if (profile.active) writer.varintField(6, 1);
	unknown.before(7);
	if (profile.createdAt) writer.varintField(7, profile.createdAt);
	unknown.before(8);
	if (profile.dfUsername) writer.stringField(8, profile.dfUsername);
	unknown.before(9);
	if (profile.playerRating) writer.varintField(9, profile.playerRating);
	unknown.before(10);
	if (profile.plate) writer.stringField(10, profile.plate);
	unknown.before(11);
	if (profile.lastImportDf) writer.varintField(11, profile.lastImportDf);
	unknown.before(12);
	if (profile.lastImportLxns)
		writer.varintField(12, profile.lastImportLxns);
	unknown.before(13);
	if (profile.b35Count) writer.varintField(13, profile.b35Count);
	unknown.before(14);
	if (profile.b15Count) writer.varintField(14, profile.b15Count);
	unknown.before(15);
	if (profile.b35RecLimit) writer.varintField(15, profile.b35RecLimit);
	unknown.before(16);
	if (profile.b15RecLimit) writer.varintField(16, profile.b15RecLimit);
	unknown.before(17);
	if (profile.title) writer.stringField(17, profile.title);
	unknown.before(18);
	const binding = readHiddenBytes(profile, SGWCMAID_BINDING);
	if (binding && binding.length > 0) writer.bytesField(18, binding);
	unknown.finish();
};

const writeScore = (writer: ProtoWriter, score: BackupScoreJson) => {
	const unknown = new UnknownFieldEmitter(writer, readUnknownFields(score));
	unknown.before(1);
	if (score.profileId) writer.stringField(1, score.profileId);
	unknown.before(2);
	if (score.chartKey) writer.stringField(2, score.chartKey);
	unknown.before(3);
	if (score.achievement) writer.doubleField(3, score.achievement);
	unknown.before(4);
	if (score.rank) writer.stringField(4, score.rank);
	unknown.before(5);
	if (score.dxScore) writer.varintField(5, score.dxScore);
	unknown.before(6);
	if (score.fc) writer.stringField(6, score.fc);
	unknown.before(7);
	if (score.fs) writer.stringField(7, score.fs);
	unknown.before(8);
	if (score.achievedAt) writer.varintField(8, score.achievedAt);
	unknown.before(9);
	if (score.score) writer.varintField(9, score.score);
	unknown.before(10);
	if (score.clear) writer.stringField(10, score.clear);
	unknown.before(11);
	if (score.songId) writer.stringField(11, score.songId);
	unknown.finish();
};

const writePlayRecord = (writer: ProtoWriter, record: BackupPlayRecordJson) => {
	const unknown = new UnknownFieldEmitter(writer, readUnknownFields(record));
	unknown.before(1);
	if (record.id) writer.stringField(1, record.id);
	unknown.before(2);
	const nested = new ProtoWriter();
	writeScore(nested, record.result);
	writer.bytesField(2, nested.finish());
	unknown.finish();
};

const writeCollection = (
	writer: ProtoWriter,
	collection: BackupCollectionJson,
) => {
	const unknown = new UnknownFieldEmitter(
		writer,
		readUnknownFields(collection),
	);
	unknown.before(1);
	if (collection.id) writer.stringField(1, collection.id);
	unknown.before(2);
	if (collection.name) writer.stringField(2, collection.name);
	unknown.before(3);
	if (collection.sortIndex) writer.varintField(3, collection.sortIndex);
	unknown.before(4);
	if (collection.createdAt) writer.varintField(4, collection.createdAt);
	unknown.before(5);
	if (collection.updatedAt) writer.varintField(5, collection.updatedAt);
	unknown.finish();
};

const writeCollectionItem = (
	writer: ProtoWriter,
	item: BackupCollectionItemJson,
) => {
	const unknown = new UnknownFieldEmitter(writer, readUnknownFields(item));
	unknown.before(1);
	if (item.id) writer.stringField(1, item.id);
	unknown.before(2);
	if (item.collectionId) writer.stringField(2, item.collectionId);
	unknown.before(3);
	if (item.songId) writer.stringField(3, item.songId);
	unknown.before(4);
	if (item.chartType) writer.stringField(4, item.chartType);
	unknown.before(5);
	if (item.difficulty) writer.stringField(5, item.difficulty);
	unknown.before(6);
	if (item.position) writer.varintField(6, item.position);
	unknown.before(7);
	if (item.createdAt) writer.varintField(7, item.createdAt);
	unknown.before(8);
	if (item.updatedAt) writer.varintField(8, item.updatedAt);
	unknown.finish();
};

const writeSetting = (writer: ProtoWriter, setting: BackupSettingJson) => {
	const unknown = new UnknownFieldEmitter(
		writer,
		readUnknownFields(setting),
	);
	unknown.before(1);
	if (setting.key) writer.stringField(1, setting.key);
	unknown.before(2);
	if (setting.kind) writer.stringField(2, setting.kind);
	unknown.before(3);
	if (setting.stringValue) writer.stringField(3, setting.stringValue);
	unknown.before(4);
	if (setting.integerValue) writer.varintField(4, setting.integerValue);
	unknown.before(5);
	if (setting.doubleValue) writer.doubleField(5, setting.doubleValue);
	unknown.before(6);
	if (setting.boolValue) writer.varintField(6, 1);
	unknown.before(7);
	for (const value of setting.stringValues) writer.stringField(7, value);
	unknown.before(8);
	const bytes = readHiddenBytes(setting, SETTING_BYTES);
	if (bytes && bytes.length > 0) writer.bytesField(8, bytes);
	unknown.finish();
};

/** Encodes a snapshot as an uncompressed `Snapshot` protobuf message. */
export const encodeSnapshot = (snapshot: BackupSnapshotJson): Uint8Array => {
	const writer = new ProtoWriter();
	const unknown = new UnknownFieldEmitter(
		writer,
		readUnknownFields(snapshot),
	);
	unknown.before(1);
	if (snapshot.magic) writer.stringField(1, snapshot.magic);
	unknown.before(2);
	if (snapshot.formatVersion) writer.varintField(2, snapshot.formatVersion);
	unknown.before(3);
	if (snapshot.game) writer.stringField(3, snapshot.game);
	unknown.before(4);
	if (snapshot.createdAt) writer.varintField(4, snapshot.createdAt);
	unknown.before(5);
	if (snapshot.clientVersion) writer.stringField(5, snapshot.clientVersion);
	unknown.before(6);
	for (const profile of snapshot.profiles) {
		const nested = new ProtoWriter();
		writeProfile(nested, profile);
		writer.bytesField(6, nested.finish());
	}
	unknown.before(7);
	for (const score of snapshot.scores) {
		const nested = new ProtoWriter();
		writeScore(nested, score);
		writer.bytesField(7, nested.finish());
	}
	unknown.before(8);
	for (const record of snapshot.playRecords) {
		const nested = new ProtoWriter();
		writePlayRecord(nested, record);
		writer.bytesField(8, nested.finish());
	}
	unknown.before(9);
	for (const collection of snapshot.collections) {
		const nested = new ProtoWriter();
		writeCollection(nested, collection);
		writer.bytesField(9, nested.finish());
	}
	unknown.before(10);
	for (const item of snapshot.collectionItems) {
		const nested = new ProtoWriter();
		writeCollectionItem(nested, item);
		writer.bytesField(10, nested.finish());
	}
	unknown.before(11);
	for (const songId of snapshot.favoriteSongIds)
		writer.stringField(11, songId);
	unknown.before(12);
	for (const setting of snapshot.settings) {
		const nested = new ProtoWriter();
		writeSetting(nested, setting);
		writer.bytesField(12, nested.finish());
	}
	unknown.finish();
	return writer.finish();
};

/** Returns the expected magic for a valid snapshot (`RHYTHMETA_BACKUP`). */
export const backupMagic = (): string => textDecoder.decode(MAGIC);

const pipeBytes = async (
	input: Uint8Array,
	transform: CompressionStream | DecompressionStream,
	maxOutputBytes?: number,
): Promise<Uint8Array> => {
	// Uint8Array<ArrayBufferLike> is not assignable to BlobPart under the shared
	// TypeScript libs, but every caller owns a plain ArrayBuffer-backed view.
	const source = new Blob([input as unknown as BlobPart])
		.stream()
		.pipeThrough(transform);
	const reader = source.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		let chunk: ReadableStreamReadResult<Uint8Array>;
		try {
			chunk = await reader.read();
		} catch {
			throw new BackupCodecError(
				"invalid_backup",
				"Compressed backup could not be decoded.",
			);
		}
		const { done, value } = chunk;
		if (done) break;
		if (!value || value.byteLength === 0) continue;
		total += value.byteLength;
		if (maxOutputBytes !== undefined && total > maxOutputBytes) {
			await reader.cancel();
			throw new BackupCodecError(
				"backup_too_large",
				"Uncompressed backup is too large.",
			);
		}
		chunks.push(value);
	}
	const output = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		output.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return output;
};

export const gzipBytes = (input: Uint8Array): Promise<Uint8Array> =>
	pipeBytes(input, new CompressionStream("gzip"));

export const gunzipBytes = (
	input: Uint8Array,
	maxOutputBytes?: number,
): Promise<Uint8Array> =>
	pipeBytes(input, new DecompressionStream("gzip"), maxOutputBytes);
