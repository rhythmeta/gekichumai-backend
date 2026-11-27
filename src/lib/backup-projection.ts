/**
 * Public (API) projection of a stored snapshot.
 *
 * Privacy contract: the OAuth API never exposes backup settings or third-party
 * service links/credentials. Only the whitelisted profile fields below leave the
 * backend, and `settings` is always an empty array. The internal codec model
 * keeps the full data so merged writes can preserve it byte-for-byte.
 */
import type {
	BackupCollectionItemJson,
	BackupCollectionJson,
	BackupPlayRecordJson,
	BackupProfileJson,
	BackupScoreJson,
	BackupSnapshotJson,
} from "./backup-codec.js";

/** The only profile fields that may ever appear in an API response. */
export type BackupProfileProjection = {
	id: string;
	name: string;
	server: string;
	active: boolean;
	createdAt: number;
	playerRating: number;
	plate: string;
	b35Count: number;
	b15Count: number;
	b35RecLimit: number;
	b15RecLimit: number;
	title: string;
};

export type BackupSnapshotProjection = {
	magic: string;
	formatVersion: number;
	game: string;
	createdAt: number;
	clientVersion: string;
	profiles: BackupProfileProjection[];
	scores: BackupScoreJson[];
	playRecords: BackupPlayRecordJson[];
	collections: BackupCollectionJson[];
	collectionItems: BackupCollectionItemJson[];
	favoriteSongIds: string[];
	/** Always empty: settings never leave the backend through the OAuth API. */
	settings: never[];
};

export const projectProfile = (
	profile: BackupProfileJson,
): BackupProfileProjection => ({
	id: profile.id,
	name: profile.name,
	server: profile.server,
	active: profile.active,
	createdAt: profile.createdAt,
	playerRating: profile.playerRating,
	plate: profile.plate,
	b35Count: profile.b35Count,
	b15Count: profile.b15Count,
	b35RecLimit: profile.b35RecLimit,
	b15RecLimit: profile.b15RecLimit,
	title: profile.title,
});

/**
 * Filters by the authorization's profile allow-list (when present), drops every
 * non-public field, and always empties `settings`.
 */
export const projectSnapshot = (
	snapshot: BackupSnapshotJson,
	allowedProfileIds: Set<string> | null,
): BackupSnapshotProjection => {
	const restricted = allowedProfileIds !== null;
	const profiles = restricted
		? snapshot.profiles.filter((profile) =>
				allowedProfileIds.has(profile.id),
			)
		: snapshot.profiles;
	const scores = restricted
		? snapshot.scores.filter((score) =>
				allowedProfileIds.has(score.profileId),
			)
		: snapshot.scores;
	const playRecords = restricted
		? snapshot.playRecords.filter((record) =>
				allowedProfileIds.has(record.result.profileId),
			)
		: snapshot.playRecords;
	return {
		magic: snapshot.magic,
		formatVersion: snapshot.formatVersion,
		game: snapshot.game,
		createdAt: snapshot.createdAt,
		clientVersion: snapshot.clientVersion,
		profiles: profiles.map(projectProfile),
		scores: [...scores],
		playRecords: [...playRecords],
		collections: restricted ? [] : [...snapshot.collections],
		collectionItems: restricted ? [] : [...snapshot.collectionItems],
		favoriteSongIds: restricted ? [] : [...snapshot.favoriteSongIds],
		settings: [],
	};
};
