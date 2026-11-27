import { AppError } from "./errors.js";
import { OAUTH_GAMES, isOAuthGame, type OAuthGame } from "./oauth-scopes.js";

/**
 * Per-game profile allow-lists. An empty (or missing) array means "all profiles
 * of that game"; a non-empty array restricts reads and writes to those ids.
 */
export type ProfileRestrictions = Partial<Record<OAuthGame, string[]>>;

export const MAX_RESTRICTED_PROFILES = 200;
export const MAX_PROFILE_ID_LENGTH = 64;

export const emptyProfileRestrictions = (): ProfileRestrictions => ({});

/** Reads the persisted JSON column; malformed values degrade to "unrestricted". */
export const parseProfileRestrictions = (
	raw: string | null | undefined,
): ProfileRestrictions => {
	if (!raw) return {};
	try {
		const parsed: unknown = JSON.parse(raw);
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
			return {};
		const result: ProfileRestrictions = {};
		for (const game of OAUTH_GAMES) {
			const value = (parsed as Record<string, unknown>)[game];
			if (!Array.isArray(value)) continue;
			const ids: string[] = [];
			for (const item of value)
				if (typeof item === "string" && item.length > 0 && !ids.includes(item))
					ids.push(item);
			if (ids.length > 0) result[game] = ids;
		}
		return result;
	} catch {
		return {};
	}
};

export const serializeProfileRestrictions = (
	value: ProfileRestrictions,
): string => JSON.stringify(parseRuntimeRestrictions(value));

const parseRuntimeRestrictions = (
	value: ProfileRestrictions,
): ProfileRestrictions => {
	const result: ProfileRestrictions = {};
	for (const game of OAUTH_GAMES) {
		const ids = value[game];
		if (!ids || ids.length === 0) continue;
		result[game] = [...new Set(ids)];
	}
	return result;
};

/** True when the game is explicitly limited to a set of profile ids. */
export const hasProfileRestriction = (
	value: ProfileRestrictions,
	game: OAuthGame,
): boolean => {
	const ids = value[game];
	return Array.isArray(ids) && ids.length > 0;
};

/** `null` means every profile of the game is allowed. */
export const allowedProfileIds = (
	value: ProfileRestrictions,
	game: OAuthGame,
): Set<string> | null => {
	const ids = value[game];
	return Array.isArray(ids) && ids.length > 0 ? new Set(ids) : null;
};

export const isProfileAllowed = (
	value: ProfileRestrictions,
	game: OAuthGame,
	profileId: string,
): boolean => {
	const allowed = allowedProfileIds(value, game);
	return allowed === null || allowed.has(profileId);
};

/**
 * Validates untrusted request input. Unknown game keys, non-string entries and
 * oversized lists are rejected with `invalid_profile_restriction`.
 */
export const normalizeProfileRestrictionsInput = (
	input: unknown,
): ProfileRestrictions => {
	if (input === undefined || input === null) return {};
	if (typeof input !== "object" || Array.isArray(input))
		throw invalid("profileRestrictions must be an object.");
	const result: ProfileRestrictions = {};
	for (const [key, value] of Object.entries(input)) {
		if (!isOAuthGame(key))
			throw invalid(`Unknown game in profileRestrictions: ${key}`);
		if (!Array.isArray(value))
			throw invalid(`profileRestrictions.${key} must be an array.`);
		if (value.length > MAX_RESTRICTED_PROFILES)
			throw invalid(
				`profileRestrictions.${key} must contain at most ${MAX_RESTRICTED_PROFILES} profiles.`,
			);
		const ids: string[] = [];
		for (const item of value) {
			if (typeof item !== "string")
				throw invalid(`profileRestrictions.${key} must contain strings.`);
			if (item.length === 0 || item.length > MAX_PROFILE_ID_LENGTH)
				throw invalid(
					`Profile ids must be 1-${MAX_PROFILE_ID_LENGTH} characters.`,
				);
			if (!ids.includes(item)) ids.push(item);
		}
		result[key] = ids;
	}
	return result;
};

const invalid = (message: string) =>
	new AppError(400, "invalid_profile_restriction", message);
