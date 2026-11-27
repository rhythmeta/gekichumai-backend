import { AppError } from "./errors.js";

/**
 * Canonical OAuth scope catalogue. The order is the contract order used by every
 * API response, so clients can compare scope arrays without sorting them.
 */
export const OAUTH_SCOPES = [
	"openid",
	"profile",
	"backup.read.maimaid",
	"backup.read.chunithmd",
	"backup.write.maimaid",
	"backup.write.chunithmd",
] as const;

export type OAuthScope = (typeof OAUTH_SCOPES)[number];
export type OAuthScopeGroup = "identity" | "api";

export const OAUTH_SCOPE_GROUP: Readonly<Record<OAuthScope, OAuthScopeGroup>> = {
	openid: "identity",
	// "Read user info" is part of the API authorization group.
	profile: "api",
	"backup.read.maimaid": "api",
	"backup.read.chunithmd": "api",
	"backup.write.maimaid": "api",
	"backup.write.chunithmd": "api",
};

/** A write scope always implies the matching read scope. */
export const OAUTH_SCOPE_DEPENDENCIES: Readonly<
	Record<OAuthScope, readonly OAuthScope[]>
> = {
	openid: [],
	profile: [],
	"backup.read.maimaid": [],
	"backup.read.chunithmd": [],
	"backup.write.maimaid": ["backup.read.maimaid"],
	"backup.write.chunithmd": ["backup.read.chunithmd"],
};

export const OAUTH_GAMES = ["maimaid", "chunithmd"] as const;
export type OAuthGame = (typeof OAUTH_GAMES)[number];

export const isOAuthGame = (value: string): value is OAuthGame =>
	value === "maimaid" || value === "chunithmd";

export const backupReadScope = (game: OAuthGame): OAuthScope =>
	`backup.read.${game}` as const;

export const backupWriteScope = (game: OAuthGame): OAuthScope =>
	`backup.write.${game}` as const;

export const isOAuthScope = (value: string): value is OAuthScope =>
	(OAUTH_SCOPES as readonly string[]).includes(value);

/** Splits a raw `scope` parameter on spaces (and historically commas). */
export const parseScopeString = (value: string): string[] =>
	value
		.split(/[\s,]+/u)
		.map((scope) => scope.trim())
		.filter((scope) => scope.length > 0);

/**
 * Deduplicates scopes, adds implied read scopes for write scopes, and sorts by
 * the canonical catalogue order. Unknown scopes are a contract violation and are
 * rejected with `invalid_scope`.
 */
export const normalizeScopes = (
	input: readonly string[],
): OAuthScope[] => {
	const selected = new Set<OAuthScope>();
	for (const raw of input) {
		const scope = raw.trim();
		if (!scope) continue;
		if (!isOAuthScope(scope))
			throw new AppError(400, "invalid_scope", `Unknown scope: ${scope}`);
		selected.add(scope);
		for (const dependency of OAUTH_SCOPE_DEPENDENCIES[scope])
			selected.add(dependency);
	}
	return OAUTH_SCOPES.filter((scope) => selected.has(scope));
};

/** Non-throwing variant used while reading persisted JSON columns. */
export const normalizeStoredScopes = (input: readonly string[]): OAuthScope[] => {
	try {
		return normalizeScopes(input);
	} catch {
		return [];
	}
};

export const scopeString = (scopes: readonly string[]): string =>
	normalizeScopes(scopes).join(" ");

export const hasScope = (
	scopes: readonly string[],
	scope: OAuthScope,
): boolean => scopes.includes(scope);

export const hasScopePrefix = (
	scopes: readonly string[],
	prefix: "backup.read." | "backup.write.",
	game: OAuthGame,
): boolean => scopes.includes(`${prefix}${game}`);

/**
 * Validates a requested scope list against the scopes an application was
 * approved for. Both sides are normalized and writes imply reads.
 */
export const authorizeScopes = (
	requested: readonly string[],
	allowed: readonly string[],
): OAuthScope[] => {
	const normalizedRequested = normalizeScopes(requested);
	if (normalizedRequested.length === 0)
		throw new AppError(
			400,
			"invalid_scope",
			"At least one scope must be requested.",
		);
	const normalizedAllowed = new Set(normalizeScopes(allowed));
	for (const scope of normalizedRequested)
		if (!normalizedAllowed.has(scope))
			throw new AppError(
				400,
				"invalid_scope",
				`The scope "${scope}" is not approved for this application.`,
			);
	return normalizedRequested;
};
