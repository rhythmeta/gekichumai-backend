import { Hono, type Context } from "hono";
import { z } from "zod";
import type { AppEnv } from "../../types/hono.js";
import { authRequired, adminRequired } from "../../middleware/auth.js";
import { ok } from "../../http/response.js";
import {
	standardValidator,
	validationHook,
} from "../../http/validation.js";
import { RateLimitService } from "../../services/rate-limit.service.js";
import { OAuthAppService } from "../../services/oauth-app.service.js";
import { OAuthAuthorizationService } from "../../services/oauth-authorization.service.js";
import { OAuthReviewNotifierService } from "../../services/oauth-review-notifier.service.js";
import { isSafeRedirectUri } from "../../lib/oauth-redirect-uri.js";

const ICON_DATA_URL_PATTERN =
	/^data:image\/(?:png|jpeg|webp|gif|svg\+xml);base64,[A-Za-z0-9+/=\r\n]+$/u;

/**
 * Redirect URIs are rendered by the dashboard via `location.assign`, so
 * executable schemes (`javascript:`, `data:`, ...) are rejected here.
 */
export const isAbsoluteRedirectUri = (value: string): boolean =>
	isSafeRedirectUri(value);

const isHttpUrl = (value: string): boolean => {
	try {
		const url = new URL(value);
		return (
			(url.protocol === "http:" || url.protocol === "https:") &&
			url.host.length > 0
		);
	} catch {
		return false;
	}
};

const redirectUriSchema = z
	.string()
	.trim()
	.min(1)
	.max(512)
	.refine(isAbsoluteRedirectUri, {
		message:
			"Redirect URIs must be absolute URIs without fragments or credentials.",
	});

const websiteUrlSchema = z
	.string()
	.trim()
	.max(300)
	.refine(isHttpUrl, { message: "Website URL must be an absolute http(s) URL." });

const iconDataUrlSchema = z
	.string()
	.max(262144)
	.refine((value) => ICON_DATA_URL_PATTERN.test(value), {
		message: "Icon must be a base64 image data URL (png, jpeg, webp, gif, svg).",
	});

const dedupeStrings = (values: string[]): string[] => [...new Set(values)];

export const appInputSchema = z.object({
	name: z.string().trim().min(1).max(60),
	description: z.string().max(600).default(""),
	websiteUrl: websiteUrlSchema.nullable().optional(),
	iconDataUrl: iconDataUrlSchema.nullable().optional(),
	// An empty list means "device authorization only" (no callback).
	redirectUris: z
		.array(redirectUriSchema)
		.transform(dedupeStrings)
		.refine((values) => values.length <= 5, {
			message: "At most 5 redirect URIs are allowed.",
		}),
	scopes: z.array(z.string().min(1).max(64)).min(1).max(16),
});

const appIdParamSchema = z.object({ appId: z.uuid() });

const authorizationIdParamSchema = z.object({
	authorizationId: z.uuid(),
});

export const reviewHistoryQuerySchema = z.object({
	status: z.enum(["all", "approved", "rejected"]).default("all"),
	limit: z.coerce.number().int().min(1).max(100).default(20),
	offset: z.coerce.number().int().min(0).default(0),
});

export const reviewSchema = z.object({
	decision: z.enum(["approve", "reject"]),
	note: z.string().max(1000).optional(),
});

const profileRestrictionsSchema = z.record(
	z.string().max(64),
	z.array(z.string()),
);

export const updateRestrictionsSchema = z.object({
	profileRestrictions: profileRestrictionsSchema,
});

export const latestBackupProfilesQuerySchema = z.object({
	game: z.enum(["maimaid", "chunithmd"]),
});

/**
 * Schedules background work through `waitUntil` when an execution context is
 * available (Workers). In tests or other contexts it degrades to a detached
 * promise and never affects the API response.
 */
const scheduleBackground = <E extends AppEnv>(
	c: Context<E>,
	task: Promise<unknown>,
): void => {
	const handled = task.catch((error: unknown) => {
		console.warn("oauth_background_task_failed", {
			errorType: error instanceof Error ? error.name : "unknown",
		});
	});
	try {
		c.executionCtx.waitUntil(handled);
	} catch {
		void handled;
	}
};

const toAppInput = (body: z.infer<typeof appInputSchema>) => ({
	name: body.name,
	description: body.description,
	websiteUrl: body.websiteUrl ?? null,
	iconDataUrl: body.iconDataUrl ?? null,
	redirectUris: body.redirectUris,
	scopes: body.scopes,
});

export const oauthAccountV1Route = new Hono<AppEnv>();

oauthAccountV1Route.get("/oauth/apps", authRequired, async (c) =>
	ok(
		c,
		await c.var
			.resolve(OAuthAppService)
			.listOwned(c.get("auth")!.userId),
	),
);

oauthAccountV1Route.post(
	"/oauth/apps",
	authRequired,
	standardValidator("json", appInputSchema, validationHook),
	async (c) => {
		const userId = c.get("auth")!.userId;
		await c.var.resolve(RateLimitService).consume({
			bucket: "oauth.app.create",
			key: userId,
			limit: 5,
			windowSeconds: 3600,
		});
		const notifier = c.var.resolve(OAuthReviewNotifierService);
		const app = await c.var
			.resolve(OAuthAppService)
			.create(userId, toAppInput(c.req.valid("json")));
		scheduleBackground(c, notifier.notifyPendingApp(app.id));
		return ok(c, { app }, 201);
	},
);

oauthAccountV1Route.patch(
	"/oauth/apps/:appId",
	authRequired,
	standardValidator("param", appIdParamSchema, validationHook),
	standardValidator("json", appInputSchema, validationHook),
	async (c) => {
		const notifier = c.var.resolve(OAuthReviewNotifierService);
		const { app, submittedForReview } = await c.var
			.resolve(OAuthAppService)
			.update(
				c.get("auth")!.userId,
				c.req.valid("param").appId,
				toAppInput(c.req.valid("json")),
			);
		if (submittedForReview)
			scheduleBackground(c, notifier.notifyPendingApp(app.id));
		return ok(c, { app });
	},
);

oauthAccountV1Route.delete(
	"/oauth/apps/:appId",
	authRequired,
	standardValidator("param", appIdParamSchema, validationHook),
	async (c) =>
		ok(
			c,
			await c.var
				.resolve(OAuthAppService)
				.remove(c.get("auth")!.userId, c.req.valid("param").appId),
		),
);

oauthAccountV1Route.get(
	"/oauth/reviews/pending",
	adminRequired,
	async (c) => ok(c, await c.var.resolve(OAuthAppService).listPending()),
);

oauthAccountV1Route.get(
	"/oauth/reviews/history",
	adminRequired,
	standardValidator("query", reviewHistoryQuerySchema, validationHook),
	async (c) =>
		ok(
			c,
			await c.var
				.resolve(OAuthAppService)
				.listHistory(c.req.valid("query")),
		),
);

oauthAccountV1Route.post(
	"/oauth/reviews/:appId",
	adminRequired,
	standardValidator("param", appIdParamSchema, validationHook),
	standardValidator("json", reviewSchema, validationHook),
	async (c) => {
		const body = c.req.valid("json");
		const app = await c.var
			.resolve(OAuthAppService)
			.review(
				c.get("auth")!.userId,
				c.req.valid("param").appId,
				body.decision,
				body.note ?? null,
			);
		return ok(c, { app });
	},
);

oauthAccountV1Route.get("/oauth/authorizations", authRequired, async (c) =>
	ok(
		c,
		await c.var
			.resolve(OAuthAuthorizationService)
			.listAuthorizations(c.get("auth")!.userId),
	),
);

oauthAccountV1Route.patch(
	"/oauth/authorizations/:authorizationId",
	authRequired,
	standardValidator("param", authorizationIdParamSchema, validationHook),
	standardValidator("json", updateRestrictionsSchema, validationHook),
	async (c) => {
		const body = c.req.valid("json");
		const result = await c.var
			.resolve(OAuthAuthorizationService)
			.updateProfileRestrictions(
				c.get("auth")!.userId,
				c.req.valid("param").authorizationId,
				body.profileRestrictions,
			);
		return ok(c, result);
	},
);

oauthAccountV1Route.delete(
	"/oauth/authorizations/:authorizationId",
	authRequired,
	standardValidator("param", authorizationIdParamSchema, validationHook),
	async (c) =>
		ok(
			c,
			await c.var
				.resolve(OAuthAuthorizationService)
				.revoke(
					c.get("auth")!.userId,
					c.req.valid("param").authorizationId,
				),
		),
);

oauthAccountV1Route.get(
	"/oauth/latest-backup-profiles",
	authRequired,
	standardValidator(
		"query",
		latestBackupProfilesQuerySchema,
		validationHook,
	),
	async (c) =>
		ok(
			c,
			await c.var
				.resolve(OAuthAuthorizationService)
				.latestBackupProfiles(
					c.get("auth")!.userId,
					c.req.valid("query").game,
				),
		),
);
