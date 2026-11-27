import "reflect-metadata";
import { Hono, type Context } from "hono";
import { cors } from "hono/cors";
import { bodyLimit } from "hono/body-limit";
import type { InjectionToken } from "tsyringe";
import type { AppEnv } from "./types/hono.js";
import { Database, type Game } from "./db/database.js";
import { parseEnv, type Env } from "./env.js";
import { TOKENS } from "./di/tokens.js";
import { JwtService } from "./services/jwt.service.js";
import { AuthService } from "./services/auth.service.js";
import { MfaService } from "./services/mfa.service.js";
import { RateLimitService } from "./services/rate-limit.service.js";
import { CommunityAliasService } from "./services/community-alias.service.js";
import { AdminUserService } from "./services/admin-user.service.js";
import { StorageService } from "./services/storage.service.js";
import { BackupService } from "./services/backup.service.js";
import { OAuthAppService } from "./services/oauth-app.service.js";
import { OAuthTokenService } from "./services/oauth-token.service.js";
import { OAuthAuthorizationService } from "./services/oauth-authorization.service.js";
import { OAuthDeviceService } from "./services/oauth-device.service.js";
import { healthRoute } from "./routes/health.route.js";
import { authV1Route } from "./routes/v1/auth.route.js";
import { communityV1Route } from "./routes/v1/community.route.js";
import { adminV1Route, accountAdminRoute } from "./routes/v1/admin.route.js";
import { backupRoute } from "./routes/v1/backups.route.js";
import { oauthAccountV1Route } from "./routes/v1/oauth.route.js";
import { oauthRuntimeRoute } from "./routes/oauth.route.js";
import { isAppError } from "./lib/errors.js";

/**
 * Resolves services on first use. Building all ten eagerly cost every request
 * — including `/health`, 404s and CORS preflights — a full env parse and nine
 * object constructions that it never read.
 */
export function services(bindings: AppEnv["Bindings"], game: Game = "maimaid") {
  const instances = new Map<InjectionToken<unknown>, unknown>();
  let env: Env | undefined;
  const get = <T>(key: InjectionToken<T>): T => {
    if (instances.has(key)) return instances.get(key) as T;
    const value = create(key);
    instances.set(key, value);
    return value as T;
  };
  const create = (key: InjectionToken<unknown>): unknown => {
    if (key === TOKENS.Env) return (env ??= parseEnv(bindings));
    if (key === TOKENS.Database) return new Database(bindings.DB);
    if (key === JwtService) return new JwtService(get(TOKENS.Env));
    if (key === AuthService)
      return new AuthService(
        get(TOKENS.Database),
        get(JwtService),
        get(TOKENS.Env),
      );
    if (key === MfaService)
      return new MfaService(get(TOKENS.Database), get(TOKENS.Env), get(AuthService));
    if (key === RateLimitService) return new RateLimitService(get(TOKENS.Database));
    if (key === CommunityAliasService)
      return new CommunityAliasService(get(TOKENS.Database), get(TOKENS.Env), game);
    if (key === AdminUserService)
      return new AdminUserService(get(TOKENS.Database), get(AuthService));
    if (key === StorageService)
      return new StorageService(get(TOKENS.Env), bindings.BACKUP_BUCKET);
    if (key === BackupService)
      return new BackupService(get(TOKENS.Database), get(StorageService));
    if (key === OAuthAppService)
      return new OAuthAppService(get(TOKENS.Database));
    if (key === OAuthTokenService)
      return new OAuthTokenService(get(TOKENS.Database), get(TOKENS.Env));
    if (key === OAuthAuthorizationService)
      return new OAuthAuthorizationService(
        get(TOKENS.Database),
        get(TOKENS.Env),
        get(StorageService),
        get(OAuthAppService),
        get(OAuthTokenService),
      );
    if (key === OAuthDeviceService)
      return new OAuthDeviceService(
        get(TOKENS.Database),
        get(TOKENS.Env),
        get(OAuthTokenService),
        get(OAuthAppService),
        get(OAuthAuthorizationService),
      );
    throw new Error("Unknown service");
  };
  return get;
}
export const createApp = () => {
  const app = new Hono<AppEnv>();
  const bodyLimitError = (c: Context<AppEnv>) =>
    c.json(
      { code: "payload_too_large", message: "Request is too large." },
      413,
    );
  const defaultBodyLimit = bodyLimit({
    maxSize: 64 * 1024,
    onError: bodyLimitError,
  });
  // OAuth backup uploads stream merged snapshots, so they get their own limit;
  // every other route keeps the strict 64 KiB cap.
  const backupBodyLimit = bodyLimit({
    maxSize: 32 * 1024 * 1024,
    onError: bodyLimitError,
  });
  app.use("*", (c, next) =>
    c.req.path.startsWith("/oauth/v1/backup/")
      ? backupBodyLimit(c, next)
      : defaultBodyLimit(c, next),
  );
  app.use("*", async (c, next) => {
    c.header("Cache-Control", "no-store");
    c.header("Referrer-Policy", "no-referrer");
    const game: Game = c.req.path.startsWith("/chunithmd/")
      ? "chunithmd"
      : "maimaid";
    c.set("resolve", services(c.env, game));
    await next();
  });
  app.use(
    "*",
    cors({
      origin: async (origin, c) => {
        const context = c as Context<AppEnv>;
        try {
          const env = context.var.resolve<Env>(TOKENS.Env);
          if (
            env.CORS_ALLOWED_ORIGINS.split(",")
              .map((value) => value.trim())
              .includes(origin)
          )
            return origin;
        } catch {
          return null;
        }
        if (!context.req.path.startsWith("/oauth/")) return null;
        // Third-party browser apps call /oauth/* from their own approved origin.
        try {
          const approved = await context.var
            .resolve(OAuthAppService)
            .isApprovedRedirectOrigin(origin);
          return approved ? origin : null;
        } catch {
          return null;
        }
      },
      allowHeaders: [
        "Content-Type",
        "Authorization",
        "X-Maimaid-Client",
        "X-Rhythmeta-Client",
      ],
      allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      exposeHeaders: ["WWW-Authenticate"],
    }),
  );
  app.route("/health", healthRoute);
  app.route("/auth/v1", authV1Route);
  app.route("/auth/v1", accountAdminRoute);
  app.route("/auth/v1", oauthAccountV1Route);
  app.route("/oauth/v1", oauthRuntimeRoute);
  for (const game of ["maimaid", "chunithmd"] as const) {
    app.route(`/${game}/v1/community`, communityV1Route);
    app.route(`/${game}/v1`, adminV1Route);
    app.route(`/${game}/v1/backups`, backupRoute(game));
  }
  app.all("/v1/*", (c) =>
    c.json(
      {
        code: "service_retired",
        message:
          "This API has retired. Update the app to use your Rhythmeta account and cloud backups.",
      },
      410,
    ),
  );
  app.get("/", (c) => c.json({ name: "rhythmeta-backend", status: "ok" }));
  app.notFound((c) =>
    c.json({ code: "not_found", message: "Route not found." }, 404),
  );
  app.onError((error, c) => {
    if (isAppError(error))
      return c.json(
        {
          code: error.code,
          message: error.message,
          details: error.details ?? null,
        },
        error.status as 400,
      );
    if (error.message.includes("UNIQUE constraint failed"))
      return c.json(
        { code: "conflict", message: "This item already exists." },
        409,
      );
    // Never log request URLs, bodies, credentials, or database parameter values.
    console.error("request_failed", {
      method: c.req.method,
      errorType: error.name,
    });
    return c.json({ code: "internal_error", message: "Internal error." }, 500);
  });
  return app;
};
export const registerOpenApiRoutes = (
  app: ReturnType<typeof createApp>,
  document: unknown,
) => {
  app.get("/openapi.json", (c) => c.json(document as object));
  // The Scalar renderer is ~107 KB of bundle that only /docs ever reads, so it
  // loads from a CDN here instead of being inlined into the Worker.
  app.get("/docs", (c) =>
    c.html(
      `<!doctype html><html><head><meta charset="utf-8"><title>Rhythmeta API</title></head><body><script id="api-reference" data-url="/openapi.json"></script><script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script></body></html>`,
    ),
  );
};
