import type { InjectionToken } from "tsyringe";
import type { OAuthAccessContext } from "../services/oauth-token.service.js";
export type AuthContext = { userId: string; email: string; isAdmin: boolean };
export type AppEnv = {
  Bindings: { DB: D1Database; BACKUP_BUCKET: R2Bucket; [key: string]: unknown };
  Variables: {
    auth: AuthContext | undefined;
    oauth: OAuthAccessContext | undefined;
    resolve: <T>(token: InjectionToken<T>) => T;
  };
};
