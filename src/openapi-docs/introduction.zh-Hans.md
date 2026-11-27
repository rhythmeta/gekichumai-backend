`rhythmeta-backend` 为 maimaid 与 chunithmd 共用同一套 Rhythmeta 账号体系，提供账号认证、社区别名、云备份以及 OAuth 2.0 / OpenID Connect 开发者平台。运行在 Cloudflare Workers 上，使用 D1 与公开的 R2 备份存储桶。

- **Base URL**：`https://api.rhythmeta.org`
- **账号认证**：请求头 `Authorization: Bearer <token>`，账号令牌可通过 `/auth/v1/login`（或 MFA/通行密钥挑战）获取。
- **OAuth 认证**：第三方应用使用 `/oauth/v1/token` 签发的 OAuth access token，完整流程见 `oauth` 章节。
- **游戏维度**：备份与社区接口按游戏划分，路径前缀为 `/maimaid/...` 与 `/chunithmd/...`。
- **错误体**：账号接口返回 `{ "code", "message", "details" }`；OAuth 运行时接口返回 `{ "error", "error_description" }`。
- **限流**：触发限流返回 `429`，各章节标注了具体额度。
- **本文档**：由 Hono 路由表、TypeScript handler 返回类型与各路由使用的 Zod 校验器自动生成。原始文档位于 `/openapi.json`，可视化页面位于 `/docs`。
