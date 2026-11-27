仪表盘与第一方应用的账号认证与会话管理。

**密码协议。** 密码采用 OPAQUE：客户端通过 `register:start` / `register:finish` 注册，通过 `login:start` / `login:finish` 在不发送密码的情况下完成验证。历史 bcrypt 账号仍可使用 `POST /auth/v1/login`（`{ email, password }`）；若已开启 MFA，响应会返回 `mfaRequired` 与 `challengeToken` 而不是令牌，需要继续调用 MFA 挑战接口完成登录。

**会话。** `POST /auth/v1/refresh` 轮换 refresh token 并返回新的 access token；refresh token 一次性使用，重复使用会被拒绝。`POST /auth/v1/logout` 撤销 refresh token。access token 是短期 JWT（默认 15 分钟），当账号 `authVersion` 变化（重置密码、修改 MFA、管理员禁用账号）后立即失效。

**邮箱验证与密码重置。** `GET /auth/v1/verify-email?token=...` 完成邮箱验证并跳回仪表盘；`POST /auth/v1/verification:resend` 重新发送验证邮件。`POST /auth/v1/forgot-password` 发送重置链接，重置流程通过 OPAQUE 的 `reset-password:start` / `reset-password:finish` 完成（同时保留旧的 `POST /auth/v1/password-reset`）。

**资料。** `GET /auth/v1/me` 返回当前登录身份；`PATCH /auth/v1/me` 修改公开用户名，并保留或重新分配 `#xxxx` 后缀。

**第一方应用交接。** 已登录的仪表盘会话可调用 `POST /auth/v1/session:create` 为 `maimaid` 或 `chunithmd` 生成一次性授权码（需精确回调地址与 S256 PKCE challenge），应用再用 `POST /auth/v1/session:exchange` 换取自己的令牌对。

**限流。** 登录按 IP 限制（10 次/分钟），注册按 IP 限制（5 次/10 分钟），密码重置/重发邮件按邮箱与 IP 限制；触发限流返回 `429`。
