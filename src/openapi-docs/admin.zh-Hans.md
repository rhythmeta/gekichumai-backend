仅管理员可用的账号管理接口。本章节所有接口都需要管理员 access token，普通账号调用返回 `403`。

- `GET /auth/v1/admin/context` —— 校验调用者是管理员并返回 `{ userId, email, isAdmin }`，可用于前端入口控制。
- `GET /auth/v1/admin/users` —— 分页账号列表（`limit` 1-200，默认 30；`offset`），包含 handle、邮箱、状态、MFA 摘要与时间戳。
- `POST /auth/v1/admin/users:start` / `users:finish` —— 通过 OPAQUE 创建账号；完成步骤返回新用户并返回 `201`。
- `DELETE /auth/v1/admin/users/{userId}` —— 禁用账号、提升其 `authVersion` 并将其备份标记为删除；社区记录保留归属信息。

被删除的账号无法再登录；管理员不能通过该接口删除自己的账号。
