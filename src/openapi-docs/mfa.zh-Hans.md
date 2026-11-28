Rhythmeta 账号的多因素认证：TOTP 应用、WebAuthn 通行密钥与一次性恢复码。除登录挑战外，本章节所有接口都需要账号 access token；登录挑战使用 `/auth/v1/login` 返回的 `challengeToken`。

**状态。** `GET /auth/v1/mfa/status` 返回是否启用 MFA、可用的认证方式以及剩余通行密钥/恢复码数量。

**TOTP。** `POST /auth/v1/mfa/totp:startSetup` 返回 Base32 密钥与 `otpauth://` 链接；调用 `POST /auth/v1/mfa/totp:confirmSetup` 并提交当前 6 位验证码完成绑定；`POST /auth/v1/mfa/totp:disable` 关闭 TOTP。

**通行密钥。** `passkeys:startRegistration` 返回 WebAuthn 注册参数（RP ID 为 `rhythmeta.org`），`passkeys:finishRegistration` 保存凭据。`GET /auth/v1/mfa/passkeys` 列出凭据，`PATCH /auth/v1/mfa/passkey/{credentialId}` 重命名，`DELETE` 删除。免密登录使用 `POST /auth/v1/passkeys:startLogin` 与 `POST /auth/v1/passkeys:finishLogin` 直接获取令牌对。

**恢复码。** `GET /auth/v1/mfa/backup-codes` 返回未使用数量；`POST /auth/v1/mfa/backup-codes:regenerate` 会使旧恢复码失效并仅在本次返回明文新码，请离线保存。

**登录挑战。** 当 `/auth/v1/login` 返回 `mfaRequired` 后，使用 `challenges:verifyTotp`、`challenges:verifyPasskey` 或 `challenges:verifyBackupCode` 之一完成登录。`challengeToken` 短期有效且一次性使用。

所有操作要求账号邮箱已验证。启用或停用 TOTP、添加或删除通行密钥、重建恢复码都会提升 `authVersion`，使既有账号和 OAuth access token 失效；重命名通行密钥只更新显示名称，不会使 token 失效。
