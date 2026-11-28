### 概述

Rhythmeta 为 `https://dash.rhythmeta.org` 上的账号提供 OAuth 2.0 / OpenID Connect 能力。第三方应用在仪表盘 **开发者** 页面注册，经管理员审核通过后即可使用。

- **Issuer**：`https://api.rhythmeta.org/oauth/v1`
- **授权页（浏览器）**：`https://dash.rhythmeta.org/oauth/authorize`
- **设备码验证页**：`https://dash.rhythmeta.org/oauth/device`
- **Token 端点**：`POST https://api.rhythmeta.org/oauth/v1/token`
- **UserInfo 端点**：`GET https://api.rhythmeta.org/oauth/v1/userinfo`
- **备份数据**：`GET/PUT https://api.rhythmeta.org/oauth/v1/backup/{game}/latest...`

本章节描述完整的接入流程；下方各接口的请求/响应结构均由 handler 与校验器自动生成，请以具体 operation 为准。

### OIDC Discovery

两个公开、无需认证的 discovery 文档返回同一份 provider 配置，内容由 `OAUTH_ISSUER` 与 `APP_PUBLIC_URL` 派生：

```sh
curl -s https://api.rhythmeta.org/.well-known/openid-configuration
curl -s https://api.rhythmeta.org/oauth/v1/.well-known/openid-configuration
```

Issuer 为 `https://api.rhythmeta.org/oauth/v1`，因此
`https://api.rhythmeta.org/oauth/v1/.well-known/openid-configuration`
也是 OpenID Connect Discovery 1.0 的规范位置。请直接使用其中的 `issuer`、
`authorization_endpoint`、`token_endpoint`、`userinfo_endpoint`、
`device_authorization_endpoint`、`jwks_uri`、`scopes_supported`、
`grant_types_supported`、`code_challenge_methods_supported`，而不是硬编码。

`jwks_uri` 指向 `GET https://api.rhythmeta.org/oauth/v1/jwks.json`，发布
**RS256** 签名所用的 RSA 公钥（`kty`、`kid`、`use`、`alg`、`n`、`e`）。
请用 `createLocalJWKSet` / `jwtVerify` 拉取并验签（见第 3 步）；验签不需要
`client_secret`，它只用于令牌端点的客户端认证。`claims_supported` 除标准
ID-token claims 外还包含 `nonce`。

discovery 端点对已批准应用回调 origin 开放 CORS，浏览器应用可直接引导。

### 权限范围

| Scope | 授权内容 | 分组 |
|---|---|---|
| `openid` | 验证用户身份并返回稳定的 `sub` | 登录与身份 |
| `profile` | 资料声明（`handle`、`username`、`email` 等） | API 授权 |
| `backup.read.maimaid` | 读取 maimaid 最新备份中的玩家数据 | API 授权 |
| `backup.read.chunithmd` | 读取 chunithmd 最新备份中的玩家数据 | API 授权 |
| `backup.write.maimaid` | 在 maimaid 最新备份基础上写入玩家数据（隐含 read） | API 授权 |
| `backup.write.chunithmd` | 在 chunithmd 最新备份基础上写入玩家数据（隐含 read） | API 授权 |

### 1. 授权码流程（PKCE）

**必须使用 S256 PKCE**。生成 `code_verifier`（43-128 个字符，
`[A-Za-z0-9-._~]`）、`code_challenge = BASE64URL(SHA256(verifier))` 与随机
`state`：

```js
const crypto = require("node:crypto");
const verifier = crypto.randomBytes(32).toString("base64url"); // 43 字符
const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
const state = crypto.randomBytes(16).toString("base64url");
```

将用户浏览器重定向到授权页：

```
https://dash.rhythmeta.org/oauth/authorize
  ?client_id=YOUR_CLIENT_ID
  &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback
  &response_type=code
  &scope=openid%20profile%20backup.read.maimaid
  &state=YOUR_STATE
  &nonce=OPTIONAL_NONCE
  &code_challenge=YOUR_CHALLENGE
  &code_challenge_method=S256
```

用户需登录仪表盘，确认应用与权限，并可限制应用可读取的备份 profile。

- 允许：`302 {redirect_uri}?code=...&state=...`
- 拒绝：`302 {redirect_uri}?error=access_denied&state=...`

授权码一次性使用，有效期 **10 分钟**；`redirect_uri` 必须与注册的回调地址完全一致。

`nonce` 可选（1..512 字符）。传入后会原样写入授权码兑换所得 `id_token` 的
`nonce` claim；refresh token 兑换的 `id_token` 不包含 `nonce`。

### 2. 兑换令牌

请求体支持 `application/x-www-form-urlencoded` 或 JSON；客户端凭据也可使用 HTTP Basic。

```bash
curl -X POST https://api.rhythmeta.org/oauth/v1/token \
  -d grant_type=authorization_code \
  -d code="$CODE" \
  -d redirect_uri="$REDIRECT_URI" \
  -d client_id="$CLIENT_ID" \
  -d client_secret="$CLIENT_SECRET" \
  -d code_verifier="$VERIFIER"
```

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "opaque",
  "scope": "openid profile backup.read.maimaid",
  "id_token": "eyJ..."
}
```

仅当授予的 scope 含 `openid` 时返回 `id_token`。

### 3. 校验 ID Token

`id_token` 使用 **RS256** 签名，对应公钥发布在 `jwks_uri`。按 token header 中的
`kid` 选择公钥，并校验 `iss`、`aud`、`exp` 与 `sub`：

```js
import { createLocalJWKSet, jwtVerify } from "jose";

const jwks = createLocalJWKSet(
  await (await fetch("https://api.rhythmeta.org/oauth/v1/jwks.json")).json(),
);
const { payload, protectedHeader } = await jwtVerify(idToken, jwks, {
  issuer: "https://api.rhythmeta.org/oauth/v1",
  audience: clientId,
  algorithms: ["RS256"],
});
// protectedHeader.kid 与 JWKS 中的条目一致
// payload.sub -> 稳定的用户 ID
// payload.nonce -> 请求中的 nonce（仅授权码/设备码兑换）
// handle, username, username_discriminator, email, email_verified
// （后五项仅在授予 profile scope 时存在）
```

签名私钥轮换后 `jwks_uri` 会出现新的 `kid`；旧 id_token 在过期前仍可用缓存的
旧公钥验证。`client_secret` 不是签名密钥，不能用于验签。

`client_secret` 必须保存在服务端。纯前端应用应通过自己的后端兑换令牌。

### 4. UserInfo

```bash
curl https://api.rhythmeta.org/oauth/v1/userinfo \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

```json
{
  "sub": "user-uuid",
  "handle": "Shiko#1234",
  "username": "Shiko",
  "username_discriminator": "1234",
  "usernameDiscriminator": "1234",
  "email": "user@example.com",
  "email_verified": true,
  "emailVerified": true
}
```

`username_discriminator` 和 `email_verified` 使用 OIDC claim 标准名称；为兼容
已有客户端，暂时也会返回 camelCase 字段。

无 `profile` scope 时只返回 `sub`。access token 是 bearer token，建议按不透明令牌使用。

### 5. 刷新令牌

refresh token 每次使用都会轮换，请持久化最新值。

```bash
curl -X POST https://api.rhythmeta.org/oauth/v1/token \
  -d grant_type=refresh_token \
  -d refresh_token="$REFRESH_TOKEN" \
  -d client_id="$CLIENT_ID" \
  -d client_secret="$CLIENT_SECRET"
```

可通过可选 `scope` 请求原 scope 的子集。复用旧 refresh token 或在用户撤销授权后调用都会返回 `invalid_grant`。

### 6. 读取最新备份

需要 `backup.read.{game}`；便捷读取接口返回业务友好的 JSON（服务端已完成 protobuf 解码，客户端无需处理 protobuf）：

```bash
curl -H "Authorization: Bearer $ACCESS_TOKEN" \
  https://api.rhythmeta.org/oauth/v1/backup/maimaid/latest/summary

curl -H "Authorization: Bearer $ACCESS_TOKEN" \
  "https://api.rhythmeta.org/oauth/v1/backup/maimaid/latest/scores?limit=50&sort=achievement&order=desc"
```

用户设置的 profile 限制在所有读取接口生效；限制生效时 `collections` 返回
`403 scope_restricted`。备份中的 `settings` 与第三方服务的链接、凭据、ID 永不返回。

### 7. 无回调应用（设备码授权）

注册时未填写回调地址的应用使用 RFC 8628 设备码授权：

```bash
curl -X POST https://api.rhythmeta.org/oauth/v1/device_authorization \
  -d client_id="$CLIENT_ID" -d client_secret="$CLIENT_SECRET" \
  -d nonce="$OPTIONAL_NONCE"
```

`nonce` 可选（1..512 字符），会原样附加到设备码兑换返回的 `id_token`。

```json
{
  "device_code": "opaque",
  "user_code": "BCDF-GHJK",
  "verification_uri": "https://dash.rhythmeta.org/oauth/device",
  "verification_uri_complete": "https://dash.rhythmeta.org/oauth/device?user_code=BCDF-GHJK",
  "expires_in": 600,
  "interval": 5
}
```

向用户展示 `user_code` 与验证链接；应用每隔 `interval` 秒用
`grant_type=urn:ietf:params:oauth:grant-type:device_code` 与 `device_code`
轮询 token 端点。`authorization_pending` 表示继续轮询，`slow_down` 表示加大间隔，
`access_denied` 与 `expired_token` 表示流程终止。

### 错误

运行时接口使用 OAuth 错误信封
`{"error": "...", "error_description": "..."}`：`invalid_request`、
`invalid_client`、`invalid_grant`、`invalid_scope`、`unsupported_grant_type`、
`authorization_pending`、`slow_down`、`access_denied`、`expired_token`。
Bearer 失败返回 `invalid_token`（401）或 `insufficient_scope`（403），并带
`WWW-Authenticate` 头。

### 限制与有效期

| 项目 | 数值 |
|---|---|
| 授权码 | 10 分钟，一次性 |
| 设备码 | 10 分钟，轮询间隔 5 秒 |
| Access token | 1 小时 |
| Refresh token | 30 天，使用即轮换 |
| Token 端点 | 每应用 60 次/分钟 |
| 设备授权发起 | 每应用 20 次/小时 |
| 备份读取 | 每授权 300 次/小时 |
| 备份写入 | 每授权 30 次/小时 |

### 安全注意事项

- 注册的回调地址必须是绝对 URI，不能包含 fragment 或凭据，且不允许
  `javascript:`、`vbscript:`、`data:`、`blob:`、`file:`、`about:` 等 scheme。
- 必须校验 `state` 并使用 PKCE；`client_secret` 不能出现在浏览器或移动端包体内。
- 用户在 **账号 → OAuth 应用** 撤销授权，或管理员拒绝应用后，access token 立即失效。

### 限流与被拒请求

`429` 响应会携带账号式或 OAuth 式错误体；请按各接口说明的窗口退避重试。
