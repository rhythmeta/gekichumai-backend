按游戏划分的个人数据手动云备份。所有接口都需要账号 access token，路径前缀为 `/maimaid/v1/backups` 或 `/chunithmd/v1/backups`。

**上传流程。**
1. `POST /{game}/v1/backups` 登记一次上传，返回 `{ id, uploadUrl, expiresIn, headers }`；将 gzip 压缩的 protobuf 快照按返回的 headers `PUT` 到 `uploadUrl`（R2/S3 预签名地址），地址 5 分钟后过期。
2. `POST /{game}/v1/backups/{id}/commit` 校验 SHA-256、压缩大小与解压大小，确认后快照变为可用；commit 幂等，可安全重试。
3. `GET /{game}/v1/backups` 列出最新可用快照（新的在前），包含下载地址与元数据。
4. `DELETE /{game}/v1/backups/{id}` 删除快照。

**限制与保留。** 每个游戏最多同时存在 3 个待提交上传，仅保留最新 3 个可用快照；压缩后 ≤ 64 MiB、解压后 ≤ 512 MiB。下载地址为 bearer 链接，请勿公开、记录日志或放入 Referer；对象响应带 `Cache-Control: no-store`。

**快照契约。** `protocol/backup.proto` 定义线格式，客户端只需 gzip 一次并计算压缩字节的哈希。Dashboard 与 OAuth API 提供解码后的 JSON 视图；快照中的 settings 与第三方服务凭据不会通过 OAuth API 返回。
