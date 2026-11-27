按游戏划分的社区别名建议。别名以候选形式提交，由社区投票，管理员也可介入处理。接口前缀为 `/maimaid/v1/community` 或 `/chunithmd/v1/community`。

**候选生命周期。** 提交后候选进入 `voting` 状态并持续 72 小时。结算时，**至少 3 个赞成票且净票数（赞成减反对）为正**则通过，否则被拒绝；结算后的结果会同步到客户端使用的已批准别名表。

- `POST /{game}/v1/community/candidates` —— 提交候选（`songIdentifier`、`aliasText`，可选 `deviceLocalDate` 与 `tzOffsetMinutes`）。每个账号每个游戏每个本地自然日最多提交 **5 个**；重复别名或被管理员手动拒绝的别名会被拒绝。
- `GET /{game}/v1/community/candidates:votingBoard` —— 分页的投票中候选列表（`limit` 1-200，默认 120；`offset`），含票数。
- `GET /{game}/v1/community/candidates:my` —— 当前账号提交的候选，可按 `songIdentifier` 过滤。
- `GET /{game}/v1/community/candidates:dailyCount` —— 当前账号当日剩余提交额度。
- `POST /{game}/v1/community/candidates/{candidateId}:vote` —— 投票 `1`（赞成）或 `-1`（反对）；每个账号每个候选一票，投票期内可修改。
- `GET /{game}/v1/community/aliases:sync` —— 导出已批准别名供客户端同步（`limit` 最大 200），返回包含 `complete: true`。

提交与投票需要账号令牌；投票板与别名同步为公开接口。
