按游戏划分的社区别名建议。别名以候选形式提交，由社区投票，管理员也可介入处理。接口前缀为 `/maimaid/v1/community` 或 `/chunithmd/v1/community`。

**候选生命周期。** 提交后候选进入 `voting` 状态并持续 72 小时。结算时，**至少 3 个赞成票且净票数（赞成减反对）为正**则通过，否则被拒绝；结算后的结果会同步到客户端使用的已批准别名表。

- `POST /{game}/v1/community/candidates` —— 提交候选（`songIdentifier`、`aliasText`）。每个账号每个游戏按**北京时间自然日**最多提交 **5 个**；重复别名或被管理员手动拒绝的别名会被拒绝。
- `GET /{game}/v1/community/candidates:votingBoard` —— 分页的投票中候选列表（`limit` 1-200，默认 120；`offset`），含票数。
- `GET /{game}/v1/community/candidates:my` —— 当前账号提交的候选，可按 `songIdentifier` 过滤。
- `GET /{game}/v1/community/candidates:dailyCount` —— 返回当前北京时间自然日已提交数量 `count` 和剩余额度 `remaining`。
- `POST /{game}/v1/community/candidates/{candidateId}:vote` —— 投票 `1`（赞成）或 `-1`（反对）；每个账号每个候选一票，投票期内可修改。
- `GET /{game}/v1/community/aliases:sync` —— 分页导出别名变更（包含用于撤销同步的 tombstone；`limit` 最大 200）。首请求可传 `since`，后续页传响应中的 `nextCursor`；`complete` 为 `false` 时继续请求。

提交与投票需要账号令牌；投票板与别名同步为公开接口。
