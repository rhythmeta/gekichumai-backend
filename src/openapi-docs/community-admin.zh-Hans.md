社区别名的管理员审核接口。所有接口需要管理员 access token，并按游戏划分。

- `GET /{game}/v1/admin/dashboard` —— 候选统计：各状态总数、已过期投票、即将截止以及今日提交量。
- `GET /{game}/v1/admin/candidates` —— 分页审核列表，支持 `status`、`search` 文本搜索、`sort`（`newest`、`oldest`、`deadline_asc`、`supports`、`opposes`）、`limit`（1-200）与 `offset`。
- `POST /{game}/v1/admin/candidates` —— 直接创建候选，状态为 `voting`（默认）或 `approved`。
- `POST /{game}/v1/admin/candidates/{candidateId}:setStatus` —— 强制设置 `voting`、`approved` 或 `rejected`。管理员手动拒绝会记录为 `admin_manual`，并阻止该别名再次提交。
- `POST /{game}/v1/admin/candidates/{candidateId}:updateVoteWindow` —— 修改仍在投票中的候选的 `voteCloseAt`（ISO 8601）。

通过或拒绝候选后会同步更新客户端使用的已批准别名导出。
