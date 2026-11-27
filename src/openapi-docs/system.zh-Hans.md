Worker 与其 D1 绑定的健康检查，以及社区别名投票结算周期的手动触发入口。

- `GET /` —— 服务标识（`{ name, status }`）。
- `GET /health` —— 存活检查，返回 `{ message, service, timestamp }`。
- `GET /health/database` —— 对 D1 执行 `SELECT 1`，验证数据库绑定可用。
- `POST /{game}/v1/admin:rollCycle` —— 结算所有投票窗口已结束的社区别名候选。每分钟的定时任务会自动执行；该接口供管理员需要立即结算时手动调用，需要管理员账号令牌。

这些接口均为公开接口、用于监控探活，不会暴露凭据或配置。
