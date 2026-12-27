# Shiguang Cron Worker · 拾光定时闹钟

Cloudflare Pages has no Cron Triggers, so this tiny Worker ticks every
15 minutes and calls `POST https://<your-domain>/api/cron/run` to trigger
the reminder scan. It stores no business data.

Cloudflare Pages 没有定时触发器，这个小 Worker 每 15 分钟调用一次
`POST https://<your-domain>/api/cron/run` 触发提醒扫描，不保存业务数据。

## Deploy · 部署

```bash
cd cron
# edit wrangler.toml: set SHIGUANG_CRON_URL to your deployment
npx wrangler deploy
npx wrangler secret put CRON_SECRET   # same value as the Pages CRON_SECRET
```

In `wrangler.toml`, uncomment `[vars]` and set:

```toml
[vars]
SHIGUANG_CRON_URL = "https://<your-domain>/api/cron/run"
```

The secret is read from the `CRON_SECRET` environment variable (Secret
type) and must match the Pages app's `CRON_SECRET`. Never commit it.

密钥从环境变量 `CRON_SECRET`（Secret 类型）读取，必须与 Pages 应用的
`CRON_SECRET` 一致，绝不提交到仓库。

Visiting the Worker URL only returns health status; it never triggers a
scan. 访问 Worker 地址只返回健康状态，绝不触发扫描。

## Test · 测试

```bash
node test/worker.test.mjs
```

MIT © 2026 GingSoek
