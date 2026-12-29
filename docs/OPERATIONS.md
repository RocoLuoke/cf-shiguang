# Operations Guide / 运维指南

Day-to-day operation of a cf-shiguang deployment.
cf-shiguang 部署的日常运维。

## Health checks / 健康检查

- Open the site: the passphrase gate should appear; no item data
  is served before login. 打开站点应出现口令门，
  未登录不下发任何事项数据。
- Check `GET /api/status` after login and the event log
  (`GET /api/logs`) for recent scan results.
  登录后查看状态接口与事件日志，确认最近扫描结果。
- Send a test message on each enabled channel
  (`POST /api/test-notify`) after changing channel settings.
  改渠道设置后逐个渠道发测试消息。
- Confirm the cron Worker is deployed and ticking every
  15 minutes; a silent cron means no reminders.
  确认定时 Worker 已部署并每 15 分钟敲钟；
  定时停了就等于没有提醒。

## Backup / 备份

- Export JSON backup from settings regularly; it contains items
  and preferences. 定期在设置页导出 JSON 备份，
  含事项与偏好。
- D1 is the source of truth; back it up before upgrades.
  D1 是数据准绳，升级前先备份。
- Keep `CRON_SECRET`, channel tokens and your passphrase in a
  password manager, never in the repo.
  共享密钥、渠道令牌与口令放密码管理器，绝不进仓库。

## Upgrades / 升级

1. Pull the new version; run `node build.mjs`,
   `node test/core.test.mjs` and `node cron/test/worker.test.mjs`.
   拉取新版，构建并跑两套测试。
2. Deploy Pages app and cron Worker together when both changed.
   两者都改时一起部署。
3. Re-run health checks, including unauthenticated blocking and
   one test notification per channel.
   重跑健康检查，含未登录拦截与每渠道一条测试通知。
4. Confirm existing items, passphrase and channel settings
   survived before announcing the upgrade done.
   确认事项、口令、渠道设置都还在再宣布升级完成。

## Cost guardrails / 费用护栏

- Designed for Cloudflare free tiers (Pages + D1 + one cron
  Worker). 按 Cloudflare 免费额度设计。
- Watch D1 rows read/written and Worker requests; set Cloudflare
  usage alerts. The app itself does not cap billing.
  留意 D1 读写行数与 Worker 请求数，设置用量告警；
  应用本身不封顶账单。
