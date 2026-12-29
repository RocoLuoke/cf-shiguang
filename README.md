# Shiguang Reminder · 拾光订阅提醒

**拾起时光，折射每一个到期日。** A self-hosted expiry reminder for subscriptions, domains, servers and contracts — running entirely on Cloudflare Pages + D1, with a liquid-glass interface over a wave-beach scene.

自托管的到期提醒：订阅、域名、服务器、合同，一个页面守望全部到期日。全部跑在 Cloudflare Pages + D1 上，液态玻璃界面压在海浪沙滩之上。

![Shiguang liquid-glass UI with fictional demo data](docs/screenshot.webp)

*Liquid-glass interface with fictional demo data. 液态玻璃界面，示意数据。*

## Table of Contents · 目录

- [Why Shiguang · 为什么做拾光](#why-shiguang--为什么做拾光)
- [How reminders flow · 提醒是怎么跑的](#how-reminders-flow--提醒是怎么跑的)
- [API · 接口一览](#api--接口一览)
- [Design · 设计](#design--设计)
- [Features · 功能](#features--功能)
- [Deploy · 部署](#deploy--部署)
- [Security · 安全说明](#security--安全说明)
- [Development · 开发](#development--开发)
- [Operations · 运维指南](docs/OPERATIONS.md)
- [License](#license)

## Why Shiguang · 为什么做拾光

Every subscription, domain, server and contract carries a quiet expiry date. Miss one and a domain lapses, a server is reclaimed, a membership silently renews at full price. Shiguang — "picking up light" — is a small lighthouse for those dates: you register each item once, and it watches the calendar for you, knocking on Telegram, QQ, email or your own webhook 30, 7, 1 and 0 days before the deadline, then every day after until you act. Renew in one tap, archive what ends, and let the glass hourglass keep the sand.

每一份订阅、每一个域名、每一台服务器、每一纸合同，都藏着一个安静的到期日。错过一个，域名被抢注、服务器被回收、会员按原价悄悄续费。拾光——拾起时光——就是为这些日期守夜的小灯塔：事项登记一次，它替你盯着日历，在到期前 30、7、1、0 天敲你的 Telegram、QQ、邮箱或自有 Webhook，逾期后每天提醒直到你处理。一键续期、归档结束项，剩下的交给玻璃沙漏里的细沙。

**Who it is for · 适合谁**: indie hackers guarding domains and VPS renewals, families tracking memberships and contracts, anyone who self-hosts and wants their data on their own Cloudflare account — no ads, no tracking, no third-party server holding your list. 独立开发者守域名与服务器续费、家庭管会员与合同、想把数据放在自己 Cloudflare 账号里的人——无广告、无追踪、不把清单交给第三方服务器。

## How reminders flow · 提醒是怎么跑的

1. **Register** an item with its expiry date, billing cycle and reminder nodes. 登记事项：到期日、计费周期、提醒节点。
2. **Tick**: the companion cron Worker calls `POST /api/cron/run` every 15 minutes with a shared secret. 定时 Worker 每 15 分钟带共享密钥敲一次扫描接口。
3. **Scan**: due nodes are matched idempotently — the same reminder never fires twice, retries back off. 扫描幂等匹配到期节点，同一提醒绝不重复发送，失败重试退避。
4. **Deliver**: messages go out on every enabled channel; Telegram carries confirm buttons, acknowledgement links are HMAC-signed. 多渠道同时投递，Telegram 带确认按钮，确认链接 HMAC 签名。
5. **Quiet hours**: at night reminders queue and merge into one 08:00 morning summary. 夜里排队，早上八点合并成一份晨间汇总。
6. **Act**: renew by cycle, archive, or snooze from the liquid-glass UI on phone, tablet or desktop. 在液态玻璃界面里一键续期、归档或稍后处理，手机平板电脑都行。

## API · 接口一览

All endpoints live on your own deployment. Session endpoints require the passphrase login cookie; the cron endpoint requires `Authorization: Bearer <CRON_SECRET>`.

| Endpoint | Purpose |
|---|---|
| `POST /api/setup` / `POST /api/login` / `POST /api/logout` | Passphrase setup and session （口令设置与登录会话） |
| `GET/POST /api/items` | List and create items （事项列表与新建） |
| `GET/POST /api/prefs` | Reminder and channel preferences （提醒与渠道偏好） |
| `POST /api/cron/run` | Trigger a reminder scan, Bearer secret （触发扫描） |
| `POST /api/reminders/run` | Manual scan from the UI （界面手动扫描） |
| `POST /api/test-notify` | Send a test message on a channel （渠道测试消息） |
| `GET /api/ack` | Signed acknowledgement link target （签名确认链接） |
| `POST /api/webhooks/telegram` / `POST /api/webhooks/qq` | Inbound bot callbacks （机器人回调） |
| `GET /api/logs` / `GET /api/status` | Event logs and health status （事件日志与健康状态） |

## Design · 设计

- **Liquid glass （液态玻璃）**: translucent glass cards, capsules and buttons float over a full-page wave-beach scene; the sea shows through every surface. Reduced-transparency and reduced-motion preferences fall back to solid surfaces.
- **Wave beach （波浪海滩）**: layered animated waves and sand, desktop and mobile variants in `assets/`, served by Pages static assets.
- **Glass hourglass （玻璃沙漏）**: hand-drawn SVG hourglass mark — wooden caps, fine sand, glass highlight — on the passphrase gate and header.
- Responsive: phone, tablet and desktop share one codebase; bottom navigation on mobile, capsule navigation on larger screens.

- **液态玻璃**：半透明玻璃卡片、胶囊与按钮浮在整页海浪沙滩之上，海面从每个表面透出；减少透明度/减少动效时回落实色。
- **波浪海滩**：多层动画海浪与沙滩，桌面/移动双版本放在 `assets/`，由 Pages 静态资产托管。
- **玻璃沙漏**：手工 SVG 沙漏标志——木盖、细沙、玻璃高光——出现在口令门与页眉。
- 响应式：手机、平板、电脑同一套代码；移动端底部导航，大屏胶囊导航。

## Features · 功能

- **Items**: subscriptions, domains, servers, contracts — expiry date, billing cycle, amount, auto-renew, notes, provider fields per type. Domain items can check RDAP expiry and SSL certificate expiry.
- **Reminder nodes**: 30 / 7 / 1 / 0 days before expiry (any subset) plus daily overdue reminders.
- **Channels**: Telegram (with confirm buttons), QQ bot, email (Resend), Webhook (generic / signed), plus in-app notices. Configure in the settings page or via environment variables.
- **Quiet hours**: default 23:00–08:00 (Asia/Shanghai) — scans queue silently and merge into one 08:00 morning summary.
- **Renew & archive**: one-tap renewal by billing cycle (contracts pick 2/3 years or custom), archive finished items, 10-second undo on delete.
- **Passphrase gate**: PBKDF2-hashed passphrase, login lockout, 30-day remember-me sessions, backend-only reset via `RESET_PASSPHRASE`. No data is served before login.
- **Storage**: Cloudflare D1 (binding `SG_DB`); tables auto-create on first run. Export/import JSON backup from settings.
- **Cron scanning**: a tiny companion Worker (`cron/`) triggers `POST /api/cron/run` every 15 minutes; scans are locked and idempotent, with retry backoff and signed acknowledgement links.

- **事项**：订阅、域名、服务器、合同——到期日、计费周期、金额、自动续费、备注，按类型有专属字段；域名事项可查 RDAP 到期与 SSL 证书到期。
- **提醒节点**：到期前 30 / 7 / 1 / 0 天（任意子集）+ 逾期后每日提醒。
- **多渠道**：Telegram（带确认按钮）、QQ 机器人、邮件（Resend）、Webhook（通用/签名），另有应用内通知。设置页填写或环境变量注入均可。
- **夜间静默**：默认 23:00–08:00（北京时间）只排队不发送，08:00 合并晨间汇总。
- **续期与归档**：按计费周期一键续期（合同选两年/三年/自定义），归档已结束事项，删除 10 秒可撤销。
- **口令保护**：PBKDF2 哈希口令、登录锁定、记住设备 30 天滑动续期、口令只能后端用 `RESET_PASSPHRASE` 重置；未登录不下发任何数据。
- **存储**：Cloudflare D1（绑定名 `SG_DB`），首跑自动建表；设置页可导出/导入 JSON 备份。
- **定时扫描**：配套小 Worker（`cron/`）每 15 分钟触发 `POST /api/cron/run`；扫描带锁与幂等、失败重试退避、签名确认链接。

## Deploy · 部署

You need a Cloudflare account (free tier is enough). 准备一个 Cloudflare 账号，免费额度足够。

### 1. Create the D1 database · 创建 D1 数据库

```bash
npx wrangler d1 create <your-database>
```

### 2. Deploy the Pages app · 部署 Pages 应用

```bash
node build.mjs          # builds _worker.js from src/
npx wrangler pages deploy . --project-name <your-project>
```

Or connect this repo in the Cloudflare dashboard: build command `node build.mjs`, output directory `.`.

也可以在 Cloudflare 后台连接仓库：构建命令 `node build.mjs`，输出目录 `.`。

Then in Pages → Settings → Bindings, add a D1 binding: variable name **`SG_DB`** → `<your-database>`.

然后在 Pages → 设置 → 绑定里添加 D1 绑定：变量名 **`SG_DB`** → `<your-database>`。

### 3. Environment variables · 环境变量

Set in Pages → Settings → Variables and secrets. All optional except `CRON_SECRET` for scanning; channel credentials can also be filled in the app's settings page.

在 Pages → 设置 → 变量和机密里设置。除扫描用的 `CRON_SECRET` 外均可选；渠道凭据也可在应用设置页填写。

| Variable | Purpose |
|---|---|
| `CRON_SECRET` | Shared secret for the cron trigger （定时扫描共享密钥，自己生成一串随机值） |
| `RESET_PASSPHRASE` | Set (≥6 chars) to reset the passphrase from the backend （后端重置口令） |
| `PUBLIC_BASE_URL` | Public URL of your deployment, e.g. `https://<your-domain>` （部署公开地址，用于确认链接） |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` / `TELEGRAM_WEBHOOK_SECRET` | Telegram channel |
| `QQ_BOT_ENDPOINT` / `QQ_BOT_TOKEN` / `QQ_TARGET_ID` / `QQ_WEBHOOK_SECRET` | QQ bot channel |
| `RESEND_API_KEY` / `EMAIL_FROM` / `EMAIL_TO` | Email channel (Resend) |
| `WEBHOOK_SECRET` | Webhook signing secret |

### 4. Deploy the cron Worker · 部署定时 Worker

Pages has no Cron Triggers, so the companion Worker in `cron/` does the ticking. See [`cron/README.md`](cron/README.md).

Pages 没有定时触发器，由 `cron/` 里的小 Worker 负责敲钟，见 [`cron/README.md`](cron/README.md)。

### 5. First run · 首次使用

Open `https://<your-domain>`, set your passphrase, and add your first item — e.g. a fictional "Example Music Plan" expiring next month.

打开 `https://<your-domain>`，设置口令，添加第一条事项——比如一条下月到期的虚构「示例音乐会员」。

## Security · 安全说明

- Passphrase stored as PBKDF2 hash; sessions are hashed tokens; login attempts are rate-limited with lockout.
- Channel secrets entered in settings are stored server-side and never echoed back in full; event logs record only type/channel/result, never names, notes or secrets.
- The cron endpoint requires `Authorization: Bearer <CRON_SECRET>`; acknowledgement links are HMAC-signed and expire.
- Webhook URLs are validated against SSRF (private/metadata addresses rejected).
- Keep your deployment behind your own domain, use a memorable-but-strong passphrase, and never commit real secrets — use placeholders like `<your-token>` in docs and issues.

- 口令以 PBKDF2 哈希存储；会话为哈希令牌；登录限速并锁定。
- 设置页填写的渠道密钥只存服务端、永不完整回显；事件日志只记类型/渠道/结果，不记名称、备注与密钥。
- 定时扫描接口要求 `Authorization: Bearer <CRON_SECRET>`；确认链接 HMAC 签名且会过期。
- Webhook 地址做 SSRF 校验（拒绝内网/元数据地址）。
- 用自己的域名部署，口令好记但要够强；文档与 Issue 里只写 `<your-token>` 这类占位符，绝不提交真实密钥。

## Development · 开发

```bash
node build.mjs                 # src/app.html + src/worker.js -> _worker.js
node test/core.test.mjs        # core test suite
node cron/test/worker.test.mjs # cron worker tests
```

## License

MIT © 2026 GingSoek — see [LICENSE](LICENSE).
