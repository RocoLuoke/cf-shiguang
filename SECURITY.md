# Security Policy / 安全政策

## Reporting a vulnerability / 报告漏洞

Please do not open a public issue for security problems.
安全问题请不要开公开 Issue。

Use GitHub's private vulnerability reporting for this repository
(Security tab → Report a vulnerability) if available; otherwise
contact the maintainer through their GitHub profile without
including exploit details in public.
请优先使用本仓库 GitHub 私下漏洞报告（Security 页签 →
Report a vulnerability）；不可用时通过维护者 GitHub 主页联系，
不要在公开渠道贴利用细节。

Include: affected version/commit, impact, and minimal reproduction
with placeholders only. We aim to acknowledge within a few days.
请附：受影响版本/提交、影响范围、用占位符写的最小复现。
我们会尽量在数天内确认收到。

## Security baseline / 安全基线

- Passphrase stored as PBKDF2 hash; sessions are hashed tokens;
  login attempts are rate-limited with lockout; no data is served
  before login. 口令以 PBKDF2 哈希存储，会话为哈希令牌，
  登录限速锁定，未登录不下发任何数据。
- Channel secrets entered in settings are stored server-side and
  never echoed back in full; event logs record only
  type/channel/result. 设置页渠道密钥只存服务端、永不完整回显；
  事件日志只记类型/渠道/结果。
- The cron endpoint requires `Authorization: Bearer <CRON_SECRET>`;
  acknowledgement links are HMAC-signed and expire; webhook URLs
  are validated against SSRF. 定时扫描接口要求共享密钥；
  确认链接 HMAC 签名且过期；Webhook 地址做 SSRF 校验。

- Never commit real passphrases, tokens, or Cloudflare API tokens.
  绝不把真实口令、令牌或 Cloudflare API Token 提交进仓库。
- Use placeholders in docs, issues and screenshots; demo data must
  be fictional. 文档、Issue、截图只用占位符，演示数据必须虚构。
