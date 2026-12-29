# Contributing / 参与贡献

Thanks for your interest in cf-shiguang. 感谢你对 cf-shiguang 的关注。

## Ground rules / 基本规则

- Use placeholders only (`<your-domain>`, `<your-token>`) in issues,
  pull requests, screenshots and logs. Never paste real passphrases,
  tokens, domains of private deployments, or personal data.
  Issue、PR、截图和日志里只用占位符，绝不贴真实口令、令牌、
  私人部署域名或个人数据。
- Screenshots must use fictional demo data.
  截图必须使用虚构演示数据。
- Keep changes small and focused; one topic per pull request.
  改动保持小而聚焦，一个 PR 只做一件事。

## Development / 开发

```bash
node build.mjs                  # rebuild _worker.js from src/
node test/core.test.mjs         # core test suite
node cron/test/worker.test.mjs  # cron worker tests
```

- Edit source files, rebuild, and commit the built artifact together
  with the source change.
  改源码后重新构建，构建产物与源码改动一起提交。
- Describe what you verified in the pull request: commands run,
  results observed, and anything left unverified.
  在 PR 里写清验证了什么：跑了什么命令、看到什么结果、
  还有什么未验证。

## Reporting bugs / 报告问题

Include: what you expected, what happened, steps to reproduce,
browser/device, and whether it happens on a fresh deployment.
请附：预期行为、实际现象、复现步骤、浏览器/设备，
以及全新部署是否同样出现。
