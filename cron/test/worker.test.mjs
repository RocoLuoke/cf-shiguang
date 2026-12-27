import assert from "node:assert/strict";
import worker, { triggerScan } from "../worker.js";

let passed = 0;
async function t(name, fn) { await fn(); passed++; console.log("ok -", name); }

await t("triggerScan 带 Bearer 密钥调用拾光扫描接口", async () => {
  let seen;
  const fetchImpl = async (url, init) => {
    seen = { url, init };
    return Response.json({ ok: true, summary: { scanned: 3, sent: 1, failed: 0, queued: 0 } });
  };
  const r = await triggerScan({ CRON_SECRET: "s3cr3t-value" }, fetchImpl);
  assert.equal(r.ok, true);
  assert.equal(seen.url, "https://<your-domain>/api/cron/run");
  assert.equal(seen.init.method, "POST");
  assert.equal(seen.init.headers.authorization, "Bearer s3cr3t-value");
  assert.equal(r.summary.sent, 1);
});

await t("未配置密钥不调用、不假装成功", async () => {
  let called = false;
  const r = await triggerScan({}, async () => { called = true; return Response.json({}); });
  assert.equal(r.ok, false);
  assert.equal(called, false);
});

await t("拾光返回 401 如实报错", async () => {
  const r = await triggerScan({ CRON_SECRET: "x" },
    async () => Response.json({ error: "未授权" }, { status: 401 }));
  assert.equal(r.ok, false);
  assert.equal(r.status, 401);
});

await t("网络失败如实报错", async () => {
  const r = await triggerScan({ CRON_SECRET: "x" },
    async () => { throw new Error("boom"); });
  assert.equal(r.ok, false);
  assert.equal(r.error, "network");
});

await t("fetch 健康检查不触发扫描、不泄密", async () => {
  const res = await worker.fetch(new Request("https://x/health"), { CRON_SECRET: "s3cr3t-value" });
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.cron_secret_configured, true);
  assert.equal(JSON.stringify(body).includes("s3cr3t-value"), false);
});

await t("scheduled 走 waitUntil 触发扫描", async () => {
  let waited = null;
  const ctx = { waitUntil(p) { waited = p; } };
  // 无密钥时 triggerScan 直接返回失败，不发网络请求
  await worker.scheduled({}, {}, ctx);
  assert.ok(waited instanceof Promise);
  const r = await waited;
  assert.equal(r.ok, false);
});

console.log(`\n${passed} passed, 0 failed`);
