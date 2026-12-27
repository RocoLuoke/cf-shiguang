// 拾光定时闹钟 Worker
// 拾光部署在 Cloudflare Pages（无 Cron 触发器），本 Worker 只负责按 Cron
// 周期调用拾光 POST /api/cron/run 触发扫描，不保存任何业务数据。
// 密钥从环境变量 CRON_SECRET 读取（Secret 类型），与拾光 Pages 的
// CRON_SECRET 填同一串；代码与日志永不打印密钥。

const DEFAULT_TARGET = "https://<your-domain>/api/cron/run";

export async function triggerScan(env, fetchImpl = fetch) {
  const secret = typeof env?.CRON_SECRET === "string" ? env.CRON_SECRET.trim() : "";
  if (!secret) {
    console.error("shiguang-cron: CRON_SECRET 未配置，跳过扫描");
    return { ok: false, error: "CRON_SECRET 未配置" };
  }
  const target = (typeof env?.SHIGUANG_CRON_URL === "string" && env.SHIGUANG_CRON_URL.trim())
    ? env.SHIGUANG_CRON_URL.trim() : DEFAULT_TARGET;
  let res;
  try {
    res = await fetchImpl(target, {
      method: "POST",
      headers: {
        authorization: "Bearer " + secret,
        "content-type": "application/json",
      },
      body: JSON.stringify({ source: "shiguang-cron" }),
    });
  } catch (e) {
    console.error("shiguang-cron: 调用拾光扫描失败", String(e && e.message || e));
    return { ok: false, error: "network" };
  }
  let data = null;
  try { data = await res.json(); } catch { /* 非 JSON 响应只记状态码 */ }
  if (!res.ok) {
    console.error("shiguang-cron: 拾光扫描返回失败", res.status,
      data && typeof data.error === "string" ? data.error : "");
    return { ok: false, status: res.status, error: data?.error || ("http_" + res.status) };
  }
  const s = data?.summary || data || {};
  console.log("shiguang-cron: 扫描完成",
    JSON.stringify({ scanned: s.scanned, sent: s.sent, failed: s.failed,
      queued: s.queued, skipped: s.skipped || null }));
  return { ok: true, summary: s };
}

export default {
  // Cron Trigger 到点自动执行（见 wrangler.toml / 后台 Cron 表达式）
  async scheduled(event, env, ctx) {
    const run = triggerScan(env);
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(run);
    else await run;
  },
  // 普通访问只返回健康状态，绝不触发扫描，防滥用
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "shiguang-cron",
        cron_secret_configured: !!(typeof env?.CRON_SECRET === "string" && env.CRON_SECRET.trim()),
      });
    }
    return Response.json({ ok: true, service: "shiguang-cron",
      note: "定时闹钟 Worker，扫描由 Cron Trigger 触发，访问本地址不会触发扫描" });
  },
};
