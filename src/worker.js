// 拾光 Shiguang v2.9 — Cloudflare Pages _worker.js + D1 (SG_DB)
// 拾起时光，折射每一个到期日。订阅/域名/服务器/合同到期守望。
// 后端合同：口令 PBKDF2 + RESET_PASSPHRASE 后端重置；记住登录 30 天滑动续期，
// 不记住为 session cookie；提醒引擎 Asia/Shanghai 每日 08:00、节点 30/7/1/0/逾期每日、
// 渠道矩阵、免打扰合并、投递幂等、失败重试与升级、签名确认链接。
// 事件表只记类型/渠道/节点/结果/区间，绝不记名称、备注、口令或脱敏字段原文。
const HTML_B64 = "__HTML_B64__";
const BUILD_DATE = "__BUILD_DATE__"; // build.mjs 注入构建时刻(UTC)：首页 Last-Modified 校验标记。
// 正式域名经 Cloudflare 区域层时 ETag 头会被剥掉(2026-12-24 实测：pages.dev 有、
// remind 正式域名无)，浏览器无校验标记只能每次全量重下页面壳；Last-Modified 不被剥，
// 与 ETag 双标记并行，任一命中回 304。未构建(占位符)时解析失败、自动只用 ETag。
const VERSION = "v2.9";
const TYPES = ["subscription", "domain", "server", "contract"];
const TYPE_LABEL = { subscription: "订阅", domain: "域名", server: "服务器", contract: "合同" };
const CHANNELS = ["telegram", "qq", "email", "webhook"];
/* 原型节点胶囊多选：30/7/1/0 任意子集 + 逾期后每日可开关（overdue_daily，默认开）；
   至少留一个节点：提前节点可全关，但那时逾期后每日必须开 */
const ADVANCE_OPTIONS = ["30,7,1,0", "30,7,1", "30,7,0", "30,1,0", "7,1,0", "30,7", "30,1", "30,0", "7,1", "7,0", "1,0", "30", "7", "1", "0"];
const DEFAULT_PREFS = { advance: "30,7,1,0", quiet: "23:00-08:00" };
const SESSION_MS = 12 * 3600e3;          // 不记住：服务端会话 12 小时，cookie 无 Max-Age
const REMEMBER_MS = 30 * 864e5;          // 记住：30 天滑动续期
const RENEW_THROTTLE_MS = 3600e3;        // 滑动续期节流：至多每小时写一次 DB/Cookie
const LOCK_FAILS = 5, LOCK_MS = 15 * 60e3;
const UNDO_MS = 10000;                   // 软删撤销窗口（10 秒：原 5 秒易被删除后的列表刷新+网络延迟吃掉，实测撤销易失败）
const ACK_TTL_MS = 7 * 864e5;            // 签名确认链接 7 天
const enc = new TextEncoder(), dec = new TextDecoder();

let htmlCache = null, htmlEtag = null;
function html() {
  if (htmlCache !== null) return htmlCache;
  const bin = atob(HTML_B64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  htmlCache = dec.decode(bytes);
  return htmlCache;
}
// 首页校验标记：由 HTML 内容本身派生（FNV-1a 64 位 + 长度），部署新版必然变化、
// 旧缓存挡不住新版；只是公开页面壳的指纹，不含口令/会话/任何用户数据。
function homeEtag() {
  if (htmlEtag) return htmlEtag;
  let h = 0xcbf29ce484222325n;
  for (let i = 0; i < HTML_B64.length; i++) {
    h ^= BigInt(HTML_B64.charCodeAt(i));
    h = (h * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  htmlEtag = '"sg-' + HTML_B64.length + "-" + h.toString(16).padStart(16, "0") + '"';
  return htmlEtag;
}
function etagMatches(header, etag) {
  if (!header) return false;
  return header.split(",").some((t) => {
    const v = t.trim().replace(/^W\//, "");
    return v === "*" || v === etag;
  });
}
const SEC = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
};
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...SEC, ...headers },
  });
}
function htmlPage(body, status = 200) {
  return new Response("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">" +
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>拾光 · 提醒确认</title>" +
    // 确认页是独立文档，自带同值语义令牌（2026-12-25 收编）；邮件 HTML 不支持 CSS 变量，保持写死。
    "<style>:root{--canvas:#f4f7f5;--ink:#1A1A1A;--card:rgba(255,251,242,.9);--line:rgba(26,26,26,.08);--muted:#4A5A58;--line-strong:rgba(26,26,26,.15);--surface-solid:#fff}" +
    "body{font-family:system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;background:var(--canvas);color:var(--ink);" +
    "display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:20px;box-sizing:border-box}" +
    ".card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:28px;max-width:420px;width:100%;text-align:center}" +
    "h1{font-size:20px;margin:0 0 8px}p{color:var(--muted);line-height:1.7;margin:8px 0}" +
    "button{font-size:16px;padding:12px 28px;border-radius:999px;border:1px solid var(--line-strong);background:var(--surface-solid);cursor:pointer;margin-top:14px}" +
    "</style></head><body><main class=\"card\">" + body + "</main></body></html>", {
    status,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", ...SEC,
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" },
  });
}
const escHtml = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const escMd = (s) => String(s == null ? "" : s).replace(/([\\`*_{}\[\]()#+\-.!|>])/g, "\\$1");

/* ---------- 日期（Asia/Shanghai，固定 UTC+8，中国无夏令时） ---------- */
function isRealDate(d) {
  if (typeof d !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(d)) return false;
  const t = Date.parse(d + "T00:00:00Z");
  return !isNaN(t) && new Date(t).toISOString().slice(0, 10) === d;
}
function shParts(now = Date.now()) {
  const d = new Date(now + 8 * 3600e3);
  const date = d.toISOString().slice(0, 10);
  return { date, hour: d.getUTCHours(), minute: d.getUTCMinutes(), minutes: d.getUTCHours() * 60 + d.getUTCMinutes() };
}
const shToday = (now = Date.now()) => shParts(now).date;
function addDays(dateStr, n) {
  return new Date(Date.parse(dateStr + "T00:00:00Z") + n * 864e5).toISOString().slice(0, 10);
}
function daysBetween(fromDate, toDate) {
  return Math.round((Date.parse(toDate + "T00:00:00Z") - Date.parse(fromDate + "T00:00:00Z")) / 864e5);
}
// 上海墙上时间 -> epoch ms
function shWallToEpoch(dateStr, hh, mm) {
  return Date.parse(dateStr + "T00:00:00Z") + (hh * 60 + mm) * 60e3 - 8 * 3600e3;
}
function parseQuiet(q) {
  const m = typeof q === "string" && q.match(/^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$/);
  if (!m) return null;
  const start = +m[1] * 60 + +m[2], end = +m[3] * 60 + +m[4];
  if (start === end) return null;
  return { start, end, endH: +m[3], endM: +m[4] };
}
function inQuiet(now, quiet) {
  const q = parseQuiet(quiet);
  if (!q) return false;
  const t = shParts(now).minutes;
  return q.start > q.end ? (t >= q.start || t < q.end) : (t >= q.start && t < q.end);
}
// 若 now 处于免打扰或上海时间未到 08:00，返回最早可发送时刻；否则返回 now。
// 免打扰不绕过：逾期/当天也合并到免打扰结束（默认 08:00）。
function earliestSendAt(now, quiet) {
  let at = now;
  const p = shParts(now);
  if (p.minutes < 8 * 60) at = Math.max(at, shWallToEpoch(p.date, 8, 0));
  if (inQuiet(now, quiet)) {
    const q = parseQuiet(quiet);
    let end = shWallToEpoch(p.date, q.endH, q.endM);
    if (end <= now) end = shWallToEpoch(addDays(p.date, 1), q.endH, q.endM);
    at = Math.max(at, end);
  }
  return at;
}
function adjustForQuiet(ts, quiet) {
  // 重试时刻落入免打扰/清晨 08:00 前，顺延到可发送时刻。
  return earliestSendAt(ts, quiet);
}
function bucketOf(daysLeft) {
  if (daysLeft == null || isNaN(daysLeft)) return "other";
  if (daysLeft < 0) return "overdue";
  if (daysLeft === 0) return "0";
  if (daysLeft <= 1) return "1";
  if (daysLeft <= 7) return "7";
  if (daysLeft <= 30) return "30";
  return "other";
}
function nodeLabel(node) {
  return node === "overdue" ? "已逾期" : node === "0" ? "今天到期" : node === "1" ? "明天到期" : node + " 天后到期";
}
function daysText(daysLeft) {
  if (daysLeft < 0) return "已逾期 " + (-daysLeft) + " 天";
  if (daysLeft === 0) return "今天到期";
  if (daysLeft === 1) return "明天到期";
  return daysLeft + " 天后到期";
}

/* ---------- 密码学小工具 ---------- */
function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function randHex(n = 32) {
  const a = new Uint8Array(n); crypto.getRandomValues(a); return hex(a.buffer);
}
async function sha256(s) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(s))); }
async function pbkdf2(pass, saltHex, rounds = 100000) {
  const salt = new Uint8Array(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: rounds }, key, 256);
  return hex(bits);
}
function safeEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || !a.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function b64url(bytes) {
  let s = ""; const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  const s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "=".repeat((4 - s.length % 4) % 4));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}
async function hmacB64(secret, data) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}
function maskId(v) {
  const s = String(v == null ? "" : v).trim();
  if (!s) return "";
  if (s.includes("***")) return s.slice(0, 60);
  if (s.length <= 4) return "***";
  return s.slice(0, 2) + "***" + s.slice(-2);
}
async function fetchTimeout(url, opts = {}, ms = 10000) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), ms);
  try { return await fetch(url, { ...opts, signal: ctl.signal }); }
  finally { clearTimeout(timer); }
}
const isPlainObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const truthy = (v) => v === true || v === 1 || v === "1" || v === "true";

/* ---------- D1 初始化与迁移 ---------- */
const initedDbs = new WeakSet();
async function initDb(db) {
  if (initedDbs.has(db)) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_settings (k TEXT PRIMARY KEY, v TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_sessions (token_hash TEXT PRIMARY KEY, expires_at INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_items (
      id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, expiry TEXT NOT NULL,
      advance_days TEXT, done INTEGER DEFAULT 0, meta TEXT DEFAULT '{}',
      created_at INTEGER, updated_at INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT, kind TEXT, message TEXT, created_at INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT, kind TEXT NOT NULL,
      channel TEXT, node TEXT, result TEXT, bucket TEXT, created_at INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_deliveries (
      id TEXT PRIMARY KEY, item_id TEXT NOT NULL, node TEXT NOT NULL, node_date TEXT DEFAULT '',
      expiry TEXT NOT NULL, channel TEXT NOT NULL, idempotency_key TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER DEFAULT 0, escalated INTEGER DEFAULT 0,
      next_attempt_at INTEGER, last_attempt_at INTEGER, sent_at INTEGER, acked_at INTEGER,
      last_error TEXT, created_at INTEGER, updated_at INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_acks (
      item_id TEXT NOT NULL, node TEXT NOT NULL, node_date TEXT DEFAULT '', expiry TEXT NOT NULL,
      source TEXT, acked_at INTEGER, PRIMARY KEY(item_id, node, node_date, expiry))`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_channel_health (
      channel TEXT PRIMARY KEY, last_success_at INTEGER, last_failure_at INTEGER,
      last_error TEXT, consecutive_failures INTEGER DEFAULT 0, updated_at INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_locks (
      name TEXT PRIMARY KEY, owner TEXT, locked_until INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sg_login_lock (
      id INTEGER PRIMARY KEY CHECK(id=1), n INTEGER NOT NULL DEFAULT 0, until INTEGER NOT NULL DEFAULT 0)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_sg_items_expiry ON sg_items(expiry)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_sg_deliveries_item ON sg_deliveries(item_id, expiry)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_sg_deliveries_due ON sg_deliveries(status, next_attempt_at)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_sg_events_item ON sg_events(item_id, id)`),
  ]);
  // 旧表补列（已存在则忽略错误）
  for (const sql of [
    "ALTER TABLE sg_sessions ADD COLUMN remember INTEGER DEFAULT 1",
    "ALTER TABLE sg_sessions ADD COLUMN created_at INTEGER",
    "ALTER TABLE sg_sessions ADD COLUMN last_renewed_at INTEGER",
    "ALTER TABLE sg_items ADD COLUMN deleted_at INTEGER",
    "ALTER TABLE sg_items ADD COLUMN is_example INTEGER DEFAULT 0",
  ]) { try { await db.prepare(sql).run(); } catch {} }
  await migrateV29(db);
  await cleanupExamples(db);
  // 登录锁定计数迁到 sg_login_lock 单行表（原子自增，见登录路由）：
  // 旧 login_fails JSON 只作一次性种子（保住正在生效的锁定），迁完删旧键防陈旧值回滚误锁。
  try {
    let seed = { n: 0, until: 0 };
    try { seed = { ...seed, ...JSON.parse((await getSetting(db, "login_fails")) || "{}") }; } catch {}
    await db.prepare("INSERT OR IGNORE INTO sg_login_lock(id,n,until) VALUES(1,?,?)")
      .bind(Number(seed.n) || 0, Number(seed.until) || 0).run();
    await db.prepare("DELETE FROM sg_settings WHERE k='login_fails'").run();
  } catch {}
  initedDbs.add(db);
}
// 正式版已移除示例数据功能：旧库里标了 is_example 的测试行在初始化时一次性清掉
// （含其投递/确认记录与示例事件），用户自己添加的事项与口令不受影响。
async function cleanupExamples(db) {
  try {
    const { results } = await db.prepare("SELECT id FROM sg_items WHERE is_example=1").all();
    for (const r of results) {
      await db.batch([
        db.prepare("DELETE FROM sg_deliveries WHERE item_id=?").bind(r.id),
        db.prepare("DELETE FROM sg_acks WHERE item_id=?").bind(r.id),
        db.prepare("DELETE FROM sg_items WHERE id=?").bind(r.id),
      ]);
    }
    await db.prepare("DELETE FROM sg_events WHERE kind IN ('examples_seeded','examples_cleared')").run();
  } catch {}
}
async function getSetting(db, k) {
  const r = await db.prepare("SELECT v FROM sg_settings WHERE k=?").bind(k).first();
  return r ? r.v : null;
}
async function setSetting(db, k, v) {
  await db.prepare("INSERT INTO sg_settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(k, v).run();
}
// 事件：只记类型/渠道/节点/结果/区间。调用方不得把名称、备注、口令、脱敏原文传进来。
function eventStmt(db, itemId, kind, opts = {}) {
  return db.prepare("INSERT INTO sg_events(item_id,kind,channel,node,result,bucket,created_at) VALUES(?,?,?,?,?,?,?)")
    .bind(itemId || null, kind, opts.channel || null, opts.node || null, opts.result || null, opts.bucket || null, Date.now());
}
// 多条事件一条多行 INSERT（分片守 D1 单语句绑定参数上限），返回语句数组供 batch。
function eventStmts(db, rows) {
  const stmts = [], now = Date.now();
  for (let i = 0; i < rows.length; i += 12) {
    const part = rows.slice(i, i + 12), params = [];
    for (const [itemId, kind, opts = {}] of part)
      params.push(itemId || null, kind, opts.channel || null, opts.node || null, opts.result || null, opts.bucket || null, now);
    stmts.push(db.prepare("INSERT INTO sg_events(item_id,kind,channel,node,result,bucket,created_at) VALUES " +
      part.map(() => "(?,?,?,?,?,?,?)").join(",")).bind(...params));
  }
  return stmts;
}
async function event(db, itemId, kind, opts = {}) {
  try { await eventStmt(db, itemId, kind, opts).run(); }
  catch (e) { console.log(JSON.stringify({ level: "warn", message: "event write failed", kind })); }
}
// WHERE id IN (...) 分片语句（守 D1 绑定参数上限）；sql 须含 {IN} 占位与前置参数。
function inStmts(db, sql, headParams, ids) {
  const stmts = [];
  for (let i = 0; i < ids.length; i += 80) {
    const part = ids.slice(i, i + 80);
    stmts.push(db.prepare(sql.replace("{IN}", part.map(() => "?").join(","))).bind(...headParams, ...part));
  }
  return stmts;
}
function normalizeAdvance(v) {
  if (v == null || v === "") return null;
  const s = String(v).trim();
  if (ADVANCE_OPTIONS.includes(s)) return s;
  const parts = s.split(/[,，\s]+/).filter(Boolean).map(Number).filter((n) => Number.isInteger(n) && n >= 0);
  if (!parts.length) return null;
  if (parts.some((n) => n > 7)) return "30,7,1,0";
  if (parts.some((n) => n > 1)) return "7,1,0";
  return "0";
}
async function migrateV29(db) {
  if (await getSetting(db, "v29_migrated")) return;
  // 旧 sg_logs 的 message 含事项名称，按 v2.9 事件隐私口径一次性清除；新事件进 sg_events。
  try { await db.prepare("DELETE FROM sg_logs").run(); } catch {}
  const { results } = await db.prepare("SELECT id,advance_days,meta FROM sg_items").all();
  for (const r of results) {
    let meta = {}; try { meta = JSON.parse(r.meta || "{}"); } catch {}
    if (meta.account_id) meta.account_id = maskId(meta.account_id);
    if (meta.instance_id) meta.instance_id = maskId(meta.instance_id);
    meta = normalizeLegacyMeta(meta);
    // 不按名称/备注猜示例：is_example 只认旧库已标记的值（cleanupExamples 据此清理），
    // 名称含「示例」的真实事项绝不误删。
    await db.prepare("UPDATE sg_items SET advance_days=?,meta=? WHERE id=?")
      .bind(normalizeAdvance(r.advance_days), JSON.stringify(meta), r.id).run();
  }
  if (!(await getSetting(db, "ack_secret"))) await setSetting(db, "ack_secret", randHex(32));
  await setSetting(db, "v29_migrated", String(Date.now()));
}
async function ackSecret(db) {
  let s = await getSetting(db, "ack_secret");
  if (!s) { s = randHex(32); await setSetting(db, "ack_secret", s); }
  return s;
}

/* ---------- 口令与会话 ---------- */
// Passphrase reset via Cloudflare environment variable (not via the page):
// set RESET_PASSPHRASE (>=6 chars) in Pages Settings > Variables and secrets,
// redeploy/restart, and the next API request resets the stored credential to
// that value, clears sessions and login-failure lockout, and rotates the ack
// signing secret (old ack links die). Removing the variable afterwards keeps
// the new passphrase; setting it again (even same value) resets again. Only a
// salted PBKDF2 marker of the value is stored, never the value itself (a fast
// unsalted hash would let a leaked D1 be brute-forced offline). A legacy
// SHA-256 marker matching the current value is upgraded in place without
// resetting the credential or clearing sessions.
const resetMarkerCleared = new WeakSet(); // 本 isolate 已确认标记清除，避免每请求一条 DELETE
async function applyResetPassphrase(env, db) {
  const reset = typeof env.RESET_PASSPHRASE === "string" ? env.RESET_PASSPHRASE : "";
  if (!reset) {
    // 变量增删都伴随重新部署（新 isolate），本 isolate 清过一次即可；
    // 变量在时走下面分支并撤销此标记，移除后首个请求仍会真删。
    if (!resetMarkerCleared.has(db)) {
      await db.prepare("DELETE FROM sg_settings WHERE k='reset_marker'").run();
      resetMarkerCleared.add(db);
    }
    return false;
  }
  resetMarkerCleared.delete(db);
  if (reset.length < 6) {
    console.log(JSON.stringify({ level: "warn", message: "RESET_PASSPHRASE shorter than 6 chars, ignored" }));
    return false;
  }
  const stored = await getSetting(db, "reset_marker");
  if (stored) {
    let m = null; try { m = JSON.parse(stored); } catch {}
    if (m && m.salt && m.hash) {
      if (safeEq(await pbkdf2("sg-reset:" + reset, m.salt), m.hash)) return true;
    } else if (safeEq(stored, await sha256("sg-reset:" + reset))) {
      // 旧版无盐 SHA-256 标记与当前变量一致：只原地升级标记强哈希，
      // 不重置口令、不清会话（变量未变就不该惊动已登录设备）。
      const ms = randHex(16);
      await setSetting(db, "reset_marker",
        JSON.stringify({ salt: ms, hash: await pbkdf2("sg-reset:" + reset, ms) }));
      return true;
    }
  }
  const salt = randHex(16);
  const cred = JSON.stringify({ salt, hash: await pbkdf2(reset, salt) });
  const markerSalt = randHex(16);
  const marker = JSON.stringify({ salt: markerSalt, hash: await pbkdf2("sg-reset:" + reset, markerSalt) });
  await db.batch([
    db.prepare("INSERT INTO sg_settings(k,v) VALUES('pass_cred',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(cred),
    db.prepare("DELETE FROM sg_settings WHERE k IN ('pass_hash','pass_salt')"),
    db.prepare("INSERT INTO sg_settings(k,v) VALUES('reset_marker',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(marker),
    db.prepare("INSERT INTO sg_login_lock(id,n,until) VALUES(1,0,0) ON CONFLICT(id) DO UPDATE SET n=0,until=0"),
    db.prepare("DELETE FROM sg_settings WHERE k='login_fails'"),
    db.prepare("INSERT INTO sg_settings(k,v) VALUES('ack_secret',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(randHex(32)),
    db.prepare("DELETE FROM sg_sessions"),
  ]);
  await event(db, null, "passphrase_reset", { result: "ok" });
  return true;
}
function cookie(req, name) {
  const c = req.headers.get("cookie") || "";
  const m = c.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return m ? m[1] : null;
}
function sessionCookie(token, remember) {
  const base = `sg_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/`;
  return remember ? base + `; Max-Age=${30 * 86400}` : base; // 不记住：session cookie，无 Max-Age
}
// 返回会话行或 null；记住登录的有效请求按节流滑动续期（DB + Cookie），续期 cookie 放 ctx.renewCookie。
async function authSession(req, db, ctx) {
  const t = cookie(req, "sg_session");
  if (!t) return null;
  const h = await sha256(t);
  const r = await db.prepare("SELECT token_hash,expires_at,remember,created_at,last_renewed_at FROM sg_sessions WHERE token_hash=?").bind(h).first();
  if (!r || r.expires_at <= Date.now()) {
    if (r) await db.prepare("DELETE FROM sg_sessions WHERE token_hash=?").bind(h).run();
    return null;
  }
  r.remember = !!r.remember;
  if (r.remember) {
    const now = Date.now();
    const lastRenewed = r.last_renewed_at || r.created_at || 0;
    if (now - lastRenewed >= RENEW_THROTTLE_MS || r.expires_at - now < REMEMBER_MS - 864e5) {
      const expires = now + REMEMBER_MS;
      await db.prepare("UPDATE sg_sessions SET expires_at=?,last_renewed_at=? WHERE token_hash=?").bind(expires, now, h).run();
      r.expires_at = expires; r.last_renewed_at = now;
      if (ctx) ctx.renewCookie = sessionCookie(t, true);
    }
  }
  return r;
}
async function newSession(db, remember) {
  const t = randHex(32), now = Date.now();
  const expires = now + (remember ? REMEMBER_MS : SESSION_MS);
  await db.prepare("INSERT INTO sg_sessions(token_hash,expires_at,remember,created_at,last_renewed_at) VALUES(?,?,?,?,?)")
    .bind(await sha256(t), expires, remember ? 1 : 0, now, now).run();
  return { cookie: sessionCookie(t, remember), expires_at: expires };
}

/* ---------- 提醒设置与渠道配置 ---------- */
const WEBHOOK_PLATFORMS = { feishu: "feishu", lark: "feishu", "飞书": "feishu", wecom: "wecom", wechat_work: "wecom", "企业微信": "wecom", "企微": "wecom", generic: "generic", "通用": "generic" };
function normalizePlatform(v) {
  if (v == null || v === "") return "generic";
  return WEBHOOK_PLATFORMS[String(v).trim().toLowerCase()] || WEBHOOK_PLATFORMS[String(v).trim()] || null;
}
/* 四渠道字段单一数据源：默认值/存取/环境兜底/必填缺失/脱敏回显/保存校验
   全部由这张表驱动，新增或改字段只改这里。
   secret=密钥（永不回显，只暴露 *_configured，保存留空不改）；
   out=回显形态 plain 原样 / masked 掩码 / configured 只报已保存；
   env=Cloudflare 环境变量兜底名（页面填写优先）；missing=未配置时报的缺失名；
   kind=保存校验：cred 通用凭证（trim、限长）/ platform / url / webhook-secret
   （后三者是 Webhook 历史形态：url trim+https、secret 不 trim 且 "***" 表示不改）。 */
const CHANNEL_FIELDS = {
  telegram: [
    { name: "bot_token", env: "TELEGRAM_BOT_TOKEN", secret: true, required: true, kind: "cred" },
    { name: "chat_id", env: "TELEGRAM_CHAT_ID", required: true, kind: "cred", out: "plain" },
    { name: "webhook_secret", env: "TELEGRAM_WEBHOOK_SECRET", secret: true, kind: "cred" },
  ],
  qq: [
    { name: "endpoint", env: "QQ_BOT_ENDPOINT", required: true, kind: "cred", out: "masked",
      validate: (v) => !v || validWebhookUrl(v), validateError: "QQ 发送端点地址不合法（需 https:// 开头）" },
    { name: "token", env: "QQ_BOT_TOKEN", secret: true, required: true, kind: "cred" },
    { name: "target_id", env: "QQ_TARGET_ID", required: true, kind: "cred", out: "plain" },
    { name: "webhook_secret", env: "QQ_WEBHOOK_SECRET", secret: true, kind: "cred" },
  ],
  email: [
    { name: "api_key", env: "RESEND_API_KEY", secret: true, required: true, kind: "cred" },
    { name: "from", env: "EMAIL_FROM", required: true, kind: "cred", out: "plain",
      validate: (v) => !v || v.includes("@"), validateError: "邮件地址格式不对：from" },
    { name: "to", env: "EMAIL_TO", required: true, kind: "cred", out: "plain",
      validate: (v) => !v || v.includes("@"), validateError: "邮件地址格式不对：to" },
  ],
  webhook: [
    { name: "platform", kind: "platform", out: "plain", default: "generic" },
    { name: "url", required: true, missing: "webhook_url", kind: "url", out: "masked" },
    { name: "secret", env: "WEBHOOK_SECRET", secret: true, kind: "webhook-secret", outName: "signature_configured" },
  ],
};
const channelFieldNames = (ch) => CHANNEL_FIELDS[ch].map((f) => f.name);
function defaultInternalPrefs() {
  const channels = {};
  for (const ch of CHANNELS) {
    channels[ch] = { enabled: true };
    for (const f of CHANNEL_FIELDS[ch]) channels[ch][f.name] = f.default || "";
  }
  return { advance: DEFAULT_PREFS.advance, overdue_daily: true, quiet: DEFAULT_PREFS.quiet, in_app: true, channels };
}
function parsePrefs(raw) {
  const p = defaultInternalPrefs();
  if (!isPlainObj(raw)) raw = {};
  if (typeof raw.overdue_daily === "boolean") p.overdue_daily = raw.overdue_daily;
  if (raw.advance === "" && p.overdue_daily) p.advance = ""; // 只留逾期后每日
  else if (raw.advance) p.advance = normalizeAdvance(raw.advance) || DEFAULT_PREFS.advance;
  if (typeof raw.quiet === "string" && raw.quiet) p.quiet = parseQuiet(raw.quiet) ? raw.quiet : DEFAULT_PREFS.quiet;
  else if (raw.quiet === "" && raw.channels) p.quiet = ""; // v2.9 后显式清空 = 关闭免打扰；旧版空值视为未设置走默认
  if (typeof raw.in_app === "boolean") p.in_app = raw.in_app; // 应用内通知基础层，默认开
  if (isPlainObj(raw.channels)) {
    for (const ch of CHANNELS) {
      const c = raw.channels[ch];
      if (typeof c === "boolean") p.channels[ch].enabled = c;
      else if (isPlainObj(c)) {
        if (typeof c.enabled === "boolean") p.channels[ch].enabled = c.enabled;
        for (const f of CHANNEL_FIELDS[ch]) {
          if (f.kind === "platform") p.channels[ch].platform = normalizePlatform(c.platform) || "generic";
          else if (typeof c[f.name] === "string") p.channels[ch][f.name] = c[f.name];
        }
      }
    }
  }
  if (isPlainObj(raw.webhook)) { // 兼容把 webhook 放在顶层的旧存法
    const w = raw.webhook;
    if (typeof w.enabled === "boolean") p.channels.webhook.enabled = w.enabled;
    if (w.platform) p.channels.webhook.platform = normalizePlatform(w.platform) || p.channels.webhook.platform;
    for (const f of CHANNEL_FIELDS.webhook)
      if (f.kind !== "platform" && typeof w[f.name] === "string") p.channels.webhook[f.name] = w[f.name];
  }
  return p;
}
async function loadPrefs(db) {
  let raw = {};
  try { raw = JSON.parse((await getSetting(db, "prefs")) || "{}"); } catch {}
  return parsePrefs(raw);
}
// 渠道凭证：设置页填写存 D1（prefs），Cloudflare 环境变量为兜底；页面填写优先。
// 密钥永不回显到前端，只暴露 *_configured。Webhook 无环境兜底（secret 除外，
// 由发送/回显处按表 env 取），effective 原样返回已存对象。
function effectiveChannel(env, prefs, channel) {
  const c = prefs.channels[channel] || {};
  if (channel === "webhook") return c;
  const eff = {};
  for (const f of CHANNEL_FIELDS[channel]) eff[f.name] = c[f.name] || env[f.env] || "";
  return eff;
}
function channelConfig(env, prefs, channel) {
  const eff = effectiveChannel(env, prefs, channel);
  const missing = CHANNEL_FIELDS[channel]
    .filter((f) => f.required && !eff[f.name])
    .map((f) => f.missing || f.env);
  return { enabled: !!prefs.channels[channel].enabled, configured: missing.length === 0, missing };
}
function maskWebhookUrl(url) {
  if (!url) return "";
  try { const u = new URL(url); return u.protocol + "//" + u.host + "/***"; }
  catch { return "***"; }
}
function prefsOut(env, prefs) {
  const channels = {};
  for (const ch of CHANNELS) {
    const cfg = channelConfig(env, prefs, ch);
    const eff = effectiveChannel(env, prefs, ch);
    const out = { enabled: cfg.enabled, configured: cfg.configured, missing: cfg.missing };
    for (const f of CHANNEL_FIELDS[ch]) {
      if (f.secret) out[f.outName || f.name + "_configured"] = !!(eff[f.name] || (f.env && env[f.env]));
      else if (f.out === "masked") out[f.name + "_masked"] = maskWebhookUrl(eff[f.name]);
      else out[f.name] = eff[f.name] || "";
    }
    channels[ch] = out;
  }
  const w = channels.webhook;
  return {
    advance: prefs.advance, overdue_daily: prefs.overdue_daily !== false,
    quiet: prefs.quiet, in_app: prefs.in_app !== false, channels,
    cron_configured: !!env.CRON_SECRET,
    webhook: { enabled: w.enabled, configured: w.configured, platform: w.platform,
      url_masked: w.url_masked, signature_configured: w.signature_configured },
  };
}
// 保存一个渠道的设置（字段表驱动）；返回错误文案或 null。密钥留空 = 不修改
// 已保存值（页面不回显密钥）；非密钥留空 = 清除页面填写值（回落环境兜底）。
function applyChannelPrefs(prefs, ch, v) {
  if (typeof v === "boolean") { prefs.channels[ch].enabled = v; return null; }
  if (!isPlainObj(v)) return "渠道设置格式不对：" + ch;
  const allowed = ["enabled", ...channelFieldNames(ch)];
  for (const k of Object.keys(v))
    if (!allowed.includes(k)) return "字段不在字典内：" + ch + "." + k;
  if (v.enabled !== undefined) {
    if (typeof v.enabled !== "boolean") return "渠道开关格式不对：" + ch;
    prefs.channels[ch].enabled = v.enabled;
  }
  for (const f of CHANNEL_FIELDS[ch]) {
    if (v[f.name] === undefined) continue;
    const raw = v[f.name];
    if (f.kind === "platform") {
      const p = normalizePlatform(raw);
      if (!p) return "Webhook 平台只能是 feishu / wecom / generic";
      prefs.channels[ch].platform = p;
    } else if (f.kind === "url") {
      if (typeof raw !== "string") return "Webhook 地址格式不对";
      const u = raw.trim();
      if (u && !validWebhookUrl(u)) return "Webhook 地址不合法（需 https:// 开头）";
      prefs.channels[ch].url = u;
    } else if (f.kind === "webhook-secret") {
      if (typeof raw !== "string") return "Webhook 密钥格式不对";
      if (raw && raw !== "***") prefs.channels[ch].secret = raw; // 留空/"***"不修改，不 trim
    } else {
      if (typeof raw !== "string") return "渠道配置格式不对：" + ch + "." + f.name;
      const val = raw.trim();
      if (val.length > 1000) return "渠道配置太长：" + ch + "." + f.name;
      if (f.secret && !val) continue;
      if (f.validate && !f.validate(val)) return f.validateError;
      prefs.channels[ch][f.name] = val;
    }
  }
  return null;
}
const channelChanged = (prev, next, ch) =>
  channelFieldNames(ch).some((f) => prev.channels[ch][f] !== next.channels[ch][f]);
function healthStmt(db, channel, ok, errorCode) {
  const now = Date.now();
  return db.prepare(`INSERT INTO sg_channel_health(channel,last_success_at,last_failure_at,last_error,consecutive_failures,updated_at)
    VALUES(?,?,?,?,?,?) ON CONFLICT(channel) DO UPDATE SET
    last_success_at=CASE WHEN excluded.last_success_at IS NOT NULL THEN excluded.last_success_at ELSE sg_channel_health.last_success_at END,
    last_failure_at=CASE WHEN excluded.last_failure_at IS NOT NULL THEN excluded.last_failure_at ELSE sg_channel_health.last_failure_at END,
    last_error=excluded.last_error,
    consecutive_failures=CASE WHEN excluded.last_error IS NULL THEN 0 ELSE sg_channel_health.consecutive_failures+1 END,
    updated_at=excluded.updated_at`)
    .bind(channel, ok ? now : null, ok ? null : now, ok ? null : (errorCode || "failed"), ok ? 0 : 1, now);
}
async function updateHealth(db, channel, ok, errorCode) {
  await healthStmt(db, channel, ok, errorCode).run();
}
async function channelHealth(env, db, prefs) {
  const { results } = await db.prepare("SELECT * FROM sg_channel_health").all();
  const rows = {}; for (const r of results) rows[r.channel] = r;
  const health = {};
  for (const ch of CHANNELS) {
    const cfg = channelConfig(env, prefs, ch);
    const r = rows[ch] || {};
    let status;
    if (!cfg.enabled) status = "disabled";
    else if (!cfg.configured) status = "unconfigured";
    else if (r.last_failure_at && (!r.last_success_at || r.last_failure_at > r.last_success_at)) status = "failed";
    else if (r.last_success_at) status = "ok";
    else status = "unknown";
    health[ch] = {
      enabled: cfg.enabled, configured: cfg.configured, missing: cfg.missing, status,
      last_success_at: r.last_success_at || null, last_failure_at: r.last_failure_at || null,
      last_error: status === "failed" ? (r.last_error || null) : null,
      consecutive_failures: r.consecutive_failures || 0,
    };
  }
  // 全失败红标：某事项某节点全部投递已终局失败（dead/unconfigured）且无一送达/确认，
  // 或所有已启用且已配置的渠道最近一次都失败。
  let allFailed = false;
  const { results: recent } = await db.prepare(
    "SELECT item_id,node,node_date,expiry,status FROM sg_deliveries ORDER BY updated_at DESC LIMIT 400").all();
  const groups = {};
  for (const d of recent) {
    const k = [d.item_id, d.node, d.node_date, d.expiry].join("|");
    (groups[k] = groups[k] || []).push(d.status);
  }
  for (const statuses of Object.values(groups)) {
    if (statuses.length && statuses.every((s) => s === "dead" || s === "unconfigured") &&
        statuses.some((s) => s === "dead")) { allFailed = true; break; }
  }
  const active = CHANNELS.filter((ch) => health[ch].enabled && health[ch].configured);
  if (active.length && active.every((ch) => health[ch].status === "failed")) allFailed = true;
  let overall = "ok";
  if (allFailed) overall = "failed";
  else if (CHANNELS.some((ch) => health[ch].status === "failed")) overall = "degraded";
  else if (CHANNELS.some((ch) => health[ch].status === "unconfigured")) overall = "unconfigured";
  else if (CHANNELS.some((ch) => health[ch].status === "unknown")) overall = "unknown";
  health.overall = overall;
  health.red = overall === "failed";
  return health;
}

/* ---------- 事项字段字典（严格白名单） ---------- */
const CYCLE_VALUES = ["月付", "季付", "年付", "一次性", "其他"];
const AUTO_RENEW_VALUES = ["已开", "未开", "不适用"];
const RENEWAL_VALUES = ["手动", "自动", "终止"];
// kind: text | date | enum | amount | url | mask
const FIELD_DEFS = {
  subscription: {
    provider: { kind: "text", required: true, max: 120, label: "服务商" },
    plan: { kind: "text", max: 60, label: "套餐" },
    cycle: { kind: "enum", values: CYCLE_VALUES, required: true, label: "计费周期" },
    amount: { kind: "amount", label: "金额" },
    auto_renew: { kind: "enum", values: AUTO_RENEW_VALUES, label: "自动续费" },
    account_id: { kind: "mask", max: 120, label: "账号标识" },
    management_url: { kind: "url", max: 500, label: "管理链接" },
    trial_end: { kind: "date", label: "试用结束日" },
  },
  domain: {
    registrar: { kind: "text", required: true, max: 120, label: "注册商" },
    dns: { kind: "text", max: 120, label: "DNS 服务商" },
    registered_on: { kind: "date", label: "注册日", notAfterExpiry: true },
    auto_renew: { kind: "enum", values: AUTO_RENEW_VALUES, label: "自动续费" },
    management_url: { kind: "url", max: 500, label: "管理链接" },
    ssl_expiry: { kind: "date", label: "SSL 证书到期日" },
    rdap_expiry: { kind: "date", label: "域名注册到期（自动查）" },
    checked_at: { kind: "date", label: "上次自动核查" },
  },
  server: {
    provider: { kind: "text", required: true, max: 120, label: "服务商" },
    region: { kind: "text", max: 60, label: "区域" },
    spec: { kind: "text", max: 120, label: "配置摘要" },
    instance_id: { kind: "mask", max: 120, label: "实例标识" },
    cycle: { kind: "enum", values: CYCLE_VALUES, required: true, label: "计费周期" },
    amount: { kind: "amount", label: "金额" },
    auto_renew: { kind: "enum", values: AUTO_RENEW_VALUES, label: "自动续费" },
    management_url: { kind: "url", max: 500, label: "管理链接" },
  },
  contract: {
    party: { kind: "text", required: true, max: 120, label: "合同方" },
    contract_no: { kind: "text", max: 120, label: "合同编号" },
    renewal_method: { kind: "enum", values: RENEWAL_VALUES, label: "续约方式" },
    owner: { kind: "text", max: 60, label: "负责人" },
    attachment_location: { kind: "text", max: 200, label: "附件存放位置" },
    signed_on: { kind: "date", label: "签署日", notAfterExpiry: true },
    cancel_deadline: { kind: "date", label: "取消截止日" },
    amount: { kind: "amount", label: "金额" },
  },
};
// 旧版 meta 字段兼容：映射到新字典或作为 legacy 字段保留（仍校验长度），字典外一律拒绝。
const LEGACY_FIELDS = {
  subscription: { price_history: { kind: "text", max: 500, label: "价格历史" } },
  domain: { domain: { kind: "domain_name", label: "域名" }, renew_price: { kind: "amount", label: "续费价" } },
  server: { policy: { kind: "text", max: 200, label: "续费或停服策略" } },
  contract: { cycle: { kind: "text", max: 60, label: "周期" }, attachment: { kind: "attachment", max: 200, label: "附件入口" } },
};
function normalizeLegacyMeta(meta) {
  const m = { ...meta };
  if (m.auto_renew === "开" || m.auto_renew === "自动") m.auto_renew = "已开";
  if (m.auto_renew === "关" || m.auto_renew === "手动") m.auto_renew = "未开";
  if (m.cycle === "每月" || m.cycle === "月") m.cycle = "月付";
  if (m.cycle === "每季" || m.cycle === "季" || m.cycle === "季度") m.cycle = "季付";
  if (m.cycle === "每年" || m.cycle === "年") m.cycle = "年付";
  if (m.cycle === "一次" || m.cycle === "一次性付清") m.cycle = "一次性";
  if (m.attachment && !m.attachment_location) m.attachment_location = m.attachment;
  delete m.attachment;
  return m;
}
function normalizeDomainName(v) {
  let s = String(v == null ? "" : v).trim().toLowerCase();
  s = s.replace(/^https?:\/\//, "").split("/")[0].split("?")[0].split(":")[0].replace(/\.$/, "");
  if (!/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(s)) return null;
  return s;
}
function validateFieldValue(field, def, value, expiry) {
  // 返回 {value}（undefined 表示清空）或 {error}
  if (value == null || (typeof value === "string" && value.trim() === "")) {
    if (def.required) return { error: def.label + "不能为空", field };
    return { value: undefined };
  }
  if (def.kind === "date") {
    let s = String(value).trim();
    if (/^\d{4}-\d{2}-\d{2}T/.test(s)) s = s.slice(0, 10); // checked_at 兼容 ISO 时间
    if (!isRealDate(s)) return { error: def.label + "日期格式不对", field };
    if (def.notAfterExpiry && expiry && s > expiry) return { error: def.label + "不能晚于到期日", field };
    return { value: s };
  }
  if (def.kind === "enum") {
    let s = String(value).trim();
    if (field === "auto_renew") { if (s === "开") s = "已开"; if (s === "关") s = "未开"; }
    if (field === "cycle") { if (s === "每月") s = "月付"; if (s === "每季" || s === "季度") s = "季付"; if (s === "每年") s = "年付"; if (s === "一次") s = "一次性"; }
    if (!def.values.includes(s)) return { error: def.label + "只能是：" + def.values.join(" / "), field };
    return { value: s };
  }
  if (def.kind === "amount") {
    if (typeof value === "number") {
      if (!isFinite(value) || value < 0) return { error: def.label + "不能是负数", field };
      return { value };
    }
    const s = String(value).trim();
    if (s.length > 60) return { error: def.label + "太长了", field };
    if (/^-\d/.test(s)) return { error: def.label + "不能是负数", field };
    return { value: s };
  }
  if (def.kind === "url") {
    const s = String(value).trim();
    if (s.length > (def.max || 500)) return { error: def.label + "太长了", field };
    let u; try { u = new URL(s); } catch { return { error: def.label + "不是合法链接", field }; }
    if (u.protocol !== "http:" && u.protocol !== "https:") return { error: def.label + "只能是 http(s) 链接", field };
    if (u.username || u.password) return { error: def.label + "不能带账号密码", field };
    return { value: s };
  }
  if (typeof value !== "string" && typeof value !== "number") return { error: def.label + "格式不对", field };
  const s = String(value).trim();
  if (s.length > (def.max || 120)) return { error: def.label + "太长了（最多 " + (def.max || 120) + " 字）", field };
  if (def.kind === "mask") return { value: maskId(s) }; // 只存脱敏形，原文不落库、不进通知
  return { value: s };
}
// 校验并归一化事项。existing 为编辑时的旧行（合并后整体校验）；返回 {item} 或 {error,field}
function cleanItem(body, existing) {
  if (!isPlainObj(body)) return { error: "请求格式不对" };
  const type = body.type != null ? body.type : (existing ? existing.type : null);
  if (!TYPES.includes(type)) return { error: "事项类型不对", field: "type" };
  const defs = FIELD_DEFS[type], legacy = LEGACY_FIELDS[type] || {};
  const COMMON = ["name", "type", "expiry", "advance_days", "note", "meta"];
  // 收集字段：meta 与顶层都可（顶层优先），旧字段映射，字典外拒绝
  const provided = {};
  const collect = (src, fromMeta) => {
    for (const [k, v] of Object.entries(src)) {
      if (fromMeta && (k === "note")) { provided.note = v; continue; }
      if (!fromMeta && COMMON.includes(k)) continue;
      if (k in defs) { provided[k] = v; continue; }
      if (k in legacy) {
        if (legacy[k].kind === "domain_name") provided.__domain = v;
        else if (legacy[k].kind === "attachment") provided.attachment_location = v;
        else provided[k] = v;
        continue;
      }
      return { error: "字段不在" + TYPE_LABEL[type] + "字典内：" + k, field: k };
    }
    return null;
  };
  if (body.meta != null) {
    if (!isPlainObj(body.meta)) return { error: "meta 格式不对", field: "meta" };
    const e = collect(body.meta, true); if (e) return e;
  }
  const e2 = collect(body, false); if (e2) return e2;

  let existingMeta = {};
  if (existing) { try { existingMeta = normalizeLegacyMeta(JSON.parse(existing.meta || "{}")); } catch {} }
  const sameType = existing && existing.type === type;
  const meta = {};
  // 先放旧值（同类型才保留），再用本次提供的值覆盖；最终逐字段校验
  const merged = {};
  if (sameType) for (const k of [...Object.keys(defs), ...Object.keys(legacy)]) {
    if (k === "domain" || k === "attachment") continue;
    if (existingMeta[k] !== undefined) merged[k] = existingMeta[k];
  }
  Object.assign(merged, provided);
  const nameRaw = body.name != null ? body.name : (existing ? existing.name : "");
  if (typeof nameRaw !== "string") return { error: "名称格式不对", field: "name" };
  let name = nameRaw.trim();
  const expiry = body.expiry != null ? String(body.expiry).trim() : (existing ? existing.expiry : "");
  if (!isRealDate(expiry)) return { error: "到期日格式不对", field: "expiry" };
  if (type === "domain") {
    const dom = normalizeDomainName(name) || normalizeDomainName(provided.__domain) ||
      (sameType ? normalizeDomainName(existingMeta.domain) : null);
    if (!dom) return { error: "域名事项的名称要填域名，如 example.com", field: "name" };
    name = dom;
  }
  if ([...name].length < 1 || [...name].length > 60) return { error: "名称要 1–60 字", field: "name" };
  let advance = null;
  const advRaw = body.advance_days !== undefined ? body.advance_days : (existing ? existing.advance_days : null);
  if (advRaw != null && !(typeof advRaw === "string" && advRaw.trim() === "")) {
    if (typeof advRaw !== "string" || !ADVANCE_OPTIONS.includes(advRaw.trim()))
      return { error: "提前提醒只能选 30/7/1/0 节点的组合，或留空跟随全局", field: "advance_days" };
    advance = advRaw.trim();
  }
  const noteRaw = body.note !== undefined ? body.note
    : (provided.note !== undefined ? provided.note : (sameType ? existingMeta.note : undefined));
  let note = "";
  if (noteRaw != null) {
    if (typeof noteRaw !== "string") return { error: "备注格式不对", field: "note" };
    note = noteRaw.trim();
    if ([...note].length > 500) return { error: "备注最多 500 字", field: "note" };
  }
  for (const [field, def] of Object.entries(defs)) {
    const r = validateFieldValue(field, def, merged[field], expiry);
    if (r.error) return r;
    if (r.value !== undefined) meta[field] = r.value;
  }
  for (const [field, def] of Object.entries(legacy)) {
    if (def.kind === "domain_name" || def.kind === "attachment") continue;
    if (merged[field] === undefined) continue;
    const r = validateFieldValue(field, def, merged[field], expiry);
    if (r.error) return r;
    if (r.value !== undefined) meta[field] = r.value;
  }
  if (note) meta.note = note;
  return { type, name, expiry, advance_days: advance, note, meta };
}
function rowOut(r, reminder) {
  let meta = {}; try { meta = normalizeLegacyMeta(JSON.parse(r.meta || "{}")); } catch {}
  if (meta.account_id) meta.account_id = maskId(meta.account_id);
  if (meta.instance_id) meta.instance_id = maskId(meta.instance_id);
  const out = {
    id: r.id, type: r.type, name: r.name, expiry: r.expiry,
    advance_days: r.advance_days || null, done: !!r.done,
    note: meta.note || "", meta,
    deleted_at: r.deleted_at || null,
    created_at: r.created_at, updated_at: r.updated_at,
  };
  if (reminder) out.reminder = reminder;
  return out;
}
async function purgeSoftDeleted(db, now = Date.now()) {
  const { results } = await db.prepare("SELECT id FROM sg_items WHERE deleted_at IS NOT NULL AND deleted_at<=?").bind(now - UNDO_MS).all();
  for (const r of results) {
    await db.batch([
      db.prepare("DELETE FROM sg_deliveries WHERE item_id=?").bind(r.id),
      db.prepare("DELETE FROM sg_acks WHERE item_id=?").bind(r.id),
      db.prepare("DELETE FROM sg_items WHERE id=?").bind(r.id),
    ]);
    await event(db, r.id, "item_purged", { result: "ok" });
  }
  return results.length;
}

/* ---------- 域名核查（RDAP + crt.sh，保留旧逻辑） ---------- */
async function domainCheck(domain) {
  const out = { domain, rdap_expiry: null, registrar: null, ssl_expiry: null, errors: [] };
  const rdapP = (async () => {
    try {
      const r = await fetchTimeout("https://rdap.org/domain/" + encodeURIComponent(domain),
        { headers: { accept: "application/rdap+json" } }, 8000);
      if (r.ok) {
        const d = await r.json();
        const ev = (d.events || []).find((e) => e.eventAction === "expiration");
        if (ev && isRealDate(String(ev.eventDate).slice(0, 10))) out.rdap_expiry = String(ev.eventDate).slice(0, 10);
        const reg = (d.entities || []).find((e) => (e.roles || []).includes("registrar"));
        const fn = reg && reg.vcardArray && reg.vcardArray[1] && reg.vcardArray[1].find((x) => x[0] === "fn");
        if (fn) out.registrar = String(fn[3]).slice(0, 120);
      } else out.errors.push("RDAP 查询失败（" + r.status + "）");
    } catch { out.errors.push("RDAP 查询失败"); }
  })();
  const crtP = (async () => {
    try {
      const r = await fetchTimeout("https://crt.sh/?q=" + encodeURIComponent(domain) + "&output=json", {}, 8000);
      if (r.ok) {
        const arr = await r.json();
        const dates = (Array.isArray(arr) ? arr : []).filter((x) => {
          const names = String(x.name_value || x.common_name || "").toLowerCase().split(/\s+/);
          return names.includes(domain) || names.includes("*." + domain);
        }).map((x) => String(x.not_after || "").slice(0, 10)).filter(isRealDate).sort();
        if (dates.length) out.ssl_expiry = dates[dates.length - 1];
      } else out.errors.push("证书查询失败（" + r.status + "）");
    } catch { out.errors.push("证书查询失败"); }
  })();
  await Promise.all([rdapP, crtP]);
  return out;
}

/* ---------- 签名确认（ack） ---------- */
async function signAckToken(db, payload, secret) {
  const body = b64url(enc.encode(JSON.stringify({ ...payload, exp: Date.now() + ACK_TTL_MS })));
  const sig = await hmacB64(secret || await ackSecret(db), "sg-ack:" + body);
  return body + "." + sig;
}
async function verifyAckToken(db, token) {
  if (typeof token !== "string" || token.length > 2000) return null;
  const [body, sig] = token.split(".");
  if (!body || !sig) return null;
  const expect = await hmacB64(await ackSecret(db), "sg-ack:" + body);
  if (!safeEq(sig, expect)) return null;
  let payload;
  try { payload = JSON.parse(dec.decode(b64urlDecode(body))); } catch { return null; }
  if (!payload || typeof payload.i !== "string" || typeof payload.n !== "string" ||
      !isRealDate(payload.e || "") || typeof payload.exp !== "number") return null;
  if (payload.exp <= Date.now()) return { expired: true, payload };
  return { payload };
}
function publicOrigin(env, req) {
  const configured = env.PUBLIC_BASE_URL || env.APP_BASE_URL;
  if (configured) { try { return new URL(configured).origin; } catch {} }
  if (req) { try { return new URL(req.url).origin; } catch {} }
  return "";
}
async function ackUrlFor(env, db, origin, entry, secret) {
  if (!origin) return "";
  const token = await signAckToken(db, { i: entry.item.id, n: entry.node, e: entry.expiry, d: entry.node_date || "" }, secret);
  return origin + "/ack?token=" + encodeURIComponent(token);
}
// 确认停当前节点：写 sg_acks 并把该节点未终局投递标 acked（重试随之停止）。
async function applyAck(db, itemId, node, expiry, nodeDate, source) {
  const item = await db.prepare("SELECT id,expiry,done,deleted_at FROM sg_items WHERE id=?").bind(itemId).first();
  if (!item || item.deleted_at) return { ok: false, status: 404, error: "事项不存在" };
  if (item.expiry !== expiry) return { ok: false, status: 410, error: "这条提醒已过期（到期日已变更）" };
  let date = nodeDate || "";
  if (node === "overdue" && !date) date = shToday();
  const now = Date.now();
  await db.prepare("INSERT INTO sg_acks(item_id,node,node_date,expiry,source,acked_at) VALUES(?,?,?,?,?,?) ON CONFLICT(item_id,node,node_date,expiry) DO NOTHING")
    .bind(itemId, node, date, expiry, source, now).run();
  let upd = await db.prepare(`UPDATE sg_deliveries SET status='acked',acked_at=?,next_attempt_at=NULL,updated_at=?
    WHERE item_id=? AND node=? AND node_date=? AND expiry=? AND status NOT IN ('acked','dead','cancelled')`)
    .bind(now, now, itemId, node, date, expiry).run();
  if (node === "overdue" && (!upd.meta || upd.meta.changes === 0)) {
    // 昨天的逾期提醒今天才点确认：把此前未确认的逾期投递一并停掉
    await db.prepare(`UPDATE sg_deliveries SET status='acked',acked_at=?,next_attempt_at=NULL,updated_at=?
      WHERE item_id=? AND node='overdue' AND expiry=? AND status NOT IN ('acked','dead','cancelled')`)
      .bind(now, now, itemId, expiry).run();
  }
  await event(db, itemId, "reminder_acked", { node, result: "ok", bucket: bucketOf(daysBetween(shToday(), expiry)) });
  return { ok: true };
}

/* ---------- 通知内容：统一数据模型（四渠道同一数据源，原型 2026-12-23） ----------
   一条提醒只生成一份模型：标题「拾光提醒」+ 状态、事项名、类型、到期日、
   剩余天数、备注、操作 查看/续期/确认知悉。
   电报/QQ 卡片式短消息，邮件完整清单，Webhook JSON 同模型。
   仍不发账号/IP/合同号/附件等专属敏感字段；事件表仍不记名称与备注。 */
// entries: [{item:{id,type,name,expiry,meta?|note?},node,node_date,expiry,days_left,
//            ack_url,view_url,renew_url}]
function fmtDateLong(d) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(d || "");
  return m ? m[1] + " 年 " + Number(m[2]) + " 月 " + Number(m[3]) + " 日" : String(d || "");
}
function remainText(daysLeft) {
  if (daysLeft < 0) return "已逾期 " + (-daysLeft) + " 天";
  if (daysLeft === 0) return "今天到期";
  return "还剩 " + daysLeft + " 天";
}
function itemNote(item) {
  if (!item) return "";
  if (typeof item.note === "string" && item.note.trim()) return item.note.trim();
  try {
    const meta = typeof item.meta === "string" ? JSON.parse(item.meta || "{}") : (item.meta || {});
    return typeof meta.note === "string" ? meta.note.trim() : "";
  } catch { return ""; }
}
function entryModel(e, test) {
  const status = daysText(e.days_left);
  return {
    id: e.item.id, name: e.item.name, type: e.item.type,
    type_label: TYPE_LABEL[e.item.type] || e.item.type,
    expiry: e.expiry, expiry_text: fmtDateLong(e.expiry),
    node: e.node, days_left: e.days_left, status,
    title: "拾光提醒 · " + status, remain_text: remainText(e.days_left),
    note: itemNote(e.item), test: !!test,
    actions: {
      view_url: e.view_url || null, renew_url: e.renew_url || null,
      ack_url: e.ack_url || null,
    },
  };
}
function reminderTitle(entries, test) {
  if (test) return "拾光 · 测试提醒";
  if (entries.length === 1) return entryModel(entries[0]).title;
  return "拾光提醒 · " + entries.length + " 项到期守望";
}
/* 统一渲染层：四渠道只做格式适配，内容全部来自 entryModel 一份模型。
   块结构恒定：● 标题 / 事项名 / 类型·到期·剩余 / 备注 / 操作（查看/续期/确认知悉），
   差异只有转义（纯文本/Markdown/HTML）与加粗记号；邮件 HTML 与 .ics 同模型展开。 */
const ACTIONS = [
  { key: "view", label: "查看" }, { key: "renew", label: "续期" }, { key: "ack", label: "确认知悉" },
];
const actionList = (m) => ACTIONS
  .filter((a) => m.actions[a.key + "_url"])
  .map((a) => ({ ...a, url: m.actions[a.key + "_url"] }));
const entryModels = (entries, test) => entries.map((e) => entryModel(e, test));
function entryLine(m) { // 企微等紧凑清单用的一行式（同模型字段）
  return m.name + " · " + m.type_label + " · 到期 " + m.expiry_text + " · " + m.remain_text;
}
function blockLines(m, format, opts = {}) {
  const esc = format === "markdown" ? escMd : format === "telegram" ? escHtml : (x) => x;
  const bold = format === "markdown" ? (x) => "**" + x + "**"
    : format === "telegram" ? (x) => "<b>" + x + "</b>" : (x) => x;
  const lines = [
    "● " + bold(esc(m.title)) + (m.test ? "（测试示例）" : ""),
    bold(esc(format === "telegram" ? truncText(m.name, 120) : m.name)),
    esc(m.type_label) + " · 到期 " + esc(m.expiry_text) + " · " + esc(m.remain_text),
  ];
  if (m.note) lines.push("备注：" + esc(format === "telegram" ? truncText(m.note, 500) : m.note));
  if (opts.links) {
    if (format === "markdown") {
      const acts = actionList(m).map((a) => "[" + a.label + "](" + a.url + ")");
      if (acts.length) lines.push(acts.join("　"));
    } else for (const a of actionList(m)) lines.push(a.label + "：" + a.url);
  }
  return lines;
}
// 纯文本（QQ 降级/邮件 text/Webhook text）与 Markdown（QQ 卡片/飞书）共用文档骨架：
// 头（测试说明或多项标题）+ 逐项块 + 溢出行 + 页脚（仅纯文本）。
function buildDocument(entries, overflow, test, format, opts = {}) {
  const lines = [];
  const headTitle = format === "markdown"
    ? "**" + escMd(test ? "拾光 · 测试提醒" : reminderTitle(entries, test)) + "**"
    : (test ? "拾光 · 测试提醒" : reminderTitle(entries, test));
  if (test) lines.push(headTitle, "这是一条测试提醒，通道连通正常。下面是新消息格式示例，不是真实事项：", "");
  else if (entries.length !== 1) lines.push(headTitle, "");
  entryModels(entries, test).forEach((m, i) => {
    if (i > 0) lines.push("");
    const links = format === "markdown" ? i >= (opts.buttonRows || 0) : opts.links;
    lines.push(...blockLines(m, format, { links }));
  });
  if (overflow > 0) lines.push("", "……还有 " + overflow + " 项未展开，请打开拾光查看。");
  if (format === "text" && !test) lines.push("", "确认知悉后当前节点不再重复提醒，下一个节点照常守望。");
  return lines.join("\n");
}
function buildText(entries, overflow, test, opts = {}) {
  return buildDocument(entries, overflow, test, "text", { links: opts.links !== false });
}
function buildMarkdown(entries, overflow, test, opts = {}) {
  // opts.buttonRows：前 N 项已有内嵌按钮承担操作，正文不再重复文字链接行
  // （QQ 卡片按钮上限 5 行，超出部分仍保留文字链接，功能不丢）
  return buildDocument(entries, overflow, test, "markdown", { buttonRows: opts.buttonRows || 0 });
}
function emailSubject(entries, overflow, test) {
  // 规范：主题明确标注到期事项数量（单项/多项/测试均标注）
  if (test) return "拾光 · 测试提醒（1 项示例）";
  const total = entries.length + (overflow || 0);
  if (entries.length === 1 && !overflow) return reminderTitle(entries, test) + "（共 1 项）";
  return "拾光提醒 · " + total + " 项到期守望";
}
function buildHtml(entries, overflow, test) {
  // 规范：邮件 HTML 须表格布局 + 内联样式，兼容各邮件客户端（不用 div/ul 布局）
  const btn = (a) => "<a href=\"" + escHtml(a.url) + "\" style=\"display:inline-block;padding:8px 18px;margin:10px 8px 0 0;border-radius:999px;text-decoration:none;font-size:14px;" +
    (a.key === "renew" ? "background:#1677ff;color:#ffffff;border:1px solid #1677ff" : "background:#ffffff;color:#1677ff;border:1px solid #1677ff") + "\">" + a.label + "</a>";
  const cards = entryModels(entries, test).map((m) =>
    "<tr><td style=\"padding:6px 0\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"border:1px solid #e3e3e3;border-radius:16px;background:#ffffff\"><tr><td style=\"padding:16px 18px;font-family:system-ui,'PingFang SC','Microsoft YaHei',sans-serif\">" +
    "<p style=\"margin:0 0 6px;color:#e8862e;font-weight:600\">● " + escHtml(m.title) + (m.test ? "（测试示例）" : "") + "</p>" +
    "<p style=\"margin:0 0 4px;font-size:17px;font-weight:700;color:#1A1A1A\">" + escHtml(m.name) + "</p>" +
    "<p style=\"margin:0;color:#4A5A58\">" + escHtml(m.type_label) + " · 到期 " + escHtml(m.expiry_text) + " · " + escHtml(m.remain_text) + "</p>" +
    (m.note ? "<p style=\"margin:6px 0 0;color:#4A5A58\">备注：" + escHtml(m.note) + "</p>" : "") +
    actionList(m).map(btn).join("") +
    "</td></tr></table></td></tr>").join("");
  return "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"max-width:560px;font-family:system-ui,'PingFang SC','Microsoft YaHei',sans-serif;color:#1A1A1A;line-height:1.7\">" +
    "<tr><td><h2 style=\"margin:0 0 4px;font-size:20px\">" + escHtml(emailSubject(entries, overflow, test)) + "</h2>" +
    "<p style=\"color:#4A5A58;margin:0 0 12px\">拾起时光，折射每一个到期日。</p>" +
    (test ? "<p style=\"margin:0 0 12px\">这是一条测试提醒，通道连通正常。下面是新消息格式示例，不是真实事项：</p>" : "") +
    "</td></tr>" + cards +
    (overflow > 0 ? "<tr><td><p style=\"margin:8px 0 0\">……还有 " + overflow + " 项未展开，请打开拾光查看。</p></td></tr>" : "") +
    (test ? "" : "<tr><td><p style=\"color:#4A5A58;margin:8px 0 0\">确认知悉后当前节点不再重复提醒，下一个节点照常守望。</p></td></tr>") +
    "</table>";
}
function icsEscape(s) {
  return String(s == null ? "" : s).replace(/\\/g, "\\\\").replace(/;/g, "\\;")
    .replace(/,/g, "\\,").replace(/\r?\n/g, "\\n");
}
function buildIcs(entries, test) {
  // 可选 .ics 日历附件：一份日历含每事项一个全天 VEVENT（到期日）
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//shiguang//reminder//CN", "CALSCALE:GREGORIAN"];
  for (const m of entryModels(entries, test)) {
    const d = m.expiry.replace(/-/g, ""), next = addDays(m.expiry, 1).replace(/-/g, "");
    lines.push("BEGIN:VEVENT",
      "UID:" + m.id + "-" + d + "@shiguang",
      "DTSTAMP:" + stamp,
      "DTSTART;VALUE=DATE:" + d,
      "DTEND;VALUE=DATE:" + next,
      "SUMMARY:" + icsEscape("拾光提醒 · " + m.name + "（" + m.type_label + "到期）"),
      "DESCRIPTION:" + icsEscape(m.type_label + " · 到期 " + m.expiry_text + " · " + m.remain_text +
        (m.note ? "\n备注：" + m.note : "") + (m.test ? "\n测试示例，不是真实事项" : "")),
      "END:VEVENT");
  }
  lines.push("END:VCALENDAR");
  return lines.join("\r\n") + "\r\n";
}
function b64Utf8(s) {
  const bytes = enc.encode(s); let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function makeTestEntry(origin) {
  const expiry = addDays(shToday(), 1);
  return {
    item: { id: "test", type: "subscription", name: "示例事项（测试）", expiry,
      note: "这是测试示例备注，真实提醒会带上事项的备注。" },
    node: "test", node_date: "", expiry, days_left: 1,
    ack_url: origin ? origin + "/" : "",
    view_url: origin ? origin + "/" : "",
    renew_url: origin ? origin + "/" : "",
  };
}
async function readJsonSafe(res) {
  try { return await res.json(); } catch { return null; }
}
function apiCodeOk(data) {
  if (!data || typeof data !== "object") return true;
  if (data.ok === false) return false;
  if (typeof data.code === "number" && data.code !== 0) return false;
  if (typeof data.errcode === "number" && data.errcode !== 0) return false;
  if (typeof data.retcode === "number" && data.retcode !== 0) return false;
  return true;
}

/* ---------- 四渠道发送（真实请求；未配置明确返回 unconfigured） ---------- */
/* 电报规范（原型官方接口格式核查）：HTML 文本 + 内嵌按钮，
   「查看」URL 跳转，「续期/确认知悉」callback 回调（1–64 字节）；
   文本上限 4096 字符，超长截断备注/溢出项并标注。逾期语音为可选，暂未做。 */
function tgCallback(data) {
  return enc.encode(data).length <= 64 ? data : null;
}
function truncText(s, max) {
  s = String(s == null ? "" : s);
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}
function buildTelegramHtml(entries, overflow, test) {
  const head = test
    ? "<b>拾光 · 测试提醒</b>\n这是一条测试提醒，通道连通正常。下面是新消息格式示例，不是真实事项：\n"
    : (entries.length !== 1 ? "<b>" + escHtml(reminderTitle(entries, test)) + "</b>\n" : "");
  const foot = test ? "" : "\n\n确认知悉后当前节点不再重复提醒，下一个节点照常守望。";
  let shown = entryModels(entries, test);
  let text = "";
  for (;;) {
    const hidden = overflow + (entries.length - shown.length);
    text = head + shown.map((m) => blockLines(m, "telegram").join("\n")).join("\n\n") +
      (hidden > 0 ? "\n\n……还有 " + hidden + " 项未展开，请打开拾光查看。" : "") + foot;
    if (text.length <= 4096 || shown.length <= 1) break;
    shown = shown.slice(0, -1);
  }
  if (text.length > 4096) text = text.slice(0, 4095) + "…";
  return text;
}
function addMonthsStr(dateStr, months) {
  const p = dateStr.split("-").map(Number);
  const target = new Date(Date.UTC(p[0], p[1] - 1 + months, 1));
  const lastDay = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate();
  const d = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth(), Math.min(p[2], lastDay)));
  return d.toISOString().slice(0, 10);
}
function renewDateForItem(item, months) {
  // 与前端一致：从原到期日往后算，逾期整段滚动到未来，月末钳位
  let k = 1, date = addMonthsStr(item.expiry, months);
  while (date <= shToday()) { k++; date = addMonthsStr(item.expiry, months * k); }
  return date;
}
function suggestedRenewalServer(item) {
  let meta = {}; try { meta = normalizeLegacyMeta(JSON.parse(item.meta || "{}")); } catch {}
  if (item.type === "subscription" || item.type === "server") {
    const months = meta.cycle === "月付" ? 1 : meta.cycle === "季付" ? 3 : meta.cycle === "年付" ? 12 : 0;
    if (!months) return { known: false, reason: "cycle" };
    return { known: true, months, date: renewDateForItem(item, months),
      label: months === 1 ? "续期一月" : months === 3 ? "续期一季" : "续期一年" };
  }
  if (item.type === "contract") return { known: false, reason: "contract" };
  return { known: true, months: 12, date: renewDateForItem(item, 12), label: "续期一年" };
}
async function applyRenew(db, item, expiry) {
  if (!isRealDate(expiry)) return { ok: false, status: 400, error: "新到期日格式不对" };
  if (expiry <= shToday()) return { ok: false, status: 400, error: "新到期日要晚于今天，续完不能还是逾期" };
  if (expiry <= item.expiry) return { ok: false, status: 400, error: "新到期日要晚于原到期日" };
  let meta = {}; try { meta = normalizeLegacyMeta(JSON.parse(item.meta || "{}")); } catch {}
  if (meta.registered_on && meta.registered_on > expiry) return { ok: false, status: 400, error: "注册日不能晚于到期日" };
  if (meta.signed_on && meta.signed_on > expiry) return { ok: false, status: 400, error: "签署日不能晚于到期日" };
  if (meta.rdap_expiry && item.type === "domain") meta.rdap_expiry = expiry;
  await db.batch([
    db.prepare("UPDATE sg_items SET expiry=?,done=0,meta=?,updated_at=? WHERE id=?")
      .bind(expiry, JSON.stringify(meta), Date.now(), item.id),
    db.prepare(`UPDATE sg_deliveries SET status='cancelled',next_attempt_at=NULL,updated_at=?
      WHERE item_id=? AND expiry<>? AND status IN ('pending','failed','queued','unconfigured')`).bind(Date.now(), item.id, expiry),
  ]);
  await event(db, item.id, "item_renewed", { result: "ok", bucket: bucketOf(daysBetween(shToday(), expiry)) });
  return { ok: true };
}
// 电报按钮回调必须先 setWebhook 注册到拾光，否则点击回调到不了服务端（客户端转圈无反馈）。
// 保存电报设置变更时 / 点发送测试提醒时自动注册；只收 callback_query，不扩大接收面。
// 注意：setWebhook 会覆盖该机器人原有 webhook——拾光用专用机器人「拾光提醒」，
// 请勿与其他用途共用同一机器人，否则原接收方式会被拾光接管（设置页有提示）。
// webhook_secret 未填则服务端生成并写入 prefs（调用方负责持久化），不回显明文；
// 已有密钥（页面填写或环境变量）不覆盖。注册失败如实返回，不假装按钮可用。
async function registerTelegramWebhook(env, prefs, origin) {
  const eff = effectiveChannel(env, prefs, "telegram");
  if (!eff.bot_token) return { ok: false, skipped: true, error: "unconfigured" };
  if (!origin || !origin.startsWith("https://"))
    return { ok: false, error: "webhook_url_not_https" };
  let secret = eff.webhook_secret, generated = false;
  if (!secret) {
    secret = randHex(24);
    prefs.channels.telegram.webhook_secret = secret;
    generated = true;
  }
  if (!/^[A-Za-z0-9_-]{1,256}$/.test(secret))
    return { ok: false, error: "webhook_secret_invalid" };
  try {
    const res = await fetchTimeout("https://api.telegram.org/bot" + eff.bot_token + "/setWebhook", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({
        url: origin + "/api/telegram/webhook",
        secret_token: secret,
        allowed_updates: ["callback_query"],
        drop_pending_updates: false,
      }),
    }, 8000);
    const data = await readJsonSafe(res);
    if (!res.ok || !data || data.ok !== true)
      return { ok: false, error: "http_" + res.status, generated };
    return { ok: true, generated };
  } catch { return { ok: false, error: "network", generated }; }
}
async function sendTelegram(env, prefs, entries, overflow, test) {
  const eff = effectiveChannel(env, prefs, "telegram");
  const payload = { chat_id: eff.chat_id, text: buildTelegramHtml(entries, overflow, test),
    parse_mode: "HTML", disable_web_page_preview: true };
  if (entries.length) {
    // 规范选型：查看=URL 跳转，续期/确认知悉=callback 回调（续期回调后二次确认才真续）
    payload.reply_markup = { inline_keyboard: entries.map((e) => {
      const suffix = entries.length > 1 ? " · " + e.item.name.slice(0, 16) : "";
      const row = [];
      for (const a of ACTIONS) {
        const url = e[a.key + "_url"];
        if (a.key === "view") { if (url) row.push({ text: a.label + suffix, url }); continue; }
        const cb = tgCallback(test ? "test:" + a.key
          : a.key === "renew" ? "renew:" + e.item.id + ":" + e.expiry
          : "ack:" + e.item.id + ":" + e.node + ":" + e.expiry);
        if (cb) row.push({ text: a.label + suffix, callback_data: cb });
        else if (url) row.push({ text: a.label + suffix, url });
      }
      return row;
    }) };
  }
  const res = await fetchTimeout("https://api.telegram.org/bot" + eff.bot_token + "/sendMessage", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload),
  });
  const data = await readJsonSafe(res);
  if (!res.ok || !data || data.ok !== true) return { ok: false, error: "http_" + res.status };
  return { ok: true, message_id: data.result && data.result.message_id };
}
async function sendQQ(env, prefs, entries, overflow, test) {
  const eff = effectiveChannel(env, prefs, "qq");
  if (!validWebhookUrl(eff.endpoint)) return { ok: false, error: "endpoint_not_https" };
  const headers = { "content-type": "application/json", authorization: "Bearer " + eff.token };
  const plain = buildText(entries, overflow, test);
  // QQ 官方格式：markdown 卡片 + 内嵌键盘（查看/续期跳转链接，确认知悉回调）。
  // qqbot /notify 转发 msg_type=2，失败由 qqbot 降级纯文本并回 degraded；
  // 旧版 qqbot 只读 content 纯文本（带文字链接），两边部署顺序不限。
  // 卡片正文不带文字链接行（按钮已承担操作，原型简洁卡片）；纯文本 content
  // 保留三条文字链接，qqbot 卡片失败降级用的正是 content，功能不丢。
  // 键盘官方上限 5 行，多事项只挂前 5 行按钮，超出项正文保留文字链接。
  const qqStyle = { view: 0, renew: 4, ack: 1 };
  const keyboard = entries.length ? { content: { rows: entries.slice(0, 5).map((e) => ({ buttons:
    ACTIONS.filter((a) => a.key === "ack" || e[a.key + "_url"]).map((a) => ({
      id: a.key + "_" + e.item.id,
      render_data: { label: a.label, visited_label: a.key === "ack" ? "已确认" : a.label, style: qqStyle[a.key] },
      action: a.key === "ack"
        ? { type: 1, data: test ? "test:ack" : "ack:" + e.item.id + ":" + e.node + ":" + e.expiry, permission: { type: 2 } }
        : { type: 0, data: e[a.key + "_url"], permission: { type: 2 } },
    })) })) }} : undefined;
  const mdPayload = {
    target_id: eff.target_id, msg_type: "markdown",
    markdown: { content: buildMarkdown(entries, overflow, test, { buttonRows: 5 }) },
    ...(keyboard ? { keyboard } : {}), content: plain,
  };
  try {
    const res = await fetchTimeout(eff.endpoint, { method: "POST", headers, body: JSON.stringify(mdPayload) });
    const data = await readJsonSafe(res);
    if (res.ok && apiCodeOk(data)) return { ok: true, message_id: data && (data.id || data.message_id),
      ...(data && data.degraded ? { degraded: data.degraded } : {}),
      ...(data && data.format ? { format: data.format } : {}) };
    // 端点不接受 markdown 时降级纯文本（同一次投递尝试内）
    const res2 = await fetchTimeout(eff.endpoint, {
      method: "POST", headers,
      body: JSON.stringify({ target_id: eff.target_id, msg_type: "text", content: plain }),
    });
    const data2 = await readJsonSafe(res2);
    if (res2.ok && apiCodeOk(data2)) return { ok: true, degraded: "text", message_id: data2 && (data2.id || data2.message_id) };
    return { ok: false, error: "http_" + res2.status };
  } catch { return { ok: false, error: "network" }; }
}
async function sendEmail(env, prefs, entries, overflow, test) {
  const eff = effectiveChannel(env, prefs, "email");
  const to = String(eff.to).split(/[,;]/).map((s) => s.trim()).filter(Boolean);
  // 规范选型：HTML 清单 + 纯文本回退双版本同时发送（multipart/alternative），
  // 主题标注事项数量，确认知悉为签名链接；可选 .ics 日历附件一并附上，
  // 附件被拒时自动去掉附件重发，绝不因可选附件丢提醒。
  const base = {
    from: eff.from, to, subject: emailSubject(entries, overflow, test),
    html: buildHtml(entries, overflow, test), text: buildText(entries, overflow, test),
  };
  const post = (body) => fetchTimeout("https://api.resend.com/emails", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: "Bearer " + eff.api_key },
    body: JSON.stringify(body),
  });
  let res = await post({ ...base, attachments: [{ filename: "shiguang-reminders.ics",
    content: b64Utf8(buildIcs(entries, test)) }] });
  let data = await readJsonSafe(res);
  if (!res.ok) {
    res = await post(base);
    data = await readJsonSafe(res);
    if (!res.ok) return { ok: false, error: "http_" + res.status };
    return { ok: true, message_id: data && data.id, degraded: "no_ics" };
  }
  return { ok: true, message_id: data && data.id };
}
async function sendWebhook(env, prefs, entries, overflow, test) {
  const w = prefs.channels.webhook;
  if (!validWebhookUrl(w.url)) return { ok: false, error: "webhook_url_not_https" };
  const secret = w.secret || env.WEBHOOK_SECRET || "";
  const title = reminderTitle(entries, test);
  const text = buildText(entries, overflow, test);
  let payload;
  const headers = { "content-type": "application/json" };
  if (w.platform === "feishu") {
    const elements = [{ tag: "div", text: { tag: "lark_md", content: buildMarkdown(entries, overflow, test) } }];
    const actions = (test ? [] : entryModels(entries, test)).flatMap((m) =>
      actionList(m).map((a) => ({ tag: "button", text: { tag: "plain_text", content: a.label },
        type: a.key === "renew" ? "primary" : "default", url: a.url })));
    if (actions.length) elements.push({ tag: "action", actions });
    payload = { msg_type: "interactive", card: { header: { title: { tag: "plain_text", content: title }, template: "blue" }, elements } };
    if (secret) { // 飞书自定义机器人签名：HMAC-SHA256(key=timestamp+"\n"+secret, msg="") base64
      const ts = String(Math.floor(Date.now() / 1000));
      const key = await crypto.subtle.importKey("raw", enc.encode(ts + "\n" + secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const signBytes = await crypto.subtle.sign("HMAC", key, enc.encode(""));
      let s = ""; const b = new Uint8Array(signBytes);
      for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
      payload.timestamp = ts; payload.sign = btoa(s);
    }
  } else if (w.platform === "wecom") {
    payload = { msgtype: "template_card", template_card: {
      card_type: "text_notice",
      main_title: { title, desc: "拾起时光，折射每一个到期日。" },
      sub_title_text: test ? "这是一条测试提醒，通道连通正常。"
        : entryModels(entries, test).map(entryLine).join("\n") + (overflow > 0 ? "\n……还有 " + overflow + " 项未展开" : ""),
      horizontal_content_list: test ? [] : entryModels(entries, test).slice(0, 6)
        .map((m) => ({ keyname: m.type_label, value: m.name + " · " + m.expiry })),
      jump_list: test ? [] : entryModels(entries, test).flatMap((m) =>
        actionList(m).map((a) => ({ type: 1, url: a.url, title: a.label + " · " + m.name.slice(0, 16) }))).slice(0, 10),
      card_action: { type: 1, url: (entries.find((e) => e.ack_url) || {}).ack_url || "https://example.invalid/" },
    } };
  } else {
    payload = {
      event: test ? "shiguang.test" : "shiguang.reminder", version: VERSION,
      sent_at: new Date().toISOString(), title, text,
      items: entryModels(entries, test),
      overflow,
    };
    if (secret) {
      const ts = String(Math.floor(Date.now() / 1000));
      const bodyStr = JSON.stringify(payload);
      headers["x-shiguang-timestamp"] = ts;
      headers["x-shiguang-signature"] = "sha256=" + await hmacHex(secret, ts + "." + bodyStr);
      const res = await fetchTimeout(w.url, { method: "POST", headers, body: bodyStr });
      const data = await readJsonSafe(res);
      if (!res.ok || !apiCodeOk(data)) return { ok: false, error: "http_" + res.status };
      return { ok: true, signed: true };
    }
  }
  const res = await fetchTimeout(w.url, { method: "POST", headers, body: JSON.stringify(payload) });
  const data = await readJsonSafe(res);
  if (!res.ok || !apiCodeOk(data)) return { ok: false, error: "http_" + res.status };
  return { ok: true };
}
// 统一发送入口：未配置绝不假装成功。
async function sendChannel(env, prefs, channel, entries, overflow = 0, test = false) {
  const cfg = channelConfig(env, prefs, channel);
  if (!cfg.configured) return { ok: false, status: "unconfigured", missing: cfg.missing, error: "unconfigured" };
  try {
    let r;
    if (channel === "telegram") r = await sendTelegram(env, prefs, entries, overflow, test);
    else if (channel === "qq") r = await sendQQ(env, prefs, entries, overflow, test);
    else if (channel === "email") r = await sendEmail(env, prefs, entries, overflow, test);
    else r = await sendWebhook(env, prefs, entries, overflow, test);
    return { ...r, status: r.ok ? "sent" : "failed" };
  } catch { return { ok: false, status: "failed", error: "network" }; }
}

/* ---------- 提醒引擎 ---------- */
// 渠道矩阵：30/7 天 电报+Webhook；1 天 电报+QQ+邮件(晨间合并)+Webhook；当天/逾期 全渠道
const NODE_CHANNELS = {
  "30": ["telegram", "webhook"],
  "7": ["telegram", "webhook"],
  "1": ["telegram", "qq", "email", "webhook"],
  "0": ["telegram", "qq", "email", "webhook"],
  "overdue": ["telegram", "qq", "email", "webhook"],
};
const NODE_RANK = { overdue: 0, "0": 1, "1": 2, "7": 3, "30": 4 };
const RETRY_DELAYS = { telegram: [60e3, 300e3, 1800e3], qq: [60e3, 300e3, 1800e3], webhook: [60e3, 300e3, 1800e3], email: [1800e3] };
const maxAttempts = (channel) => RETRY_DELAYS[channel].length + 1; // 电报/QQ/Webhook 共4次，邮件共2次
function dueNode(item, prefs, today) {
  const days = daysBetween(today, item.expiry);
  if (days < 0) // 逾期后每日是可关的全局开关，关掉后逾期不再提醒
    return prefs.overdue_daily === false ? null
      : { node: "overdue", node_date: today, days_left: days };
  const advance = (item.advance_days || prefs.advance).split(",").map(Number);
  if ([30, 7, 1, 0].includes(days) && advance.includes(days))
    return { node: String(days), node_date: "", days_left: days };
  return null;
}
function idempotencyKey(itemId, node, nodeDate, expiry, channel) {
  // item+node+expiry+channel；逾期每日提醒，node_date 入键保证次日可再提醒、同日幂等
  return [itemId, node, expiry, channel, nodeDate || ""].join(":");
}
// 批量建投递：一条 IN 查询取已有行，只插入缺失的（幂等重跑零空插入），
// 已取消的行一条 UPDATE 复活。扫描锁内无并发建投递，先查后插安全。
// 返回与 specs 对齐的 {row, created, revived}。
async function ensureDeliveries(db, specs, now) {
  if (!specs.length) return [];
  const keys = specs.map((sp) => idempotencyKey(sp.item.id, sp.due.node, sp.due.node_date, sp.item.expiry, sp.channel));
  const byKey = {};
  for (let i = 0; i < keys.length; i += 80) {
    const part = keys.slice(i, i + 80);
    const { results } = await db.prepare(
      "SELECT * FROM sg_deliveries WHERE idempotency_key IN (" + part.map(() => "?").join(",") + ")")
      .bind(...part).all();
    for (const r of results) byKey[r.idempotency_key] = r;
  }
  const missing = specs.map((sp, i) => ({ sp, i })).filter(({ i }) => !byKey[keys[i]]);
  if (missing.length) {
    const ids = missing.map(() => randHex(8));
    const inserts = missing.map(({ sp, i }, j) => db.prepare(`INSERT OR IGNORE INTO sg_deliveries
      (id,item_id,node,node_date,expiry,channel,idempotency_key,status,attempts,escalated,next_attempt_at,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,'pending',0,?,?,?,?)`)
      .bind(ids[j], sp.item.id, sp.due.node, sp.due.node_date || "", sp.item.expiry, sp.channel, keys[i],
        sp.escalated ? 1 : 0, now, now, now));
    for (let i = 0; i < inserts.length; i += 100) await db.batch(inserts.slice(i, i + 100));
    missing.forEach(({ sp, i }, j) => {
      byKey[keys[i]] = { id: ids[j], item_id: sp.item.id, node: sp.due.node, node_date: sp.due.node_date || "",
        expiry: sp.item.expiry, channel: sp.channel, idempotency_key: keys[i], status: "pending",
        attempts: 0, escalated: sp.escalated ? 1 : 0, next_attempt_at: now, created_at: now, updated_at: now };
    });
  }
  // 事项重新打开/渠道重新启用后，同一节点投递复活（已确认/已送达/终局失败不复活）
  const cancelled = specs.map((sp, i) => byKey[keys[i]]).filter((r) => r && r.status === "cancelled");
  if (cancelled.length)
    await db.batch(inStmts(db,
      "UPDATE sg_deliveries SET status='pending',attempts=0,next_attempt_at=?,last_error=NULL,updated_at=? WHERE id IN ({IN})",
      [now, now], cancelled.map((r) => r.id)));
  const createdKeys = new Set(missing.map(({ i }) => keys[i]));
  return specs.map((sp, i) => {
    let row = byKey[keys[i]];
    const revived = !!(row && row.status === "cancelled");
    if (revived) row = { ...row, status: "pending", attempts: 0, next_attempt_at: now };
    return { row, revived, created: createdKeys.has(keys[i]) };
  });
}
const ackKey = (itemId, node, nodeDate, expiry) => [itemId, node, nodeDate || "", expiry].join("|");
async function loadAckSet(db, itemIds) {
  const set = new Set(), ids = [...new Set(itemIds)];
  for (let i = 0; i < ids.length; i += 80) {
    const part = ids.slice(i, i + 80);
    const { results } = await db.prepare(
      "SELECT item_id,node,node_date,expiry FROM sg_acks WHERE item_id IN (" + part.map(() => "?").join(",") + ")")
      .bind(...part).all();
    for (const r of results) set.add(ackKey(r.item_id, r.node, r.node_date, r.expiry));
  }
  return set;
}
async function runReminders(env, db, origin, opts = {}) {
  const now = opts.now || Date.now();
  const source = opts.source || "manual";
  const owner = randHex(8);
  // 扫描锁：单条条件 upsert 原子抢锁（不存在则建、过期则接管、未过期抢不到），
  // 并发 cron/手动只跑一个，其余幂等跳过。
  const lock = await db.prepare(`INSERT INTO sg_locks(name,owner,locked_until) VALUES('reminders',?,?)
    ON CONFLICT(name) DO UPDATE SET owner=excluded.owner,locked_until=excluded.locked_until
    WHERE sg_locks.locked_until<? RETURNING owner`).bind(owner, now + 120e3, now).first();
  if (!lock)
    return { ok: true, skipped: "locked", source, scanned: 0, sent: 0, failed: 0, queued: 0, unconfigured: 0, escalated: 0 };
  const summary = { ok: true, source, scanned: 0, due_items: 0, created: 0, candidates: 0,
    sent: 0, failed: 0, dead: 0, queued: 0, unconfigured: 0, escalated: 0, acked_skipped: 0, channels: {} };
  let finished = false;
  try {
    // 起步一条 batch（1 次往返）：事项+待彻底删除、设置、取消失效待投递、到期候选行。
    // batch 内语句顺序执行，取消在候选查询之前，候选不含刚取消的行。
    const [itemsRes, prefsRes, , dueRes] = await db.batch([
      db.prepare(`SELECT * FROM sg_items WHERE (done=0 AND deleted_at IS NULL)
        OR (deleted_at IS NOT NULL AND deleted_at<=?) ORDER BY expiry ASC`).bind(now - UNDO_MS),
      db.prepare("SELECT v FROM sg_settings WHERE k='prefs'"),
      db.prepare(`UPDATE sg_deliveries SET status='cancelled',next_attempt_at=NULL,updated_at=?
        WHERE status IN ('pending','failed','queued','unconfigured')
        AND item_id NOT IN (SELECT id FROM sg_items WHERE deleted_at IS NOT NULL)
        AND item_id NOT IN (SELECT id FROM sg_items WHERE done=0 AND deleted_at IS NULL AND expiry=sg_deliveries.expiry)`)
        .bind(now),
      db.prepare(`SELECT * FROM sg_deliveries WHERE status IN ('pending','failed','queued','unconfigured')
        AND (next_attempt_at IS NULL OR next_attempt_at<=?) ORDER BY created_at ASC LIMIT 500`).bind(now),
    ]);
    const allRows = (itemsRes && itemsRes.results) || [];
    const items = allRows.filter((r) => !r.deleted_at);
    const purgeRows = allRows.filter((r) => r.deleted_at);
    if (purgeRows.length) {
      const ids = purgeRows.map((r) => r.id);
      await db.batch([
        ...inStmts(db, "DELETE FROM sg_deliveries WHERE item_id IN ({IN})", [], ids),
        ...inStmts(db, "DELETE FROM sg_acks WHERE item_id IN ({IN})", [], ids),
        ...inStmts(db, "DELETE FROM sg_items WHERE id IN ({IN})", [], ids),
        ...eventStmts(db, ids.map((id) => [id, "item_purged", { result: "ok" }])),
      ]);
    }
    let rawPrefs = {};
    try { rawPrefs = JSON.parse(((prefsRes && prefsRes.results && prefsRes.results[0]) || {}).v || "{}"); } catch {}
    const prefs = parsePrefs(rawPrefs);
    const today = shToday(now);
    const sendAt = earliestSendAt(now, prefs.quiet);
    const quietDeferred = sendAt > now;
    summary.quiet_deferred = quietDeferred;
    if (quietDeferred) summary.next_send_at = sendAt;
    summary.scanned = items.length;
    const itemById = {}; for (const it of items) itemById[it.id] = it;
    const dueRows = quietDeferred ? [] : ((dueRes && dueRes.results) || []);
    // 1) 今日到期节点建投递（幂等）；确认状态一条 IN 查询预载，不再逐项查。
    const dueList = [];
    for (const item of items) {
      const due = dueNode(item, prefs, today);
      if (due) { summary.due_items++; dueList.push({ item, due }); }
    }
    let ackSet = new Set();
    if (dueList.length || dueRows.length)
      ackSet = await loadAckSet(db, [...dueList.map((d) => d.item.id), ...dueRows.map((r) => r.item_id)]);
    const isAckedIn = (itemId, node, nodeDate, expiry) => ackSet.has(ackKey(itemId, node, nodeDate, expiry));
    const specs = [];
    for (const { item, due } of dueList) {
      if (isAckedIn(item.id, due.node, due.node_date, item.expiry)) { summary.acked_skipped++; continue; }
      for (const channel of NODE_CHANNELS[due.node])
        if (prefs.channels[channel].enabled) specs.push({ item, due, channel, escalated: false });
    }
    const ensured = await ensureDeliveries(db, specs, now);
    summary.created += ensured.filter((e) => e.created).length;
    if (quietDeferred) {
      const queueRows = ensured.map((e, i) => ({ ...e, spec: specs[i] })).filter(({ row }) =>
        row && ["pending", "failed", "unconfigured"].includes(row.status) &&
        (row.next_attempt_at == null || row.next_attempt_at <= now));
      if (queueRows.length) {
        await db.batch([
          ...inStmts(db, "UPDATE sg_deliveries SET status='queued',next_attempt_at=?,updated_at=? WHERE id IN ({IN})",
            [sendAt, now], queueRows.map(({ row }) => row.id)),
          ...eventStmts(db, queueRows.map(({ spec }) =>
            [spec.item.id, "reminder_queued", { channel: spec.channel, node: spec.due.node, result: "queued", bucket: bucketOf(spec.due.days_left) }])),
        ]);
        summary.queued += queueRows.length;
      }
    }
    // 2) 收集到期候选：预载的到期行 + 本轮新建/复活行（已存在的行以预载为准，
    //    下次重试时刻未到的不因本轮 ensure 被提前拉进候选）。
    let pool = [];
    if (!quietDeferred) {
      const candidateRows = [...dueRows];
      const seen = new Set(dueRows.map((r) => r.id));
      for (const e of ensured)
        if (e.row && (e.created || e.revived) && !seen.has(e.row.id)) { candidateRows.push(e.row); seen.add(e.row.id); }
      const cancelIds = [], ackedIds = [];
      for (const row of candidateRows) {
        const item = itemById[row.item_id];
        if (!item || item.expiry !== row.expiry) continue;
        if (row.node === "overdue" && prefs.overdue_daily === false) { cancelIds.push(row.id); continue; }
        if (isAckedIn(row.item_id, row.node, row.node_date, row.expiry)) {
          ackedIds.push(row.id); summary.acked_skipped++; continue;
        }
        pool.push({ row, item, days_left: daysBetween(today, item.expiry) });
      }
      const fixups = [
        ...inStmts(db, "UPDATE sg_deliveries SET status='cancelled',next_attempt_at=NULL,updated_at=? WHERE id IN ({IN})", [now], cancelIds),
        ...inStmts(db, "UPDATE sg_deliveries SET status='acked',next_attempt_at=NULL,updated_at=? WHERE id IN ({IN})", [now], ackedIds),
      ];
      if (fixups.length) await db.batch(fixups);
    }
    summary.candidates = pool.length;
    // 3) 按渠道合并发送（电报先行，失败升级 QQ/邮件可在本轮跟上）。
    //    ack 签名密钥本轮只查一次（请求级缓存，不跨请求，避免重置后旧密钥残留）。
    let ackSecretValue = null;
    for (const channel of ["telegram", "webhook", "qq", "email"]) {
      const group = pool.filter((c) => c.row.channel === channel)
        .sort((a, b) => (NODE_RANK[a.row.node] - NODE_RANK[b.row.node]) ||
          (a.days_left - b.days_left) || String(a.item.name).localeCompare(String(b.item.name)));
      if (!group.length) continue;
      const chSummary = { candidates: group.length, sent: 0, failed: 0, unconfigured: 0 };
      summary.channels[channel] = chSummary;
      const cfg = channelConfig(env, prefs, channel);
      if (!cfg.enabled) { // 渠道被关：取消待投递，不假装
        await db.batch(inStmts(db,
          "UPDATE sg_deliveries SET status='cancelled',next_attempt_at=NULL,updated_at=? WHERE id IN ({IN})",
          [now], group.map((c) => c.row.id)));
        continue;
      }
      if (!cfg.configured) {
        await db.batch([
          ...inStmts(db, "UPDATE sg_deliveries SET status='unconfigured',last_error='unconfigured',next_attempt_at=?,updated_at=? WHERE id IN ({IN})",
            [now, now], group.map((c) => c.row.id)),
          ...eventStmts(db, group.filter((c) => c.row.status !== "unconfigured").map((c) =>
            [c.item.id, "reminder_unconfigured", { channel, node: c.row.node, result: "unconfigured", bucket: bucketOf(c.days_left) }])),
        ]);
        summary.unconfigured += group.length; chSummary.unconfigured += group.length;
        continue;
      }
      const shown = group.slice(0, 10), overflow = group.length - shown.length; // 合并 >10 只展开前 10
      if (origin && ackSecretValue === null) ackSecretValue = await ackSecret(db);
      const entries = await Promise.all(shown.map(async (c) => {
        const entry = { item: c.item, node: c.row.node, node_date: c.row.node_date, expiry: c.row.expiry, days_left: c.days_left };
        entry.ack_url = await ackUrlFor(env, db, origin, entry, ackSecretValue);
        entry.view_url = origin ? origin + "/?item=" + encodeURIComponent(c.item.id) : "";
        entry.renew_url = origin ? origin + "/?item=" + encodeURIComponent(c.item.id) + "&action=renew" : "";
        return entry;
      }));
      const result = await sendChannel(env, prefs, channel, entries, overflow, false);
      if (result.ok) {
        await db.batch([
          healthStmt(db, channel, true),
          ...inStmts(db, `UPDATE sg_deliveries SET status='sent',attempts=attempts+1,last_attempt_at=?,sent_at=?,
            next_attempt_at=NULL,last_error=NULL,updated_at=? WHERE id IN ({IN})`,
            [now, now, now], group.map((c) => c.row.id)),
          ...eventStmts(db, group.map((c) =>
            [c.item.id, "reminder_sent", { channel, node: c.row.node, result: "sent", bucket: bucketOf(c.days_left) }])),
        ]);
        summary.sent += group.length; chSummary.sent += group.length;
      } else {
        const errorCode = result.error || "failed";
        const byOutcome = new Map(); // 同结果（状态+下次时刻）合并一条 UPDATE
        const escSpecs = [];
        for (const c of group) {
          const attempts = (c.row.attempts || 0) + 1;
          const dead = attempts >= maxAttempts(channel);
          const nextAt = dead ? null : adjustForQuiet(now + RETRY_DELAYS[channel][attempts - 1], prefs.quiet);
          const k = (dead ? "dead" : "failed") + "|" + nextAt;
          if (!byOutcome.has(k)) byOutcome.set(k, { dead, nextAt, ids: [] });
          byOutcome.get(k).ids.push(c.row.id);
          summary.failed++; chSummary.failed++;
          if (dead) summary.dead++;
          // 主渠道（电报）第 2 次失败升级 QQ + 邮件（矩阵外也建投递，已有则不重复）
          if (channel === "telegram" && attempts === 2)
            for (const escChannel of ["qq", "email"])
              if (prefs.channels[escChannel].enabled)
                escSpecs.push({ item: c.item, due: { node: c.row.node, node_date: c.row.node_date },
                  channel: escChannel, escalated: true, days_left: c.days_left });
        }
        await db.batch([
          healthStmt(db, channel, false, errorCode),
          ...[...byOutcome.values()].flatMap(({ dead, nextAt, ids }) => inStmts(db,
            "UPDATE sg_deliveries SET status=?,attempts=attempts+1,last_attempt_at=?,next_attempt_at=?,last_error=?,updated_at=? WHERE id IN ({IN})",
            [dead ? "dead" : "failed", now, nextAt, errorCode, now], ids)),
          ...eventStmts(db, group.map((c) => {
            const dead = (c.row.attempts || 0) + 1 >= maxAttempts(channel);
            return [c.item.id, dead ? "reminder_dead" : "reminder_failed",
              { channel, node: c.row.node, result: dead ? "dead" : "failed", bucket: bucketOf(c.days_left) }];
          })),
        ]);
        if (escSpecs.length) {
          // 发送耗时期间用户可能刚确认：升级前刷新确认状态，与逐项复查语义一致。
          const freshAcks = await loadAckSet(db, escSpecs.map((sp) => sp.item.id));
          const liveSpecs = escSpecs.filter((sp) =>
            !freshAcks.has(ackKey(sp.item.id, sp.due.node, sp.due.node_date, sp.item.expiry)));
          const escEnsured = await ensureDeliveries(db, liveSpecs, now);
          const escEvents = [];
          escEnsured.forEach((e, i) => {
            const sp = liveSpecs[i];
            if (e.created) {
              summary.escalated++;
              escEvents.push([sp.item.id, "reminder_escalated",
                { channel: sp.channel, node: sp.due.node, result: "escalated", bucket: bucketOf(sp.days_left) }]);
            }
            if (e.row && ["pending", "failed", "queued", "unconfigured"].includes(e.row.status) &&
                (e.row.next_attempt_at == null || e.row.next_attempt_at <= now) &&
                !pool.some((p) => p.row.id === e.row.id))
              pool.push({ row: e.row, item: sp.item, days_left: sp.days_left });
          });
          if (escEvents.length) await db.batch(eventStmts(db, escEvents));
        }
      }
    }
    finished = true;
    return summary;
  } finally {
    // 扫描事件与解锁一条 batch；失败也不吞解锁（再单独试一次）。
    const unlock = db.prepare("UPDATE sg_locks SET locked_until=0 WHERE name='reminders' AND owner=?").bind(owner);
    try {
      await db.batch(finished
        ? [eventStmt(db, null, "reminder_scan", { result: summary.failed ? "partial" : "ok", bucket: source }), unlock]
        : [unlock]);
    } catch { try { await unlock.run(); } catch {} }
  }
}
// 事项提醒状态批量版：一条 IN 查询取全部事项投递（每事项截最近 30 条），
// 替代列表页逐项查询的 5+N。
async function reminderStatesFor(db, items) {
  const byItem = new Map(items.map((it) => [it.id, []]));
  const ids = items.map((it) => it.id);
  for (let i = 0; i < ids.length; i += 80) {
    const part = ids.slice(i, i + 80);
    const { results } = await db.prepare(
      `SELECT id,item_id,node,node_date,expiry,channel,status,attempts,escalated,next_attempt_at,last_attempt_at,sent_at,acked_at,last_error,created_at,updated_at
       FROM sg_deliveries WHERE item_id IN (${part.map(() => "?").join(",")}) ORDER BY created_at DESC`)
      .bind(...part).all();
    for (const d of results) if (byItem.has(d.item_id)) byItem.get(d.item_id).push(d);
  }
  return items.map((item) => {
    const results = byItem.get(item.id).slice(0, 30);
    const current = results.filter((d) => d.expiry === item.expiry);
    const unconfirmedRows = current.filter((d) => ["sent", "pending", "queued", "failed", "dead", "unconfigured"].includes(d.status));
    return {
      unconfirmed: unconfirmedRows.length > 0,
      unconfirmed_count: unconfirmedRows.length,
      deliveries: results.map((d) => {
        const { item_id, ...rest } = d;
        return { ...rest, escalated: !!d.escalated };
      }),
    };
  });
}
async function reminderStateFor(db, item) {
  return (await reminderStatesFor(db, [item]))[0];
}

const EVENT_MESSAGES = {
  setup: "口令已设置", login_success: "登录成功", login_failed: "登录失败", login_locked: "登录失败次数过多，已暂时锁定",
  logout: "已锁定退出", remember_toggled: "记住此设备开关已切换", passphrase_reset: "口令已按环境变量重置，旧会话已失效",
  item_created: "事项已创建", item_updated: "事项已编辑", item_done: "事项已归档", item_reopened: "事项已取消归档",
  item_deleted: "事项已删除（10 秒内可撤销）", item_undone: "删除已撤销", item_renewed: "事项已续期", item_purged: "事项已彻底删除",
  prefs_updated: "提醒设置已更新", test_notify: "测试提醒", domain_checked: "域名已核查",
  telegram_webhook: "电报按钮回调注册",
  reminder_sent: "提醒已发送", reminder_failed: "提醒发送失败，将重试", reminder_dead: "提醒发送失败，已停止重试",
  reminder_queued: "提醒已排队（免打扰合并）", reminder_unconfigured: "渠道未配置，提醒未发送",
  reminder_escalated: "主渠道失败，提醒已升级到备用渠道", reminder_acked: "提醒已确认", reminder_scan: "提醒扫描完成",
};
function validWebhookUrl(s) {
  let u; try { u = new URL(s); } catch { return false; }
  if (u.protocol !== "https:") return false; // 强制 https：http 会明文泄露令牌与备注
  if (u.username || u.password) return false;
  const host = u.hostname.toLowerCase();
  if (host === "metadata.google.internal" || host === "169.254.169.254" || host === "fd00:ec2::254") return false;
  return true;
}
function parseRenewData(data) {
  if (typeof data !== "string") return null;
  let m = data.match(/^renew:([A-Za-z0-9_-]{1,64}):(\d{4}-\d{2}-\d{2})$/);
  if (m && isRealDate(m[2])) return { kind: "ask", itemId: m[1], expiry: m[2] };
  m = data.match(/^renewok:([A-Za-z0-9_-]{1,64}):(\d{4}-\d{2}-\d{2})$/);
  if (m && isRealDate(m[2])) return { kind: "ok", itemId: m[1], expiry: m[2] };
  m = data.match(/^renewc:([A-Za-z0-9_-]{1,64}):(12|24|36):(\d{4}-\d{2}-\d{2})$/);
  if (m && isRealDate(m[3])) return { kind: "contract", itemId: m[1], months: Number(m[2]), expiry: m[3] };
  m = data.match(/^renewno:([A-Za-z0-9_-]{1,64})$/);
  if (m) return { kind: "no", itemId: m[1] };
  return null;
}
function parseAckData(data) {
  if (typeof data !== "string") return null;
  const m = data.match(/^ack:([A-Za-z0-9_-]{1,64}):(30|7|1|0|overdue):(\d{4}-\d{2}-\d{2})$/);
  if (!m || !isRealDate(m[3])) return null;
  return { itemId: m[1], node: m[2], expiry: m[3] };
}

/* ---------- 路由 ---------- */
const ORIGIN_EXEMPT = new Set(["/api/cron/run", "/api/telegram/webhook", "/api/webhooks/telegram",
  "/api/qq/webhook", "/api/webhooks/qq", "/api/ack"]);
async function handle(req, env, ctx) {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;
  if (path === "/" || path === "/index.html") {
    // 页面壳与登录态无关（数据走 no-store 的 API），可安全校验缓存：
    // private 禁共享缓存、no-cache+must-revalidate 每次回源校验、ETag 命中回 304
    // 近零传输；强刷（Cache-Control: no-cache）或部署新版（ETag 变化）都拿全量新版。
    const etag = homeEtag();
    const buildMs = Date.parse(BUILD_DATE);
    const headers = { "cache-control": "private, no-cache, must-revalidate", etag, ...SEC,
      ...(isNaN(buildMs) ? {} : { "last-modified": new Date(buildMs).toUTCString() }),
      "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'" };
    const reqCc = req.headers.get("cache-control") || "";
    const imsMs = Date.parse(req.headers.get("if-modified-since") || "");
    if ((method === "GET" || method === "HEAD") &&
        !/(?:^|,)\s*no-(?:cache|store)\b/.test(reqCc) &&
        (etagMatches(req.headers.get("if-none-match"), etag) ||
         (!isNaN(buildMs) && !isNaN(imsMs) && imsMs >= Math.floor(buildMs / 1000) * 1000)))
      return new Response(null, { status: 304, headers });
    return new Response(html(), { headers: { "content-type": "text/html; charset=utf-8", ...headers } });
  }
  if (path === "/assets/wave-desktop.webp" || path === "/assets/wave-mobile.webp") {
    if (env.ASSETS) {
      const r = await env.ASSETS.fetch(req);
      if (r.ok) {
        const h = new Headers(r.headers);
        h.set("cache-control", "public, max-age=31536000, immutable");
        h.set("content-type", "image/webp");
        return new Response(r.body, { status: 200, headers: h });
      }
    }
    return json({ error: "not found" }, 404);
  }
  if (path === "/robots.txt") return new Response("User-agent: *\nDisallow: /\n", { headers: { "content-type": "text/plain", ...SEC } });
  const db = env.SG_DB;
  if (path === "/ack" && method === "GET") {
    if (!db) return htmlPage("<h1>拾光</h1><p>数据库未绑定。</p>", 500);
    await initDb(db); await applyResetPassphrase(env, db);
    const v = await verifyAckToken(db, url.searchParams.get("token") || "");
    if (!v) return htmlPage("<h1>链接无效</h1><p>这条确认链接不对，或口令重置后已失效。</p>", 400);
    if (v.expired) return htmlPage("<h1>链接已过期</h1><p>确认链接 7 天有效，这条已经过期了。</p>", 410);
    const item = await db.prepare("SELECT name,expiry,deleted_at FROM sg_items WHERE id=?").bind(v.payload.i).first();
    if (!item || item.deleted_at || item.expiry !== v.payload.e)
      return htmlPage("<h1>提醒已失效</h1><p>这项守望已删除或到期日已变更，不用再确认了。</p>", 410);
    // GET 只展示确认页，绝不直接确认（防邮件/聊天软件预取误触）
    return htmlPage("<h1>确认知悉这条提醒？</h1><p>【" + escHtml(item.name) + "】" + escHtml(nodeLabel(v.payload.n)) +
      "，到期 " + escHtml(item.expiry) + "。</p><p>确认后当前节点不再重复提醒，下一个节点照常守望。</p>" +
      "<form method=\"POST\" action=\"/api/ack\"><input type=\"hidden\" name=\"token\" value=\"" +
      escHtml(url.searchParams.get("token")) + "\"><button type=\"submit\">确认知悉</button></form>");
  }
  if (!path.startsWith("/api/")) return json({ error: "not found" }, 404);
  if (method !== "GET" && method !== "HEAD" && !ORIGIN_EXEMPT.has(path)) {
    const origin = req.headers.get("origin");
    if (origin) {
      let okOrigin = false;
      try { okOrigin = new URL(origin).host === url.host; } catch {}
      if (!okOrigin) return json({ error: "来源不合法" }, 403);
    }
  }
  if (!db) return json({ error: "数据库未绑定" }, 500);
  // 请求体（JSON 或 ack 表单），限大小
  let body = {};
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const len = Number(req.headers.get("content-length") || 0);
    if (len > 65536) return json({ error: "请求太大了" }, 413);
    const text = await req.text().catch(() => "");
    if (text.length > 65536) return json({ error: "请求太大了" }, 413);
    if (text.trim()) {
      const ct = req.headers.get("content-type") || "";
      if (ct.includes("application/x-www-form-urlencoded")) {
        body = Object.fromEntries(new URLSearchParams(text));
      } else {
        try { body = JSON.parse(text); }
        catch { return json({ error: "请求格式不对（JSON）" }, 400); }
        if (!isPlainObj(body)) return json({ error: "请求格式不对" }, 400);
      }
    }
  }
  await initDb(db);
  const resetActive = await applyResetPassphrase(env, db);
  const origin = publicOrigin(env, req);

  /* ----- 无会话接口：cron / 渠道 webhook / ack ----- */
  if (path === "/api/cron/run" && method === "POST") {
    if (!env.CRON_SECRET) return json({ error: "CRON_SECRET 未配置，定时扫描未启用", configured: false }, 503);
    const auth = req.headers.get("authorization") || "";
    const bearer = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!safeEq(bearer, env.CRON_SECRET)) return json({ error: "未授权" }, 401);
    const summary = await runReminders(env, db, origin, { source: "cron" });
    return json({ ok: true, summary, ...summary });
  }
  if ((path === "/api/telegram/webhook" || path === "/api/webhooks/telegram") && method === "POST") {
    const tgEff = effectiveChannel(env, await loadPrefs(db), "telegram");
    if (!tgEff.webhook_secret) return json({ error: "TELEGRAM_WEBHOOK_SECRET 未配置", configured: false }, 503);
    if (!safeEq(req.headers.get("x-telegram-bot-api-secret-token") || "", tgEff.webhook_secret))
      return json({ error: "未授权" }, 401);
    const cb = body.callback_query;
    if (!cb) return json({ ok: true, ignored: true });
    const chatId = cb.message && cb.message.chat && cb.message.chat.id;
    if (!tgEff.chat_id || String(chatId) !== String(tgEff.chat_id))
      return json({ error: "来源会话不合法" }, 403);
    const tgAnswer = async (text) => {
      if (!tgEff.bot_token || !cb.id) return;
      try {
        await fetchTimeout("https://api.telegram.org/bot" + tgEff.bot_token + "/answerCallbackQuery", {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ callback_query_id: cb.id, text }),
        }, 5000);
      } catch {}
    };
    const tgSend = async (text, rows) => {
      if (!tgEff.bot_token) return;
      try {
        await fetchTimeout("https://api.telegram.org/bot" + tgEff.bot_token + "/sendMessage", {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ chat_id: tgEff.chat_id, text, parse_mode: "HTML",
            disable_web_page_preview: true,
            ...(rows ? { reply_markup: { inline_keyboard: rows } } : {}) }),
        }, 5000);
      } catch {}
    };
    if (cb.data === "test:ack" || cb.data === "test:renew") {
      await tgAnswer("这是测试消息，按钮演示正常，不会改动真实事项");
      return json({ ok: true, test: true });
    }
    // 续期回调（规范：续期为回调）：先二次确认，确认后才真正续期
    const ren = parseRenewData(cb.data);
    if (ren) {
      if (ren.kind === "no") { await tgAnswer("已取消续期"); return json({ ok: true, cancelled: true }); }
      const item = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(ren.itemId).first();
      if (!item || item.deleted_at) { await tgAnswer("事项不存在"); return json({ error: "事项不存在" }, 404); }
      if (item.expiry !== ren.expiry) {
        await tgAnswer("这条提醒已过期（到期日已变更）");
        return json({ error: "这条提醒已过期（到期日已变更）" }, 410);
      }
      const viewRow = origin ? [{ text: "打开拾光", url: origin + "/?item=" + encodeURIComponent(item.id) + "&action=renew" }] : [];
      if (ren.kind === "ask") {
        const sug = suggestedRenewalServer(item);
        if (sug.known) {
          await tgSend("确认续期「<b>" + escHtml(item.name) + "</b>」吗？\n原到期日 " +
            escHtml(fmtDateLong(item.expiry)) + "，" + escHtml(sug.label) + "到 <b>" +
            escHtml(fmtDateLong(sug.date)) + "</b>（从原到期日往后算，提前续不丢天数）。",
            [[{ text: "确认续期", callback_data: tgCallback("renewok:" + item.id + ":" + item.expiry) },
              { text: "取消", callback_data: tgCallback("renewno:" + item.id) }], viewRow].filter((r) => r.length));
          await tgAnswer("请确认续期");
          return json({ ok: true, renew_confirm_sent: true });
        }
        if (sug.reason === "contract") {
          await tgSend("续期合同「<b>" + escHtml(item.name) + "</b>」：选续期时长（从原到期日 " +
            escHtml(fmtDateLong(item.expiry)) + " 往后算），自定义日期请打开拾光。",
            [[12, 24, 36].map((mo) => ({ text: "续期" + (mo / 12) + "年",
              callback_data: tgCallback("renewc:" + item.id + ":" + mo + ":" + item.expiry) })),
             [{ text: "取消", callback_data: tgCallback("renewno:" + item.id) }], viewRow].filter((r) => r.length));
          await tgAnswer("请选择续期时长");
          return json({ ok: true, renew_confirm_sent: true });
        }
        await tgSend("「<b>" + escHtml(item.name) + "</b>」还没选计费周期，续期按它直接对应。请打开拾光，在编辑里先选月付/季付/年付，再续期。",
          viewRow.length ? [viewRow] : undefined);
        await tgAnswer("请先选计费周期");
        return json({ ok: true, renew_needs_cycle: true });
      }
      // ok / contract：服务端重算新到期日，不信任回调里的日期
      const sug = ren.kind === "contract"
        ? { known: true, date: renewDateForItem(item, ren.months), label: "续期" + (ren.months / 12) + "年" }
        : suggestedRenewalServer(item);
      if (!sug.known) { await tgAnswer("请先在拾光里选计费周期"); return json({ error: "请先选计费周期" }, 409); }
      const rr = await applyRenew(db, item, sug.date);
      if (!rr.ok) { await tgAnswer(rr.error); return json({ error: rr.error }, rr.status); }
      await tgAnswer("已续期到 " + sug.date);
      await tgSend("「<b>" + escHtml(item.name) + "</b>」已" + escHtml(sug.label) +
        "，新到期日 <b>" + escHtml(fmtDateLong(sug.date)) + "</b>。", viewRow.length ? [viewRow] : undefined);
      return json({ ok: true, renewed: true, expiry: sug.date });
    }
    const ack = parseAckData(cb.data);
    if (!ack) return json({ ok: true, ignored: true });
    const r = await applyAck(db, ack.itemId, ack.node, ack.expiry, "", "telegram");
    await tgAnswer(r.ok ? "已确认知悉，当前节点不再重复提醒" : r.error);
    return r.ok ? json({ ok: true, acked: true }) : json({ error: r.error }, r.status);
  }
  if ((path === "/api/qq/webhook" || path === "/api/webhooks/qq") && method === "POST") {
    const qqEff = effectiveChannel(env, await loadPrefs(db), "qq");
    if (!qqEff.webhook_secret) return json({ error: "QQ_WEBHOOK_SECRET 未配置", configured: false }, 503);
    const provided = req.headers.get("x-qq-webhook-secret") || req.headers.get("x-webhook-secret") ||
      ((req.headers.get("authorization") || "").startsWith("Bearer ") ? req.headers.get("authorization").slice(7) : "");
    if (!safeEq(provided, qqEff.webhook_secret)) return json({ error: "未授权" }, 401);
    const target = body.target_id || body.user_id || body.openid || body.chat_id || body.group_id ||
      (body.author && (body.author.id || body.author.openid)) || (body.sender && (body.sender.user_id || body.sender.id));
    if (!qqEff.target_id || target == null || String(target) !== String(qqEff.target_id))
      return json({ error: "来源会话不合法" }, 403);
    const data = body.data || (body.action && body.action.data) || (body.button && body.button.data) ||
      body.callback_data || body.content || body.message;
    const ack = parseAckData(typeof data === "string" ? data.trim() : data);
    if (!ack) return json({ ok: true, ignored: true });
    const r = await applyAck(db, ack.itemId, ack.node, ack.expiry, "", "qq");
    return r.ok ? json({ ok: true, acked: true }) : json({ error: r.error }, r.status);
  }
  if (path === "/api/ack" && method === "POST") {
    const v = await verifyAckToken(db, body.token || "");
    const wantsHtml = (req.headers.get("content-type") || "").includes("application/x-www-form-urlencoded");
    if (!v) return wantsHtml ? htmlPage("<h1>链接无效</h1><p>这条确认链接不对。</p>", 400) : json({ error: "确认链接无效" }, 400);
    if (v.expired) return wantsHtml ? htmlPage("<h1>链接已过期</h1><p>确认链接 7 天有效。</p>", 410) : json({ error: "确认链接已过期" }, 410);
    const r = await applyAck(db, v.payload.i, v.payload.n, v.payload.e, v.payload.d || "", "link");
    if (!r.ok) return wantsHtml ? htmlPage("<h1>提醒已失效</h1><p>" + escHtml(r.error) + "</p>", r.status) : json({ error: r.error }, r.status);
    return wantsHtml
      ? htmlPage("<h1>已确认知悉 🌾</h1><p>当前节点不再重复提醒，下一个节点照常守望。</p>")
      : json({ ok: true, acked: true });
  }

  /* ----- 口令门 ----- */
  const credRaw = await getSetting(db, "pass_cred");
  const legacyHash = credRaw ? null : await getSetting(db, "pass_hash");
  const isSetup = !!(credRaw || legacyHash);
  if (path === "/api/status" && method === "GET") {
    const session = isSetup ? await authSession(req, db, ctx) : null;
    return json({ setup: isSetup, authed: !!session, version: VERSION,
      reset_passphrase: resetActive, remember: !!(session && session.remember) });
  }
  if ((path === "/api/setup" || path === "/api/login") && method === "POST") {
    for (const k of Object.keys(body))
      if (!["passphrase", "remember", "username"].includes(k)) return json({ error: "字段不在字典内：" + k, field: k }, 400);
    const remember = truthy(body.remember);
    if (path === "/api/setup") {
      if (isSetup) return json({ error: resetActive ? "口令已由环境变量 RESET_PASSPHRASE 设置" : "口令已设置" }, 409);
      const pass = typeof body.passphrase === "string" ? body.passphrase : "";
      if (pass.length < 6 || pass.length > 128) return json({ error: "口令至少 6 位" }, 400);
      const salt = randHex(16);
      const cred = JSON.stringify({ salt, hash: await pbkdf2(pass, salt) });
      const ins = await db.prepare("INSERT INTO sg_settings(k,v) VALUES('pass_cred',?) ON CONFLICT(k) DO NOTHING").bind(cred).run();
      if (!ins.meta || ins.meta.changes !== 1) return json({ error: "口令已设置" }, 409);
      await event(db, null, "setup", { result: "ok" });
      const s = await newSession(db, remember);
      return json({ ok: true, remember, expires_at: s.expires_at }, 200, { "set-cookie": s.cookie });
    }
    if (!isSetup) return json({ error: "还没设置口令" }, 409);
    const lockRow = await db.prepare("SELECT n,until FROM sg_login_lock WHERE id=1").first();
    if (lockRow && lockRow.until > Date.now())
      return json({ error: "试太多次了，歇一会儿再来", retry_after: Math.ceil((lockRow.until - Date.now()) / 1000) }, 429);
    let hash, salt;
    if (credRaw) { const c = JSON.parse(credRaw); hash = c.hash; salt = c.salt; }
    else { hash = legacyHash; salt = await getSetting(db, "pass_salt"); }
    const got = await pbkdf2(typeof body.passphrase === "string" ? body.passphrase : "", salt);
    if (!safeEq(got, hash)) {
      // 原子自增：单条 UPDATE...RETURNING 在 D1 内串行计数，
      // 并行错误口令各读各的旧值再写回的绕过路径不存在；锁过期后计数从 1 重来。
      const now = Date.now();
      const inc = await db.prepare(`INSERT INTO sg_login_lock(id,n,until) VALUES(1,1,0)
        ON CONFLICT(id) DO UPDATE SET
          n=CASE WHEN until>0 AND until<=? THEN 1 ELSE n+1 END,
          until=CASE WHEN (CASE WHEN until>0 AND until<=? THEN 1 ELSE n+1 END)>=?
            THEN MAX(until,?+?) ELSE 0 END
        RETURNING n,until`).bind(now, now, LOCK_FAILS, now, LOCK_MS).first();
      const locked = !!(inc && inc.n >= LOCK_FAILS);
      // 只记事件类型与结果/区间，绝不记输入内容
      await event(db, null, locked ? "login_locked" : "login_failed", { result: "failed", bucket: locked ? "locked" : "normal" });
      if (locked) return json({ error: "试太多次了，歇一会儿再来", retry_after: LOCK_MS / 1000 }, 429);
      return json({ error: "口令不对，再想想" }, 401);
    }
    // 成功清零也走原子条件更新：并行错误口令已触发锁定时，迟到的正确口令不放行、不清锁。
    const cleared = await db.prepare(`INSERT INTO sg_login_lock(id,n,until) VALUES(1,0,0)
      ON CONFLICT(id) DO UPDATE SET n=0,until=0 WHERE sg_login_lock.until<=?
      RETURNING n,until`).bind(Date.now()).first();
    if (!cleared)
      return json({ error: "试太多次了，歇一会儿再来", retry_after: LOCK_MS / 1000 }, 429);
    await db.prepare("DELETE FROM sg_sessions WHERE expires_at<=?").bind(Date.now()).run();
    await event(db, null, "login_success", { result: "ok", bucket: remember ? "remember" : "session" });
    const s = await newSession(db, remember);
    return json({ ok: true, remember, expires_at: s.expires_at }, 200, { "set-cookie": s.cookie });
  }

  /* ----- 以下全部需要登录 ----- */
  const session = await authSession(req, db, ctx);
  if (!session) return json({ error: "未登录" }, 401);
  if (path === "/api/logout" && method === "POST") {
    const t = cookie(req, "sg_session");
    if (t) await db.prepare("DELETE FROM sg_sessions WHERE token_hash=?").bind(await sha256(t)).run();
    await event(db, null, "logout", { result: "ok" });
    return json({ ok: true }, 200, { "set-cookie": "sg_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" });
  }
  /* 会话与设备「记住此设备」开关：改当前会话记住标记+有效期并重发 Cookie，立即生效 */
  if (path === "/api/session/remember" && method === "POST") {
    for (const k of Object.keys(body)) if (k !== "remember")
      return json({ error: "字段不在字典内：" + k, field: k }, 400);
    if (typeof body.remember !== "boolean")
      return json({ error: "记住此设备开关格式不对", field: "remember" }, 400);
    const t = cookie(req, "sg_session");
    const now = Date.now();
    const expires = now + (body.remember ? REMEMBER_MS : SESSION_MS);
    await db.prepare("UPDATE sg_sessions SET remember=?,expires_at=?,last_renewed_at=? WHERE token_hash=?")
      .bind(body.remember ? 1 : 0, expires, now, session.token_hash).run();
    await event(db, null, "remember_toggled", { result: "ok", bucket: body.remember ? "remember" : "session" });
    return json({ ok: true, remember: body.remember, expires_at: expires },
      200, { "set-cookie": sessionCookie(t, body.remember) });
  }
  if (path === "/api/items" && method === "GET") {
    // light=1：操作后的后台同步用，跳过 channelHealth（两条查询、含最近 400 条投递扫描，
    // 与事项增删改无关）；purge 只清超过撤销窗口的软删，不会吃掉窗口内的撤销。
    const light = url.searchParams.get("light") === "1";
    await purgeSoftDeleted(db);
    const [{ results }, prefs] = await Promise.all([
      db.prepare("SELECT * FROM sg_items WHERE deleted_at IS NULL ORDER BY done ASC, expiry ASC, created_at ASC").all(),
      loadPrefs(db),
    ]);
    const [states, health] = await Promise.all([
      reminderStatesFor(db, results),
      light ? Promise.resolve(null) : channelHealth(env, db, prefs),
    ]);
    const items = results.map((r, i) => rowOut(r, states[i]));
    const out = { items, prefs: prefsOut(env, prefs) };
    if (health) out.channel_health = health;
    return json(out);
  }
  if (path === "/api/items" && method === "POST") {
    const c = cleanItem(body, null);
    if (c.error) return json({ error: c.error, field: c.field }, 400);
    const id = randHex(8), now = Date.now();
    await db.prepare("INSERT INTO sg_items(id,type,name,expiry,advance_days,done,meta,created_at,updated_at) VALUES(?,?,?,?,?,0,?,?,?)")
      .bind(id, c.type, c.name, c.expiry, c.advance_days, JSON.stringify(c.meta), now, now).run();
    await event(db, id, "item_created", { result: "ok", bucket: bucketOf(daysBetween(shToday(), c.expiry)) });
    const r = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(id).first();
    return json({ item: rowOut(r, await reminderStateFor(db, r)) }, 201);
  }
  const m = path.match(/^\/api\/items\/([A-Za-z0-9_-]{1,64})(\/done|\/renew|\/undo|\/ack|\/check-domain)?$/);
  if (m) {
    const id = m[1], sub = m[2] || "";
    await purgeSoftDeleted(db);
    const existing = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(id).first();
    if (!existing) return json({ error: "事项不存在" }, 404);
    if (method === "POST" && sub === "/undo") {
      if (!existing.deleted_at) return json({ error: "这项没有被删除" }, 409);
      if (Date.now() - existing.deleted_at > UNDO_MS) {
        await purgeSoftDeleted(db);
        return json({ error: "撤销时间已过，事项已彻底删除" }, 410);
      }
      await db.prepare("UPDATE sg_items SET deleted_at=NULL,updated_at=? WHERE id=?").bind(Date.now(), id).run();
      await event(db, id, "item_undone", { result: "ok", bucket: bucketOf(daysBetween(shToday(), existing.expiry)) });
      const r = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(id).first();
      return json({ ok: true, item: rowOut(r, await reminderStateFor(db, r)) });
    }
    if (existing.deleted_at) return json({ error: "事项不存在" }, 404);
    if (method === "GET" && !sub) {
      return json({ item: rowOut(existing, await reminderStateFor(db, existing)) });
    }
    if (method === "POST" && sub === "/ack") {
      // 站内确认（合并溢出项没有按钮时也能确认）；停当前节点
      for (const k of Object.keys(body)) if (!["node", "expiry"].includes(k)) return json({ error: "字段不在字典内：" + k, field: k }, 400);
      let node = body.node, nodeDate = "";
      if (node !== undefined && !["30", "7", "1", "0", "overdue"].includes(node))
        return json({ error: "节点不对", field: "node" }, 400);
      if (!node) {
        const latest = await db.prepare(`SELECT node,node_date FROM sg_deliveries WHERE item_id=? AND expiry=?
          AND status IN ('sent','pending','queued','failed','dead','unconfigured') ORDER BY created_at DESC LIMIT 1`)
          .bind(id, existing.expiry).first();
        if (latest) { node = latest.node; nodeDate = latest.node_date; }
        else {
          const prefs = await loadPrefs(db);
          const due = dueNode(existing, prefs, shToday());
          if (!due) return json({ error: "当前没有待确认的提醒节点" }, 409);
          node = due.node; nodeDate = due.node_date;
        }
      }
      const expiry = body.expiry !== undefined ? body.expiry : existing.expiry;
      if (!isRealDate(expiry)) return json({ error: "到期日格式不对", field: "expiry" }, 400);
      const r = await applyAck(db, id, node, expiry, nodeDate, "site");
      if (!r.ok) return json({ error: r.error }, r.status);
      const row = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(id).first();
      return json({ ok: true, acked: true, node, item: rowOut(row, await reminderStateFor(db, row)) });
    }
    if (method === "POST" && sub === "/done") {
      for (const k of Object.keys(body)) if (k !== "done") return json({ error: "字段不在字典内：" + k, field: k }, 400);
      const done = truthy(body.done) ? 1 : 0;
      await db.prepare("UPDATE sg_items SET done=?,updated_at=? WHERE id=?").bind(done, Date.now(), id).run();
      if (done) await db.prepare(`UPDATE sg_deliveries SET status='cancelled',next_attempt_at=NULL,updated_at=?
        WHERE item_id=? AND status IN ('pending','failed','queued','unconfigured')`).bind(Date.now(), id).run();
      await event(db, id, done ? "item_done" : "item_reopened", { result: "ok", bucket: bucketOf(daysBetween(shToday(), existing.expiry)) });
      const r = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(id).first();
      return json({ ok: true, done: !!done, item: rowOut(r, await reminderStateFor(db, r)) });
    }
    if (method === "POST" && sub === "/renew") {
      for (const k of Object.keys(body)) if (k !== "expiry") return json({ error: "字段不在字典内：" + k, field: k }, 400);
      const expiry = typeof body.expiry === "string" ? body.expiry.trim() : "";
      const rr = await applyRenew(db, existing, expiry);
      if (!rr.ok) return json({ error: rr.error, field: "expiry" }, rr.status);
      const r = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(id).first();
      return json({ ok: true, item: rowOut(r, await reminderStateFor(db, r)) });
    }
    if (method === "POST" && sub === "/check-domain") {
      if (existing.type !== "domain") return json({ error: "只有域名事项能查" }, 400);
      let meta = {}; try { meta = normalizeLegacyMeta(JSON.parse(existing.meta || "{}")); } catch {}
      const domain = normalizeDomainName(existing.name) || normalizeDomainName(meta.domain);
      if (!domain) return json({ error: "域名格式不对，先在编辑里填好域名" }, 400);
      const res = await domainCheck(domain);
      if (res.rdap_expiry) meta.rdap_expiry = res.rdap_expiry;
      if (res.registrar && !meta.registrar) meta.registrar = res.registrar;
      if (res.ssl_expiry) meta.ssl_expiry = res.ssl_expiry;
      meta.checked_at = shToday();
      delete meta.domain;
      if (res.rdap_expiry) {
        await db.prepare("UPDATE sg_items SET name=?,expiry=?,meta=?,updated_at=? WHERE id=?")
          .bind(domain, res.rdap_expiry, JSON.stringify(meta), Date.now(), id).run();
      } else {
        await db.prepare("UPDATE sg_items SET name=?,meta=?,updated_at=? WHERE id=?")
          .bind(domain, JSON.stringify(meta), Date.now(), id).run();
      }
      await event(db, id, "domain_checked", { result: res.errors.length ? "partial" : "ok", bucket: bucketOf(daysBetween(shToday(), res.rdap_expiry || existing.expiry)) });
      const r = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(id).first();
      return json({ check: res, item: rowOut(r, await reminderStateFor(db, r)) });
    }
    if ((method === "POST" || method === "PUT" || method === "PATCH") && !sub) {
      const c = cleanItem(body, existing);
      if (c.error) return json({ error: c.error, field: c.field }, 400);
      await db.prepare("UPDATE sg_items SET type=?,name=?,expiry=?,advance_days=?,meta=?,updated_at=? WHERE id=?")
        .bind(c.type, c.name, c.expiry, c.advance_days, JSON.stringify(c.meta), Date.now(), id).run();
      await event(db, id, "item_updated", { result: "ok", bucket: bucketOf(daysBetween(shToday(), c.expiry)) });
      const r = await db.prepare("SELECT * FROM sg_items WHERE id=?").bind(id).first();
      return json({ item: rowOut(r, await reminderStateFor(db, r)) });
    }
    if (method === "DELETE" && !sub) {
      const now = Date.now();
      await db.prepare("UPDATE sg_items SET deleted_at=?,updated_at=? WHERE id=?").bind(now, now, id).run();
      await event(db, id, "item_deleted", { result: "ok", bucket: bucketOf(daysBetween(shToday(), existing.expiry)) });
      return json({ ok: true, deleted: true, undo_until: now + UNDO_MS, undo_window_ms: UNDO_MS });
    }
  }
  if (path === "/api/prefs" && method === "POST") {
    for (const k of Object.keys(body))
      if (!["advance", "overdue_daily", "quiet", "in_app", "channels", "webhook", "webhook_url", "webhook_platform", "webhook_secret"].includes(k))
        return json({ error: "字段不在字典内：" + k, field: k }, 400);
    const prev = await loadPrefs(db);
    const prefs = JSON.parse(JSON.stringify(prev));
    if (body.overdue_daily !== undefined) {
      if (typeof body.overdue_daily !== "boolean")
        return json({ error: "逾期后每日开关格式不对", field: "overdue_daily" }, 400);
      prefs.overdue_daily = body.overdue_daily;
    }
    if (body.advance !== undefined) {
      if (typeof body.advance !== "string")
        return json({ error: "全局提前提醒只能选 30/7/1/0 节点的组合", field: "advance" }, 400);
      const adv = body.advance.trim();
      if (adv === "") {
        if (!prefs.overdue_daily)
          return json({ error: "至少留一个提醒节点", field: "advance" }, 400);
        prefs.advance = ""; // 提前节点全关，只留逾期后每日
      } else if (!ADVANCE_OPTIONS.includes(adv)) {
        return json({ error: "全局提前提醒只能选 30/7/1/0 节点的组合", field: "advance" }, 400);
      } else prefs.advance = adv;
    }
    if (!prefs.advance && !prefs.overdue_daily)
      return json({ error: "至少留一个提醒节点", field: "advance" }, 400);
    if (body.quiet !== undefined) {
      if (typeof body.quiet !== "string") return json({ error: "免打扰时段格式如 23:00-08:00", field: "quiet" }, 400);
      const q = body.quiet.trim();
      if (q && !parseQuiet(q)) return json({ error: "免打扰时段格式如 23:00-08:00", field: "quiet" }, 400);
      prefs.quiet = q;
    }
    if (body.in_app !== undefined) {
      if (typeof body.in_app !== "boolean") return json({ error: "应用内通知开关格式不对", field: "in_app" }, 400);
      prefs.in_app = body.in_app;
    }
    const applyChannel = (ch, v) => applyChannelPrefs(prefs, ch, v);
    if (body.channels !== undefined) {
      if (!isPlainObj(body.channels)) return json({ error: "channels 格式不对", field: "channels" }, 400);
      for (const [ch, v] of Object.entries(body.channels)) {
        if (!CHANNELS.includes(ch)) return json({ error: "渠道不在字典内：" + ch, field: ch }, 400);
        const e = applyChannel(ch, v);
        if (e) return json({ error: e }, 400);
      }
    }
    if (body.webhook !== undefined) { const e = applyChannel("webhook", body.webhook); if (e) return json({ error: e }, 400); }
    if (body.webhook_url !== undefined) { const e = applyChannel("webhook", { url: body.webhook_url }); if (e) return json({ error: e }, 400); }
    if (body.webhook_platform !== undefined) { const e = applyChannel("webhook", { platform: body.webhook_platform }); if (e) return json({ error: e }, 400); }
    if (body.webhook_secret !== undefined) { const e = applyChannel("webhook", { secret: body.webhook_secret }); if (e) return json({ error: e }, 400); }
    // 电报设置变更（或还没回调密钥）时自动注册按钮回调 webhook；
    // 自动保存每次都带全部渠道，无变更不重复注册、不反复覆盖机器人 webhook。
    let tgWebhook = null;
    const tgInBody = isPlainObj(body.channels) && body.channels.telegram !== undefined;
    const pt = prev.channels.telegram, nt = prefs.channels.telegram;
    const tgChanged = pt.enabled !== nt.enabled || channelChanged(prev, prefs, "telegram");
    const tgEffNow = effectiveChannel(env, prefs, "telegram");
    if (tgInBody && nt.enabled && tgEffNow.bot_token && (tgChanged || !tgEffNow.webhook_secret)) {
      tgWebhook = await registerTelegramWebhook(env, prefs, origin);
      await setSetting(db, "prefs", JSON.stringify(prefs));
      await event(db, null, "telegram_webhook",
        { channel: "telegram", result: tgWebhook.ok ? "sent" : "failed", bucket: "prefs" });
      if (!tgWebhook.ok) {
        await updateHealth(db, "telegram", false, "telegram_webhook_" + (tgWebhook.error || "failed"));
        return json({ error: "电报按钮回调注册失败，设置已保存但按钮暂时点不了（" +
            (tgWebhook.error || "failed") + "），检查 Bot Token 后重新保存或点发送测试提醒重试",
          prefs: prefsOut(env, prefs), telegram_webhook: tgWebhook,
          channel_health: await channelHealth(env, db, prefs) }, 502);
      }
    }
    const w = prefs.channels.webhook, pw = prev.channels.webhook;
    if (w.url && !validWebhookUrl(w.url)) {
      w.enabled = false;
      await setSetting(db, "prefs", JSON.stringify(prefs));
      return json({ error: "Webhook 地址不合法（需 https:// 开头），未启用", prefs: prefsOut(env, prefs),
        ...(tgWebhook ? { telegram_webhook: tgWebhook } : {}) }, 400);
    }
    if (w.enabled && !w.url) {
      w.enabled = false;
      await setSetting(db, "prefs", JSON.stringify(prefs));
      return json({ error: "Webhook 还没填地址，未启用", prefs: prefsOut(env, prefs),
        ...(tgWebhook ? { telegram_webhook: tgWebhook } : {}) }, 400);
    }
    // Webhook 新启用或地址/平台/密钥变更时先连通测试，失败不启用并报错
    const webhookChanged = channelChanged(prev, prefs, "webhook");
    if (w.enabled && (!pw.enabled || webhookChanged)) {
      const testEntry = makeTestEntry(origin);
      const r = await sendChannel(env, prefs, "webhook", [testEntry], 0, true);
      if (!r.ok) {
        w.enabled = false;
        await setSetting(db, "prefs", JSON.stringify(prefs));
        await updateHealth(db, "webhook", false, r.error || "failed");
        await event(db, null, "test_notify", { channel: "webhook", result: "failed", bucket: "prefs" });
        return json({ error: "Webhook 连通测试失败，未启用（" + (r.error || "failed") + "）",
          prefs: prefsOut(env, prefs), channel_health: await channelHealth(env, db, prefs) }, 502);
      }
      await updateHealth(db, "webhook", true);
      await event(db, null, "test_notify", { channel: "webhook", result: "sent", bucket: "prefs" });
    }
    await setSetting(db, "prefs", JSON.stringify(prefs));
    await event(db, null, "prefs_updated", { result: "ok", bucket: prefs.advance });
    return json({ ok: true, prefs: prefsOut(env, prefs),
      ...(tgWebhook ? { telegram_webhook: tgWebhook } : {}),
      channel_health: await channelHealth(env, db, prefs) });
  }
  if (path === "/api/reminders/run" && method === "POST") {
    const summary = await runReminders(env, db, origin, { source: "manual" });
    const prefs = await loadPrefs(db);
    return json({ ok: true, summary, ...summary, channel_health: await channelHealth(env, db, prefs) });
  }
  if (path === "/api/test-notify" && method === "POST") {
    for (const k of Object.keys(body)) if (k !== "channel") return json({ error: "字段不在字典内：" + k, field: k }, 400);
    if (body.channel !== undefined && !CHANNELS.includes(body.channel))
      return json({ error: "渠道只能是 telegram / qq / email / webhook", field: "channel" }, 400);
    const prefs = await loadPrefs(db);
    const targets = body.channel ? [body.channel] : CHANNELS;
    const results = {};
    const testEntry = makeTestEntry(origin);
    // 发送测试前先注册电报按钮回调，保证这张测试卡片的按钮点了就有反馈；
    // 注册失败不拦发送，但结果里如实标注，绝不假装按钮可用。
    let tgWebhook = null;
    if (targets.includes("telegram")) {
      const cfgTg = channelConfig(env, prefs, "telegram");
      if (cfgTg.configured && (cfgTg.enabled || body.channel === "telegram")) {
        tgWebhook = await registerTelegramWebhook(env, prefs, origin);
        if (tgWebhook.generated) await setSetting(db, "prefs", JSON.stringify(prefs));
        await event(db, null, "telegram_webhook",
          { channel: "telegram", result: tgWebhook.ok ? "sent" : "failed", bucket: "test" });
        if (!tgWebhook.ok)
          await updateHealth(db, "telegram", false, "telegram_webhook_" + (tgWebhook.error || "failed"));
      }
    }
    for (const ch of targets) {
      const cfg = channelConfig(env, prefs, ch);
      if (!body.channel && !cfg.enabled) {
        results[ch] = { ok: false, status: "disabled", enabled: false, configured: cfg.configured, missing: cfg.missing };
        await event(db, null, "test_notify", { channel: ch, result: "disabled", bucket: "test" });
        continue;
      }
      const r = await sendChannel(env, prefs, ch, [testEntry], 0, true);
      results[ch] = { ok: r.ok, status: r.status, enabled: cfg.enabled, configured: cfg.configured,
        ...(r.missing ? { missing: r.missing } : {}), ...(r.error && !r.ok ? { error: r.error } : {}),
        ...(r.degraded ? { degraded: r.degraded } : {}),
        ...(ch === "telegram" && tgWebhook ? { webhook: tgWebhook } : {}) };
      if (r.status === "sent") await updateHealth(db, ch, true);
      else if (r.status === "failed") await updateHealth(db, ch, false, r.error || "failed");
      await event(db, null, "test_notify", { channel: ch, result: r.status, bucket: "test" });
    }
    if (tgWebhook && !tgWebhook.ok)
      await updateHealth(db, "telegram", false, "telegram_webhook_" + (tgWebhook.error || "failed"));
    const okCount = Object.values(results).filter((r) => r.ok).length;
    let message = okCount === targets.length ? "测试提醒已发送到全部渠道。"
      : okCount > 0 ? "测试提醒已发送到 " + okCount + " 个渠道，其余见逐渠道结果（未配置不会假装成功）。"
      : "测试提醒没有发出去：渠道未配置或发送失败，见逐渠道结果。";
    if (tgWebhook && tgWebhook.ok) message += "电报按钮回调已注册，点卡片按钮应有反馈。";
    if (tgWebhook && !tgWebhook.ok)
      message += "但电报按钮回调注册失败（" + (tgWebhook.error || "failed") + "），按钮暂时点不了。";
    return json({ ok: okCount === targets.length, message, results, channel_health: await channelHealth(env, db, prefs) });
  }
  if (path === "/api/logs" && method === "GET") {
    const itemId = url.searchParams.get("item") || "";
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 50) || 50));
    const { results } = itemId
      ? await db.prepare("SELECT id,item_id,kind,channel,node,result,bucket,created_at FROM sg_events WHERE item_id=? ORDER BY id DESC LIMIT ?").bind(itemId, limit).all()
      : await db.prepare("SELECT id,item_id,kind,channel,node,result,bucket,created_at FROM sg_events ORDER BY id DESC LIMIT ?").bind(limit).all();
    return json({ logs: results.map((r) => ({ ...r, message: EVENT_MESSAGES[r.kind] || r.kind })) });
  }
  return json({ error: "not found" }, 404);
}

export default {
  async fetch(req, env) {
    const ctx = {};
    try {
      const res = await handle(req, env, ctx);
      if (ctx.renewCookie && !res.headers.get("set-cookie")) {
        const h = new Headers(res.headers);
        h.set("set-cookie", ctx.renewCookie);
        return new Response(res.body, { status: res.status, headers: h });
      }
      return res;
    } catch (e) {
      console.log(JSON.stringify({ level: "error", path: new URL(req.url).pathname, message: String(e && e.message || e) }));
      return json({ error: "服务器开小差了，稍后再试" }, 500);
    }
  },
  // Pages 无 Cron 触发器；若迁到 Workers 可直接用 scheduled。Pages 部署走 POST /api/cron/run 外部触发。
  async scheduled(event, env, ctx) {
    const db = env.SG_DB;
    if (!db) return;
    await initDb(db);
    await applyResetPassphrase(env, db);
    const run = runReminders(env, db, publicOrigin(env, null), { source: "cron" });
    if (ctx && ctx.waitUntil) ctx.waitUntil(run); else await run;
  },
};
