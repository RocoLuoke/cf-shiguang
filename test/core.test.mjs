// 拾光 v2.9 core + contract test: real worker code + node:sqlite as D1 stand-in.
//
// v2.9 backend contract pinned by this file (aligned with src/worker.js):
// - GET /api/status -> { setup, authed, version:"v2.9", remember:boolean,
//     reset_passphrase:boolean }. remember reflects the current session.
// - POST /api/setup | /api/login { passphrase, remember?:boolean }
//     remember omitted/false -> session cookie (NO Max-Age/Expires).
//     remember:true -> Max-Age=2592000 (30d), sliding renewal on use.
//     5 consecutive wrong logins lock for 15 min: correct passphrase during
//     lockout still gets 429 (retry_after ~= 900s). Counting is one atomic
//     UPDATE...RETURNING, so parallel wrong logins cannot bypass the lock.
// - GET /api/items -> { items, prefs, channel_health } (top level).
//     prefs = { advance:"30,7,1,0" (default), overdue_daily:true (default,
//     toggleable; advance may be "" only when overdue_daily is on, never
//     both off), quiet:"23:00-08:00" (default,
//     Asia/Shanghai), channels:{ telegram|qq|email|webhook:
//     { enabled, configured, missing[] } }, webhook:{...} }.
//     prefs.channels.webhook also carries platform (feishu|wecom|generic),
//     url_masked, signature_configured. Secrets/URLs never leak in full.
//     channel_health = { <channel>:{ enabled, configured, missing, status,
//     last_success_at, last_failure_at, last_error, consecutive_failures },
//     overall, red }.
//     Each item carries reminder:{ unconfirmed, unconfirmed_count,
//     deliveries:[...] }.
// - Advance tiers are exactly three: "30,7,1,0" | "7,1,0" | "0"
//   (global prefs.advance and per-item advance_days; empty advance_days
//   follows the global tier). Anything else -> 400.
// - Field dictionary is strict per type (required provider/registrar/party,
//   enums, dates, http(s) management_url, masked account_id/instance_id,
//   legacy fields mapped). Unknown/cross-type keys -> 400.
// - POST /api/items/:id/renew { expiry } sets new expiry, clears done;
//   ack state is per expiry+node so the new cycle notifies again.
// - DELETE /api/items/:id soft-deletes: undo_until ~= now+10000;
//   POST .../undo within 10s restores, after 10s fails, live item -> 409.
// - GET /api/items?light=1 -> { items, prefs } without channel_health
//   (post-mutation background sync; full load keeps channel_health).
// - No example/seed feature in the clean release: POST /api/seed and
//   DELETE /api/examples are gone (404), the UI has no example entry, and
//   legacy is_example rows in an old DB are purged on init (real items and
//   the passphrase are untouched); migration never guesses examples by
//   name/note, so a real item whose name contains 示例 survives.
// - POST /api/cron/run requires Authorization: Bearer $CRON_SECRET (the
//   Cloudflare env name; the GitHub Actions secret SG_CRON_SECRET must hold
//   the same value). Unset -> 503, wrong/missing -> 401, POST only.
//   "Now" is the server clock (Asia/Shanghai); tests pin Date.now.
//   Nodes: exact days-left 30/7/1/0 from the effective tier, plus overdue
//   daily. Channel matrix: 30/7 -> telegram+webhook; 1/0/overdue -> all
//   four. Quiet hours (and the 08:00 morning floor) queue without
//   consuming the node; queued deliveries send when the window opens.
//   Idempotent per item+node+node_date+expiry+channel. Failed deliveries
//   retry after 1m/5m/30m (email 30m; max 4 attempts, email 2), telegram's
//   2nd failure escalates to qq+email. Unconfigured never counts as sent.
// - Ack stops the CURRENT node only; later nodes still fire. Notification
//   ack link is PUBLIC_BASE_URL + /ack?token=...; GET shows a confirm page
//   (never acks on prefetch), POST /api/ack {token} acks, repeat is
//   idempotent, tampered -> 400. Telegram callback (TELEGRAM_WEBHOOK_SECRET
//   header + chat check) and QQ button (QQ_WEBHOOK_SECRET + target check)
//   ack the same way. POST /api/items/:id/ack acks from the UI.
// - POST /api/test-notify -> { ok, message, results:{ <channel>:{ ok,
//     status, enabled, configured, missing?, error? } }, channel_health }.
//     results is an OBJECT keyed by channel. Unconfigured/disabled are
//     reported honestly, never faked; ok only if every target succeeded.
// - Webhook is configured in prefs (channels.webhook {enabled, platform:
//   feishu|wecom|generic, url, secret}), NOT via env format. Enabling or
//   changing it runs a real connectivity test; failure/invalid URL/missing
//   URL -> 400/502 and the channel stays disabled. Webhook URL and QQ
//   endpoint must be https:// at save time and again before sending
//   (legacy http values fail honestly with *_not_https, never sent).
// - Env names (Cloudflare): TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID,
//   TELEGRAM_WEBHOOK_SECRET, QQ_BOT_ENDPOINT, QQ_BOT_TOKEN, QQ_TARGET_ID,
//   QQ_WEBHOOK_SECRET, RESEND_API_KEY, EMAIL_FROM, EMAIL_TO, CRON_SECRET,
//   WEBHOOK_SECRET (fallback webhook signing secret), PUBLIC_BASE_URL,
//   RESET_PASSPHRASE, SG_DB binding. Ack signing secret is generated and
//   stored in D1 (rotated on passphrase reset), not an env var. The reset
//   marker stored in D1 is salted PBKDF2 (legacy SHA-256 markers upgrade
//   in place without clearing sessions).
// - Notification format (prototype unified model): title status-style
//   (明天到期/今天到期/N 天后到期/已逾期 N 天), body name / type · long
//   expiry · remain / note (owner approved note in notifications), actions
//   查看/续期/确认知悉. contract_no / attachment / masked ids / secrets
//   never appear in notification payloads or event logs.
// - Channel fields are table-driven (CHANNEL_FIELDS): defaults/load/env
//   fallback/missing/masked-out/save validation share one definition;
//   blank secret keeps, blank plain clears, webhook "***" keeps and its
//   secret is stored untrimmed (pinned by snapshot tests below).
// - Home shell: ETag (content-derived) + private/no-cache/must-revalidate;
//   If-None-Match -> 304, strong refresh (Cache-Control: no-cache) -> 200.
//   APIs stay no-store. Scan is batched: empty ~7 statements/3 round-trips,
//   busy 10x4 ~62/11 (query-count tests pin the ceilings).
import { DatabaseSync } from "node:sqlite";
import worker from "../_worker.js";

let pass = 0, fail = 0;
function check(name, cond, extra = "") {
  if (cond) { pass++; console.log("ok -", name); }
  else { fail++; console.log("FAIL -", name, extra); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- fake clock: cron "now" is the server clock, so pin Date.now ----
let fakeNow = null;
const realNow = Date.now.bind(Date);
Date.now = () => (fakeNow === null ? realNow() : fakeNow);
const setClock = (iso) => { fakeNow = Date.parse(iso); };
const clearClock = () => { fakeNow = null; };

// ---- stub fetch capture (channels + domain check) ----
let fetchCalls = [];
let fetchHandler = null; // (url, opts) -> Response | null
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
  const bodyText = typeof opts.body === "string" ? opts.body : "";
  let json = null; try { json = JSON.parse(bodyText); } catch {}
  const headers = {};
  const h = opts.headers || {};
  if (h instanceof Headers) h.forEach((v, k) => { headers[k.toLowerCase()] = v; });
  else for (const [k, v] of Object.entries(h)) headers[k.toLowerCase()] = v;
  fetchCalls.push({ url: u, method: opts.method || "GET", headers, bodyText, json });
  if (fetchHandler) { const r = await fetchHandler(u, opts); if (r) return r; }
  return new Response(JSON.stringify({ ok: true, id: "stub" }),
    { status: 200, headers: { "content-type": "application/json" } });
};
const callsTo = (frag) => fetchCalls.filter((c) => c.url.includes(frag));

// ---- client factory: fresh D1 + env per scenario ----
function makeClient(envOverrides = {}) {
  const sqlite = new DatabaseSync(":memory:");
  // 查询计数口径：statements=执行的 SQL 条数；roundTrips=await 的 DB 调用数（batch 算 1 次往返）
  const dbStats = { statements: 0, roundTrips: 0, reset() { this.statements = 0; this.roundTrips = 0; } };
  function stmt(sql, params = []) {
    const exec = {
      run() { const info = sqlite.prepare(sql).run(...params); return { success: true, meta: { changes: Number(info.changes) } }; },
      first() { return sqlite.prepare(sql).get(...params) ?? null; },
      all() { return { results: sqlite.prepare(sql).all(...params) }; },
      // D1 batch: SELECT 语句的结果带 results，写语句带 meta.changes
      batchOne() { return /^\s*select/i.test(sql)
        ? { success: true, results: sqlite.prepare(sql).all(...params), meta: { changes: 0 } }
        : this.run(); },
    };
    return {
      _exec: exec,
      bind(...p) { return stmt(sql, p); },
      async run() { dbStats.statements++; dbStats.roundTrips++; return exec.run(); },
      async first() { dbStats.statements++; dbStats.roundTrips++; return exec.first(); },
      async all() { dbStats.statements++; dbStats.roundTrips++; return exec.all(); },
    };
  }
  const db = { prepare: (sql) => stmt(sql),
    async batch(stmts) { dbStats.roundTrips++; dbStats.statements += stmts.length;
      const out = []; for (const s of stmts) out.push(s._exec.batchOne()); return out; } };
  const env = { SG_DB: db, ...envOverrides };
  const client = { env, sqlite, dbStats, cookie: "" };
  client.call = async (method, path, body, extraHeaders = {}, opts = {}) => {
    const cookie = opts.cookie !== undefined ? opts.cookie : client.cookie;
    const req = new Request("https://shiguang.test" + path, {
      method,
      headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}), ...extraHeaders },
      body: body ? JSON.stringify(body) : undefined,
    });
    const res = await worker.fetch(req, env);
    const sc = res.headers.get("set-cookie");
    if (sc && opts.cookie === undefined) client.cookie = sc.split(";")[0];
    const text = await res.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    return { status: res.status, data, headers: res.headers, setCookie: sc || "" };
  };
  client.setup = async (remember) => client.call("POST", "/api/setup",
    { passphrase: "test-pass-拾光", ...(remember !== undefined ? { remember } : {}) });
  return client;
}

const day = (d) => new Date(Date.now() + d * 864e5).toISOString().slice(0, 10);
// Fixed cron date: 2027-03-15 Asia/Shanghai; expiry offsets from that date.
const CRON_DATE = "2027-03-15";
const cronDay = (d) => new Date(Date.parse(CRON_DATE + "T00:00:00Z") + d * 864e5).toISOString().slice(0, 10);
const atClock = (dateStr, hhmm = "12:00") => setClock(`${dateStr}T${hhmm}:00+08:00`);
const bearer = (secret) => ({ authorization: "Bearer " + secret });
const channelState = (data, name) => (data && data.prefs && data.prefs.channels && data.prefs.channels[name]) || null;
const resultOf = (data, name) => (data && data.results && !Array.isArray(data.results) && data.results[name]) || null;
const TG_ENV = { TELEGRAM_BOT_TOKEN: "tg-token-SECRETVALUE", TELEGRAM_CHAT_ID: "424242" };
const QQ_ENV = { QQ_BOT_ENDPOINT: "https://qq.example.test/send", QQ_BOT_TOKEN: "qq-token-SECRETVALUE", QQ_TARGET_ID: "qq-target-1" };
const EMAIL_ENV = { RESEND_API_KEY: "resend-key-SECRETVALUE", EMAIL_FROM: "拾光 <sg@example.test>", EMAIL_TO: "owner@example.test" };

// ============================================================ status / setup / remember
{
  const c = makeClient();
  let r = await c.call("GET", "/api/status");
  check("status v2.9 setup=false authed=false remember=false",
    r.data.version === "v2.9" && r.data.setup === false && r.data.authed === false && r.data.remember === false,
    JSON.stringify(r.data));
  r = await c.call("GET", "/api/items");
  check("unauth items 401", r.status === 401);
  r = await c.call("POST", "/api/setup", { passphrase: "123" });
  check("short passphrase rejected", r.status === 400);
  r = await c.setup(); // remember omitted -> session cookie
  check("setup ok + session cookie (no Max-Age/Expires)",
    r.status === 200 && c.cookie.startsWith("sg_session=")
    && !/max-age=/i.test(r.setCookie) && !/expires=/i.test(r.setCookie), r.setCookie);
  check("cookie HttpOnly Secure SameSite=Lax Path=/",
    /httponly/i.test(r.setCookie) && /secure/i.test(r.setCookie)
    && /samesite=lax/i.test(r.setCookie) && /path=\//i.test(r.setCookie), r.setCookie);
  r = await c.call("GET", "/api/status");
  check("status authed, remember=false for session cookie",
    r.data.setup === true && r.data.authed === true && r.data.remember === false, JSON.stringify(r.data));
  r = await c.call("POST", "/api/setup", { passphrase: "another-pass" });
  check("second setup 409", r.status === 409);
  await c.call("POST", "/api/logout", {}); c.cookie = "";
  r = await c.call("POST", "/api/login", { passphrase: "test-pass-拾光", remember: true });
  check("login remember:true -> Max-Age=2592000 (30d)",
    r.status === 200 && /max-age=2592000/i.test(r.setCookie), r.setCookie);
  r = await c.call("GET", "/api/status");
  check("status remember=true after remember login", r.data.remember === true, JSON.stringify(r.data));
  // sliding: shrink stored expiry to +1h, authed request must extend to ~30d
  c.sqlite.prepare("UPDATE sg_sessions SET expires_at=?").run(Date.now() + 3600e3);
  r = await c.call("GET", "/api/items");
  const row = c.sqlite.prepare("SELECT MAX(expires_at) AS e FROM sg_sessions").get();
  check("remember session slides (expiry extended to ~30d on use)",
    r.status === 200 && row.e > Date.now() + 29 * 864e5, String(row.e - Date.now()));
  await c.call("POST", "/api/logout", {}); c.cookie = "";
  r = await c.call("POST", "/api/login", { passphrase: "test-pass-拾光" });
  check("login default -> session cookie again",
    r.status === 200 && !/max-age=/i.test(r.setCookie) && !/expires=/i.test(r.setCookie), r.setCookie);
  r = await c.call("GET", "/api/status");
  check("status remember=false after default login", r.data.remember === false, JSON.stringify(r.data));
  // 会话与设备开关：POST /api/session/remember 立即改当前会话+Cookie
  r = await c.call("POST", "/api/session/remember", { remember: "yes" });
  check("session remember non-boolean 400", r.status === 400, JSON.stringify(r.data));
  r = await c.call("POST", "/api/session/remember", { remember: true, extra: 1 });
  check("session remember unknown field 400", r.status === 400, JSON.stringify(r.data));
  r = await c.call("POST", "/api/session/remember", { remember: true });
  check("session remember on -> Max-Age=2592000 cookie",
    r.status === 200 && r.data.remember === true && /max-age=2592000/i.test(r.setCookie), r.setCookie);
  r = await c.call("GET", "/api/status");
  check("status remember=true after toggle on", r.data.remember === true, JSON.stringify(r.data));
  r = await c.call("POST", "/api/session/remember", { remember: false });
  check("session remember off -> session cookie (no Max-Age)",
    r.status === 200 && r.data.remember === false && !/max-age=/i.test(r.setCookie), r.setCookie);
  r = await c.call("GET", "/api/status");
  check("status remember=false after toggle off", r.data.remember === false, JSON.stringify(r.data));
}
{
  const c = makeClient();
  const r = await c.setup(true);
  check("setup remember:true -> Max-Age=2592000",
    r.status === 200 && /max-age=2592000/i.test(r.setCookie), r.setCookie);
  const s = await c.call("GET", "/api/status");
  check("status remember=true after remember setup", s.data.remember === true, JSON.stringify(s.data));
}

// ============================================================ login lockout: 5 wrong -> 15 min
{
  const c = makeClient();
  await c.setup();
  await c.call("POST", "/api/logout", {}); c.cookie = "";
  let r;
  for (let i = 1; i <= 4; i++) r = await c.call("POST", "/api/login", { passphrase: "wrong-" + i });
  check("4 wrong logins -> 401 calm", r.status === 401 && String(r.data.error || "").includes("再想想"), JSON.stringify(r.data));
  r = await c.call("POST", "/api/login", { passphrase: "test-pass-拾光" });
  check("correct login still works after 4 wrong (counter resets)", r.status === 200, JSON.stringify(r.data));
  await c.call("POST", "/api/logout", {}); c.cookie = "";
  for (let i = 1; i <= 5; i++) r = await c.call("POST", "/api/login", { passphrase: "wrong-" + i });
  check("5th wrong login -> 429 lock", r.status === 429, String(r.status));
  r = await c.call("POST", "/api/login", { passphrase: "test-pass-拾光" });
  check("locked 15min: correct passphrase gets 429 during lockout",
    r.status === 429 && Math.abs((r.data.retry_after || 0) - 900) < 120, JSON.stringify(r.data));
  c.sqlite.prepare("UPDATE sg_login_lock SET until=? WHERE id=1").run(Date.now() - 1000);
  r = await c.call("POST", "/api/login", { passphrase: "test-pass-拾光" });
  check("login works after lock expiry", r.status === 200, JSON.stringify(r.data));
}

// ============================================================ login lockout: parallel wrong logins still lock (atomic count)
{
  const c = makeClient();
  await c.setup();
  await c.call("POST", "/api/logout", {}); c.cookie = "";
  const rs = await Promise.all(Array.from({ length: 8 }, (_, i) =>
    c.call("POST", "/api/login", { passphrase: "parallel-wrong-" + i }, {}, { cookie: "" })));
  const row = c.sqlite.prepare("SELECT n,until FROM sg_login_lock WHERE id=1").get();
  check("parallel wrong logins: atomic count reaches lock (some 429, n>=5, until future)",
    rs.some((x) => x.status === 429) && row && row.n >= 5 && row.until > Date.now(),
    JSON.stringify(rs.map((x) => x.status)) + " " + JSON.stringify(row));
  const r = await c.call("POST", "/api/login", { passphrase: "test-pass-拾光" }, {}, { cookie: "" });
  check("parallel lock: correct passphrase still 429 during lockout", r.status === 429, String(r.status));
}

// ============================================================ legacy example purge on init
{
  const c = makeClient();
  c.sqlite.exec(`CREATE TABLE sg_items (
    id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, expiry TEXT NOT NULL,
    advance_days TEXT, done INTEGER DEFAULT 0, meta TEXT DEFAULT '{}',
    created_at INTEGER, updated_at INTEGER, deleted_at INTEGER, is_example INTEGER DEFAULT 0)`);
  const ins = c.sqlite.prepare("INSERT INTO sg_items(id,type,name,expiry,meta,is_example,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)");
  ins.run("ex1", "subscription", "音乐会员", day(0), JSON.stringify({ provider: "示例服务商", note: "示例数据，可在设置里一键清除" }), 1, 1, 1);
  ins.run("real1", "subscription", "我的订阅", day(9), JSON.stringify({ provider: "服务商" }), 0, 1, 1);
  ins.run("real2", "contract", "示例合同（真实事项）", day(10), JSON.stringify({ party: "对方" }), 0, 1, 1);
  ins.run("real3", "subscription", "真实订阅", day(11), JSON.stringify({ provider: "服务商", note: "备注里写了示例二字" }), 0, 1, 1);
  await c.setup();
  const r = await c.call("GET", "/api/items");
  const ids = (r.data.items || []).map((x) => x.id).sort();
  check("legacy is_example=1 purged; real items named/noted 示例 kept (no name guessing)",
    r.status === 200 && JSON.stringify(ids) === JSON.stringify(["real1", "real2", "real3"])
    && r.data.items.every((x) => !("is_example" in x)),
    JSON.stringify(r.data.items));
}

// ============================================================ main flow: prefs / fields / CRUD
const main = makeClient();
await main.setup();
let r = await main.call("GET", "/api/items");
check("prefs defaults advance 30,7,1,0 overdue_daily on quiet 23:00-08:00 in_app on",
  r.data.prefs && r.data.prefs.advance === "30,7,1,0" && r.data.prefs.overdue_daily === true && r.data.prefs.quiet === "23:00-08:00" && r.data.prefs.in_app === true,
  JSON.stringify(r.data.prefs));
check("items top level: items + prefs + channel_health",
  Array.isArray(r.data.items) && !!r.data.prefs && !!r.data.channel_health
  && r.data.channel_health.overall === "unconfigured" && r.data.channel_health.red === false,
  JSON.stringify(Object.keys(r.data || {})));
for (const ch of ["telegram", "qq", "email", "webhook"]) {
  const st = channelState(r.data, ch);
  const health = r.data.channel_health[ch] || {};
  check(`channel ${ch} unconfigured in prefs.channels + channel_health (honest)`,
    !!st && st.configured === false && st.enabled === true && Array.isArray(st.missing) && st.missing.length > 0
    && health.configured === false && health.status === "unconfigured",
    JSON.stringify({ st, health }));
}
check("prefs webhook default platform generic, url masked empty, no signature",
  channelState(r.data, "webhook").platform === "generic"
  && channelState(r.data, "webhook").url_masked === ""
  && channelState(r.data, "webhook").signature_configured === false,
  JSON.stringify(channelState(r.data, "webhook")));
check("clean release: starts with zero items", (r.data.items || []).length === 0,
  JSON.stringify(r.data.items));
r = await main.call("POST", "/api/seed", {});
check("seed endpoint removed -> 404", r.status === 404, String(r.status));
r = await main.call("DELETE", "/api/examples");
check("examples endpoint removed -> 404", r.status === 404, String(r.status));

// ---- strict field dictionary ----
const FULL_META = {
  subscription: { provider: "服务商", plan: "个人版", cycle: "月付", amount: "15 元/月", auto_renew: "开", account_id: "acct-123456789", management_url: "https://example.test/billing", trial_end: day(3), price_history: "2025:12元", note: "备注" },
  domain: { domain: "example.com", registrar: "注册商", dns: "DNS 服务商", registered_on: day(-300), auto_renew: "未开", renew_price: "80 元/年", ssl_expiry: day(6), rdap_expiry: day(45), checked_at: day(0), note: "备注" },
  server: { provider: "云厂商", region: "东京", spec: "2 核 2G", instance_id: "i-0abcdef123456", cycle: "年付", amount: 360, auto_renew: "不适用", policy: "到期手动续", note: "备注" },
  contract: { party: "对方", contract_no: "HT-001", renewal_method: "手动", owner: "本人", cancel_deadline: day(5), signed_on: day(-100), attachment: "网盘/合同.pdf", amount: "1200 元", note: "备注" },
};
for (const [type, meta] of Object.entries(FULL_META)) {
  r = await main.call("POST", "/api/items", { type, name: type === "domain" ? "example.com" : "字段全量-" + type, expiry: day(20), meta });
  check(`field dict: full ${type} meta accepted`, r.status === 201, JSON.stringify(r.data));
  if (type === "subscription" && r.data.item) {
    check("account_id stored masked only, auto_renew 开 normalized",
      r.data.item.meta.account_id === "ac***89" && r.data.item.meta.auto_renew === "已开"
      && !JSON.stringify(r.data).includes("acct-123456789"), JSON.stringify(r.data.item.meta));
  }
  if (type === "server" && r.data.item) {
    check("instance_id stored masked only",
      r.data.item.meta.instance_id === "i-***56" && !JSON.stringify(r.data).includes("i-0abcdef123456"),
      JSON.stringify(r.data.item.meta));
  }
  if (type === "contract" && r.data.item) {
    check("legacy attachment mapped to attachment_location",
      r.data.item.meta.attachment_location === "网盘/合同.pdf" && !("attachment" in r.data.item.meta),
      JSON.stringify(r.data.item.meta));
  }
  if (r.data.item) await main.call("DELETE", "/api/items/" + r.data.item.id);
}
r = await main.call("POST", "/api/items", { type: "subscription", name: "x", expiry: day(5), meta: { provider: "p", cycle: "月付", bogus_key: "v" } });
check("field dict: unknown meta key 400 (not silently dropped)", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "server", name: "x", expiry: day(5), meta: { provider: "p", cycle: "月付", cancel_deadline: day(2) } });
check("field dict: cross-type meta key 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "subscription", name: "x", expiry: day(5), meta: { provider: { nested: 1 } } });
check("field dict: non-string text value 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "subscription", name: "x", expiry: day(5), meta: {} });
check("field dict: required provider missing 400", r.status === 400 && r.data.field === "provider", JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "domain", name: "x", expiry: day(5), meta: {} });
check("field dict: required registrar missing 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "domain", name: "不是域名", expiry: day(5), meta: { registrar: "r" } });
check("field dict: domain name must be a domain 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "subscription", name: "x", expiry: day(5), meta: { provider: "p", cycle: "周付" } });
check("field dict: bad enum cycle 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "subscription", name: "x", expiry: day(5), meta: { provider: "p", cycle: "月付", amount: -5 } });
check("field dict: negative amount 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "subscription", name: "x", expiry: day(5), meta: { provider: "p", cycle: "月付", management_url: "javascript:alert(1)" } });
check("field dict: non-http management_url 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "bogus", name: "x", expiry: day(5) });
check("field dict: unknown type 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "subscription", name: "  ", expiry: day(5), meta: { provider: "p", cycle: "月付" } });
check("empty name rejected", r.status === 400);
for (const bad of ["not-a-date", "2026-02-30", "2026-13-01", "2027-01-01T00:00:00Z", "2027/01/01"]) {
  r = await main.call("POST", "/api/items", { type: "subscription", name: "x", expiry: bad, meta: { provider: "p", cycle: "月付" } });
  check(`bad expiry rejected: ${bad}`, r.status === 400, JSON.stringify(r.data));
}
r = await main.call("POST", "/api/items", { type: "contract", name: "x", expiry: day(9), meta: { party: "p", cancel_deadline: "2026-13-01" } });
check("bad meta date rejected", r.status === 400, JSON.stringify(r.data));
// advance: exactly three tiers
for (const bad of ["366", "-1", "1.5", "abc", "7,,x", "14,7,1,0", "7,3,1,0", "7,7,1,0,30", "3"]) {
  r = await main.call("POST", "/api/items", { type: "subscription", name: "x", expiry: day(5), advance_days: bad, meta: { provider: "p", cycle: "月付" } });
  check(`bad advance_days rejected: ${bad}`, r.status === 400, JSON.stringify(r.data));
}
for (const tier of ["30,7,1,0", "7,1,0", "0"]) {
  r = await main.call("POST", "/api/items", { type: "subscription", name: "档位-" + tier, expiry: day(5), advance_days: tier, meta: { provider: "p", cycle: "月付" } });
  check(`advance tier accepted: ${tier}`, r.status === 201 && r.data.item.advance_days === tier, JSON.stringify(r.data));
  if (r.data.item) await main.call("DELETE", "/api/items/" + r.data.item.id);
}
r = await main.call("POST", "/api/items", { type: "subscription", name: "跟随全局", expiry: day(5), advance_days: "", meta: { provider: "p", cycle: "月付" } });
check("empty advance_days follows global (null)", r.status === 201 && r.data.item.advance_days === null, JSON.stringify(r.data));
if (r.data.item) await main.call("DELETE", "/api/items/" + r.data.item.id);
r = await main.call("POST", "/api/items", { type: "subscription", name: "跨站", expiry: day(9), meta: { provider: "p", cycle: "月付" } }, { origin: "https://evil.example" });
check("cross-origin write 403", r.status === 403, JSON.stringify(r.data));

// ---- create / edit / done / renew ----
r = await main.call("POST", "/api/items", { type: "contract", name: "测试合同", expiry: day(5), advance_days: "7,1,0", meta: { party: "对方", cancel_deadline: day(2) } });
check("create item 201", r.status === 201 && r.data.item.name === "测试合同", JSON.stringify(r.data));
const id = r.data.item.id;
r = await main.call("POST", "/api/items/" + id, { type: "contract", name: "测试合同改", expiry: day(6), meta: { party: "对方" } });
check("edit item", r.status === 200 && r.data.item.name === "测试合同改");
r = await main.call("POST", "/api/items/" + id + "/done", { done: true });
check("done toggle", r.status === 200 && r.data.done === true);
r = await main.call("POST", "/api/items/" + id + "/renew", { expiry: day(400) });
check("renew sets new expiry + clears done",
  r.status === 200 && r.data.item && r.data.item.expiry === day(400) && r.data.item.done === false,
  JSON.stringify(r.data));
for (const badBody of [{}, { expiry: "2026-02-30" }, { expiry: "junk" }]) {
  r = await main.call("POST", "/api/items/" + id + "/renew", badBody);
  check(`renew invalid body 400: ${JSON.stringify(badBody)}`, r.status === 400, JSON.stringify(r.data));
}
r = await main.call("POST", "/api/items/" + id + "/renew", { expiry: day(400) });
check("renew to same expiry rejected 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "subscription", name: "逾期续期", expiry: day(-40), meta: { provider: "p", cycle: "月付" } });
const overdueId = r.data.item.id;
r = await main.call("POST", "/api/items/" + overdueId + "/renew", { expiry: day(-1) });
check("renew overdue item to past date rejected 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/items/" + overdueId + "/renew", { expiry: day(20) });
check("renew overdue item to future date ok", r.status === 200 && r.data.item.expiry === day(20), JSON.stringify(r.data));
await main.call("DELETE", "/api/items/" + overdueId);
r = await main.call("POST", "/api/items/0000000000000000/renew", { expiry: day(30) });
check("renew missing item 404", r.status === 404);
r = await main.call("POST", "/api/items", { type: "subscription", name: "包季会员", expiry: day(10), meta: { provider: "p", cycle: "季付" } });
check("subscription 季付 cycle accepted (包季档位)", r.status === 201 && r.data.item.meta.cycle === "季付", JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "subscription", name: "没周期", expiry: day(10), meta: { provider: "p" } });
check("cycle required: subscription without cycle 400", r.status === 400 && r.data.field === "cycle", JSON.stringify(r.data));
r = await main.call("POST", "/api/items", { type: "server", name: "没周期服务器", expiry: day(10), meta: { provider: "p" } });
check("cycle required: server without cycle 400", r.status === 400 && r.data.field === "cycle", JSON.stringify(r.data));
if (r.data.item) await main.call("DELETE", "/api/items/" + r.data.item.id);

// ---- soft delete + 10s undo ----
r = await main.call("POST", "/api/items/" + id + "/undo", {});
check("undo live item 409", r.status === 409, JSON.stringify(r.data));
const beforeDelete = Date.now();
r = await main.call("DELETE", "/api/items/" + id);
check("soft delete ok + undo_until ~now+10s (epoch ms)",
  r.status === 200 && typeof r.data.undo_until === "number" && r.data.undo_window_ms === 10000
  && r.data.undo_until > beforeDelete + 8000 && r.data.undo_until < beforeDelete + 13000, JSON.stringify(r.data));
r = await main.call("GET", "/api/items");
check("soft-deleted item hidden from list", !(r.data.items || []).some((i) => i.id === id));
r = await main.call("POST", "/api/items/" + id + "/undo", {});
check("undo within 10s restores", r.status === 200, JSON.stringify(r.data));
r = await main.call("GET", "/api/items");
check("undone item back in list", (r.data.items || []).some((i) => i.id === id));
r = await main.call("GET", "/api/items?light=1");
check("light items: items+prefs, no channel_health (fast post-mutation sync)",
  r.status === 200 && Array.isArray(r.data.items) && !!r.data.prefs && !("channel_health" in r.data),
  JSON.stringify(Object.keys(r.data)));
r = await main.call("DELETE", "/api/items/" + id);
check("delete again ok", r.status === 200);
r = await main.call("DELETE", "/api/items/" + id);
check("double delete 404", r.status === 404, JSON.stringify(r.data));
main.sqlite.prepare("UPDATE sg_items SET deleted_at=? WHERE id=?").run(Date.now() - 60000, id);
r = await main.call("POST", "/api/items/" + id + "/undo", {});
check("undo after 10s window fails (404/410)", [404, 410].includes(r.status), JSON.stringify(r.data));
r = await main.call("GET", "/api/items");
check("expired soft-delete stays gone", !(r.data.items || []).some((i) => i.id === id));

// ---- prefs validation / partial update / channel toggles ----
// default webhook is enabled with no URL: first prefs save reports that
// honestly (400 + webhook disabled) while still saving the other fields
r = await main.call("POST", "/api/prefs", { advance: "7,1,0" });
check("prefs partial: advance tier saved, quiet kept; webhook w/o URL 400+disabled",
  r.status === 400 && r.data.prefs.advance === "7,1,0" && r.data.prefs.quiet === "23:00-08:00"
  && r.data.prefs.channels.webhook.enabled === false,
  JSON.stringify(r.data));
r = await main.call("POST", "/api/prefs", { quiet: "22:30-07:30" });
check("prefs partial: quiet saved, advance kept",
  r.status === 200 && r.data.prefs.quiet === "22:30-07:30" && r.data.prefs.advance === "7,1,0",
  JSON.stringify(r.data.prefs));
for (const bad of ["abc", "366", "-1", "1.5", "14,7,1,0", "7,7,1,0,30"]) {
  r = await main.call("POST", "/api/prefs", { advance: bad });
  check(`bad prefs advance rejected: "${bad}"`, r.status === 400, JSON.stringify(r.data));
}
for (const bad of ["24:00-08:00", "23:60-08:00", "23:00", "23-08", "abc", "25:99-08:00", "08:00-08:00"]) {
  r = await main.call("POST", "/api/prefs", { quiet: bad });
  check(`bad quiet rejected: ${bad}`, r.status === 400, JSON.stringify(r.data));
}
r = await main.call("POST", "/api/prefs", { quiet: "" });
check("quiet empty disables quiet hours", r.status === 200 && r.data.prefs.quiet === "", JSON.stringify(r.data.prefs));
r = await main.call("POST", "/api/prefs", { channels: { qq: { enabled: false } } });
check("prefs channel toggle off reflected in prefs.channels + channel_health",
  r.status === 200 && r.data.prefs.channels.qq.enabled === false
  && r.data.channel_health.qq.status === "disabled", JSON.stringify(r.data.prefs.channels.qq));
r = await main.call("POST", "/api/prefs", { channels: { qq: { enabled: true } }, advance: "30,7,1,0", quiet: "23:00-08:00" });
check("prefs restored to defaults", r.status === 200 && r.data.prefs.advance === "30,7,1,0" && r.data.prefs.quiet === "23:00-08:00");
r = await main.call("POST", "/api/prefs", { in_app: false });
check("prefs in_app off saved + echoed", r.status === 200 && r.data.prefs.in_app === false, JSON.stringify(r.data.prefs));
r = await main.call("POST", "/api/prefs", { in_app: "yes" });
check("prefs in_app non-boolean 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/prefs", { in_app: true });
check("prefs in_app back on", r.status === 200 && r.data.prefs.in_app === true);
r = await main.call("POST", "/api/prefs", { overdue_daily: false });
check("prefs overdue_daily off saved + echoed, advance kept",
  r.status === 200 && r.data.prefs.overdue_daily === false && r.data.prefs.advance === "30,7,1,0",
  JSON.stringify(r.data.prefs));
r = await main.call("POST", "/api/prefs", { overdue_daily: "yes" });
check("prefs overdue_daily non-boolean 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/prefs", { advance: "", overdue_daily: false });
check("prefs advance empty + overdue off rejected (keep at least one node)",
  r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/prefs", { advance: "", overdue_daily: true });
check("prefs advance empty + overdue on ok (only overdue daily)",
  r.status === 200 && r.data.prefs.advance === "" && r.data.prefs.overdue_daily === true,
  JSON.stringify(r.data.prefs));
r = await main.call("POST", "/api/prefs", { overdue_daily: false });
check("prefs turning overdue off while advance empty rejected",
  r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/prefs", { advance: "30,7,1,0", overdue_daily: true });
check("prefs nodes restored", r.status === 200 && r.data.prefs.advance === "30,7,1,0" && r.data.prefs.overdue_daily === true);
r = await main.call("POST", "/api/prefs", { channels: { sms: { enabled: true } } });
check("prefs unknown channel 400", r.status === 400, JSON.stringify(r.data));
r = await main.call("POST", "/api/prefs", { bogus: 1 });
check("prefs unknown top-level field 400", r.status === 400, JSON.stringify(r.data));

// ---- logs (event privacy: no names/notes) ----
r = await main.call("GET", "/api/logs");
check("logs recorded", (r.data.logs || []).length >= 5);
check("logs never carry item names/notes",
  !JSON.stringify(r.data.logs).includes("音乐会员") && !JSON.stringify(r.data.logs).includes("测试合同"),
  JSON.stringify(r.data.logs).slice(0, 300));
r = await main.call("POST", "/api/items", { type: "domain", name: "example.com", expiry: day(45), meta: { registrar: "注册商" } });
check("create domain item for logs/domain-check", r.status === 201, JSON.stringify(r.data));
const anyId = r.data.item.id;
r = await main.call("GET", "/api/logs?item=" + anyId);
check("logs filtered per item", (r.data.logs || []).every((l) => l.item_id === anyId), JSON.stringify((r.data.logs || []).length));

// ---- domain check with stubbed fetch (neighbour cert must not count) ----
{
  fetchHandler = async (url) => {
    if (url.includes("rdap.org")) return new Response(JSON.stringify({
      events: [{ eventAction: "expiration", eventDate: day(200) + "T00:00:00Z" }],
      entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Stub Registrar"]]] }],
    }), { status: 200, headers: { "content-type": "application/json" } });
    return new Response(JSON.stringify([
      { name_value: "other.example.com", not_after: day(900) },
      { name_value: "example.com\nwww.example.com", not_after: day(40) },
      { name_value: "*.example.com", not_after: day(30) },
    ]), { status: 200, headers: { "content-type": "application/json" } });
  };
  try {
    r = await main.call("GET", "/api/items");
    const dom = r.data.items.find((i) => i.type === "domain" && i.name === "example.com");
    r = await main.call("POST", "/api/items/" + dom.id + "/check-domain", {});
    check("domain check ssl only own certs", r.data.check && r.data.check.ssl_expiry === day(40), JSON.stringify(r.data));
    check("domain check rdap expiry", r.data.check && r.data.check.rdap_expiry === day(200));
    r = await main.call("GET", "/api/items");
    const dom2 = r.data.items.find((i) => i.id === dom.id);
    check("rdap expiry written back to item", dom2 && dom2.expiry === day(200), dom2 && dom2.expiry);
  } finally { fetchHandler = null; }
}

// ============================================================ frontend key strings / numbers
{
  const res = await worker.fetch(new Request("https://shiguang.test/"), main.env);
  const html = await res.text();
  check("home 200 + 拾光 + slogan", res.status === 200 && html.includes("拾光") && html.includes("折射每一个到期日"));
  // 防整页空白：内联脚本必须能解析（引号笔误曾让 boot 不执行、gate/app 双 hidden）
  const scriptBody = (html.match(/<script>([\s\S]*?)<\/script>/) || [])[1] || "";
  let scriptParses = false;
  try { new Function(scriptBody); scriptParses = true; } catch (e) { scriptParses = false; }
  check("inline script parses (no blank page)", scriptParses && scriptBody.includes("boot();"));
  check("notification deep link ?item/action=renew wired (detail + renew confirm)",
    html.includes("pendingDeepLink") && html.includes("applyDeepLink")
    && html.includes('link.action==="renew"') && html.includes("showContractRenew(it)"));
  check("home CSP frame-ancestors none", (res.headers.get("content-security-policy") || "").includes("frame-ancestors 'none'"));
  check("home nosniff", res.headers.get("x-content-type-options") === "nosniff");
  check("no native confirm", !html.includes("confirm("));
  check("bottom nav + track present", html.includes('id="bottomNav"') && html.includes('id="navTrack"'));
  check("liquid refraction bounded (refract4/refract2, displacement map)",
    html.includes("refract4") && html.includes("applyRefraction(el,4)")
    && html.includes("applyRefraction(el,2)") && html.includes("feDisplacementMap"));
  check("nearest deadline logic present", html.includes("nearestDeadline") && html.includes("取消截止"));
  check("ink/slate text, monochrome status (overdue red dot only)", html.includes("--ink:#1A1A1A") && html.includes("--muted:#334743")
    && !html.includes("--overdue:") && !html.includes("--today:") && html.includes("--status-soon:#FFCC00"));
  // 设计令牌守门（2026-12-25 收编）：<style> 内 :root 与注释之外不许再写死颜色；
  // 沙漏 SVG 插画在标记区、邮件 HTML 不支持 CSS 变量，均不在此门内。
  check("design token guard: no hardcoded colors in style outside :root", (() => {
    const css = html.match(/<style>([\s\S]*?)<\/style>/)[1]
      .replace(/\/\*[\s\S]*?\*\//g, "").replace(/:root\{[^}]*\}/g, "");
    return !/#[0-9a-fA-F]{3,8}\b/.test(css) && !/rgba?\(/.test(css)
      && html.includes("--status-ok:#34C759") && html.includes("--glass-white-90:rgba(255,255,255,.9)");
  })());
  check("gate prototype: hourglass + 拾光 + slogan, no card, pill input, 进入, remember switch row below",
    html.includes('<form class="gate-card" id="gateForm"') && html.includes("<h1>拾光</h1>")
    && html.includes("拾起时光，折射每一个到期日") && html.includes('placeholder="输入口令"')
    && html.includes('id="gateBtn">进入</button>') && html.includes('class="switch"')
    && html.indexOf('id="gateBtn"') < html.indexOf('class="remember"')
    && !html.includes("进入拾光") && !html.includes("输入口令进入拾光"));
  check("wave bg + hourglass art", html.includes("/assets/wave-desktop.webp") && html.includes("/assets/wave-mobile.webp") && html.includes("sg-hourglass-art"));
  check("frontend legacy compat layer removed", !html.includes("META_ALIASES") && !html.includes("channelRaw") && !html.includes("aliases:") && !html.includes("/api/events") && !html.includes("receipt/confirm") && !html.includes("pending_receipt"));
  check("settings advance all-off stays off", html.includes("parseAdvance(p.advance)||[]") && !html.includes("parseAdvance(p.advance)||[30,7,1,0]"));
  check("tablet swipe-up solid block: no overscroll reveal, fixed bg extended 130lvh, canvas wave gradient",
    html.includes("overscroll-behavior:none") && html.includes("overflow-x:clip") && html.includes("touch-action:pan-y pinch-zoom") && html.includes("min-height:100svh") && !html.includes("100dvh")
    && html.includes("top:-15lvh;height:130lvh")
    && html.includes("linear-gradient(180deg,var(--canvas-sky) 0%,var(--canvas) 55%,var(--canvas-sand) 100%) fixed") && html.includes("--canvas-sky:#DCE7E8") && html.includes("--canvas:#E6F0EA") && html.includes("--canvas-sand:#DCC9B4")
    && !html.includes("min-height:100dvh;font-size:1.0625rem;line-height:1.5;background:#E6F0EA"));
  check("settings icon is gear, not sun rays", html.includes('id="settingsBtn"') && html.includes("M19.4 15a1.65") && !html.includes("M12 2.8v3M12 18.2v3"));
  check("buttons transparent liquid glass, no near-opaque white pills",
    html.includes("--glass-bg:linear-gradient(160deg,rgba(255,255,255,.28),rgba(255,255,255,.10)")
    && !html.includes("background:rgba(255,255,255,.72)")
    && !html.includes("background:rgba(255,255,255,.74)")
    && !html.includes(".typeswitch button.on{background:rgba(255,255,255,.92)")
    && !html.includes(".nodechips button.on{background:rgba(255,255,255,.94)"));
  check("P3 glass unified: nav/card/buttons/search same --glass-bg tier, no old opaque tiers",
    html.includes("--glass-bg-nested:linear-gradient(160deg,rgba(255,255,255,.06),rgba(255,255,255,0)")
    && html.includes(".empty .row .btn,.receipt .btn") && !html.includes(".acts")
    && html.includes("background:var(--glass-bg-nested)")
    && !html.includes(".empty .row .btn,.fab{background:var(--glass-bg)")
    && (html.match(/background:var\(--glass-bg\)/g) || []).length >= 9
    && !html.includes("--glass-bg-on:") /* 未用变量已删；状态筛选选中已换顶部导航白按钮 */
    && !html.includes("rgba(255,255,255,.50),rgba(255,255,255,.32)")
    && !html.includes("rgba(255,255,255,.46),rgba(255,255,255,.28)")
    && !html.includes("rgba(255,255,255,.44),rgba(255,255,255,.26)")
    && !html.includes("rgba(255,255,255,.42),rgba(255,255,255,.24)")
    && !html.includes(".btn{background:rgba(255,255,255,.94)")
    && !html.includes("background:rgba(255,255,255,.92)")
    && !html.includes("background:rgba(255,255,255,.88)")
    && !html.includes("background:rgba(255,255,255,.96)"));
  check("prototype nav: white selected pill bold text NO blue ring, no underlay (transparent below nav)",
    html.includes(".topbar .catnav button.on{color:var(--ink);font-weight:800;background:var(--surface-solid);")
    && html.includes("nav.bottom button.on{color:var(--ink);font-weight:800;background:var(--surface-solid);")
    && !html.includes("box-shadow:inset 0 0 0 2px var(--blue)")
    && !html.includes(".topbar::before") && !html.includes("nav.bottom::before")
    && !html.includes("rgba(230,240,234,.64)")
    && html.includes("background:transparent}"));
  check("only delete red", html.includes("--delete:#FF3B30") && html.includes(".btn.danger{color:var(--delete)}") && !html.includes("#256a8f"));
  check("status lower nav removed, overview cards only status filter; 逾期/已逾期/临近到期 wording",
    !html.includes('id="stNav"') && !html.includes("stnav") && !html.includes("STATUS_FILTERS")
    && !html.includes("stFilter") && !html.includes("buildStatusNav")
    && html.includes('{key:"overdue",label:"逾期"}')
    && html.includes('label:pre+"已逾期 "+(-d)+" 天"')
    && html.includes('label:"临近到期 · "+pre+d+" 天"')
    && html.includes('if(d<0)return"逾期 "+(-d)+" 天";')
    && !html.includes('label:"已到期"') && !html.includes('"临近 · "'));
  check("overview stats: selected blue border + bold synced text, dots unchanged",
    html.includes(".num{border-radius:18px;border-color:transparent;")
    && html.includes(".num.on{border:2px solid var(--blue);background:var(--glass-white-58);")
    && html.includes(".num.on b{font-weight:800}")
    && html.includes(".num.on span{color:var(--ink);font-weight:700}"));
  check("clear-filters restored: blue no-underline bold prototype-size link in list head + empty-state button, resets bucket/view/query",
    html.includes(".linkbtn{background:none;border:0;padding:2px 0;color:var(--blue);font-family:inherit;font-size:.875rem;font-weight:700;text-decoration:none;cursor:pointer}")
    && !html.includes(".linkbtn{background:none;border:0;padding:2px 0;color:var(--blue);font-family:inherit;font-size:.875rem;font-weight:500;")
    && !html.includes(".linkbtn{background:none;border:0;padding:2px 0;color:var(--blue);font-size:.9375rem")
    && html.includes('id="clearFiltersBtn">清除筛选</button>')
    && html.includes('id="emptyClearFilters">清除筛选</button>')
    && html.includes("function clearFilters(){")
    && html.includes('state.bucket=null;state.view="all";state.query="";')
    && html.includes('var cfb=$("#clearFiltersBtn");if(cfb)cfb.addEventListener("click",clearFilters);')
    && html.includes('var ecf=$("#emptyClearFilters");if(ecf)ecf.addEventListener("click",clearFilters);'));
  check("overview label dots: overdue #ff3b30 / today #ff9500 / d7 #ffcc00 / d30 #34c759",
    html.includes('.num[data-bucket="overdue"] .numdot{background:var(--status-overdue)}')
    && html.includes('.num[data-bucket="today"] .numdot{background:var(--status-today)}')
    && html.includes('.num[data-bucket="d7"] .numdot{background:var(--status-soon)}')
    && html.includes('.num[data-bucket="d30"] .numdot{background:var(--status-ok)}')
    && html.includes('numdot'));
  check("selected blue border on overview/nodes/types only (#007AFF 2px + black bold), nav no blue, inputs focus not blue",
    html.includes("--blue:#007AFF")
    && html.includes(".num.on{border:2px solid var(--blue);")
    && html.includes(".nodechips button.on{font-weight:800;color:var(--ink);")
    && !html.includes(".nodechips button.on::before")
    && html.includes(".typeswitch button.on{background:var(--surface-solid);font-weight:800;")
    && html.includes(".modal-sheet .typeswitch button.on{border:2px solid var(--blue);font-weight:800;")
    && html.includes(".contract-renew .quick .btn:active{border:2px solid var(--blue);font-weight:800;")
    && html.includes(".field input:focus,.field select:focus,.field textarea:focus{border-color:transparent;"));
  check("overview card filter toggles alone (no status-nav linkage left)",
    html.includes("var on=state.bucket===b.key;")
    && html.includes("state.bucket=state.bucket===k?null:k;")
    && html.includes("if(state.bucket&&!numMatch(state.bucket,it))return false;")
    && !html.includes("BUCKET_TO_STATUS") && !html.includes("STATUS_TO_BUCKET")
    && !html.includes("activeStatusNav") && !html.includes("activeBucket"));
  check("prototype main list: previous white search full width, bucket title, prototype card layout",
    html.includes('placeholder="搜名称、服务商、类型…"') && !html.includes('class="sicon"')
    && html.includes(".searchbox{position:relative;flex:1 1 100%")
    && html.includes(".searchbox input{background:linear-gradient(165deg,var(--glass-white-74)")
    && html.includes('var title=bucketLabel||(state.view==="all"?"全部守望":TYPES[state.view]);')
    && html.includes('context.push("按到期日排序")')
    && html.includes(".listhead h2{font-size:1.25rem;line-height:1.15;margin:0;font-weight:800;")
    && !html.includes(".listhead h2{font-size:1.5rem") && !html.includes(".listhead h2{font-size:1.75rem")
    && html.includes('class="typechip"') && html.includes("原型简洁卡")
    && !html.includes("统计口径：未归档事项"));
  check("responsive cards: mobile 1 / tablet 2 / desktop 3 per row",
    html.includes(".list{display:grid;gap:12px}")
    && html.includes("@media(min-width:641px){.list{grid-template-columns:repeat(2,minmax(0,1fr))}}")
    && html.includes("@media(min-width:1024px){.list{grid-template-columns:repeat(3,minmax(0,1fr))}}")
    && !html.includes("@media(min-width:720px){.list{grid-template-columns:1fr 1fr}}"));
  check("search box: single clear (native cancel hidden), no border color / blue focus ring",
    html.includes(".searchbox input::-webkit-search-cancel-button")
    && html.includes(".searchbox input::-ms-clear{display:none")
    && html.includes("border:1px solid transparent;")
    && html.includes(".searchbox input:focus{border-color:transparent;")
    && !html.includes(".searchbox input:focus{border-color:var(--blue)"));
  check("inputs: history/autocomplete off globally (gate password kept for password manager)",
    html.includes('id="search" autocomplete="off"')
    && html.includes('id="f_name" autocomplete="off"')
    && html.includes('id="f_expiry" type="date" autocomplete="off"')
    && html.includes('id="f_advance" autocomplete="off"')
    && html.includes('id="f_note" autocomplete="off"')
    && html.includes('id="renewDate" autocomplete="off"')
    && html.includes('id="ch_webhook_platform" autocomplete="off"')
    && html.includes('" autocomplete="off">\'+f.options')
    && html.includes('autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false">')
    && html.includes('name="password" type="password" autocomplete="current-password"'));
  check("prototype top order: nav above title, 拾光 + date·监测进行中",
    html.indexOf('class="topbar"') > -1
    && html.indexOf('class="topbar"') < html.indexOf('<header class="top">')
    && html.includes('<h1>拾光</h1><p id="todayLine">监测进行中</p>')
    && !html.includes('brand-slogan')
    && html.includes('+"日·监测进行中"')
    && !html.includes("<h1>拾光订阅提醒</h1>"));
  check("prototype brand: hourglass mark enlarged and close to 拾光 title",
    html.includes("header.top .hourglass.mark{width:52px}")
    && html.includes("header.top h1{font-size:1.75rem;margin:0 0 0 -7px")
    && html.includes("header.top .hourglass.mark{width:44px}")
    && !html.includes("header.top .hourglass.mark{width:32px}"));
  check("footer: version + date weekday + slogan, title slogan removed",
    html.includes('<footer>拾光 v2.9<br><span id="footerDate"></span> · 拾起时光，折射每一个到期日</footer>')
    && html.includes('$("#footerDate").textContent=d.getFullYear()+"年"')
    && html.includes('"日 星期"+"日一二三四五六"[d.getDay()]')
    && !html.includes("提醒渠道是否真的通"));
  check("desktop add button in topbar, mobile round fab",
    html.includes('id="deskAdd"') && html.includes('<span class="add-plus" aria-hidden="true">+</span><span class="add-label">新增事项</span>')
    && html.includes(".topbar{display:flex;align-items:stretch") && html.includes(".topbar .addbtn{min-height:0") && !html.includes(".topbar .addbtn{min-height:72px") && html.includes("flex-direction:column")
    && html.includes('class="fab refract4" id="fab"')
    && html.includes(".fab{position:fixed;right:16px")
    && html.includes("width:56px;height:56px"));
  check("bottom nav buttons 52px pill",
    html.includes("nav.bottom button{position:relative;z-index:1;background:none;border:0;min-height:52px"));
  check("standard password form", html.includes('<form class="gate-card" id="gateForm"')
    && html.includes('name="password" type="password" autocomplete="current-password"')
    && html.includes('autocomplete="username"') && html.includes('type="submit"'));
  check("login error selects passphrase", html.includes("p.focus();p.select()"));
  check("gate does not autofocus passphrase on show/refresh",
    !html.includes('setTimeout(function(){$("#pass").focus()},30)')
    && !/id="pass"[^>]*autofocus/.test(html));
  check("frontend remember-me switch default off + prototype copy",
    html.includes('type="checkbox" id="remember" name="remember"')
    && html.includes("记住此设备") && html.includes("默认关闭 · 仅在自己的设备上开启")
    && !html.includes('id="remember" name="remember" checked'));
  check("frontend undo soft-delete copy + 10s timer (10000), toast before sync",
    html.includes("撤销") && html.includes("ms:10000") && html.includes("10 秒")
    && html.includes("closeModal();closeSheet();removeLocal(snapshot.id);")
    && html.indexOf("removeLocal(snapshot.id)") < html.indexOf("syncQuiet();", html.indexOf("removeLocal(snapshot.id)")));
  check("frontend renew action", html.includes("续期") || html.includes("续费"));
  check("frontend ack action （确认收到/已确认）", html.includes("确认收到") || html.includes("已确认"));
  check("frontend channel credential inputs for all channels",
    ['"#ch_"+c.key+"_"+f.k','id="ch_webhook_url"','id="ch_webhook_secret"',
     "机器人令牌","接收会话 ID","发送端点地址","端点令牌","接收目标 ID",
     "Resend API 密钥","发件人邮箱","收件人邮箱","留空不修改"].every((x)=>html.includes(x)));
  check("full-page layer: no scrollbar, background locked while page open, page scrolls in scrim",
    html.includes("scrollbar-gutter:stable") && html.includes("body.modal-open{overflow:hidden}")
    && html.includes("scrollbar-width:none")
    && html.includes(".scrim::-webkit-scrollbar{width:0;height:0;display:none}")
    && html.includes("overflow-y:auto;overflow-x:clip;overscroll-behavior:contain"));
  check("prototype full page: sea bg, white-translucent group cards, selected blue border bold, no modal panel",
    html.includes("--blue:#007AFF")
    && html.includes("--group-bg:linear-gradient(165deg,rgba(255,255,255,.88),rgba(255,255,255,.76)")
    && html.includes(".scrim{position:fixed;inset:0;z-index:50;overflow-y:auto")
    && html.includes("background:transparent;scrollbar-width:none")
    && html.includes(".sheet{width:min(880px,100%);margin:0 auto;position:relative;background:transparent;border:0;box-shadow:none")
    && !html.includes("background:rgba(255,255,255,.94)")
    && !html.includes("rgba(23,46,46,.38)")
    && html.includes(".groupcard,.setgroup{background:var(--group-bg)")
    && html.includes("border-radius:26px;box-shadow:var(--group-shadow)")
    && html.includes('class="groupcard"') && html.includes('class="more groupcard"')
    && html.includes(".nodechips button{min-height:52px;padding:0 24px")
    && html.includes(".nodechips button.on{font-weight:800;color:var(--ink);background:var(--glass-white-90);")
    && html.includes("border:2px solid var(--blue);")
    && html.includes(".typeswitch button{min-height:52px")
    && html.includes(".typeswitch button.on{background:var(--surface-solid);font-weight:800;color:var(--ink);")
    && !html.includes("border-color:var(--blue)")
    && !html.includes("outline:2px solid var(--blue)")
    && !html.includes("inset 0 0 0 1px var(--blue)")
    && html.includes(".field input:focus,.field select:focus,.field textarea:focus{border-color:transparent;")
    && html.includes(".passrow input:focus{border-color:var(--ink-a-55);")
    && html.includes(".channel .ct .cbadge{display:inline-block;color:var(--blue);background:var(--blue-a-12)")
    && html.includes(".sheet .btn{background:var(--glass-white-58);") && html.includes("保存/取消等权")
    && html.includes("border-radius:12px") && html.includes("background:var(--fill-gray-12)")
    && html.includes("background:var(--switch-off)") && html.includes("--switch-off:#E5E5EA") && !html.includes("--switch-on:")
    && html.includes('class="sheet-back"') && html.includes('aria-label="返回"')
    && !html.includes('class="sheet-close"')
    && html.includes(".sheet-back{position:static;margin:0 0 -48px;width:48px;height:48px")
    && !html.includes(".sheet-back{position:sticky")
    && html.includes(".sheet>h2{min-height:48px")
    && html.includes("margin:0 0 6px 64px")
    && html.includes("提前 30 天") && html.includes("逾期后每日")
    && html.includes("主通知渠道") && html.includes("提醒渠道（四渠道）")
    && html.includes(".switch[aria-checked=\"true\"]{background:var(--status-ok)}")
    && html.includes(".remember input:checked+.rt+.switch{background:var(--status-ok)}")
    && html.includes('$("#scrim").scrollTop=0')
    && html.includes("body.sheet-open #app{display:none}") && html.includes('classList.add("modal-open","sheet-open")'));
  check("telegram desc: use your own bot, do not share with other uses",
    html.includes("使用你自己的 Telegram 机器人") && html.includes("请勿与其他用途共用同一机器人"));
  check("frontend channel names prototype 电报/QQ/邮件/Webhook",
    html.includes("电报提醒") && html.includes("QQ 提醒") && html.includes("邮件提醒")
    && html.includes('label:"Webhook",badge:"扩展渠道"')
    && html.includes("兜底渠道与记录留存") && html.includes("备用通知渠道"));
  check("settings channels prototype accordion: default folded, click expands config, click again folds, switch separate",
    html.includes("四渠道默认折叠：点渠道展开配置，再点折叠")
    && html.includes('<div class="channels">')
    && html.includes('data-channel-toggle="\'+c.key+\'"')
    && html.includes('aria-controls="cpanel_\'+c.key+\'"')
    && html.includes('id="cpanel_\'+c.key+\'"')
    && html.includes('open?"":" hidden"')
    && html.includes(".channel:not(.open) .cpanel{display:none}")
    && html.includes(".channel.open .chevron{transform:rotate(90deg)}")
    && html.includes("function setChannelOpen(key,open)")
    && html.includes('box.classList.toggle("open",on)')
    && html.includes("state.openChannel=open?key:null")
    && html.includes("setChannelOpen(key,state.openChannel!==key)")
    && html.includes("点一个渠道展开填写，再点一下折叠。开关和填写都会自动保存")
    && html.includes("通过已有 QQ 机器人主动推送，供个人项目使用")
    && html.includes("完整清单发送至邮箱，不依赖即时通讯软件")
    && html.includes("每个提醒节点均发送；先选择目标平台类型，再填写地址，格式按平台规范适配")
    && html.includes("Webhook 目标平台类型")
    && !html.includes('<div class="channel"><div class="chead"><div class="ct">'));
  check("settings in-app + quiet prototype rows inside channels card, no time pickers, in_app real effect",
    html.includes("应用内通知 / 基础层：打开拾光即可查看，不计入四渠道通知体系")
    && html.includes("免打扰时段 23:00–08:00 / 全部渠道（含当日与逾期）均不绕过，合并至 08:00 晨间汇总，已逾期优先呈现")
    && html.includes('data-channel="inapp"') && html.includes('data-channel="quiet"')
    && html.includes('switchHtml("inAppSwitch",p.in_app!==false,"应用内通知开关")')
    && html.includes('switchHtml("quietSwitch",quietOn,"免打扰开关")')
    && html.indexOf('data-channel="inapp"') < html.indexOf('data-channel="quiet"')
    && html.indexOf('class="channels"') < html.indexOf('data-channel="inapp"')
    && !html.includes('id="quietStart"') && !html.includes('id="quietEnd"')
    && !html.includes("<h3>免打扰</h3>")
    && html.includes('var quiet=quietOn?(state.prefs.quiet||"23:00-08:00"):"";')
    && html.includes("in_app:inApp")
    && html.includes('if(state.prefs.in_app===false){$("#receiptNotice").innerHTML="";return}'));
  check("settings 防遗漏机制 + 会话与设备 prototype cards, order, exact copy, real wiring",
    html.includes("<h3>防遗漏机制</h3>")
    && html.includes("服务端定时检查任务，任务状态持久化")
    && html.includes("同一节点幂等发送，避免重复发送")
    && html.includes("发送失败自动重试并告警")
    && html.includes("未确认的临近到期提醒自动提升通知等级")
    && html.includes('id="sTestAll">发送测试提醒</button>')
    && html.includes('api("/api/test-notify",{method:"POST",body:{}})')
    && html.includes("<h3>会话与设备</h3>")
    && html.includes("未记住 · 关闭浏览器后须重新验证")
    && html.includes('switchHtml("rememberSwitch",state.remember,"记住此设备开关")')
    && html.includes('api("/api/session/remember",{method:"POST",body:{remember:on}})')
    && html.includes("点击首页锁定图标：立即锁定并忘记此设备")
    && html.includes("修改口令后：全部已记住设备会话失效")
    && html.includes("连续 5 次口令错误：锁定验证 15 分钟")
    && html.includes('id="sForget">锁定并忘记此设备</button>')
    && html.indexOf('data-channel="quiet"') < html.indexOf("<h3>防遗漏机制</h3>")
    && html.indexOf("<h3>防遗漏机制</h3>") < html.indexOf("<h3>会话与设备</h3>")
    && !html.includes('id="sSave"') && !html.includes("保存设置")
    && !html.includes("<h3>会话</h3>") && !html.includes('id="sLock"')
    && !html.includes("sessionbox"));
  check("review 10-item UI: transparent gate, no 4-color dots, stable hero, sticky actions no band, wood grain",
    html.includes(".passrow input{width:100%;min-height:56px") && html.includes("background:var(--glass-bg);-webkit-backdrop-filter:var(--glass-filter)")
    && !html.includes("b.color")
    && html.includes("#hero{min-height:168px}")
    && html.includes("全部列表仍包含该事项") && !html.includes("function heroItemId()")
    && !html.includes("it.id===hid")
    && !html.includes("带 * 的必填")
    && html.includes('cx="104" cy="34"') && html.includes('cx="112" cy="230"')
    && !html.includes("rgba(255,255,255,.82)") && html.includes("font-size:2rem"));
  check("hero card whole layout restored to original: 最近到期 · 类型 / big days + badge 正常 · N 天 / 到期日 · 服务商",
    html.includes("#hero{min-height:168px}") && html.includes(".hero .hero-days b{font-size:2.5rem")
    && html.includes("整个布局恢复原来的样子") && html.includes("徽标（正常 · 27 天）")
    && html.includes("esc(st.label)+'</span>':'')+'</span>'") && !html.includes("shortLabel") && !html.includes("hero-side")
    && html.includes('<span class="k">最近到期 · ')
    && html.indexOf('class="hero-days"', html.indexOf("整个布局恢复原来的样子")) < html.indexOf('class="tag st-', html.indexOf("整个布局恢复原来的样子"))
    && !html.includes("days-inline")
    && html.includes('return{num:"逾期 "+(-d),unit:"天"}')
    && html.includes(".tag.st-overdue{background:var(--tag-overdue-bg)"));
  check("review merged list: bottom actions no band, hero empty core card, inputs systemFill",
    html.includes(".sheet .actions.form-actions{position:static") && html.includes("永不遮挡备注")
    && html.includes("calc(90px + env(safe-area-inset-bottom))") && html.includes("暂无临近到期") && html.includes("这一类暂无守望")
    && !html.includes('}else hero.innerHTML="";')
    && html.includes("background:var(--fill-gray-12)"));
  check("archive button white like renew (color reverted), 已完成 renamed 已归档",
    html.includes(".sheet .btn.renew,.btn.archive{background:var(--glass-white-58)}")
    && !html.includes("color:#66706E") && !html.includes("rgba(118,128,125,.16)")
    && !html.includes('data-renew=') && !html.includes('data-done=')
    && html.includes('btn renew\" id=\"dRenew\"')
    && html.includes('取消归档":"归档"') && html.includes('label:"已归档"')
    && html.includes("已归档，不再提醒") && !html.includes('"重新打开":"完成"')
    && !html.includes('label:"已完成"'));
  check("prototype concise item card: no card buttons, badge without duplicate days, short date, colored tags",
    html.includes("function cardDaysHtml(it){") && html.includes("function cardBadge(it){")
    && html.includes("逾期 <b>") && html.includes("天后</span>") && html.includes('return"今天";')
    && html.includes('return pre+"已逾期";') && html.includes('return pre+"今日到期";')
    && html.includes('return"临近到期";') && html.includes('esc(nd.label)+" "+esc(nd.date)')
    && html.includes(".tag.st-today{background:var(--tag-today-bg)")
    && html.includes(".tag.st-near{background:var(--tag-soon-bg)")
    && html.includes(".tag.st-normal{background:var(--tag-ok-bg)")
    && html.includes(".card{height:100%;min-height:148px;")
    && !html.includes('class="acts"'));
  check("prototype detail page 3/5: 事项详情 title, first-screen card, receipt card, action row, more folded",
    html.includes('"<h2>事项详情</h2>"') && html.includes('class="groupcard detail-card"')
    && html.includes(".detail-card .ddays{font-size:3.25rem")
    && html.includes('dd+" 天后"') && html.includes("esc(cardBadge(it))")
    && html.includes('nd.label==="到期"?"到期日":nd.label')
    && html.includes("提醒已送达") && html.includes("未确认") && html.includes("确认知悉")
    && html.includes('class="detail-actions"') && html.includes("续期一年") && html.includes("续期一月")
    && html.includes(".sheet .detail-actions .btn{flex:0 1 auto;min-height:56px")
    && !html.includes('class="detail-head"') && !html.includes("标记完成"));
  check("prototype more-info card: title + subtitle + chevron, folded by default",
    html.includes('<span class="more-text"><b>更多信息</b><span>注册时间 · 提醒节点 · 备注 · 记录</span></span>')
    && html.includes("details.more{margin-top:0;padding:26px 28px;border-radius:28px}")
    && html.includes("details.more .more-text b{display:block;font-size:1.25rem;font-weight:800")
    && html.includes('details.more summary::after{content:"›";margin-left:auto')
    && html.includes("details.more[open ] summary::after{transform:rotate(90deg)}")
    && !html.includes("<summary>更多信息</summary>"));
  check("detail + settings side clicks disabled, Esc returns ",
    html.includes("详情页与提醒设置两侧空白点击禁用，Esc 可返回")
    && html.includes("function openSheet(html,label,backFn,opts)")
    && html.includes("sheetBackOnly=!!(opts&&opts.backOnly)")
    && html.includes('if(!sheetBackOnly)$("#scrim").addEventListener("click"')
    && html.includes('else if($("#sheetRoot").innerHTML)closeSheet();')
    && html.includes('"事项详情",null,{backOnly:true})')
    && html.includes('"设置提醒",null,{backOnly:true})')
    && html.includes('$("#sheetBack").addEventListener("click",backFn||closeSheet);'));
  check("settings default nodes per prototype: no subtitle, hint below chips, transparent glass buttons",
    !html.includes("默认节点、四条渠道、免打扰都在这里")
    && html.indexOf('id="nodeChips"') < html.indexOf("关掉后逾期不再每日提醒")
    && html.includes(".nodechips{display:flex;gap:12px;flex-wrap:wrap;margin:8px 0 12px}")
    && html.includes("节点按钮透明玻璃")
    && html.includes("font-size:1rem;font-weight:500;background:var(--glass-bg-nested);")
    && html.includes(".nodechips button:hover{background:var(--glass-bg-nested-hover)}")
    && html.includes(".nodechips button.on{font-weight:800;color:var(--ink);background:var(--glass-white-90);")
    && html.includes(".nodechips button.on:hover{background:var(--surface-solid)}")
    && !html.includes(".nodechips button.on::before")
    && html.includes("border:2px solid var(--blue);")
    && !html.includes("font-weight:500;background:rgba(255,255,255,.55)"));
  check("mobile responsive: node chips 3-col grid, detail actions 4-col grid, desktop unchanged",
    html.includes("@media(max-width:640px){.nodechips{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}")
    && html.includes(".nodechips button{min-height:48px;padding:0 6px;font-size:.875rem;gap:4px;white-space:nowrap}")
    && html.includes("@media(max-width:640px){.detail-actions{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}")
    && html.includes(".sheet .detail-actions .btn{min-height:52px;padding:0 4px;font-size:.9375rem;white-space:nowrap}")
    && html.includes(".nodechips{display:flex;gap:12px;flex-wrap:wrap;margin:8px 0 12px}")
    && html.includes(".sheet .detail-actions .btn{flex:0 1 auto;min-height:56px;padding:0 30px"));
  check("settings autosave, no save button, overdue chip toggleable, only total test",
    html.includes('id="sAuto"') && html.includes("改动会自动保存，不用点保存。")
    && html.includes("function queueAutoSave(delay)") && html.includes("function flushAutoSave()")
    && html.includes("已自动保存 · ") && html.includes("自动保存失败：")
    && html.includes('el.id==="ch_webhook_platform"') && html.includes("queueAutoSave(500)")
    && html.includes("overdue_daily:overdueDaily")
    && html.includes('var on=n[0]==="overdue"?p.overdue_daily!==false')
    && !html.includes('if(b.dataset.advance==="overdue")return')
    && html.includes("至少留一个提醒节点")
    && !html.includes('id="sSave"') && !html.includes("保存设置")
    && !html.includes("data-test=") && !html.includes("function testChannel")
    && !html.includes("校验连通（发送测试）") && !html.includes("testrow")
    && (html.match(/>发送测试提醒<\/button>/g) || []).length === 1
    && html.includes('Promise.resolve().then(function(){return flushAutoSave()})'));
  check("cycle required + renew direct by cycle, no renew card",
    (html.match(/\{k:"cycle",label:"计费周期",type:"select",req:true,options:\["","月付","季付","年付"\]\}/g) || []).length === 2
    && html.includes('(f.req?"请选择":(f.k==="auto_renew"?"未开启":"未设置"))')
    && html.includes('f.k==="cycle"?"请选择计费周期，续期按它直接对应。"')
    && html.includes("计费周期已是必选（月付/季付/年付），点按钮就按周期续")
    && html.includes('var months=cycle==="月付"?1:cycle==="季付"?3:cycle==="年付"?12:0;')
    && html.includes('label:months===1?"续期一月":months===3?"续期一季":"续期一年"')
    && html.includes('return{date:renewDateFor(it,12),months:12,known:true,label:"续期一年"};')
    && html.includes("function doRenew(it,btn){")
    && html.includes('if(rb)rb.addEventListener("click",function(){doRenew(it,this)});')
    && html.includes('toast("先选计费周期，续期按它直接对应。",{ms:4000,err:true});')
    && html.includes("function renewDateFor(it,months){")
    && html.includes("while(date<=todayStr()){k++;date=addMonths(it.expiry,months*k)}")
    && html.includes("Math.min(p[2],lastDay)")
    && !html.includes("renewbox") && !html.includes("showRenewBox")
    && !html.includes("renewTiers")
    && html.includes("合同无计费周期，续期时选一年/两年/三年/自定义日期")
    && html.includes('if(it.type==="contract")return{date:"",months:0,known:false,custom:true,label:"续期"};')
    && html.includes('if(it.type==="contract"){showContractRenew(it);return}')
    && html.includes('<button type="button" class="btn" data-months="12">续期一年</button>')
    && html.includes('<button type="button" class="btn" data-months="24">续期两年</button>')
    && html.includes('<button type="button" class="btn" data-months="36">续期三年</button>')
    && html.includes('id="renewCustomBtn">自定义</button>')
    && html.includes("submitRenew(it,renewDateFor(it,Number(b.dataset.months)),b);"));
  check("prototype add modal over home (not full page) + small left pills + prototype fields",
    html.includes("新增/编辑都走原型弹窗：新增叠在首页上，编辑叠在详情上")
    && html.includes('openModal(formHtml,it?"编辑事项":"新增事项")')
    && !html.includes('openSheet(formHtml,"新增事项",null)')
    && !html.includes("带 * 的必填；切换类型保留名称")
    && html.includes(".modal-sheet .typeswitch{display:flex;justify-content:flex-start")
    && html.includes(".modal-sheet .typeswitch button{flex:0 0 auto;min-height:46px;padding:0 24px")
    && html.includes(".modal-sheet .typeswitch button.on{border:2px solid var(--blue);font-weight:800;color:var(--ink)}")
    && html.includes('placeholder="例如：云服务器（香港）"')
    && html.includes('label:"套餐 / 版本",ph:"例如：年付会员"')
    && html.includes('label:"金额（含币种）",ph:"例如：¥128"')
    && html.includes('label:"账号标识（脱敏）"')
    && html.includes("服务商/注册商/合同方首字段全宽，其余双列")
    && html.includes('$("#fCancel").addEventListener("click",closeModal);')
    && html.includes('else{closeModal();')
    && html.includes("body.sheet-open #app{display:none}")
    && !html.includes("body.modal-open #app{display:none}"));
  check("prototype edit modal over detail + light save toast",
    html.includes('id="modalRoot"') && html.includes("function openModal(html,label,cls)")
    && html.includes(".modal-scrim{position:fixed;inset:0;z-index:60")
    && html.includes("background:var(--glass-white-97);border-radius:28px")
    && html.includes(".modal-sheet .typeswitch button.on{border:2px solid var(--blue)")
    && html.includes("新增/编辑都走原型弹窗：新增叠在首页上，编辑叠在详情上")
    && html.includes('openModal(formHtml,it?"编辑事项":"新增事项")')
    && html.includes('$("#fCancel").addEventListener("click",closeModal);')
    && html.indexOf('id="typeFields"') < html.indexOf('data-field="expiry"')
    && html.includes("使用全局默认设置（提前 30/7/1 天）")
    && html.includes("区域 / 机房") && html.includes("实例规格") && html.includes("实例标识 / IP（脱敏）")
    && html.includes('toast("已保存「"+name+"」，列表已按到期日重新排序。")')
    && html.includes("closeModal();openDetail(it.id);")
    && html.includes(".toast{display:flex;gap:12px;align-items:center;background:var(--glass-white-68)")
    && html.includes(".toast::before{") && html.includes("background:var(--status-ok);flex:none}")
    && !html.includes("background:rgba(26,26,26,.93)"));
  check("prototype delete confirm modal over detail (not full page)",
    html.includes('openModal("<h2>确认删除该事项？</h2>"')
    && html.includes('"确认删除","delete-sheet")')
    && !html.includes('openSheet("<h2>确认删除该事项？</h2>"')
    && html.includes(".modal-sheet.delete-sheet{width:min(640px,100%);text-align:center")
    && html.includes('class="del-info"') && html.includes('class="del-note"')
    && html.includes("确认后先进入 10 秒撤销窗口，期间可一键恢复；超时后事项与相关提醒一并删除，不可恢复。")
    && html.includes('id="delCancel">取消</button>')
    && html.includes('id="delYes">删除</button>')
    && html.includes('$("#delCancel").addEventListener("click",closeModal);')
    && html.includes('$("#modalScrim").addEventListener("click",function(e){if(e.target===this)closeModal()});')
    && html.includes('if($("#modalRoot").innerHTML)closeModal();')
    && html.includes("closeModal();closeSheet();")
    && html.includes('toast("已删除「"+snapshot.name+"」。",{ms:10000,actionLabel:"撤销"')
    && !html.includes('openSheet(formHtml,"新增事项",null)')
    && html.includes("@media(max-width:640px){.modal-scrim{padding:0;place-items:end stretch}")
    && html.includes(".modal-sheet{width:100%;max-height:calc(100svh - 24px);border-radius:28px 28px 0 0")
    && html.includes(".modal-sheet.delete-sheet{width:100%;border-radius:28px 28px 0 0;padding:28px 24px"));
  check("frontend unconfigured channel honest copy",
    html.includes("未配置") || html.includes("还没接") || html.includes("不会假装"));
  check("frontend default advance 30,7,1,0 + quiet 23:00-08:00 shown",
    html.includes("30,7,1,0") && html.includes("23:00") && html.includes("08:00"));
  check("frontend has no example/seed UI", !html.includes("示例") && !html.includes("emptySeed") && !html.includes("/api/seed") && !html.includes("/api/examples"));
  check("frontend v2.9 marker", html.includes("v2.9"));
  const m = html.match(/\/\*SG-LOGIC-START\*\/([\s\S]*?)\/\*SG-LOGIC-END\*\//);
  check("SG-LOGIC block present", !!m);
  if (m) {
    const todayStr = () => "2026-12-22";
    const { numMatch, sortItems, nearestDeadline } = new Function("todayStr",
      m[1] + ";return{numMatch,sortItems,nearestDeadline}")(todayStr);
    const T = "2026-12-22";
    const mk = (expiry, done = false, meta = {}, created_at = 0) => ({ expiry, done, meta, created_at });
    const boundary = [mk("2026-12-21"), mk(T), mk("2026-12-29"), mk("2026-12-30"),
      mk("2027-01-21"), mk("2027-01-22"), mk(T, true)];
    const count = (k) => boundary.filter((i) => numMatch(k, i, T)).length;
    check("boundary overdue=1", count("overdue") === 1, String(count("overdue")));
    check("boundary today=1 (done excluded)", count("today") === 1, String(count("today")));
    check("boundary 7d=2 (today,+7; +8 out)", count("d7") === 2, String(count("d7")));
    check("boundary 30d=4 (today,+7,+8,+30; +31 out)", count("d30") === 4, String(count("d30")));
    const shuffled = [mk("2027-01-03", false, {}, 3), mk("2026-12-25", false, { trial_end: "2026-12-25" }, 1),
      mk("2027-03-22", false, { cancel_deadline: "2026-12-27" }, 2), mk("2026-12-20", false, {}, 4),
      mk("2026-12-23", true, {}, 5)];
    const order = sortItems(shuffled).map((i) => nearestDeadline(i).date + (i.done ? "/done" : ""));
    check("sort overdue-top nearest-first done-last",
      JSON.stringify(order) === JSON.stringify(["2026-12-20", "2026-12-25", "2026-12-27", "2027-01-03", "2026-12-23/done"]),
      JSON.stringify(order));
  }
}

// ============================================================ unconfigured: never fake a send
{
  atClock(CRON_DATE);
  const c = makeClient({ CRON_SECRET: "cron-secret-1" });
  await c.setup(true);
  await c.call("POST", "/api/items", { type: "subscription", name: "未配置渠道项", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  fetchCalls = [];
  r = await c.call("POST", "/api/test-notify", {});
  check("test-notify results is an object keyed by channel",
    r.status === 200 && r.data.results && !Array.isArray(r.data.results)
    && JSON.stringify(Object.keys(r.data.results).sort()) === JSON.stringify(["email", "qq", "telegram", "webhook"]),
    JSON.stringify(r.data));
  check("test-notify unconfigured: ok=false, honest message",
    r.data.ok === false && /未配置|没有发出去/.test(String(r.data.message || "")), JSON.stringify(r.data));
  const MISSING = {
    telegram: ["TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"],
    qq: ["QQ_BOT_ENDPOINT", "QQ_BOT_TOKEN", "QQ_TARGET_ID"],
    email: ["RESEND_API_KEY", "EMAIL_FROM", "EMAIL_TO"],
    webhook: ["webhook_url"],
  };
  for (const ch of ["telegram", "qq", "email", "webhook"]) {
    const res1 = resultOf(r.data, ch);
    check(`test-notify unconfigured: ${ch} status unconfigured + exact missing names`,
      !!res1 && res1.configured === false && res1.ok === false && res1.status === "unconfigured"
      && JSON.stringify(res1.missing) === JSON.stringify(MISSING[ch]), JSON.stringify(res1));
  }
  check("test-notify unconfigured: zero outbound fetch", fetchCalls.length === 0, String(fetchCalls.length));
  // 7d node matrix = telegram+webhook; both unconfigured -> sent 0, node kept
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-1"), { cookie: "" });
  check("cron no channels: due 1, sent=0, unconfigured=2 (tg+webhook matrix)",
    r.status === 200 && r.data.due_items === 1 && r.data.sent === 0 && r.data.unconfigured === 2,
    JSON.stringify(r.data));
  check("cron no channels: zero outbound fetch", fetchCalls.length === 0);
  Object.assign(c.env, TG_ENV);
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-1"), { cookie: "" });
  check("cron after configuring telegram: node still sends (not consumed)",
    r.status === 200 && r.data.sent === 1 && callsTo("api.telegram.org").length === 1,
    JSON.stringify(r.data));
  r = await c.call("GET", "/api/items");
  check("channel_health telegram ok with last_success_at, overall unconfigured, not red",
    r.data.channel_health.telegram.status === "ok"
    && r.data.channel_health.telegram.last_success_at === fakeNow
    && r.data.channel_health.overall === "unconfigured" && r.data.channel_health.red === false,
    JSON.stringify(r.data.channel_health));
  check("prefs.channels telegram configured:true after env set",
    (channelState(r.data, "telegram") || {}).configured === true);
  check("item.reminder shows telegram sent + webhook unconfirmed",
    r.data.items[0].reminder.unconfirmed === true
    && r.data.items[0].reminder.deliveries.some((d) => d.channel === "telegram" && d.status === "sent")
    && r.data.items[0].reminder.deliveries.some((d) => d.channel === "webhook" && d.status === "unconfigured"),
    JSON.stringify(r.data.items[0].reminder));
  check("items response never leaks secret values",
    !JSON.stringify(r.data).includes("tg-token-SECRETVALUE")
    && !JSON.stringify(r.data).includes("cron-secret-1"));
  clearClock();
}

// ============================================================ cron auth (CRON_SECRET env)
{
  atClock(CRON_DATE);
  const noSecret = makeClient();
  await noSecret.setup(true);
  fetchCalls = [];
  r = await noSecret.call("POST", "/api/cron/run", {}, bearer("anything"), { cookie: "" });
  check("cron CRON_SECRET unset -> 503 honest, sends nothing",
    r.status === 503 && r.data.configured === false && fetchCalls.length === 0, JSON.stringify(r.data));
  const c = makeClient({ CRON_SECRET: "cron-secret-2", ...TG_ENV });
  await c.setup(true);
  await c.call("POST", "/api/items", { type: "subscription", name: "鉴权项", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, {}, { cookie: "" });
  check("cron missing Bearer -> 401", r.status === 401 && fetchCalls.length === 0);
  r = await c.call("POST", "/api/cron/run", {}, bearer("wrong-secret"), { cookie: "" });
  check("cron wrong Bearer -> 401", r.status === 401 && fetchCalls.length === 0);
  r = await c.call("POST", "/api/cron/run", {}, { authorization: "cron-secret-2" }, { cookie: "" });
  check("cron non-Bearer scheme -> 401", r.status === 401 && fetchCalls.length === 0);
  r = await c.call("GET", "/api/cron/run", null, bearer("cron-secret-2"), { cookie: "" });
  check("cron GET does not run (POST only; unauthenticated 401)",
    r.status === 401 && fetchCalls.length === 0, String(r.status));
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-2"), { cookie: "" });
  check("cron correct Bearer -> 200 + sends", r.status === 200 && callsTo("api.telegram.org").length === 1,
    JSON.stringify(r.data));
  r = await c.call("GET", "/api/items");
  check("prefs cron_configured true when CRON_SECRET set, secret not echoed",
    r.data.prefs.cron_configured === true && !JSON.stringify(r.data).includes("cron-secret-2"));
  r = await noSecret.call("GET", "/api/items");
  check("prefs cron_configured false when CRON_SECRET unset",
    r.data.prefs.cron_configured === false);
  clearClock();
}

// ============================================================ channels: stub fetch payloads + webhook prefs platforms
{
  const c = makeClient({ CRON_SECRET: "cron-secret-3", ...TG_ENV, ...QQ_ENV, ...EMAIL_ENV });
  await c.setup();
  // webhook lives in prefs; enabling runs a real connectivity test send
  fetchCalls = [];
  r = await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, platform: "generic", url: "https://hook.example.test/in/secret-path", secret: "wh-secret-SECRETVALUE" } } });
  check("prefs webhook generic enable ok + connectivity test really sent",
    r.status === 200 && callsTo("hook.example.test").length === 1, JSON.stringify(r.data));
  check("prefs webhook out: configured, platform, url_masked, signature_configured, no secret/full url",
    r.data.prefs.channels.webhook.configured === true
    && r.data.prefs.channels.webhook.platform === "generic"
    && r.data.prefs.channels.webhook.url_masked === "https://hook.example.test/***"
    && r.data.prefs.channels.webhook.signature_configured === true
    && !JSON.stringify(r.data).includes("wh-secret-SECRETVALUE")
    && !JSON.stringify(r.data).includes("secret-path"), JSON.stringify(r.data.prefs.channels.webhook));
  fetchCalls = [];
  r = await c.call("POST", "/api/test-notify", {});
  check("test-notify all configured: ok=true + results object all sent",
    r.status === 200 && r.data.ok === true
    && ["telegram", "qq", "email", "webhook"].every((ch) => {
      const x = resultOf(r.data, ch); return x && x.ok === true && x.status === "sent" && x.configured === true;
    }), JSON.stringify(r.data));
  const tg = callsTo("api.telegram.org").find((x) => x.url.includes("/sendMessage"));
  check("telegram POST bot sendMessage with chat_id + text",
    !!tg && tg.method === "POST" && tg.url.includes("/bottg-token-SECRETVALUE/sendMessage")
    && String(tg.json && tg.json.chat_id) === "424242"
    && String(tg.json && tg.json.text).includes("拾光"), tg && tg.url);
  const qq = callsTo("qq.example.test")[0];
  check("qq POST QQ_BOT_ENDPOINT Bearer QQ_BOT_TOKEN, target_id + markdown + plain content",
    !!qq && qq.method === "POST" && qq.headers.authorization === "Bearer qq-token-SECRETVALUE"
    && qq.json && qq.json.target_id === "qq-target-1" && qq.json.msg_type === "markdown"
    && String(qq.json.markdown && qq.json.markdown.content).includes("拾光")
    && String(qq.json.content).includes("拾光"), qq && qq.bodyText);
  const em = callsTo("api.resend.com")[0];
  check("resend POST /emails Bearer + EMAIL_FROM/EMAIL_TO/subject/text",
    !!em && em.url.includes("api.resend.com/emails")
    && em.headers.authorization === "Bearer resend-key-SECRETVALUE"
    && String(em.json && em.json.from).includes("sg@example.test")
    && JSON.stringify(em.json && em.json.to).includes("owner@example.test")
    && String(em.json && em.json.subject).includes("拾光")
    && String((em.json && (em.json.text || em.json.html)) || "").includes("拾光"), em && em.bodyText);
  const wh = callsTo("hook.example.test")[0];
  check("webhook generic: event/title/text/items + HMAC signature headers",
    !!wh && !!wh.json && wh.json.event === "shiguang.test" && typeof wh.json.text === "string"
    && wh.json.text.includes("拾光") && Array.isArray(wh.json.items)
    && /^sha256=[0-9a-f]{64}$/.test(wh.headers["x-shiguang-signature"] || "")
    && !!wh.headers["x-shiguang-timestamp"], wh && wh.bodyText);
  // platform feishu (prefs change re-runs connectivity test)
  fetchCalls = [];
  r = await c.call("POST", "/api/prefs", { channels: { webhook: { platform: "feishu" } } });
  const whFs = callsTo("hook.example.test")[0];
  check("webhook feishu platform: interactive card + timestamp/sign",
    r.status === 200 && r.data.prefs.channels.webhook.platform === "feishu"
    && !!whFs && whFs.json.msg_type === "interactive" && !!whFs.json.card
    && String(whFs.json.card.header.title.content).includes("拾光")
    && !!whFs.json.timestamp && !!whFs.json.sign, whFs && whFs.bodyText);
  fetchCalls = [];
  r = await c.call("POST", "/api/test-notify", { channel: "webhook" });
  check("test-notify single channel: results only that channel",
    r.status === 200 && JSON.stringify(Object.keys(r.data.results)) === JSON.stringify(["webhook"])
    && resultOf(r.data, "webhook").ok === true && callsTo("hook.example.test").length === 1,
    JSON.stringify(r.data));
  // platform wecom
  fetchCalls = [];
  r = await c.call("POST", "/api/prefs", { channels: { webhook: { platform: "wecom" } } });
  const whWc = callsTo("hook.example.test")[0];
  check("webhook wecom platform: template_card text_notice",
    r.status === 200 && r.data.prefs.channels.webhook.platform === "wecom"
    && !!whWc && whWc.json.msgtype === "template_card"
    && whWc.json.template_card.card_type === "text_notice"
    && String(whWc.json.template_card.main_title.title).includes("拾光"), whWc && whWc.bodyText);
  r = await c.call("POST", "/api/prefs", { channels: { webhook: { platform: "dingtalk" } } });
  check("webhook bad platform 400 (only feishu/wecom/generic)", r.status === 400, JSON.stringify(r.data));
  // invalid URL: rejected and channel disabled, never silently enabled
  r = await c.call("POST", "/api/prefs", { channels: { webhook: { platform: "generic", url: "ftp://hook.example.test/x" } } });
  check("webhook invalid URL 400 at save (https required)",
    r.status === 400 && String(r.data.error || "").includes("https"), JSON.stringify(r.data));
  fetchCalls = [];
  r = await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, platform: "generic", url: "https://hook.example.test/in/secret-path" } } });
  check("webhook re-enable with valid URL re-tests and enables",
    r.status === 200 && r.data.prefs.channels.webhook.enabled === true
    && callsTo("hook.example.test").length === 1, JSON.stringify(r.data));
  // connectivity failure: not enabled, explicit 502
  fetchHandler = async (url) => url.includes("hook.example.test")
    ? new Response("down", { status: 500 }) : null;
  try {
    r = await c.call("POST", "/api/prefs", { channels: { webhook: { url: "https://hook.example.test/other" } } });
    check("webhook connectivity test failure -> 502 + disabled",
      r.status === 502 && r.data.prefs.channels.webhook.enabled === false, JSON.stringify(r.data));
  } finally { fetchHandler = null; }
  r = await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, url: "https://hook.example.test/in/secret-path" } } });
  check("webhook enable again after failure ok", r.status === 200, JSON.stringify(r.data));
  // partial failure is real, never dressed as success
  fetchHandler = async (url) => url.includes("api.telegram.org")
    ? new Response(JSON.stringify({ ok: false, description: "stub down" }), { status: 500, headers: { "content-type": "application/json" } })
    : null;
  try {
    fetchCalls = [];
    r = await c.call("POST", "/api/test-notify", {});
    check("test-notify partial failure: telegram ok=false, webhook ok=true, overall ok=false",
      (resultOf(r.data, "telegram") || {}).ok === false
      && (resultOf(r.data, "telegram") || {}).status === "failed"
      && (resultOf(r.data, "webhook") || {}).ok === true
      && r.data.ok === false, JSON.stringify(r.data));
    check("test-notify failure carries error detail",
      !!(resultOf(r.data, "telegram") || {}).error, JSON.stringify(resultOf(r.data, "telegram")));
  } finally { fetchHandler = null; }
  r = await c.call("GET", "/api/items");
  check("prefs.channels all configured:true",
    ["telegram", "qq", "email", "webhook"].every((ch) => (channelState(r.data, ch) || {}).configured === true),
    JSON.stringify(r.data.prefs.channels));
  check("no secret values in items/channels response",
    !/SECRETVALUE|cron-secret-3|secret-path/.test(JSON.stringify(r.data)));
}
{ // webhook enabled without URL; disabled channel semantics
  const c = makeClient();
  await c.setup();
  r = await c.call("POST", "/api/prefs", { channels: { webhook: { enabled: true, url: "" } } });
  check("webhook enable without URL 400 + disabled",
    r.status === 400 && r.data.prefs.channels.webhook.enabled === false, JSON.stringify(r.data));
  await c.call("POST", "/api/prefs", { channels: { telegram: { enabled: false } } });
  fetchCalls = [];
  r = await c.call("POST", "/api/test-notify", {});
  check("test-notify all: disabled channel reported disabled, not sent",
    (resultOf(r.data, "telegram") || {}).status === "disabled"
    && (resultOf(r.data, "telegram") || {}).ok === false && fetchCalls.length === 0,
    JSON.stringify(r.data.results));
  r = await c.call("POST", "/api/test-notify", { channel: "telegram" });
  check("test-notify explicit disabled channel still reports unconfigured honestly",
    (resultOf(r.data, "telegram") || {}).status === "unconfigured", JSON.stringify(r.data.results));
  r = await c.call("POST", "/api/test-notify", { channel: "sms" });
  check("test-notify bad channel 400", r.status === 400, JSON.stringify(r.data));
}

// ============================================================ node matrix + tiers + idempotency
{
  atClock(CRON_DATE);
  const c = makeClient({ CRON_SECRET: "cron-secret-4", ...TG_ENV });
  await c.setup(true);
  const offsets = [31, 30, 29, 8, 7, 6, 2, 1, 0, -1];
  for (const o of offsets) {
    await c.call("POST", "/api/items", {
      type: "subscription", name: "NODE_" + (o < 0 ? "m01" : "p" + String(o).padStart(2, "0")),
      expiry: cronDay(o), meta: { provider: "p", cycle: "月付" },
    });
  }
  // per-item tiers: 30d item on 7,1,0 tier silent at 30; 7d item on 0 tier
  // silent at 7; 0d item on 0 tier fires; 1d item on 7,1,0 tier fires
  await c.call("POST", "/api/items", { type: "subscription", name: "NODE_tier30_miss", expiry: cronDay(30), advance_days: "7,1,0", meta: { provider: "p", cycle: "月付" } });
  await c.call("POST", "/api/items", { type: "subscription", name: "NODE_tier7_miss", expiry: cronDay(7), advance_days: "0", meta: { provider: "p", cycle: "月付" } });
  await c.call("POST", "/api/items", { type: "subscription", name: "NODE_tier0_hit", expiry: cronDay(0), advance_days: "0", meta: { provider: "p", cycle: "月付" } });
  await c.call("POST", "/api/items", { type: "subscription", name: "NODE_tier1_hit", expiry: cronDay(1), advance_days: "7,1,0", meta: { provider: "p", cycle: "月付" } });
  r = await c.call("POST", "/api/items", { type: "subscription", name: "NODE_done", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  await c.call("POST", "/api/items/" + r.data.item.id + "/done", { done: true });
  r = await c.call("POST", "/api/items", { type: "subscription", name: "NODE_deleted", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  await c.call("DELETE", "/api/items/" + r.data.item.id);
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-4"), { cookie: "" });
  const sentText = callsTo("api.telegram.org").map((x) => x.bodyText).join("\n");
  check("cron node matrix run ok, merged into one telegram message, sent=7 deliveries",
    r.status === 200 && r.data.ok === true && r.data.due_items === 7 && r.data.sent === 7
    && callsTo("api.telegram.org").length === 1, JSON.stringify(r.data));
  for (const o of [30, 7, 1, 0]) {
    check(`node matrix: ${o}d fires`, sentText.includes("NODE_p" + String(o).padStart(2, "0")), sentText.slice(0, 400));
  }
  check("node matrix: overdue fires", sentText.includes("NODE_m01"));
  for (const o of [31, 29, 8, 6, 2]) {
    check(`node matrix: ${o}d silent`, !sentText.includes("NODE_p" + String(o).padStart(2, "0")));
  }
  check("node matrix: tier 7,1,0 silent at 30d", !sentText.includes("NODE_tier30_miss"));
  check("node matrix: tier 0 silent at 7d", !sentText.includes("NODE_tier7_miss"));
  check("node matrix: tier 0 fires at 0d", sentText.includes("NODE_tier0_hit"));
  check("node matrix: tier 7,1,0 fires at 1d", sentText.includes("NODE_tier1_hit"));
  check("node matrix: done item silent", !sentText.includes("NODE_done"));
  check("node matrix: soft-deleted item silent", !sentText.includes("NODE_deleted"));
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-4"), { cookie: "" });
  check("cron idempotent: same node rerun sends nothing new",
    callsTo("api.telegram.org").length === 1 && r.data.sent === 0, JSON.stringify(r.data));
  // next day: p08->7 fires, p01->0 fires, p00->overdue fires, m01 overdue
  // again (daily), p07 now 6d silent, p30 now 29d silent
  fetchCalls = [];
  atClock(cronDay(1));
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-4"), { cookie: "" });
  const nextText = callsTo("api.telegram.org").map((x) => x.bodyText).join("\n");
  check("cron next day: p08 reaches 7d node and fires", nextText.includes("NODE_p08"), nextText.slice(0, 400));
  check("cron next day: p01 reaches 0d, p00 overdue, m01 overdue daily again",
    nextText.includes("NODE_p01") && nextText.includes("NODE_p00") && nextText.includes("NODE_m01"));
  check("cron next day: p07 (now 6d) and p30 (now 29d) do not refire",
    !nextText.includes("NODE_p07") && !nextText.includes("NODE_p30"));
  // overdue_daily off: overdue items stop reminding, advance nodes still fire
  r = await c.call("POST", "/api/prefs", { overdue_daily: false });
  check("cron client overdue_daily off saved",
    r.data.prefs && r.data.prefs.overdue_daily === false, JSON.stringify(r.data.prefs));
  fetchCalls = [];
  atClock(cronDay(2));
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-4"), { cookie: "" });
  const offText = callsTo("api.telegram.org").map((x) => x.bodyText).join("\n");
  check("overdue_daily off: overdue items silent, 0d node still fires",
    r.status === 200 && !offText.includes("NODE_m01") && !offText.includes("NODE_p00")
    && !offText.includes("NODE_p01") && offText.includes("NODE_p02"),
    offText.slice(0, 400));
  clearClock();
}

// ============================================================ quiet hours boundaries
for (const [hhmm, shouldSend] of [["22:59", true], ["23:00", false], ["23:30", false],
  ["07:59", false], ["08:00", true], ["12:00", true]]) {
  atClock(CRON_DATE, hhmm);
  const c = makeClient({ CRON_SECRET: "cron-secret-5", ...TG_ENV });
  await c.setup(true);
  await c.call("POST", "/api/items", { type: "subscription", name: "QUIETCASE", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-5"), { cookie: "" });
  check(`quiet 23:00-08:00 at ${hhmm} -> ${shouldSend ? "send" : "queue"}`,
    r.status === 200 && (callsTo("api.telegram.org").length === 1) === shouldSend
    && (shouldSend || (r.data.quiet_deferred === true && r.data.sent === 0 && r.data.queued >= 1)),
    JSON.stringify(r.data));
  if (!shouldSend) {
    // queued node is not consumed: sends when the window opens
    atClock(hhmm >= "23:00" ? cronDay(1) : CRON_DATE, "08:00");
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-5"), { cookie: "" });
    check(`quiet queued node sends at 08:00 opening (from ${hhmm})`,
      callsTo("api.telegram.org").length === 1 && r.data.sent >= 1, JSON.stringify(r.data));
  }
  clearClock();
}
{ // quiet disabled via prefs -> 23:30 sends; 08:00 morning floor still queues
  atClock(CRON_DATE, "23:30");
  const c = makeClient({ CRON_SECRET: "cron-secret-5", ...TG_ENV });
  await c.setup(true);
  await c.call("POST", "/api/prefs", { quiet: "" });
  await c.call("POST", "/api/items", { type: "subscription", name: "QUIETOFF", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-5"), { cookie: "" });
  check("quiet disabled: 23:30 sends", callsTo("api.telegram.org").length === 1, JSON.stringify(r.data));
  clearClock();
  atClock(CRON_DATE, "07:30");
  const c2 = makeClient({ CRON_SECRET: "cron-secret-5", ...TG_ENV });
  await c2.setup(true);
  await c2.call("POST", "/api/prefs", { quiet: "" });
  await c2.call("POST", "/api/items", { type: "subscription", name: "MORNINGFLOOR", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  fetchCalls = [];
  r = await c2.call("POST", "/api/cron/run", {}, bearer("cron-secret-5"), { cookie: "" });
  check("quiet disabled: before 08:00 still queued (daily 08:00 floor)",
    callsTo("api.telegram.org").length === 0 && r.data.quiet_deferred === true, JSON.stringify(r.data));
  atClock(CRON_DATE, "08:00");
  r = await c2.call("POST", "/api/cron/run", {}, bearer("cron-secret-5"), { cookie: "" });
  check("morning floor queue sends at 08:00", callsTo("api.telegram.org").length === 1, JSON.stringify(r.data));
  clearClock();
}

// ============================================================ ack per-node / signed link / channel callbacks / redaction
{
  atClock(CRON_DATE);
  const c = makeClient({
    CRON_SECRET: "cron-secret-6", ...TG_ENV, ...QQ_ENV,
    TELEGRAM_WEBHOOK_SECRET: "tg-wh-secret", QQ_WEBHOOK_SECRET: "qq-wh-secret",
    PUBLIC_BASE_URL: "https://public.example.test",
  });
  await c.setup(true);
  r = await c.call("POST", "/api/items", {
    type: "contract", name: "ACKCASE", expiry: cronDay(7),
    meta: { party: "对方", contract_no: "CONTRACT_NO_SECRET", cancel_deadline: cronDay(5),
      attachment: "https://secret.example.test/xyz", note: "NOTE_SECRET_XYZ" },
  });
  const ackId = r.data.item.id;
  await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, platform: "generic", url: "https://hook.example.test/ack" } } });
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-6"), { cookie: "" });
  const tg = callsTo("api.telegram.org")[0];
  const text = tg ? String(tg.json && tg.json.text) : "";
  const longExpiry = cronDay(7).replace(/^(\d+)-(\d+)-(\d+)$/,
    (m, y, mo, d) => y + " 年 " + Number(mo) + " 月 " + Number(d) + " 日");
  check("notification prototype card: status title + name + type/long expiry/remain",
    text.includes("● <b>拾光提醒 · 7 天后到期</b>") && text.includes("ACKCASE")
    && text.includes("合同 · 到期 " + longExpiry + " · 还剩 7 天"), text);
  check("note is sent (owner approved); contract_no/attachment never in notification",
    text.includes("备注：NOTE_SECRET_XYZ") && !text.includes("CONTRACT_NO_SECRET")
    && !text.includes("secret.example.test"), text);
  check("redaction: passphrase/secrets not in notification body",
    !text.includes("test-pass") && !text.includes("cron-secret-6") && !text.includes("tg-token"));
  const tgRow = (tg && tg.json.reply_markup && tg.json.reply_markup.inline_keyboard[0]) || [];
  check("telegram spec: HTML parse_mode + 查看 URL / 续期+确认知悉 callback (<=64B)",
    tg.json.parse_mode === "HTML" && text.includes("<b>ACKCASE</b>")
    && tgRow.length === 3 && tgRow[0].text === "查看"
    && tgRow[0].url === "https://public.example.test/?item=" + ackId
    && tgRow[1].text === "续期"
    && tgRow[1].callback_data === "renew:" + ackId + ":" + cronDay(7)
    && tgRow[2].text === "确认知悉"
    && tgRow[2].callback_data === "ack:" + ackId + ":7:" + cronDay(7)
    && tgRow.every((b) => !b.callback_data || new TextEncoder().encode(b.callback_data).length <= 64),
    JSON.stringify(tgRow));
  const whAck = callsTo("hook.example.test")[0];
  const whItem = whAck && whAck.json && whAck.json.items && whAck.json.items[0];
  check("webhook JSON unified model fields + actions",
    !!whItem && whItem.title === "拾光提醒 · 7 天后到期" && whItem.name === "ACKCASE"
    && whItem.type_label === "合同" && whItem.expiry === cronDay(7)
    && whItem.days_left === 7 && whItem.status === "7 天后到期"
    && whItem.note === "NOTE_SECRET_XYZ"
    && whItem.actions.view_url.includes("?item=" + ackId)
    && whItem.actions.renew_url.includes("action=renew"),
    JSON.stringify(whItem));
  const ackUrl = (whItem && whItem.actions.ack_url) || "";
  check("notification carries signed ack link on PUBLIC_BASE_URL",
    ackUrl.startsWith("https://public.example.test/ack?token="), ackUrl);
  const token = ackUrl ? new URL(ackUrl).searchParams.get("token") : "";
  const ackPath = "/ack?token=" + encodeURIComponent(token);
  // tampered signature must not ack
  const tampered = token.replace(/.$/, (ch) => (ch === "a" ? "b" : "a"));
  r = await c.call("GET", "/ack?token=" + encodeURIComponent(tampered), null, {}, { cookie: "" });
  check("ack tampered signature GET -> 400", r.status === 400, String(r.status));
  r = await c.call("POST", "/api/ack", { token: tampered }, {}, { cookie: "" });
  check("ack tampered signature POST -> 400", r.status === 400, String(r.status));
  r = await c.call("GET", "/ack?token=definitely-not-valid", null, {}, { cookie: "" });
  check("ack garbage token -> 400", r.status === 400, String(r.status));
  // GET only shows the confirm page (prefetch must not ack)
  r = await c.call("GET", ackPath, null, {}, { cookie: "" });
  check("ack GET shows confirm page unauthenticated, does not ack yet",
    r.status === 200 && String(r.data).includes("确认知悉")
    && c.sqlite.prepare("SELECT COUNT(*) AS n FROM sg_acks").get().n === 0,
    String(r.data).slice(0, 200));
  r = await c.call("POST", "/api/ack", { token }, {}, { cookie: "" });
  check("ack POST valid token -> acked", r.status === 200 && r.data.acked === true, JSON.stringify(r.data));
  r = await c.call("POST", "/api/ack", { token }, {}, { cookie: "" });
  check("ack repeat POST idempotent 200", r.status === 200 && r.data.acked === true, String(r.status));
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-6"), { cookie: "" });
  check("ack stops current node rerun (sent=0)", r.data.sent === 0 && callsTo("api.telegram.org").length === 0,
    JSON.stringify(r.data));
  // later node still fires: ack is per-node, not per-cycle
  atClock(cronDay(6));
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-6"), { cookie: "" });
  check("ack current node only: 1d node still fires",
    callsTo("api.telegram.org").length === 1
    && callsTo("api.telegram.org")[0].bodyText.includes("ACKCASE"), JSON.stringify(r.data));
  // telegram callback ack: secret header + chat check
  const cbBody = { callback_query: { id: "cb1", data: "ack:" + ackId + ":1:" + cronDay(7), message: { chat: { id: 424242 } } } };
  r = await c.call("POST", "/api/telegram/webhook", cbBody, { "x-telegram-bot-api-secret-token": "wrong" }, { cookie: "" });
  check("telegram webhook wrong secret -> 401", r.status === 401, String(r.status));
  r = await c.call("POST", "/api/telegram/webhook",
    { callback_query: { id: "cb1", data: cbBody.callback_query.data, message: { chat: { id: 999 } } } },
    { "x-telegram-bot-api-secret-token": "tg-wh-secret" }, { cookie: "" });
  check("telegram webhook wrong chat -> 403", r.status === 403, String(r.status));
  fetchCalls = [];
  r = await c.call("POST", "/api/telegram/webhook", cbBody,
    { "x-telegram-bot-api-secret-token": "tg-wh-secret" }, { cookie: "" });
  check("telegram webhook callback acks node + answerCallbackQuery",
    r.status === 200 && r.data.acked === true
    && callsTo("answerCallbackQuery").length === 1, JSON.stringify(r.data));
  // renew starts a new cycle: 7d node of new expiry fires at cronDay(6)
  r = await c.call("POST", "/api/items/" + ackId + "/renew", { expiry: cronDay(13) });
  check("renew after ack ok", r.status === 200, JSON.stringify(r.data));
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-6"), { cookie: "" });
  check("renew new cycle: 7d node fires again",
    callsTo("api.telegram.org").length === 1
    && callsTo("api.telegram.org")[0].bodyText.includes("ACKCASE"), JSON.stringify(r.data));
  // authed ack from UI stops that node; 1d node still fires, QQ acks it
  r = await c.call("POST", "/api/items/" + ackId + "/ack", {});
  check("authed POST ack ok (latest node)", r.status === 200 && r.data.acked === true && r.data.node === "7",
    JSON.stringify(r.data));
  atClock(cronDay(12));
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-6"), { cookie: "" });
  check("authed ack per-node: 1d node fires on telegram+qq",
    callsTo("api.telegram.org").length === 1 && callsTo("qq.example.test").length === 1,
    JSON.stringify(r.data));
  const qqBody = { target_id: "qq-target-1", data: "ack:" + ackId + ":1:" + cronDay(13) };
  r = await c.call("POST", "/api/qq/webhook", qqBody, { "x-qq-webhook-secret": "wrong" }, { cookie: "" });
  check("qq webhook wrong secret -> 401", r.status === 401, String(r.status));
  r = await c.call("POST", "/api/qq/webhook", { ...qqBody, target_id: "someone-else" },
    { "x-qq-webhook-secret": "qq-wh-secret" }, { cookie: "" });
  check("qq webhook wrong target -> 403", r.status === 403, String(r.status));
  r = await c.call("POST", "/api/qq/webhook", qqBody, { "x-qq-webhook-secret": "qq-wh-secret" }, { cookie: "" });
  check("qq webhook button acks node", r.status === 200 && r.data.acked === true, JSON.stringify(r.data));
  r = await c.call("POST", "/api/items/0000000000000000/ack", {});
  check("ack missing item 404", r.status === 404);
  r = await c.call("POST", "/api/items", { type: "subscription", name: "FARFUTURE", expiry: cronDay(90), meta: { provider: "p", cycle: "月付" } });
  const farId = r.data.item.id;
  r = await c.call("POST", "/api/items/" + farId + "/ack", {});
  check("ack with no due node -> 409", r.status === 409, JSON.stringify(r.data));
  clearClock();
}

// ============================================================ retry schedule + idempotency per channel
{
  atClock(CRON_DATE);
  const c = makeClient({ CRON_SECRET: "cron-secret-7", ...TG_ENV });
  await c.setup(true);
  r = await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, platform: "generic", url: "https://hook.example.test/in" } } });
  check("retry setup webhook enabled", r.status === 200, JSON.stringify(r.data));
  await c.call("POST", "/api/items", { type: "subscription", name: "RETRYCASE", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  let webhookDown = true;
  fetchHandler = async (url) => (webhookDown && url.includes("hook.example.test"))
    ? new Response("down", { status: 500 }) : null;
  try {
    fetchCalls = [];
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-7"), { cookie: "" });
    check("retry run1: telegram sent, webhook failed (summary sent=1 failed=1)",
      callsTo("api.telegram.org").length === 1 && callsTo("hook.example.test").length === 1
      && r.data.sent === 1 && r.data.failed === 1, JSON.stringify(r.data));
    r = await c.call("GET", "/api/items");
    const whDelivery = r.data.items[0].reminder.deliveries.find((d) => d.channel === "webhook");
    check("retry scheduled +60s, attempts=1, status failed",
      !!whDelivery && whDelivery.status === "failed" && whDelivery.attempts === 1
      && whDelivery.next_attempt_at === fakeNow + 60e3, JSON.stringify(whDelivery));
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-7"), { cookie: "" });
    check("retry not due yet: immediate rerun attempts nothing",
      callsTo("api.telegram.org").length === 1 && callsTo("hook.example.test").length === 1
      && r.data.sent === 0, JSON.stringify(r.data));
    fakeNow += 61e3;
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-7"), { cookie: "" });
    check("retry due +61s: webhook retried, telegram NOT resent",
      callsTo("api.telegram.org").length === 1 && callsTo("hook.example.test").length === 2,
      JSON.stringify(r.data));
    webhookDown = false;
    fakeNow += 301e3;
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-7"), { cookie: "" });
    check("retry backoff +5m: webhook succeeds, telegram still not resent",
      callsTo("api.telegram.org").length === 1 && callsTo("hook.example.test").length === 3
      && r.data.sent === 1, JSON.stringify(r.data));
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-7"), { cookie: "" });
    check("all delivered: nothing resent (idempotent)",
      callsTo("api.telegram.org").length === 1 && callsTo("hook.example.test").length === 3
      && r.data.sent === 0, JSON.stringify(r.data));
    r = await c.call("GET", "/api/items");
    check("channel_health webhook ok after retry success",
      r.data.channel_health.webhook.status === "ok"
      && r.data.channel_health.webhook.consecutive_failures === 0,
      JSON.stringify(r.data.channel_health.webhook));
  } finally { fetchHandler = null; clearClock(); }
}

// ============================================================ telegram failure escalates to qq+email, then dead
{
  atClock(CRON_DATE);
  const c = makeClient({ CRON_SECRET: "cron-secret-8", ...TG_ENV, ...QQ_ENV, ...EMAIL_ENV });
  await c.setup(true);
  await c.call("POST", "/api/prefs", { channels: { webhook: { enabled: false } } });
  await c.call("POST", "/api/items", { type: "subscription", name: "ESCCASE", expiry: cronDay(7), meta: { provider: "p", cycle: "月付" } });
  fetchHandler = async (url) => url.includes("api.telegram.org")
    ? new Response(JSON.stringify({ ok: false }), { status: 500, headers: { "content-type": "application/json" } })
    : null;
  try {
    fetchCalls = [];
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-8"), { cookie: "" });
    check("escalation run1: telegram attempt1 fails, qq/email not yet (7d matrix)",
      callsTo("api.telegram.org").length === 1 && callsTo("qq.example.test").length === 0
      && callsTo("api.resend.com").length === 0 && r.data.escalated === 0, JSON.stringify(r.data));
    fakeNow += 61e3;
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-8"), { cookie: "" });
    check("escalation run2: telegram 2nd failure escalates qq+email same run",
      callsTo("api.telegram.org").length === 2 && callsTo("qq.example.test").length === 1
      && callsTo("api.resend.com").length === 1 && r.data.escalated === 2, JSON.stringify(r.data));
    r = await c.call("GET", "/api/items");
    const esc = r.data.items[0].reminder.deliveries.filter((d) => d.escalated);
    check("escalated deliveries marked escalated + sent",
      esc.length === 2 && esc.every((d) => d.status === "sent"), JSON.stringify(esc));
    fakeNow += 301e3;
    await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-8"), { cookie: "" });
    fakeNow += 1801e3;
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-8"), { cookie: "" });
    check("telegram 4th attempt -> dead, no more retries",
      callsTo("api.telegram.org").length === 4 && r.data.dead === 1, JSON.stringify(r.data));
    fakeNow += 3600e3;
    r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-8"), { cookie: "" });
    check("dead delivery never retried", callsTo("api.telegram.org").length === 4 && r.data.sent === 0);
    r = await c.call("GET", "/api/items");
    check("channel_health degraded (telegram failed, qq/email ok), not red",
      r.data.channel_health.telegram.status === "failed"
      && r.data.channel_health.qq.status === "ok"
      && r.data.channel_health.overall === "degraded" && r.data.channel_health.red === false,
      JSON.stringify(r.data.channel_health));
  } finally { fetchHandler = null; clearClock(); }
}

// ============================================================ RESET_PASSPHRASE env var (not via page)
{
  const c = makeClient();
  await c.setup();
  c.env.RESET_PASSPHRASE = "reset-pass-999";
  r = await c.call("GET", "/api/status");
  check("reset var active, old session cleared", r.data.reset_passphrase === true && r.data.authed === false, JSON.stringify(r.data));
  {
    const marker = (c.sqlite.prepare("SELECT v FROM sg_settings WHERE k='reset_marker'").get() || {}).v || "";
    let parsed = null; try { parsed = JSON.parse(marker); } catch {}
    const legacy = [...new Uint8Array(await crypto.subtle.digest("SHA-256",
      new TextEncoder().encode("sg-reset:reset-pass-999")))].map((b) => b.toString(16).padStart(2, "0")).join("");
    check("reset marker is salted PBKDF2 JSON, not unsalted SHA-256",
      !!parsed && /^[0-9a-f]{32}$/.test(parsed.salt || "") && /^[0-9a-f]{64}$/.test(parsed.hash || "")
      && marker !== legacy && !marker.includes("reset-pass-999"), marker.slice(0, 40));
  }
  r = await c.call("GET", "/api/items");
  check("reset clears old session 401", r.status === 401);
  c.cookie = "";
  r = await c.call("POST", "/api/login", { passphrase: "test-pass-拾光" });
  check("old passphrase rejected after reset", r.status === 401);
  r = await c.call("POST", "/api/login", { passphrase: "reset-pass-999", remember: true });
  check("login with RESET_PASSPHRASE value (+remember cookie)",
    r.status === 200 && /max-age=2592000/i.test(r.setCookie), r.setCookie);
  r = await c.call("POST", "/api/setup", { passphrase: "whatever-123" });
  check("setup blocked while reset var set", r.status === 409 && String(r.data.error || "").includes("RESET_PASSPHRASE"), JSON.stringify(r.data));
  delete c.env.RESET_PASSPHRASE;
  r = await c.call("GET", "/api/status");
  check("var removed: reset inactive, session kept", r.data.reset_passphrase === false && r.data.authed === true, JSON.stringify(r.data));
  await c.call("POST", "/api/logout", {}); c.cookie = "";
  r = await c.call("POST", "/api/login", { passphrase: "reset-pass-999" });
  check("new passphrase kept after var removal", r.status === 200);
  c.env.RESET_PASSPHRASE = "reset-pass-999";
  r = await c.call("GET", "/api/status");
  check("re-setting same var resets again (sessions cleared)", r.data.reset_passphrase === true && r.data.authed === false, JSON.stringify(r.data));
  c.env.RESET_PASSPHRASE = "123";
  r = await c.call("GET", "/api/status");
  check("short reset var ignored", r.data.reset_passphrase === false, JSON.stringify(r.data));
  delete c.env.RESET_PASSPHRASE; c.cookie = "";
  r = await c.call("POST", "/api/login", { passphrase: "reset-pass-999" });
  check("passphrase unchanged by short var", r.status === 200);
}

// ============================================================ channel credentials saved from settings page (no env)
{
  const c = makeClient(); // zero channel env vars
  await c.setup();
  await c.call("POST", "/api/prefs", { channels: { webhook: { enabled: false } } });
  let r = await c.call("POST", "/api/prefs", { channels: {
    telegram: { enabled: true, bot_token: "page-tg-SECRETVALUE", chat_id: "987654", webhook_secret: "page-tgwh-SECRETVALUE" },
    qq: { enabled: true, endpoint: "https://qqpage.example.test/send/secret-path", token: "page-qq-SECRETVALUE", target_id: "qq-page-1" },
    email: { enabled: true, api_key: "page-mail-SECRETVALUE", from: "拾光 <sg@page.example.test>", to: "owner@page.example.test" },
  } });
  check("settings-page credentials saved: telegram/qq/email configured without env",
    r.status === 200 && ["telegram","qq","email"].every((ch)=>(channelState(r.data,ch)||{}).configured===true),
    JSON.stringify(r.data.prefs && r.data.prefs.channels));
  check("settings-page credentials: secrets never echoed, endpoint masked",
    !/SECRETVALUE|secret-path/.test(JSON.stringify(r.data))
    && channelState(r.data,"telegram").bot_token_configured === true
    && channelState(r.data,"telegram").chat_id === "987654"
    && channelState(r.data,"qq").endpoint_masked === "https://qqpage.example.test/***"
    && channelState(r.data,"email").api_key_configured === true
    && channelState(r.data,"email").to === "owner@page.example.test",
    JSON.stringify(r.data.prefs.channels));
  fetchCalls = [];
  r = await c.call("POST", "/api/test-notify", {});
  check("test-notify uses settings-page credentials (all three sent)",
    ["telegram","qq","email"].every((ch)=>(resultOf(r.data,ch)||{}).status==="sent"),
    JSON.stringify(r.data.results));
  const tg = callsTo("api.telegram.org").find((x) => x.url.includes("/sendMessage"));
  check("page telegram creds used in request", !!tg && tg.url.includes("/botpage-tg-SECRETVALUE/sendMessage")
    && String(tg.json.chat_id) === "987654", tg && tg.url);
  const qq = callsTo("qqpage.example.test")[0];
  check("page qq creds used in request", !!qq && qq.headers.authorization === "Bearer page-qq-SECRETVALUE"
    && qq.json.target_id === "qq-page-1", qq && qq.bodyText);
  const em = callsTo("api.resend.com")[0];
  check("page email creds used in request", !!em && em.headers.authorization === "Bearer page-mail-SECRETVALUE"
    && JSON.stringify(em.json.to).includes("owner@page.example.test"), em && em.bodyText);
  // blank secret = keep saved value
  r = await c.call("POST", "/api/prefs", { channels: { telegram: { bot_token: "", chat_id: "987654" } } });
  fetchCalls = [];
  const r2 = await c.call("POST", "/api/test-notify", { channel: "telegram" });
  check("blank secret keeps saved token", r.status === 200
    && (resultOf(r2.data,"telegram")||{}).status === "sent"
    && callsTo("api.telegram.org")[0].url.includes("/botpage-tg-SECRETVALUE/"),
    JSON.stringify(r2.data.results));
  r = await c.call("POST", "/api/prefs", { channels: { qq: { endpoint: "ftp://bad.example.test/x" } } });
  check("bad qq endpoint rejected 400", r.status === 400, JSON.stringify(r.data));
  r = await c.call("POST", "/api/prefs", { channels: { email: { to: "not-an-email" } } });
  check("bad email address rejected 400", r.status === 400, JSON.stringify(r.data));
  r = await c.call("POST", "/api/prefs", { channels: { telegram: { bogus: "x" } } });
  check("unknown credential field rejected 400", r.status === 400, JSON.stringify(r.data));
}

// ============================================================ prototype notification format (unified model)
{
  atClock(CRON_DATE);
  const c = makeClient({ CRON_SECRET: "cron-secret-fmt", ...TG_ENV, ...QQ_ENV, ...EMAIL_ENV,
    TELEGRAM_WEBHOOK_SECRET: "tg-wh-fmt", PUBLIC_BASE_URL: "https://public.example.test" });
  await c.setup(true);
  await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, platform: "generic", url: "https://hook.example.test/fmt" } } });
  // tomorrow + note (server, prototype example shape)
  let r = await c.call("POST", "/api/items", { type: "server", name: "云服务器（香港）",
    expiry: cronDay(1), meta: { provider: "p", cycle: "年付", note: "到期后服务停止，须先备份再续费" } });
  const fmtId = r.data.item.id;
  // overdue, no note
  await c.call("POST", "/api/items", { type: "subscription", name: "OVERDUE_FMT",
    expiry: cronDay(-3), meta: { provider: "p", cycle: "月付" } });
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-fmt"), { cookie: "" });
  const tg = callsTo("api.telegram.org")[0];
  const tgText = tg ? String(tg.json.text) : "";
  check("format multi: header count + tomorrow card + note",
    tgText.includes("拾光提醒 · 2 项到期守望")
    && tgText.includes("● <b>拾光提醒 · 明天到期</b>")
    && tgText.includes("云服务器（香港）")
    && tgText.includes("服务器 · 到期 2027 年 3 月 16 日 · 还剩 1 天")
    && tgText.includes("备注：到期后服务停止，须先备份再续费"), tgText);
  check("format overdue title 已逾期 N 天, no empty note line",
    tgText.includes("● <b>拾光提醒 · 已逾期 3 天</b>") && tgText.includes("OVERDUE_FMT")
    && (tgText.match(/备注：/g) || []).length === 1, tgText);
  const rows = (tg && tg.json.reply_markup.inline_keyboard) || [];
  check("format multi telegram: one 3-button row per item",
    rows.length === 2 && rows.every((row) => row.length === 3
      && row[0].text.startsWith("查看") && row[1].text.startsWith("续期")
      && row[2].text.startsWith("确认知悉") && row[2].callback_data.startsWith("ack:")),
    JSON.stringify(rows));
  const qq = callsTo("qq.example.test")[0];
  const qqText = qq ? String(qq.json.content) : "";
  check("format QQ plain-text card + 查看/续期/确认知悉 text links",
    qqText.includes("● 拾光提醒 · 明天到期") && qqText.includes("备注：到期后服务停止")
    && qqText.includes("查看：https://public.example.test/?item=" + fmtId)
    && qqText.includes("续期：https://public.example.test/?item=" + fmtId + "&action=renew")
    && qqText.includes("确认知悉：https://public.example.test/ack?token="), qqText);
  const em = callsTo("api.resend.com")[0];
  const emHtml = em ? String(em.json.html) : "";
  check("format email HTML full list cards + 3 action links + note",
    emHtml.includes("拾光提醒 · 明天到期") && emHtml.includes("云服务器（香港）")
    && emHtml.includes("备注：到期后服务停止，须先备份再续费")
    && emHtml.includes(">查看</a>") && emHtml.includes(">续期</a>")
    && emHtml.includes(">确认知悉</a>") && emHtml.includes("已逾期 3 天"), emHtml.slice(0, 600));
  check("format email subject multi count",
    !!em && em.json.subject === "拾光提醒 · 2 项到期守望", em && em.json.subject);
  const wh = callsTo("hook.example.test").find((x) => x.json && x.json.event === "shiguang.reminder");
  check("format webhook JSON items unified model (note/status/actions)",
    !!wh && wh.json.items.length === 2
    && wh.json.items.some((i) => i.name === "云服务器（香港）" && i.status === "明天到期"
      && i.note.includes("先备份") && i.actions.ack_url.includes("/ack?token="))
    && wh.json.items.some((i) => i.name === "OVERDUE_FMT" && i.status === "已逾期 3 天" && i.note === ""),
    JSON.stringify(wh && wh.json.items));
  // test message: new format example, clearly labelled test, no fake real item
  fetchCalls = [];
  r = await c.call("POST", "/api/test-notify", {});
  const tgTest = callsTo("api.telegram.org").find((x) => x.url.includes("/sendMessage"));
  const tgTestText = tgTest ? String(tgTest.json.text) : "";
  check("format test message: labelled test + example card + note",
    tgTestText.includes("拾光 · 测试提醒") && tgTestText.includes("不是真实事项")
    && tgTestText.includes("● <b>拾光提醒 · 明天到期</b>（测试示例）")
    && tgTestText.includes("示例事项（测试）") && tgTestText.includes("备注：这是测试示例备注"),
    tgTestText);
  const testRow = (tgTest && tgTest.json.reply_markup.inline_keyboard[0]) || [];
  check("format test telegram buttons 查看/续期/确认知悉 (test ack noop)",
    testRow.length === 3 && testRow[0].text === "查看" && !!testRow[0].url
    && testRow[1].text === "续期" && testRow[1].callback_data === "test:renew"
    && testRow[2].text === "确认知悉" && testRow[2].callback_data === "test:ack",
    JSON.stringify(testRow));
  const qqTest = callsTo("qq.example.test")[0];
  check("format test QQ plain text labelled test with links",
    !!qqTest && String(qqTest.json.content).includes("测试示例")
    && String(qqTest.json.content).includes("查看：https://public.example.test/"),
    qqTest && qqTest.json.content);
  const qqBtns = (qqTest && qqTest.json.keyboard.content.rows[0].buttons) || [];
  check("format QQ keyboard official shape: 查看 style0/续期 style4/确认知悉 callback",
    qqBtns.length === 3
    && qqBtns[0].render_data.label === "查看" && qqBtns[0].render_data.style === 0
    && qqBtns[0].action.type === 0
    && qqBtns[1].render_data.label === "续期" && qqBtns[1].render_data.style === 4
    && qqBtns[2].render_data.label === "确认知悉" && qqBtns[2].action.type === 1
    && qqBtns[2].action.data === "test:ack"
    && qqBtns.every((b) => b.action.permission.type === 2),
    JSON.stringify(qqBtns));
  check("format QQ markdown card content present",
    !!qqTest && String(qqTest.json.markdown.content).includes("拾光提醒 · 明天到期"),
    qqTest && qqTest.json.markdown.content);
  check("format QQ markdown card has no duplicate text-link row (buttons carry actions)",
    !!qqTest && !String(qqTest.json.markdown.content).includes("[查看](")
    && !String(qqTest.json.markdown.content).includes("[续期](")
    && !String(qqTest.json.markdown.content).includes("[确认知悉]("),
    qqTest && qqTest.json.markdown.content);
  check("format QQ plain fallback content keeps all three text links",
    !!qqTest && String(qqTest.json.content).includes("查看：https://public.example.test/")
    && String(qqTest.json.content).includes("续期：https://public.example.test/")
    && String(qqTest.json.content).includes("确认知悉：https://public.example.test/"),
    qqTest && qqTest.json.content);
  const emTest = callsTo("api.resend.com")[0];
  check("format test email subject + example card",
    !!emTest && emTest.json.subject === "拾光 · 测试提醒（1 项示例）"
    && String(emTest.json.html).includes("示例事项（测试）"), emTest && emTest.json.subject);
    // ---- 官方接口格式核查规范补测 ----
  check("spec telegram HTML parse_mode + bold title/name",
    tgTest.json.parse_mode === "HTML" && tgTestText.includes("<b>拾光 · 测试提醒</b>")
    && tgTestText.includes("<b>示例事项（测试）</b>"), tgTestText);
  check("spec email table layout + inline styles, no div/ul layout",
    emHtml.includes("<table") && emHtml.includes('role="presentation"')
    && !emHtml.includes("<div") && !emHtml.includes("<ul"), emHtml.slice(0, 300));
  check("spec email html+text dual version both sent",
    !!em && String(em.json.html).includes("云服务器") && String(em.json.text).includes("云服务器")
    && String(em.json.text).includes("确认知悉：https://public.example.test/ack?token="),
    em && em.bodyText.slice(0, 300));
  const icsAtt = em && em.json.attachments && em.json.attachments[0];
  const icsText = icsAtt ? Buffer.from(icsAtt.content, "base64").toString("utf8") : "";
  check("spec email .ics attachment: one VEVENT per item, all-day expiry",
    !!icsAtt && icsAtt.filename.endsWith(".ics")
    && (icsText.match(/BEGIN:VEVENT/g) || []).length === 2
    && icsText.includes("DTSTART;VALUE=DATE:" + cronDay(1).replace(/-/g, ""))
    && icsText.includes("云服务器（香港）"), icsText.slice(0, 400));
  // telegram renew callback: ask -> second confirm -> only then renews (server 年付 +1y)
  const cb = (data) => c.call("POST", "/api/telegram/webhook",
    { callback_query: { id: "cb-fmt", data, message: { chat: { id: 424242 } } } },
    { "x-telegram-bot-api-secret-token": "tg-wh-fmt" }, { cookie: "" });
  fetchCalls = [];
  r = await cb("renew:" + fmtId + ":" + cronDay(1));
  const confirmMsg = callsTo("api.telegram.org").find((x) => String(x.json.text || "").includes("确认续期"));
  check("spec telegram renew callback sends second-confirm, does not renew yet",
    r.status === 200 && r.data.renew_confirm_sent === true && !!confirmMsg
    && JSON.stringify(confirmMsg.json.reply_markup).includes("renewok:" + fmtId + ":" + cronDay(1))
    && c.sqlite.prepare("SELECT expiry FROM sg_items WHERE id=?").get(fmtId).expiry === cronDay(1),
    JSON.stringify(r.data));
  r = await cb("renewno:" + fmtId);
  check("spec telegram renew cancel keeps expiry",
    r.status === 200 && r.data.cancelled === true
    && c.sqlite.prepare("SELECT expiry FROM sg_items WHERE id=?").get(fmtId).expiry === cronDay(1),
    JSON.stringify(r.data));
  fetchCalls = [];
  r = await cb("renewok:" + fmtId + ":" + cronDay(1));
  check("spec telegram renew confirm renews by cycle (年付 -> +1y from old expiry)",
    r.status === 200 && r.data.renewed === true && r.data.expiry === "2028-03-16"
    && c.sqlite.prepare("SELECT expiry FROM sg_items WHERE id=?").get(fmtId).expiry === "2028-03-16",
    JSON.stringify(r.data));
  r = await cb("renewok:" + fmtId + ":" + cronDay(1));
  check("spec telegram renew stale expiry rejected 410",
    r.status === 410, JSON.stringify(r.data));
  // contract renew callback: duration options, then renewc applies
  r = await c.call("POST", "/api/items", { type: "contract", name: "FMT_CONTRACT",
    expiry: cronDay(1), meta: { party: "对方" } });
  const contractId = r.data.item.id;
  fetchCalls = [];
  r = await cb("renew:" + contractId + ":" + cronDay(1));
  const contractMsg = callsTo("api.telegram.org").find((x) => String(x.json.text || "").includes("续期合同"));
  check("spec telegram contract renew offers 1/2/3y callbacks",
    r.status === 200 && !!contractMsg
    && JSON.stringify(contractMsg.json.reply_markup).includes("renewc:" + contractId + ":24:" + cronDay(1)),
    JSON.stringify(r.data));
  r = await cb("renewc:" + contractId + ":24:" + cronDay(1));
  check("spec telegram contract renewc 24m applies",
    r.status === 200 && r.data.renewed === true && r.data.expiry === "2029-03-16",
    JSON.stringify(r.data));
  // unknown cycle: guide to open shiguang, no fake renew
  c.sqlite.prepare("INSERT INTO sg_items(id,type,name,expiry,advance_days,done,meta,created_at,updated_at) VALUES(?,?,?,?,?,0,?,?,?)")
    .run("fmtcycle1", "subscription", "FMT_NOCYCLE", cronDay(1), null,
      JSON.stringify({ provider: "p", cycle: "一次性" }), 1, 1);
  fetchCalls = [];
  r = await cb("renew:fmtcycle1:" + cronDay(1));
  check("spec telegram renew unknown cycle guides to shiguang, no renew",
    r.status === 200 && r.data.renew_needs_cycle === true
    && c.sqlite.prepare("SELECT expiry FROM sg_items WHERE id=?").get("fmtcycle1").expiry === cronDay(1),
    JSON.stringify(r.data));
  // HTML escaping + 4096 cap: evil name/note via test-notify is fixed, use cron item
  c.sqlite.prepare("INSERT INTO sg_items(id,type,name,expiry,advance_days,done,meta,created_at,updated_at) VALUES(?,?,?,?,?,0,?,?,?)")
    .run("fmtevil1", "subscription", "<b>EVIL</b>&x", cronDay(1), null,
      JSON.stringify({ provider: "p", cycle: "月付", note: "<script>" + "长".repeat(6000) }), 1, 1);
  c.sqlite.prepare("UPDATE sg_items SET done=1 WHERE name<>?").run("<b>EVIL</b>&x");
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-fmt"), { cookie: "" });
  const tgEvil = callsTo("api.telegram.org")[0];
  const evilText = tgEvil ? String(tgEvil.json.text) : "";
  const emSingle = callsTo("api.resend.com")[0];
  check("spec email subject single item count labelled",
    !!emSingle && String(emSingle.json.subject).includes("（共 1 项）"),
    emSingle && emSingle.json.subject);
  check("spec telegram HTML escaping + text <=4096 chars",
    evilText.includes("&lt;b&gt;EVIL&lt;/b&gt;&amp;x") && !evilText.includes("<script>")
    && evilText.length <= 4096, evilText.slice(0, 200) + " len=" + evilText.length);
  clearClock();
}


// ============================================================ telegram webhook auto-register
{
  const c = makeClient();
  await c.setup();
  fetchCalls = []; fetchHandler = null;
  let r = await c.call("POST", "/api/prefs",
    { channels: { telegram: { enabled: true, bot_token: "bot-token-xyz", chat_id: "424242" }, webhook: { enabled: false } } });
  const reg = callsTo("api.telegram.org").find((x) => x.url.includes("/setWebhook"));
  check("tg webhook register on prefs save: setWebhook url/allowed_updates/secret_token",
    r.status === 200 && !!reg && reg.method === "POST"
    && reg.url.includes("/botbot-token-xyz/setWebhook")
    && reg.json.url === "https://shiguang.test/api/telegram/webhook"
    && JSON.stringify(reg.json.allowed_updates) === JSON.stringify(["callback_query"])
    && /^[0-9a-f]{48}$/.test(reg.json.secret_token || ""),
    JSON.stringify(r.data) + " " + (reg && reg.bodyText));
  check("tg webhook secret generated+saved, configured flag only, no plaintext leak",
    r.data.telegram_webhook && r.data.telegram_webhook.ok === true
    && r.data.telegram_webhook.generated === true
    && channelState(r.data, "telegram").webhook_secret_configured === true
    && !JSON.stringify(r.data).includes(reg.json.secret_token),
    JSON.stringify(r.data));
  // generated secret actually authenticates the callback endpoint (test:ack toast)
  fetchCalls = [];
  r = await c.call("POST", "/api/telegram/webhook",
    { callback_query: { id: "cb1", data: "test:ack", message: { chat: { id: 424242 } } } },
    { "x-telegram-bot-api-secret-token": reg.json.secret_token }, { cookie: "" });
  check("tg test:ack callback with generated secret -> toast answerCallbackQuery",
    r.status === 200 && r.data.test === true
    && callsTo("api.telegram.org").some((x) => x.url.includes("/answerCallbackQuery")),
    JSON.stringify(r.data));
  // autosave with no telegram change must not re-register
  fetchCalls = [];
  r = await c.call("POST", "/api/prefs",
    { channels: { telegram: { enabled: true, chat_id: "424242" }, webhook: { enabled: false } } });
  check("tg webhook no re-register on unchanged autosave",
    r.status === 200 && callsTo("setWebhook").length === 0,
    JSON.stringify(r.data));
  // existing user secret is used as-is, never overwritten
  const c2 = makeClient();
  await c2.setup();
  fetchCalls = [];
  r = await c2.call("POST", "/api/prefs",
    { channels: { telegram: { enabled: true, bot_token: "bot2", chat_id: "7", webhook_secret: "my-secret_123" }, webhook: { enabled: false } } });
  const reg2 = callsTo("setWebhook")[0];
  check("tg webhook existing secret kept (not generated/overwritten)",
    r.status === 200 && !!reg2 && reg2.json.secret_token === "my-secret_123"
    && r.data.telegram_webhook.generated === false,
    JSON.stringify(r.data) + " " + (reg2 && reg2.bodyText));
  // registration failure: prefs saved but 502 honest error
  const c3 = makeClient();
  await c3.setup();
  fetchHandler = async (url) => url.includes("/setWebhook")
    ? new Response(JSON.stringify({ ok: false, description: "Unauthorized" }),
      { status: 401, headers: { "content-type": "application/json" } }) : null;
  r = await c3.call("POST", "/api/prefs",
    { channels: { telegram: { enabled: true, bot_token: "bad-token", chat_id: "9" } } });
  check("tg webhook register failure -> 502 honest, prefs still saved",
    r.status === 502 && String(r.data.error || "").includes("按钮回调注册失败")
    && channelState(r.data, "telegram").chat_id === "9"
    && r.data.telegram_webhook.ok === false,
    JSON.stringify(r.data));
  fetchHandler = null;
  // test-notify registers before sending so the test card buttons work
  const c4 = makeClient(TG_ENV);
  await c4.setup();
  fetchCalls = [];
  r = await c4.call("POST", "/api/test-notify", { channel: "telegram" });
  const order = callsTo("api.telegram.org").map((x) =>
    x.url.includes("/setWebhook") ? "setWebhook" : x.url.includes("/sendMessage") ? "send" : "?");
  check("tg test-notify registers webhook before send, result+message say so",
    r.status === 200 && order[0] === "setWebhook" && order.includes("send")
    && resultOf(r.data, "telegram").webhook.ok === true
    && String(r.data.message).includes("按钮回调已注册"),
    JSON.stringify(r.data) + " " + order.join(","));
  // test-notify registration failure: message sent but honestly flagged
  fetchHandler = async (url) => url.includes("/setWebhook")
    ? new Response(JSON.stringify({ ok: false }), { status: 500, headers: { "content-type": "application/json" } })
    : null;
  r = await c4.call("POST", "/api/test-notify", { channel: "telegram" });
  check("tg test-notify register failure flagged, not faked",
    resultOf(r.data, "telegram").ok === true
    && resultOf(r.data, "telegram").webhook.ok === false
    && String(r.data.message).includes("按钮回调注册失败"),
    JSON.stringify(r.data));
  fetchHandler = null;
}

// ============================================================ RESET legacy SHA-256 marker upgrades in place
{
  const c = makeClient();
  await c.setup(); // session live, passphrase test-pass-拾光
  const legacy = [...new Uint8Array(await crypto.subtle.digest("SHA-256",
    new TextEncoder().encode("sg-reset:legacy-pass-123")))].map((b) => b.toString(16).padStart(2, "0")).join("");
  c.sqlite.prepare("INSERT INTO sg_settings(k,v) VALUES('reset_marker',?)").run(legacy);
  c.env.RESET_PASSPHRASE = "legacy-pass-123";
  let r = await c.call("GET", "/api/status");
  const marker = (c.sqlite.prepare("SELECT v FROM sg_settings WHERE k='reset_marker'").get() || {}).v || "";
  let parsed = null; try { parsed = JSON.parse(marker); } catch {}
  check("legacy reset marker: upgraded to PBKDF2, session NOT cleared, credential untouched",
    r.data.reset_passphrase === true && r.data.authed === true && !!parsed && !!parsed.salt,
    JSON.stringify(r.data) + " " + marker.slice(0, 40));
  c.env.RESET_PASSPHRASE = "another-pass-456";
  r = await c.call("GET", "/api/status");
  check("changed reset var still resets (sessions cleared)",
    r.data.reset_passphrase === true && r.data.authed === false, JSON.stringify(r.data));
  delete c.env.RESET_PASSPHRASE; c.cookie = "";
  r = await c.call("POST", "/api/login", { passphrase: "another-pass-456" });
  check("login with changed reset value works", r.status === 200, JSON.stringify(r.data));
}

// ============================================================ https enforced: webhook/QQ save + send
{
  const c = makeClient();
  await c.setup();
  fetchCalls = [];
  let r = await c.call("POST", "/api/prefs", { channels: { qq: {
    enabled: true, endpoint: "http://qqhttp.example.test/send", token: "t", target_id: "1" } } });
  check("qq http endpoint rejected at save 400 https",
    r.status === 400 && String(r.data.error || "").includes("https"), JSON.stringify(r.data));
  r = await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, platform: "generic", url: "http://hookhttp.example.test/in" } } });
  check("webhook http url rejected at save 400 https, nothing sent",
    r.status === 400 && String(r.data.error || "").includes("https")
    && callsTo("hookhttp.example.test").length === 0, JSON.stringify(r.data));
  r = await c.call("GET", "/api/items");
  check("http values not persisted (qq endpoint/webhook url still empty)",
    channelState(r.data, "qq").endpoint_masked === ""
    && channelState(r.data, "webhook").url_masked === "",
    JSON.stringify(r.data.prefs.channels));
  // legacy stored http (pre-fix DB / env): send-time check blocks, honest error
  c.sqlite.prepare("INSERT INTO sg_settings(k,v) VALUES('prefs',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v")
    .run(JSON.stringify({ channels: {
      telegram: { enabled: false }, email: { enabled: false },
      qq: { enabled: true, endpoint: "http://qqhttp.example.test/send", token: "t", target_id: "1" },
      webhook: { enabled: true, platform: "generic", url: "http://hookhttp.example.test/in", secret: "s" },
    } }));
  fetchCalls = [];
  r = await c.call("POST", "/api/test-notify", { channel: "qq" });
  check("legacy http qq endpoint: send blocked endpoint_not_https, no fetch",
    (resultOf(r.data, "qq") || {}).ok === false
    && (resultOf(r.data, "qq") || {}).error === "endpoint_not_https"
    && callsTo("qqhttp.example.test").length === 0, JSON.stringify(r.data.results));
  r = await c.call("POST", "/api/test-notify", { channel: "webhook" });
  check("legacy http webhook url: send blocked webhook_url_not_https, no fetch",
    (resultOf(r.data, "webhook") || {}).ok === false
    && (resultOf(r.data, "webhook") || {}).error === "webhook_url_not_https"
    && callsTo("hookhttp.example.test").length === 0, JSON.stringify(r.data.results));
  // existing https still saves + sends (stubbed)
  fetchCalls = [];
  r = await c.call("POST", "/api/prefs", { channels: {
    qq: { enabled: true, endpoint: "https://qqhttps.example.test/send", token: "t", target_id: "1" },
    webhook: { enabled: true, platform: "generic", url: "https://hookhttps.example.test/in" } } });
  check("https qq+webhook save ok (webhook connectivity sent)",
    r.status === 200 && callsTo("hookhttps.example.test").length === 1, JSON.stringify(r.data));
  r = await c.call("POST", "/api/test-notify", { channel: "qq" });
  check("https qq send ok", (resultOf(r.data, "qq") || {}).status === "sent"
    && callsTo("qqhttps.example.test").length === 1, JSON.stringify(r.data.results));
}


// ============================================================ channel field table 对拍 (save/read/mask/blank-keep, all 4 channels)
{
  const c = makeClient(); // no env: everything from settings page
  await c.setup();
  let r = await c.call("GET", "/api/items");
  check("channel table: missing lists exact order per channel",
    JSON.stringify(channelState(r.data, "telegram").missing) === JSON.stringify(["TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"])
    && JSON.stringify(channelState(r.data, "qq").missing) === JSON.stringify(["QQ_BOT_ENDPOINT", "QQ_BOT_TOKEN", "QQ_TARGET_ID"])
    && JSON.stringify(channelState(r.data, "email").missing) === JSON.stringify(["RESEND_API_KEY", "EMAIL_FROM", "EMAIL_TO"])
    && JSON.stringify(channelState(r.data, "webhook").missing) === JSON.stringify(["webhook_url"]),
    JSON.stringify(r.data.prefs.channels));
  fetchCalls = [];
  r = await c.call("POST", "/api/prefs", { channels: {
    telegram: { enabled: true, bot_token: "  tg-tok-SECRETVALUE  ", chat_id: "111", webhook_secret: "tgwh-SECRETVALUE" },
    qq: { enabled: true, endpoint: "https://qq.example.test/send/secret-path", token: "qq-tok-SECRETVALUE", target_id: "q1", webhook_secret: "qqwh-SECRETVALUE" },
    email: { enabled: true, api_key: "mail-SECRETVALUE", from: "sg@example.test", to: "o@example.test" },
    webhook: { enabled: true, platform: "generic", url: "https://hook.example.test/in/secret-path", secret: "wh-SECRETVALUE" },
  } });
  const ch = r.data.prefs.channels;
  check("channel table: prefsOut exact shape all 4 (masked/configured/plain echo)",
    r.status === 200
    && JSON.stringify(ch.telegram) === JSON.stringify({ enabled: true, configured: true, missing: [], bot_token_configured: true, chat_id: "111", webhook_secret_configured: true })
    && JSON.stringify(ch.qq) === JSON.stringify({ enabled: true, configured: true, missing: [], endpoint_masked: "https://qq.example.test/***", token_configured: true, target_id: "q1", webhook_secret_configured: true })
    && JSON.stringify(ch.email) === JSON.stringify({ enabled: true, configured: true, missing: [], api_key_configured: true, from: "sg@example.test", to: "o@example.test" })
    && JSON.stringify(ch.webhook) === JSON.stringify({ enabled: true, configured: true, missing: [], platform: "generic", url_masked: "https://hook.example.test/***", signature_configured: true })
    && !/SECRETVALUE|secret-path/.test(JSON.stringify(r.data)),
    JSON.stringify(ch));
  check("channel table: telegram token trimmed before use (setWebhook url)",
    callsTo("api.telegram.org").some((x) => x.url.includes("/bottg-tok-SECRETVALUE/setWebhook")),
    JSON.stringify(callsTo("api.telegram.org").map((x) => x.url)));
  // blank secret = keep; blank non-secret = clear; webhook "***" = keep
  r = await c.call("POST", "/api/prefs", { channels: {
    telegram: { bot_token: "", webhook_secret: "", chat_id: "" },
    qq: { token: "", webhook_secret: "", endpoint: "", target_id: "" },
    email: { api_key: "", from: "", to: "" },
    webhook: { secret: "***" },
  } });
  const ch2 = r.data.prefs.channels;
  check("channel table: blank secret keeps, blank plain clears, webhook *** keeps",
    r.status === 200
    && ch2.telegram.bot_token_configured === true && ch2.telegram.webhook_secret_configured === true
    && ch2.telegram.chat_id === "" && JSON.stringify(ch2.telegram.missing) === JSON.stringify(["TELEGRAM_CHAT_ID"])
    && ch2.qq.token_configured === true && ch2.qq.webhook_secret_configured === true
    && ch2.qq.endpoint_masked === "" && ch2.qq.target_id === ""
    && JSON.stringify(ch2.qq.missing) === JSON.stringify(["QQ_BOT_ENDPOINT", "QQ_TARGET_ID"])
    && ch2.email.api_key_configured === true && ch2.email.from === "" && ch2.email.to === ""
    && JSON.stringify(ch2.email.missing) === JSON.stringify(["EMAIL_FROM", "EMAIL_TO"])
    && ch2.webhook.signature_configured === true && ch2.webhook.configured === true,
    JSON.stringify(ch2));
  // restore plain fields only; secrets must still be the originals at send time
  await c.call("POST", "/api/prefs", { channels: {
    telegram: { chat_id: "111" },
    qq: { endpoint: "https://qq.example.test/send", target_id: "q1" },
    email: { from: "sg@example.test", to: "o@example.test" },
  } });
  fetchCalls = [];
  r = await c.call("POST", "/api/test-notify", {});
  const whCall = callsTo("hook.example.test")[0];
  check("channel table: kept secrets really used on send (all 4)",
    r.data.ok === true
    && callsTo("api.telegram.org").some((x) => x.url.includes("/bottg-tok-SECRETVALUE/sendMessage"))
    && (callsTo("qq.example.test")[0] || {}).headers.authorization === "Bearer qq-tok-SECRETVALUE"
    && (callsTo("api.resend.com")[0] || {}).headers.authorization === "Bearer mail-SECRETVALUE"
    && /^sha256=[0-9a-f]{64}$/.test((whCall && whCall.headers["x-shiguang-signature"]) || ""),
    JSON.stringify(r.data.results));
  // validation errors per field kind (exact messages)
  const badCases = [
    [{ channels: { qq: { endpoint: "http://qq.example.test/x" } } }, "QQ 发送端点地址不合法（需 https:// 开头）"],
    [{ channels: { email: { to: "not-an-email" } } }, "邮件地址格式不对：to"],
    [{ channels: { email: { from: "nope" } } }, "邮件地址格式不对：from"],
    [{ channels: { webhook: { url: "http://hook.example.test/x" } } }, "Webhook 地址不合法（需 https:// 开头）"],
    [{ channels: { webhook: { platform: "dingtalk" } } }, "Webhook 平台只能是 feishu / wecom / generic"],
    [{ channels: { telegram: { bogus: "x" } } }, "字段不在字典内：telegram.bogus"],
    [{ channels: { webhook: { bogus: "x" } } }, "字段不在字典内：webhook.bogus"],
    [{ channels: { telegram: { chat_id: 123 } } }, "渠道配置格式不对：telegram.chat_id"],
    [{ channels: { webhook: { url: 123 } } }, "Webhook 地址格式不对"],
    [{ channels: { webhook: { secret: 123 } } }, "Webhook 密钥格式不对"],
    [{ channels: { email: { from: "a@b" + "x".repeat(1000) } } }, "渠道配置太长：email.from"],
  ];
  for (const [body, msg] of badCases) {
    const br = await c.call("POST", "/api/prefs", body);
    check("channel table: validation exact: " + msg, br.status === 400 && br.data.error === msg,
      JSON.stringify(br.data));
  }
  // webhook secret is NOT trimmed (legacy behaviour pinned): signature uses spaced value
  fetchCalls = [];
  r = await c.call("POST", "/api/prefs", { channels: { webhook: { secret: "  spaced-secret  " } } });
  const spaced = callsTo("hook.example.test")[0];
  let sigOk = false;
  if (spaced) {
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("  spaced-secret  "),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = await crypto.subtle.sign("HMAC", key,
      new TextEncoder().encode(spaced.headers["x-shiguang-timestamp"] + "." + spaced.bodyText));
    sigOk = spaced.headers["x-shiguang-signature"] === "sha256=" +
      [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  check("channel table: webhook secret saved untrimmed (HMAC over spaced value)",
    r.status === 200 && sigOk, JSON.stringify(spaced && spaced.headers));
}
{ // env fallback vs page priority, per field
  const c = makeClient({ ...TG_ENV });
  await c.setup();
  await c.call("POST", "/api/prefs", { channels: { webhook: { enabled: false }, telegram: { chat_id: "page-chat" } } });
  let r = await c.call("GET", "/api/items");
  check("channel table: page chat_id wins, env token fallback configured",
    channelState(r.data, "telegram").chat_id === "page-chat"
    && channelState(r.data, "telegram").bot_token_configured === true
    && channelState(r.data, "telegram").configured === true,
    JSON.stringify(channelState(r.data, "telegram")));
  await c.call("POST", "/api/prefs", { channels: { telegram: { chat_id: "" } } });
  r = await c.call("GET", "/api/items");
  check("channel table: clearing page chat_id falls back to env chat_id",
    channelState(r.data, "telegram").chat_id === "424242",
    JSON.stringify(channelState(r.data, "telegram")));
}

// ============================================================ notification render snapshot 对拍 (exact strings, unified model)
{
  atClock(CRON_DATE);
  const c = makeClient({ CRON_SECRET: "cron-secret-snap", ...TG_ENV, ...QQ_ENV, ...EMAIL_ENV,
    PUBLIC_BASE_URL: "https://public.example.test" });
  await c.setup(true);
  await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, platform: "generic", url: "https://hook.example.test/snap" } } });
  let r = await c.call("POST", "/api/items", { type: "server", name: "云服务器（香港）",
    expiry: cronDay(1), meta: { provider: "p", cycle: "年付", note: "到期后服务停止，须先备份再续费" } });
  const id1 = r.data.item.id;
  r = await c.call("POST", "/api/items", { type: "subscription", name: "OVERDUE_FMT",
    expiry: cronDay(-3), meta: { provider: "p", cycle: "月付" } });
  const id2 = r.data.item.id;
  fetchCalls = [];
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-snap"), { cookie: "" });
  const norm = (s) => String(s).split(id1).join("<ID1>").split(id2).join("<ID2>")
    .replace(/token=[A-Za-z0-9._-]+/g, "token=<TOKEN>");
  const tg = callsTo("api.telegram.org").find((x) => x.url.includes("/sendMessage"));
  check("render snapshot: telegram HTML exact",
    !!tg && tg.json.parse_mode === "HTML" && norm(tg.json.text) ===
    "<b>拾光提醒 · 2 项到期守望</b>\n" +
    "● <b>拾光提醒 · 已逾期 3 天</b>\n<b>OVERDUE_FMT</b>\n订阅 · 到期 2027 年 3 月 12 日 · 已逾期 3 天\n\n" +
    "● <b>拾光提醒 · 明天到期</b>\n<b>云服务器（香港）</b>\n服务器 · 到期 2027 年 3 月 16 日 · 还剩 1 天\n备注：到期后服务停止，须先备份再续费" +
    "\n\n确认知悉后当前节点不再重复提醒，下一个节点照常守望。",
    tg && norm(tg.json.text));
  check("render snapshot: telegram keyboard exact (view url / renew+ack callback)",
    !!tg && JSON.stringify(tg.json.reply_markup.inline_keyboard) === JSON.stringify([
      [{ text: "查看 · OVERDUE_FMT", url: "https://public.example.test/?item=" + id2 },
       { text: "续期 · OVERDUE_FMT", callback_data: "renew:" + id2 + ":2027-03-12" },
       { text: "确认知悉 · OVERDUE_FMT", callback_data: "ack:" + id2 + ":overdue:2027-03-12" }],
      [{ text: "查看 · 云服务器（香港）", url: "https://public.example.test/?item=" + id1 },
       { text: "续期 · 云服务器（香港）", callback_data: "renew:" + id1 + ":2027-03-16" },
       { text: "确认知悉 · 云服务器（香港）", callback_data: "ack:" + id1 + ":1:2027-03-16" }],
    ]), JSON.stringify(tg && tg.json.reply_markup));
  const qq = callsTo("qq.example.test")[0];
  check("render snapshot: QQ markdown exact (buttons carry actions, no text links in card)",
    !!qq && norm(qq.json.markdown.content) ===
    "**拾光提醒 · 2 项到期守望**\n\n" +
    "● **拾光提醒 · 已逾期 3 天**\n**OVERDUE\\_FMT**\n订阅 · 到期 2027 年 3 月 12 日 · 已逾期 3 天\n\n" +
    "● **拾光提醒 · 明天到期**\n**云服务器（香港）**\n服务器 · 到期 2027 年 3 月 16 日 · 还剩 1 天\n备注：到期后服务停止，须先备份再续费",
    qq && norm(qq.json.markdown.content));
  check("render snapshot: QQ plain content exact (text links kept for degradation)",
    !!qq && norm(qq.json.content).startsWith(
    "拾光提醒 · 2 项到期守望\n\n" +
    "● 拾光提醒 · 已逾期 3 天\nOVERDUE_FMT\n订阅 · 到期 2027 年 3 月 12 日 · 已逾期 3 天\n" +
    "查看：https://public.example.test/?item=<ID2>\n续期：https://public.example.test/?item=<ID2>&action=renew\n确认知悉：https://public.example.test/ack?token=<TOKEN>\n\n" +
    "● 拾光提醒 · 明天到期\n云服务器（香港）\n服务器 · 到期 2027 年 3 月 16 日 · 还剩 1 天\n备注：到期后服务停止，须先备份再续费\n" +
    "查看：https://public.example.test/?item=<ID1>"),
    qq && norm(qq.json.content));
  check("render snapshot: QQ keyboard exact (styles 0/4/1, ack callback)",
    !!qq && JSON.stringify(qq.json.keyboard.content.rows.map((row) =>
      row.buttons.map((b) => [b.id.replace(id1, "<ID1>").replace(id2, "<ID2>"), b.render_data.label, b.render_data.style, b.action.type,
        String(b.action.data).replace(id1, "<ID1>").replace(id2, "<ID2>")]))) === JSON.stringify([
      [["view_<ID2>", "查看", 0, 0, "https://public.example.test/?item=<ID2>"],
       ["renew_<ID2>", "续期", 4, 0, "https://public.example.test/?item=<ID2>&action=renew"],
       ["ack_<ID2>", "确认知悉", 1, 1, "ack:<ID2>:overdue:2027-03-12"]],
      [["view_<ID1>", "查看", 0, 0, "https://public.example.test/?item=<ID1>"],
       ["renew_<ID1>", "续期", 4, 0, "https://public.example.test/?item=<ID1>&action=renew"],
       ["ack_<ID1>", "确认知悉", 1, 1, "ack:<ID1>:1:2027-03-16"]],
    ]), JSON.stringify(qq && qq.json.keyboard));
  const em = callsTo("api.resend.com")[0];
  check("render snapshot: email subject + text exact head, html table card + buttons",
    !!em && em.json.subject === "拾光提醒 · 2 项到期守望"
    && norm(em.json.text).startsWith("拾光提醒 · 2 项到期守望\n\n● 拾光提醒 · 已逾期 3 天\nOVERDUE_FMT\n")
    && String(em.json.html).startsWith("<table role=\"presentation\"")
    && String(em.json.html).includes("<h2 style=\"margin:0 0 4px;font-size:20px\">拾光提醒 · 2 项到期守望</h2>")
    && String(em.json.html).includes("备注：到期后服务停止，须先备份再续费")
    && (String(em.json.html).match(/>查看<\/a>/g) || []).length === 2
    && (String(em.json.html).match(/>续期<\/a>/g) || []).length === 2
    && (String(em.json.html).match(/>确认知悉<\/a>/g) || []).length === 2,
    em && em.json.subject);
  const ics = em && em.json.attachments && em.json.attachments[0]
    ? Buffer.from(em.json.attachments[0].content, "base64").toString("utf8") : "";
  check("render snapshot: ics attachment exact (stamp normalised)",
    em.json.attachments[0].filename === "shiguang-reminders.ics"
    && ics.replace(/DTSTAMP:[^\r]+/g, "DTSTAMP:<TS>").split(id1).join("<ID1>").split(id2).join("<ID2>") ===
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//shiguang//reminder//CN\r\nCALSCALE:GREGORIAN\r\n" +
    "BEGIN:VEVENT\r\nUID:<ID2>-20270312@shiguang\r\nDTSTAMP:<TS>\r\nDTSTART;VALUE=DATE:20270312\r\nDTEND;VALUE=DATE:20270313\r\n" +
    "SUMMARY:拾光提醒 · OVERDUE_FMT（订阅到期）\r\nDESCRIPTION:订阅 · 到期 2027 年 3 月 12 日 · 已逾期 3 天\r\nEND:VEVENT\r\n" +
    "BEGIN:VEVENT\r\nUID:<ID1>-20270316@shiguang\r\nDTSTAMP:<TS>\r\nDTSTART;VALUE=DATE:20270316\r\nDTEND;VALUE=DATE:20270317\r\n" +
    "SUMMARY:拾光提醒 · 云服务器（香港）（服务器到期）\r\nDESCRIPTION:服务器 · 到期 2027 年 3 月 16 日 · 还剩 1 天\\n备注：到期后服务停止，须先备份再续费\r\nEND:VEVENT\r\n" +
    "END:VCALENDAR\r\n",
    ics);
  const wh = callsTo("hook.example.test").find((x) => x.json && x.json.event === "shiguang.reminder");
  check("render snapshot: webhook generic JSON model exact keys/values",
    !!wh && wh.json.title === "拾光提醒 · 2 项到期守望" && wh.json.overflow === 0
    && JSON.stringify(Object.keys(wh.json.items[0])) === JSON.stringify(
      ["id", "name", "type", "type_label", "expiry", "expiry_text", "node", "days_left", "status", "title", "remain_text", "note", "test", "actions"])
    && wh.json.items[1].name === "云服务器（香港）" && wh.json.items[1].status === "明天到期"
    && wh.json.items[1].note === "到期后服务停止，须先备份再续费"
    && wh.json.items[1].actions.view_url === "https://public.example.test/?item=" + id1
    && wh.json.items[0].note === "",
    JSON.stringify(wh && wh.json.items));
  // feishu / wecom exact payloads via test entry (deterministic at cron clock)
  await c.call("POST", "/api/prefs", { channels: { webhook: { platform: "feishu" } } });
  fetchCalls = [];
  await c.call("POST", "/api/test-notify", { channel: "webhook" });
  const fs = callsTo("hook.example.test")[0];
  check("render snapshot: feishu card exact (test entry, no action buttons)",
    !!fs && fs.json.msg_type === "interactive"
    && fs.json.card.header.title.content === "拾光 · 测试提醒" && fs.json.card.header.template === "blue"
    && fs.json.card.elements.length === 1
    && fs.json.card.elements[0].text.content ===
      "**拾光 · 测试提醒**\n这是一条测试提醒，通道连通正常。下面是新消息格式示例，不是真实事项：\n\n" +
      "● **拾光提醒 · 明天到期**（测试示例）\n**示例事项（测试）**\n订阅 · 到期 2027 年 3 月 16 日 · 还剩 1 天\n" +
      "备注：这是测试示例备注，真实提醒会带上事项的备注。\n" +
      "[查看](https://public.example.test/)　[续期](https://public.example.test/)　[确认知悉](https://public.example.test/)",
    fs && fs.bodyText);
  await c.call("POST", "/api/prefs", { channels: { webhook: { platform: "wecom" } } });
  fetchCalls = [];
  await c.call("POST", "/api/test-notify", { channel: "webhook" });
  const wc = callsTo("hook.example.test")[0];
  check("render snapshot: wecom template_card exact (test entry)",
    !!wc && JSON.stringify(wc.json) === JSON.stringify({ msgtype: "template_card", template_card: {
      card_type: "text_notice",
      main_title: { title: "拾光 · 测试提醒", desc: "拾起时光，折射每一个到期日。" },
      sub_title_text: "这是一条测试提醒，通道连通正常。",
      horizontal_content_list: [], jump_list: [],
      card_action: { type: 1, url: "https://public.example.test/" },
    } }), wc && wc.bodyText);
  clearClock();
}
{ // escaping across renderers + overflow line
  atClock(CRON_DATE);
  const c = makeClient({ CRON_SECRET: "cron-secret-esc", ...TG_ENV, ...QQ_ENV, ...EMAIL_ENV,
    PUBLIC_BASE_URL: "https://public.example.test" });
  await c.setup(true);
  await c.call("POST", "/api/prefs", { channels: { webhook: { enabled: false } } });
  await c.call("POST", "/api/items", { type: "subscription", name: "A<B>&\"C\" *star*",
    expiry: cronDay(0), meta: { provider: "p", cycle: "月付", note: "<script>alert(1)</script> _note_" } });
  fetchCalls = [];
  await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-esc"), { cookie: "" });
  const tg = callsTo("api.telegram.org").find((x) => x.url.includes("/sendMessage"));
  const qq = callsTo("qq.example.test")[0];
  const em = callsTo("api.resend.com")[0];
  check("render escaping: telegram HTML escapes name/note, no raw script tag",
    !!tg && tg.json.text.includes("<b>A&lt;B&gt;&amp;&quot;C&quot; *star*</b>")
    && tg.json.text.includes("备注：&lt;script&gt;alert(1)&lt;/script&gt; _note_")
    && !tg.json.text.includes("<script>"), tg && tg.json.text);
  check("render escaping: QQ markdown escapes, plain keeps raw",
    !!qq && qq.json.markdown.content.includes("**A<B\\>&\"C\" \\*star\\***")
    && qq.json.markdown.content.includes("备注：<script\\>alert\\(1\\)</script\\> \\_note\\_")
    && qq.json.content.includes("A<B>&\"C\" *star*"), qq && qq.json.markdown.content);
  check("render escaping: email HTML escapes, subject single-item count",
    !!em && em.json.subject === "拾光提醒 · 今天到期（共 1 项）"
    && String(em.json.html).includes("A&lt;B&gt;&amp;&quot;C&quot; *star*")
    && !String(em.json.html).includes("<script>alert"), em && em.json.subject);
  clearClock();
}


// ============================================================ home ETag revalidation (304 / strong refresh / no user data)
{
  const c = makeClient();
  let r = await c.call("GET", "/");
  const etag = r.headers.get("etag") || "";
  check("etag: home 200 with strong etag + private/no-cache/must-revalidate + CSP",
    r.status === 200 && /^"sg-\d+-[0-9a-f]{16}"$/.test(etag)
    && r.headers.get("cache-control") === "private, no-cache, must-revalidate"
    && String(r.headers.get("content-security-policy") || "").includes("default-src 'none'")
    && String(r.data).includes("<html"), etag + " " + r.headers.get("cache-control"));
  r = await c.call("GET", "/", null, { "if-none-match": etag });
  check("etag: If-None-Match hit -> 304 empty body, same etag, no set-cookie",
    r.status === 304 && r.data === "" && r.headers.get("etag") === etag && !r.setCookie,
    r.status + " " + JSON.stringify(r.data).slice(0, 80));
  r = await c.call("GET", "/", null, { "if-none-match": "W/" + etag });
  check("etag: weak validator also matches -> 304", r.status === 304, String(r.status));
  r = await c.call("GET", "/index.html", null, { "if-none-match": etag });
  check("etag: /index.html shares validator -> 304", r.status === 304, String(r.status));
  r = await c.call("GET", "/", null, { "if-none-match": '"sg-1-0000000000000000"' });
  check("etag: stale validator (new deploy) -> 200 full body, current etag",
    r.status === 200 && r.headers.get("etag") === etag && String(r.data).length > 10000,
    String(r.status));
  r = await c.call("GET", "/", null, { "if-none-match": etag, "cache-control": "no-cache" });
  check("etag: strong refresh (Cache-Control: no-cache) bypasses 304 -> 200",
    r.status === 200 && String(r.data).length > 10000, String(r.status));
  await c.setup(true);
  r = await c.call("GET", "/", null, { "if-none-match": etag });
  check("etag: logged-in shell still 304 (no user data in shell, no cookie issued)",
    r.status === 304 && !r.setCookie, String(r.status) + " " + r.setCookie);
  r = await c.call("GET", "/");
  const lm = r.headers.get("last-modified") || "";
  check("last-modified: home carries build-date validator (custom domain strips ETag)",
    !isNaN(Date.parse(lm)), lm);
  r = await c.call("GET", "/", null, { "if-modified-since": lm });
  check("last-modified: If-Modified-Since hit -> 304 empty body",
    r.status === 304 && r.data === "", String(r.status));
  r = await c.call("GET", "/", null, { "if-modified-since": "Wed, 01 Jan 2020 00:00:00 GMT" });
  check("last-modified: stale If-Modified-Since -> 200 full body",
    r.status === 200 && String(r.data).length > 10000, String(r.status));
  check("perf: wave preload media-matched + card content-visibility + displacement cache",
    String(r.data).includes('rel="preload" as="image" href="/assets/wave-desktop.webp?v=64c3e046" media="(min-width:641px)"')
    && String(r.data).includes('rel="preload" as="image" href="/assets/wave-mobile.webp?v=b332f8a2" media="(max-width:640px)"')
    && String(r.data).includes("content-visibility:auto")
    && String(r.data).includes("dispMapCache"), "");
  r = await c.call("GET", "/api/status");
  check("etag: API stays no-store (login state never cached)",
    r.headers.get("cache-control") === "no-store" && !r.headers.get("etag"),
    String(r.headers.get("cache-control")));
}

// ============================================================ scan query counts (statements / round-trips, warm isolate)
{
  atClock(CRON_DATE);
  const c = makeClient({ CRON_SECRET: "cron-secret-count", ...TG_ENV, ...QQ_ENV, ...EMAIL_ENV,
    PUBLIC_BASE_URL: "https://public.example.test" });
  await c.setup(true);
  await c.call("POST", "/api/prefs", { channels: { webhook: {
    enabled: true, platform: "generic", url: "https://hook.example.test/count" } } });
  await c.call("GET", "/api/items"); // warm init/reset-marker caches
  c.dbStats.reset();
  let r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-count"), { cookie: "" });
  check("query count: empty scan <=7 statements / <=3 round-trips (was 10/10)",
    r.data.scanned === 0 && r.data.sent === 0
    && c.dbStats.statements <= 7 && c.dbStats.roundTrips <= 3,
    JSON.stringify(c.dbStats));
  for (let i = 0; i < 10; i++)
    await c.call("POST", "/api/items", { type: "subscription", name: "COUNT_" + i,
      expiry: CRON_DATE, meta: { provider: "p", cycle: "月付", note: "备注" + i } });
  await c.call("GET", "/api/items");
  c.dbStats.reset();
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-count"), { cookie: "" });
  check("query count: busy scan 10 items x 4 channels sent=40, <=70 statements / <=12 round-trips (was 268/268)",
    r.data.sent === 40 && r.data.created === 40 && r.data.candidates === 40
    && c.dbStats.statements <= 70 && c.dbStats.roundTrips <= 12,
    JSON.stringify(c.dbStats) + " " + JSON.stringify({ sent: r.data.sent, created: r.data.created }));
  c.dbStats.reset();
  r = await c.call("POST", "/api/cron/run", {}, bearer("cron-secret-count"), { cookie: "" });
  check("query count: idempotent rerun sent=0, <=12 statements / <=6 round-trips (was 100/100)",
    r.data.sent === 0 && c.dbStats.statements <= 12 && c.dbStats.roundTrips <= 6,
    JSON.stringify(c.dbStats));
  c.dbStats.reset();
  r = await c.call("GET", "/api/items");
  check("query count: GET /api/items 10 items <=9 statements (was 18, reminder states batched)",
    r.data.items.length === 10 && c.dbStats.statements <= 9
    && r.data.items.every((it) => it.reminder && it.reminder.deliveries.length === 4),
    JSON.stringify(c.dbStats));
  clearClock();
}

globalThis.fetch = realFetch;
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
