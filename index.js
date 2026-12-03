// Kai Hub — หลังบ้านสำหรับ Vercel (serverless) เก็บข้อมูลที่ Upstash Redis
const crypto = require("crypto");
const C = require("./_config.js");
const MAIN = require("./_main.js");

const HKEY = "kaihub:keys";

const redis = async (cmd) => {
  const r = await fetch(C.UPSTASH_URL, {
    method: "POST",
    headers: { Authorization: "Bearer " + C.UPSTASH_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(cmd),
  });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
};
const getKey = async (key) => { const v = await redis(["HGET", HKEY, key]); return v ? JSON.parse(v) : null; };
const putKey = (key, rec) => redis(["HSET", HKEY, key, JSON.stringify(rec)]);

const makeKey = () => Array.from({ length: 4 }, () =>
  Array.from({ length: 4 }, () => String.fromCharCode(97 + crypto.randomInt(26))).join("")).join("-");
const clampDev = (v, def) => { const n = parseInt(v); return Number.isNaN(n) ? def : Math.min(Math.max(n, 0), 1000); };
const hash = (s) => crypto.createHash("sha256").update(String(s)).digest();
const safeEq = (a, b) => crypto.timingSafeEqual(hash(a), hash(b));

// เซสชันแบบไม่เก็บสถานะ (ลงลายเซ็นในคุกกี้)
const sign = (s) => crypto.createHmac("sha256", C.SESSION_SECRET + C.ADMIN_PASS + C.ADMIN_PIN).update(s).digest("hex");
const SESSION_MS = 30 * 86400e3;   // จำการเข้าสู่ระบบ 30 วัน (ต่ออายุให้เองทุกครั้งที่ใช้งาน)
const sessionCookie = (now, secure) => {
  const exp = String(now + SESSION_MS);
  return `sid=${exp}.${sign(exp)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}${secure}`;
};
const cookies = (req) => Object.fromEntries((req.headers.cookie || "").split(";").map(c => c.trim().split("=")).filter(c => c[0]));
const validSession = (req) => {
  const [exp, sig] = (cookies(req).sid || "").split(".");
  return !!(exp && sig && Number(exp) > Date.now() && safeEq(sig, sign(exp)));
};

const send = (res, code, body, headers = {}, type = "application/json") => {
  res.writeHead(code, { "Content-Type": type + "; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(type === "application/json" ? JSON.stringify(body) : body);
};
const readBody = async (req) => {
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) return req.body;
  let d = typeof req.body === "string" ? req.body : "";
  if (!d) { for await (const c of req) d += c; }
  try { return JSON.parse(d || "{}"); } catch { return {}; }
};

// ตรวจคีย์: เช็กอายุ → เช็ก/ผูกเครื่อง → เริ่มนับอายุตอนใช้ครั้งแรก
async function checkKey(keyRaw, hwidRaw, now) {
  const key = String(keyRaw || "").trim().toLowerCase().slice(0, 64);
  const hwid = String(hwidRaw || "").slice(0, 200);
  const k = key ? await getKey(key) : null;
  if (!k || !hwid) return { valid: false, reason: "invalid" };
  if (k.expires && k.expires < now) return { valid: false, reason: "expired" };
  let changed = false;
  if (k.maxDevices > 0 && !k.hwids.includes(hwid)) {
    if (k.hwids.length >= k.maxDevices) return { valid: false, reason: "device_limit" };
    k.hwids.push(hwid); changed = true;
  }
  if (k.durationDays > 0 && !k.expires) {
    k.activatedAt = now; k.expires = now + k.durationDays * 86400e3; k.lastUsed = now; changed = true;
  } else if (!k.lastUsed || now - k.lastUsed > 60e3) { k.lastUsed = now; changed = true; }
  if (changed) await putKey(key, k);
  return { valid: true, expires: k.expires };
}

// ดึงสคริปต์จาก GitHub (แคช 30 วินาที) → แก้ไฟล์บน GitHub แล้วลูกค้าได้เวอร์ชันใหม่เองโดยไม่ต้อง deploy เว็บใหม่
let scriptCache = { text: null, at: 0 };
async function getScript() {
  const now = Date.now();
  if (scriptCache.text !== null && now - scriptCache.at < 30000) return scriptCache.text;
  try {
    const u = C.SCRIPT_URL + (C.SCRIPT_URL.includes("?") ? "&" : "?") + "_=" + now;   // กันแคชของ GitHub
    const headers = C.GITHUB_TOKEN ? { Authorization: "token " + C.GITHUB_TOKEN } : {};
    const r = await fetch(u, { headers, signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw new Error("HTTP " + r.status);
    scriptCache = { text: await r.text(), at: now };
  } catch (e) { if (scriptCache.text === null) throw e; }   // ดึงไม่ได้ → ใช้เวอร์ชันล่าสุดที่เคยได้
  return scriptCache.text;
}

module.exports = async (req, res) => {
  try {
    const url = new URL(req.url, "http://x");
    let route = url.searchParams.get("p");
    if (route === null) route = url.pathname.replace(/^\/api\/?/, "");
    route = route.replace(/^\/+|\/+$/g, "");
    const now = Date.now();
    const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "local";
    const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";

    if (req.method === "GET" && route === "health") {   // ตรวจว่าบันทึกลงฐานข้อมูลได้จริง
      if (!C.UPSTASH_URL || !C.UPSTASH_TOKEN) return send(res, 200, { redis: "bad", reason: "ยังไม่ได้ใส่ UPSTASH_URL / UPSTASH_TOKEN ใน api/_config.js" });
      try {
        const t = String(now);
        await redis(["SET", "kaihub:ping", t]);
        const back = await redis(["GET", "kaihub:ping"]);
        return send(res, 200, back === t ? { redis: "ok" } : { redis: "bad", reason: "เขียนแล้วอ่านกลับไม่ตรง" });
      } catch (e) { return send(res, 200, { redis: "bad", reason: e.message }); }
    }

    if (!C.UPSTASH_URL || !C.UPSTASH_TOKEN) return send(res, 500, { error: "ยังไม่ได้ใส่ UPSTASH_URL / UPSTASH_TOKEN ใน api/_config.js" });

    // ---------- สาธารณะ ----------
    if (req.method === "GET" && route === "script") {
      const r = await checkKey(url.searchParams.get("key"), url.searchParams.get("hwid"), now);
      if (!r.valid) return send(res, 200, `warn("[Kai Hub] key rejected: ${r.reason}")`, {}, "text/plain");
      if (C.SCRIPT_URL) {   // เซิร์ฟเวอร์ไปดึงสคริปต์จริง (จาก GitHub) มาส่งให้เอง ลูกค้าไม่เคยเห็นลิงก์
        try { return send(res, 200, await getScript(), {}, "text/plain"); }
        catch (e) { return send(res, 200, `warn("[Kai Hub] script unavailable")`, {}, "text/plain"); }
      }
      return send(res, 200, MAIN, {}, "text/plain");
    }
    if (req.method === "GET" && route === "check") {
      return send(res, 200, await checkKey(url.searchParams.get("key"), url.searchParams.get("hwid"), now));
    }

    // ---------- ล็อกอิน ----------
    if (req.method === "POST" && route === "login") {
      const fk = "kaihub:fail:" + ip;
      if (Number(await redis(["GET", fk]) || 0) >= 5) return send(res, 429, { error: "ลองผิดบ่อยเกินไป รอสักครู่" });
      const b = await readBody(req);
      const ok = safeEq(b.user || "", C.ADMIN_USER) & safeEq(b.pass || "", C.ADMIN_PASS) & safeEq(b.pin || "", C.ADMIN_PIN);
      if (!ok) {
        if ((await redis(["INCR", fk])) === 1) await redis(["EXPIRE", fk, 600]);
        return send(res, 401, { error: "ชื่อผู้ใช้ รหัสผ่าน หรือ PIN ไม่ถูกต้อง" });
      }
      await redis(["DEL", fk]);
      return send(res, 200, { ok: true }, { "Set-Cookie": sessionCookie(now, secure) });
    }
    if (req.method === "POST" && route === "logout") {
      return send(res, 200, { ok: true }, { "Set-Cookie": `sid=; Path=/; Max-Age=0${secure}` });
    }

    // ---------- แอดมิน ----------
    if (!validSession(req)) return send(res, 401, { error: "unauthorized" });
    res.setHeader("Set-Cookie", sessionCookie(now, secure));   // ต่ออายุการเข้าสู่ระบบทุกครั้งที่ใช้งาน

    if (req.method === "GET" && route === "keys") {
      const flat = (await redis(["HGETALL", HKEY])) || [];
      const list = [];
      for (let i = 0; i < flat.length; i += 2) list.push({ key: flat[i], ...JSON.parse(flat[i + 1]) });
      list.sort((a, b) => b.created - a.created);
      return send(res, 200, { keys: list, now });
    }
    if (req.method === "POST" && route === "keys/create") {
      const b = await readBody(req);
      const count = Math.min(Math.max(parseInt(b.count) || 1, 1), 100);
      const days = Math.max(parseInt(b.days) || 0, 0);
      const devices = clampDev(b.devices, 1);
      const out = [], args = ["HSET", HKEY];
      for (let i = 0; i < count; i++) {
        const key = makeKey();
        out.push(key);
        args.push(key, JSON.stringify({ created: now, durationDays: days, expires: null, activatedAt: null, maxDevices: devices, hwids: [], lastUsed: null }));
      }
      await redis(args);
      const back = await redis(["HMGET", HKEY, ...out]);   // อ่านกลับมายืนยันว่าบันทึกจริง
      if (!Array.isArray(back) || back.some(v => !v)) return send(res, 500, { error: "บันทึกคีย์ลงฐานข้อมูลไม่สำเร็จ ลองใหม่อีกครั้ง" });
      return send(res, 200, { keys: out });
    }
    if (req.method === "POST" && route === "keys/delete") {
      const b = await readBody(req);
      await redis(["HDEL", HKEY, String(b.key)]);
      return send(res, 200, { ok: true });
    }
    if (req.method === "POST" && (route === "keys/resethwid" || route === "keys/devices")) {
      const b = await readBody(req);
      const k = await getKey(String(b.key));
      if (k) {
        if (route === "keys/resethwid") k.hwids = []; else k.maxDevices = clampDev(b.devices, 1);
        await putKey(String(b.key), k);
      }
      return send(res, 200, { ok: true });
    }

    if (req.method === "POST" && route === "keys/import") {   // กู้คืนจากไฟล์สำรอง
      const b = await readBody(req);
      const items = Array.isArray(b.keys) ? b.keys.slice(0, 5000) : [];
      const num = (v) => (v === null || v === undefined || v === "" || !Number.isFinite(Number(v)) ? null : Number(v));
      const pairs = [];
      for (const r of items) {
        const key = String((r && r.key) || "").trim().toLowerCase();
        if (!/^[a-z0-9-]{4,64}$/.test(key)) continue;
        pairs.push(key, JSON.stringify({
          created: num(r.created) || now, durationDays: Math.max(parseInt(r.durationDays) || 0, 0),
          expires: num(r.expires), activatedAt: num(r.activatedAt), maxDevices: clampDev(r.maxDevices, 1),
          hwids: Array.isArray(r.hwids) ? r.hwids.map(x => String(x).slice(0, 200)).slice(0, 1000) : [], lastUsed: num(r.lastUsed),
        }));
      }
      for (let i = 0; i < pairs.length; i += 200) await redis(["HSET", HKEY, ...pairs.slice(i, i + 200)]);
      return send(res, 200, { imported: pairs.length / 2 });
    }

    send(res, 404, { error: "not found" });
  } catch (e) {
    send(res, 500, { error: "server error: " + e.message });
  }
};
