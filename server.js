// Kai Hub — ระบบคีย์ (ไม่ต้อง npm install) | รัน: node server.js
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

// ====== ตั้งค่า (แก้ตรงนี้ได้เลย ไม่ต้องใช้ Environment Variables) ======
const CONFIG = {
  ADMIN_USER: "teekub",
  ADMIN_PASS: "artartart",
  ADMIN_PIN: "282895",
  // ฐานข้อมูลฟรีจาก Upstash (ใส่เมื่อขึ้นโฮสต์ฟรีอย่าง Render)
  // ถ้าเว้นว่างไว้ ระบบจะเก็บเป็นไฟล์ keys.json
  UPSTASH_URL: "",
  UPSTASH_TOKEN: "",
};
// =====================================================================
const ADMIN_USER = CONFIG.ADMIN_USER;
const ADMIN_PASS = CONFIG.ADMIN_PASS;
const ADMIN_PIN = CONFIG.ADMIN_PIN;

const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, "keys.json");   // ชี้ไปที่ดิสก์ถาวรได้
const PAGE = path.join(__dirname, "index.html");
const LOADER = path.join(__dirname, "loader.lua");
const MAIN = path.join(__dirname, "main.lua");   // สคริปต์หลักของคุณ (ไม่เปิดสาธารณะ ส่งให้เฉพาะคีย์ที่ผ่าน)

const REDIS_URL = CONFIG.UPSTASH_URL;
const REDIS_TOKEN = CONFIG.UPSTASH_TOKEN;
const REDIS_KEY = "kaihub:db";
const redis = (cmd) => fetch(REDIS_URL, {
  method: "POST",
  headers: { Authorization: "Bearer " + REDIS_TOKEN, "Content-Type": "application/json" },
  body: JSON.stringify(cmd),
}).then(r => r.json());

let db = { keys: {} };
let timer = null, dirty = false;
async function flush() {
  timer = null;
  if (!dirty) return;
  dirty = false;
  try {
    if (REDIS_URL) {
      const r = await redis(["SET", REDIS_KEY, JSON.stringify(db)]);
      if (r.error) throw new Error(r.error);
    } else fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
  } catch (e) {
    console.error("บันทึกไม่สำเร็จ จะลองใหม่:", e.message);
    dirty = true; if (!timer) timer = setTimeout(flush, 5000);
  }
}
const save = () => { dirty = true; if (!timer) timer = setTimeout(flush, 2000); };
for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, async () => { await flush(); process.exit(0); });

async function loadDb() {
  try {
    if (REDIS_URL) {
      const r = await redis(["GET", REDIS_KEY]);
      if (r.error) throw new Error(r.error);
      if (r.result) db = JSON.parse(r.result);
    } else db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  } catch (e) {
    if (REDIS_URL) { console.error("โหลดฐานข้อมูลจาก Redis ไม่สำเร็จ:", e.message); process.exit(1); }
  }
  if (!db.keys) db.keys = {};
  // แปลงคีย์รุ่นเก่าให้เข้ากับโครงสร้างปัจจุบัน
  for (const k of Object.values(db.keys)) {
    if (!Array.isArray(k.hwids)) { k.hwids = k.hwid ? [k.hwid] : []; delete k.hwid; }
    if (k.maxDevices === undefined) k.maxDevices = 1;
    if (k.durationDays === undefined) {
      const days = k.expires ? Math.round((k.expires - k.created) / 86400e3) : 0;
      const used = k.hwids.length > 0 || k.lastUsed;
      k.durationDays = days;
      if (days && used) k.activatedAt = k.lastUsed || k.created;
      else if (days) k.expires = null;
    }
  }
}

const sessions = new Map();
const fails = new Map();

const safeEq = (a, b) => {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};
const makeKey = () => Array.from({ length: 4 }, () => Array.from({ length: 4 }, () => String.fromCharCode(97 + crypto.randomInt(26))).join("")).join("-");
const clampDev = (v, def) => { const n = parseInt(v); return Number.isNaN(n) ? def : Math.min(Math.max(n, 0), 1000); };

// ตรวจคีย์: เช็กอายุ → เช็ก/ผูกเครื่อง → เริ่มนับอายุตอนใช้ครั้งแรก
const readOr = (f, fallback) => { try { return fs.readFileSync(f); } catch { return fallback; } };
function checkKey(key, hwidRaw, now) {
  const hwid = String(hwidRaw || "").slice(0, 200);
  const k = key && db.keys[key];
  if (!k || !hwid) return { valid: false, reason: "invalid" };
  if (k.expires && k.expires < now) return { valid: false, reason: "expired" };
  if (k.maxDevices > 0 && !k.hwids.includes(hwid)) {
    if (k.hwids.length >= k.maxDevices) return { valid: false, reason: "device_limit" };
    k.hwids.push(hwid); save();
  }
  if (k.durationDays > 0 && !k.expires) {
    k.activatedAt = now; k.expires = now + k.durationDays * 86400e3; k.lastUsed = now; save();
  } else if (!k.lastUsed || now - k.lastUsed > 60e3) { k.lastUsed = now; save(); }
  return { valid: true, expires: k.expires };
}

const json = (res, code, body, headers = {}) => {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", ...headers });
  res.end(JSON.stringify(body));
};
const cookies = (req) => Object.fromEntries(
  (req.headers.cookie || "").split(";").map(c => c.trim().split("=")).filter(c => c[0]));
const isAdmin = (req) => {
  const sid = cookies(req).sid;
  const exp = sid && sessions.get(sid);
  if (!exp || exp < Date.now()) { sessions.delete(sid); return false; }
  return true;
};
const readBody = (req) => new Promise((resolve) => {
  let d = "";
  req.on("data", c => { d += c; if (d.length > 1e5) req.destroy(); });
  req.on("end", () => { try { resolve(JSON.parse(d || "{}")); } catch { resolve({}); } });
});

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const p = url.pathname;
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  const now = Date.now();

  if (req.method === "GET" && p === "/") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(fs.readFileSync(PAGE));
  }

  if (req.method === "GET" && p === "/logo.jpg") {
    let img; try { img = fs.readFileSync(path.join(__dirname, "logo.jpg")); } catch {}
    if (!img) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { "Content-Type": "image/jpeg", "Cache-Control": "public, max-age=86400" });
    return res.end(img);
  }
  if (p === "/ping") return json(res, 200, { ok: true });   // ให้บริการเช็กเว็บฟรียิงมาเพื่อกันเซิร์ฟเวอร์หลับ

  // ---------- สาธารณะ ----------
  if (req.method === "GET" && p === "/loader.lua") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    return res.end(readOr(LOADER, "-- loader.lua ยังไม่ได้ติดตั้ง"));
  }
  // ตรวจคีย์ → ถ้าผ่านส่งสคริปต์หลักกลับไปให้ loadstring (สคริปต์หลักไม่ต้องวางที่ลิงก์สาธารณะ)
  if (req.method === "GET" && p === "/api/script") {
    const r = checkKey(url.searchParams.get("key"), url.searchParams.get("hwid"), now);
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    if (!r.valid) return res.end(`warn("[Kai Hub] key rejected: ${r.reason}")`);
    return res.end(readOr(MAIN, 'warn("[Kai Hub] main script not set up")'));
  }
  if (req.method === "GET" && p === "/api/check") {
    return json(res, 200, checkKey(url.searchParams.get("key"), url.searchParams.get("hwid"), now));
  }

  // ---------- ล็อกอิน ----------
  if (req.method === "POST" && p === "/api/login") {
    const f = fails.get(ip);
    if (f && f.until > now) return json(res, 429, { error: "ลองผิดบ่อยเกินไป รอสักครู่" });
    const b = await readBody(req);
    const ok = safeEq(b.user || "", ADMIN_USER) & safeEq(b.pass || "", ADMIN_PASS) & safeEq(b.pin || "", ADMIN_PIN);
    if (!ok) {
      const n = (f ? f.n : 0) + 1;
      fails.set(ip, { n, until: n >= 5 ? now + 10 * 60e3 : 0 });
      return json(res, 401, { error: "ชื่อผู้ใช้ รหัสผ่าน หรือ PIN ไม่ถูกต้อง" });
    }
    fails.delete(ip);
    const sid = crypto.randomBytes(24).toString("hex");
    sessions.set(sid, now + 12 * 3600e3);
    return json(res, 200, { ok: true },
      { "Set-Cookie": `sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200` });
  }
  if (req.method === "POST" && p === "/api/logout") {
    sessions.delete(cookies(req).sid);
    return json(res, 200, { ok: true }, { "Set-Cookie": "sid=; Path=/; Max-Age=0" });
  }

  // ---------- ต้องล็อกอินแอดมิน ----------
  if (p.startsWith("/api/")) {
    if (!isAdmin(req)) return json(res, 401, { error: "unauthorized" });

    if (req.method === "GET" && p === "/api/keys") {
      const list = Object.entries(db.keys).map(([key, v]) => ({ key, ...v })).sort((a, b) => b.created - a.created);
      return json(res, 200, { keys: list, now });
    }
    if (req.method === "POST" && p === "/api/keys/create") {
      const b = await readBody(req);
      const count = Math.min(Math.max(parseInt(b.count) || 1, 1), 100);
      const days = Math.max(parseInt(b.days) || 0, 0);          // 0 = ถาวร
      const devices = clampDev(b.devices, 1);                   // 0 = ไม่ล็อกเครื่อง
      const out = [];
      for (let i = 0; i < count; i++) {
        const key = makeKey();
        db.keys[key] = { created: now, durationDays: days, expires: null, activatedAt: null, maxDevices: devices, hwids: [], lastUsed: null };
        out.push(key);
      }
      save();
      return json(res, 200, { keys: out });
    }
    if (req.method === "POST" && p === "/api/keys/delete") {
      const b = await readBody(req);
      delete db.keys[b.key]; save();
      return json(res, 200, { ok: true });
    }
    if (req.method === "POST" && p === "/api/keys/resethwid") {
      const b = await readBody(req);
      if (db.keys[b.key]) { db.keys[b.key].hwids = []; save(); }
      return json(res, 200, { ok: true });
    }
    if (req.method === "POST" && p === "/api/keys/devices") {   // ปรับจำนวนเครื่องของคีย์ที่มีอยู่
      const b = await readBody(req);
      if (db.keys[b.key]) { db.keys[b.key].maxDevices = clampDev(b.devices, 1); save(); }
      return json(res, 200, { ok: true });
    }
  }

  json(res, 404, { error: "not found" });
});
loadDb().then(() => server.listen(PORT, () => console.log("Kai Hub running on port " + PORT + (REDIS_URL ? " (Upstash)" : " (ไฟล์ keys.json)"))));
