// SIAP Aman (Sistem Informasi Akbar Platform) — Pemeriksa Keamanan Web
// Server mandiri Node.js tanpa dependensi. Jalankan: node server.js
// Fitur: akun email+kata sandi, reset kata sandi via email, pemeriksaan dengan
// kemajuan (radar), riwayat per pengguna, dasbor grafik, laporan PDF/Word/TXT,
// halaman jualan & legal, info program otomatis. Semua gratis.

const http = require("http");
const https = require("https");
const tls = require("tls");
const dns = require("dns").promises;
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { URL } = require("url");
const zlib = require("zlib");

const PORT = process.env.PORT || 3000;
const APP_VERSION = "1.18.1";
const STARTED_AT = Date.now();
const APP_URL = process.env.APP_URL || ("http://localhost:" + PORT);
const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_DIR = process.env.DATA_DIR || __dirname;
try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {}
const DB_FILE = path.join(DATA_DIR, "db.json");
const CACHE_FILE = path.join(DATA_DIR, "programs-cache.json");
const PROGRAMS_BASE = JSON.parse(fs.readFileSync(path.join(__dirname, "programs.json"), "utf8"));

// ---------- Database berkas (struktur siap dipindah ke SQLite/PostgreSQL) ----------
let db = { schemaVersion: 1, users: [], sessions: [], resets: [], scans: [], schedules: [], notifications: [], teams: [], errors: [], verifies: [], learnProgress: {} };
function ensureDb(){ for(const k of ["users","sessions","resets","scans","schedules","notifications","teams","errors","verifies"]) if(!Array.isArray(db[k])) db[k]=[]; if(!db.learnProgress||typeof db.learnProgress!=="object") db.learnProgress={}; if(!db.schemaVersion) db.schemaVersion=1; }
function loadDbFile(file){ try { const d = JSON.parse(fs.readFileSync(file, "utf8")); return d && typeof d === "object" ? d : null; } catch { return null; } }
let loadedDb = loadDbFile(DB_FILE);
if (!loadedDb) {
  loadedDb = loadDbFile(DB_FILE + ".bak");
  if (!loadedDb) { try { const dir = path.join(DATA_DIR, "backups"); const files = fs.readdirSync(dir).filter(x=>x.startsWith("db-")).sort().reverse(); for (const f of files) { loadedDb = loadDbFile(path.join(dir, f)); if (loadedDb) break; } } catch {} }
  if (loadedDb) console.error("[SIAP Aman] db.json rusak/tidak terbaca — dipulihkan dari cadangan.");
}
if (loadedDb) db = Object.assign(db, loadedDb);
ensureDb();
let dbSaveOk = true; let dbSaveErrAt = null;
function saveDb() {
  try {
    const tmp = DB_FILE + ".tmp";
    const fd = fs.openSync(tmp, "w", 0o600);
    fs.writeSync(fd, JSON.stringify(db, null, 2));
    fs.fsyncSync(fd); fs.closeSync(fd);
    try { fs.chmodSync(tmp, 0o600); } catch {}
    try { if (fs.existsSync(DB_FILE)) fs.copyFileSync(DB_FILE, DB_FILE + ".bak"); } catch {}
    fs.renameSync(tmp, DB_FILE);
    dbSaveOk = true;
  } catch (e) { dbSaveOk = false; dbSaveErrAt = nowIso(); console.error("[SIAP Aman] GAGAL menyimpan db.json: " + e.message); }
}
const uid = () => Date.now().toString(36) + crypto.randomBytes(6).toString("hex");
const nowIso = () => new Date().toISOString();

// ---------- Keamanan akun ----------
const scryptAsync = (pw, salt, len) => new Promise((resolve, reject) => crypto.scrypt(pw, salt, len, (e, k) => e ? reject(e) : resolve(k)));
const DUMMY_PW_HASH = "00000000000000000000000000000000:" + "0".repeat(128);
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = (await scryptAsync(pw, salt, 64)).toString("hex");
  return salt + ":" + hash;
}
async function verifyPassword(pw, stored) {
  try {
    const [salt, hash] = String(stored || "").split(":");
    if (!salt || !hash) return false;
    const expected = Buffer.from(hash, "hex");
    if (!expected.length) return false;
    const test = await scryptAsync(pw, salt, expected.length);
    return test.length === expected.length && crypto.timingSafeEqual(test, expected);
  } catch { return false; }
}
function pwScoreServer(pw){ let sc=0; if(pw.length>=8)sc++; if(pw.length>=12)sc++; if(/[a-z]/.test(pw)&&/[A-Z]/.test(pw))sc++; if(/\d/.test(pw))sc++; if(/[^A-Za-z0-9]/.test(pw))sc++; return Math.min(4,Math.max(0,sc-1)); }
function passwordPolicyError(pw, email) {
  if (!pw || pw.length < 8) return "Kata sandi minimal 8 karakter.";
  if (pw.length > 128) return "Kata sandi maksimal 128 karakter.";
  if (pwScoreServer(pw) < 2) return "Kata sandi terlalu lemah. Pakai minimal 8 karakter dengan campuran huruf besar-kecil dan angka.";
  const local = String(email||"").split("@")[0].toLowerCase();
  if (local.length >= 4 && pw.toLowerCase().includes(local)) return "Kata sandi tidak boleh memuat nama emailmu.";
  return "";
}
// Catatan tradeoff: pemeriksaan HIBP fail-open bila jaringan HIBP gagal, agar pendaftaran tidak terkunci gangguan pihak ketiga; kata sandi tetap wajib lolos kebijakan kekuatan.
async function passwordBreached(pw) {
  try {
    const h = crypto.createHash("sha1").update(pw).digest("hex").toUpperCase();
    const prefix = h.slice(0, 5), suffix = h.slice(5);
    const body = await new Promise((resolve) => {
      const r = https.request("https://api.pwnedpasswords.com/range/" + prefix, { headers: { "User-Agent": "SIAP-Aman/2.0" }, timeout: 3000 }, (res) => { let d = ""; res.on("data", c => d += c); res.on("end", () => resolve(d)); });
      r.on("timeout", () => { r.destroy(); resolve(""); });
      r.on("error", () => resolve(""));
      r.end();
    });
    return body.split("\n").some(line => line.split(":")[0].trim() === suffix);
  } catch { return false; }
}
const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");
function clientIp(req){
  // XFF hanya dipercaya sejauh jumlah hop proxy tepercaya (TRUST_PROXY_HOPS, bawaan 1:
  // proxy tepercaya menambahkan IP asli sebagai entri terakhir). 0 = abaikan XFF sama sekali.
  const hops = Number(process.env.TRUST_PROXY_HOPS ?? 1);
  if (hops > 0) {
    const xffParts = String(req.headers["x-forwarded-for"] || "").split(",").map((x) => x.trim()).filter(Boolean);
    const xff = (xffParts[xffParts.length - hops] || "").replace(/^::ffff:/, "");
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(xff) || /^[0-9a-fA-F:]+$/.test(xff)) return xff;
  }
  return String(req.socket.remoteAddress || "").replace(/^::ffff:/, "");
}
function deviceLabel(ua){ ua=String(ua||""); const os=/Android/i.test(ua)?"Android":/iPhone|iPad/i.test(ua)?"iOS":/Windows/i.test(ua)?"Windows":/Mac OS/i.test(ua)?"macOS":/Linux/i.test(ua)?"Linux":"Perangkat"; const br=/Edg\//i.test(ua)?"Edge":/Chrome/i.test(ua)?"Chrome":/Firefox/i.test(ua)?"Firefox":/Safari/i.test(ua)?"Safari":"Browser"; return os+" · "+br; }
function makeSession(userId, req) {
  const token = crypto.randomBytes(32).toString("hex");
  const ua = req ? String(req.headers["user-agent"]||"") : "";
  db.sessions.push({ id: uid(), userId, tokenHash: sha256(token), createdAt: nowIso(), lastSeenAt: nowIso(), expiresAt: new Date(Date.now() + 30 * 864e5).toISOString(), device: deviceLabel(ua), ip: req?clientIp(req):"" });
  saveDb();
  return token;
}
let _baseWarned = false;
function baseUrl(req){
  if (process.env.APP_URL) return process.env.APP_URL.replace(/\/$/, "");
  if (process.env.NODE_ENV === "production" && !_baseWarned) { _baseWarned = true; console.error("[SIAP Aman] PERINGATAN: APP_URL kosong di produksi — tautan email/canonical bisa menunjuk localhost. Atur APP_URL atau APP_ALLOWED_HOSTS."); }
  const h = String((req && req.headers.host) || "").toLowerCase();
  const allowed = String(process.env.APP_ALLOWED_HOSTS || "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
  return allowed.includes(h) ? "https://" + h : APP_URL;
}
function checkTurnstile(token, ip){
  const secret = process.env.TURNSTILE_SECRET_KEY;
  if(!secret) return Promise.resolve(true);
  return new Promise((resolve)=>{
    const body = "secret="+encodeURIComponent(secret)+"&response="+encodeURIComponent(token||"")+"&remoteip="+encodeURIComponent(ip||"");
    const r = https.request("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method:"POST", timeout: 5000, headers:{ "Content-Type":"application/x-www-form-urlencoded" } }, (res)=>{ let b=""; res.on("data",c=>b+=c); res.on("end",()=>{ try{ resolve(!!JSON.parse(b).success); }catch{ resolve(false); } }); });
    r.on("timeout",()=>{ r.destroy(); resolve(false); }); r.on("error",()=>resolve(false)); r.end(body);
  });
}
async function sendVerifyEmail(user, req, kind, newEmail){
  const token = crypto.randomBytes(32).toString("hex");
  for (const v of db.verifies) if (v.userId === user.id && (v.kind || "verify") === (kind || "verify") && !v.used) v.used = true; // token lama dibatalkan
  db.verifies.push({ id: uid(), userId: user.id, kind: kind||"verify", newEmail: newEmail||"", tokenHash: sha256(token), expiresAt: new Date(Date.now()+24*3600e3).toISOString(), used: false });
  user.lastVerifySentAt = nowIso(); saveDb();
  const link = baseUrl(req) + "/#/verifikasi?token=" + token;
  const to = kind==="change-email" ? newEmail : user.email;
  const en = user.lang === "en";
  const subject = en ? (kind==="change-email" ? "Confirm your new SIAP Aman email" : "Confirm your SIAP Aman email") : (kind==="change-email" ? "Konfirmasi email baru SIAP Aman" : "Konfirmasi email SIAP Aman");
  const text = en ? "Hello " + user.name + ",\n\nClick the following link to confirm this email address (valid 24 hours):\n" + link + "\n\nIgnore this email if you did not request it.\n\nSIAP Aman — Sistem Informasi Akbar Platform" : "Halo " + user.name + ",\n\nKlik tautan berikut untuk mengonfirmasi alamat email ini (berlaku 24 jam):\n" + link + "\n\nAbaikan email ini bila kamu tidak memintanya.\n\nSIAP Aman — Sistem Informasi Akbar Platform";
  const ok = await sendEmail(to, subject, text);
  if(!ok && !process.env.BREVO_API_KEY && !process.env.RESEND_API_KEY) console.log("[SIAP Aman] Tautan konfirmasi untuk " + to + ": " + link);
  return ok;
}
function noteNewDevice(user, req){
  const key = sha256(String(req.headers["user-agent"]||"")).slice(0,16);
  user.knownDevices = Array.isArray(user.knownDevices)?user.knownDevices:[];
  const isNew = user.knownDevices.length>0 && !user.knownDevices.includes(key);
  if(!user.knownDevices.includes(key)) { user.knownDevices.push(key); if (user.knownDevices.length > 20) user.knownDevices = user.knownDevices.slice(-20); }
  saveDb();
  if(isNew) sendEmail(user.email, user.lang === "en" ? "New device sign-in — SIAP Aman" : "Masuk dari perangkat baru — SIAP Aman", user.lang === "en" ? "Hello " + user.name + ",\n\nYour SIAP Aman account was just signed in from a new device (" + deviceLabel(req.headers["user-agent"]) + ") on " + new Date().toLocaleString("en-GB") + ".\n\nIf this was not you, change your password and sign out all devices from the My Account page.\n\nSIAP Aman — Sistem Informasi Akbar Platform" : "Halo " + user.name + ",\n\nAkun SIAP Aman kamu baru saja dimasuki dari perangkat baru (" + deviceLabel(req.headers["user-agent"]) + ") pada " + new Date().toLocaleString("id-ID") + ".\n\nBila ini bukan kamu, segera ganti kata sandi dan keluarkan semua perangkat dari halaman Akun Saya.\n\nSIAP Aman — Sistem Informasi Akbar Platform");
}
function userFromReq(req) {
  const m = /^Bearer\s+(.+)$/.exec(req.headers.authorization || "");
  if (!m) return null;
  const s = db.sessions.find((x) => x.tokenHash === sha256(m[1]) && new Date(x.expiresAt) > new Date());
  if (!s) return null;
  if (!s.lastSeenAt || Date.now()-new Date(s.lastSeenAt) > 5*60*1000) { s.lastSeenAt = nowIso(); saveDb(); }
  return db.users.find((u) => u.id === s.userId) || null;
}
const loginAttempts = new Map(); // "email|ip" -> {count, until}
function loginKey(email, ip) { return email + "|" + (ip || ""); }
function loginBlocked(email, ip) {
  const a = loginAttempts.get(loginKey(email, ip));
  if (a && a.until > Date.now()) return true;
  const g = loginAttempts.get("email|" + email);
  return !!(g && g.until > Date.now());
}
function noteLoginFail(email, ip) {
  const k = loginKey(email, ip);
  const a = loginAttempts.get(k) || { count: 0, until: 0 }; a.last = Date.now();
  a.count += 1;
  if (a.count >= 5) { a.until = Date.now() + 15 * 60 * 1000; a.count = 0; }
  loginAttempts.set(k, a);
  const gk = "email|" + email;
  const g = loginAttempts.get(gk) || { count: 0, until: 0 }; g.last = Date.now();
  g.count += 1;
  if (g.count >= 10) { g.until = Date.now() + 15 * 60 * 1000; g.count = 0; }
  loginAttempts.set(gk, g);
}
function clearLoginFails(email, ip) { loginAttempts.delete(loginKey(email, ip)); loginAttempts.delete("email|" + email); }
// Pembatas laju sederhana per kunci (IP/akun): jendela geser menit.
const rateBuckets = new Map();
function rateLimited(key, max, windowMs) {
  const now = Date.now();
  const arr = (rateBuckets.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= max) { rateBuckets.set(key, arr); return true; }
  arr.push(now); rateBuckets.set(key, arr);
  return false;
}
function ratePeek(key, max, windowMs) {
  const now = Date.now();
  const arr = (rateBuckets.get(key) || []).filter(t => now - t < windowMs);
  rateBuckets.set(key, arr);
  return { limited: arr.length >= max, remaining: Math.max(0, max - arr.length), resetInSec: arr.length ? Math.max(0, Math.ceil((windowMs - (now - arr[0])) / 1000)) : 0 };
}
function rateConsume(key) {
  const arr = rateBuckets.get(key) || [];
  arr.push(Date.now()); rateBuckets.set(key, arr);
}
setInterval(() => {
  const now = Date.now();
  for (const [k, a] of loginAttempts) if ((a.until && a.until < now - 3600e3) || (a.last && a.last < now - 3600e3)) loginAttempts.delete(k);
  // Jendela terpanjang kuota anon 24 jam — pembersihan jangan memangkas lebih pendek dari itu.
  for (const [k, arr] of rateBuckets) { const f = arr.filter(t => now - t < 86400e3); if (!f.length) rateBuckets.delete(k); else rateBuckets.set(k, f); }
}, 10 * 60 * 1000);

// ---------- TOTP (verifikasi dua langkah) ----------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32encode(buf){ let bits=0,val=0,out=""; for(const b of buf){ val=(val<<8)|b; bits+=8; while(bits>=5){ out+=B32[(val>>>(bits-5))&31]; bits-=5; } } if(bits>0) out+=B32[(val<<(5-bits))&31]; return out; }
function b32decode(str){ let bits=0,val=0; const out=[]; for(const c of String(str).toUpperCase().replace(/[^A-Z2-7]/g,"")){ val=(val<<5)|B32.indexOf(c); bits+=5; if(bits>=8){ out.push((val>>>(bits-8))&255); bits-=8; } } return Buffer.from(out); }
function totp(secretB32, t){ const key=b32decode(secretB32); const counter=Math.floor((t||Date.now())/30000); const msg=Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter)); const h=crypto.createHmac("sha1",key).update(msg).digest(); const off=h[h.length-1]&15; const code=((h[off]&127)<<24)|((h[off+1]&255)<<16)|((h[off+2]&255)<<8)|(h[off+3]&255); return String(code%1000000).padStart(6,"0"); }
// Rahasia TOTP dienkripsi AES-256-GCM; kunci dari env TOTP_ENC_KEY atau berkas kunci terpisah (tidak ikut cadangan db.json).
let _totpKey = null;
function totpKey(){ if (_totpKey) return _totpKey; const env = process.env.TOTP_ENC_KEY; if (env) { const b = Buffer.from(env, /^[0-9a-f]{64}$/i.test(env) ? "hex" : "base64"); if (b.length === 32) { _totpKey = b; return b; } } const kf = path.join(DATA_DIR, ".totp-key"); try { const b = Buffer.from(fs.readFileSync(kf, "utf8").trim(), "hex"); if (b.length === 32) { _totpKey = b; return b; } } catch {} const b = crypto.randomBytes(32); try { fs.writeFileSync(kf, b.toString("hex"), { mode: 0o600 }); } catch {} _totpKey = b; return b; }
function encSecret(plain){ const iv = crypto.randomBytes(12); const c = crypto.createCipheriv("aes-256-gcm", totpKey(), iv); const enc = Buffer.concat([c.update(String(plain), "utf8"), c.final()]); return "enc:v1:" + iv.toString("base64") + ":" + c.getAuthTag().toString("base64") + ":" + enc.toString("base64"); }
function decSecret(stored){ const v = String(stored || ""); if (!v.startsWith("enc:v1:")) return v; try { const parts = v.split(":"); const d = crypto.createDecipheriv("aes-256-gcm", totpKey(), Buffer.from(parts[2], "base64")); d.setAuthTag(Buffer.from(parts[3], "base64")); return Buffer.concat([d.update(Buffer.from(parts[4], "base64")), d.final()]).toString("utf8"); } catch { return ""; } }
function totpCounterOk(user, code){
  if (!user || !user.twofaSecret || !code) return false;
  const c = String(code).replace(/\D/g, "");
  if (c.length !== 6) return false;
  const nowC = Math.floor(Date.now() / 30000);
  for (const d of [-1, 0, 1]) {
    const counter = nowC + d;
    if (counter <= (user.totpLastCounter || 0)) continue;
    if (totp(decSecret(user.twofaSecret), counter * 30000 + 1) === c) { user.totpLastCounter = counter; return true; }
  }
  return false;
}
async function recoveryCodeOk(user, code){
  if (!user || !Array.isArray(user.recoveryCodes) || !code) return false;
  const c = String(code).trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (c.length < 8) return false;
  const h = sha256(c);
  for (let i = 0; i < user.recoveryCodes.length; i++) {
    const stored = String(user.recoveryCodes[i] || "");
    const ok = stored.includes(":") ? await verifyPassword(c, stored) : stored === h; // format baru scrypt "salt:hash"; lama sha256
    if (ok) { user.recoveryCodes.splice(i, 1); return true; }
  }
  return false;
}
async function makeRecoveryCodes(){
  const plain = [], hashed = [];
  for (let i = 0; i < 8; i++) { const c = crypto.randomBytes(10).toString("hex").toUpperCase(); plain.push(c.slice(0,5) + "-" + c.slice(5,10) + "-" + c.slice(10,15) + "-" + c.slice(15)); hashed.push(await hashPassword(c)); }
  return { plain, hashed };
}
// ---------- Cadangan data berkala (14 hari terakhir) ----------
let lastBackupAt = null;
function backupDb(){ try{ if (!loadDbFile(DB_FILE)) saveDb(); const cur=loadDbFile(DB_FILE); if (!cur) return; const dir=path.join(DATA_DIR,"backups"); fs.mkdirSync(dir,{recursive:true}); const dest=path.join(dir,"db-"+new Date().toISOString().slice(0,10)+".json"); const prev=loadDbFile(dest); if (prev && (prev.users||[]).length > (cur.users||[]).length) { console.error("[SIAP Aman] Cadangan hari ini tidak ditimpa: db saat ini lebih kosong dari cadangan."); return; } fs.copyFileSync(DB_FILE, dest); lastBackupAt=nowIso(); const files=fs.readdirSync(dir).filter(x=>x.startsWith("db-")).sort(); while(files.length>14) fs.unlinkSync(path.join(dir,files.shift())); }catch(e){ console.error("[SIAP Aman] GAGAL mencadangkan db: "+e.message); } }
function scrubUserFromBackups(userId){ // UU PDP: hapus jejak pengguna dari cadangan harian + .bak
  const scrub = (d) => { if (!d || typeof d !== "object") return d; for (const k of ["users","sessions","scans","schedules","notifications","verifies","resets"]) if (Array.isArray(d[k])) d[k] = d[k].filter((x) => (k === "users" ? x.id : x.userId) !== userId); if (d.learnProgress) delete d.learnProgress[userId]; if (Array.isArray(d.teams)) { for (const t of d.teams) t.members = (t.members || []).filter((m) => m.userId !== userId); d.teams = d.teams.filter((t) => t.members.length > 0); } return d; };
  try { const bak = loadDbFile(DB_FILE + ".bak"); if (bak) fs.writeFileSync(DB_FILE + ".bak", JSON.stringify(scrub(bak), null, 2)); } catch {}
  try { const dir = path.join(DATA_DIR, "backups"); for (const f of fs.readdirSync(dir).filter((x) => x.startsWith("db-"))) { const d = loadDbFile(path.join(dir, f)); if (d) fs.writeFileSync(path.join(dir, f), JSON.stringify(scrub(d), null, 2)); } } catch {}
}
setInterval(backupDb, 24*3600*1000); setTimeout(backupDb, 5000);

function isOwner(u){ const oe=(process.env.OWNER_EMAIL||"").toLowerCase(); return !!oe && u.email===oe && u.emailVerified!==false; } // gagal-tertutup: tanpa OWNER_EMAIL tidak ada pemilik
function planOf(u) { return isOwner(u) ? "pro" : u.plan; }
function publicUser(u) { const ms = new Date(); ms.setDate(1); ms.setHours(0, 0, 0, 0); return { id: u.id, name: u.name, email: u.email, plan: planOf(u), createdAt: u.createdAt, twofa: !!u.twofaSecret, lang: u.lang||"id", hasApiKey: !!u.apiKeyHash, apiKeyLast4: u.apiKeyLast4 || "", isOwner: isOwner(u), emailVerified: u.emailVerified !== false, webhookUrl: u.webhookUrl || "", scansThisMonth: db.scans.filter((x) => x.userId === u.id && new Date(x.scannedAt) >= ms).length }; }
function logError(pathname, message){ try{ db.errors.unshift({ id: uid(), at: nowIso(), path: pathname||"", message: String(message||"").slice(0,300) }); db.errors=db.errors.slice(0,100); saveDb(); }catch{} }
function notify(userId, title, body, titleEn, bodyEn){
  db.notifications.unshift({ id: uid(), userId, title, body, titleEn: titleEn || "", bodyEn: bodyEn || "", at: nowIso(), read: false });
  let mine = 0;
  db.notifications = db.notifications.filter(n => n.userId !== userId || ++mine <= 200);
  saveDb();
}
function senderAddr(){ const f = process.env.EMAIL_FROM || ""; const m = /<([^>]+)>/.exec(f); return m ? m[1] : f; }
function emailHtml(text){
  const escH=(t)=>String(t).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  const paras=String(text).split(/\n\n+/).map((par)=>"<p style=\"margin:0 0 14px;line-height:1.55\">"+escH(par).replace(/(https?:\/\/[^\s]+)/g,"<a href=\"$1\" style=\"color:#0d7a34\">$1</a>").replace(/\n/g,"<br>")+"</p>").join("");
  return "<!DOCTYPE html><html><body style=\"margin:0;padding:24px;background:#f7f9f8;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#14211a\"><div style=\"max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #d8e2db;border-radius:14px;padding:24px\"><div style=\"font-weight:700;font-size:18px;margin-bottom:16px\">SIAP <span style=\"color:#0d7a34\">Aman</span></div>"+paras+"</div></body></html>";
}
function sendEmail(to, subject, text){
  const brevoKey = process.env.BREVO_API_KEY;
  if (brevoKey) {
    return new Promise((resolve) => {
      const body = JSON.stringify({ sender: { name: "SIAP Aman", email: senderAddr() }, to: [{ email: to }], subject, textContent: text, htmlContent: emailHtml(text), replyTo: { email: process.env.CONTACT_EMAIL || process.env.OWNER_EMAIL || senderAddr() } });
      const req = https.request("https://api.brevo.com/v3/smtp/email", { method: "POST", timeout: 5000, headers: { "api-key": brevoKey, "Content-Type": "application/json", Accept: "application/json" } }, (res) => { res.resume(); resolve(res.statusCode < 300); });
      req.on("timeout", () => { req.destroy(); resolve(false); }); req.on("error", () => resolve(false)); req.end(body);
    });
  }
  const key = process.env.RESEND_API_KEY;
  if (!key) { console.log("[SIAP Aman] Email untuk " + to + ": " + subject); return Promise.resolve(false); }
  return new Promise((resolve) => {
    const body = JSON.stringify({ from: process.env.EMAIL_FROM || "SIAP Aman <onboarding@resend.dev>", to: [to], subject, text, html: emailHtml(text), reply_to: process.env.CONTACT_EMAIL || process.env.OWNER_EMAIL || undefined });
    const req = https.request("https://api.resend.com/emails", { method: "POST", timeout: 5000, headers: { Authorization: "Bearer " + key, "Content-Type": "application/json" } }, (res) => { res.resume(); resolve(res.statusCode < 300); });
    req.on("timeout", () => { req.destroy(); resolve(false); }); req.on("error", () => resolve(false)); req.end(body);
  });
}

// ---------- Email reset (Brevo/Resend gratis bila kuncinya diatur) ----------
function sendResetEmail(email, link, lang) {
  const text = "Halo,\n\nKlik tautan berikut untuk membuat kata sandi baru (berlaku 1 jam):\n" + link + "\n\nAbaikan email ini bila kamu tidak memintanya.\n\nSIAP Aman — Sistem Informasi Akbar Platform";
  return sendEmail(email, lang === "en" ? "Reset your SIAP Aman password" : "Atur ulang kata sandi SIAP Aman", lang === "en" ? "Hello,\n\nClick the following link to create a new password (valid 1 hour):\n" + link + "\n\nIgnore this email if you did not request it.\n\nSIAP Aman — Sistem Informasi Akbar Platform" : text).then((ok) => { if (!ok && !process.env.BREVO_API_KEY && !process.env.RESEND_API_KEY) console.log("[SIAP Aman] Tautan reset untuk " + email + ": " + link); return ok; });
}

// ---------- Pemeriksaan situs (pasif) ----------
// ---------- Penjaga SSRF: target pindai tidak boleh menunjuk jaringan internal ----------
const net = require("net");
function isPrivateIp(ip) {
  ip = String(ip || "").replace(/^::ffff:/i, "");
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && (b === 168 || b === 0 || b === 2 || b === 88)) return true;
    if (a === 198 && (b === 51 || b === 18 || b === 19)) return true;
    if (a === 203 && b === 0) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    if (v === "::1" || v === "::") return true;
    if (/^fe[89ab]/.test(v)) return true;
    if (/^f[cd]/.test(v)) return true;
    if (/^ff/.test(v)) return true;
    if (v.startsWith("2001:db8")) return true;
    // Urai hextet agar bentuk terpetakan heksadesimal (::ffff:7f00:1), kompatibel (::7f00:1),
    // dan 6to4 (2002:7f00:1::) tidak lolos sebagai "publik".
    let h = null;
    try {
      const [l, r] = v.split("::");
      const lp = l ? l.split(":") : [], rp = r !== undefined && r !== "" ? r.split(":") : [];
      const expand = (arr) => arr.flatMap((p) => p.includes(".") ? (() => { const o = p.split(".").map(Number); return [((o[0] << 8) | o[1]).toString(16), ((o[2] << 8) | o[3]).toString(16)]; })() : [p]);
      const L = expand(lp), R = expand(rp);
      h = v.includes("::") ? [...L, ...Array(Math.max(0, 8 - L.length - R.length)).fill("0"), ...R] : L;
      if (h.length !== 8) h = null; else h = h.map((x) => parseInt(x || "0", 16));
    } catch { h = null; }
    if (h) {
      const embedded = [(h[6] >> 8) & 255, h[6] & 255, (h[7] >> 8) & 255, h[7] & 255].join(".");
      if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) return isPrivateIp(embedded); // ::ffff:0:0/96
      if (h.slice(0, 6).every((x) => x === 0)) return isPrivateIp(embedded); // kompatibel ::/96 (termasuk ::1 sudah ditolak di atas)
      if (h[0] === 0x2002) return isPrivateIp([(h[1] >> 8) & 255, h[1] & 255, (h[2] >> 8) & 255, h[2] & 255].join(".")); // 6to4
      if (h[0] === 0x2001 && h[1] === 0x0000) return true; // Teredo menyembunyikan IPv4 terobfuskasi — tolak
    }
    return false;
  }
  return true; // bukan IP valid -> anggap tidak aman
}
const dnsCache = new Map();
function dnsCacheSet(k,v){ if (dnsCache.size >= 1000) dnsCache.delete(dnsCache.keys().next().value); dnsCache.set(k,v); }
async function resolvePublic(hostname) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  if (!host) return null;
  if (net.isIP(host)) return isPrivateIp(host) ? null : { ip: host, family: net.isIP(host) };
  const cached = dnsCache.get(host);
  if (cached && Date.now() - cached.at < 60000) return cached.value;
  let value = null;
  try {
    const addrs = await dns.lookup(host, { all: true, verbatim: true });
    if (addrs.length && addrs.every(a => !isPrivateIp(a.address))) value = { ip: addrs[0].address, family: addrs[0].family };
  } catch { value = null; }
  dnsCacheSet(host, { at: Date.now(), value });
  return value;
}
function pinnedLookup(ip, family) {
  return (hostname, options, callback) => {
    if (options && options.all) return callback(null, [{ address: ip, family }]);
    callback(null, ip, family);
  };
}
async function guardUrl(urlStr) {
  let u;
  try { u = new URL(urlStr); } catch { return { error: "URL tidak valid" }; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return { error: "Skema URL tidak didukung" };
  if (u.username || u.password) return { error: "URL berkredensial tidak didukung" };
  if (!u.hostname.includes(".") && !net.isIP(u.hostname)) return { error: "Nama host tidak valid" };
  const port = u.port ? Number(u.port) : (u.protocol === "https:" ? 443 : 80);
  if (port !== 80 && port !== 443) return { error: "Port khusus tidak didukung" };
  const resolved = await resolvePublic(u.hostname);
  if (!resolved) return { error: "Alamat menunjuk jaringan privat/internal atau tidak terdaftar" };
  return { u, ip: resolved.ip, family: resolved.family };
}
function requestRaw(urlStr, { maxRedirects = 5, timeout = 12000 } = {}) {
  if (timeout === 0) return Promise.resolve({ error: "batas waktu pemeriksaan habis", finalUrl: urlStr });
  return new Promise((resolve) => {
    const chain = [];
    const chainCookies = [];
    let current = urlStr;
    const step = async (left) => {
      const g = await guardUrl(current);
      if (g.error) return resolve({ error: g.error, chain, chainCookies, blocked: true });
      const u = g.u;
      const lib = u.protocol === "https:" ? https : http;
      const req = lib.request(u, { method: "GET", timeout, lookup: pinnedLookup(g.ip, g.family), headers: { "User-Agent": "SIAP-Aman/2.0" } }, (res) => {
        chain.push({ url: current, status: res.statusCode });
        const sc = res.headers["set-cookie"];
        if (Array.isArray(sc)) chainCookies.push(...sc);
        const loc = res.headers.location;
        res.resume();
        if (loc && [301, 302, 303, 307, 308].includes(res.statusCode) && left > 0) { try { current = new URL(loc, u).toString(); } catch { return resolve({ status: res.statusCode, headers: res.headers, finalUrl: current, chain, chainCookies }); } return step(left - 1); }
        resolve({ status: res.statusCode, headers: res.headers, finalUrl: current, chain, chainCookies });
      });
      req.on("timeout", () => { req.destroy(); resolve({ error: "Waktu habis", chain, chainCookies }); });
      req.on("error", (e) => resolve({ error: e.message, chain, chainCookies }));
      req.end();
    };
    step(maxRedirects);
  });
}

function req2(urlStr, { method = "GET", headers = {}, follow = true, bodyCap = 262144, timeout = 10000 } = {}) {
  if (timeout === 0) return Promise.resolve({ error: "batas waktu pemeriksaan habis", finalUrl: urlStr });
  return new Promise((resolve) => {
    let current = urlStr; let left = follow ? 4 : 0;
    const step = async () => {
      const g = await guardUrl(current);
      if (g.error) return resolve({ error: g.error, blocked: true });
      const u = g.u;
      const lib = u.protocol === "https:" ? https : http;
      const req = lib.request(u, { method, timeout, lookup: pinnedLookup(g.ip, g.family), headers: Object.assign({ "User-Agent": "SIAP-Aman/2.0" }, headers) }, (res) => {
        const loc = res.headers.location;
        if (loc && [301, 302, 303, 307, 308].includes(res.statusCode) && left > 0) { res.resume(); left--; try { current = new URL(loc, u).toString(); } catch { return resolve({ status: res.statusCode, headers: res.headers, body: "", finalUrl: current }); } return step(); }
        let body = ""; let size = 0; let done = false;
        const finish = () => { if (!done) { done = true; resolve({ status: res.statusCode, headers: res.headers, body, finalUrl: current }); } };
        res.on("data", (c) => { size += c.length; if (size <= bodyCap) body += c.toString("utf8"); else { req.destroy(); finish(); } });
        res.on("end", finish);
        res.on("error", finish);
      });
      req.on("timeout", () => { req.destroy(); resolve({ error: "Waktu habis" }); });
      req.on("error", (e) => resolve({ error: e.message }));
      req.end();
    };
    step();
  });
}
async function txtRecords(name) {
  try { const r = await dns.resolveTxt(name); return r.map((parts) => parts.join("")); } catch { return []; }
}
function certInfo(hostname) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    const fallback = () => {
      https.get("https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(hostname) + "&include_subdomains=false&expand=issuer&expand=not_after&expand=not_before", { timeout: 10000 }, (res) => {
        let data = ""; let size = 0;
        res.on("data", (c) => { size += c.length; if (size <= 1048576) data += c; });
        res.on("end", () => {
          try {
            const list = JSON.parse(data);
            if (!Array.isArray(list) || !list.length) return finish(null);
            const latest = list.sort((a, b) => new Date(b.not_after) - new Date(a.not_after))[0];
            finish({ issuer: latest.issuer ? (latest.issuer.name || "") : "", validFrom: latest.not_before, validTo: latest.not_after, daysLeft: Math.round((new Date(latest.not_after) - Date.now()) / 86400000), source: "ct", chainValid: null, hostValid: null, selfSigned: false });
          } catch { finish(null); }
        });
      }).on("error", () => finish(null));
    };
    (async () => {
      const resolved = await resolvePublic(hostname);
      if (!resolved) return finish(null);
      const readCert = (rejectUnauthorized) => new Promise((res2) => {
        let d2 = false; const fin = (v) => { if (!d2) { d2 = true; res2(v); } };
        try {
          const socket = tls.connect({ host: resolved.ip, port: 443, servername: hostname, timeout: 10000, rejectUnauthorized, ALPNProtocols: ["http/1.1"] }, () => {
            const c = socket.getPeerCertificate(true); socket.end();
            fin({ cert: c && c.subject ? c : null, error: null });
          });
          socket.on("timeout", () => { socket.destroy(); fin({ cert: null, error: "timeout" }); });
          socket.on("error", (e) => fin({ cert: null, error: e.code || e.message }));
        } catch (e) { fin({ cert: null, error: e.message }); }
      });
      const strict = await readCert(true);
      if (strict.cert) {
        const c = strict.cert;
        const hostErr = tls.checkServerIdentity ? tls.checkServerIdentity(hostname, c) : null;
        return finish({ issuer: c.issuer ? (c.issuer.O || c.issuer.CN || "") : "", validFrom: c.valid_from, validTo: c.valid_to, daysLeft: Math.round((new Date(c.valid_to) - Date.now()) / 86400000), source: "live", chainValid: true, hostValid: !hostErr, selfSigned: false });
      }
      const lax = await readCert(false);
      if (lax.cert) {
        const c = lax.cert;
        const hostErr = tls.checkServerIdentity ? tls.checkServerIdentity(hostname, c) : null;
        const selfSigned = !!(c.issuer && c.subject && c.issuer.CN === c.subject.CN && (c.issuer.O || "") === (c.subject.O || ""));
        const altnameOnly = strict.error === "ERR_TLS_CERT_ALTNAME_INVALID";
        return finish({ issuer: c.issuer ? (c.issuer.O || c.issuer.CN || "") : "", validFrom: c.valid_from, validTo: c.valid_to, daysLeft: Math.round((new Date(c.valid_to) - Date.now()) / 86400000), source: "live", chainValid: altnameOnly, hostValid: !hostErr, selfSigned, chainError: String(strict.error || "") });
      }
      fallback();
    })();
  });
}
const OWASP = { https: "A02:2021 — Cryptographic Failures", redirect: "A02:2021 — Cryptographic Failures", tls: "A02:2021 — Cryptographic Failures", tlsold: "A02:2021 — Cryptographic Failures", tlscipher: "A02:2021 — Cryptographic Failures", hsts: "A05:2021 — Security Misconfiguration", csp: "A03:2021 — Injection", clickjacking: "A05:2021 — Security Misconfiguration", xcto: "A05:2021 — Security Misconfiguration", referrer: "A05:2021 — Security Misconfiguration", permissions: "A05:2021 — Security Misconfiguration", techleak: "A05:2021 — Security Misconfiguration", cookie: "A07:2021 — Identification and Authentication Failures", securitytxt: "A05:2021 — Security Misconfiguration", exposed: "A01:2021 — Broken Access Control", dirlist: "A05:2021 — Security Misconfiguration", subdomains: "A05:2021 — Security Misconfiguration", cms: "A06:2021 — Vulnerable and Outdated Components", emailauth: "A05:2021 — Security Misconfiguration", mixed: "A02:2021 — Cryptographic Failures", cors: "A05:2021 — Security Misconfiguration", methods: "A05:2021 — Security Misconfiguration", openredirect: "A01:2021 — Broken Access Control", cspquality: "A03:2021 — Injection", cookiesamesite: "A07:2021 — Identification and Authentication Failures", sri: "A08:2021 — Software and Data Integrity Failures", noopener: "A05:2021 — Security Misconfiguration", loginform: "A02:2021 — Cryptographic Failures", isolation: "A05:2021 — Security Misconfiguration", dnssec: "A05:2021 — Security Misconfiguration", takeover: "A05:2021 — Security Misconfiguration", robots: "A05:2021 — Security Misconfiguration", errorleak: "A05:2021 — Security Misconfiguration", adminpanel: "A01:2021 — Broken Access Control", certkey: "A02:2021 — Cryptographic Failures", tlsexpiring: "A02:2021 — Cryptographic Failures", dkim: "A05:2021 — Security Misconfiguration", mtasts: "A02:2021 — Cryptographic Failures", tlsrpt: "A05:2021 — Security Misconfiguration", jslib: "A06:2021 — Vulnerable and Outdated Components", blacklist: "A05:2021 — Security Misconfiguration" };
const finding = (id, title, status, severity, detail, impact, fix, evidence, en) => ({ id, title, status, severity, detail, impact, fix, evidence: evidence || "", owasp: OWASP[id] || "", titleEn: (en && en.title) || "", detailEn: (en && en.detail) || "", impactEn: (en && en.impact) || "", fixEn: (en && en.fix) || "", evidenceEn: (en && en.evidence) || "" });

function tlsProbe(hostname, version) {
  return new Promise((resolve) => {
    let done = false; const finish = (v) => { if (!done) { done = true; resolve(v); } };
    (async () => { try {
      const resolved = await resolvePublic(hostname);
      if (!resolved) return finish({ supported: false });
      const socket = tls.connect({ host: resolved.ip, port: 443, servername: hostname, timeout: 4000, minVersion: version, maxVersion: version, rejectUnauthorized: false, ALPNProtocols: ["http/1.1"] }, () => {
        const c = socket.getCipher(); const cert = socket.getPeerCertificate(true);
        let kex = ""; try { const ek = socket.getEphemeralKeyInfo(); kex = (ek && (ek.name || ek.curveName)) || ""; } catch {}
        let chain = 0; let cur = cert; const seen = new Set();
        while (cur && cur.subject && !seen.has(cur.subject.CN + cur.serialNumber)) { seen.add(cur.subject.CN + cur.serialNumber); chain++; cur = cur.issuerCertificate; if (chain > 10) break; }
        socket.end(); finish({ supported: true, cipher: c, chain, kex });
      });
      socket.on("timeout", () => { socket.destroy(); finish({ supported: false }); });
      socket.on("error", () => finish({ supported: false }));
    } catch { finish({ supported: false }); } })();
  });
}
async function tlsDeepInfo(hostname) {
  const defs = [["TLS 1.3", "TLSv1.3"], ["TLS 1.2", "TLSv1.2"], ["TLS 1.1", "TLSv1.1"], ["TLS 1.0", "TLSv1"]];
  const versions = []; let cipher = null; let chain = null; let probed = false; let kex = "";
  const results = await Promise.all(defs.map(([name, v]) => tlsProbe(hostname, v).then((r) => ({ name, r }))));
  for (const { name, r } of results) {
    versions.push({ name, supported: !!r.supported });
    if (r.supported) { probed = true; if (!cipher && r.cipher) cipher = { name: r.cipher.name, version: r.cipher.version }; if (chain === null && r.chain) chain = r.chain; if (!kex && r.kex) kex = r.kex; }
  }
  return { probed, versions, cipher, chain, kex };
}

function certKeyInfo(hostname) {
  return new Promise((resolve) => {
    let done = false; const finish = (v) => { if (!done) { done = true; resolve(v); } };
    (async () => {
      const resolved = await resolvePublic(hostname);
      if (!resolved) return finish(null);
      try {
        let ocsp = false;
        const socket = tls.connect({ host: resolved.ip, port: 443, servername: hostname, timeout: 6000, rejectUnauthorized: false, requestOCSP: true, ALPNProtocols: ["http/1.1"] }, () => {
          setTimeout(() => {
            try {
              const c = socket.getPeerCertificate();
              let bits = null; let kind = ""; let curve = "";
              if (c && c.modulus) { kind = "RSA"; bits = Math.max(0, (c.modulus.replace(/^0+/, "").length * 4)); }
              else if (c && c.bits) { kind = "EC"; bits = c.bits; curve = c.asn1Curve || c.nistCurve || ""; }
              socket.end(); finish({ bits, kind, curve, ocsp });
            } catch { socket.end(); finish(null); }
          }, 350);
        });
        socket.on("OCSPResponse", () => { ocsp = true; });
        socket.on("timeout", () => { socket.destroy(); finish(null); });
        socket.on("error", () => finish(null));
      } catch { finish(null); }
    })();
  });
}
const scanJobs = new Map();
const refreshLast = {};
function refreshCooldown(name, ms) { const now = Date.now(); if (refreshLast[name] && now - refreshLast[name] < ms) return true; refreshLast[name] = now; return false; }
setInterval(() => {
  const now = Date.now();
  for (const [id, j] of scanJobs) if (j.status !== "berjalan" && j.finishedAt && now - j.finishedAt > 30 * 60e3) scanJobs.delete(id);
  db.sessions = db.sessions.filter((x) => new Date(x.expiresAt) > new Date());
  db.resets = db.resets.filter((x) => !x.used && new Date(x.expiresAt) > new Date());
  db.verifies = db.verifies.filter((x) => !x.used && new Date(x.expiresAt) > new Date());
  db.scans = db.scans.filter((x) => x.userId || (Date.now() - new Date(x.scannedAt).getTime()) < 30 * 86400e3);
  saveDb();
}, 3600e3);
function pubId() { const chars = "abcdefghjkmnpqrstuvwxyz23456789"; let out = ""; const buf = crypto.randomBytes(14); for (let i = 0; i < 14; i++) out += chars[buf[i] % chars.length]; return out; }
async function dohA(name) {
  try {
    const r = await requestRaw("https://dns.google/resolve?name=" + encodeURIComponent(name) + "&type=A", { timeout: 6000 });
    if (!r.error && r.body) {
      const j = JSON.parse(r.body);
      return (j.Answer || []).filter((a) => a.type === 1).map((a) => a.data);
    }
  } catch {}
  try { return await dns.resolve4(name); }
  catch (e) { if (e && (e.code === "ENOTFOUND" || e.code === "ENODATA")) return []; return null; }
}
async function sendWebhook(user, payload) {
  if (!user || !user.webhookUrl) return false;
  try {
    const g = await guardUrl(user.webhookUrl);
    if (g.error) return false;
    const u = new URL(user.webhookUrl);
    const body = JSON.stringify(payload);
    const lib = u.protocol === "https:" ? https : http;
    const status = await new Promise((resolve) => {
      const r = lib.request({
        hostname: u.hostname, port: u.port ? Number(u.port) : (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search, method: "POST", servername: u.hostname,
        lookup: pinnedLookup(g.ip, g.family), timeout: 6000,
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), "User-Agent": "SIAP-Aman-Webhook/1.0" }
      }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode || 0)); });
      r.on("timeout", () => { r.destroy(); resolve(0); });
      r.on("error", () => resolve(0));
      r.end(body);
    });
    return status >= 200 && status < 300;
  } catch { return false; }
}
function badgeSvg(score, grade) {
  const colors = { A: "#0d7a34", B: "#2e9e4f", C: "#b4780a", D: "#d35400", E: "#b3261e" };
  const c = colors[grade] || "#666";
  const right = (score + " · " + grade); const rw = Math.max(52, right.length * 8 + 16); const lw = 86; const W = lw + rw;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="28" role="img" aria-label="SIAP Aman: ${score}/100 (${grade})"><rect width="${W}" height="28" rx="6" fill="#1c221f"/><rect x="${lw}" width="${rw}" height="28" rx="6" fill="${c}"/><rect x="${lw}" width="10" height="28" fill="${c}"/><text x="${lw/2}" y="19" text-anchor="middle" font-family="Verdana,sans-serif" font-size="12" fill="#f0f5f2">SIAP Aman</text><text x="${lw + rw/2}" y="19" text-anchor="middle" font-family="Verdana,sans-serif" font-size="12" font-weight="bold" fill="#ffffff">${right}</text></svg>`;
}
async function runScan(job) {
  const setStep = (i, label) => { job.stepIndex = i; job.stepLabel = label; job.percent = Math.round((i / job.steps.length) * 100); };
  let urlStr = String(job.target || "").trim();
  if (!/^https?:\/\//i.test(urlStr)) urlStr = "https://" + urlStr;
  let u;
  try { u = new URL(urlStr); } catch { job.status = "gagal"; job.error = "Alamat situs tidak valid."; return; }
  u.username = ""; u.password = ""; u.search = ""; u.hash = "";
  const hostBare = u.hostname.toLowerCase().replace(/^\[|\]$/g, ""); const host = net.isIP(hostBare) === 6 ? "[" + hostBare + "]" : hostBare;
  const displayTarget = u.toString();
  const findings = [];
  const cancelled = () => job.cancelled;
  job.deadline = Date.now() + 100000;
  const timeLeft = () => Date.now() < job.deadline;
  const budgetTimeout = (max) => { const left = job.deadline - Date.now(); return left <= 0 ? 0 : Math.max(800, Math.min(max, left)); };
  const skipInfo = (id, title, titleEn) => findings.push(finding(id, title, "info", "-", "Tidak dinilai karena situs tidak terjangkau atau batas waktu pemeriksaan tercapai.", "", "", "Pemeriksaan dilewati agar hasil tetap jujur.", { title: titleEn, detail: "Not assessed because the site was unreachable or the scan time budget was reached.", evidence: "Check skipped to keep the result honest." }));

  setStep(0, "Koneksi HTTPS");
  const httpsRes = await requestRaw("https://" + host + (u.pathname || "/"));
  if (cancelled()) return;
  if (httpsRes.error) findings.push(finding("https", "Koneksi HTTPS", "gagal", "tinggi", "HTTPS tidak bisa diakses: " + httpsRes.error, "Pengunjung tidak mendapat koneksi terenkripsi.", "Aktifkan HTTPS dengan sertifikat TLS yang valid.", "GET https://" + host + "/\n→ " + httpsRes.error, { title: "HTTPS Connection", detail: "HTTPS is unreachable: " + httpsRes.error, impact: "Visitors do not get an encrypted connection.", fix: "Enable HTTPS with a valid TLS certificate." }));
  else findings.push(finding("https", "Koneksi HTTPS", "lolos", "-", "HTTPS merespons dengan status " + httpsRes.status + ".", "", "", "GET https://" + host + "/\n→ " + httpsRes.status, { title: "HTTPS Connection", detail: "HTTPS responded with status " + httpsRes.status + "." }));

  setStep(1, "Pengalihan HTTP ke HTTPS");
  const httpRes = await requestRaw("http://" + host + "/");
  if (cancelled()) return;
  const httpFinal = httpRes.finalUrl || "";
  const chainText = (httpRes.chain || []).map((c) => c.url + " → " + c.status).join("\n");
  const reachable = !(httpsRes.error && httpRes.error);
  if (!httpRes.error && httpFinal.startsWith("https://")) findings.push(finding("redirect", "Pengalihan HTTP ke HTTPS", "lolos", "-", "HTTP otomatis dialihkan ke HTTPS.", "", "", chainText, { title: "HTTP to HTTPS Redirect", detail: "HTTP is automatically redirected to HTTPS." }));
  else findings.push(finding("redirect", "Pengalihan HTTP ke HTTPS", "gagal", "tinggi", "HTTP tidak dialihkan ke HTTPS" + (httpRes.error ? " (" + httpRes.error + ")" : " (berhenti di " + httpFinal + ")") + ".", "Data pengunjung bisa disadap atau diubah di tengah jalan (man-in-the-middle).", "Atur server agar semua permintaan HTTP dialihkan permanen (301) ke HTTPS.", chainText || ("GET http://" + host + "/\n→ " + (httpRes.error || httpRes.status)), { title: "HTTP to HTTPS Redirect", detail: "HTTP is not redirected to HTTPS" + (httpRes.error ? " (" + httpRes.error + ")" : " (stops at " + httpFinal + ")") + ".", impact: "Visitor data can be intercepted or altered in transit (man-in-the-middle).", fix: "Configure the server to permanently redirect (301) all HTTP requests to HTTPS." }));

  setStep(2, "Sertifikat TLS");
  const cert = await certInfo(hostBare);
  const tlsDeep = await tlsDeepInfo(hostBare);
  if (cancelled()) return;
  const fmtTgl = (v, en) => { const d = new Date(v); if (isNaN(d)) return v; try { return d.toLocaleDateString(en ? "en-US" : "id-ID", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }); } catch { return v; } };
  const certEv = cert ? ("Penerbit: " + cert.issuer + "\nBerlaku: " + fmtTgl(cert.validFrom) + " s.d. " + fmtTgl(cert.validTo)) : "Koneksi TLS ke " + host + ":443 gagal dibaca.";
  const certEvEn = cert ? ("Issuer: " + cert.issuer + "\nValid: " + fmtTgl(cert.validFrom, 1) + " to " + fmtTgl(cert.validTo, 1)) : "TLS connection to " + host + ":443 could not be read.";
  if (cert && cert.daysLeft < 0) findings.push(finding("tls", "Sertifikat TLS Kedaluwarsa", "gagal", "tinggi", "Sertifikat dari " + cert.issuer + " sudah kedaluwarsa " + Math.abs(cert.daysLeft) + " hari lalu.", "Browser menampilkan peringatan keamanan dan pengunjung tidak bisa percaya koneksi ini.", "Perpanjang sertifikat sekarang dan aktifkan perpanjangan otomatis.", certEv, { title: "TLS Certificate Expired", detail: "The certificate from " + cert.issuer + " expired " + Math.abs(cert.daysLeft) + " days ago.", impact: "Browsers show security warnings and visitors cannot trust this connection.", fix: "Renew the certificate now and enable automatic renewal.", evidence: certEvEn }));
  else if (cert && cert.chainValid === false) findings.push(finding("tls", "Sertifikat TLS Tidak Tepercaya", "gagal", "tinggi", cert.selfSigned ? "Sertifikat ditandatangani sendiri (self-signed), bukan oleh otoritas tepercaya." : "Rantai kepercayaan sertifikat tidak valid menurut pemeriksaan langsung.", "Browser menolak koneksi atau menampilkan peringatan; enkripsi tidak bisa dipercaya.", "Pasang sertifikat dari otoritas tepercaya (mis. Let's Encrypt) dengan rantai lengkap.", certEv, { title: "Untrusted TLS Certificate", detail: cert.selfSigned ? "The certificate is self-signed, not issued by a trusted authority." : "The certificate chain failed direct validation.", impact: "Browsers reject the connection or show warnings; encryption cannot be trusted.", fix: "Install a certificate from a trusted authority (e.g. Let's Encrypt) with a complete chain.", evidence: certEvEn }));
  else if (cert && cert.hostValid === false) findings.push(finding("tls", "Sertifikat TLS Salah Domain", "gagal", "tinggi", "Sertifikat yang disajikan tidak cocok untuk domain " + host + ".", "Browser menampilkan peringatan nama tidak cocok; pengunjung bisa mengira situs palsu.", "Terbitkan sertifikat yang mencakup nama domain ini persis.", certEv, { title: "TLS Certificate Name Mismatch", detail: "The served certificate does not match the domain " + host + ".", impact: "Browsers show name-mismatch warnings; visitors may think the site is fake.", fix: "Issue a certificate covering this exact hostname.", evidence: certEvEn }));
  else if (cert && cert.source === "ct") findings.push(finding("tls", "Sertifikat TLS", "peringatan", "rendah", "Sertifikat dibaca dari catatan publik (berlaku sampai " + cert.validTo + ", " + cert.daysLeft + " hari lagi) karena koneksi TLS langsung gagal.", "Sertifikat yang benar-benar dipasang server belum terbukti sama dengan catatan publik.", "Pastikan port 443 terbuka dan sertifikat terpasang benar.", certEv, { title: "TLS Certificate", detail: "Certificate read from public records (valid until " + cert.validTo + ", " + cert.daysLeft + " days left) because the direct TLS connection failed.", impact: "The certificate actually served is not proven to match public records.", fix: "Make sure port 443 is open and the certificate is installed correctly.", evidence: certEvEn }));
  else if (cert && cert.daysLeft > 14) findings.push(finding("tls", "Sertifikat TLS", "lolos", "-", "Sertifikat dari " + cert.issuer + " valid (rantai tepercaya, nama cocok), berlaku sampai " + cert.validTo + " (" + cert.daysLeft + " hari lagi).", "", "", certEv, { title: "TLS Certificate", detail: "Certificate from " + cert.issuer + " is valid (trusted chain, name matches), valid until " + cert.validTo + " (" + cert.daysLeft + " days left).", evidence: certEvEn }));
  else if (cert) findings.push(finding("tls", "Sertifikat TLS", "peringatan", "sedang", "Sertifikat dari " + cert.issuer + " akan kedaluwarsa dalam " + cert.daysLeft + " hari.", "Situs bisa menampilkan peringatan keamanan ke pengunjung.", "Perpanjang sertifikat dan aktifkan perpanjangan otomatis.", certEv, { title: "TLS Certificate", detail: "Certificate from " + cert.issuer + " expires in " + cert.daysLeft + " days.", impact: "The site may show security warnings to visitors.", fix: "Renew the certificate and enable automatic renewal.", evidence: certEvEn }));
  else findings.push(finding("tls", "Sertifikat TLS", "gagal", "tinggi", "Sertifikat TLS tidak bisa dibaca.", "Koneksi aman tidak bisa dipastikan.", "Pasang sertifikat TLS yang valid dari otoritas tepercaya.", certEv, { title: "TLS Certificate", detail: "The TLS certificate could not be read.", impact: "A secure connection cannot be verified.", fix: "Install a valid TLS certificate from a trusted authority.", evidence: certEvEn }));
  if (cert && cert.chainValid !== false && cert.daysLeft <= 60 && cert.daysLeft > 14) findings.push(finding("tlsexpiring", "Sertifikat Hampir Kedaluwarsa", "peringatan", "rendah", "Sertifikat kedaluwarsa dalam " + cert.daysLeft + " hari.", "Bila lupa diperpanjang, pengunjung melihat peringatan keamanan.", "Aktifkan perpanjangan otomatis (ACME). Umur sertifikat publik memendek bertahap — maks 200 hari sejak Mar 2026, 100 hari Mar 2027, 47 hari Mar 2029 — sehingga perpanjangan manual makin berisiko.", "Berlaku sampai: " + cert.validTo, { title: "Certificate Expiring Soon", detail: "The certificate expires in " + cert.daysLeft + " days.", impact: "If renewal is forgotten, visitors will see a security warning.", fix: "Enable automatic renewal (ACME). Public certificate lifetimes are shrinking — max 200 days from Mar 2026, 100 days Mar 2027, 47 days Mar 2029 — so manual renewal is increasingly risky.", evidence: "Valid until: " + cert.validTo }));
  if (cert && cert.validFrom && cert.validTo) { const lifeDays = Math.round((new Date(cert.validTo) - new Date(cert.validFrom)) / 86400000); if (lifeDays > 200) findings.push(finding("tlsexpiring", "Umur Sertifikat Panjang", "info", "-", "Sertifikat ini berumur " + lifeDays + " hari. Standar baru (SC-081) membatasi umur sertifikat publik: maks 200 hari sejak Mar 2026, 100 hari Mar 2027, dan 47 hari Mar 2029.", "Sertifikat berumur panjang tidak akan bisa diterbitkan lagi; tanpa otomatisasi, perpanjangan manual berisiko terlewat.", "Siapkan perpanjangan otomatis (ACME) sejak sekarang agar transisi ke sertifikat 47 hari tidak mengganggu.", "Berlaku: " + cert.validFrom + " s.d. " + cert.validTo + " (" + lifeDays + " hari)", { title: "Long Certificate Lifetime", detail: "This certificate's lifetime is " + lifeDays + " days. The new standard (SC-081) caps public certificate lifetimes: max 200 days from Mar 2026, 100 days Mar 2027, and 47 days Mar 2029.", impact: "Long-lived certificates will no longer be issuable; without automation, manual renewal risks being missed.", fix: "Set up automatic renewal (ACME) now so the move to 47-day certificates is smooth.", evidence: "Valid: " + cert.validFrom + " to " + cert.validTo + " (" + lifeDays + " days)" })); }
  if (tlsDeep && tlsDeep.probed) {
    const oldOnes = tlsDeep.versions.filter((v) => v.supported && (v.name === "TLS 1.0" || v.name === "TLS 1.1")).map((v) => v.name);
    if (oldOnes.length) findings.push(finding("tlsold", "Versi TLS Lama Masih Aktif", "gagal", "sedang", oldOnes.join(" dan ") + " masih diterima server.", "Protokol lama punya kelemahan kriptografi yang diketahui.", "Matikan TLS 1.0 dan 1.1; pakai TLS 1.2 dan 1.3 saja.", tlsDeep.versions.map((v) => v.name + ": " + (v.supported ? "didukung" : "tidak")).join("\n"), { title: "Old TLS Versions Still Active", detail: oldOnes.join(" and ") + " are still accepted by the server.", impact: "Old protocols have known cryptographic weaknesses.", fix: "Disable TLS 1.0 and 1.1; use TLS 1.2 and 1.3 only.", evidence: tlsDeep.versions.map((v) => v.name + ": " + (v.supported ? "supported" : "no")).join("\n") }));
    else findings.push(finding("tlsold", "Versi TLS", "lolos", "-", "Hanya TLS 1.2/1.3 yang diterima.", "", "", tlsDeep.versions.map((v) => v.name + ": " + (v.supported ? "didukung" : "tidak")).join("\n"), { title: "TLS Versions", detail: "Only TLS 1.2/1.3 are accepted.", evidence: tlsDeep.versions.map((v) => v.name + ": " + (v.supported ? "supported" : "no")).join("\n") }));
    if (tlsDeep.cipher) {
      const weak = /3DES|RC4|NULL|EXPORT|MD5|DES-CBC/i.test(tlsDeep.cipher.name || "");
      if (weak) findings.push(finding("tlscipher", "Cipher TLS Lemah", "peringatan", "sedang", "Cipher ternegosiasi lemah: " + tlsDeep.cipher.name + ".", "Enkripsi lebih mudah dipecahkan penyerang.", "Gunakan cipher modern AES-GCM atau ChaCha20-Poly1305.", "Cipher: " + tlsDeep.cipher.name + "\nProtokol: " + tlsDeep.cipher.version, { title: "Weak TLS Cipher", detail: "Negotiated cipher is weak: " + tlsDeep.cipher.name + ".", impact: "Encryption is easier for attackers to break.", fix: "Use modern ciphers such as AES-GCM or ChaCha20-Poly1305.", evidence: "Cipher: " + tlsDeep.cipher.name + "\nProtocol: " + tlsDeep.cipher.version }));
      else { const pqc = /MLKEM|Kyber/i.test(tlsDeep.kex || ""); findings.push(finding("tlscipher", "Cipher TLS", "lolos", "-", "Cipher modern: " + tlsDeep.cipher.name + "." + (pqc ? " Pertukaran kunci pasca-kuantum (" + tlsDeep.kex + ") aktif." : ""), "", pqc ? "" : "Pertimbangkan mengaktifkan pertukaran kunci pasca-kuantum (X25519MLKEM768) bila platform mendukungnya.", "Cipher: " + tlsDeep.cipher.name + "\nProtokol: " + tlsDeep.cipher.version + (tlsDeep.kex ? "\nPertukaran kunci: " + tlsDeep.kex + (pqc ? " (pasca-kuantum)" : " (belum pasca-kuantum)") : ""), { title: "TLS Cipher", detail: "Modern cipher: " + tlsDeep.cipher.name + "." + (pqc ? " Post-quantum key exchange (" + tlsDeep.kex + ") is active." : ""), fix: pqc ? "" : "Consider enabling post-quantum key exchange (X25519MLKEM768) if your platform supports it.", evidence: "Cipher: " + tlsDeep.cipher.name + "\nProtocol: " + tlsDeep.cipher.version + (tlsDeep.kex ? "\nKey exchange: " + tlsDeep.kex + (pqc ? " (post-quantum)" : " (not post-quantum yet)") : "") })); }
    }
  }

  setStep(3, "Header keamanan");
  const h = httpsRes.headers || {};
  const has = (n) => typeof h[n] === "string" && h[n].length > 0;
  const ev = (n) => has(n) ? (n + ": " + h[n]) : ("Header " + n + " tidak ditemukan pada respons.");
  if (has("strict-transport-security")) {
    const mAge = Number((/max-age\s*=\s*(\d+)/i.exec(h["strict-transport-security"]) || [])[1] || 0);
    if (mAge >= 15552000) findings.push(finding("hsts", "Strict-Transport-Security (HSTS)", "lolos", "-", "Header HSTS terpasang dengan max-age " + mAge + " detik.", "", "", ev("strict-transport-security"), { title: "Strict-Transport-Security (HSTS)", detail: "HSTS header is set with max-age " + mAge + " seconds." }));
    else findings.push(finding("hsts", "Strict-Transport-Security (HSTS)", "peringatan", "sedang", "HSTS terpasang tetapi max-age hanya " + mAge + " detik (di bawah 180 hari).", "Perlindungan HSTS cepat kedaluwarsa sehingga browser bisa kembali turun ke HTTP.", "Naikkan max-age menjadi minimal 31536000 dan tambahkan includeSubDomains.", ev("strict-transport-security"), { title: "Strict-Transport-Security (HSTS)", detail: "HSTS is set but max-age is only " + mAge + " seconds (below 180 days).", impact: "HSTS protection expires quickly, so browsers may fall back to HTTP.", fix: "Raise max-age to at least 31536000 and add includeSubDomains." }));
  }
  else findings.push(finding("hsts", "Strict-Transport-Security (HSTS)", "gagal", "sedang", "Header HSTS tidak ditemukan.", "Browser tidak dipaksa selalu memakai HTTPS, sehingga koneksi bisa diturunkan ke HTTP.", "Tambahkan header Strict-Transport-Security: max-age=31536000; includeSubDomains.", ev("strict-transport-security"), { title: "Strict-Transport-Security (HSTS)", detail: "HSTS header not found.", impact: "Browsers are not forced to always use HTTPS, so connections can be downgraded to HTTP.", fix: "Add the header Strict-Transport-Security: max-age=31536000; includeSubDomains." }));
  if (has("content-security-policy")) findings.push(finding("csp", "Content-Security-Policy (CSP)", "lolos", "-", "Header CSP terpasang.", "", "", ev("content-security-policy"), { title: "Content-Security-Policy (CSP)", detail: "CSP header is set." }));
  else findings.push(finding("csp", "Content-Security-Policy (CSP)", "peringatan", "sedang", "Header CSP tidak ditemukan.", "Perlindungan terhadap serangan suntik skrip (XSS) lebih lemah.", "Tambahkan Content-Security-Policy yang membatasi sumber skrip dan konten.", ev("content-security-policy"), { title: "Content-Security-Policy (CSP)", detail: "CSP header not found.", impact: "Protection against script injection (XSS) is weaker.", fix: "Add a Content-Security-Policy that restricts script and content sources." }));
  const xfo = (h["x-frame-options"] || "").toLowerCase();
  const csp = (h["content-security-policy"] || "").toLowerCase();
  const faVal = ((/frame-ancestors\s+([^;]+)/.exec(csp) || [])[1] || "").trim();
  const faOk = faVal && !/(^|\s)\*(\s|$)/.test(faVal);
  if (xfo.includes("deny") || xfo.includes("sameorigin") || faOk) findings.push(finding("clickjacking", "Perlindungan Clickjacking", "lolos", "-", "Perlindungan frame terpasang.", "", "", ev("x-frame-options"), { title: "Clickjacking Protection", detail: "Frame protection is set." }));
  else if (faVal) findings.push(finding("clickjacking", "Perlindungan Clickjacking", "gagal", "sedang", "frame-ancestors bernilai * sehingga semua situs boleh membingkai halaman ini.", "Situs bisa dijebak di dalam situs lain untuk menipu klik pengguna.", "Ganti frame-ancestors menjadi 'self' atau daftar domain tepercaya.", "Content-Security-Policy: " + h["content-security-policy"], { title: "Clickjacking Protection", detail: "frame-ancestors is * so any site may frame this page.", impact: "The site can be framed inside another site to trick user clicks.", fix: "Change frame-ancestors to 'self' or a trusted-domain list.", evidence: "Content-Security-Policy: " + h["content-security-policy"] }));
  else findings.push(finding("clickjacking", "Perlindungan Clickjacking", "gagal", "sedang", "Tidak ada X-Frame-Options atau frame-ancestors.", "Situs bisa dijebak di dalam situs lain untuk menipu klik pengguna.", "Tambahkan X-Frame-Options: SAMEORIGIN atau CSP frame-ancestors 'self'.", ev("x-frame-options"), { title: "Clickjacking Protection", detail: "No X-Frame-Options or frame-ancestors.", impact: "The site can be framed inside another site to trick user clicks.", fix: "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'." }));
  if ((h["x-content-type-options"] || "").toLowerCase().includes("nosniff")) findings.push(finding("xcto", "X-Content-Type-Options", "lolos", "-", "nosniff terpasang.", "", "", ev("x-content-type-options"), { title: "X-Content-Type-Options", detail: "nosniff is set." }));
  else findings.push(finding("xcto", "X-Content-Type-Options", "gagal", "rendah", "Header X-Content-Type-Options tidak ditemukan.", "Browser bisa menebak tipe berkas secara keliru (MIME sniffing).", "Tambahkan X-Content-Type-Options: nosniff.", ev("x-content-type-options"), { title: "X-Content-Type-Options", detail: "X-Content-Type-Options header not found.", impact: "Browsers may guess file types incorrectly (MIME sniffing).", fix: "Add X-Content-Type-Options: nosniff." }));
  const refPol = (h["referrer-policy"] || "").toLowerCase();
  if (refPol && !/unsafe-url|no-referrer-when-downgrade/.test(refPol)) findings.push(finding("referrer", "Referrer-Policy", "lolos", "-", "Referrer-Policy terpasang (" + refPol + ").", "", "", ev("referrer-policy"), { title: "Referrer-Policy", detail: "Referrer-Policy is set (" + refPol + ")." }));
  else if (refPol) findings.push(finding("referrer", "Referrer-Policy", "peringatan", "rendah", "Referrer-Policy bernilai " + refPol + " yang membocorkan alamat halaman penuh.", "Alamat halaman (termasuk parameter sensitif) bisa bocor ke situs lain.", "Ganti menjadi strict-origin-when-cross-origin.", ev("referrer-policy"), { title: "Referrer-Policy", detail: "Referrer-Policy is " + refPol + ", which leaks full page URLs.", impact: "Page URLs (including sensitive parameters) can leak to other sites.", fix: "Change it to strict-origin-when-cross-origin." }));
  else findings.push(finding("referrer", "Referrer-Policy", "peringatan", "rendah", "Header Referrer-Policy tidak ditemukan.", "Alamat halaman bisa bocor ke situs lain.", "Tambahkan Referrer-Policy: strict-origin-when-cross-origin.", ev("referrer-policy"), { title: "Referrer-Policy", detail: "Referrer-Policy header not found.", impact: "Page URLs can leak to other sites.", fix: "Add Referrer-Policy: strict-origin-when-cross-origin." }));
  if (has("permissions-policy")) findings.push(finding("permissions", "Permissions-Policy", "lolos", "-", "Permissions-Policy terpasang.", "", "", ev("permissions-policy"), { title: "Permissions-Policy", detail: "Permissions-Policy is set." }));
  else findings.push(finding("permissions", "Permissions-Policy", "peringatan", "rendah", "Header Permissions-Policy tidak ditemukan.", "Fitur sensitif browser (kamera, mikrofon, lokasi) tidak dibatasi secara eksplisit.", "Tambahkan Permissions-Policy yang mematikan fitur yang tidak dipakai.", ev("permissions-policy"), { title: "Permissions-Policy", detail: "Permissions-Policy header not found.", impact: "Sensitive browser features (camera, microphone, location) are not explicitly restricted.", fix: "Add a Permissions-Policy disabling unused features." }));
  const leaks = [];
  if (/\d/.test(h["server"] || "")) leaks.push("Server: " + h["server"]);
  if (h["x-powered-by"]) leaks.push("X-Powered-By: " + h["x-powered-by"]);
  if (leaks.length) findings.push(finding("techleak", "Bocoran Versi Teknologi", "peringatan", "rendah", "Versi teknologi terbaca: " + leaks.join(", "), "Penyerang lebih mudah mencari celah yang cocok dengan versi tersebut.", "Sembunyikan nomor versi pada header Server dan X-Powered-By.", "Server: " + (h["server"] || "-") + "\nX-Powered-By: " + (h["x-powered-by"] || "-"), { title: "Technology Version Leak", detail: "Technology versions are exposed: " + leaks.join(", "), impact: "Attackers can more easily find flaws matching those versions.", fix: "Hide version numbers in the Server and X-Powered-By headers." }));
  else findings.push(finding("techleak", "Bocoran Versi Teknologi", "lolos", "-", "Tidak ada nomor versi teknologi yang bocor.", "", "", "Server: " + (h["server"] || "(tidak dikirim)") + "\nX-Powered-By: " + (h["x-powered-by"] || "(tidak dikirim)"), { title: "Technology Version Leak", detail: "No technology version numbers are exposed.", evidence: "Server: " + (h["server"] || "(not sent)") + "\nX-Powered-By: " + (h["x-powered-by"] || "(not sent)") }));
  if (cancelled()) return;

  setStep(4, "Cookie & security.txt");
  const httpsCookies = [...(h["set-cookie"] || []), ...(httpsRes.chainCookies || [])];
  const httpCookies = [...(((httpRes && httpRes.headers) || {})["set-cookie"] || []), ...((httpRes && httpRes.chainCookies) || [])];
  const cookies = httpsCookies.length ? httpsCookies : httpCookies;
  const cookiesFromHttp = !httpsCookies.length && httpCookies.length > 0;
  const cookieEvidence = cookies.map((c) => { const parts = String(c).split(";"); const first = parts[0] || ""; const eq = first.indexOf("="); const nm = (eq >= 0 ? first.slice(0, eq) : first).trim(); return nm + "=•••" + (parts.length > 1 ? ";" + parts.slice(1).join(";") : ""); }).join("\n") + (cookiesFromHttp ? "\n(Cookie dibaca dari respons HTTP karena HTTPS tidak mengirim cookie.)" : "");
  if (!cookies.length) findings.push(finding("cookie", "Keamanan Cookie", "info", "-", "Tidak ada cookie yang dikirim pada respons awal, jadi tidak dinilai.", "", "", "Respons tidak memuat header Set-Cookie.", { title: "Cookie Security", detail: "No cookies were sent in the initial response, so this was not assessed.", evidence: "The response contains no Set-Cookie header." }));
  else {
    const bad = cookies.filter((c) => !/secure/i.test(c) || !/httponly/i.test(c));
    if (bad.length) findings.push(finding("cookie", "Keamanan Cookie", "peringatan", "sedang", bad.length + " dari " + cookies.length + " cookie tidak memakai Secure dan/atau HttpOnly.", "Cookie bisa dicuri lewat koneksi tidak aman atau skrip jahat.", "Pasang bendera Secure, HttpOnly, dan SameSite pada cookie.", cookieEvidence, { title: "Cookie Security", detail: bad.length + " of " + cookies.length + " cookies do not use Secure and/or HttpOnly.", impact: "Cookies can be stolen over insecure connections or by malicious scripts.", fix: "Set the Secure, HttpOnly, and SameSite flags on cookies." }));
    else findings.push(finding("cookie", "Keamanan Cookie", "lolos", "-", "Semua cookie memakai Secure dan HttpOnly.", "", "", cookieEvidence, { title: "Cookie Security", detail: "All cookies use Secure and HttpOnly." }));
  }
  const sec = await req2("https://" + host + "/.well-known/security.txt", { timeout: 7000, bodyCap: 32768 });
  const secBody = sec.body || "";
  const secValid = sec.status === 200 && /^contact\s*:/im.test(secBody) && /^expires\s*:/im.test(secBody);
  if (secValid) findings.push(finding("securitytxt", "Berkas security.txt", "lolos", "-", "Berkas security.txt ditemukan dengan kontak dan masa berlaku.", "", "", "GET https://" + host + "/.well-known/security.txt\n→ 200 (Contact & Expires ada)", { title: "security.txt File", detail: "security.txt file found with contact and expiry.", evidence: "GET https://" + host + "/.well-known/security.txt\n→ 200 (Contact & Expires present)" }));
  else if (sec.status === 200) findings.push(finding("securitytxt", "Berkas security.txt", "peringatan", "rendah", "Berkas security.txt ada tetapi isinya tidak valid (Contact/Expires tidak ditemukan).", "Peneliti keamanan tidak punya jalur kontak resmi yang bisa dipercaya.", "Isi security.txt dengan baris Contact: dan Expires: sesuai RFC 9116.", "GET https://" + host + "/.well-known/security.txt\n→ 200 (isi tidak valid)", { title: "security.txt File", detail: "security.txt exists but its content is invalid (Contact/Expires not found).", impact: "Security researchers have no trustworthy official contact channel.", fix: "Fill security.txt with Contact: and Expires: lines per RFC 9116.", evidence: "GET https://" + host + "/.well-known/security.txt\n→ 200 (invalid content)" }));
  else findings.push(finding("securitytxt", "Berkas security.txt", "peringatan", "rendah", "Berkas security.txt tidak ditemukan.", "Peneliti keamanan tidak punya jalur kontak resmi untuk melaporkan temuan.", "Buat berkas /.well-known/security.txt berisi kontak tim keamanan.", "GET https://" + host + "/.well-known/security.txt\n→ " + (sec.error || sec.status), { title: "security.txt File", detail: "security.txt file not found.", impact: "Security researchers have no official contact channel to report findings.", fix: "Create /.well-known/security.txt with the security team contact." }));
  if (cancelled()) return;

  setStep(5, "Paparan & konten");
  const base = "https://" + host;
  let skipHttp = !reachable;
  const home = skipHttp ? { body: "", finalUrl: "" } : await req2(base + (u.pathname || "/"));
  const homeBody = home.body || "";
  if (home.error) skipHttp = true;
  // Garis dasar soft-404: respons untuk jalur yang pasti tidak ada
  let baseline = null;
  if (!skipHttp) {
    const br = await req2(base + "/siap-aman-tidak-ada-" + Math.random().toString(36).slice(2, 10), { follow: false, timeout: budgetTimeout(7000), bodyCap: 65536 });
    baseline = { status: br.status, body: br.body || "", hash: sha256(br.body || "") };
  }
  const sameAsBaseline = (r) => !!(baseline && r && r.status === baseline.status && sha256(r.body || "") === baseline.hash);
  // Berkas sensitif terbuka (verifikasi isi, bukan status saja)
  const sensSignatures = {
    "/.env": (b) => /(^|\n)\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/.test(b) && !/<html/i.test(b),
    "/.env.bak": (b) => /(^|\n)\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/.test(b) && !/<html/i.test(b),
    "/.git/config": (b) => /\[core\]/.test(b),
    "/.git/HEAD": (b) => /^ref:\s+refs\//.test(b.trim()),
    "/.svn/entries": (b) => /^\d+\s*\n/.test(b) || /svn:/.test(b),
    "/backup.zip": (b, r) => /zip|octet-stream/i.test((r.headers && r.headers["content-type"]) || "") && Number((r.headers && r.headers["content-length"]) || 0) > 0,
    "/backup.sql": (b) => /CREATE TABLE|INSERT INTO|mysqldump|-- MySQL dump/i.test(b),
    "/database.sql": (b) => /CREATE TABLE|INSERT INTO|mysqldump|-- MySQL dump/i.test(b),
    "/db.sql": (b) => /CREATE TABLE|INSERT INTO|mysqldump|-- MySQL dump/i.test(b),
    "/wp-config.php.bak": (b) => /DB_NAME|DB_PASSWORD|table_prefix/.test(b),
    "/config.php.bak": (b) => /<\?php|DB_|password/i.test(b) && !/<html/i.test(b),
    "/phpinfo.php": (b) => /phpinfo\(\)|PHP Version/i.test(b),
    "/info.php": (b) => /phpinfo\(\)|PHP Version/i.test(b),
    "/.DS_Store": (b, r) => /octet-stream/i.test((r.headers && r.headers["content-type"]) || "") && Number((r.headers && r.headers["content-length"]) || 0) > 0
  };
  const sensPaths = Object.keys(sensSignatures);
  if (!skipHttp && timeLeft()) {
    const exposedFound = [];
    const exposedProtected = [];
    await Promise.all(sensPaths.map(async (pth) => {
      const r = await req2(base + pth, { follow: false, timeout: budgetTimeout(7000), bodyCap: 16384 });
      if (r.status === 401 || r.status === 403) { exposedProtected.push(pth); return; }
      if (r.status !== 200 || sameAsBaseline(r)) return;
      if (sensSignatures[pth](r.body || "", r)) exposedFound.push(pth);
    }));
    if (exposedFound.length) findings.push(finding("exposed", "Berkas Sensitif Terbuka", "gagal", "tinggi", "Berkas sensitif bisa diakses publik dan isinya terbukti: " + exposedFound.join(", ") + ".", "Berkas seperti .env dan .git berisi kata sandi database dan kode sumber; penyerang bisa mengambil alih situs.", "Hapus berkas tersebut dari folder publik dan blokir akses ke berkas tersembunyi (dotfiles) di server.", exposedFound.map((x) => "GET " + base + x + "\n→ 200 (isi cocok tanda berkas sensitif)").join("\n"), { title: "Sensitive Files Exposed", detail: "Sensitive files are publicly accessible with verified content: " + exposedFound.join(", ") + ".", impact: "Files such as .env and .git contain database passwords and source code; attackers can take over the site.", fix: "Remove these files from the public folder and block access to dotfiles on the server.", evidence: exposedFound.map((x) => "GET " + base + x + "\n→ 200 (content matches sensitive-file signature)").join("\n") }));
    else findings.push(finding("exposed", "Berkas Sensitif Terbuka", "lolos", "-", "Tidak ada berkas sensitif umum yang terbuka publik." + (exposedProtected.length ? " Sebagian jalur menjawab 401/403 (terlindungi)." : ""), "", "", "Memeriksa " + sensPaths.length + " jalur sensitif dengan verifikasi isi → tidak ada yang terbukti terbuka.", { title: "Sensitive Files Exposed", detail: "No common sensitive files are publicly accessible." + (exposedProtected.length ? " Some paths answer 401/403 (protected)." : ""), evidence: "Checked " + sensPaths.length + " sensitive paths with content verification → none proven open." }));
  } else skipInfo("exposed", "Berkas Sensitif Terbuka", "Sensitive Files Exposed");
  if (cancelled()) return;
  // Daftar direktori terbuka
  const dirPaths = ["/uploads/", "/files/", "/backup/", "/images/", "/assets/"];
  if (!skipHttp && timeLeft()) {
    const dirFound = [];
    await Promise.all(dirPaths.map(async (pth) => {
      const r = await req2(base + pth, { timeout: budgetTimeout(7000), bodyCap: 65536 });
      if (r.status === 200 && /Index of \//i.test(r.body || "") && !sameAsBaseline(r)) dirFound.push(pth);
    }));
    if (dirFound.length) findings.push(finding("dirlist", "Daftar Direktori Terbuka", "gagal", "sedang", "Isi folder bisa dilihat siapa pun: " + dirFound.join(", ") + ".", "Penyerang bisa memanen berkas, cadangan, dan dokumen yang tidak sengaja terunggah.", "Matikan directory listing (autoindex) di server dan letakkan index.html kosong di folder publik.", dirFound.map((x) => "GET " + base + x + "\n→ 200 (Index of /)").join("\n"), { title: "Directory Listing Open", detail: "Folder contents can be viewed by anyone: " + dirFound.join(", ") + ".", impact: "Attackers can harvest files, backups, and documents uploaded by accident.", fix: "Disable directory listing (autoindex) on the server and place an empty index.html in public folders." }));
    else findings.push(finding("dirlist", "Daftar Direktori Terbuka", "lolos", "-", "Tidak ada folder umum yang menampilkan daftar isi.", "", "", "Memeriksa " + dirPaths.length + " folder umum → tidak ada daftar isi terbuka.", { title: "Directory Listing Open", detail: "No common folders expose a directory listing.", evidence: "Checked " + dirPaths.length + " common folders → no open listings." }));
  } else skipInfo("dirlist", "Daftar Direktori Terbuka", "Directory Listing Open");
  if (cancelled()) return;
  // Konten campuran: hanya sumber daya (bukan tautan <a>)
  if ((home.finalUrl || "").startsWith("https://")) {
    const subRes = [...homeBody.matchAll(/<(?:script|link|img|iframe|source|video|audio|embed|track)[^>]+(?:src|href)\s*=\s*["'](http:\/\/[^"']+)["']/gi)].map((m) => m[1]);
    const formRes = [...homeBody.matchAll(/<form[^>]+action\s*=\s*["'](http:\/\/[^"']+)["']/gi)].map((m) => m[1]);
    const cssRes = [...homeBody.matchAll(/url\(\s*["']?(http:\/\/[^"')]+)["']?\s*\)/gi)].map((m) => m[1]);
    const mixedUrls = [...subRes, ...formRes, ...cssRes].filter((x) => !/w3\.org|schema\.org/.test(x));
    if (mixedUrls.length) findings.push(finding("mixed", "Konten Campuran HTTP", "gagal", "sedang", "Halaman HTTPS memuat " + mixedUrls.length + " sumber daya lewat HTTP tidak aman.", "Sumber daya HTTP bisa diubah penyerang di tengah jalan meski halaman utama terenkripsi.", "Ganti semua alamat sumber daya menjadi HTTPS atau relatif protokol (//).", mixedUrls.slice(0, 6).join("\n"), { title: "Mixed HTTP Content", detail: "The HTTPS page loads " + mixedUrls.length + " resources over insecure HTTP.", impact: "HTTP resources can be altered by attackers in transit even though the main page is encrypted.", fix: "Change all resource URLs to HTTPS or protocol-relative (//)." }));
    else findings.push(finding("mixed", "Konten Campuran HTTP", "lolos", "-", "Semua sumber daya halaman dimuat lewat HTTPS.", "", "", "Tidak ditemukan sumber daya http:// pada halaman utama (tautan navigasi tidak dihitung).", { title: "Mixed HTTP Content", detail: "All page resources are loaded over HTTPS.", evidence: "No http:// subresources found on the homepage (navigation links not counted)." }));
  } else findings.push(finding("mixed", "Konten Campuran HTTP", "info", "-", "Tidak dinilai karena halaman utama tidak berakhir di HTTPS.", "", "", "Halaman utama tidak memakai HTTPS.", { title: "Mixed HTTP Content", detail: "Not assessed because the homepage does not end on HTTPS.", evidence: "The homepage does not use HTTPS." }));
  // Sidik jari CMS
  const genM = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(homeBody);
  let cmsName = ""; let cmsVer = "";
  if (/wp-content|wp-includes/i.test(homeBody)) cmsName = "WordPress";
  else if (/\/media\/system\/js|joomla/i.test(homeBody)) cmsName = "Joomla";
  else if (/drupal/i.test(homeBody)) cmsName = "Drupal";
  if (genM) { const g = genM[1]; const vm = /(\d+\.\d+(?:\.\d+)?)/.exec(g); if (!cmsName) cmsName = g.replace(/[\d.]+/g, "").trim(); cmsVer = vm ? vm[1] : ""; }
  if (cmsName && cmsVer) findings.push(finding("cms", "Versi CMS Terbuka", "peringatan", "rendah", "Situs memakai " + cmsName + " versi " + cmsVer + " yang terbaca publik.", "Penyerang bisa mencocokkan versi dengan celah yang sudah diketahui publik.", "Sembunyikan meta generator dan selalu perbarui CMS beserta plugin/tema.", "Generator: " + (genM ? genM[1] : cmsName + " " + cmsVer), { title: "CMS Version Exposed", detail: "The site runs " + cmsName + " version " + cmsVer + ", readable by the public.", impact: "Attackers can match the version against publicly known flaws.", fix: "Hide the generator meta and always update the CMS, plugins, and themes.", evidence: "Generator: " + (genM ? genM[1] : cmsName + " " + cmsVer) }));
  else if (cmsName) findings.push(finding("cms", "Sidik Jari CMS", "info", "-", "Situs terdeteksi memakai " + cmsName + " (versi tidak terbaca).", "CMS populer adalah target serangan otomatis; pembaruan rutin sangat penting.", "Pastikan CMS, plugin, dan tema selalu versi terbaru.", "Tanda " + cmsName + " ditemukan pada halaman utama.", { title: "CMS Fingerprint", detail: "The site appears to run " + cmsName + " (version not exposed).", impact: "Popular CMSs are targets of automated attacks; regular updates are essential.", fix: "Keep the CMS, plugins, and themes always up to date.", evidence: cmsName + " markers found on the homepage." }));
  else findings.push(finding("cms", "Sidik Jari CMS", "info", "-", "Tidak terdeteksi CMS populer dari halaman utama.", "", "", "Tidak ditemukan tanda WordPress/Joomla/Drupal.", { title: "CMS Fingerprint", detail: "No popular CMS detected from the homepage.", evidence: "No WordPress/Joomla/Drupal markers found." }));
  if (cancelled()) return;
  // CORS
  if (!skipHttp && timeLeft()) {
    const corsR = await req2(base + (u.pathname || "/"), { headers: { Origin: "https://contoh-jahat.example" }, timeout: budgetTimeout(7000), bodyCap: 0 });
    const acao = (corsR.headers && corsR.headers["access-control-allow-origin"]) || "";
    const acac = (corsR.headers && corsR.headers["access-control-allow-credentials"]) || "";
    if (acao === "https://contoh-jahat.example" || (acao === "*" && /true/i.test(acac))) findings.push(finding("cors", "CORS Terlalu Longgar", "gagal", "sedang", "Server mengizinkan situs asing membaca respons (Access-Control-Allow-Origin: " + acao + (acac ? ", kredensial diizinkan" : "") + ").", "Situs jahat bisa membaca data pengunjung yang sedang masuk ke situs ini.", "Batasi Access-Control-Allow-Origin hanya ke domain tepercaya; jangan pantulkan Origin sembarang.", "Origin: https://contoh-jahat.example\n→ Access-Control-Allow-Origin: " + acao + "\n→ Access-Control-Allow-Credentials: " + (acac || "(tidak ada)"), { title: "CORS Too Permissive", detail: "The server lets foreign sites read responses (Access-Control-Allow-Origin: " + acao + (acac ? ", credentials allowed" : "") + ").", impact: "Malicious sites can read data of visitors logged in to this site.", fix: "Restrict Access-Control-Allow-Origin to trusted domains only; never reflect arbitrary Origin values.", evidence: "Origin: https://contoh-jahat.example\n→ Access-Control-Allow-Origin: " + acao + "\n→ Access-Control-Allow-Credentials: " + (acac || "(none)") }));
    else if (acao === "*") findings.push(finding("cors", "CORS Terlalu Longgar", "peringatan", "rendah", "Access-Control-Allow-Origin: * (semua situs boleh membaca respons publik).", "Aman untuk data publik, berbahaya bila respons memuat data pengguna.", "Batasi ke domain tepercaya bila ada data pengguna pada respons.", "→ Access-Control-Allow-Origin: *", { title: "CORS Too Permissive", detail: "Access-Control-Allow-Origin: * (any site may read public responses).", impact: "Fine for public data, dangerous if responses contain user data.", fix: "Restrict to trusted domains if responses contain user data." }));
    else findings.push(finding("cors", "CORS Terlalu Longgar", "lolos", "-", "Situs asing tidak diizinkan membaca respons.", "", "", "Origin uji tidak dipantulkan server.", { title: "CORS Too Permissive", detail: "Foreign sites are not allowed to read responses.", evidence: "The test Origin was not reflected by the server." }));
  } else skipInfo("cors", "CORS Terlalu Longgar", "CORS Too Permissive");
  // Metode HTTP
  if (!skipHttp && timeLeft()) {
    const optR = await req2(base + (u.pathname || "/"), { method: "OPTIONS", timeout: budgetTimeout(7000), bodyCap: 0 });
    const allowH = ((optR.headers && (optR.headers.allow || optR.headers["access-control-allow-methods"])) || "").toUpperCase();
    const badMethods = ["TRACE", "PUT", "DELETE", "CONNECT"].filter((m) => allowH.includes(m));
    if (badMethods.length) findings.push(finding("methods", "Metode HTTP Berbahaya", "peringatan", "sedang", "Server mengizinkan metode: " + badMethods.join(", ") + ".", "TRACE bisa dipakai mencuri header; PUT/DELETE bisa mengubah atau menghapus berkas bila tidak dijaga.", "Matikan metode TRACE, PUT, DELETE, CONNECT kecuali benar-benar dibutuhkan.", "OPTIONS → Allow: " + (allowH || "-"), { title: "Dangerous HTTP Methods", detail: "The server allows methods: " + badMethods.join(", ") + ".", impact: "TRACE can be abused to steal headers; PUT/DELETE can modify or delete files if unguarded.", fix: "Disable TRACE, PUT, DELETE, CONNECT unless truly needed.", evidence: "OPTIONS → Allow: " + (allowH || "-") }));
    else findings.push(finding("methods", "Metode HTTP Berbahaya", "lolos", "-", "Tidak ada metode berbahaya yang diumumkan server.", "", "", "OPTIONS → Allow: " + (allowH || "(tidak diumumkan)"), { title: "Dangerous HTTP Methods", detail: "No dangerous methods are advertised by the server.", evidence: "OPTIONS → Allow: " + (allowH || "(not advertised)") }));
  } else skipInfo("methods", "Metode HTTP Berbahaya", "Dangerous HTTP Methods");
  if (cancelled()) return;
  // Pengalihan terbuka
  const redirParams = ["next", "redirect", "url", "return", "goto"];
  if (!skipHttp && timeLeft()) {
    let openRedir = "";
    for (const prm of redirParams) {
      const r = await req2(base + "/?" + prm + "=" + encodeURIComponent("https://example.com/"), { follow: false, timeout: budgetTimeout(6000), bodyCap: 0 });
      const loc = (r.headers && r.headers.location) || "";
      if (/^https?:\/\/example\.com/i.test(loc) || /^\/\/example\.com/i.test(loc) || /^\/\\example\.com/i.test(loc)) { openRedir = prm; break; }
    }
    if (openRedir) findings.push(finding("openredirect", "Pengalihan Terbuka", "gagal", "sedang", "Parameter ?" + openRedir + "= bisa membelokkan pengunjung ke situs mana pun.", "Tautan resmi situsmu bisa dipakai penipu untuk mengarahkan korban ke situs palsu.", "Batasi tujuan pengalihan hanya ke jalur internal atau daftar domain tepercaya.", "GET /?" + openRedir + "=https://example.com/\n→ Location: https://example.com/", { title: "Open Redirect", detail: "The ?" + openRedir + "= parameter can send visitors to any site.", impact: "Your official links can be abused by scammers to send victims to fake sites.", fix: "Restrict redirect targets to internal paths or a trusted-domain list." }));
    else findings.push(finding("openredirect", "Pengalihan Terbuka", "lolos", "-", "Parameter pengalihan umum tidak bisa dibelokkan ke luar.", "", "", "Menguji parameter: " + redirParams.join(", "), { title: "Open Redirect", detail: "Common redirect parameters cannot be bent to external sites.", evidence: "Tested parameters: " + redirParams.join(", ") }));
  } else skipInfo("openredirect", "Pengalihan Terbuka", "Open Redirect");
  if (cancelled()) return;
  // SPF & DMARC
  let subs = [];
  // --- Pustaka JavaScript usang & rentan ---
  if (timeLeft()) {
    const pageHtml = httpsRes.body || "";
    const scriptSrcs = [...pageHtml.matchAll(/<script[^>]+src\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]).slice(0, 12);
    const detected = [];
    const verCmp = (a, b) => { const pa = a.split(".").map(Number), pb = b.split(".").map(Number); for (let i = 0; i < 3; i++) { if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0); } return 0; };
    const LIBS = [
      { name: "jQuery", re: /jquery[-.\/](\d+\.\d+\.\d+)/i, banner: /jQuery JavaScript Library v(\d+\.\d+\.\d+)/, vulns: [{ below: "3.5.0", cve: "CVE-2020-11022/11023 (XSS)" }, { below: "3.4.0", cve: "CVE-2019-11358 (prototype pollution)" }] },
      { name: "Bootstrap", re: /bootstrap[-.\/](\d+\.\d+\.\d+)/i, banner: /Bootstrap v(\d+\.\d+\.\d+)/, vulns: [{ below: "4.3.1", cve: "CVE-2019-8331 (XSS)" }, { below: "3.4.1", cve: "CVE-2019-8331/8355 (XSS)" }] },
      { name: "AngularJS", re: /angular(?:\.min)?[-.\/](1\.\d+\.\d+)/i, banner: /AngularJS v(1\.\d+\.\d+)/, vulns: [{ below: "1.8.3", cve: "XSS (beberapa CVE 2022)" }], eol: "AngularJS berhenti didukung sejak 2022 (EOL)" },
      { name: "Lodash", re: /lodash[-.\/](\d+\.\d+\.\d+)/i, banner: /lodash <(\d+\.\d+\.\d+)>/i, vulns: [{ below: "4.17.21", cve: "CVE-2021-23337 (command injection)" }] },
      { name: "Moment.js", re: /moment[-.\/](\d+\.\d+\.\d+)/i, banner: /version\s*[:=]\s*"(\d+\.\d+\.\d+)"/, vulns: [{ below: "2.29.4", cve: "CVE-2022-24785 (path traversal)" }] },
      { name: "Handlebars", re: /handlebars[-.\/](\d+\.\d+\.\d+)/i, banner: /Handlebars\.VERSION\s*=\s*"(\d+\.\d+\.\d+)"/, vulns: [{ below: "4.7.7", cve: "CVE-2021-23369 (RCE)" }] },
      { name: "Underscore", re: /underscore[-.\/](\d+\.\d+\.\d+)/i, banner: /Underscore\.js (\d+\.\d+\.\d+)/, vulns: [{ below: "1.13.0", cve: "CVE-2021-23358 (command injection)" }] },
      { name: "Vue", re: /vue[-.\/](2\.\d+\.\d+)/i, banner: /Vue\.js v(2\.\d+\.\d+)/, vulns: [], eol: "Vue 2 berhenti didukung sejak akhir 2023 (EOL)" }
    ];
    const seenLib = new Set();
    const scanText = (text, srcLabel) => {
      for (const lib of LIBS) {
        if (seenLib.has(lib.name)) continue;
        const m = lib.re.exec(text) || (lib.banner && lib.banner.exec(text));
        if (m) { seenLib.add(lib.name); detected.push({ name: lib.name, version: m[1], src: srcLabel, lib }); }
      }
    };
    for (const src of scriptSrcs) scanText(src, src);
    let fetched = 0;
    for (const src of scriptSrcs) {
      if (fetched >= 5 || !timeLeft()) break;
      try {
        const abs = new URL(src, "https://" + host + "/").toString();
        if (!LIBS.some((l) => !seenLib.has(l.name))) break;
        const r = await requestRaw(abs, { timeout: budgetTimeout(6000) });
        fetched++;
        if (r.body) scanText(r.body.slice(0, 40000), src);
      } catch {}
    }
    const vulnHits = [], eolHits = [];
    for (const d of detected) {
      const hit = (d.lib.vulns || []).filter((v) => verCmp(d.version, v.below) < 0);
      if (hit.length) vulnHits.push(d.name + " " + d.version + " — " + hit.map((h) => h.cve).join(", "));
      else if (d.lib.eol) eolHits.push(d.name + " " + d.version + " — " + d.lib.eol);
    }
    const libList = detected.map((d) => d.name + " " + d.version).join(", ");
    if (vulnHits.length) findings.push(finding("jslib", "Pustaka JavaScript Rentan", "gagal", "sedang", "Pustaka usang dengan celah publik terdeteksi: " + vulnHits.join("; ") + ".", "Celah pustaka bisa dipakai penyerang untuk XSS dan serangan lain terhadap pengunjung.", "Perbarui pustaka ke versi terbaru yang didukung, lalu uji ulang halaman.", "Pustaka terdeteksi: " + libList + "\nRentan: " + vulnHits.join("\n"), { title: "Vulnerable JavaScript Libraries", detail: "Outdated libraries with public flaws detected: " + vulnHits.join("; ") + ".", impact: "Library flaws can be used for XSS and other attacks against visitors.", fix: "Update the libraries to the latest supported versions, then re-test the pages.", evidence: "Detected libraries: " + libList + "\nVulnerable: " + vulnHits.join("\n") }));
    else if (eolHits.length) findings.push(finding("jslib", "Pustaka JavaScript Usang", "peringatan", "rendah", "Pustaka tidak lagi didukung terdeteksi: " + eolHits.join("; ") + ".", "Pustaka EOL tidak menerima perbaikan keamanan lagi; celah baru tidak akan ditambal.", "Rencanakan migrasi ke versi/pustaka yang masih didukung.", "Pustaka terdeteksi: " + libList, { title: "Outdated JavaScript Libraries", detail: "End-of-life libraries detected: " + eolHits.join("; ") + ".", impact: "EOL libraries no longer receive security fixes; new flaws will not be patched.", fix: "Plan a migration to a supported version or library.", evidence: "Detected libraries: " + libList }));
    else if (detected.length) findings.push(finding("jslib", "Pustaka JavaScript", "lolos", "-", "Pustaka terdeteksi (" + libList + ") tidak termasuk versi rentan yang diketahui.", "", "", "Pustaka terdeteksi: " + libList, { title: "JavaScript Libraries", detail: "Detected libraries (" + libList + ") are not known-vulnerable versions.", evidence: "Detected libraries: " + libList }));
    else findings.push(finding("jslib", "Pustaka JavaScript", "info", "-", "Tidak ada pustaka JavaScript yang dikenali pada halaman utama.", "", "", "Skrip diperiksa: " + scriptSrcs.length, { title: "JavaScript Libraries", detail: "No recognized JavaScript libraries on the homepage.", evidence: "Scripts checked: " + scriptSrcs.length }));
  } else skipInfo("jslib", "Pustaka JavaScript", "JavaScript Libraries");

  if (!timeLeft()) { skipInfo("emailauth", "Perlindungan Email (SPF/DMARC)", "Pemeriksaan berhenti sebelum bagian ini karena batas waktu."); skipInfo("subdomains", "Subdomain (Certificate Transparency)", "Pemeriksaan berhenti sebelum bagian ini karena batas waktu."); skipInfo("dnssec", "DNSSEC & CAA", "Pemeriksaan berhenti sebelum bagian ini karena batas waktu."); skipInfo("takeover", "Subdomain Takeover", "Pemeriksaan berhenti sebelum bagian ini karena batas waktu."); skipInfo("dkim", "DKIM", "DKIM"); skipInfo("mtasts", "MTA-STS", "MTA-STS"); skipInfo("tlsrpt", "TLS-RPT", "TLS-RPT"); skipInfo("blacklist", "Blacklist Malware & Phishing", "Malware & Phishing Blacklists"); } else {
  const TWO_LABEL_SUFFIXES = ["co.id", "or.id", "ac.id", "sch.id", "go.id", "web.id", "my.id", "biz.id", "desa.id", "ponpes.id", "mil.id", "net.id", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "com.br", "com.cn", "com.tw", "com.hk", "co.in", "com.sg", "com.my", "co.kr", "com.mx", "com.ar", "com.co", "com.pe", "com.ve", "com.ec", "com.py", "com.uy", "com.do", "com.gt", "com.pa", "com.cu", "com.jm", "com.tt", "com.bs", "com.bz", "co.nz", "com.ph", "com.vn", "com.th", "co.th", "com.tr", "com.pl", "com.ru", "com.ua", "com.eg", "com.ng", "com.pk", "com.bd", "com.np", "com.lk", "com.kh", "com.mm", "co.za", "com.sa", "com.ae", "com.qa", "com.kw", "co.il", "com.es", "com.pt", "com.gr", "com.ro", "com.hu", "com.cz", "com.sk", "com.hr", "com.rs", "com.bg"];
  const SHARED_SUFFIXES = ["eu.org", "github.io", "gitlab.io", "netlify.app", "vercel.app", "herokuapp.com", "blogspot.com", "wordpress.com", "appspot.com", "firebaseapp.com", "web.app", "pages.dev", "workers.dev", "onrender.com", "cloady.io", "railway.app", "fly.dev", "surge.sh", "bitbucket.io", "ghost.io", "readthedocs.io", "azurewebsites.net", "s3.amazonaws.com", "shopify.com", "pantheonsite.io"];
  const registrableDomain = (h) => {
    const parts = h.replace(/^www\./, "").split(".");
    if (parts.length <= 2) return parts.join(".");
    const last2 = parts.slice(-2).join(".");
    if (TWO_LABEL_SUFFIXES.includes(last2) || SHARED_SUFFIXES.includes(last2)) return parts.slice(-3).join(".");
    return last2;
  };
  const rootDomain = registrableDomain(hostBare);
  const [spfRecs, dmarcRecs] = await Promise.all([txtRecords(rootDomain), txtRecords("_dmarc." + rootDomain)]);
  const spf = spfRecs.find((x) => /^v=spf1/i.test(x)) || "";
  const dmarc = dmarcRecs.find((x) => /^v=DMARC1/i.test(x)) || "";
  const dmarcPolicy = (/(?:^|;)\s*p=(\w+)/i.exec(dmarc) || [])[1] || "";
  const spfAll = spf ? ((/(?:^|\s)([+~?-])all\b/i.exec(spf) || [])[1] || "") : "";
  const evMail = "SPF: " + (spf || "(tidak ada)") + "\nDMARC: " + (dmarc || "(tidak ada)");
  const evMailEn = "SPF: " + (spf || "(none)") + "\nDMARC: " + (dmarc || "(none)");
  if (!spf && !dmarc) findings.push(finding("emailauth", "Perlindungan Email (SPF/DMARC)", "gagal", "sedang", "Domain tidak punya SPF maupun DMARC.", "Siapa pun bisa mengirim email palsu mengatasnamakan domainmu (spoofing) untuk penipuan.", "Pasang SPF (v=spf1 ... -all) dan DMARC (v=DMARC1; p=reject) pada DNS domain.", evMail, { title: "Email Protection (SPF/DMARC)", detail: "The domain has neither SPF nor DMARC.", impact: "Anyone can send fake email impersonating your domain (spoofing) for fraud.", fix: "Publish SPF (v=spf1 ... -all) and DMARC (v=DMARC1; p=reject) in the domain DNS.", evidence: evMailEn }));
  else if (spfAll === "+") findings.push(finding("emailauth", "Perlindungan Email (SPF/DMARC)", "gagal", "sedang", "SPF memakai +all sehingga siapa pun diizinkan mengirim atas nama domainmu.", "SPF seperti ini sama saja tidak melindungi; email palsu mudah lolos.", "Ganti akhir SPF menjadi -all dan daftarkan hanya server pengirim resmimu.", evMail, { title: "Email Protection (SPF/DMARC)", detail: "SPF uses +all, authorizing anyone to send as your domain.", impact: "Such SPF offers no protection; fake email passes easily.", fix: "End SPF with -all and list only your real senders.", evidence: evMailEn }));
  else if (!spf || !dmarc) findings.push(finding("emailauth", "Perlindungan Email (SPF/DMARC)", "peringatan", "rendah", "Perlindungan email belum lengkap: " + (!spf ? "SPF tidak ada" : "DMARC tidak ada") + ".", "Email palsu atas nama domainmu lebih mudah lolos ke kotak masuk korban.", "Lengkapi keduanya: SPF dan DMARC p=reject.", evMail, { title: "Email Protection (SPF/DMARC)", detail: "Email protection is incomplete: " + (!spf ? "SPF missing" : "DMARC missing") + ".", impact: "Fake email using your domain reaches victims' inboxes more easily.", fix: "Complete both: SPF and DMARC p=reject.", evidence: evMailEn }));
  else if (/^none$/i.test(dmarcPolicy)) findings.push(finding("emailauth", "Perlindungan Email (SPF/DMARC)", "peringatan", "rendah", "DMARC terpasang tetapi kebijakannya p=none (hanya memantau, tidak menolak).", "Email palsu tetap diterima; DMARC belum melindungi.", "Naikkan kebijakan DMARC ke p=quarantine lalu p=reject.", evMail, { title: "Email Protection (SPF/DMARC)", detail: "DMARC is published but its policy is p=none (monitoring only, not rejecting).", impact: "Fake email is still accepted; DMARC is not protecting yet.", fix: "Raise the DMARC policy to p=quarantine, then p=reject.", evidence: evMailEn }));
  else if (spfAll === "~" || spfAll === "?") findings.push(finding("emailauth", "Perlindungan Email (SPF/DMARC)", "peringatan", "rendah", "SPF berakhir " + spfAll + "all (longgar) meski DMARC p=" + dmarcPolicy + " terpasang.", "Sebagian email palsu masih bisa lolos penilaian SPF.", "Ketatkan akhir SPF menjadi -all.", evMail, { title: "Email Protection (SPF/DMARC)", detail: "SPF ends with " + spfAll + "all (soft) although DMARC p=" + dmarcPolicy + " is published.", impact: "Some fake email can still pass SPF evaluation.", fix: "Tighten SPF to end with -all.", evidence: evMailEn }));
  else findings.push(finding("emailauth", "Perlindungan Email (SPF/DMARC)", "lolos", "-", "SPF dan DMARC terpasang (kebijakan p=" + dmarcPolicy + ").", "", "", evMail, { title: "Email Protection (SPF/DMARC)", detail: "SPF and DMARC are published (policy p=" + dmarcPolicy + ").", evidence: evMailEn }));

  // --- DKIM, MTA-STS, TLS-RPT, blacklist ---
  let mxList = [];
  try { mxList = await dns.resolveMx(rootDomain); } catch {}
  const hasMx = mxList.length > 0;
  const dkimSelectors = ["default", "google", "selector1", "selector2", "mail", "dkim", "k1", "s1", "s2", "mandrill", "sendgrid", "zoho", "protonmail", "mx", "smtp", "key1"];
  let dkimFound = null, dkimRevoked = null;
  for (const sel of dkimSelectors) {
    if (!timeLeft()) break;
    const recs = await txtRecords(sel + "._domainkey." + rootDomain);
    const rec = recs.find((x) => /v=DKIM1/i.test(x) || /(?:^|;)\s*p=/.test(x));
    if (rec) {
      const pval = ((/(?:^|;)\s*p=([A-Za-z0-9+/=\s]*)/.exec(rec) || [])[1] || "").replace(/\s/g, "");
      if (pval) { dkimFound = { sel, bits: Math.round(pval.length * 6 / 8 * 8 / 256) * 256 || null, rec: rec.slice(0, 120) }; break; }
      dkimRevoked = sel;
    }
  }
  if (dkimFound) findings.push(finding("dkim", "DKIM (Tanda Tangan Email)", "lolos", "-", "Kunci DKIM terdeteksi pada selector \"" + dkimFound.sel + "\".", "", "", "Selector: " + dkimFound.sel + "._domainkey." + rootDomain + "\n" + dkimFound.rec + "…", { title: "DKIM (Email Signing)", detail: "A DKIM key was found at selector \"" + dkimFound.sel + "\".", evidence: "Selector: " + dkimFound.sel + "._domainkey." + rootDomain + "\n" + dkimFound.rec + "…" }));
  else if (dkimRevoked) findings.push(finding("dkim", "DKIM (Tanda Tangan Email)", "peringatan", "sedang", "Selector DKIM \"" + dkimRevoked + "\" ada tetapi kuncinya kosong/dicabut (p=).", "Email domainmu tidak tertandatangani; lebih mudah dipalsukan.", "Terbitkan kunci DKIM aktif dari penyedia emailmu dan pastikan selector yang dipakai pengirim cocok.", "Selector dicabut: " + dkimRevoked + "._domainkey." + rootDomain, { title: "DKIM (Email Signing)", detail: "DKIM selector \"" + dkimRevoked + "\" exists but its key is empty/revoked (p=).", impact: "Your domain's email is unsigned and easier to forge.", fix: "Publish an active DKIM key from your email provider and make sure the sending selector matches.", evidence: "Revoked selector: " + dkimRevoked + "._domainkey." + rootDomain }));
  else if (hasMx) findings.push(finding("dkim", "DKIM (Tanda Tangan Email)", "peringatan", "rendah", "Tidak ada kunci DKIM pada selector umum yang diperiksa (" + dkimSelectors.slice(0, 6).join(", ") + ", dll.).", "Tanpa DKIM, email domainmu lebih mudah dipalsukan dan lebih sering masuk spam.", "Aktifkan DKIM di penyedia emailmu; selector khusus di luar daftar umum mungkin tidak terdeteksi di sini.", "MX: " + mxList.map((m) => m.exchange).join(", ") + "\nSelector diperiksa: " + dkimSelectors.join(", "), { title: "DKIM (Email Signing)", detail: "No DKIM key found at the common selectors checked (" + dkimSelectors.slice(0, 6).join(", ") + ", etc.).", impact: "Without DKIM, your domain's email is easier to forge and more likely to land in spam.", fix: "Enable DKIM at your email provider; custom selectors outside the common list may not be detected here.", evidence: "MX: " + mxList.map((m) => m.exchange).join(", ") + "\nSelectors checked: " + dkimSelectors.join(", ") }));
  else findings.push(finding("dkim", "DKIM (Tanda Tangan Email)", "info", "-", "Domain tidak punya server email (MX), DKIM tidak relevan.", "", "", "MX tidak ditemukan untuk " + rootDomain, { title: "DKIM (Email Signing)", detail: "The domain has no mail server (MX); DKIM is not relevant.", evidence: "No MX found for " + rootDomain }));

  const mtastsRecs = await txtRecords("_mta-sts." + rootDomain);
  const mtastsTxt = mtastsRecs.find((x) => /v=STSv1/i.test(x)) || "";
  let mtastsMode = "";
  if (mtastsTxt && timeLeft()) {
    const pol = await requestRaw("https://mta-sts." + rootDomain + "/.well-known/mta-sts.txt", { timeout: budgetTimeout(6000) });
    if (pol.body) mtastsMode = ((/^mode:\s*(\w+)/im.exec(pol.body) || [])[1] || "").toLowerCase();
  }
  if (mtastsTxt && mtastsMode === "enforce") findings.push(finding("mtasts", "MTA-STS (Enkripsi Email Paksa)", "lolos", "-", "MTA-STS aktif dengan mode enforce.", "", "", "TXT: " + mtastsTxt + "\nmode: enforce", { title: "MTA-STS (Forced Email Encryption)", detail: "MTA-STS is active in enforce mode.", evidence: "TXT: " + mtastsTxt + "\nmode: enforce" }));
  else if (mtastsTxt) findings.push(finding("mtasts", "MTA-STS (Enkripsi Email Paksa)", "peringatan", "rendah", "Catatan MTA-STS ada tetapi mode kebijakan \"" + (mtastsMode || "tidak terbaca") + "\" (belum enforce).", "Pengiriman email ke domainmu belum dipaksa terenkripsi; bisa diturunkan ke teks biasa.", "Pasang berkas kebijakan di mta-sts." + rootDomain + "/.well-known/mta-sts.txt dengan mode: enforce.", "TXT: " + mtastsTxt + "\nmode: " + (mtastsMode || "(tidak terbaca)"), { title: "MTA-STS (Forced Email Encryption)", detail: "An MTA-STS record exists but the policy mode is \"" + (mtastsMode || "unreadable") + "\" (not enforce).", impact: "Mail delivery to your domain is not forced to be encrypted and can be downgraded to plaintext.", fix: "Publish the policy file at mta-sts." + rootDomain + "/.well-known/mta-sts.txt with mode: enforce.", evidence: "TXT: " + mtastsTxt + "\nmode: " + (mtastsMode || "(unreadable)") }));
  else if (hasMx) findings.push(finding("mtasts", "MTA-STS (Enkripsi Email Paksa)", "peringatan", "rendah", "MTA-STS belum terpasang.", "Pengirim email bisa ditipu menurunkan enkripsi saat mengirim ke domainmu (downgrade attack).", "Pasang catatan TXT _mta-sts dan berkas kebijakan mode enforce.", "TXT _mta-sts." + rootDomain + " tidak ditemukan", { title: "MTA-STS (Forced Email Encryption)", detail: "MTA-STS is not published.", impact: "Senders can be tricked into downgrading encryption when delivering to your domain.", fix: "Publish the _mta-sts TXT record and an enforce-mode policy file.", evidence: "TXT _mta-sts." + rootDomain + " not found" }));
  else findings.push(finding("mtasts", "MTA-STS (Enkripsi Email Paksa)", "info", "-", "Domain tidak punya server email (MX), MTA-STS tidak relevan.", "", "", "MX tidak ditemukan untuk " + rootDomain, { title: "MTA-STS (Forced Email Encryption)", detail: "The domain has no mail server (MX); MTA-STS is not relevant.", evidence: "No MX found for " + rootDomain }));

  const tlsrptRecs = await txtRecords("_smtp._tls." + rootDomain);
  const tlsrpt = tlsrptRecs.find((x) => /v=TLSRPTv1/i.test(x)) || "";
  if (tlsrpt) findings.push(finding("tlsrpt", "TLS-RPT (Laporan Enkripsi Email)", "lolos", "-", "TLS-RPT terpasang; kegagalan enkripsi email akan dilaporkan ke alamatmu.", "", "", "TXT: " + tlsrpt, { title: "TLS-RPT (Email Encryption Reporting)", detail: "TLS-RPT is published; email encryption failures will be reported to you.", evidence: "TXT: " + tlsrpt }));
  else if (hasMx) findings.push(finding("tlsrpt", "TLS-RPT (Laporan Enkripsi Email)", "peringatan", "rendah", "TLS-RPT belum terpasang.", "Kamu tidak akan tahu bila pengiriman email terenkripsi ke domainmu gagal.", "Tambahkan TXT _smtp._tls dengan v=TLSRPTv1; rua=mailto:alamatmu.", "TXT _smtp._tls." + rootDomain + " tidak ditemukan", { title: "TLS-RPT (Email Encryption Reporting)", detail: "TLS-RPT is not published.", impact: "You will not learn when encrypted mail delivery to your domain fails.", fix: "Add a _smtp._tls TXT record with v=TLSRPTv1; rua=mailto:your-address.", evidence: "TXT _smtp._tls." + rootDomain + " not found" }));
  else findings.push(finding("tlsrpt", "TLS-RPT (Laporan Enkripsi Email)", "info", "-", "Domain tidak punya server email (MX), TLS-RPT tidak relevan.", "", "", "MX tidak ditemukan untuk " + rootDomain, { title: "TLS-RPT (Email Encryption Reporting)", detail: "The domain has no mail server (MX); TLS-RPT is not relevant.", evidence: "No MX found for " + rootDomain }));

  // --- Blacklist ---
  const blHits = [], blChecked = [], blErrors = [], blHistorical = [];
  const dbl = await dohA(rootDomain + ".dbl.spamhaus.org");
  if (dbl === null) blErrors.push("Spamhaus DBL"); else { blChecked.push("Spamhaus DBL"); if (dbl.some((a) => a.startsWith("127.0.1."))) blHits.push("Spamhaus DBL (" + dbl.join(", ") + ")"); }
  const surbl = await dohA(rootDomain + ".multi.surbl.org");
  if (surbl === null) blErrors.push("SURBL"); else { blChecked.push("SURBL"); if (surbl.some((a) => a.startsWith("127.0.0."))) blHits.push("SURBL (" + surbl.join(", ") + ")"); }
  const resolvedHost = await resolvePublic(hostBare);
  if (resolvedHost && /^\d+\.\d+\.\d+\.\d+$/.test(resolvedHost.ip)) {
    const rev = resolvedHost.ip.split(".").reverse().join(".");
    const zen = await dohA(rev + ".zen.spamhaus.org");
    if (zen === null) blErrors.push("Spamhaus ZEN"); else { blChecked.push("Spamhaus ZEN (IP)"); if (zen.some((a) => a.startsWith("127.0.0."))) blHits.push("Spamhaus ZEN IP " + resolvedHost.ip + " (" + zen.join(", ") + ")"); }
  }
  let urlhausNote = "";
  if (process.env.URLHAUS_AUTH_KEY && timeLeft()) {
    try {
      const ctrl = new AbortController(); const tt = setTimeout(() => ctrl.abort(), 6000);
      const res = await fetch("https://urlhaus-api.abuse.ch/v1/host/", { method: "POST", headers: { "Auth-Key": process.env.URLHAUS_AUTH_KEY, "Content-Type": "application/x-www-form-urlencoded" }, body: "host=" + encodeURIComponent(rootDomain), signal: ctrl.signal });
      clearTimeout(tt);
      const j = await res.json().catch(() => null);
      if (j && j.query_status === "ok") {
        blChecked.push("URLhaus");
        const onlineUrls = (j.urls || []).filter((x) => x.url_status === "online");
        if (onlineUrls.length) blHits.push("URLhaus: " + onlineUrls.length + " URL malware AKTIF (online) tercatat untuk host ini");
        else blHistorical.push("URLhaus: " + (j.url_count || (j.urls || []).length) + " URL malware pernah tercatat tetapi kini tidak aktif (offline)");
      }
      else if (j && j.query_status === "no_results") blChecked.push("URLhaus");
      else blErrors.push("URLhaus");
    } catch { blErrors.push("URLhaus"); }
  } else urlhausNote = "URLhaus belum dikonfigurasi (kunci gratis abuse.ch).";
  if (blHits.length) findings.push(finding("blacklist", "Blacklist Malware & Phishing", "gagal", "tinggi", "Domain/IP terdaftar di daftar hitam: " + blHits.join("; ") + ".", "Situs bisa diblokir browser/antivirus dan email ditolak; reputasi domain rusak.", "Periksa dan bersihkan penyebabnya (situs diretas/spam), lalu minta penghapusan (delisting) ke pengelola daftar hitam.", "Terdaftar: " + blHits.join("\n") + "\nDiperiksa: " + blChecked.join(", "), { title: "Malware & Phishing Blacklists", detail: "The domain/IP is listed: " + blHits.join("; ") + ".", impact: "The site may be blocked by browsers/antivirus and mail rejected; domain reputation is damaged.", fix: "Find and clean the cause (hacked site/spam), then request delisting from the blacklist operator.", evidence: "Listed: " + blHits.join("\n") + "\nChecked: " + blChecked.join(", ") }));
  else if (blHistorical.length) findings.push(finding("blacklist", "Blacklist Malware & Phishing", "peringatan", "rendah", "Tidak ada daftar hitam aktif, tetapi ada catatan lama: " + blHistorical.join("; ") + ".", "Catatan lama bisa memengaruhi reputasi domain di sebagian layanan, walau URL-nya sudah tidak aktif.", "Pastikan tidak ada URL malware tersisa di host ini; bila catatan itu keliru (mis. domain contoh/placeholder), abaikan dengan bukti ini.", "Diperiksa: " + blChecked.join(", ") + "\nCatatan lama: " + blHistorical.join("\n"), { title: "Malware & Phishing Blacklists", detail: "No active blacklist listing, but there is a historical record: " + blHistorical.join("; ") + ".", impact: "Historical records can affect domain reputation with some services even though the URLs are no longer active.", fix: "Make sure no malware URLs remain on this host; if the record is mistaken (e.g. a placeholder domain), disregard it with this evidence.", evidence: "Checked: " + blChecked.join(", ") + "\nHistorical: " + blHistorical.join("\n") }));
  else if (blChecked.length) findings.push(finding("blacklist", "Blacklist Malware & Phishing", "lolos", "-", "Tidak terdaftar di daftar hitam yang diperiksa (" + blChecked.join(", ") + ").", "", "", "Diperiksa: " + blChecked.join(", ") + (blErrors.length ? "\nTidak terverifikasi: " + blErrors.join(", ") : "") + (urlhausNote ? "\n" + urlhausNote : ""), { title: "Malware & Phishing Blacklists", detail: "Not listed on the blacklists checked (" + blChecked.join(", ") + ").", evidence: "Checked: " + blChecked.join(", ") + (blErrors.length ? "\nUnverified: " + blErrors.join(", ") : "") + (urlhausNote ? "\nURLhaus not configured (free abuse.ch key)." : "") }));
  else findings.push(finding("blacklist", "Blacklist Malware & Phishing", "info", "-", "Daftar hitam tidak dapat diverifikasi saat ini.", "", "", "Gagal memeriksa: " + blErrors.join(", "), { title: "Malware & Phishing Blacklists", detail: "Blacklists could not be verified right now.", evidence: "Failed checks: " + blErrors.join(", ") }));
  if (cancelled()) return;
  // Subdomain dari CT logs
  const ctR = await req2("https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(rootDomain) + "&include_subdomains=true&expand=dns_names", { timeout: budgetTimeout(9000), bodyCap: 4194304 });
  let ctFailed = false;
  try { const list = JSON.parse(ctR.body || "[]"); if (!Array.isArray(list)) throw new Error("bukan array"); const set = new Set(); for (const it of list) for (const n of (it.dns_names || [])) { const nm = String(n).toLowerCase().replace(/^\*\./, ""); if (nm.endsWith(rootDomain) && nm !== rootDomain) set.add(nm); } subs = [...set].sort(); } catch { subs = []; ctFailed = true; }
  if (ctFailed) findings.push(finding("subdomains", "Subdomain Terlihat Publik", "info", "-", "Data catatan sertifikat tidak terbaca pada pemeriksaan ini, jadi subdomain tidak dinilai.", "", "", "Sumber: catatan transparansi sertifikat (CT logs) gagal dibaca.", { title: "Publicly Visible Subdomains", detail: "Certificate record data could not be read in this scan, so subdomains were not assessed.", evidence: "Source: certificate transparency (CT) logs could not be read." }));
  else if (subs.length) findings.push(finding("subdomains", "Subdomain Terlihat Publik", "info", "-", subs.length + " subdomain ditemukan dari catatan sertifikat publik.", "Setiap subdomain adalah pintu masuk tambahan; yang terlupakan sering jadi jalan bobol.", "Inventarisasi semua subdomain; matikan yang tidak dipakai dan perbarui yang aktif.", subs.slice(0, 12).join("\n") + (subs.length > 12 ? "\n… dan " + (subs.length - 12) + " lainnya" : ""), { title: "Publicly Visible Subdomains", detail: subs.length + " subdomains found in public certificate records.", impact: "Every subdomain is another entry point; forgotten ones are often the way in.", fix: "Inventory all subdomains; shut down unused ones and keep active ones updated.", evidence: subs.slice(0, 12).join("\n") + (subs.length > 12 ? "\n… and " + (subs.length - 12) + " more" : "") }));
  else findings.push(finding("subdomains", "Subdomain Terlihat Publik", "info", "-", "Tidak ada subdomain yang ditemukan dari catatan sertifikat publik.", "", "", "Sumber: catatan transparansi sertifikat (CT logs).", { title: "Publicly Visible Subdomains", detail: "No subdomains found in public certificate records.", evidence: "Source: certificate transparency (CT) logs." }));
  if (cancelled()) return;
  // Kualitas CSP
  const cspRaw = h["content-security-policy"] || "";
  if (cspRaw) {
    const cspLow = cspRaw.toLowerCase();
    const scriptDir = /script-src\s+([^;]+)/.exec(cspLow) || /default-src\s+([^;]+)/.exec(cspLow);
    const scriptVal = scriptDir ? scriptDir[1] : "";
    const issues = []; const issuesEn = [];
    if (scriptVal.includes("'unsafe-inline'")) { issues.push("unsafe-inline pada skrip"); issuesEn.push("unsafe-inline in scripts"); }
    if (scriptVal.includes("'unsafe-eval'")) { issues.push("unsafe-eval pada skrip"); issuesEn.push("unsafe-eval in scripts"); }
    if (/(^|\s)\*(\s|$)/.test(scriptVal)) { issues.push("wildcard * pada skrip"); issuesEn.push("wildcard * in scripts"); }
    if (/(^|\s)(https:|http:|data:|blob:)(\s|$)/.test(scriptVal)) { issues.push("skema longgar (https:/data:) pada skrip"); issuesEn.push("broad scheme (https:/data:) in scripts"); }
    if (!/default-src/.test(cspLow)) { issues.push("tidak ada default-src"); issuesEn.push("no default-src"); }
    if (issues.length) findings.push(finding("cspquality", "Kualitas CSP", "peringatan", "sedang", "CSP terpasang tetapi lemah: " + issues.join(", ") + ".", "CSP yang longgar tidak benar-benar menahan serangan suntik skrip (XSS).", "Hilangkan unsafe-inline/unsafe-eval, batasi script-src ke sumber tepercaya, dan tambahkan default-src 'self'.", "Content-Security-Policy: " + cspRaw.slice(0, 220), { title: "CSP Quality", detail: "CSP is set but weak: " + issuesEn.join(", ") + ".", impact: "A loose CSP does not really stop script injection (XSS).", fix: "Remove unsafe-inline/unsafe-eval, restrict script-src to trusted sources, and add default-src 'self'." }));
    else findings.push(finding("cspquality", "Kualitas CSP", "lolos", "-", "CSP terpasang dengan aturan skrip yang ketat.", "", "", "Content-Security-Policy: " + cspRaw.slice(0, 220), { title: "CSP Quality", detail: "CSP is set with strict script rules." }));
  } else findings.push(finding("cspquality", "Kualitas CSP", "info", "-", "Tidak ada CSP, jadi kualitasnya tidak dinilai (lihat temuan CSP).", "", "", "Header Content-Security-Policy tidak ditemukan.", { title: "CSP Quality", detail: "No CSP present, so quality was not assessed (see the CSP finding).", evidence: "Content-Security-Policy header not found." }));
  // SameSite & awalan cookie
  if (cookies.length) {
    const noSame = cookies.filter((c) => !/samesite=/i.test(c));
    const badPrefix = cookies.filter((c) => /^__host-/i.test(c) && (!/secure/i.test(c) || /domain=/i.test(c) || !/path=\//i.test(c)));
    if (badPrefix.length) findings.push(finding("cookiesamesite", "SameSite & Awalan Cookie", "peringatan", "sedang", "Cookie berawalan __Host- tidak memenuhi syaratnya (harus Secure, Path=/, tanpa Domain).", "Awalan __Host- yang salah memberi rasa aman palsu dan cookie bisa ditimpa subdomain.", "Perbaiki cookie __Host-: tambahkan Secure dan Path=/, hapus atribut Domain.", cookieEvidence, { title: "Cookie SameSite & Prefixes", detail: "__Host- prefixed cookies do not meet their requirements (must be Secure, Path=/, no Domain).", impact: "A wrong __Host- prefix gives false assurance and cookies can be overwritten by subdomains.", fix: "Fix __Host- cookies: add Secure and Path=/, remove the Domain attribute." }));
    else if (noSame.length) findings.push(finding("cookiesamesite", "SameSite & Awalan Cookie", "peringatan", "rendah", noSame.length + " dari " + cookies.length + " cookie tidak memakai SameSite.", "Tanpa SameSite, cookie lebih mudah disalahgunakan serangan CSRF lintas situs.", "Pasang SameSite=Lax (atau Strict untuk cookie sesi sensitif).", cookieEvidence, { title: "Cookie SameSite & Prefixes", detail: noSame.length + " of " + cookies.length + " cookies do not use SameSite.", impact: "Without SameSite, cookies are easier to abuse in cross-site CSRF attacks.", fix: "Set SameSite=Lax (or Strict for sensitive session cookies)." }));
    else findings.push(finding("cookiesamesite", "SameSite & Awalan Cookie", "lolos", "-", "Semua cookie memakai SameSite dan awalan cookie benar.", "", "", cookieEvidence, { title: "Cookie SameSite & Prefixes", detail: "All cookies use SameSite and cookie prefixes are correct." }));
  } else findings.push(finding("cookiesamesite", "SameSite & Awalan Cookie", "info", "-", "Tidak ada cookie pada respons awal, jadi tidak dinilai.", "", "", "Respons tidak memuat header Set-Cookie.", { title: "Cookie SameSite & Prefixes", detail: "No cookies in the initial response, so this was not assessed.", evidence: "The response contains no Set-Cookie header." }));
  // SRI skrip & stylesheet eksternal
  const scriptTags = [...homeBody.matchAll(/<script[^>]+src\s*=\s*["']([^"']+)["'][^>]*>/gi)];
  const styleTags = [...homeBody.matchAll(/<link[^>]+rel\s*=\s*["']stylesheet["'][^>]*>/gi)].map((m) => { const href = /href\s*=\s*["']([^"']+)["']/i.exec(m[0]); return href ? [m[0], href[1]] : null; }).filter(Boolean);
  const extRes = [...scriptTags, ...styleTags].filter((m) => { try { return new URL(m[1], base).hostname !== host; } catch { return false; } });
  const noSri = extRes.filter((m) => !/integrity\s*=/i.test(m[0]));
  if (noSri.length) findings.push(finding("sri", "Integritas Sumber Eksternal (SRI)", "peringatan", "rendah", noSri.length + " skrip/stylesheet dari luar dimuat tanpa sidik jari integritas (SRI).", "Bila server luar dibobol, skrip jahat ikut berjalan di situsmu tanpa terdeteksi.", "Tambahkan atribut integrity (hash SRI) pada skrip dan stylesheet eksternal.", noSri.slice(0, 5).map((m) => m[1]).join("\n"), { title: "External Resource Integrity (SRI)", detail: noSri.length + " external scripts/stylesheets load without an integrity fingerprint (SRI).", impact: "If the external server is compromised, malicious scripts run on your site undetected.", fix: "Add integrity attributes (SRI hashes) to external scripts and stylesheets." }));
  else findings.push(finding("sri", "Integritas Sumber Eksternal (SRI)", "lolos", "-", extRes.length ? "Semua skrip/stylesheet eksternal memakai SRI." : "Tidak ada skrip/stylesheet eksternal pada halaman utama.", "", "", "Sumber eksternal ditemukan: " + extRes.length, { title: "External Resource Integrity (SRI)", detail: extRes.length ? "All external scripts/stylesheets use SRI." : "No external scripts/stylesheets on the homepage.", evidence: "External resources found: " + extRes.length }));
  // noopener
  const blankLinks = [...homeBody.matchAll(/<a[^>]+target\s*=\s*["']_blank["'][^>]*>/gi)];
  const noOpener = blankLinks.filter((m) => !/rel\s*=\s*["'][^"']*(noopener|noreferrer)/i.test(m[0]));
  if (noOpener.length) findings.push(finding("noopener", "Tautan Tab Baru (noopener)", "peringatan", "rendah", noOpener.length + " tautan membuka tab baru tanpa rel=noopener.", "Browser lama bisa membajak tab asal (tabnabbing); browser modern sudah melindungi, tetapi rel eksplisit tetap praktik terbaik.", "Tambahkan rel=\"noopener noreferrer\" pada tautan target=_blank.", "Ditemukan " + noOpener.length + " tautan target=_blank tanpa noopener.", { title: "New-Tab Links (noopener)", detail: noOpener.length + " links open a new tab without rel=noopener.", impact: "Older browsers can hijack the original tab (tabnabbing); modern browsers already protect, but explicit rel remains best practice.", fix: "Add rel=\"noopener noreferrer\" to target=_blank links.", evidence: "Found " + noOpener.length + " target=_blank links without noopener." }));
  else findings.push(finding("noopener", "Tautan Tab Baru (noopener)", "lolos", "-", "Tidak ada tautan tab baru yang berisiko tabnabbing.", "", "", "Tautan target=_blank: " + blankLinks.length, { title: "New-Tab Links (noopener)", detail: "No risky new-tab links (tabnabbing).", evidence: "target=_blank links: " + blankLinks.length }));
  // Formulir login
  const pwForms = [...homeBody.matchAll(/<form[^>]*>([\s\S]*?)<\/form>/gi)].filter((m) => /type\s*=\s*["']password["']/i.test(m[1]));
  const httpForm = pwForms.some((m) => { const a = /action\s*=\s*["']([^"']+)["']/i.exec(m[0]); return a && /^http:\/\//i.test(a[1]); });
  if (httpForm) findings.push(finding("loginform", "Formulir Login Aman", "gagal", "tinggi", "Formulir kata sandi dikirim lewat HTTP tidak terenkripsi.", "Kata sandi pengguna bisa disadap siapa pun di jaringan yang sama.", "Kirim formulir login hanya lewat HTTPS.", "Formulir password dengan action http:// ditemukan.", { title: "Secure Login Form", detail: "A password form submits over unencrypted HTTP.", impact: "User passwords can be sniffed by anyone on the same network.", fix: "Submit login forms only over HTTPS.", evidence: "Password form with http:// action found." }));
  else if (pwForms.length) findings.push(finding("loginform", "Formulir Login Aman", "lolos", "-", "Formulir kata sandi dikirim lewat HTTPS.", "", "", "Formulir password ditemukan dan tujuannya HTTPS.", { title: "Secure Login Form", detail: "Password forms submit over HTTPS.", evidence: "Password form found with an HTTPS target." }));
  else findings.push(finding("loginform", "Formulir Login Aman", "info", "-", "Tidak ada formulir kata sandi pada halaman utama.", "", "", "Halaman utama tidak memuat kolom password.", { title: "Secure Login Form", detail: "No password form on the homepage.", evidence: "The homepage contains no password field." }));
  // Header isolasi
  const coop = h["cross-origin-opener-policy"] || ""; const corp = h["cross-origin-resource-policy"] || ""; const coep = h["cross-origin-embedder-policy"] || "";
  if (coop && corp) findings.push(finding("isolation", "Header Isolasi Asal (COOP/CORP)", "lolos", "-", "Header isolasi asal terpasang lengkap (" + [coop && "COOP", corp && "CORP", coep && "COEP"].filter(Boolean).join(", ") + ").", "", "", "COOP: " + (coop || "-") + "\nCORP: " + (corp || "-") + "\nCOEP: " + (coep || "-"), { title: "Origin Isolation Headers (COOP/CORP)", detail: "Origin isolation headers are fully set (" + [coop && "COOP", corp && "CORP", coep && "COEP"].filter(Boolean).join(", ") + ")." }));
  else if (coop || corp) findings.push(finding("isolation", "Header Isolasi Asal (COOP/CORP)", "peringatan", "rendah", "Isolasi asal belum lengkap: " + (!coop ? "COOP tidak ada" : "CORP tidak ada") + ".", "Sebagian jalur interaksi lintas asal masih terbuka.", "Pasang keduanya: Cross-Origin-Opener-Policy: same-origin dan Cross-Origin-Resource-Policy: same-site.", "COOP: " + (coop || "(tidak ada)") + "\nCORP: " + (corp || "(tidak ada)"), { title: "Origin Isolation Headers (COOP/CORP)", detail: "Origin isolation is incomplete: " + (!coop ? "COOP missing" : "CORP missing") + ".", impact: "Some cross-origin interaction paths remain open.", fix: "Set both: Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-site.", evidence: "COOP: " + (coop || "(none)") + "\nCORP: " + (corp || "(none)") }));
  else findings.push(finding("isolation", "Header Isolasi Asal (COOP/CORP)", "peringatan", "rendah", "Header COOP/CORP tidak ditemukan.", "Situs lain lebih mudah menyematkan atau berinteraksi dengan halamanmu lintas asal.", "Tambahkan Cross-Origin-Opener-Policy: same-origin dan Cross-Origin-Resource-Policy: same-site.", "COOP: (tidak ada)\nCORP: (tidak ada)", { title: "Origin Isolation Headers (COOP/CORP)", detail: "COOP/CORP headers not found.", impact: "Other sites can more easily embed or interact with your pages cross-origin.", fix: "Add Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-site.", evidence: "COOP: (none)\nCORP: (none)" }));
  if (cancelled()) return;
  // CAA & DNSSEC
  let caaRecs = []; let dsRecs = []; let dnskeyRecs = [];
  try {
    const labels = host.replace(/^www\./, "").split(".");
    const rootLabels = rootDomain.split(".").length;
    for (let i = 0; i + rootLabels <= labels.length; i++) {
      const cand = labels.slice(i).join(".");
      try { const r = await dns.resolveCaa(cand); if (r && r.length) { caaRecs = r; break; } } catch {}
    }
  } catch { caaRecs = []; }
  try { dsRecs = await dns.resolveDs(rootDomain); } catch { dsRecs = []; }
  try { dnskeyRecs = await dns.resolve(rootDomain, "DNSKEY"); } catch { dnskeyRecs = []; }
  const caaOk = caaRecs.some((r) => r.issue || r.issuewild);
  const dnssecOk = dsRecs.length > 0 && dnskeyRecs.length > 0;
  const evDns = "CAA: " + (caaRecs.length ? caaRecs.map((r) => (r.issue || r.issuewild || r.iodef || "")).filter(Boolean).join(", ") || "terpasang" : "(tidak ada)") + "\nDNSSEC (DS): " + (dsRecs.length ? "terpasang" : "(tidak ada)") + "\nDNSKEY: " + (dnskeyRecs.length ? "terpasang" : "(tidak ada)");
  const evDnsEn = "CAA: " + (caaRecs.length ? caaRecs.map((r) => (r.issue || r.issuewild || r.iodef || "")).filter(Boolean).join(", ") || "set" : "(none)") + "\nDNSSEC (DS): " + (dsRecs.length ? "set" : "(none)") + "\nDNSKEY: " + (dnskeyRecs.length ? "set" : "(none)");
  if (!caaOk && !dnssecOk) findings.push(finding("dnssec", "CAA & DNSSEC", "peringatan", "sedang", "Domain tidak punya catatan CAA yang membatasi penerbit sertifikat maupun DNSSEC yang utuh.", "Otoritas mana pun bisa menerbitkan sertifikat untuk domainmu dan jawaban DNS bisa dipalsukan.", "Pasang CAA (hanya otoritas sertifikatmu) dan aktifkan DNSSEC di registrar/penyedia DNS.", evDns, { title: "CAA & DNSSEC", detail: "The domain has neither issuer-restricting CAA nor complete DNSSEC.", impact: "Any authority can issue certificates for your domain and DNS answers can be forged.", fix: "Publish CAA (only your certificate authority) and enable DNSSEC at your registrar/DNS provider.", evidence: evDnsEn }));
  else if (!caaOk || !dnssecOk) findings.push(finding("dnssec", "CAA & DNSSEC", "peringatan", "rendah", "Perlindungan DNS belum lengkap: " + (!caaOk ? "CAA tidak membatasi penerbit" : (dsRecs.length && !dnskeyRecs.length ? "DS ada tetapi DNSKEY tidak terbaca" : "DNSSEC tidak aktif")) + ".", "Sebagian jalur pemalsuan sertifikat/DNS masih terbuka.", "Lengkapi CAA dan DNSSEC (DS + DNSKEY).", evDns, { title: "CAA & DNSSEC", detail: "DNS protection is incomplete: " + (!caaOk ? "CAA does not restrict issuers" : (dsRecs.length && !dnskeyRecs.length ? "DS exists but DNSKEY unreadable" : "DNSSEC not active")) + ".", impact: "Some certificate/DNS forgery paths remain open.", fix: "Complete CAA and DNSSEC (DS + DNSKEY).", evidence: evDnsEn }));
  else findings.push(finding("dnssec", "CAA & DNSSEC", "lolos", "-", "CAA membatasi penerbit dan DNSSEC utuh (DS + DNSKEY).", "", "", evDns, { title: "CAA & DNSSEC", detail: "CAA restricts issuers and DNSSEC is complete (DS + DNSKEY).", evidence: evDnsEn }));
  }
  // robots.txt bocor
  if (!skipHttp && timeLeft()) {
    const robotsR = await req2(base + "/robots.txt", { timeout: budgetTimeout(7000), bodyCap: 65536 });
    if (robotsR.status === 200 && robotsR.body && !sameAsBaseline(robotsR)) {
      const dis = [...robotsR.body.matchAll(/^\s*Disallow:\s*(\S+)/gim)].map((m) => m[1]);
      const sensDis = dis.filter((x) => /(^|\/)(admin|backup|config|private|staging|internal|secret|db|\.env)(\/|$|\*)/i.test(x));
      if (sensDis.length) findings.push(finding("robots", "robots.txt Membocorkan Jalur", "peringatan", "rendah", "robots.txt menyebut jalur sensitif: " + sensDis.slice(0, 5).join(", ") + ".", "robots.txt bisa dibaca siapa pun; jalur rahasia yang disebut di sana justru jadi peta bagi penyerang.", "Jangan andalkan robots.txt untuk menyembunyikan jalur; lindungi dengan login dan hapus sebutan jalur sensitif.", sensDis.slice(0, 6).map((x) => "Disallow: " + x).join("\n"), { title: "robots.txt Leaks Paths", detail: "robots.txt names sensitive paths: " + sensDis.slice(0, 5).join(", ") + ".", impact: "Anyone can read robots.txt; secret paths named there become a map for attackers.", fix: "Do not rely on robots.txt to hide paths; protect them with login and remove sensitive mentions." }));
      else findings.push(finding("robots", "robots.txt Membocorkan Jalur", "lolos", "-", "robots.txt ada dan tidak menyebut jalur sensitif.", "", "", "Baris Disallow: " + dis.length, { title: "robots.txt Leaks Paths", detail: "robots.txt exists and names no sensitive paths.", evidence: "Disallow lines: " + dis.length }));
    } else findings.push(finding("robots", "robots.txt Membocorkan Jalur", "info", "-", "Tidak ada robots.txt (atau tidak terbaca).", "", "", "GET /robots.txt → " + (robotsR.error || robotsR.status), { title: "robots.txt Leaks Paths", detail: "No robots.txt (or unreadable).", evidence: "GET /robots.txt → " + (robotsR.error || robotsR.status) }));
  } else skipInfo("robots", "robots.txt Membocorkan Jalur", "robots.txt Leaks Paths");
  // Halaman error bocor
  if (!skipHttp && timeLeft()) {
    const errR = await req2(base + "/siap-aman-halaman-tidak-ada-404", { timeout: budgetTimeout(7000), bodyCap: 131072 });
    const errBody = errR.body || "";
    const leakMarkers = ["Traceback (most recent call last)", "Stack trace:", "Fatal error:", "SQL syntax", "Microsoft OLE DB", "at Object.", "NullPointerException", "System.Web.HttpException"];
    const leakHit = leakMarkers.filter((m) => errBody.includes(m));
    if (/Parse error:/i.test(errBody) && /in\s+\/\S+\.php/i.test(errBody)) leakHit.push("Parse error (jalur berkas)");
    if (/Warning:/i.test(errBody) && /in\s+\/\S+\.php on line/i.test(errBody)) leakHit.push("Warning (jalur berkas)");
    if (leakHit.length) findings.push(finding("errorleak", "Pesan Error Membocorkan Detail", "peringatan", "sedang", "Halaman error menampilkan detail teknis: " + leakHit.join(", ") + ".", "Detail error membantu penyerang memetakan teknologi dan jalur berkas server.", "Tampilkan halaman error umum ke pengunjung; catat detailnya hanya di log server.", "GET /siap-aman-halaman-tidak-ada-404 → " + errR.status + " (penanda: " + leakHit.join(", ") + ")", { title: "Error Messages Leak Details", detail: "The error page shows technical details: " + leakHit.join(", ") + ".", impact: "Error details help attackers map server technology and file paths.", fix: "Show generic error pages to visitors; keep details only in server logs.", evidence: "GET /siap-aman-halaman-tidak-ada-404 → " + errR.status + " (markers: " + leakHit.join(", ") + ")" }));
    else findings.push(finding("errorleak", "Pesan Error Membocorkan Detail", "lolos", "-", "Halaman error tidak membocorkan detail teknis.", "", "", "GET halaman tidak ada → " + (errR.error || errR.status), { title: "Error Messages Leak Details", detail: "The error page leaks no technical details.", evidence: "GET nonexistent page → " + (errR.error || errR.status) }));
  } else skipInfo("errorleak", "Pesan Error Membocorkan Detail", "Error Messages Leak Details");
  if (cancelled()) return;
  // Panel admin & dokumentasi API (verifikasi isi + garis dasar soft-404)
  const adminPaths = ["/admin", "/wp-admin", "/administrator", "/swagger", "/swagger-ui.html", "/api-docs", "/openapi.json", "/graphql"];
  if (!skipHttp && timeLeft()) {
    const adminHits = []; const docHits = [];
    await Promise.all(adminPaths.map(async (pth) => {
      const r = await req2(base + pth, { follow: false, timeout: budgetTimeout(7000), bodyCap: 32768 });
      if (r.status !== 200 || sameAsBaseline(r)) return;
      const body = r.body || "";
      if (/swagger|api-docs|openapi/.test(pth)) {
        if (/swagger-ui|swagger/i.test(body) || /"openapi"\s*:|"swagger"\s*:/.test(body)) docHits.push(pth);
      } else if (pth === "/graphql") {
        adminHits.push(pth);
      } else if (/type\s*=\s*["']password["']/i.test(body) || /login|masuk|sign\s?in/i.test(body.slice(0, 4000))) {
        adminHits.push(pth);
      }
    }));
    let gqlIntrospect = false;
    if (adminHits.includes("/graphql")) {
      const g = await req2(base + "/graphql?query=" + encodeURIComponent("{__schema{queryType{name}}}"), { timeout: budgetTimeout(7000), bodyCap: 32768 });
      if (g.body && g.body.includes("__schema") && g.body.includes("queryType")) gqlIntrospect = true;
    }
    if (gqlIntrospect || docHits.length) findings.push(finding("adminpanel", "Panel Admin & Dokumentasi API Terbuka", "gagal", "sedang", (gqlIntrospect ? "GraphQL introspection terbuka. " : "") + (docHits.length ? "Dokumentasi API terbuka: " + docHits.join(", ") + "." : ""), "Dokumentasi API memberi peta lengkap endpoint kepada penyerang.", "Batasi dokumentasi API dan GraphQL introspection hanya untuk lingkungan pengembangan atau pengguna masuk.", [...docHits, ...(gqlIntrospect ? ["/graphql (introspection)"] : [])].map((x) => "GET " + x + " → 200 (isi terverifikasi)").join("\n"), { title: "Admin Panels & API Docs Exposed", detail: (gqlIntrospect ? "GraphQL introspection is open. " : "") + (docHits.length ? "API documentation is open: " + docHits.join(", ") + "." : ""), impact: "API documentation gives attackers a complete endpoint map.", fix: "Restrict API documentation and GraphQL introspection to development environments or logged-in users.", evidence: [...docHits, ...(gqlIntrospect ? ["/graphql (introspection)"] : [])].map((x) => "GET " + x + " → 200 (content verified)").join("\n") }));
    else if (adminHits.length) findings.push(finding("adminpanel", "Panel Admin & Dokumentasi API Terbuka", "info", "-", "Halaman masuk admin terlihat publik: " + adminHits.join(", ") + ".", "Halaman login admin yang terbuka adalah sasaran serangan tebak kata sandi.", "Batasi panel admin dengan IP allowlist/VPN dan aktifkan 2FA admin.", adminHits.map((x) => "GET " + x + " → 200").join("\n"), { title: "Admin Panels & API Docs Exposed", detail: "Admin login pages are publicly visible: " + adminHits.join(", ") + ".", impact: "Open admin login pages are targets for password-guessing attacks.", fix: "Restrict admin panels with an IP allowlist/VPN and enable admin 2FA." }));
    else findings.push(finding("adminpanel", "Panel Admin & Dokumentasi API Terbuka", "lolos", "-", "Tidak ada panel admin atau dokumentasi API umum yang terbuka.", "", "", "Memeriksa " + adminPaths.length + " jalur umum dengan verifikasi isi → tidak ada yang terbukti terbuka.", { title: "Admin Panels & API Docs Exposed", detail: "No common admin panels or API documentation are open.", evidence: "Checked " + adminPaths.length + " common paths with content verification → none proven open." }));
  } else skipInfo("adminpanel", "Panel Admin & Dokumentasi API Terbuka", "Admin Panels & API Docs Exposed");
  if (cancelled()) return;
  // Kekuatan kunci sertifikat
  const keyInfo = await certKeyInfo(hostBare);
  if (keyInfo && keyInfo.bits) {
    const weakKey = (keyInfo.kind === "RSA" && keyInfo.bits < 2048) || (keyInfo.kind === "EC" && keyInfo.bits < 256);
    if (weakKey) findings.push(finding("certkey", "Kekuatan Kunci Sertifikat", "gagal", "sedang", "Kunci sertifikat " + keyInfo.kind + " hanya " + keyInfo.bits + "-bit (di bawah standar).", "Kunci lemah lebih mudah dipecahkan sehingga enkripsi bisa dibuka penyerang.", "Terbitkan ulang sertifikat dengan RSA 2048+ atau ECDSA P-256.", "Jenis kunci: " + keyInfo.kind + " " + keyInfo.bits + "-bit\nOCSP stapling: " + (keyInfo.ocsp ? "aktif" : "tidak terdeteksi"), { title: "Certificate Key Strength", detail: "The " + keyInfo.kind + " certificate key is only " + keyInfo.bits + "-bit (below standard).", impact: "Weak keys are easier to break, so encryption can be opened by attackers.", fix: "Reissue the certificate with RSA 2048+ or ECDSA P-256.", evidence: "Key type: " + keyInfo.kind + " " + keyInfo.bits + "-bit\nOCSP stapling: " + (keyInfo.ocsp ? "active" : "not detected") }));
    else findings.push(finding("certkey", "Kekuatan Kunci Sertifikat", "lolos", "-", "Kunci sertifikat " + keyInfo.kind + " " + keyInfo.bits + "-bit memenuhi standar.", "", "", "Jenis kunci: " + keyInfo.kind + " " + keyInfo.bits + "-bit\nOCSP stapling: " + (keyInfo.ocsp ? "aktif" : "tidak terdeteksi"), { title: "Certificate Key Strength", detail: "The " + keyInfo.kind + " " + keyInfo.bits + "-bit certificate key meets the standard.", evidence: "Key type: " + keyInfo.kind + " " + keyInfo.bits + "-bit\nOCSP stapling: " + (keyInfo.ocsp ? "active" : "not detected") }));
  } else findings.push(finding("certkey", "Kekuatan Kunci Sertifikat", "info", "-", "Kekuatan kunci sertifikat tidak terbaca pada pemeriksaan ini.", "", "", "Koneksi TLS untuk membaca kunci gagal.", { title: "Certificate Key Strength", detail: "Certificate key strength could not be read in this scan.", evidence: "TLS connection to read the key failed." }));
  // Pengambilalihan subdomain
  const takeoverServices = ["github.io", "herokuapp.com", "s3.amazonaws.com", "azurewebsites.net", "netlify.app", "vercel.app", "bitbucket.io", "surge.sh", "ghost.io", "readthedocs.io", "pantheonsite.io", "shopify.com"];
  const takeoverMarks = ["There isn't a GitHub Pages site here", "No such app", "The specified bucket does not exist", "Site not found", "The deployment could not be found", "No site at this address", "Repository not found", "There is no app configured at that hostname", "The resource you are looking for has been removed"];
  const takeoverHits = []; const takeoverRisk = [];
  let takeoverChecked = 0;
  for (const sub of subs.slice(0, 25)) {
    if (!timeLeft()) break;
    let cnames = [];
    try { cnames = await dns.resolveCname(sub); } catch { cnames = []; }
    const target = (cnames[0] || "").toLowerCase();
    if (!target || !takeoverServices.some((svc) => target.endsWith(svc))) continue;
    takeoverChecked++;
    let targetAlive = true;
    try { await dns.lookup(target); } catch { targetAlive = false; }
    if (!targetAlive) { takeoverRisk.push(sub + " → " + target + " (target tidak terdaftar)"); continue; }
    const r = await req2("https://" + sub + "/", { timeout: budgetTimeout(6000), bodyCap: 32768 });
    const bodyT = r.body || "";
    if (takeoverMarks.some((m) => bodyT.includes(m))) takeoverHits.push(sub + " → " + target);
  }
  if (takeoverHits.length) findings.push(finding("takeover", "Subdomain Bisa Diambil Alih", "gagal", "tinggi", "Subdomain menunjuk layanan yang sudah ditinggalkan: " + takeoverHits.join("; ") + ".", "Orang lain bisa mendaftarkan layanan tujuan dan mengambil alih subdomain atas nama domainmu (phishing, cookie).", "Hapus catatan DNS subdomain yang tidak dipakai, atau klaim kembali layanan tujuannya.", takeoverHits.join("\n"), { title: "Subdomain Takeover Risk", detail: "Subdomains point to abandoned services: " + takeoverHits.join("; ") + ".", impact: "Anyone can register the target service and take over the subdomain under your domain (phishing, cookies).", fix: "Delete DNS records for unused subdomains, or reclaim the target service." }));
  else if (takeoverRisk.length) findings.push(finding("takeover", "Subdomain Bisa Diambil Alih", "peringatan", "sedang", "Subdomain menunjuk target layanan yang tidak terdaftar: " + takeoverRisk.join("; ") + ".", "Target yang kosong bisa didaftarkan orang lain untuk mengambil alih subdomain.", "Hapus catatan DNS subdomain yang tidak dipakai.", takeoverRisk.join("\n"), { title: "Subdomain Takeover Risk", detail: "Subdomains point to unregistered service targets: " + takeoverRisk.join("; ") + ".", impact: "Empty targets can be registered by others to take over the subdomain.", fix: "Delete DNS records for unused subdomains." }));
  else if (!findings.some((f) => f.id === "takeover")) findings.push(finding("takeover", "Subdomain Bisa Diambil Alih", "lolos", "-", "Tidak ada subdomain yang menunjuk layanan terlantar.", "", "", "Memeriksa CNAME " + takeoverChecked + " subdomain berisiko dari catatan sertifikat.", { title: "Subdomain Takeover Risk", detail: "No subdomains point to abandoned services.", evidence: "Checked CNAMEs of " + takeoverChecked + " at-risk subdomains from certificate records." }));
  if (cancelled()) return;

  setStep(6, "Menyusun laporan");
  const weights = { tinggi: 15, sedang: 8, rendah: 4 };
  let score = 100;
  for (const f of findings) {
    if (f.status === "gagal") score -= weights[f.severity] || 5;
    else if (f.status === "peringatan") score -= Math.ceil((weights[f.severity] || 4) / 2);
  }
  score = Math.max(0, score);
  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "E";
  const prev = job.userId ? db.scans.find((x) => x.userId === job.userId && x.host === host) : null;
  let changes = null;
  if (prev) {
    const badNow = new Set(findings.filter((f) => f.status === "gagal" || f.status === "peringatan").map((f) => f.id));
    const badPrev = new Set((prev.findings || []).filter((f) => f.status === "gagal" || f.status === "peringatan").map((f) => f.id));
    const titleOf = (id) => { const f = findings.find((x) => x.id === id) || (prev.findings || []).find((x) => x.id === id) || {}; return { id, title: f.title || id, titleEn: f.titleEn || "" }; };
    const sevOf = (list, id) => { const f = (list || []).find((x) => x.id === id); return f ? f.status + "/" + f.severity : ""; };
    const severityChanges = [...badNow].filter((id) => badPrev.has(id) && sevOf(findings, id) !== sevOf(prev.findings, id)).map((id) => ({ ...titleOf(id), from: sevOf(prev.findings, id), to: sevOf(findings, id) }));
    changes = { scoreDelta: score - prev.score, prevScore: prev.score, newFindings: [...badNow].filter((id) => !badPrev.has(id)).map(titleOf), fixedFindings: [...badPrev].filter((id) => !badNow.has(id)).map(titleOf), severityChanges };
  }
  const result = { id: uid(), publicId: pubId(), isPublic: true, userId: job.userId, target: displayTarget, host, scannedAt: nowIso(), score, grade, cert, tls: tlsDeep, findings, changes };
  result.report = reportText(result);
  result.reportEn = reportTextEn(result);
  db.scans.unshift(result);
  let mineCount = 0;
  db.scans = db.scans.filter((x) => x.userId !== job.userId || ++mineCount <= 1000);
  saveDb();
  job.status = "selesai"; job.percent = 100; job.resultId = result.id; job.resultPublicId = result.publicId; job.finishedAt = Date.now();
}
function reportTextEn(r) {
  const sevEn = { tinggi: "HIGH", sedang: "MEDIUM", rendah: "LOW" };
  const lines = ["WEB SECURITY FINDINGS REPORT — SIAP Aman", "Site: " + r.target, "Scan date: " + r.scannedAt, "Standard-layer score: " + r.score + "/100 (grade " + r.grade + ")", "Layer checked: standard (surface). A poor standard layer means deeper layers are almost certainly worse; a good score means a tidy foundation, not a guarantee against deep flaws.", "", "FINDINGS:"];
  for (const f of r.findings.filter((x) => x.status === "gagal" || x.status === "peringatan")) {
    lines.push("- [" + (sevEn[f.severity] || f.severity.toUpperCase()) + "] " + (f.titleEn || f.title));
    lines.push("  Detail: " + (f.detailEn || f.detail));
    lines.push("  Evidence: " + (f.evidenceEn || f.evidence).replace(/\n/g, " | "));
    lines.push("  Impact: " + (f.impactEn || f.impact));
    lines.push("  Fix: " + (f.fixEn || f.fix));
    if (f.owasp) lines.push("  Standard: OWASP " + f.owasp);
  }
  if (r.changes) {
    lines.push("", "CHANGES SINCE PREVIOUS SCAN (score " + r.changes.prevScore + " → " + r.score + "):");
    for (const t of r.changes.fixedFindings) lines.push("- FIXED: " + (t.titleEn || t.title || t));
    for (const t of r.changes.newFindings) lines.push("- NEW: " + (t.titleEn || t.title || t));
    for (const t of (r.changes.severityChanges || [])) lines.push("- CHANGED: " + (t.titleEn || t.title || t) + " (" + t.from + " -> " + t.to + ")");
    if (!r.changes.fixedFindings.length && !r.changes.newFindings.length && !(r.changes.severityChanges || []).length) lines.push("- No finding changes.");
  }
  lines.push("", "This scan was passive/non-intrusive, reading only the site's public responses, within an official bug bounty program scope.");
  return lines.join("\n");
}
function reportText(r) {
  const lines = ["LAPORAN TEMUAN KEAMANAN WEB — SIAP Aman", "Situs: " + r.target, "Tanggal pemeriksaan: " + r.scannedAt, "Skor lapisan standar: " + r.score + "/100 (nilai " + r.grade + ")", "Lapisan yang diperiksa: standar (permukaan). Lapisan standar yang buruk berarti lapisan dalam hampir pasti lebih buruk; skor bagus berarti fondasi rapi, bukan jaminan bebas celah dalam.", "", "TEMUAN:"];
  for (const f of r.findings.filter((x) => x.status === "gagal" || x.status === "peringatan")) {
    lines.push("- [" + f.severity.toUpperCase() + "] " + f.title);
    lines.push("  Detail: " + f.detail);
    lines.push("  Bukti: " + f.evidence.replace(/\n/g, " | "));
    lines.push("  Dampak: " + f.impact);
    lines.push("  Perbaikan: " + f.fix);
    if (f.owasp) lines.push("  Standar: OWASP " + f.owasp);
  }
  if (r.changes) {
    lines.push("", "PERUBAHAN DARI PEMERIKSAAN SEBELUMNYA (skor " + r.changes.prevScore + " → " + r.score + "):");
    for (const t of r.changes.fixedFindings) lines.push("- DIPERBAIKI: " + (t.title || t));
    for (const t of r.changes.newFindings) lines.push("- BARU: " + (t.title || t));
    for (const t of (r.changes.severityChanges || [])) lines.push("- BERUBAH: " + (t.title || t) + " (" + t.from + " -> " + t.to + ")");
    if (!r.changes.fixedFindings.length && !r.changes.newFindings.length && !(r.changes.severityChanges || []).length) lines.push("- Tidak ada perubahan temuan.");
  }
  lines.push("", "Pemeriksaan dilakukan secara pasif/non-intrusif, hanya membaca respons publik situs, dalam ruang lingkup program bug bounty resmi.");
  return lines.join("\n");
}

// ---------- Info program otomatis ----------
let programsCache = null;
try { programsCache = JSON.parse(fs.readFileSync(CACHE_FILE, "utf8")); } catch {}
const ID_HINTS = ["goto", "gojek", "tokopedia", "bukalapak", "traveloka", "tiket", "blibli", "dana", "ovo", "shopee", "grab", "lazada", "telkom", "bca", "bri", "mandiri", "bni", "linkaja", "akulaku", "kredivo", "indodax", "pintu", "bibit", "ajaib", "stockbit"];
function fetchJson(urlStr) {
  return new Promise((resolve) => {
    let done = false; const finish = (v) => { if (!done) { done = true; resolve(v); } };
    https.get(urlStr, { timeout: 15000, headers: { Accept: "application/json", "User-Agent": "SIAP-Aman/2.0" } }, (res) => {
      let data = ""; let size = 0;
      res.on("data", (c) => { size += c.length; if (size > 4194304) { res.destroy(); finish(null); } else data += c; });
      res.on("end", () => { try { finish(JSON.parse(data)); } catch { finish(null); } });
      res.on("error", () => finish(null));
    }).on("error", () => finish(null));
  });
}
function fmtTglId(v) { const d = new Date(v); if (isNaN(d)) return String(v || "").slice(0, 10); try { return d.toLocaleDateString("id-ID", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }); } catch { return String(v).slice(0, 10); } }
function fmtTglEn(v) { const d = new Date(v); if (isNaN(d)) return String(v || "").slice(0, 10); try { return d.toLocaleDateString("en-US", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }); } catch { return String(v).slice(0, 10); } }
async function refreshPrograms() {
  const items = [];
  for (let page = 1; page <= 3; page++) {
    const data = await fetchJson("https://api.yeswehack.com/programs?results_per_page=50&page=" + page);
    if (!data || !Array.isArray(data.items)) break;
    items.push(...data.items);
    if (page >= (data.pagination ? data.pagination.nb_pages : 1)) break;
  }
  if (!items.length) return programsCache;
  const paid = items.filter((p) => p.bounty && !p.disabled && !p.archived && p.public).map((p) => {
    const name = (p.business_unit && p.business_unit.name) || p.title;
    const isId = p.country === "ID" || ID_HINTS.some((h) => (name + " " + p.title).toLowerCase().includes(h));
    const fmtN = (n, en) => { try { return Number(n).toLocaleString(en ? "en-US" : "id-ID"); } catch { return String(n); } };
    const rew = (en) => { const mn = p.bounty_reward_min, mx = p.bounty_reward_max; if (mn && mx) return "€" + fmtN(mn, en) + "–€" + fmtN(mx, en); if (mx) return (en ? "up to €" : "hingga €") + fmtN(mx, en); if (mn) return (en ? "from €" : "mulai €") + fmtN(mn, en); return en ? "per valid report (see official info)" : "per laporan valid (lihat info resmi)"; };
    return { name: name + " (YesWeHack)", detail: "Program bug bounty berbayar aktif. Hadiah " + rew(0) + " per laporan valid.", detailEn: "Active paid bug bounty program. Rewards " + rew(1) + " per valid report.", url: "https://www.yeswehack.com/programs/" + p.slug, isId, max: p.bounty_reward_max || 0 };
  }).sort((a, b) => (b.isId - a.isId) || (b.max - a.max));
  const autoItems = [...paid.filter((p) => p.isId), ...paid.filter((p) => !p.isId).slice(0, 8)].map(({ name, detail, detailEn, url }) => ({ name, detail, detailEn, url }));
  let ctfItems = (programsCache && programsCache.ctfItems) || [];
  try {
    const startTs = Math.floor(Date.now() / 1000); const finishTs = startTs + 75 * 86400;
    const evs = await fetchJson("https://ctftime.org/api/v1/events/?limit=14&start=" + startTs + "&finish=" + finishTs);
    if (Array.isArray(evs) && evs.length) ctfItems = evs.map((e) => ({ name: e.title + " (CTFtime)", detail: "Lomba CTF " + (e.format || "") + " mulai " + fmtTglId(e.start) + " s.d. " + fmtTglId(e.finish) + ". Penyelenggara: " + (e.organizers && e.organizers[0] ? e.organizers[0].name : "-") + ".", detailEn: (e.format || "") + " CTF competition from " + fmtTglEn(e.start) + " to " + fmtTglEn(e.finish) + ". Organizer: " + (e.organizers && e.organizers[0] ? e.organizers[0].name : "-") + ".", url: e.ctftime_url || e.url || "https://ctftime.org/" }));
  } catch {}
  const linkHealth = {};
  const baseUrls = [];
  for (const g of PROGRAMS_BASE) for (const it of (g.items || [])) if (it.url) baseUrls.push(it.url);
  await Promise.all([...new Set(baseUrls)].map(async (url) => {
    let r = await req2(url, { method: "HEAD", timeout: 8000, bodyCap: 0 });
    if (r.error || [403, 405, 501].includes(r.status)) r = await req2(url, { timeout: 8000, bodyCap: 0 });
    linkHealth[url] = !r.error && (r.status < 400 || r.status === 403);
  }));
  programsCache = { updatedAt: nowIso(), autoItems, ctfItems, linkHealth };
  try { fs.writeFileSync(CACHE_FILE, JSON.stringify(programsCache, null, 2)); } catch {}
  return programsCache;
}

// ---------- Belajar keamanan siber (kurikulum + cek tautan otomatis) ----------
const LEARN = [
  { id: "t0", title: "Tahap 0 — Mulai dari Nol", titleEn: "Stage 0 — Starting from Zero", desc: "Untuk yang benar-benar awam: paham dulu apa itu internet, web, dan komputer.", descEn: "For complete beginners: first understand the internet, the web, and computers.", items: [
    { id: "t0-web", title: "Cara kerja web", titleEn: "How the web works", desc: "Penjelasan MDN (Mozilla) tentang browser, server, dan halaman web. Baca pelan-pelan.", descEn: "MDN (Mozilla) explains browsers, servers, and web pages. Read slowly.", url: "https://developer.mozilla.org/id/docs/Learn_web_development/Getting_started/Web_standards/How_the_web_works", fallback: "https://developer.mozilla.org/en-US/docs/Learn_web_development/Getting_started/Web_standards/How_the_web_works", free: true },
    { id: "t0-komputer", title: "Dasar komputer", titleEn: "Computer basics", desc: "GCFLearnFree: berkas, folder, sistem operasi, dan internet dasar.", descEn: "GCFLearnFree: files, folders, operating systems, and internet basics.", url: "https://edu.gcfglobal.org/en/computerbasics/", fallback: "https://edu.gcfglobal.org/en/", free: true },
    { id: "t0-inggris", title: "Bahasa Inggris teknis dasar", titleEn: "Basic technical English", desc: "Hampir semua materi keamanan berbahasa Inggris. Latih kosakata teknis sedikit demi sedikit.", descEn: "Almost all security material is in English. Build technical vocabulary little by little.", url: "https://www.duolingo.com/", fallback: "https://www.duolingo.com/learn", free: true }
  ]},
  { id: "t1", title: "Tahap 1 — Fondasi IT & Jaringan", titleEn: "Stage 1 — IT & Networking Foundations", desc: "Fondasi wajib: jaringan, HTTP, dan Linux. Tanpa ini, celah web tidak akan masuk akal.", descEn: "Essential foundations: networking, HTTP, and Linux. Without these, web flaws will not make sense.", items: [
    { id: "t1-thm", title: "TryHackMe Pre-Security", titleEn: "TryHackMe Pre-Security", desc: "Jalur pemula interaktif: jaringan, web, Linux, Windows. Buat akun gratis.", descEn: "Interactive beginner path: networking, web, Linux, Windows. Free account.", url: "https://tryhackme.com/path/outline/presecurity", fallback: "https://tryhackme.com/", free: true },
    { id: "t1-http", title: "HTTP dasar (MDN)", titleEn: "HTTP basics (MDN)", desc: "Metode, header, status code, cookie — bahasa yang dipakai browser dan server.", descEn: "Methods, headers, status codes, cookies — the language browsers and servers speak.", url: "https://developer.mozilla.org/id/docs/Web/HTTP", fallback: "https://developer.mozilla.org/en-US/docs/Web/HTTP", free: true },
    { id: "t1-linux", title: "Linux Journey", titleEn: "Linux Journey", desc: "Belajar Linux dari nol sampai baris perintah dan jaringan.", descEn: "Learn Linux from zero to the command line and networking.", url: "https://linuxjourney.com/", fallback: "https://linuxjourney.com/lesson/the-shell", free: true },
    { id: "t1-bandit", title: "OverTheWire Bandit", titleEn: "OverTheWire Bandit", desc: "Latihan Linux berbentuk permainan level demi level lewat SSH.", descEn: "Level-by-level Linux practice game over SSH.", url: "https://overthewire.org/wargames/bandit/", fallback: "https://overthewire.org/wargames/", free: true }
  ]},
  { id: "t2", title: "Tahap 2 — Keamanan Web", titleEn: "Stage 2 — Web Security", desc: "Inti bug bounty: memahami celah web satu per satu.", descEn: "The core of bug bounty: understanding web flaws one by one.", items: [
    { id: "t2-owasp", title: "OWASP Top 10", titleEn: "OWASP Top 10", desc: "Daftar 10 risiko keamanan web terpenting menurut OWASP. Hafalkan kategorinya.", descEn: "The 10 most important web security risks per OWASP. Learn the categories.", url: "https://owasp.org/Top10/", fallback: "https://owasp.org/www-project-top-ten/", free: true },
    { id: "t2-portswigger", title: "PortSwigger Academy", titleEn: "PortSwigger Academy", desc: "Materi + lab gratis terbaik: XSS, SQL injection, CSRF, kontrol akses, dan banyak lagi.", descEn: "The best free material + labs: XSS, SQL injection, CSRF, access control, and more.", url: "https://portswigger.net/web-security", fallback: "https://portswigger.net/web-security/all-topics", free: true },
    { id: "t2-hacker101", title: "Hacker101", titleEn: "Hacker101", desc: "Video dan CTF pemula dari tim HackerOne.", descEn: "Beginner videos and CTFs from the HackerOne team.", url: "https://www.hacker101.com/", fallback: "https://www.hacker101.com/videos", free: true }
  ]},
  { id: "t3", title: "Tahap 3 — Lab Legal", titleEn: "Stage 3 — Legal Labs", desc: "Berlatih menyerang di tempat yang memang disediakan untuk itu. Hanya di sini serangan boleh dilakukan.", descEn: "Practice attacking where it is provided for that purpose. Attacks are only allowed here.", items: [
    { id: "t3-labs", title: "Lab PortSwigger", titleEn: "PortSwigger Labs", desc: "Selesaikan lab per topik: mulai XSS dan SQLi tingkat pemula.", descEn: "Finish labs per topic: start with beginner XSS and SQLi.", url: "https://portswigger.net/web-security/all-labs", fallback: "https://portswigger.net/web-security", free: true },
    { id: "t3-pico", title: "picoCTF", titleEn: "picoCTF", desc: "CTF ramah pemula dari Carnegie Mellon, latihan sepanjang tahun.", descEn: "Beginner-friendly CTF from Carnegie Mellon, practice all year.", url: "https://picoctf.org/", fallback: "https://picoctf.org/resources", free: true },
    { id: "t3-dvwa", title: "DVWA", titleEn: "DVWA", desc: "Aplikasi web sengaja rentan untuk latihan di komputermu sendiri.", descEn: "A deliberately vulnerable web app to practice on your own machine.", url: "https://github.com/digininja/DVWA", fallback: "https://github.com/digininja/DVWA/blob/master/README.md", free: true },
    { id: "t3-htb", title: "Hack The Box", titleEn: "Hack The Box", desc: "Mesin dan tantangan latihan tingkat lanjut.", descEn: "Advanced practice machines and challenges.", url: "https://www.hackthebox.com/", fallback: "https://app.hackthebox.com/", free: true }
  ]},
  { id: "t4", title: "Tahap 4 — Berburu Bug Bounty", titleEn: "Stage 4 — Bug Bounty Hunting", desc: "Masuk dunia nyata lewat jalur resmi. Hanya uji dalam ruang lingkup program atau izin tertulis.", descEn: "Enter the real world through official channels. Only test within program scope or written permission.", items: [
    { id: "t4-bssn", title: "BSSN VVDP/VVIP", titleEn: "BSSN VVDP/VVIP", desc: "Program pelaporan celah sistem negara Indonesia (sertifikat/penghargaan).", descEn: "Indonesia state-system vulnerability reporting program (certificates/recognition).", url: "https://bssn.go.id/", fallback: "https://www.bssn.go.id/", free: true },
    { id: "t4-ywh", title: "YesWeHack", titleEn: "YesWeHack", desc: "Platform bug bounty berbayar; ada perusahaan Indonesia seperti GoTo.", descEn: "Paid bug bounty platform; includes Indonesian companies such as GoTo.", url: "https://www.yeswehack.com/programs", fallback: "https://www.yeswehack.com/", free: true },
    { id: "t4-h1", title: "HackerOne", titleEn: "HackerOne", desc: "Platform bug bounty global terbesar.", descEn: "The largest global bug bounty platform.", url: "https://www.hackerone.com/", fallback: "https://hackerone.com/", free: true },
    { id: "t4-bc", title: "Bugcrowd", titleEn: "Bugcrowd", desc: "Platform bug bounty global lain dengan banyak program pemula.", descEn: "Another global bug bounty platform with many beginner programs.", url: "https://www.bugcrowd.com/", fallback: "https://bugcrowd.com/", free: true },
    { id: "t4-ctftime", title: "CTFtime", titleEn: "CTFtime", desc: "Kalender lomba CTF dunia; ikut lomba untuk pengalaman dan portofolio.", descEn: "World CTF competition calendar; join events for experience and portfolio.", url: "https://ctftime.org/", fallback: "https://ctftime.org/event/list/upcoming", free: true }
  ]},
  { id: "t5", title: "Tahap 5 — Profesional", titleEn: "Stage 5 — Professional", desc: "Sertifikasi dan karier: dari pemburu lepas menjadi profesional keamanan siber.", descEn: "Certification and career: from freelance hunter to cybersecurity professional.", items: [
    { id: "t5-google", title: "Google Cybersecurity Certificate", titleEn: "Google Cybersecurity Certificate", desc: "Sertifikat pemula dari Google (Coursera) untuk masuk dunia kerja keamanan.", descEn: "Google beginner certificate (Coursera) for entering security work.", url: "https://grow.google/certificates/cybersecurity/", fallback: "https://www.coursera.org/professional-certificates/google-cybersecurity", free: false },
    { id: "t5-secplus", title: "CompTIA Security+", titleEn: "CompTIA Security+", desc: "Sertifikasi dasar keamanan yang diakui industri global.", descEn: "Industry-recognized foundational security certification.", url: "https://www.comptia.org/certifications/security", fallback: "https://www.comptia.org/certifications", free: false },
    { id: "t5-ejpt", title: "eJPT", titleEn: "eJPT", desc: "Sertifikasi uji penetrasi tingkat pemula dari INE.", descEn: "Beginner penetration-testing certification from INE.", url: "https://security.ine.com/certifications/ejpt-certification/", fallback: "https://security.ine.com/", free: false },
    { id: "t5-oscp", title: "OSCP", titleEn: "OSCP", desc: "Sertifikasi uji penetrasi bergengsi dari OffSec; target jangka panjang.", descEn: "Prestigious penetration-testing certification from OffSec; a long-term target.", url: "https://www.offsec.com/courses/pen-200/", fallback: "https://www.offsec.com/courses/", free: false }
  ]}
];
let learnHealth = { checkedAt: null, links: {} };
try { learnHealth = JSON.parse(fs.readFileSync(path.join(DATA_DIR, "learn-cache.json"), "utf8")); } catch {}
async function refreshLearnHealth() {
  const all = [];
  for (const st of LEARN) for (const it of st.items) all.push(it);
  const links = {};
  const alive = async (url) => {
    let r = await req2(url, { method: "HEAD", timeout: 8000, bodyCap: 0 });
    if (r.error || [403, 405, 501].includes(r.status)) r = await req2(url, { timeout: 8000, bodyCap: 0 });
    return { ok: !r.error && (r.status < 400 || r.status === 403), status: r.status || 0 };
  };
  await Promise.all(all.map(async (it) => {
    const first = await alive(it.url);
    if (first.ok) { links[it.id] = { ok: true, status: first.status, effective: it.url, via: "utama" }; return; }
    if (it.fallback) {
      const fb = await alive(it.fallback);
      if (fb.ok) { links[it.id] = { ok: true, status: fb.status, effective: it.fallback, via: "cadangan" }; return; }
    }
    links[it.id] = { ok: false, status: first.status, effective: "https://web.archive.org/web/" + it.url, via: "arsip" };
  }));
  learnHealth = { checkedAt: nowIso(), links };
  try { fs.writeFileSync(path.join(DATA_DIR, "learn-cache.json"), JSON.stringify(learnHealth, null, 2)); } catch {}
  return learnHealth;
}


// ---------- Kisah nyata & berita cyber (terverifikasi + RSS otomatis) ----------
const STORIES = [
  { id: "santiago", cat: "hunter", title: "Santiago Lopez — Miliarder Bug Bounty Pertama di Usia 19", titleEn: "Santiago Lopez — First Bug Bounty Millionaire at 19", amount: "US$1.000.000+", amountEn: "US$1,000,000+", body: "Remaja Argentina ini mulai berburu bug di HackerOne pada usia 16 tahun; hadiah pertamanya hanya US$50. Tiga tahun kemudian, Maret 2019, ia menjadi orang pertama di dunia yang menembus US$1 juta dari bug bounty legal, dengan 1.600+ celah dilaporkan ke Twitter, Verizon, dan pemerintah AS. Keahlian utamanya: celah IDOR — celah yang juga diajarkan di halaman Belajar aplikasi ini.", bodyEn: "This Argentinian teenager started hunting on HackerOne at 16; his first bounty was just US$50. Three years later, in March 2019, he became the first person in the world to pass US$1 million from legal bug bounties, with 1,600+ flaws reported to Twitter, Verizon, and the US government. His specialty: IDOR flaws — also taught in this app's Learn page.", source: "Threatpost / HackerOne", url: "https://threatpost.com/teen-1m-bug-bounties-hackerone/142470/", year: "2019" },
  { id: "zaid", cat: "hunter", title: "Muhammad Zaid Ghifari — Lulusan SMP dari Kalimantan, Rp2,3 Miliar dari Bug Bounty", titleEn: "Muhammad Zaid Ghifari — Junior-High Graduate from Kalimantan, Rp2.3 Billion from Bug Bounties", amount: "US$137.799 total", amountEn: "US$137,799 total", body: "Bug hunter Indonesia asal Kalimantan ini hanya lulusan SMP dan mulai belajar keamanan siber tahun 2019. Akhir 2025 ia menerima US$25.250 (sekitar Rp423 juta) dari satu laporan celah tingkat tinggi di Shopify lewat HackerOne. Total hadiahnya mencapai US$137.799 (sekitar Rp2,3 miliar) dari Google, Microsoft, Apple, Netflix, Yahoo, dan lainnya — kebanyakan dari celah XSS. Kini ia co-founder perusahaan keamanan BorneoSec dan pembicara pelatihan talenta siber Kementerian Ekraf.", bodyEn: "This Indonesian bug hunter from Kalimantan only finished junior high school and started learning cybersecurity in 2019. In late 2025 he received US$25,250 (about Rp423 million) from a single high-severity report on Shopify via HackerOne. His total reached US$137,799 (about Rp2.3 billion) from Google, Microsoft, Apple, Netflix, Yahoo, and others — mostly XSS flaws. He is now co-founder of security firm BorneoSec and a speaker in the Ministry of Creative Economy cyber-talent training.", source: "WIMISEC / Kementerian Ekraf", url: "https://blog.wimisec.or.id/3-lapis-kunci-pintu-digitalmu/", year: "2025" },
  { id: "arga", cat: "hunter", title: "Muhamad Arga Reksapati — Mahasiswa Bandung Dapat Rp66 Juta dari Anthropic", titleEn: "Muhamad Arga Reksapati — Bandung Student Earns Rp66 Million from Anthropic", amount: "US$3.700 (±Rp66 juta)", amountEn: "US$3,700 (±Rp66 million)", body: "Mahasiswa Teknik Informatika Universitas Teknologi Bandung ini menemukan celah pada mekanisme konsistensi data GitHub Issue/Pull Request di sistem Claude AI milik Anthropic. Laporannya lewat program bug bounty resmi Anthropic di HackerOne dinyatakan valid dan diganjar US$3.700. Bukti mahasiswa Indonesia bisa bersaing di tingkat internasional.", bodyEn: "This informatics student at Universitas Teknologi Bandung found a flaw in the GitHub Issue/Pull Request data-consistency mechanism of Anthropic's Claude AI. His report through Anthropic's official HackerOne program was validated and rewarded US$3,700. Proof Indonesian students can compete internationally.", source: "Teknologi.id", url: "https://teknologi.id/tekno/mahasiswa-bandung-temukan-celah-claude-ai-diganjar-rp66-juta-dari-anthropic", year: "2026" },
  { id: "tommy", cat: "hunter", title: "Tommy DeVoss — Dari Penjara Federal ke US$160.000 Sehari", titleEn: "Tommy DeVoss — From Federal Prison to US$160,000 in One Day", amount: "US$160.000 / hari", amountEn: "US$160,000 / day", body: "Tommy DeVoss (@dawgyg) pernah dipenjara federal karena membobol komputer tanpa izin. Setelah bebas, ia memakai keahlian yang sama secara legal lewat bug bounty. Pada 18 Oktober 2018 ia dibayar US$160.000 dalam satu hari, pernah meraih US$101.000 dalam satu acara live hacking HackerOne, dan masuk klub miliarder bug bounty. Pelajarannya: keahlian yang sama bisa berujung penjara atau kekayaan — bedanya izin.", bodyEn: "Tommy DeVoss (@dawgyg) served federal prison time for breaking into computers without permission. After release, he used the same skills legally through bug bounties. On 18 October 2018 he was paid US$160,000 in a single day, once earned US$101,000 at one HackerOne live-hacking event, and joined the bug bounty millionaire club. The lesson: the same skill can end in prison or wealth — the difference is permission.", source: "Darknet Diaries / BleepingComputer", url: "https://www.bleepingcomputer.com/news/security/100-million-in-bounties-paid-via-hackerone-to-ethical-hackers/", year: "2018–2019" },
  { id: "frans", cat: "hunter", title: "Frans Rosén — Spesialis CORS dari Swedia", titleEn: "Frans Rosén — CORS Specialist from Sweden", amount: "US$1.000.000+", amountEn: "US$1,000,000+", body: "Peneliti Swedia ini masuk klub US$1 juta HackerOne pada 2019 dengan 876+ laporan. Ia terkenal menemukan kesalahan konfigurasi CORS yang memungkinkan situs asing membaca data sensitif — persis salah satu pemeriksaan baru di SIAP Aman. Di Swedia, pemburu papan atas bisa berpenghasilan 6,3 kali gaji median negaranya.", bodyEn: "This Swedish researcher joined HackerOne's US$1 million club in 2019 with 876+ reports. He is known for finding CORS misconfigurations that let foreign sites read sensitive data — exactly one of SIAP Aman's newer checks. In Sweden, a top hunter can earn 6.3 times the national median wage.", source: "BleepingComputer / HackerOne", url: "https://www.bleepingcomputer.com/news/security/five-more-hackers-become-millionaires-on-hackerone/", year: "2019" },
  { id: "guang", cat: "hunter", title: "Guang Gong — US$112.500 dari Satu Rantai Eksploit Pixel", titleEn: "Guang Gong — US$112,500 from One Pixel Exploit Chain", amount: "US$112.500", amountEn: "US$112,500", body: "Peneliti Guang Gong menggabungkan celah eksekusi kode jarak jauh di Chrome dengan celah keluar sandbox di Android untuk membobol ponsel Pixel — hadiah terbesar Google tahun 2017 sebesar US$112.500. Pixel saat itu satu-satunya ponsel yang tidak berhasil dibobol di kompetisi Mobile Pwn2Own.", bodyEn: "Researcher Guang Gong chained a remote code execution flaw in Chrome with a sandbox escape in Android to compromise Pixel phones — Google's largest reward of 2017 at US$112,500. Pixel was then the only phone not exploited at the Mobile Pwn2Own competition.", source: "Google VRP / Wccftech", url: "https://wccftech.com/earn-millions-google-bug-bounty-rewards/", year: "2017" },
  { id: "wouter", cat: "hunter", title: "Wouter ter Maat — US$100.000 dari Google Cloud Shell", titleEn: "Wouter ter Maat — US$100,000 from Google Cloud Shell", amount: "US$100.000", amountEn: "US$100,000", body: "Peneliti Belanda ini memenangkan hadiah tahunan pertama Google Cloud Platform: celah container escape di Cloud Shell yang memberi akses root ke server induk. Hadiahnya US$100.000. Google membayar total hampir US$12 juta ke 600+ peneliti sepanjang 2024, dengan hadiah tunggal terbesar Chrome US$100.115.", bodyEn: "This Dutch researcher won Google Cloud Platform's first annual top prize: a container-escape flaw in Cloud Shell giving root access to the host. The prize: US$100,000. Google paid nearly US$12 million to 600+ researchers through 2024, with the largest single Chrome reward at US$100,115.", source: "Threatpost / Google", url: "https://threatpost.com/100k-google-cloud-shell-root-compromise/153665/", year: "2020" },
  { id: "tokopedia", cat: "incident", title: "Tokopedia 2020 — 91 Juta Akun Dijual US$5.000", titleEn: "Tokopedia 2020 — 91 Million Accounts Sold for US$5,000", amount: "91 juta akun", amountEn: "91 million accounts", body: "Mei 2020, basis data 91 juta akun Tokopedia (nama, email, tanggal lahir, nomor HP, kata sandi ter-hash) dijual di pasar gelap hanya US$5.000 (sekitar Rp74 juta). Ratusan ribu kata sandi hasil crack kemudian dibagikan gratis. Satu celah yang tidak ditemukan tepat waktu bisa berdampak ke puluhan juta orang.", bodyEn: "In May 2020, a database of 91 million Tokopedia accounts (names, emails, birth dates, phone numbers, hashed passwords) was sold on a dark market for just US$5,000 (about Rp74 million). Hundreds of thousands of cracked passwords were later shared free. One flaw not found in time can affect tens of millions of people.", source: "BleepingComputer", url: "https://www.bleepingcomputer.com/news/security/hacker-sells-91-million-tokopedia-accounts-cracked-passwords-shared/", year: "2020" },
  { id: "pdns", cat: "incident", title: "PDNS 2024 — Pusat Data Nasional Lumpuh oleh Ransomware", titleEn: "PDNS 2024 — National Data Center Paralyzed by Ransomware", amount: "200+ instansi lumpuh", amountEn: "200+ agencies down", body: "Juni 2024, ransomware Brain Cipher (varian LockBit 3.0) menyerang Pusat Data Nasional Sementara 2 di Surabaya. Lebih dari 200 instansi pemerintah terdampak, layanan imigrasi di bandara kacau berhari-hari, dan pelaku meminta tebusan US$8 juta (sekitar Rp131 miliar) yang ditolak pemerintah. Menurut BSSN, hanya sekitar 2% data yang punya cadangan di lokasi lain — pelajaran terbesar: cadangan terpisah dan teruji menentukan segalanya.", bodyEn: "In June 2024, Brain Cipher ransomware (a LockBit 3.0 variant) hit Temporary National Data Center 2 in Surabaya. More than 200 government agencies were affected, airport immigration services were chaotic for days, and the attackers demanded US$8 million (about Rp131 billion), which the government refused. Per BSSN, only about 2% of the data had backups elsewhere — the biggest lesson: separate, tested backups decide everything.", source: "BSSN / Antara via Legia Technology", url: "https://legiatechnology.com/blog/ransomware-lessons-national-data-center-incident-2024/", year: "2024" }
];
const NEWS_FEEDS = [
  { name: "The Hacker News", url: "https://feeds.feedburner.com/TheHackersNews" },
  { name: "BleepingComputer", url: "https://www.bleepingcomputer.com/feed/" },
  { name: "Krebs on Security", url: "https://krebsonsecurity.com/feed/" }
];
let newsCache = { updatedAt: null, items: [] };
try { newsCache = JSON.parse(fs.readFileSync(path.join(DATA_DIR, "news-cache.json"), "utf8")); } catch {}
function rssItems(xml, sourceName) {
  const out = [];
  const items = String(xml || "").split(/<item[\s>]/i).slice(1, 9);
  for (const it of items) {
    const pick = (tag) => { const m = new RegExp("<" + tag + "[^>]*>([\\s\\S]*?)</" + tag + ">", "i").exec(it); return m ? m[1].replace(/<!\[CDATA\[|\]\]>/g, "").replace(/<[^>]+>/g, "").trim() : ""; };
    const title = pick("title"); const link = pick("link"); const date = pick("pubDate");
    if (title && link) out.push({ title: title.slice(0, 180), url: link, date: date ? new Date(date).toISOString() : null, source: sourceName });
  }
  return out;
}
async function refreshNews() {
  const all = [];
  for (const f of NEWS_FEEDS) {
    try { const r = await req2(f.url, { timeout: 15000, bodyCap: 4194304 }); if (r.body) all.push(...rssItems(r.body, f.name)); } catch {}
  }
  if (all.length) {
    all.sort((a, b) => new Date(b.date || 0) - new Date(a.date || 0));
    newsCache = { updatedAt: nowIso(), items: all.slice(0, 18) };
    try { fs.writeFileSync(path.join(DATA_DIR, "news-cache.json"), JSON.stringify(newsCache, null, 2)); } catch {}
  }
  return newsCache;
}

function programsPayload() {
  const groups = JSON.parse(JSON.stringify(PROGRAMS_BASE));
  if (programsCache && programsCache.autoItems && programsCache.autoItems.length) groups.unshift({ group: "Memberi uang — diperbarui otomatis dari YesWeHack", groupEn: "Pays money — auto-updated from YesWeHack", items: programsCache.autoItems });
  if (programsCache && programsCache.ctfItems && programsCache.ctfItems.length) groups.push({ group: "Lomba CTF dunia — diperbarui otomatis dari CTFtime", groupEn: "World CTF competitions — auto-updated from CTFtime", items: programsCache.ctfItems });
  return { updatedAt: programsCache ? programsCache.updatedAt : null, groups, linkHealth: (programsCache && programsCache.linkHealth) || {} };
}

// ---------- Server ----------
const MIME = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".json": "application/json", ".png": "image/png", ".webp": "image/webp", ".svg": "image/svg+xml", ".webmanifest": "application/manifest+json" };
const server = http.createServer(async (req, res) => {
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' https://challenges.cloudflare.com https://accounts.google.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://api.pwnedpasswords.com https://accounts.google.com; frame-src https://challenges.cloudflare.com https://accounts.google.com; frame-ancestors 'self'; base-uri 'self'; form-action 'self'");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
  res.setHeader("Cross-Origin-Resource-Policy", "same-site");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  const u = new URL(req.url, "http://localhost");
  if (req.method === "POST" && u.pathname.startsWith("/api/") && req.headers.authorization && rateLimited("authpost|" + sha256(String(req.headers.authorization)).slice(0, 16), 600, 60e3)) { res.writeHead(429, { "Content-Type": "application/json", "Cache-Control": "no-store" }); return res.end(JSON.stringify({ error: "Terlalu banyak permintaan. Tunggu sebentar.", code: "auth.rate" })); }
  const sendJson = (code, obj, extraHeaders) => { if (res.headersSent || res.writableEnded) return; res.writeHead(code, Object.assign({ "Content-Type": "application/json", "Cache-Control": "no-store" }, extraHeaders || {})); res.end(JSON.stringify(obj)); };
  const readBody = () => new Promise((resolve, reject) => { let b = ""; let size = 0; let over = false; req.on("data", (c) => { size += c.length; if (size > 65536) { if (!over) { over = true; try { res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" }); res.end(JSON.stringify({ error: "Isi permintaan terlalu besar.", code: "generic" })); } catch {} reject(Object.assign(new Error("tooLarge"), { tooLarge: true })); } } else b += c; }); req.on("end", () => { if (over) return; if (!b.trim()) return resolve({}); try { resolve(JSON.parse(b)); } catch { try { res.writeHead(400, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }); res.end(JSON.stringify({ error: "Isi permintaan bukan JSON yang valid.", code: "auth.badJson" })); } catch {} reject(Object.assign(new Error("badJson"), { badJson: true })); } }); req.on("error", () => resolve({})); });
  const me = () => userFromReq(req);
  const needAuth = () => { const user = me(); if (!user) sendJson(401, { error: "Silakan masuk dulu.", code: "auth.needLogin" }); return user; };
  const needVerified = (user) => { if (user.emailVerified === false && !isOwner(user)) { sendJson(403, { error: "Konfirmasi email dulu sebelum memakai fitur ini. Tautan konfirmasi ada di emailmu atau minta lagi dari halaman Akun Saya.", code: "auth.needVerify" }); return false; } return true; };
  const validateTarget = async (raw) => {
    let t = String(raw || "").trim();
    if (!t) return { error: "Masukkan alamat situs dulu.", code: "scan.badTarget" };
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t) && !/^https?:\/\//i.test(t)) return { error: "Skema alamat tidak didukung. Pakai http:// atau https://.", code: "scan.badTarget" };
    if (!/^https?:\/\//i.test(t)) t = "https://" + t;
    let tu;
    try { tu = new URL(t); } catch { return { error: "Alamat situs tidak valid.", code: "scan.badTarget" }; }
    if (tu.username || tu.password) return { error: "Alamat tidak boleh memuat nama pengguna/kata sandi.", code: "scan.badTarget" };
    const hnBare = tu.hostname.replace(/^\[|\]$/g, "");
    if (!hnBare.includes(".") && !net.isIP(hnBare)) return { error: "Alamat situs tidak valid.", code: "scan.badTarget" };
    const port = tu.port ? Number(tu.port) : (tu.protocol === "https:" ? 443 : 80);
    if (port !== 80 && port !== 443) return { error: "Port khusus tidak didukung. Pakai alamat tanpa port (80/443).", code: "scan.badTarget" };
    const resolved = await resolvePublic(hnBare);
    if (!resolved) return { error: "Alamat itu menunjuk jaringan privat/internal atau tidak terdaftar, jadi tidak boleh dipindai.", code: "scan.blockedTarget" };
    tu.search = ""; tu.hash = "";
    return { target: tu.toString() };
  };

  try {
    if (u.pathname === "/api/auth/register" && req.method === "POST") {
      if (rateLimited("register|" + clientIp(req), 5, 3600e3)) return sendJson(429, { error: "Terlalu banyak pendaftaran dari jaringan ini. Coba lagi nanti.", code: "auth.rate" });
      const { name, email, password, turnstileToken } = await readBody();
      if (String(name || "").trim().length > 100) return sendJson(400, { error: "Nama maksimal 100 karakter.", code: "auth.badEmail" });
      if (!(await checkTurnstile(turnstileToken, clientIp(req)))) return sendJson(400, { error: "Verifikasi anti-bot gagal. Muat ulang halaman dan coba lagi.", code: "auth.turnstile" });
      const em = String(email || "").trim().toLowerCase();
      if (!name || !(em.length<=254&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em))) return sendJson(400, { error: "Nama dan email yang valid wajib diisi.", code: "auth.badEmail" });
      const pwErr = passwordPolicyError(String(password || ""), em);
      if (pwErr) return sendJson(400, { error: pwErr, code: "auth.weakPw" });
      if (db.users.some((x) => x.email === em)) return sendJson(409, { error: "Email sudah terdaftar. Silakan masuk.", code: "auth.emailTaken" });
      if (await passwordBreached(String(password))) return sendJson(400, { error: "Kata sandi ini pernah bocor di internet. Pakai kata sandi lain yang belum pernah dipakai.", code: "auth.breachedPw" });
      const user = { id: uid(), name: String(name).trim(), email: em, passwordHash: await hashPassword(String(password)), plan: "gratis", createdAt: nowIso(), emailVerified: false, knownDevices: [] };
      db.users.push(user);
      for (const t of db.teams) for (const m of t.members) if (m.userId === "pending:" + em) m.userId = user.id;
      saveDb();
      noteNewDevice(user, req);
      await sendVerifyEmail(user, req, "verify");
      return sendJson(201, { token: makeSession(user.id, req), user: publicUser(user), needVerify: true });
    }
    if (u.pathname === "/api/auth/login" && req.method === "POST") {
      const ip = clientIp(req);
      if (rateLimited("login|" + ip, 30, 15 * 60e3)) return sendJson(429, { error: "Terlalu banyak percobaan masuk dari jaringan ini. Coba lagi 15 menit lagi.", code: "auth.rate" });
      const { email, password, code, turnstileToken } = await readBody();
      if (!(await checkTurnstile(turnstileToken, ip))) return sendJson(400, { error: "Verifikasi anti-bot gagal. Muat ulang halaman dan coba lagi.", code: "auth.turnstile" });
      const em = String(email || "").trim().toLowerCase();
      if (loginBlocked(em, ip)) return sendJson(429, { error: "Terlalu banyak percobaan masuk. Coba lagi 15 menit lagi.", code: "auth.locked" });
      const user = db.users.find((x) => x.email === em);
      if (!user) { await verifyPassword(String(password || ""), DUMMY_PW_HASH); noteLoginFail(em, ip); return sendJson(401, { error: "Email atau kata sandi salah.", code: "auth.badCreds" }); }
      if (!(await verifyPassword(String(password || ""), user.passwordHash))) { noteLoginFail(em, ip); return sendJson(401, { error: "Email atau kata sandi salah.", code: "auth.badCreds" }); }
      if (user.twofaSecret) { if (!code) return sendJson(200, { need2fa: true }); if (!totpCounterOk(user, code) && !(await recoveryCodeOk(user, code))) { noteLoginFail(em, ip); return sendJson(401, { error: "Kode 2FA salah.", code: "auth.2faBad" }); } if (!String(user.twofaSecret).startsWith("enc:v1:")) user.twofaSecret = encSecret(user.twofaSecret); saveDb(); }
      clearLoginFails(em, ip);
      noteNewDevice(user, req);
      return sendJson(200, { token: makeSession(user.id, req), user: publicUser(user) });
    }
    if (u.pathname === "/api/auth/logout" && req.method === "POST") {
      const m = /^Bearer\s+(.+)$/.exec(req.headers.authorization || "");
      if (m) { db.sessions = db.sessions.filter((s) => s.tokenHash !== sha256(m[1])); saveDb(); }
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/me" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      return sendJson(200, { user: publicUser(user) });
    }
    if (u.pathname === "/api/auth/forgot" && req.method === "POST") {
      const { email } = await readBody();
      const em = String(email || "").trim().toLowerCase();
      const limited = rateLimited("forgot|" + clientIp(req), 5, 3600e3) || rateLimited("forgotmail|" + em, 3, 3600e3);
      const user = limited ? null : db.users.find((x) => x.email === em);
      if (user) {
        for (const r of db.resets) if (r.userId === user.id && !r.used) r.used = true; // tautan reset lama dibatalkan
        const token = crypto.randomBytes(32).toString("hex");
        db.resets.push({ id: uid(), userId: user.id, tokenHash: sha256(token), expiresAt: new Date(Date.now() + 3600e3).toISOString(), used: false });
        saveDb();
        sendResetEmail(em, baseUrl(req) + "/#/reset?token=" + token, user.lang).catch(() => {}); // jawab dulu: waktu respons tidak membocorkan email terdaftar
      }
      return sendJson(200, { ok: true, message: "Bila email terdaftar, tautan reset sudah dikirim. Tautan berlaku 1 jam." });
    }
    if (u.pathname === "/api/auth/reset" && req.method === "POST") {
      if (rateLimited("reset|" + clientIp(req), 20, 3600e3)) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi nanti.", code: "auth.rate" });
      const { token, password } = await readBody();
      const r = db.resets.find((x) => x.tokenHash === sha256(String(token || "")) && !x.used && new Date(x.expiresAt) > new Date());
      if (!r) return sendJson(400, { error: "Tautan reset tidak berlaku atau sudah kedaluwarsa.", code: "auth.resetInvalid" });
      const rUser = db.users.find((x) => x.id === r.userId);
      const pwErr = passwordPolicyError(String(password || ""), rUser ? rUser.email : "");
      if (pwErr) return sendJson(400, { error: pwErr, code: "auth.weakPw" });
      if (await passwordBreached(String(password))) return sendJson(400, { error: "Kata sandi ini pernah bocor di internet. Pakai kata sandi lain yang belum pernah dipakai.", code: "auth.breachedPw" });
      const user = db.users.find((x) => x.id === r.userId);
      user.passwordHash = await hashPassword(String(password));
      user.emailVerified = true;
      r.used = true;
      delete user.apiKeyHash; delete user.apiKeyLast4; // kunci API ikut dicabut saat kata sandi diatur ulang
      db.sessions = db.sessions.filter((s) => s.userId !== user.id);
      saveDb();
      sendEmail(user.email, user.lang === "en" ? "Password reset — SIAP Aman" : "Kata sandi diatur ulang — SIAP Aman", user.lang === "en" ? "Hello " + user.name + ",\n\nYour SIAP Aman password was just reset on " + new Date().toLocaleString("en-GB") + ". All devices have been signed out.\n\nIf this was not you, contact the platform owner and secure your email.\n\nSIAP Aman — Sistem Informasi Akbar Platform" : "Halo " + user.name + ",\n\nKata sandi akun SIAP Aman kamu baru saja diatur ulang pada " + new Date().toLocaleString("id-ID") + ". Semua perangkat telah dikeluarkan.\n\nBila ini bukan kamu, segera hubungi pemilik platform dan amankan emailmu.\n\nSIAP Aman — Sistem Informasi Akbar Platform");
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/change-password" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (ratePeek("chgpw|" + user.id, 5, 15 * 60e3).limited) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi 15 menit lagi.", code: "auth.rate" });
      const { oldPassword, newPassword } = await readBody();
      if (!(await verifyPassword(String(oldPassword || ""), user.passwordHash))) { rateConsume("chgpw|" + user.id); return sendJson(401, { error: "Kata sandi lama salah.", code: "auth.badCreds" }); }
      const pwErr2 = passwordPolicyError(String(newPassword || ""), user.email);
      if (pwErr2) return sendJson(400, { error: pwErr2 === "Kata sandi minimal 8 karakter." ? "Kata sandi baru minimal 8 karakter." : pwErr2, code: "auth.weakPw" });
      if (await passwordBreached(String(newPassword))) return sendJson(400, { error: "Kata sandi ini pernah bocor di internet. Pakai kata sandi lain yang belum pernah dipakai.", code: "auth.breachedPw" });
      user.passwordHash = await hashPassword(String(newPassword));
      delete user.apiKeyHash; delete user.apiKeyLast4; // kunci API ikut dicabut saat kata sandi diganti
      const mCur = /^Bearer\s+(.+)$/.exec(req.headers.authorization || "");
      db.sessions = db.sessions.filter((s) => s.userId !== user.id || (mCur && s.tokenHash === sha256(mCur[1])));
      saveDb();
      sendEmail(user.email, user.lang === "en" ? "Password changed — SIAP Aman" : "Kata sandi diubah — SIAP Aman", user.lang === "en" ? "Hello " + user.name + ",\n\nYour SIAP Aman password was just changed on " + new Date().toLocaleString("en-GB") + ". Other devices have been signed out.\n\nIf this was not you, reset your password via the Forgot password page.\n\nSIAP Aman — Sistem Informasi Akbar Platform" : "Halo " + user.name + ",\n\nKata sandi akun SIAP Aman kamu baru saja diubah pada " + new Date().toLocaleString("id-ID") + ". Perangkat lain telah dikeluarkan.\n\nBila ini bukan kamu, segera atur ulang kata sandi lewat halaman Lupa kata sandi.\n\nSIAP Aman — Sistem Informasi Akbar Platform");
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/profile" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      const { name } = await readBody();
      if (name !== undefined && String(name).trim().length > 100) return sendJson(400, { error: "Nama maksimal 100 karakter.", code: "auth.badEmail" });
      if (name) user.name = String(name).trim();
      saveDb();
      return sendJson(200, { user: publicUser(user) });
    }

    if (u.pathname === "/api/auth/export" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      const myTeams = db.teams.filter((t) => t.members.some((m) => m.userId === user.id)).map((t) => ({ nama: t.name, peranSaya: (t.members.find((m) => m.userId === user.id) || {}).role || "", anggota: t.members.map((m) => ({ nama: m.name || "", email: m.email, peran: m.role, status: m.status || "aktif" })) }));
      return sendJson(200, { dieksporPada: nowIso(), akun: { nama: user.name, email: user.email, paket: planOf(user), terdaftarSejak: user.createdAt, duaLangkah: !!user.twofaSecret, bahasa: user.lang || "id", webhook: user.webhookUrl || "" }, pemeriksaan: db.scans.filter((x) => x.userId === user.id), jadwal: db.schedules.filter((x) => x.userId === user.id), notifikasi: db.notifications.filter((x) => x.userId === user.id), progresBelajar: (db.learnProgress && db.learnProgress[user.id]) || [], tim: myTeams, sesi: db.sessions.filter((x) => x.userId === user.id).map((x) => ({ perangkat: x.device || "", masukPada: x.createdAt, aktifTerakhir: x.lastSeenAt || x.createdAt, kedaluwarsa: x.expiresAt })) });
    }
    if (u.pathname === "/api/auth/2fa/setup" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (ratePeek("2fa|" + user.id, 5, 15 * 60e3).limited) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi 15 menit lagi.", code: "auth.rate" });
      const { password, code } = await readBody();
      if (!user.passwordHash || !(await verifyPassword(String(password || ""), user.passwordHash))) { rateConsume("2fa|" + user.id); return sendJson(401, { error: "Kata sandi salah.", code: "auth.badCreds" }); }
      if (user.twofaSecret && !totpCounterOk(user, code) && !(await recoveryCodeOk(user, code))) { rateConsume("2fa|" + user.id); return sendJson(401, { error: "Kode 2FA aktif salah. Penggantian 2FA dibatalkan.", code: "auth.2faBad" }); }
      const plain = b32encode(crypto.randomBytes(20));
      user.twofaPending = encSecret(plain); user.twofaPendingExp = Date.now() + 15 * 60e3; saveDb();
      return sendJson(200, { secret: plain, otpauth: "otpauth://totp/SIAP%20Aman:" + encodeURIComponent(user.email) + "?secret=" + plain + "&issuer=SIAP%20Aman" });
    }
    if (u.pathname === "/api/auth/2fa/enable" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (ratePeek("2fa|" + user.id, 5, 15 * 60e3).limited) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi 15 menit lagi.", code: "auth.rate" });
      const { code, password } = await readBody();
      if (!user.passwordHash || !(await verifyPassword(String(password || ""), user.passwordHash))) { rateConsume("2fa|" + user.id); return sendJson(401, { error: "Kata sandi salah.", code: "auth.badCreds" }); }
      const pendingPlain = user.twofaPending && user.twofaPendingExp && user.twofaPendingExp > Date.now() ? decSecret(user.twofaPending) : "";
      const probe = { twofaSecret: pendingPlain, totpLastCounter: 0 };
      if (!pendingPlain || !totpCounterOk(probe, code)) { rateConsume("2fa|" + user.id); return sendJson(400, { error: "Kode tidak cocok atau penyiapan kedaluwarsa. Periksa jam perangkat dan mulai lagi.", code: "auth.2faBad" }); }
      user.twofaSecret = encSecret(pendingPlain); user.totpLastCounter = probe.totpLastCounter; delete user.twofaPending; delete user.twofaPendingExp;
      const rec = await makeRecoveryCodes(); user.recoveryCodes = rec.hashed;
      const mCur2 = /^Bearer\s+(.+)$/.exec(req.headers.authorization || "");
      db.sessions = db.sessions.filter((s) => s.userId !== user.id || (mCur2 && s.tokenHash === sha256(mCur2[1]))); // sesi lain dicabut saat 2FA aktif
      saveDb();
      return sendJson(200, { ok: true, recoveryCodes: rec.plain });
    }
    if (u.pathname === "/api/auth/2fa/disable" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (ratePeek("2fa|" + user.id, 5, 15 * 60e3).limited) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi 15 menit lagi.", code: "auth.rate" });
      const { code, password } = await readBody();
      if (!user.passwordHash || !(await verifyPassword(String(password || ""), user.passwordHash))) { rateConsume("2fa|" + user.id); return sendJson(401, { error: "Kata sandi salah.", code: "auth.badCreds" }); }
      if (!totpCounterOk(user, code) && !(await recoveryCodeOk(user, code))) { rateConsume("2fa|" + user.id); return sendJson(400, { error: "Kode 2FA salah.", code: "auth.2faBad" }); }
      delete user.twofaSecret; delete user.recoveryCodes; delete user.totpLastCounter;
      const mCur3 = /^Bearer\s+(.+)$/.exec(req.headers.authorization || "");
      db.sessions = db.sessions.filter((s) => s.userId !== user.id || (mCur3 && s.tokenHash === sha256(mCur3[1]))); // sesi lain dicabut saat 2FA nonaktif
      saveDb();
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/delete-account" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (ratePeek("delacct|" + user.id, 5, 15 * 60e3).limited) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi 15 menit lagi.", code: "auth.rate" });
      const { password, code } = await readBody();
      if (!user.passwordHash || !(await verifyPassword(String(password || ""), user.passwordHash))) { rateConsume("delacct|" + user.id); return sendJson(401, { error: "Kata sandi salah. Penghapusan akun dibatalkan.", code: "auth.badCreds" }); }
      if (user.twofaSecret) {
        const c = String(code || "").trim();
        if (!totpCounterOk(user, c) && !(await recoveryCodeOk(user, c))) { rateConsume("delacct|" + user.id); return sendJson(401, { error: "Kode 2FA salah. Penghapusan akun dibatalkan.", code: "auth.2faBad" }); }
        saveDb();
      }
      db.users = db.users.filter((x) => x.id !== user.id);
      db.sessions = db.sessions.filter((s) => s.userId !== user.id);
      db.scans = db.scans.filter((s) => s.userId !== user.id);
      db.schedules = db.schedules.filter((s) => s.userId !== user.id);
      db.notifications = db.notifications.filter((s) => s.userId !== user.id);
      db.verifies = db.verifies.filter((s) => s.userId !== user.id);
      db.resets = db.resets.filter((s) => s.userId !== user.id);
      if (db.learnProgress) delete db.learnProgress[user.id];
      for (const t of db.teams) {
        const wasOwner = t.members.some((m) => m.userId === user.id && m.role === "pemilik");
        t.members = t.members.filter((m) => m.userId !== user.id);
        if (wasOwner && t.members.length) { const next = t.members.find((m) => m.role === "admin") || t.members[0]; next.role = "pemilik"; }
      }
      db.teams = db.teams.filter((t) => t.members.length > 0);
      saveDb();
      scrubUserFromBackups(user.id);
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/verify" && req.method === "POST") {
      if (rateLimited("verify|" + clientIp(req), 30, 3600e3)) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi nanti.", code: "auth.rate" });
      const { token } = await readBody();
      const v = db.verifies.find((x) => x.tokenHash === sha256(String(token || "")) && !x.used && new Date(x.expiresAt) > new Date());
      if (!v) return sendJson(400, { error: "Tautan konfirmasi tidak berlaku atau sudah kedaluwarsa. Minta tautan baru dari halaman Akun Saya." });
      const user = db.users.find((x) => x.id === v.userId);
      if (!user) return sendJson(400, { error: "Akun tidak ditemukan." });
      if (v.kind === "change-email" && v.newEmail) {
        if (db.users.some((x) => x.email === v.newEmail && x.id !== user.id)) return sendJson(409, { error: "Email baru sudah dipakai akun lain." }); // konflik diperiksa sebelum token ditandai terpakai
        v.used = true;
        const oldEmail = user.email; user.email = v.newEmail; user.emailVerified = true;
        db.sessions = db.sessions.filter((s) => s.userId !== user.id);
        saveDb();
        sendEmail(oldEmail, user.lang === "en" ? "Your SIAP Aman email was changed" : "Email akun SIAP Aman diganti", user.lang === "en" ? "Hello " + user.name + ",\n\nYour SIAP Aman account email was changed to " + v.newEmail + " on " + new Date().toLocaleString("en-GB") + ".\n\nIf this was not you, contact the platform owner.\n\nSIAP Aman — Sistem Informasi Akbar Platform" : "Halo " + user.name + ",\n\nAlamat email akun SIAP Aman kamu telah diganti menjadi " + v.newEmail + " pada " + new Date().toLocaleString("id-ID") + ".\n\nBila ini bukan kamu, segera hubungi pemilik platform.\n\nSIAP Aman — Sistem Informasi Akbar Platform");
        return sendJson(200, { ok: true, changed: true });
      }
      v.used = true;
      user.emailVerified = true; saveDb();
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/resend-verify" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (user.emailVerified !== false) return sendJson(200, { ok: true, already: true });
      if (user.lastVerifySentAt && Date.now() - new Date(user.lastVerifySentAt) < 60*1000) return sendJson(429, { error: "Tautan baru saja dikirim. Tunggu 1 menit sebelum meminta lagi." });
      await sendVerifyEmail(user, req, "verify");
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/change-email" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (ratePeek("chgemail|" + user.id, 5, 15 * 60e3).limited) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi 15 menit lagi.", code: "auth.rate" });
      const { newEmail, password } = await readBody();
      const em = String(newEmail || "").trim().toLowerCase();
      if (!(em.length<=254&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em))) return sendJson(400, { error: "Masukkan alamat email baru yang valid." });
      if (em === user.email) return sendJson(400, { error: "Email baru sama dengan email sekarang." });
      if (db.users.some((x) => x.email === em)) return sendJson(409, { error: "Email itu sudah terdaftar. Gunakan email lain." });
      if (!(await verifyPassword(String(password || ""), user.passwordHash))) { rateConsume("chgemail|" + user.id); return sendJson(401, { error: "Kata sandi salah.", code: "auth.badCreds" }); }
      if (rateLimited("chgemail-send|" + user.id, 1, 60e3)) return sendJson(429, { error: "Tautan baru saja dikirim. Tunggu 1 menit sebelum meminta lagi.", code: "auth.rate" });
      await sendVerifyEmail(user, req, "change-email", em);
      sendEmail(user.email, user.lang === "en" ? "Email change request — SIAP Aman" : "Permintaan ganti email — SIAP Aman", user.lang === "en" ? "Hello " + user.name + ",\n\nThere is a request to change your SIAP Aman account email to " + em + ". The email only changes after the confirmation link in the new email is clicked.\n\nIf this was not you, ignore this and change your password.\n\nSIAP Aman — Sistem Informasi Akbar Platform" : "Halo " + user.name + ",\n\nAda permintaan mengganti email akun SIAP Aman kamu menjadi " + em + ". Email hanya berubah setelah tautan konfirmasi di email baru diketuk.\n\nBila ini bukan kamu, abaikan dan ganti kata sandimu.\n\nSIAP Aman — Sistem Informasi Akbar Platform");
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/sessions" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      const mCur = /^Bearer\s+(.+)$/.exec(req.headers.authorization || "");
      const curHash = mCur ? sha256(mCur[1]) : "";
      const list = db.sessions.filter((s) => s.userId === user.id && new Date(s.expiresAt) > new Date()).map((s) => ({ id: s.id, device: s.device || "Perangkat", createdAt: s.createdAt, lastSeenAt: s.lastSeenAt || s.createdAt, current: s.tokenHash === curHash }));
      return sendJson(200, { sessions: list });
    }
    const sessMatch = u.pathname.match(/^\/api\/auth\/sessions\/([a-z0-9]+)$/);
    if (sessMatch && req.method === "DELETE") {
      const user = needAuth(); if (!user) return;
      const before = db.sessions.length;
      db.sessions = db.sessions.filter((s) => !(s.id === sessMatch[1] && s.userId === user.id));
      if (db.sessions.length === before) return sendJson(404, { error: "Sesi tidak ditemukan." });
      saveDb();
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/auth/sessions/revoke-others" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      const mCur = /^Bearer\s+(.+)$/.exec(req.headers.authorization || "");
      db.sessions = db.sessions.filter((s) => s.userId !== user.id || (mCur && s.tokenHash === sha256(mCur[1])));
      saveDb();
      return sendJson(200, { ok: true });
    }

    if (u.pathname === "/api/scan/start" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (!needVerified(user)) return;
      if (ratePeek("scan|" + user.id, 20, 3600e3).limited) return sendJson(429, { error: "Terlalu banyak pemeriksaan dalam sejam. Istirahat dulu sebentar.", code: "scan.rate" });
      const { url, authorized } = await readBody();
      if (!authorized) return sendJson(400, { error: "Centang pernyataan izin dulu: situs milikmu atau masuk ruang lingkup program resmi.", code: "scan.needConsent" });
      const vt = await validateTarget(url);
      if (vt.error) return sendJson(400, { error: vt.error, code: vt.code });
      const runningMine = [...scanJobs.values()].some((j) => j.userId === user.id && j.status === "berjalan");
      const runningAll = [...scanJobs.values()].filter((j) => j.status === "berjalan").length;
      if (runningMine || runningAll >= 3) return sendJson(429, { error: "Pemeriksaan lain masih berjalan. Tunggu sampai selesai.", code: "scan.busy" });
      const monthStart = new Date(); monthStart.setDate(1); monthStart.setHours(0, 0, 0, 0);
      const used = db.scans.filter((s) => s.userId === user.id && new Date(s.scannedAt) >= monthStart).length + [...scanJobs.values()].filter((j) => j.userId === user.id && j.status === "berjalan").length;
      if (planOf(user) === "gratis" && used >= 10) return sendJson(403, { error: "Batas paket Gratis bulan ini sudah tercapai (10 pemeriksaan). Naik ke Pro untuk tanpa batas." });
      rateConsume("scan|" + user.id);
      const job = { id: uid(), userId: user.id, target: vt.target, status: "berjalan", steps: ["Koneksi HTTPS", "Pengalihan HTTP ke HTTPS", "Sertifikat TLS", "Header keamanan", "Cookie & security.txt", "Paparan & konten", "Menyusun laporan"], stepIndex: 0, stepLabel: "Menyiapkan", percent: 0, cancelled: false, resultId: null };
      scanJobs.set(job.id, job);
      runScan(job).then(() => { lastScanOkAt = nowIso(); }).catch((e) => { job.status = "gagal"; job.error = "Pemeriksaan gagal di tengah jalan. Coba lagi."; logError("/api/scan/start", e.message); });
      return sendJson(202, { jobId: job.id });
    }
    if (u.pathname === "/api/scan/anon/start" && req.method === "POST") {
      if (ratePeek("anon|" + clientIp(req), 5, 86400e3).limited) return sendJson(429, { error: "Batas pindai gratis tanpa akun hari ini tercapai (5x). Daftar gratis untuk melanjutkan.", code: "scan.anonRate" });
      if (ratePeek("anon|global", 300, 86400e3).limited) return sendJson(429, { error: "Kuota pindai tanpa akun hari ini sudah penuh. Daftar gratis untuk melanjutkan.", code: "scan.anonRate" });
      const { url, authorized, turnstileToken } = await readBody();
      if (!authorized) return sendJson(400, { error: "Centang pernyataan izin dulu: situs milikmu atau masuk ruang lingkup program resmi.", code: "scan.needConsent" });
      if (!(await checkTurnstile(turnstileToken, clientIp(req)))) return sendJson(400, { error: "Verifikasi anti-bot gagal. Muat ulang halaman dan coba lagi.", code: "auth.turnstile" });
      const vt = await validateTarget(url);
      if (vt.error) return sendJson(400, { error: vt.error, code: vt.code });
      const runningAll = [...scanJobs.values()].filter((j) => j.status === "berjalan").length;
      if (runningAll >= 3) return sendJson(429, { error: "Pemeriksaan lain masih berjalan. Tunggu sampai selesai.", code: "scan.busy" });
      rateConsume("anon|" + clientIp(req)); rateConsume("anon|global");
      const job = { id: uid(), userId: null, target: vt.target, status: "berjalan", steps: ["Koneksi HTTPS", "Pengalihan HTTP ke HTTPS", "Sertifikat TLS", "Header keamanan", "Cookie & security.txt", "Paparan & konten", "Menyusun laporan"], stepIndex: 0, stepLabel: "Menyiapkan", percent: 0, cancelled: false, resultId: null };
      scanJobs.set(job.id, job);
      runScan(job).then(() => { lastScanOkAt = nowIso(); }).catch((e) => { job.status = "gagal"; job.error = "Pemeriksaan gagal di tengah jalan. Coba lagi."; logError("/api/scan/anon/start", e.message); });
      return sendJson(202, { jobId: job.id });
    }
    const anonJobMatch = u.pathname.match(/^\/api\/scan\/anon\/job\/([a-z0-9]+)$/);
    if (anonJobMatch && req.method === "GET") {
      const job = scanJobs.get(anonJobMatch[1]);
      if (!job || job.userId) return sendJson(404, { error: "Pekerjaan pemeriksaan tidak ditemukan." });
      const STEPS_EN = ["HTTPS Connection", "HTTP to HTTPS Redirect", "TLS Certificate", "Security Headers", "Cookies & security.txt", "Exposure & content", "Building report"];
      return sendJson(200, { status: job.status, percent: job.percent, stepIndex: job.stepIndex, stepLabel: job.stepLabel, stepLabelEn: STEPS_EN[job.stepIndex] || job.stepLabel, steps: job.steps, stepsEn: STEPS_EN, resultPublicId: job.resultPublicId || null, error: job.error || null });
    }
    const pubMatch = u.pathname.match(/^\/api\/public\/scans\/([a-z0-9]+)$/);
    if (pubMatch && req.method === "GET") {
      const sc = db.scans.find((x) => x.publicId === pubMatch[1] && x.isPublic !== false);
      if (!sc) return sendJson(404, { error: "Hasil publik tidak ditemukan atau sudah dinonaktifkan pemiliknya." });
      return sendJson(200, { publicId: sc.publicId, target: sc.target, host: sc.host, score: sc.score, grade: sc.grade, scannedAt: sc.scannedAt, findings: sc.findings, cert: sc.cert ? { issuer: sc.cert.issuer, validTo: sc.cert.validTo, daysLeft: sc.cert.daysLeft } : null });
    }
    const pubToggle = u.pathname.match(/^\/api\/scans\/([a-z0-9]+)\/public$/);
    if (pubToggle && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      const sc = db.scans.find((x) => x.id === pubToggle[1] && x.userId === user.id);
      if (!sc) return sendJson(404, { error: "Hasil pemeriksaan tidak ditemukan." });
      const { isPublic } = await readBody();
      sc.isPublic = !!isPublic;
      if (!sc.publicId) sc.publicId = pubId();
      saveDb();
      return sendJson(200, { ok: true, isPublic: sc.isPublic, publicId: sc.publicId });
    }
    const badgeMatch = u.pathname.match(/^\/badge\/([a-z0-9]+)\.svg$/);
    if (badgeMatch && req.method === "GET") {
      const sc = db.scans.find((x) => x.publicId === badgeMatch[1] && x.isPublic !== false);
      if (!sc) { res.writeHead(404, { "Content-Type": "text/plain" }); return res.end("not found"); }
      res.writeHead(200, { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=3600" });
      return res.end(badgeSvg(sc.score, sc.grade));
    }
    if (u.pathname === "/api/auth/webhook" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (planOf(user) !== "pro") return sendJson(403, { error: "Webhook adalah fitur Pro.", code: "plan.proOnly" });
      const { url } = await readBody();
      const wurl = String(url || "").trim();
      if (wurl) {
        const g = await guardUrl(wurl);
        if (g.error) return sendJson(400, { error: "Alamat webhook tidak valid atau menunjuk jaringan internal.", code: "webhook.badUrl" });
      }
      user.webhookUrl = wurl;
      saveDb();
      return sendJson(200, { ok: true, webhookUrl: user.webhookUrl });
    }
    if (u.pathname === "/api/auth/webhook/test" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (planOf(user) !== "pro") return sendJson(403, { error: "Webhook adalah fitur Pro.", code: "plan.proOnly" });
      if (!user.webhookUrl) return sendJson(400, { error: "Simpan alamat webhook dulu." });
      const ok = await sendWebhook(user, { event: "test", app: "SIAP Aman", message: "Uji webhook SIAP Aman berhasil diterima.", sentAt: nowIso() });
      return sendJson(ok ? 200 : 502, ok ? { ok: true } : { error: "Webhook tidak merespons sukses (2xx). Periksa alamat dan server penerima." });
    }
    const jobMatch = u.pathname.match(/^\/api\/scan\/job\/([a-z0-9]+)$/);
    if (jobMatch && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      const job = scanJobs.get(jobMatch[1]);
      if (!job || job.userId !== user.id) return sendJson(404, { error: "Pekerjaan pemeriksaan tidak ditemukan." });
      const STEPS_EN = ["HTTPS Connection", "HTTP to HTTPS Redirect", "TLS Certificate", "Security Headers", "Cookies & security.txt", "Exposure & content", "Building report"];
      return sendJson(200, { status: job.status, percent: job.percent, stepIndex: job.stepIndex, stepLabel: job.stepLabel, stepLabelEn: job.status === "berjalan" && job.percent === 0 && job.stepIndex === 0 ? "Preparing" : (STEPS_EN[job.stepIndex] || job.stepLabel), steps: job.steps, stepsEn: STEPS_EN, resultId: job.resultId, error: job.error || null });
    }
    const cancelMatch = u.pathname.match(/^\/api\/scan\/job\/([a-z0-9]+)\/cancel$/);
    if (cancelMatch && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      const job = scanJobs.get(cancelMatch[1]);
      if (job && job.userId === user.id) { job.cancelled = true; job.status = "dibatalkan"; }
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/scans" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      return sendJson(200, db.scans.filter((s) => s.userId === user.id).map(({ id, target, host, score, grade, scannedAt }) => ({ id, target, host, score, grade, scannedAt })));
    }
    const scanMatch = u.pathname.match(/^\/api\/scans\/([a-z0-9]+)$/);
    if (scanMatch && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      const found = db.scans.find((s) => s.id === scanMatch[1] && s.userId === user.id);
      return found ? sendJson(200, found) : sendJson(404, { error: "Riwayat tidak ditemukan." });
    }
    if (scanMatch && req.method === "DELETE") {
      const user = needAuth(); if (!user) return;
      const before = db.scans.length;
      db.scans = db.scans.filter((s) => !(s.id === scanMatch[1] && s.userId === user.id));
      if (db.scans.length === before) return sendJson(404, { error: "Pemeriksaan tidak ditemukan." });
      saveDb();
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/dashboard" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      const mine = db.scans.filter((s) => s.userId === user.id);
      const byHost = {};
      for (const s of mine) { (byHost[s.host] = byHost[s.host] || []).push({ score: s.score, scannedAt: s.scannedAt }); }
      for (const k of Object.keys(byHost)) byHost[k].sort((a, b) => new Date(a.scannedAt) - new Date(b.scannedAt));
      const latest = mine[0] || null;
      const counts = { tinggi: 0, sedang: 0, rendah: 0, lolos: 0, info: 0 };
      if (latest) for (const f of latest.findings) { if (f.status === "lolos") counts.lolos++; else if (f.status === "info") counts.info++; else if (counts[f.severity] !== undefined) counts[f.severity]++; }
      const monthStart = new Date(); monthStart.setDate(1); monthStart.setHours(0, 0, 0, 0);
      const used = mine.filter((s) => new Date(s.scannedAt) >= monthStart).length;
      return sendJson(200, { trend: byHost, latest, counts, used, limit: planOf(user) === "gratis" ? 10 : null });
    }

    // ---------- Konfigurasi publik & status ----------
    if (u.pathname === "/api/config" && req.method === "GET") return sendJson(200, { googleClientId: process.env.GOOGLE_CLIENT_ID || "", turnstileSiteKey: process.env.TURNSTILE_SITE_KEY || "", version: APP_VERSION, contactEmail: process.env.CONTACT_EMAIL || process.env.OWNER_EMAIL || "" });
    if (u.pathname === "/health" && req.method === "GET") return sendJson(dbSaveOk ? 200 : 503, { ok: dbSaveOk, version: APP_VERSION, uptimeSec: Math.floor((Date.now() - STARTED_AT) / 1000) });
    if (u.pathname === "/api/status" && req.method === "GET") {
      const recentErrors = db.errors.filter((e) => Date.now() - new Date(e.at).getTime() < 3600e3).length;
      let dbBytes = 0; try { dbBytes = fs.statSync(DB_FILE).size; } catch {}
      const degraded = !dbSaveOk || recentErrors >= 10;
      return sendJson(200, { app: degraded ? "terganggu" : "ok", scan: lastScanOkAt ? "ok" : "belum-ada-pemeriksaan", email: (process.env.BREVO_API_KEY || process.env.RESEND_API_KEY) ? "ok" : "mode-catatan", lastScanOkAt, checkedAt: nowIso(), version: APP_VERSION, recentErrors, dbBytes, lastBackupAt, uptimeSec: Math.floor((Date.now() - STARTED_AT) / 1000) });
    }
    if (u.pathname === "/api/admin/errors" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      if (!isOwner(user)) return sendJson(403, { error: "Hanya pemilik platform." });
      return sendJson(200, { errors: db.errors.slice(0, 50) });
    }
    // ---------- Masuk dengan Google ----------
    if (u.pathname === "/api/auth/google" && req.method === "POST") {
      if (rateLimited("google|" + clientIp(req), 30, 3600e3)) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi nanti.", code: "auth.rate" });
      const clientId = process.env.GOOGLE_CLIENT_ID || "";
      if (!clientId) return sendJson(501, { error: "Masuk Google belum diaktifkan pemilik platform (GOOGLE_CLIENT_ID belum diatur)." });
      const { credential, code } = await readBody();
      if (!credential) return sendJson(400, { error: "Kredensial Google tidak ada." });
      const info = await new Promise((resolve) => {
        https.get("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(credential), { timeout: 10000 }, (res) => { let d = ""; res.on("data", (c) => (d += c)); res.on("end", () => { try { resolve(JSON.parse(d)); } catch { resolve(null); } }); }).on("error", () => resolve(null));
      });
      if (!info || info.aud !== clientId || !info.email) return sendJson(401, { error: "Kredensial Google tidak valid.", code: "auth.googleBad" });
      if (!(info.email_verified === "true" || info.email_verified === true)) return sendJson(401, { error: "Email Google belum terverifikasi.", code: "auth.googleBad" });
      const em = String(info.email).toLowerCase();
      let user = db.users.find((x) => x.email === em);
      if (user && user.emailVerified === false && !user.googleSub) return sendJson(409, { error: "Email ini sudah terdaftar dengan kata sandi tetapi belum terkonfirmasi. Masuk dengan kata sandi lalu konfirmasi email, atau atur ulang kata sandi.", code: "auth.googleConflict" });
      if (!user) { user = { id: uid(), name: info.name || em.split("@")[0], email: em, passwordHash: await hashPassword(crypto.randomBytes(24).toString("hex")), plan: "gratis", createdAt: nowIso(), googleSub: info.sub, emailVerified: true, knownDevices: [] }; db.users.push(user); }
      if (user.googleSub && info.sub && user.googleSub !== info.sub) return sendJson(409, { error: "Akun Google ini tidak cocok dengan yang terhubung ke email ini.", code: "auth.googleConflict" });
      if (!user.googleSub) user.googleSub = info.sub;
      if (user.twofaSecret) { if (!code) return sendJson(200, { need2fa: true }); if (loginBlocked(em, clientIp(req)) || ratePeek("google2fa|" + em, 5, 15 * 60e3).limited) return sendJson(429, { error: "Terlalu banyak percobaan masuk. Coba lagi 15 menit lagi.", code: "auth.locked" }); if (!totpCounterOk(user, code) && !(await recoveryCodeOk(user, code))) { noteLoginFail(em, clientIp(req)); rateConsume("google2fa|" + em); return sendJson(401, { error: "Kode 2FA salah.", code: "auth.2faBad" }); } clearLoginFails(em, clientIp(req)); }
      user.emailVerified = true;
      noteNewDevice(user, req);
      saveDb();
      return sendJson(200, { token: makeSession(user.id, req), user: publicUser(user) });
    }
    // ---------- Bahasa ----------
    if (u.pathname === "/api/auth/lang" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      const { lang } = await readBody();
      user.lang = lang === "en" ? "en" : "id"; saveDb();
      return sendJson(200, { user: publicUser(user) });
    }
    // ---------- Kunci API ----------
    if (u.pathname === "/api/auth/apikey" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (!needVerified(user)) return;
      const { password } = await readBody();
      if (rateLimited("apikey|" + user.id, 10, 3600e3)) return sendJson(429, { error: "Terlalu banyak percobaan. Coba lagi nanti." });
      if (!(await verifyPassword(String(password || ""), user.passwordHash))) return sendJson(401, { error: "Kata sandi salah. Kunci API hanya dibuat sesudah kata sandi benar.", code: "auth.badCreds" });
      const key = "siap_live_" + crypto.randomBytes(20).toString("hex");
      user.apiKeyHash = sha256(key); user.apiKeyLast4 = key.slice(-4); user.apiKeyCreatedAt = nowIso(); saveDb();
      sendEmail(user.email, user.lang === "en" ? "New API key created — SIAP Aman" : "Kunci API baru dibuat — SIAP Aman", (user.lang === "en" ? "Hello " + user.name + ",\n\nA new SIAP Aman API key was just created for your account. If this was not you, delete the key and change your password from the My Account page: " : "Halo " + user.name + ",\n\nKunci API SIAP Aman baru saja dibuat untuk akunmu. Bila ini bukan kamu, hapus kunci itu dan ganti kata sandi dari halaman Akun Saya: ") + (process.env.APP_URL || "") + "/#/akun\n\nSIAP Aman — Sistem Informasi Akbar Platform").catch(() => {});
      return sendJson(200, { apiKey: key, note: "Simpan kunci ini sekarang; kunci tidak ditampilkan lagi." });
    }
    if (u.pathname === "/api/auth/apikey" && req.method === "DELETE") {
      const user = needAuth(); if (!user) return;
      delete user.apiKeyHash; delete user.apiKeyLast4; saveDb();
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/v1/scan" && req.method === "POST") {
      const key = req.headers["x-api-key"] || "";
      const user = db.users.find((x) => x.apiKeyHash && x.apiKeyHash === sha256(String(key)));
      if (!user) return sendJson(401, { error: "Kunci API tidak valid. Kirim header X-API-Key." });
      if (user.emailVerified === false && !isOwner(user)) return sendJson(403, { error: "Konfirmasi email dulu sebelum memakai API.", code: "auth.needVerify" });
      const rl = ratePeek("v1|" + user.id, 60, 3600e3);
      const rlHeaders = { "X-RateLimit-Limit": "60", "X-RateLimit-Remaining": String(rl.remaining), "X-RateLimit-Reset": String(rl.resetInSec) };
      if (rl.limited) return sendJson(429, { error: "Batas API sejam tercapai.", code: "scan.rate" }, rlHeaders);
      const { url } = await readBody();
      const vt = await validateTarget(url);
      if (vt.error) return sendJson(400, { error: vt.error, code: vt.code }, rlHeaders);
      const runningMine = [...scanJobs.values()].some((j) => j.userId === user.id && j.status === "berjalan");
      const runningAll = [...scanJobs.values()].filter((j) => j.status === "berjalan").length;
      if (runningMine || runningAll >= 3) return sendJson(429, { error: "Pemeriksaan lain masih berjalan. Tunggu selesai.", code: "scan.busy" }, rlHeaders);
      const monthStart = new Date(); monthStart.setDate(1); monthStart.setHours(0, 0, 0, 0);
      const used = db.scans.filter((x) => x.userId === user.id && new Date(x.scannedAt) >= monthStart).length + [...scanJobs.values()].filter((j) => j.userId === user.id && j.status === "berjalan").length;
      if (planOf(user) === "gratis" && used >= 10) return sendJson(403, { error: "Batas paket Gratis bulan ini tercapai." });
      rateConsume("v1|" + user.id);
      const job = { id: uid(), userId: user.id, target: vt.target, status: "berjalan", steps: ["Koneksi HTTPS", "Pengalihan HTTP ke HTTPS", "Sertifikat TLS", "Header keamanan", "Cookie & security.txt", "Paparan & konten", "Menyusun laporan"], stepIndex: 0, stepLabel: "Menyiapkan", percent: 0, cancelled: false, resultId: null };
      scanJobs.set(job.id, job);
      try { await runScan(job); } catch (e) { scanJobs.delete(job.id); logError("/api/v1/scan", e.message); return sendJson(500, { error: "Pemeriksaan gagal. Coba lagi.", code: "generic" }); }
      scanJobs.delete(job.id);
      const res = db.scans.find((x) => x.id === job.resultId);
      if (!res) return sendJson(500, { error: "Pemeriksaan gagal." });
      lastScanOkAt = nowIso();
      return sendJson(200, { id: res.id, target: res.target, score: res.score, grade: res.grade, scannedAt: res.scannedAt, findings: res.findings, changes: res.changes }, { "X-RateLimit-Limit": "60", "X-RateLimit-Remaining": String(Math.max(0, rl.remaining - 1)), "X-RateLimit-Reset": String(rl.resetInSec) });
    }
    // ---------- Jadwal pemeriksaan ----------
    if (u.pathname === "/api/schedules" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      return sendJson(200, { schedules: db.schedules.filter((x) => x.userId === user.id) });
    }
    if (u.pathname === "/api/schedules" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (!needVerified(user)) return;
      const { target, freq } = await readBody();
      const vt = await validateTarget(target);
      if (vt.error) return sendJson(400, { error: vt.error, code: vt.code });
      const mine = db.schedules.filter((x) => x.userId === user.id);
      if (planOf(user) === "gratis" && mine.length >= 1) return sendJson(403, { error: "Paket Gratis maksimal 1 jadwal. Naik ke Pro untuk jadwal tanpa batas." });
      if (mine.length >= 50) return sendJson(400, { error: "Maksimal 50 jadwal per akun." });
      const f = ["harian", "mingguan", "bulanan"].includes(freq) ? freq : "mingguan";
      const stepMs = f === "harian" ? 86400e3 : f === "bulanan" ? 30 * 86400e3 : 7 * 86400e3;
      const sch = { id: uid(), userId: user.id, target: vt.target, freq: f, active: true, createdAt: nowIso(), nextRun: new Date(Date.now() + stepMs).toISOString(), lastRun: null, lastScore: null };
      db.schedules.push(sch); saveDb();
      return sendJson(201, { schedule: sch });
    }
    const schMatch = u.pathname.match(/^\/api\/schedules\/([a-z0-9]+)$/);
    if (schMatch && req.method === "DELETE") {
      const user = needAuth(); if (!user) return;
      const before = db.schedules.length;
      db.schedules = db.schedules.filter((x) => !(x.id === schMatch[1] && x.userId === user.id));
      if (db.schedules.length === before) return sendJson(404, { error: "Jadwal tidak ditemukan." });
      saveDb();
      return sendJson(200, { ok: true });
    }
    if (schMatch && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      const sch = db.schedules.find((x) => x.id === schMatch[1] && x.userId === user.id);
      if (!sch) return sendJson(404, { error: "Jadwal tidak ditemukan." });
      const body = await readBody();
      if (body.active !== undefined) sch.active = !!body.active;
      if (body.target !== undefined || body.freq !== undefined) {
        if (body.target !== undefined) {
          const vt2 = await validateTarget(body.target);
          if (vt2.error) return sendJson(400, { error: vt2.error, code: vt2.code });
          sch.target = vt2.target;
        }
        if (body.freq !== undefined) {
          if (!["harian", "mingguan", "bulanan"].includes(body.freq)) return sendJson(400, { error: "Frekuensi tidak valid." });
          sch.freq = body.freq;
        }
        const stepMs2 = sch.freq === "harian" ? 86400e3 : sch.freq === "bulanan" ? 30 * 86400e3 : 7 * 86400e3;
        sch.nextRun = new Date(Date.now() + stepMs2).toISOString();
      }
      saveDb();
      return sendJson(200, { schedule: sch });
    }
    // ---------- Notifikasi ----------
    if (u.pathname === "/api/notifications" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      return sendJson(200, { notifications: db.notifications.filter((x) => x.userId === user.id).slice(0, 30) });
    }
    if (u.pathname === "/api/notifications/read" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      db.notifications.forEach((x) => { if (x.userId === user.id) x.read = true; }); saveDb();
      return sendJson(200, { ok: true });
    }
    // ---------- Tim ----------
    function teamOf(user) { return db.teams.find((t) => t.members.some((m) => m.userId === user.id && m.status !== "diundang")) || null; }
    function teamPayload(team) { return { id: team.id, name: team.name, members: team.members.map((m) => { const mu = db.users.find((x) => x.id === m.userId); return { userId: m.userId, name: mu ? mu.name : m.email, email: mu ? mu.email : m.email, role: m.role, pending: !mu, status: m.status || "aktif" }; }) }; }
    if (u.pathname === "/api/team" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      const team = teamOf(user);
      return sendJson(200, { team: team ? teamPayload(team) : null });
    }
    if (u.pathname === "/api/team" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (!needVerified(user)) return;
      if (teamOf(user)) return sendJson(409, { error: "Kamu sudah tergabung dalam tim." });
      const { name } = await readBody();
      const team = { id: uid(), name: String(name || "Tim " + user.name).slice(0, 60), createdAt: nowIso(), members: [{ userId: user.id, email: user.email, role: "pemilik" }] };
      db.teams.push(team); saveDb();
      return sendJson(201, { team: teamPayload(team) });
    }
    if (u.pathname === "/api/team/invite" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (!needVerified(user)) return;
      const team = teamOf(user);
      if (!team) return sendJson(404, { error: "Buat tim dulu." });
      const me = team.members.find((m) => m.userId === user.id);
      if (!me || me.role === "anggota") return sendJson(403, { error: "Hanya pemilik dan admin yang bisa mengundang." });
      if (rateLimited("invite|" + user.id, 20, 3600e3)) return sendJson(429, { error: "Terlalu banyak undangan. Coba lagi nanti." });
      if (team.members.length >= 50) return sendJson(400, { error: "Tim sudah penuh (maksimal 50 anggota)." });
      const { email, role } = await readBody();
      if (role === "admin" && me.role !== "pemilik") return sendJson(403, { error: "Hanya pemilik tim yang bisa mengangkat admin." });
      const em = String(email || "").trim().toLowerCase();
      if (!(em.length<=254&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em))) return sendJson(400, { error: "Email tidak valid." });
      if (team.members.some((m) => m.email === em)) return sendJson(409, { error: "Email itu sudah anggota tim." });
      const target = db.users.find((x) => x.email === em);
      team.members.push({ userId: target ? target.id : "pending:" + em, email: em, role: role === "admin" ? "admin" : "anggota", status: "diundang" });
      saveDb();
      if (target) notify(target.id, "Kamu diundang ke tim " + team.name, "Peran yang ditawarkan: " + (role === "admin" ? "admin" : "anggota") + ". Buka halaman Tim untuk menerima atau menolak.", "You are invited to team " + team.name, "Offered role: " + (role === "admin" ? "admin" : "member") + ". Open the Team page to accept or decline.");
      return sendJson(200, { team: teamPayload(team) });
    }
    if (u.pathname === "/api/team/invites" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      const invites = db.teams.filter((t) => t.members.some((m) => m.userId === user.id && m.status === "diundang")).map((t) => ({ teamId: t.id, name: t.name, role: t.members.find((m) => m.userId === user.id).role }));
      return sendJson(200, { invites });
    }
    if (u.pathname === "/api/team/respond" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      if (!needVerified(user)) return; // undangan hanya bisa diterima sesudah kepemilikan email terbukti
      const { teamId, accept } = await readBody();
      const team = db.teams.find((t) => t.id === teamId);
      const m = team && team.members.find((x) => x.userId === user.id && x.status === "diundang");
      if (!m) return sendJson(404, { error: "Undangan tidak ditemukan." });
      if (accept) { if (teamOf(user)) return sendJson(409, { error: "Kamu sudah tergabung di tim lain. Keluar dulu dari tim itu." }); m.status = "aktif"; }
      else team.members = team.members.filter((x) => x !== m);
      saveDb();
      return sendJson(200, { ok: true });
    }
    if (u.pathname === "/api/team/remove" && req.method === "POST") {
      const user = needAuth(); if (!user) return;
      const team = teamOf(user);
      if (!team) return sendJson(404, { error: "Tim tidak ditemukan." });
      const me = team.members.find((m) => m.userId === user.id);
      const { email } = await readBody();
      const target = team.members.find((m) => m.email === String(email || "").toLowerCase());
      if (!target) return sendJson(404, { error: "Anggota tidak ditemukan." });
      const selfLeave = target.userId === user.id && me.role !== "pemilik";
      if (!selfLeave && (!me || me.role === "anggota" || target.role === "pemilik")) return sendJson(403, { error: "Tidak diizinkan." });
      if (!selfLeave && target.role === "admin" && me.role !== "pemilik") return sendJson(403, { error: "Hanya pemilik yang bisa mengeluarkan admin." });
      team.members = team.members.filter((m) => m !== target); saveDb();
      return sendJson(200, { team: teamPayload(team) });
    }
    if (u.pathname === "/api/team/scans" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      const team = teamOf(user);
      if (!team) return sendJson(200, { scans: [] });
      const ids = new Set(team.members.filter((m) => m.status !== "diundang").map((m) => m.userId));
      const scans = db.scans.filter((x) => ids.has(x.userId)).slice(0, 50).map(({ id, target, host, score, grade, scannedAt, userId }) => ({ id, target, host, score, grade, scannedAt, by: (db.users.find((x) => x.id === userId) || {}).name || "" }));
      return sendJson(200, { scans });
    }
    if (u.pathname === "/api/programs" && req.method === "GET") return sendJson(200, programsPayload());
    if (u.pathname === "/api/programs/refresh" && req.method === "POST") { const user = needAuth(); if (!user) return; if (!refreshCooldown("programs", 10 * 60e3)) await refreshPrograms(); return sendJson(200, programsPayload()); }
    if (u.pathname === "/api/stories" && req.method === "GET") return sendJson(200, { stories: STORIES, news: newsCache.items, newsUpdatedAt: newsCache.updatedAt });
    if (u.pathname === "/api/stories/refresh" && req.method === "POST") { const user = needAuth(); if (!user) return; if (!refreshCooldown("news", 5 * 60e3)) await refreshNews(); return sendJson(200, { stories: STORIES, news: newsCache.items, newsUpdatedAt: newsCache.updatedAt }); }
    if (u.pathname === "/api/learn" && req.method === "GET") return sendJson(200, { stages: LEARN, checkedAt: learnHealth.checkedAt, links: learnHealth.links });
    if (u.pathname === "/api/learn/refresh" && req.method === "POST") { const user = needAuth(); if (!user) return; if (!refreshCooldown("learn", 5 * 60e3)) await refreshLearnHealth(); return sendJson(200, { stages: LEARN, checkedAt: learnHealth.checkedAt, links: learnHealth.links }); }
    if (u.pathname === "/api/learn/progress" && req.method === "GET") { const user = needAuth(); if (!user) return; return sendJson(200, { done: (db.learnProgress && db.learnProgress[user.id]) || [] }); }
    if (u.pathname === "/api/learn/progress" && req.method === "POST") { const user = needAuth(); if (!user) return; const b = await readBody(); const validIds = new Set(); for (const st of LEARN) for (const it of st.items) validIds.add(it.id); if (!validIds.has(String(b.itemId))) return sendJson(400, { error: "Materi tidak dikenal.", code: "generic" }); db.learnProgress = db.learnProgress || {}; const arr = new Set((db.learnProgress[user.id] || []).filter((x) => validIds.has(x))); if (b.done) arr.add(String(b.itemId)); else arr.delete(String(b.itemId)); db.learnProgress[user.id] = [...arr].slice(0, validIds.size); saveDb(); return sendJson(200, { done: db.learnProgress[user.id] }); }

    if (u.pathname === "/api/admin/backup" && req.method === "GET") {
      const user = needAuth(); if (!user) return;
      if (!isOwner(user)) return sendJson(403, { error: "Hanya pemilik platform.", code: "auth.forbidden" });
      try {
        saveDb();
        const data = fs.readFileSync(DB_FILE, "utf8");
        res.writeHead(200, { "Content-Type": "application/json", "Content-Disposition": "attachment; filename=siap-aman-cadangan.json" });
        return res.end(data);
      } catch { return sendJson(404, { error: "Cadangan belum tersedia.", code: "generic" }); }
    }
    if (u.pathname === "/.well-known/security.txt") {
      const base = baseUrl(req);
      const contact = process.env.CONTACT_EMAIL || process.env.OWNER_EMAIL || "";
      const expires = new Date(Date.now() + 365 * 86400e3).toISOString();
      res.writeHead(200, { "Content-Type": "text/plain" });
      return res.end("Contact: " + base + "/#/kontak\n" + (contact ? "Contact: mailto:" + contact + "\n" : "") + "Expires: " + expires + "\nPreferred-Languages: id, en\nCanonical: " + base + "/.well-known/security.txt\nPolicy: " + base + "/#/privasi\n");
    }
    if (u.pathname === "/robots.txt") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      return res.end("User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: " + baseUrl(req) + "/sitemap.xml\n");
    }
    if (u.pathname === "/sitemap.xml") {
      const base = baseUrl(req);
      res.writeHead(200, { "Content-Type": "application/xml" });
      return res.end('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n<url><loc>' + base + "/</loc><changefreq>weekly</changefreq></url>\n</urlset>\n");
    }
    if (u.pathname === "/favicon.ico") { res.writeHead(301, { Location: "/logo-icon.webp" }); return res.end(); }
    const rMatch = u.pathname.match(/^\/r\/([a-z0-9]+)$/);
    let filePath = path.resolve(PUBLIC_DIR, "." + (u.pathname === "/" || rMatch ? "/index.html" : u.pathname));
    if (!filePath.startsWith(PUBLIC_DIR + path.sep)) { res.writeHead(403); return res.end("Dilarang"); }
    fs.readFile(filePath, (err, data) => {
      if (err) { res.writeHead(404); return res.end("Tidak ditemukan"); }
      const sendStatic = (buf, ctype, cacheCtl) => {
        const etag = '"' + sha256(buf.toString("base64")).slice(0, 32) + '"';
        const headers = { "Content-Type": ctype, "Cache-Control": cacheCtl, "ETag": etag };
        if ((req.headers["if-none-match"] || "") === etag) { res.writeHead(304, headers); return res.end(); }
        const compressible = /^(text\/|application\/(json|javascript|manifest\+json)|image\/svg)/.test(ctype);
        if (compressible && buf.length > 512 && /gzip/.test(req.headers["accept-encoding"] || "")) {
          headers["Content-Encoding"] = "gzip"; headers["Vary"] = "Accept-Encoding";
          res.writeHead(200, headers); return res.end(zlib.gzipSync(buf));
        }
        res.writeHead(200, headers); return res.end(buf);
      };
      if (filePath.endsWith("index.html")) {
        let html = data.toString("utf8").split("__BASE__").join(baseUrl(req)).split("__APPVER__").join(APP_VERSION);
        if (rMatch) {
          const sc = db.scans.find((x) => x.publicId === rMatch[1] && x.isPublic !== false);
          if (sc) {
            const escA = (t) => String(t).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
            const title = "Skor Keamanan " + sc.host + ": " + sc.score + "/100 (" + sc.grade + ") — SIAP Aman";
            const desc = "Hasil pemeriksaan keamanan web lapisan standar untuk " + sc.host + ": skor " + sc.score + "/100 (nilai " + sc.grade + ") dari 41 pemeriksaan pasif SIAP Aman.";
            html = html.replace(/<meta property="og:title" content="[^"]*">/, '<meta property="og:title" content="' + escA(title) + '">')
              .replace(/<meta property="og:description" content="[^"]*">/, '<meta property="og:description" content="' + escA(desc) + '">')
              .replace(/<meta name="twitter:title" content="[^"]*">/, '<meta name="twitter:title" content="' + escA(title) + '">')
              .replace(/<meta name="twitter:description" content="[^"]*">/, '<meta name="twitter:description" content="' + escA(desc) + '">')
              .replace(/<meta name="description" content="[^"]*">/, '<meta name="description" content="' + escA(desc) + '">')
              .replace(/<link rel="canonical" href="[^"]*">/, '<link rel="canonical" href="' + baseUrl(req) + "/r/" + sc.publicId + '">')
              .replace(/<meta property="og:url" content="[^"]*">/, '<meta property="og:url" content="' + baseUrl(req) + "/r/" + sc.publicId + '">')
              .replace(/<title>[^<]*<\/title>/, "<title>" + escA(title) + "</title>");
          }
        }
        return sendStatic(Buffer.from(html, "utf8"), "text/html; charset=utf-8", "no-cache");
      }
      return sendStatic(data, MIME[path.extname(filePath)] || "application/octet-stream", /\.(html|js|css)$/.test(filePath) ? "no-cache" : "public, max-age=86400");
    });
  } catch (e) { if (e && (e.tooLarge || e.badJson)) return; logError(u.pathname, e.message); sendJson(500, { error: "Terjadi kesalahan di server. Coba lagi nanti.", code: "generic" }); }
});

let lastScanOkAt = null;
let scheduleRunning = false;
async function runScheduledScans() {
  if (scheduleRunning) return;
  scheduleRunning = true;
  try {
  const now = Date.now();
  for (const sch of db.schedules.filter((x) => x.active && new Date(x.nextRun).getTime() <= now)) {
    try {
      const schUser = db.users.find((x) => x.id === sch.userId);
      if (schUser && planOf(schUser) === "gratis") { const ms = new Date(); ms.setDate(1); ms.setHours(0, 0, 0, 0); const usedSch = db.scans.filter((x) => x.userId === sch.userId && new Date(x.scannedAt) >= ms).length; if (usedSch >= 10) { const stepMsQ = sch.freq === "harian" ? 86400e3 : sch.freq === "bulanan" ? 30 * 86400e3 : 7 * 86400e3; sch.nextRun = new Date(now + stepMsQ).toISOString(); sch.lastStatus = "kuota"; saveDb(); notify(sch.userId, "Pemeriksaan terjadwal dilewati: kuota Gratis bulan ini habis", "Jadwal " + sch.target + " dilewati karena batas 10 pemeriksaan paket Gratis bulan ini tercapai. Naik ke Pro untuk tanpa batas.", "Scheduled scan skipped: free monthly quota reached", "The schedule for " + sch.target + " was skipped because the free plan limit of 10 scans this month was reached."); continue; } }
      if ([...scanJobs.values()].filter((j) => j.status === "berjalan").length >= 3) continue; // penuh: coba lagi menit berikutnya, jadwal tidak digeser
      const job = { id: uid(), userId: sch.userId, target: sch.target, status: "berjalan", percent: 0, stepIndex: 0, stepLabel: "Menyiapkan", steps: ["Koneksi HTTPS", "Pengalihan HTTP ke HTTPS", "Sertifikat TLS", "Header keamanan", "Cookie & security.txt", "Paparan & konten", "Menyusun laporan"], cancelled: false };
      scanJobs.set(job.id, job);
      try { await runScan(job); } finally { job.finishedAt = Date.now(); }
      const res = db.scans.find((x) => x.id === job.resultId);
      sch.lastRun = nowIso(); sch.lastScore = res ? res.score : null;
      const stepMs = sch.freq === "harian" ? 86400e3 : sch.freq === "bulanan" ? 30 * 86400e3 : 7 * 86400e3;
      sch.nextRun = new Date(now + stepMs).toISOString();
      saveDb();
      if (res) {
        lastScanOkAt = nowIso();
        const highNew = res.changes ? res.changes.newFindings.length : 0;
        const dropped = res.changes && res.changes.scoreDelta < 0;
        if (dropped || highNew) {
          const user = db.users.find((x) => x.id === sch.userId);
          const title = "Skor " + res.host + " berubah: " + res.score + " (" + res.grade + ")";
          const body = "Pemeriksaan terjadwal menemukan perubahan" + (dropped ? ": skor turun " + Math.abs(res.changes.scoreDelta) + " poin" : "") + (highNew ? "; temuan baru: " + res.changes.newFindings.map((t) => t.title || t).join(", ") : "") + ". Buka SIAP Aman untuk rinciannya.";
          const titleEn = "Scheduled scan: " + sch.target;
          const bodyEn = "A scheduled scan found changes" + (dropped ? ": score dropped " + Math.abs(res.changes.scoreDelta) + " points" : "") + (highNew ? "; new findings: " + res.changes.newFindings.map((t) => t.titleEn || t.title || t).join(", ") : "") + ". Open SIAP Aman for details.";
          notify(sch.userId, title, body, titleEn, bodyEn);
          if (user) await sendEmail(user.email, "[SIAP Aman] " + (user.lang === "en" ? titleEn : title), (user.lang === "en" ? bodyEn : body) + "\n\n" + (user.lang === "en" ? "View the result: " : "Lihat hasilnya: ") + (process.env.APP_URL || "") + "/r/" + (res.publicId || "") + "\n\nSIAP Aman — Sistem Informasi Akbar Platform");
          if (user && user.webhookUrl) await sendWebhook(user, { event: "scan.change", app: "SIAP Aman", host: res.host, target: res.target, score: res.score, grade: res.grade, prevScore: res.changes ? res.changes.prevScore : null, scoreDelta: res.changes ? res.changes.scoreDelta : null, newFindings: res.changes ? res.changes.newFindings.map((t) => t.title || t) : [], url: (process.env.APP_URL || "") + "/r/" + (res.publicId || ""), scannedAt: res.scannedAt });
        }
      }
    } catch (e) { logError("/schedule", e.message); }
  }
  } finally { scheduleRunning = false; }
}
setInterval(runScheduledScans, 60 * 1000);
let shuttingDown = false;
function gracefulShutdown(sig){ if (shuttingDown) return; shuttingDown = true; console.log("[SIAP Aman] " + sig + " diterima — menyimpan data dan menutup server."); try { saveDb(); } catch {} server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 8000).unref(); }
process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
process.on("SIGINT", () => gracefulShutdown("SIGINT"));
server.listen(PORT, () => {
  console.log("SIAP Aman berjalan di http://localhost:" + PORT);
  refreshPrograms().then(() => console.log("Info program diperbarui otomatis.")).catch(() => {});
  setInterval(() => { refreshPrograms(); refreshLearnHealth(); refreshNews(); }, 24 * 60 * 60 * 1000);
  refreshNews().catch(() => {});
  refreshLearnHealth().catch(() => {});
});
