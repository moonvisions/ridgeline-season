#!/usr/bin/env node
/*
 * Ridgeline Season — game server
 * ==================================================================
 * One process does three jobs:
 *
 *   1. ACCOUNTS  — register / login with salted scrypt password hashes,
 *                  bearer tokens, per-IP rate limiting.
 *   2. STATS     — every account's career (harvests, arena wins, best
 *                  scores, campaign stars) stored on disk, plus public
 *                  leaderboards. Arena results are written by the server
 *                  itself, so they cannot be forged by a client.
 *   3. ARENA     — the online match. The SERVER runs the animals and
 *                  decides every hit. Clients only send "I fired from
 *                  here, facing this way". That is what makes the arena
 *                  leaderboard trustworthy.
 *
 * RUN
 *   npm install ws
 *   node server.js               (PORT=8080 by default)
 *   ADMIN_KEY=secret node server.js   enables /api/admin/* endpoints
 *
 * STORAGE
 *   Set DATABASE_URL and accounts live in Postgres — the only thing that
 *   survives on a host like DigitalOcean App Platform, where the container's
 *   own disk is wiped on every deploy and every restart. With no DATABASE_URL
 *   it falls back to data.json next to this file, which is right for running
 *   on your own machine and WRONG for App Platform: everybody's account
 *   disappears the next time the app restarts.
 *
 * DEPLOYING FOR REAL
 *   Put this behind nginx or Caddy with HTTPS so the game reaches it at
 *   wss:// and https://. Set ORIGIN to your game's URL to lock CORS down.
 */

'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8080;
const ORIGIN = process.env.ORIGIN || process.env.Origin || '*';   // set to your site in production
// The site is reachable with and without "www", and a browser treats those as
// two different sites. Allow both forms of whatever was configured, and answer
// each request with its own origin so the browser accepts it.
const ALLOWED = ORIGIN === '*' ? null : new Set(ORIGIN.split(',').map(o => o.trim().replace(/\/+$/, '')).filter(Boolean).flatMap(o => {
  try { const u = new URL(o); const bare = u.host.replace(/^www\./, '');   // host keeps a :port if there is one
        return [u.protocol + '//' + bare, u.protocol + '//www.' + bare]; } catch (e) { return [o]; } }));
// The iPhone and Android apps load the game from inside the app, so their
// requests come from these origins rather than from the website.
const APP_ORIGINS = new Set(['capacitor://localhost', 'https://localhost', 'http://localhost', 'ionic://localhost']);
function corsFor(req) {
  const o = req && req.headers && req.headers.origin;
  if (o && APP_ORIGINS.has(o)) return o;
  if (!ALLOWED) return '*';
  return o && ALLOWED.has(o.replace(/\/+$/, '')) ? o : [...ALLOWED][0];
}
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const DATA_FILE = path.join(__dirname, 'data.json');
const DATABASE_URL = process.env.DATABASE_URL || '';   // set by DigitalOcean when a database is attached
const BUILD = 'arena-v27';                              // shown by /api/status so you can see what is live
// ---- payments (all optional; set only what you use) ----
const STRIPE_KEY = process.env.STRIPE_SECRET_KEY || '';
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || '';
const PAYPAL_ID = process.env.PAYPAL_CLIENT_ID || '';
const PAYPAL_SECRET = process.env.PAYPAL_SECRET || '';
const PAYPAL_API = process.env.PAYPAL_LIVE === '1' ? 'https://api-m.paypal.com' : 'https://api-m.sandbox.paypal.com';
const SITE_URL = (process.env.SITE_URL || 'http://localhost:8080').replace(/\/+$/, '');
const PRICE_CENTS = parseInt(process.env.PRICE_CENTS || '499', 10);
const CURRENCY = (process.env.CURRENCY || 'usd').toLowerCase();
// Oldest app build that still speaks this server's language. Raise it only
// when an update changes the protocol; older apps then ask the player to update.
// ---------------------------------------------------------------- Google and Facebook sign-in
// Off until the matching keys are set in the environment. All that is kept is a scrambled
// form of the id the provider gives us: no email address, no name, no friends, no token.
const OAUTH_BASE = (process.env.OAUTH_BASE || 'https://www.ridgelineseason.com').replace(/\/+$/, '');
const OA_TEST = process.env.OAUTH_TEST_HOST || '';                 // automated tests only
const OAUTH = {
  google: { id: process.env.GOOGLE_CLIENT_ID || '', secret: process.env.GOOGLE_CLIENT_SECRET || '', scope: 'openid',
    auth: OA_TEST ? OA_TEST + '/g/auth' : 'https://accounts.google.com/o/oauth2/v2/auth', token: OA_TEST ? OA_TEST + '/g/token' : 'https://oauth2.googleapis.com/token' },
  facebook: { id: process.env.FACEBOOK_APP_ID || '', secret: process.env.FACEBOOK_APP_SECRET || '', scope: 'public_profile',
    auth: OA_TEST ? OA_TEST + '/f/auth' : 'https://www.facebook.com/dialog/oauth', token: OA_TEST ? OA_TEST + '/f/token' : 'https://graph.facebook.com/oauth/access_token', me: OA_TEST ? OA_TEST + '/f/me' : 'https://graph.facebook.com/me' },
};
const oaOn = k => !!(OAUTH[k] && OAUTH[k].id && OAUTH[k].secret);
const oaStates = new Map(), oaCodes = new Map();                   // both live for ten minutes, in memory only
setInterval(() => { const n = Date.now(); for (const m of [oaStates, oaCodes]) for (const [k, v] of m) if (n - v.at > 600e3) m.delete(k); }, 60e3);
const sha = s => crypto.createHash('sha256').update(String(s)).digest('base64url');
const waysIn = u => ({ password: !u.noPw, google: !!u.google, facebook: !!u.facebook });
const callbackFor = k => OAUTH_BASE + '/api/auth/callback/' + k;
async function oauthIdentity(k, code) {                            // swaps the provider's one-time code for "who is this"
  const c = OAUTH[k], form = new URLSearchParams({ client_id: c.id, client_secret: c.secret, code, redirect_uri: callbackFor(k), grant_type: 'authorization_code' });
  const r = await fetch(c.token, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form, signal: AbortSignal.timeout(10000) });
  const j = await r.json(); if (!r.ok) throw new Error('token ' + r.status);
  if (k === 'google') {
    // This came straight from Google over https in answer to our secret, so its contents can be trusted; still check it is meant for us.
    const p = JSON.parse(Buffer.from(String(j.id_token || '').split('.')[1] || '', 'base64url').toString() || '{}');
    if (p.aud !== c.id || !p.sub || (p.exp && p.exp * 1000 < Date.now())) throw new Error('bad id token');
    return sha('google:' + p.sub);
  }
  const proof = crypto.createHmac('sha256', c.secret).update(String(j.access_token)).digest('hex');
  const m = await (await fetch(c.me + '?fields=id&appsecret_proof=' + proof, { headers: { Authorization: 'Bearer ' + j.access_token }, signal: AbortSignal.timeout(10000) })).json();
  if (!m.id) throw new Error('no id'); return sha('facebook:' + m.id);
}
const MIN_APP_VERSION = process.env.MIN_APP_VERSION || '1.0.0';
const PENDING = new Map();   // paypal order id -> account name
const TICK_MS = 66;                                // 15 Hz
const CARCASS_MS = 45000;                       // how long an untagged kill stays in the arena
const MATCH_SECONDS = 120;   // two minutes: tight enough that every shot matters
const MAX_PER_ROOM = 8;
const MAP_R = 300;
const COLORS = ['#e2542b', '#2b7fe2', '#8e2be2', '#e2c02b', '#2be29a', '#e22b7f', '#5ad6e2', '#e28b2b'];

// ---------------------------------------------------------------- storage
let DB = { users: {}, tokens: {}, daily: {}, events: [], seasons: {}, totals: { plays: 0, signups: 0, guestSessions: 0 } };
function load() {
  try {
    DB = Object.assign(DB, JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')));
    migrate();
    console.log(`[data] loaded ${Object.keys(DB.users).length} accounts from ${DATA_FILE} (schema v${DB.schema})`);
  }
  catch (e) {
    if (e.code === 'ENOENT') {
      // No file. If a backup exists this is almost certainly a disk that was
      // wiped by a redeploy — restore rather than silently start from zero.
      const bk = latestBackup();
      if (bk) {
        try { DB = Object.assign(DB, JSON.parse(fs.readFileSync(bk, 'utf8'))); migrate(); console.warn(`[data] data.json was missing — restored ${Object.keys(DB.users).length} accounts from ${path.basename(bk)}`); }
        catch (e2) { console.error('[data] backup restore failed', e2); }
      } else { migrate(); console.log(`[data] fresh start — no accounts yet (schema v${DB.schema})`); }
    } else { console.error('[data] load failed', e); migrate(); }
  }
}
// Every version of this file can read every older data.json. New fields get
// defaults; nothing is ever dropped. Bump SCHEMA when a change needs a step.
const SCHEMA = 3;
function migrate() {
  DB.schema = DB.schema | 0;
  DB.daily = DB.daily || {}; DB.events = DB.events || []; DB.seasons = DB.seasons || {}; DB.tokens = DB.tokens || {};
  DB.totals = Object.assign({ plays: 0, signups: 0, guestSessions: 0 }, DB.totals || {});
  // Session keys used to be stored as-is. Store only their hash (old sign-ins keep working).
  if (Object.keys(DB.tokens).some(k => !k.startsWith('h:'))) {
    const t = {}; for (const [k, v] of Object.entries(DB.tokens)) t[k.startsWith('h:') ? k : tkey(k)] = v;
    DB.tokens = t;  setTimeout(persist, 2000);
  }
  for (const u of Object.values(DB.users)) {
    u.stats = Object.assign({ harvests: 0, bestArena: 0, arenaWins: 0, campaignStars: 0, longest: 0, chalLong: 0, chalKills: 0, chalTags: 0, bestWave: 0 }, u.stats || {});
    if (u.premium == null) u.premium = false;
    if (!u.created) u.created = Date.now();
  }
  if (DB.schema < SCHEMA) { console.log(`[data] migrated schema v${DB.schema} -> v${SCHEMA}`); DB.schema = SCHEMA; }
}
const BACKUP_DIR = path.join(path.dirname(DATA_FILE), 'backups');
function latestBackup() {
  try { const f = fs.readdirSync(BACKUP_DIR).filter(n => n.endsWith('.json')).sort(); return f.length ? path.join(BACKUP_DIR, f[f.length - 1]) : null; }
  catch (e) { return null; }
}
// A dated copy on every boot and every hour, keeping the last 30. Cheap
// insurance against the one mistake that loses everyone's progress.
async function backup(reason) {
  if (!Object.keys(DB.users).length) return;
  if (dbReady) {
    try {
      const name = 'backup:' + new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      await dbQuery('INSERT INTO ridgeline_store (k, v) VALUES ($1, $2) ON CONFLICT (k) DO NOTHING', [name, JSON.stringify(DB)]);
      await dbQuery(`DELETE FROM ridgeline_store WHERE k LIKE 'backup:%' AND k NOT IN
                     (SELECT k FROM ridgeline_store WHERE k LIKE 'backup:%' ORDER BY k DESC LIMIT 30)`);
      const b = await dbQuery("SELECT count(*)::int n FROM ridgeline_store WHERE k LIKE 'backup:%'");
      dbBackups = b.rows[0].n;
      console.log(`[data] backup saved (${reason}) — ${Object.keys(DB.users).length} accounts, ${dbBackups} kept`);
    } catch (e) { console.error('[data] backup failed', e.message); }
    return;
  }
  try {
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
    const name = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19) + '.json';
    fs.writeFileSync(path.join(BACKUP_DIR, name), JSON.stringify(DB));
    const all = fs.readdirSync(BACKUP_DIR).filter(n => n.endsWith('.json')).sort();
    for (const old of all.slice(0, Math.max(0, all.length - 30))) fs.unlinkSync(path.join(BACKUP_DIR, old));
    console.log(`[data] backup written (${reason}) — ${Object.keys(DB.users).length} accounts`);
  } catch (e) { console.error('[data] backup failed', e); }
}
// ---------------------------------------------------------------- database
// A host like App Platform gives every deploy a brand new, empty disk. Anything
// written to a file there is gone the next time the app restarts, which is why
// accounts have to live somewhere outside the container.
let pool = null, dbReady = false, dbBackups = 0;
// Set when DATABASE_URL is given but the database will not answer. The game
// keeps running for everyone; only accounts wait until the database is back.
let dbDown = null;
// What went wrong, in words someone can act on. Never includes the address or
// the password — only what kind of problem it is.
function dbProblem(msg) {
  const m = String(msg || '');
  if (/password authentication failed|authentication failed|password/i.test(m))
    return 'The password in DATABASE_URL is wrong. Copy a fresh connection string from Neon and paste it into DATABASE_URL.';
  if (/ENOTFOUND|getaddrinfo|does not look like/i.test(m))
    return 'The address in DATABASE_URL is wrong. Copy the connection string from Neon again, the whole line.';
  if (/timeout|ETIMEDOUT|ECONNREFUSED|ECONNRESET/i.test(m))
    return 'The database did not answer. It may be waking up — this retries by itself every 30 seconds.';
  if (/role .* does not exist/i.test(m))
    return 'The user name in DATABASE_URL is wrong. Copy a fresh connection string from Neon and paste it into DATABASE_URL.';
  if (/does not exist/i.test(m)) return 'The database name at the end of DATABASE_URL does not exist. Copy the connection string from Neon again.';
  return 'The database could not be reached. Check DATABASE_URL in DigitalOcean.';
}
async function dbQuery(sql, args) { return pool.query(sql, args); }
async function dbConnect() {
  if (!DATABASE_URL) return false;
  let pg;
  try { pg = require('pg'); }
  catch (e) { console.error('[data] DATABASE_URL is set but the "pg" package is not installed. Run: npm install pg'); process.exit(1); }
  // Free hosts (Neon, Supabase, Aiven) hand out a connection string with SSL
  // settings baked into it, and the pg library lets those override anything
  // set here — including forcing a certificate check that a self-signed
  // server fails. Take the SSL settings out of the string and decide here:
  // check the certificate properly, and only if that is impossible fall back
  // to an encrypted-but-unchecked connection, saying so in the log.
  let cs = DATABASE_URL.trim();
  try {
    const u = new URL(cs);
    for (const k of ['sslmode', 'channel_binding', 'uselibpqcompat', 'sslrootcert', 'sslcert', 'sslkey']) u.searchParams.delete(k);
    cs = u.toString();
  } catch (e) { console.error('[data] DATABASE_URL does not look like a database address — check it was pasted whole'); }
  const local = /@(localhost|127\.0\.0\.1)(:\d+)?\//.test(cs);
  const open = async ssl => {
    const p = new pg.Pool({ connectionString: cs, ssl, max: 4, idleTimeoutMillis: 10000, connectionTimeoutMillis: 20000 });
    p.on('error', e => console.error('[data] database connection dropped:', e.message));   // an idle drop must not crash the game
    await p.query('SELECT 1');
    return p;
  };
  if (local) pool = await open(false);
  else {
    try { pool = await open({ rejectUnauthorized: true }); }
    catch (e) {
      if (!/self.signed|unable to verify|certificate/i.test(e.message)) throw e;
      console.warn('[data] the database certificate could not be verified — connecting encrypted without the check');
      pool = await open({ rejectUnauthorized: false });
    }
  }
  await dbQuery('CREATE TABLE IF NOT EXISTS ridgeline_store (k text PRIMARY KEY, v jsonb NOT NULL, updated timestamptz NOT NULL DEFAULT now())');
  const r = await dbQuery('SELECT v FROM ridgeline_store WHERE k = $1', ['db']);
  if (r.rows.length && r.rows[0].v && r.rows[0].v.users) {
    DB = Object.assign(DB, r.rows[0].v); migrate();
    console.log(`[data] loaded ${Object.keys(DB.users).length} accounts from Postgres (schema v${DB.schema})`);
  } else if (Object.keys(DB.users).length) {
    // First run against a database, with accounts still on the old disk: carry them over.
    console.log(`[data] moving ${Object.keys(DB.users).length} accounts from data.json into Postgres`);
    await dbWrite();
  } else {
    console.log('[data] Postgres is empty — fresh start, no accounts yet');
  }
  const b = await dbQuery("SELECT count(*)::int n FROM ridgeline_store WHERE k LIKE 'backup:%'");
  dbBackups = b.rows[0].n;
  dbReady = true;
  return true;
}
async function dbWrite() {
  await dbQuery(`INSERT INTO ridgeline_store (k, v, updated) VALUES ('db', $1, now())
                 ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v, updated = now()`, [JSON.stringify(DB)]);
}
// Refusing to write an empty account list over a populated one is the guard that
// stops one bad restart from erasing everybody.
async function safeToWrite() {
  if (Object.keys(DB.users).length) return true;
  try {
    const r = await dbQuery('SELECT v FROM ridgeline_store WHERE k = $1', ['db']);
    if (r.rows.length && r.rows[0].v && r.rows[0].v.users && Object.keys(r.rows[0].v.users).length) {
      console.error('[data] refused to overwrite populated accounts with an empty set'); return false;
    }
  } catch (e) {}
  return true;
}
let saveTimer = null, writing = false, again = false;
function persist() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => { saveTimer = null; flush(); }, 300);
}
async function flush() {
  if (writing) { again = true; return; }
  writing = true;
  try {
    if (dbReady) { if (await safeToWrite()) await dbWrite(); }
    else if (DATABASE_URL) { /* database expected but down: nothing is written anywhere until it is back */ }
    else {
      try {
        if (!Object.keys(DB.users).length && fs.existsSync(DATA_FILE)) {
          const on = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
          if (on && on.users && Object.keys(on.users).length) { console.error('[data] refused to overwrite a populated data.json with an empty one'); return; }
        }
      } catch (e) {}
      const tmp = DATA_FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(DB));
      fs.renameSync(tmp, DATA_FILE);
    }
  } catch (e) { console.error('[data] save failed', e.message); }
  finally { writing = false; if (again) { again = false; flush(); } }
}
// The host stops the old container before starting the new one, so take the
// last few seconds of play with us rather than losing them.
let goodbye = false;
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, async () => {
  if (goodbye) return; goodbye = true;
  clearTimeout(saveTimer); saveTimer = null;
  try { await flush(); console.log('[data] saved on shutdown'); } catch (e) {}
  process.exit(0);
});
load();

// ---------------------------------------------------------------- accounts
const NAME_RE = /^[A-Za-z0-9_]{3,14}$/;
// Names other players will see. Stops impersonation and the worst words —
// both app stores require this for anything players can read.
const RESERVED = ['admin', 'administrator', 'moderator', 'mod', 'ridgeline', 'ridgelineseason', 'support', 'official', 'staff',
  'system', 'server', 'owner', 'developer', 'dev', 'moonvision', 'apple', 'google', 'guest', 'null', 'undefined', 'root', 'help'];
const BLOCKED = ['fuck', 'fuk', 'fck', 'shit', 'cunt', 'bitch', 'whore', 'slut', 'dick', 'cock', 'pussy', 'penis', 'vagina', 'porn',
  'sex', 'rape', 'nazi', 'hitler', 'kkk', 'nigg', 'nigga', 'niga', 'fag', 'faggot', 'retard', 'tranny', 'chink', 'spic', 'kike',
  'wetback', 'coon', 'gook', 'dyke', 'jizz', 'cum', 'anal', 'anus', 'tits', 'boob', 'molest', 'pedo', 'isis', 'jihad', 'killyourself', 'kys'];
function nameProblem(name) {
  const flat = String(name).toLowerCase().replace(/_/g, '').replace(/0/g, 'o').replace(/1/g, 'i').replace(/3/g, 'e')
    .replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/\$/g, 's');
  if (RESERVED.some(r => flat === r || (r.length > 4 && flat.startsWith(r)))) return 'That name is reserved — pick another';
  if (BLOCKED.some(b => flat.includes(b))) return 'That name is not allowed — pick another';
  return null;
}
const WEAK = new Set(['password', 'password1', 'password12', 'password123', '12345678', '123456789', '1234567890', '11111111',
  '00000000', 'qwertyui', 'qwerty123', 'qwertyuiop', 'iloveyou', 'abc12345', 'abcd1234', 'letmein1', 'welcome1', 'sunshine',
  'football', 'baseball', 'princess', 'trustno1', 'passw0rd', 'hunting1', 'ridgeline', 'ridgeline1', 'deerhunter', '87654321']);
function passwordProblem(pw, name) {
  if (pw.length < 8) return 'Password must be at least 8 characters';
  if (pw.length > 200) return 'Password is too long';
  const l = pw.toLowerCase();
  if (WEAK.has(l) || (name && l.includes(String(name).toLowerCase())) || /^(.)\1+$/.test(pw)) return 'That password is too easy to guess — try a longer phrase';
  return null;
}
// Too many wrong passwords for one name locks that name for a while, wherever the guesses come from.
const loginFails = new Map();
function lockedOut(name) { const f = loginFails.get(name); return f && f.until > Date.now() ? Math.ceil((f.until - Date.now()) / 60000) : 0; }
function noteFail(name) {
  const now = Date.now(), f = loginFails.get(name) || { n: 0, first: now, until: 0 };
  if (now - f.first > 15 * 60e3) { f.n = 0; f.first = now; }
  f.n++; if (f.n >= 8) { f.until = now + 15 * 60e3; f.n = 0; f.first = now; }
  loginFails.set(name, f);
}
setInterval(() => { const now = Date.now(); for (const [k, f] of loginFails) if (f.until < now && now - f.first > 15 * 60e3) loginFails.delete(k); }, 300e3);
function hashPassword(pw, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return { salt, hash };
}
function verifyPassword(pw, rec) {
  const { hash } = hashPassword(pw, rec.salt);
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(rec.hash, 'hex'));
}
function makeRecoveryCode() {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = '';
  for (let i = 0; i < 12; i++) out += (i && i % 4 === 0 ? '-' : '') + A[crypto.randomInt(A.length)];
  return out;
}
function newUser(name, pw) {
  const { salt, hash } = hashPassword(pw);
  const recovery = makeRecoveryCode();
  const rec = hashPassword(recovery);
  return {
    name, salt, hash, created: Date.now(),
    recSalt: rec.salt, recHash: rec.hash, recovery,   // recovery is stripped before storing
    premium: false, premiumSince: 0,
    stats: { harvests: 0, bears: 0, trophies: 0, longest: 0, arenaMatches: 0, arenaWins: 0, bestArena: 0, arenaKills: 0, campaignStars: 0, rank: 0, chalLong: 0, chalKills: 0, chalTags: 0, bestWave: 0 },
    cloud: null,          // client's campaign save, backed up here
  };
}
function tkey(tok) { return 'h:' + crypto.createHash('sha256').update(String(tok)).digest('base64url'); }
function issueToken(name) {
  const tok = crypto.randomBytes(24).toString('base64url');
  DB.tokens[tkey(tok)] = { name, at: Date.now() };
  persist();
  return tok;
}
function userFromToken(tok) {
  if (!tok || typeof tok !== 'string' || tok.length > 100) return null;
  const k = tkey(tok), t = DB.tokens[k];
  if (!t) return null;
  if (Date.now() - t.at > 30 * 86400e3) { delete DB.tokens[k]; return null; }
  if (Date.now() - t.at > 86400e3) { t.at = Date.now(); persist(); }      // playing keeps you signed in: only 30 days away signs you out
  return DB.users[t.name.toLowerCase()] || null;
}
function grantPremium(name, how) {
  if (!name) return;
  const u = DB.users[String(name).toLowerCase()];
  if (!u) { console.warn('[pay] paid but no such account:', name); return; }
  u.premium = true; u.premiumSince = Date.now(); u.paidVia = how;
  persist();
  console.log(`[pay] ${u.name} is now ad-free (${how})`);
}
function publicStats(u) { return { name: u.name, premium: !!u.premium, ...u.stats }; }

// ---------------------------------------------------------------- seasons
// A season is one calendar week. Everyone's competitive numbers reset when it
// turns over, and the old week's table is kept. This is what gives people a
// reason to come back on Monday, and what any prize would be awarded from.
function seasonKey(d) {
  const t = d ? new Date(d) : new Date();
  const x = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), t.getUTCDate()));
  const day = x.getUTCDay() || 7;
  x.setUTCDate(x.getUTCDate() + 4 - day);                       // ISO: Thursday decides the year
  const y0 = new Date(Date.UTC(x.getUTCFullYear(), 0, 1));
  const week = Math.ceil((((x - y0) / 86400000) + 1) / 7);
  return x.getUTCFullYear() + '-W' + String(week).padStart(2, '0');
}
function seasonEndsAt() {
  const now = new Date();
  const day = now.getUTCDay() || 7;
  const end = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + (8 - day)));
  return end.getTime();
}
// Roll a player onto the current season, filing last week's result first.
function ensureSeason(u) {
  const key = seasonKey();
  if (!u.season) { u.season = { key, bestArena: 0, harvests: 0, arenaWins: 0, bestWave: 0, stars: 0 }; return u.season; }
  if (u.season.key !== key) {
    const old = u.season;
    if (old.bestArena || old.harvests || old.arenaWins || old.bestWave) {
      const bucket = DB.seasons[old.key] || (DB.seasons[old.key] = { key: old.key, closed: Date.now(), table: [] });
      bucket.table.push({ name: u.name, bestArena: old.bestArena, harvests: old.harvests, arenaWins: old.arenaWins, bestWave: old.bestWave | 0 });
      bucket.table.sort((a, b) => b.bestArena - a.bestArena);
      bucket.table = bucket.table.slice(0, 100);
    }
    u.season = { key, bestArena: 0, harvests: 0, arenaWins: 0, bestWave: 0, stars: 0 };
  }
  return u.season;
}
function seasonBump(u, field, value, isBest) {
  const sn = ensureSeason(u);
  if (isBest) sn[field] = Math.max(sn[field] | 0, value | 0);
  else sn[field] = (sn[field] | 0) + (value | 0);
}
// ---------------------------------------------------------------- analytics
// Aggregate only: per-day counters plus a short rolling event log. No IPs, no
// personal data. Guests are counted by a random per-tab id that is never stored.
const EVENT_CAP = 4000;
function today() { return new Date().toISOString().slice(0, 10); }
function dayBucket(d) {
  const k = d || today();
  if (!DB.daily[k]) DB.daily[k] = { plays: 0, completions: 0, signups: 0, guestSessions: 0, players: {}, guests: {}, hunts: {}, modes: {} };
  return DB.daily[k];
}
function trackEvent(type, who, data, isGuest, session) {
  const b = dayBucket();
  if (who) b.players[who] = 1; else if (session) b.guests[session] = 1;
  if (type === 'hunt_start') {
    b.plays++; DB.totals.plays++;
    if (data && data.hunt != null) b.hunts[data.hunt] = (b.hunts[data.hunt] | 0) + 1;
  }
  if (type === 'hunt_end') b.completions++;
  if (type === 'signup') { b.signups++; DB.totals.signups++; }
  if (type === 'guest_start') { b.guestSessions++; DB.totals.guestSessions++; }
  if (type === 'mode') b.modes[data && data.mode] = ((b.modes[data && data.mode]) | 0) + 1;
  DB.events.push({ t: Date.now(), type, who: who || null, guest: !!isGuest, data: data || {} });
  if (DB.events.length > EVENT_CAP) DB.events.splice(0, DB.events.length - EVENT_CAP);
  persist();
}
function analytics() {
  const days = Object.keys(DB.daily).sort().slice(-30);
  const series = days.map(d => {
    const b = DB.daily[d];
    return { date: d, plays: b.plays, completions: b.completions, signups: b.signups,
             accounts: Object.keys(b.players).length, guests: Object.keys(b.guests).length,
             guestSessions: b.guestSessions };
  });
  const t = today(), y = new Date(Date.now() - 864e5).toISOString().slice(0, 10);
  const users = Object.values(DB.users);
  const active = k => { const since = Date.now() - k * 864e5; return users.filter(u => (u.lastSeen || 0) > since).length; };
  const huntTotals = {};
  for (const d of days) for (const [h, n] of Object.entries(DB.daily[d].hunts)) huntTotals[h] = (huntTotals[h] | 0) + n;
  return {
    accounts: users.length, premiumAccounts: users.filter(u => u.premium).length, schema: DB.schema, backups: dbReady ? dbBackups : (() => { try { return fs.readdirSync(BACKUP_DIR).length; } catch (e) { return 0; } })(),
    storage: dbReady ? 'postgres' : 'file (WIPED ON EVERY RESTART — attach a database)', build: BUILD,
    activeToday: active(1), active7: active(7), active30: active(30),
    totals: DB.totals,
    todayRow: series.find(r => r.date === t) || { date: t, plays: 0, completions: 0, signups: 0, accounts: 0, guests: 0, guestSessions: 0 },
    yesterdayRow: series.find(r => r.date === y) || null,
    series,
    popularHunts: Object.entries(huntTotals).sort((a, b) => b[1] - a[1]).slice(0, 8),
    leaders: users.map(u => ({ name: u.name, harvests: u.stats.harvests, bestArena: u.stats.bestArena,
      stars: u.stats.campaignStars, longest: u.stats.longest, created: u.created, lastSeen: u.lastSeen || 0 }))
      .sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0)).slice(0, 60),
    recent: DB.events.slice(-80).reverse(),
  };
}
// ---------------------------------------------------------------- rate limiting
const buckets = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || now > b.reset) { b = { n: 0, reset: now + windowMs }; buckets.set(key, b); }
  b.n++;
  return b.n > max;
}
setInterval(() => { const now = Date.now(); for (const [k, b] of buckets) if (now > b.reset) buckets.delete(k); }, 60e3);

// ---------------------------------------------------------------- HTTP API
function json(res, code, obj) {
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': res._cors || ORIGIN, 'Vary': 'Origin',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'X-Frame-Options': 'DENY',
  });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let s = ''; req.on('data', c => { s += c; if (s.length > 64 * 1024) { reject(new Error('too large')); req.destroy(); } });
    req.on('end', () => { try { resolve(s ? JSON.parse(s) : {}); } catch { reject(new Error('bad json')); } });
  });
}
function ipOf(req) {
  const h = req.headers;
  if (h['do-connecting-ip']) return String(h['do-connecting-ip']).trim();
  const xff = String(h['x-forwarded-for'] || '').split(',').map(x => x.trim()).filter(Boolean);
  return xff.length ? xff[xff.length - 1] : (req.socket.remoteAddress || '');
}


// ---------------------------------------------------------------- admin page
// Served at /admin. Asks for the admin key, keeps it in the tab only, and
// renders whatever /api/admin/stats returns.
const ADMIN_PAGE = `<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ridgeline Season — admin</title>
<style>
:root{--blaze:#ff6a1f;--gold:#ffc24a;--ink:#eef1ec;--dim:#95a396;--faint:#6f7d71;
 --panel:rgba(28,37,30,.9);--line:rgba(255,255,255,.10);
 --disp:'Trebuchet MS','Segoe UI',sans-serif;--type:'Courier New',monospace}
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0b100d;color:var(--ink);font-family:var(--disp);padding:26px 18px 60px}
.wrap{max-width:1100px;margin:0 auto}
h1{font-size:30px;text-transform:uppercase;letter-spacing:-.5px}
h1 span{display:block;font-family:var(--type);font-size:10px;letter-spacing:3.4px;color:var(--blaze);margin-top:8px}
h1::after{content:"";display:block;width:84px;height:4px;background:var(--blaze);border-radius:2px;margin-top:14px}
h2{font-size:14px;text-transform:uppercase;letter-spacing:2px;margin:30px 0 12px;padding-left:12px;
 border-left:3px solid var(--blaze)}
.gate{max-width:380px;margin-top:24px}
input{width:100%;padding:13px;font-size:16px;background:rgba(0,0,0,.45);color:var(--ink);
 border:1px solid var(--line);border-radius:6px;margin-top:8px}
button{margin-top:12px;padding:14px 20px;font-family:var(--disp);font-size:14px;font-weight:bold;
 letter-spacing:1.4px;text-transform:uppercase;background:linear-gradient(180deg,#ff8a3d,var(--blaze));
 color:#180a02;border:0;border-radius:6px;cursor:pointer}
button.ghost{background:rgba(14,20,16,.6);color:#d8e0d7;border:1px solid rgba(255,255,255,.22)}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px}
.card{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--blaze);
 border-radius:8px;padding:14px}
.card b{display:block;font-size:28px;color:var(--gold)}
.card small{font-family:var(--type);font-size:9.5px;color:var(--faint);text-transform:uppercase;letter-spacing:1.4px}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
th{text-align:left;font-family:var(--type);font-size:9.5px;color:var(--faint);text-transform:uppercase;
 letter-spacing:1.2px;padding:8px 6px;border-bottom:1px solid var(--line)}
td{padding:8px 6px;border-bottom:1px solid rgba(255,255,255,.06);color:#c3cec3}
td:first-child{color:#fff}
.bar{height:8px;background:rgba(0,0,0,.5);border-radius:4px;overflow:hidden;min-width:60px}
.bar div{height:100%;background:linear-gradient(90deg,var(--blaze),var(--gold))}
.err{color:#ff9a63;margin-top:10px;font-size:13px}
.muted{color:var(--dim);font-size:13px;margin-top:8px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
</style></head><body><div class="wrap">
<h1>Ridgeline Season<span>Admin &amp; analytics</span></h1>

<div id="gate" class="gate">
  <p class="muted">Enter the admin key you set as <code>ADMIN_KEY</code> on the server.</p>
  <input id="key" type="password" placeholder="admin key" autocomplete="off">
  <button id="go">Open dashboard</button>
  <p id="err" class="err"></p>
</div>

<div id="dash" style="display:none">
  <div class="row"><button id="refresh" class="ghost">Refresh</button><span class="muted" id="stamp"></span></div>
  <h2>Right now</h2><div class="cards" id="now"></div>
  <h2>Last 14 days</h2><div id="series"></div>
  <h2>Most played hunts</h2><div id="hunts"></div>
  <h2>Players</h2><div id="players"></div>
  <h2>Recent activity</h2><div id="recent"></div>
</div>
</div>
<script>
var KEY='';
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
function ago(t){ if(!t)return 'never'; var s=(Date.now()-t)/1000;
  if(s<60)return Math.round(s)+'s ago'; if(s<3600)return Math.round(s/60)+'m ago';
  if(s<86400)return Math.round(s/3600)+'h ago'; return Math.round(s/86400)+'d ago'; }
function card(v,l){ return '<div class="card"><b>'+v+'</b><small>'+l+'</small></div>'; }
function load(){
  fetch('/api/admin/stats',{headers:{'x-admin-key':KEY}}).then(function(r){
    if(!r.ok)throw new Error(r.status===403?'That key was not accepted.':'Server error '+r.status);
    return r.json();
  }).then(function(d){
    document.getElementById('gate').style.display='none';
    document.getElementById('dash').style.display='';
    document.getElementById('stamp').textContent='updated '+new Date().toLocaleTimeString();
    var t=d.todayRow;
    document.getElementById('now').innerHTML=
      card(d.accounts,'Accounts')+card(d.activeToday,'Active today')+card(d.active7,'Active this week')+
      card(t.plays,'Hunts started today')+card(t.completions,'Hunts finished today')+
      card(t.guests,'Guests today')+card(t.signups,'Sign-ups today')+card(d.totals.plays,'Hunts all time');
    var max=1; d.series.forEach(function(r){ max=Math.max(max,r.plays,r.accounts+r.guests); });
    var rows=d.series.slice(-14).reverse().map(function(r){
      return '<tr><td>'+r.date+'</td><td>'+(r.accounts+r.guests)+'</td><td>'+r.accounts+'</td><td>'+r.guests+
        '</td><td>'+r.plays+'</td><td>'+r.completions+'</td><td>'+r.signups+
        '</td><td><div class="bar"><div style="width:'+Math.round(r.plays/max*100)+'%"></div></div></td></tr>';
    }).join('');
    document.getElementById('series').innerHTML='<table><tr><th>Day</th><th>Players</th><th>Accounts</th><th>Guests</th><th>Started</th><th>Finished</th><th>Sign-ups</th><th></th></tr>'+
      (rows||'<tr><td colspan="8">No activity recorded yet.</td></tr>')+'</table>';
    var hmax=1; d.popularHunts.forEach(function(h){ hmax=Math.max(hmax,h[1]); });
    document.getElementById('hunts').innerHTML='<table><tr><th>Hunt</th><th>Starts</th><th></th></tr>'+
      (d.popularHunts.map(function(h){ return '<tr><td>Hunt '+esc(h[0])+'</td><td>'+h[1]+
        '</td><td><div class="bar"><div style="width:'+Math.round(h[1]/hmax*100)+'%"></div></div></td></tr>'; }).join('')
       ||'<tr><td colspan="3">Nothing yet.</td></tr>')+'</table>';
    document.getElementById('players').innerHTML='<table><tr><th>Name</th><th>Last seen</th><th>Harvests</th><th>Stars</th><th>Best arena</th><th>Longest</th><th>Joined</th></tr>'+
      (d.leaders.map(function(u){ return '<tr><td>'+esc(u.name)+'</td><td>'+ago(u.lastSeen)+'</td><td>'+u.harvests+
        '</td><td>'+u.stars+'/42</td><td>'+u.bestArena+'</td><td>'+u.longest+' m</td><td>'+
        new Date(u.created).toLocaleDateString()+'</td></tr>'; }).join('')
       ||'<tr><td colspan="7">No accounts yet.</td></tr>')+'</table>';
    document.getElementById('recent').innerHTML='<table><tr><th>When</th><th>Who</th><th>Event</th><th>Detail</th></tr>'+
      (d.recent.map(function(e){ return '<tr><td>'+ago(e.t)+'</td><td>'+(e.who?esc(e.who):'<span style="color:#6f7d71">guest</span>')+
        '</td><td>'+esc(e.type)+'</td><td>'+esc(JSON.stringify(e.data))+'</td></tr>'; }).join('')
       ||'<tr><td colspan="4">Nothing yet.</td></tr>')+'</table>';
  }).catch(function(e){ document.getElementById('err').textContent=e.message; });
}
document.getElementById('go').onclick=function(){ KEY=document.getElementById('key').value.trim(); load(); };
document.getElementById('key').onkeydown=function(e){ if(e.key==='Enter')document.getElementById('go').click(); };
document.getElementById('refresh').onclick=load;
setInterval(function(){ if(KEY&&document.getElementById('dash').style.display!=='none')load(); },30000);
</script></body></html>`;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');

  // Some hosts (DigitalOcean App Platform among them) strip the route prefix
  // before forwarding, so a request for /api/status arrives here as /status and
  // nothing matches. Accept both shapes, so the game works whether or not the
  // proxy trims the path.
  // And the other way round: if the host does NOT trim, the game's own "/api"
  // prefix arrives on top of ours as /api/api/…. Fold it back to one.
  while (url.pathname.startsWith('/api/api/')) url.pathname = url.pathname.slice(4);
  if (!url.pathname.startsWith('/api')) {
    const BARE = ['/status', '/register', '/login', '/me', '/logout', '/cloud',
      '/leaderboard', '/seasons', '/challenge', '/event', '/entitlement',
      '/checkout', '/stripe-webhook', '/paypal-capture', '/my-data', '/delete-account',
      '/admin/users', '/admin/rooms', '/admin/stats', '/admin/premium',
      '/admin/reset', '/admin/backup'];
    if (BARE.includes(url.pathname)) url.pathname = '/api' + url.pathname;
  }
  const ip = ipOf(req);
  res._cors = corsFor(req);
  if (req.method === 'OPTIONS') return json(res, 204, {});
  try {
    if (url.pathname === '/' || url.pathname === '/api/status') {
      if (url.searchParams.get('sid')) presenceTouch(url.searchParams.get('sid'), url.searchParams.get('where'));
      const lc = liveCounts();
      return json(res, 200, { ok: true, live: lc, build: BUILD, minApp: MIN_APP_VERSION, signin: { google: oaOn('google'), facebook: oaOn('facebook') },
        storage: dbReady ? 'postgres' : DATABASE_URL ? 'database-unreachable' : 'ephemeral-file',
        ...(dbDown ? { problem: dbDown } : {}), players: [...rooms.values()].reduce((a, r) => a + realCount(r), 0), rooms: rooms.size, accounts: Object.keys(DB.users).length, payments: !!(STRIPE_KEY && STRIPE_WEBHOOK_SECRET) || !!(PAYPAL_ID && PAYPAL_SECRET) });
    }
    const ACCOUNT_ROUTES = ['/api/register', '/api/login', '/api/recover', '/api/auth/begin', '/api/auth/finish', '/api/me', '/api/my-data', '/api/delete-account', '/api/cloud', '/api/challenge', '/api/checkout'];
    if (DATABASE_URL && !dbReady && ACCOUNT_ROUTES.includes(url.pathname))
      return json(res, 503, { error: 'Accounts are offline for a moment — you can still play as a guest. Try signing in again in a minute.' });
    if (url.pathname === '/api/register' && req.method === 'POST') {
      if (limited('reg:' + ip, 5, 3600e3)) return json(res, 429, { error: 'Too many sign-ups from this address. Try later.' });
      const b = await readBody(req);
      const name = String(b.name || '').trim(), pw = String(b.password || '');
      if (!NAME_RE.test(name)) return json(res, 400, { error: 'Name must be 3–14 letters, numbers or _' });
      const np = nameProblem(name); if (np) return json(res, 400, { error: np });
      const pp = passwordProblem(pw, name); if (pp) return json(res, 400, { error: pp });
      if (DB.users[name.toLowerCase()]) return json(res, 409, { error: 'That name is taken' });
      const u0 = newUser(name, pw);
      const recoveryCode = u0.recovery; delete u0.recovery;   // shown once, never kept in plain text
      DB.users[name.toLowerCase()] = u0;
      const token = issueToken(name);
      DB.users[name.toLowerCase()].lastSeen = Date.now();
      console.log(`[account] registered ${name}`);
      return json(res, 200, { token, user: publicStats(DB.users[name.toLowerCase()]), recoveryCode });
    }
    if (url.pathname === '/api/login' && req.method === 'POST') {
      if (limited('login:' + ip, 20, 900e3)) return json(res, 429, { error: 'Too many attempts. Wait 15 minutes.' });
      const b = await readBody(req);
      const lname = String(b.name || '').trim().toLowerCase().slice(0, 32);
      const mins = lockedOut(lname);
      if (mins) return json(res, 429, { error: `Too many wrong passwords for this name. Try again in ${mins} minute${mins > 1 ? 's' : ''}, or use your recovery code.` });
      const u = DB.users[lname];
      if (!u || !verifyPassword(String(b.password || ''), u)) { noteFail(lname); return json(res, 401, { error: 'Wrong name or password' }); }
      loginFails.delete(lname);
      u.lastSeen = Date.now(); persist();
      return json(res, 200, { token: issueToken(u.name), user: publicStats(u), cloud: u.cloud });
    }
    if (url.pathname === '/api/auth/begin' && req.method === 'POST') {
      if (limited('oa:' + ip, 30, 900e3)) return json(res, 429, { error: 'Too many attempts. Wait 15 minutes.' });
      const b = await readBody(req), k = String(b.provider || '');
      if (!oaOn(k)) return json(res, 400, { error: 'That sign-in is not switched on yet' });
      if (!/^[A-Za-z0-9_-]{43}$/.test(String(b.challenge || ''))) return json(res, 400, { error: 'Try that again' });
      const me = userFromToken((req.headers.authorization || '').replace(/^Bearer /, ''));
      const back = /^https:\/\/(www\.)?ridgelineseason\.com$/.test(String(b.back || '')) || (OA_TEST && b.back) ? String(b.back) : OAUTH_BASE;
      const state = crypto.randomBytes(24).toString('base64url');
      oaStates.set(state, { k, challenge: b.challenge, app: !!b.app, back, link: b.link && me ? me.name.toLowerCase() : '', at: Date.now() });
      const q = new URLSearchParams({ client_id: OAUTH[k].id, redirect_uri: callbackFor(k), response_type: 'code', scope: OAUTH[k].scope, state }); if (k === 'google') q.set('prompt', 'select_account');
      return json(res, 200, { url: OAUTH[k].auth + '?' + q });
    }
    if (url.pathname.startsWith('/api/auth/callback/')) {
      const k = url.pathname.split('/')[4], st = oaStates.get(url.searchParams.get('state') || ''); oaStates.delete(url.searchParams.get('state') || '');
      const go = q => { const to = (st && st.app ? 'ridgeline://signin' : (st ? st.back : OAUTH_BASE) + '/') + '?' + q; res.writeHead(302, { Location: to, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' }); res.end(); };
      if (!st || st.k !== k || !oaOn(k)) return go('signin_error=expired');
      if (!url.searchParams.get('code')) return go('signin_error=cancelled');
      let who; try { who = await oauthIdentity(k, url.searchParams.get('code')); } catch (e) { console.warn('[auth]', k, e.message); return go('signin_error=failed'); }
      const c = crypto.randomBytes(24).toString('base64url'); oaCodes.set(c, { k, who, challenge: st.challenge, link: st.link, at: Date.now() });
      return go('signin=' + c);
    }
    if (url.pathname === '/api/auth/finish' && req.method === 'POST') {
      if (limited('oaf:' + ip, 40, 900e3)) return json(res, 429, { error: 'Too many attempts. Wait 15 minutes.' });
      const b = await readBody(req), c = oaCodes.get(String(b.c || ''));
      // Only the browser that started this knows the verifier, so a stolen link is worthless.
      if (!c || Date.now() - c.at > 600e3 || sha(String(b.verifier || '')) !== c.challenge) return json(res, 400, { error: 'That sign-in ran out of time — try again' });
      const done = (u, extra) => { oaCodes.delete(String(b.c)); u.lastSeen = Date.now(); persist(); return json(res, 200, { token: issueToken(u.name), user: { ...publicStats(u), ways: waysIn(u) }, cloud: u.cloud, ...extra }); };
      const known = Object.values(DB.users).find(u => u[c.k] === c.who);
      if (c.link) { const u = DB.users[c.link]; if (!u) return json(res, 401, { error: 'Not signed in' });
        if (known && known !== u) { oaCodes.delete(String(b.c)); return json(res, 409, { error: 'That ' + (c.k === 'google' ? 'Google' : 'Facebook') + ' account already belongs to another hunter' }); }
        u[c.k] = c.who; console.log('[account] ' + u.name + ' connected ' + c.k); return done(u, { linked: c.k }); }
      if (known) return done(known);
      const name = String(b.name || '').trim(); if (!name) return json(res, 200, { needName: true });
      if (!NAME_RE.test(name)) return json(res, 400, { error: 'Name must be 3–14 letters, numbers or _' });
      const np = nameProblem(name); if (np) return json(res, 400, { error: np });
      if (DB.users[name.toLowerCase()]) return json(res, 409, { error: 'That name is taken' });
      const u = newUser(name, crypto.randomBytes(32).toString('hex')); delete u.recovery; u.noPw = true; u[c.k] = c.who; DB.users[name.toLowerCase()] = u;
      console.log('[account] registered ' + name + ' with ' + c.k); return done(u, { fresh: true });
    }
    if (url.pathname === '/api/recover' && req.method === 'POST') {
      if (limited('rec:' + ip, 10, 3600e3)) return json(res, 429, { error: 'Too many attempts. Try later.' });
      const b = await readBody(req);
      const u = DB.users[String(b.name || '').trim().toLowerCase()];
      const code = String(b.code || '').toUpperCase().trim();
      const pw = String(b.password || '');
      const pp = passwordProblem(pw, b.name); if (pp) return json(res, 400, { error: pp });
      if (!u || !u.recHash) return json(res, 401, { error: 'Wrong name or recovery code' });
      const test = hashPassword(code, u.recSalt);
      let ok = false;
      try { ok = crypto.timingSafeEqual(Buffer.from(test.hash, 'hex'), Buffer.from(u.recHash, 'hex')); } catch (e) { ok = false; }
      if (!ok) return json(res, 401, { error: 'Wrong name or recovery code' });
      const fresh = hashPassword(pw);
      u.salt = fresh.salt; u.hash = fresh.hash; delete u.noPw;
      const next = makeRecoveryCode(), nh = hashPassword(next);
      u.recSalt = nh.salt; u.recHash = nh.hash;              // old code is spent
      for (const [tok, t] of Object.entries(DB.tokens)) if (t.name === u.name) delete DB.tokens[tok];
      persist();
      console.log(`[account] ${u.name} recovered their password`);
      return json(res, 200, { token: issueToken(u.name), user: publicStats(u), recoveryCode: next, cloud: u.cloud });
    }
    const token = (req.headers.authorization || '').replace(/^Bearer /, '');
    if (url.pathname === '/api/me') {
      const u = userFromToken(token); if (!u) return json(res, 401, { error: 'Not signed in' });
      return json(res, 200, { user: { ...publicStats(u), ways: waysIn(u) }, cloud: u.cloud });
    }
    if (url.pathname === '/api/my-data') {
      const u = userFromToken(token); if (!u) return json(res, 401, { error: 'Not signed in' });
      const { salt, hash, recSalt, recHash, ...rest } = u;   // never hand back secrets
      return json(res, 200, { account: rest, note: 'Everything this server holds about you.' });
    }
    if (url.pathname === '/api/delete-account' && req.method === 'POST') {
      const u = userFromToken(token); if (!u) return json(res, 401, { error: 'Not signed in' });
      const b = await readBody(req);
      if (u.noPw ? String(b.confirm || '').trim().toLowerCase() !== u.name.toLowerCase() : !verifyPassword(String(b.password || ''), u)) return json(res, 401, { error: u.noPw ? 'The name does not match' : 'Password does not match' });
      const key = u.name.toLowerCase();
      delete DB.users[key];
      for (const [tok, t] of Object.entries(DB.tokens)) if (t.name === u.name) delete DB.tokens[tok];
      DB.events = DB.events.filter(e => e.who !== u.name);
      for (const d of Object.values(DB.daily)) if (d.players) delete d.players[u.name];
      for (const se of Object.values(DB.seasons)) if (se.table) se.table = se.table.filter(r => r.name !== u.name);
      for (const r of rooms.values()) for (const pl of r.players.values()) if (pl.name === u.name && pl.ws) { try { pl.ws.close(4001, 'account deleted'); } catch (e) {} }
      persist();
      console.log(`[account] ${u.name} deleted their account`);
      return json(res, 200, { ok: true });
    }
    if (url.pathname === '/api/logout' && req.method === 'POST') { if (token) delete DB.tokens[tkey(token)]; persist(); return json(res, 200, { ok: true }); }
    if (url.pathname === '/api/cloud' && req.method === 'POST') {
      // Campaign save backup. Self-reported (single-player), so it feeds only
      // the "campaignStars" figure which is shown separately from arena stats.
      const u = userFromToken(token); if (!u) return json(res, 401, { error: 'Not signed in' });
      if (limited('cloud:' + u.name, 60, 3600e3)) return json(res, 429, { error: 'Slow down' });
      const b = await readBody(req);
      if (typeof b.save !== 'object' || JSON.stringify(b.save).length > 32 * 1024) return json(res, 400, { error: 'Bad save' });
      u.cloud = b.save;
      const stars = b.save.stars && Object.values(b.save.stars).reduce((a, n) => a + (n | 0), 0);
      u.stats.campaignStars = Math.min(42, stars | 0);
      persist();
      return json(res, 200, { ok: true });
    }
    if (url.pathname === '/api/challenge' && req.method === 'POST') {
      // Challenge runs happen entirely on the client, so these scores are
      // self-reported. They are capped at what is physically achievable in the
      // mode's time limit and rate-limited; the arena board is the one backed by
      // server-side simulation, and the UI says so.
      const u = userFromToken(token);
      if (!u) return json(res, 401, { error: 'Sign in to post a score' });
      if (limited('chal:' + u.name, 40, 3600e3)) return json(res, 429, { error: 'Too many submissions, slow down' });
      const b = await readBody(req);
      const CAPS = { longshot: ['chalLong', 260], harvest: ['chalKills', 45], tagged: ['chalTags', 30] };
      const spec = CAPS[b.mode];
      if (!spec) return json(res, 400, { error: 'Unknown challenge' });
      const [field, cap] = spec;
      const score = Math.round(Number(b.score));
      if (!Number.isFinite(score) || score < 0) return json(res, 400, { error: 'Bad score' });
      if (score > cap) { console.log(`[flag] ${u.name} posted ${score} for ${b.mode} (cap ${cap}) — rejected`); return json(res, 400, { error: 'Score outside the possible range' }); }
      if (score > (u.stats[field] | 0)) { u.stats[field] = score; persist(); }
      return json(res, 200, { ok: true, best: u.stats[field] });
    }
    // Entitlement. The game asks this on sign-in to decide whether to show ads.
    if (url.pathname === '/api/entitlement') {
      const u = userFromToken(token);
      if (!u) return json(res, 401, { error: 'Not signed in' });
      return json(res, 200, { premium: !!u.premium, since: u.premiumSince || 0 });
    }
    // ---------------------------------------------------------------- payments
    // Stripe and PayPal are both supported and both switch on purely from
    // environment variables. With neither set the endpoint says so plainly
    // rather than pretending to take money.
    if (url.pathname === '/api/checkout' && req.method === 'POST') {
      const u = userFromToken(token);
      if (!u) return json(res, 401, { error: 'Sign in first — a purchase has to attach to an account.' });
      if (u.premium) return json(res, 200, { alreadyPremium: true });
      if (limited('buy:' + u.name, 12, 3600e3)) return json(res, 429, { error: 'Too many attempts, try later' });

      if (STRIPE_KEY) {
        try {
          const params = new URLSearchParams();
          params.set('mode', 'payment');
          params.set('success_url', SITE_URL + '/?paid=1');
          params.set('cancel_url', SITE_URL + '/?paid=0');
          params.set('client_reference_id', u.name);
          params.set('line_items[0][quantity]', '1');
          params.set('line_items[0][price_data][currency]', CURRENCY);
          params.set('line_items[0][price_data][unit_amount]', String(PRICE_CENTS));
          params.set('line_items[0][price_data][product_data][name]', 'Ridgeline Season — ad-free');
          params.set('metadata[account]', u.name);
          const r = await fetch('https://api.stripe.com/v1/checkout/sessions', {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + STRIPE_KEY, 'Content-Type': 'application/x-www-form-urlencoded' },
            body: params,
          });
          const j = await r.json();
          if (j.url) return json(res, 200, { url: j.url });
          console.error('[stripe]', j.error && j.error.message);
          return json(res, 502, { error: 'Could not start checkout. Try again shortly.' });
        } catch (e) {
          console.error('[stripe]', e.message);
          return json(res, 502, { error: 'Could not reach the payment provider.' });
        }
      }
      if (PAYPAL_ID && PAYPAL_SECRET) {
        try {
          const auth = Buffer.from(PAYPAL_ID + ':' + PAYPAL_SECRET).toString('base64');
          const tk = await fetch(PAYPAL_API + '/v1/oauth2/token', {
            method: 'POST',
            headers: { Authorization: 'Basic ' + auth, 'Content-Type': 'application/x-www-form-urlencoded' },
            body: 'grant_type=client_credentials',
          }).then(r => r.json());
          if (!tk.access_token) return json(res, 502, { error: 'Payment provider refused the request.' });
          const order = await fetch(PAYPAL_API + '/v2/checkout/orders', {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + tk.access_token, 'Content-Type': 'application/json' },
            body: JSON.stringify({
              intent: 'CAPTURE',
              purchase_units: [{ custom_id: u.name, description: 'Ridgeline Season — ad-free',
                amount: { currency_code: CURRENCY.toUpperCase(), value: (PRICE_CENTS / 100).toFixed(2) } }],
              application_context: { return_url: SITE_URL + '/?paid=1', cancel_url: SITE_URL + '/?paid=0' },
            }),
          }).then(r => r.json());
          const link = (order.links || []).find(l => l.rel === 'approve');
          if (link) { PENDING.set(order.id, u.name); return json(res, 200, { url: link.href, orderId: order.id }); }
          return json(res, 502, { error: 'Could not start checkout.' });
        } catch (e) {
          console.error('[paypal]', e.message);
          return json(res, 502, { error: 'Could not reach the payment provider.' });
        }
      }
      return json(res, 503, { error: 'Payments are not connected yet on this server.', notConfigured: true });
    }

    // Stripe tells us the money arrived. Webhooks are the only thing we trust to
    // grant ad-free — never the browser saying it paid.
    if (url.pathname === '/api/stripe-webhook' && req.method === 'POST') {
      // No signing secret means we cannot tell a real Stripe event from anyone
      // on the internet posting one. Refuse rather than hand out free upgrades.
      if (!STRIPE_WEBHOOK_SECRET) {
        console.warn('[stripe] webhook refused — STRIPE_WEBHOOK_SECRET is not set');
        return json(res, 503, { error: 'Webhook not configured' });
      }
      const raw = await new Promise(r => { let d = ''; req.on('data', c => d += c); req.on('end', () => r(d)); });
      {
        const sig = req.headers['stripe-signature'] || '';
        const parts = Object.fromEntries(String(sig).split(',').map(kv => kv.split('=')));
        const expected = crypto.createHmac('sha256', STRIPE_WEBHOOK_SECRET).update(parts.t + '.' + raw).digest('hex');
        let ok = false;
        try { ok = crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts.v1 || '')); } catch (e) { ok = false; }
        if (!ok) { console.warn('[stripe] rejected a webhook with a bad signature'); return json(res, 400, { error: 'bad signature' }); }
      }
      let ev; try { ev = JSON.parse(raw); } catch (e) { return json(res, 400, { error: 'bad json' }); }
      if (ev.type === 'checkout.session.completed') {
        const who = ev.data.object.client_reference_id || (ev.data.object.metadata || {}).account;
        grantPremium(who, 'stripe');
      }
      return json(res, 200, { received: true });
    }

    // PayPal sends the buyer back here; we capture the order server-side.
    if (url.pathname === '/api/paypal-capture' && req.method === 'POST') {
      const b = await readBody(req);
      const id = String(b.orderId || '');
      const who = PENDING.get(id);
      if (!who) return json(res, 400, { error: 'Unknown order' });
      try {
        const auth = Buffer.from(PAYPAL_ID + ':' + PAYPAL_SECRET).toString('base64');
        const tk = await fetch(PAYPAL_API + '/v1/oauth2/token', { method: 'POST',
          headers: { Authorization: 'Basic ' + auth, 'Content-Type': 'application/x-www-form-urlencoded' },
          body: 'grant_type=client_credentials' }).then(r => r.json());
        const cap = await fetch(PAYPAL_API + '/v2/checkout/orders/' + id + '/capture', { method: 'POST',
          headers: { Authorization: 'Bearer ' + tk.access_token, 'Content-Type': 'application/json' } }).then(r => r.json());
        if (cap.status === 'COMPLETED') { PENDING.delete(id); grantPremium(who, 'paypal'); return json(res, 200, { ok: true }); }
        return json(res, 402, { error: 'Payment not completed' });
      } catch (e) { return json(res, 502, { error: 'Could not confirm the payment' }); }
    }
    if (url.pathname === '/api/event' && req.method === 'POST') {
      if (limited('ev:' + ip, 240, 3600e3)) return json(res, 429, { error: 'Too many events' });
      const b = await readBody(req);
      const u = userFromToken(token);
      if (u) { u.lastSeen = Date.now(); }
      const type = String(b.type || '').slice(0, 24);
      if (!['hunt_start', 'hunt_end', 'signup', 'signin', 'guest_start', 'mode'].includes(type)) return json(res, 400, { error: 'Unknown event' });
      trackEvent(type, u ? u.name : null, b.data, !!b.guest, String(b.session || '').slice(0, 16));
      return json(res, 200, { ok: true });
    }
    if (url.pathname === '/api/leaderboard') {
      const key = ['bestArena', 'arenaWins', 'harvests', 'campaignStars', 'chalLong', 'chalKills', 'chalTags', 'bestWave'].includes(url.searchParams.get('by')) ? url.searchParams.get('by') : 'bestArena';
      const thisWeek = url.searchParams.get('season') === '1';
      let rows;
      if (thisWeek) {
        const sk = ['bestArena', 'harvests', 'arenaWins', 'bestWave'].includes(key) ? key : 'bestArena';
        rows = Object.values(DB.users).map(u => { const sn = ensureSeason(u); return { name: u.name, [key]: sn[sk] | 0 }; })
          .filter(r => r[key] > 0).sort((a, b) => b[key] - a[key]).slice(0, 25);
      } else {
        rows = Object.values(DB.users).map(publicStats).map(r => ({ ...r, [key]: r[key] | 0 })).sort((a, b) => b[key] - a[key]).slice(0, 25);
      }
      return json(res, 200, { by: key, season: thisWeek, seasonKey: seasonKey(), endsAt: seasonEndsAt(), rows });
    }
    // Past weeks, so winners stay on the record even after the reset.
    if (url.pathname === '/api/seasons') {
      const past = Object.values(DB.seasons).sort((a, b) => b.key.localeCompare(a.key)).slice(0, 12)
        .map(s => ({ key: s.key, closed: s.closed, top: s.table.slice(0, 3) }));
      return json(res, 200, { current: seasonKey(), endsAt: seasonEndsAt(), past });
    }
    if (url.pathname.startsWith('/api/admin/')) {
      if (!adminOk(req.headers['x-admin-key'])) return json(res, 403, { error: 'Forbidden' });
      if (url.pathname === '/api/admin/users') return json(res, 200, Object.values(DB.users).map(u => ({ ...publicStats(u), created: u.created })));
      if (url.pathname === '/api/admin/rooms') return json(res, 200, [...rooms.values()].map(r => ({ name: r.name, mode: r.party ? 'party' : isDefense(r) ? 'squad' : 'arena', phase: r.phase || '', live: realCount(r), players: [...r.players.values()].map(p => p.name + (p.bot ? ' (bot)' : '')), seconds: Math.round(r.timeLeft) })));
      if (url.pathname === '/api/admin/stats') return json(res, 200, analytics());
      // One-click backup: everything the server holds, as a file you can save.
      if (url.pathname === '/api/admin/backup') {
        res.writeHead(200, { 'Content-Type': 'application/json',
          'Content-Disposition': 'attachment; filename="ridgeline-backup-' + today() + '.json"' });
        return res.end(JSON.stringify(DB));
      }
      // Grant or revoke ad-free manually — for testers, friends, refunds, and
      // for honouring a purchase taken outside the app.
      // Someone who loses BOTH their password and their recovery code is
      // otherwise locked out for good. This issues a fresh recovery code so you
      // can read it back to them; it never reveals or sets a password.
      if (url.pathname === '/api/admin/reset' && req.method === 'POST') {
        const b = await readBody(req);
        const u = DB.users[String(b.name || '').trim().toLowerCase()];
        if (!u) return json(res, 404, { error: 'No such account' });
        const code = makeRecoveryCode(), h = hashPassword(code);
        u.recSalt = h.salt; u.recHash = h.hash;
        for (const [tok, t] of Object.entries(DB.tokens)) if (t.name === u.name) delete DB.tokens[tok];
        persist();
        console.log(`[admin] issued a new recovery code for ${u.name}`);
        return json(res, 200, { name: u.name, recoveryCode: code,
          note: 'Give this to the player. They use it on the sign-in screen to set a new password.' });
      }
      if (url.pathname === '/api/admin/premium' && req.method === 'POST') {
        const b = await readBody(req);
        const u = DB.users[String(b.name || '').trim().toLowerCase()];
        if (!u) return json(res, 404, { error: 'No such account' });
        u.premium = b.premium !== false;
        u.premiumSince = u.premium ? Date.now() : 0;
        persist();
        console.log(`[premium] ${u.name} -> ${u.premium}`);
        return json(res, 200, { name: u.name, premium: u.premium });
      }
    }
    if (url.pathname === '/admin' || url.pathname === '/admin/' || url.pathname === '/api/admin') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(ADMIN_PAGE);
    }
    json(res, 404, { error: 'Not found' });
  } catch (e) { json(res, 400, { error: e.message }); }
});

// ---------------------------------------------------------------- arena: species
// These numbers MUST match the client's SP table exactly. The player aims at the
// animal they can see, so if the server's idea of its size differs, shots that
// look perfect are judged as misses. Bear and lion had drifted apart.
const SP = {
  deer:  { k: 1.15, rx: .7, ry: .28, bodyY: .82, hp: 1,   pts: 100, flee: 7.5, weight: 34, antlers: true },
  boar:  { k: 1.05, rx: .7, ry: .33, bodyY: .6,  hp: 1.5, pts: 150, flee: 8.5, weight: 20, antlers: false },
  elk:   { k: 1.45, rx: .72, ry: .3, bodyY: .86, hp: 1.8, pts: 250, flee: 7,   weight: 16, antlers: true },
  moose: { k: 1.85, rx: .72, ry: .32, bodyY: .9, hp: 2.5, pts: 400, flee: 6,   weight: 7,  antlers: true },
  sheep: { k: 1.1,  rx: .62, ry: .29, bodyY: .75, hp: 1.2, pts: 320, flee: 8,  weight: 8,  antlers: true },
  // predators — only ever spawned by Ridge Defense
  bear:  { k: 1.35, rx: .85, ry: .42, bodyY: .85, hp: 6,   pts: 210, flee: 0,   weight: 0,  antlers: false, pred: true, charge: 7.2, bite: 13, reach: 2.6 },
  lion:  { k: 1.15, rx: .75, ry: .28, bodyY: .72, hp: 3.6, pts: 170, flee: 0,   weight: 0,  antlers: false, pred: true, charge: 9.6, bite: 8,  reach: 2.2 },
};
const SPK = Object.keys(SP).filter(k => !SP[k].pred);   // spawnAnimal never picks a predator
const TAU = Math.PI * 2;
const wrap = a => { while (a > Math.PI) a -= TAU; while (a < -Math.PI) a += TAU; return a; };
const rnd = (a, b) => a + Math.random() * (b - a);
function pickSpecies() { let r = Math.random() * SPK.reduce((s, k) => s + SP[k].weight, 0); for (const k of SPK) { r -= SP[k].weight; if (r <= 0) return k; } return 'deer'; }

let animalId = 1;
function spawnAnimal(room) {
  const sp = pickSpecies(), s = SP[sp];
  const ps = [...room.players.values()];
  // Spawn around an actual player. In the arena keep it tight — a valley with
  // game in it beats a big empty map you have to cross to find anything.
  const live = ps.filter(p => !p.out);
  const around = live.length ? live[Math.floor(Math.random() * live.length)] : { x: 0, z: 0 };
  const a = rnd(0, TAU), d = room.mode === 'defense' ? rnd(45, 140) : rnd(18, 72);
  let x = around.x + Math.sin(a) * d, z = around.z + Math.cos(a) * d;
  const dd = Math.hypot(x, z); if (dd > MAP_R - 10) { x *= (MAP_R - 10) / dd; z *= (MAP_R - 10) / dd; }
  return { id: animalId++, sp, x, z, heading: rnd(0, TAU), speed: 0, state: 'graze', t: rnd(2, 6), hp: s.hp, maxhp: s.hp,
           male: sp === 'deer' ? Math.random() < .5 : true, trophy: s.antlers && Math.random() < .12, alert: 0, deadT: 0 };
}
function nearestPlayerDist(room, a) { let d = 1e9; for (const p of room.players.values()) d = Math.min(d, Math.hypot(p.x - a.x, p.z - a.z)); return d; }
function updateAnimal(room, a, dt) {
  const s = SP[a.sp];
  if (a.state === 'dead') { a.deadT += dt; return; }
  a.t -= dt;
  const d = nearestPlayerDist(room, a);
  const jumpy = room.mode === 'defense' ? 18 : 9;
  if (d < jumpy && a.state !== 'flee') { a.state = 'flee'; a.t = rnd(4, 7); }
  if (a.state === 'graze') { a.speed = 0; if (a.t <= 0) { a.state = 'walk'; a.heading = rnd(0, TAU); a.t = rnd(3, 8); } }
  else if (a.state === 'walk') { a.speed = .9 * s.k; a.heading += Math.sin(room.time * .5 + a.id) * dt * .4; if (a.t <= 0) { a.state = 'graze'; a.t = rnd(3, 7); } }
  else if (a.state === 'flee') {
    a.speed = s.flee * (room.mode === 'defense' ? 1 : .72);
    let nearest = null, nd = 1e9;
    for (const p of room.players.values()) { const pd = Math.hypot(p.x - a.x, p.z - a.z); if (pd < nd) { nd = pd; nearest = p; } }
    if (nearest && nd < 60) a.heading = Math.atan2(a.x - nearest.x, a.z - nearest.z) + Math.sin(room.time * 2 + a.id) * .3;
    if (a.t <= 0) { a.state = 'walk'; a.t = rnd(3, 6); }
  }
  a.x += Math.sin(a.heading) * a.speed * dt; a.z += Math.cos(a.heading) * a.speed * dt;
  const dd = Math.hypot(a.x, a.z); if (dd > MAP_R - 12) a.heading = Math.atan2(-a.x, -a.z) + rnd(-.4, .4);
}
function spook(room, x, z, radius) { const r = room.mode === 'defense' ? radius : radius * .55;
  for (const a of room.animals) { if (a.state === 'dead' || a.pred) continue; if (Math.hypot(a.x - x, a.z - z) < r) { a.state = 'flee'; a.t = rnd(room.mode === 'defense' ? 4 : 2, room.mode === 'defense' ? 7 : 4); } } }

// ===== SHARED: anatomy + ballistics. The SAME text sits in index.html and server/server.js — change both together. =====
// Every animal is a set of real parts measured from its 3D model, in metres: z runs nose-ward from the
// middle of the back, y is height above the ground, x is to the side. A shot is a line through that body;
// what matters is which organs the line passes through, from whatever side it came in.
const ANAT = {
  //      hips            belly           chest           neck base       head            nose            chest y0,y1  halfW  shoulder z, body length
  deer:  { t: [[.76, -.55, .19], [.77, -.12, .18], [.79, .28, .215]], n: [.90, .44, .13], h: [1.31, .82, .085], m: [1.20, 1.05, .045], c: [.56, 1.00], w: .17, s: .36, L: .93, fl: .35, hl: -.53, lr: .05 },
  elk:   { t: [[1.10, -.80, .33], [1.14, -.15, .28], [1.16, .45, .32]], n: [1.33, .68, .20], h: [1.86, 1.13, .13], m: [1.70, 1.52, .07], c: [.83, 1.48], w: .26, s: .55, L: 1.42, fl: .55, hl: -.82, lr: .075 },
  moose: { t: [[1.34, -.92, .37], [1.44, -.18, .33], [1.47, .50, .42]], n: [1.62, .80, .26], h: [1.90, 1.34, .15], m: [1.62, 1.96, .10], c: [1.05, 1.88], w: .30, s: .61, L: 1.66, fl: .60, hl: -.95, lr: .085 },
  boar:  { t: [[.55, -.48, .21], [.62, -.08, .26], [.62, .26, .29]], n: [.61, .46, .21], h: [.57, .70, .13], m: [.44, 1.02, .055], c: [.32, .90], w: .19, s: .35, L: .88, fl: .34, hl: -.44, lr: .05 },
  sheep: { t: [[.70, -.50, .23], [.76, -.10, .21], [.75, .24, .26]], n: [.87, .40, .15], h: [1.13, .64, .10], m: [1.02, .87, .05], c: [.49, 1.01], w: .19, s: .33, L: .84, fl: .34, hl: -.48, lr: .05 },
  bear:  { t: [[.74, -.58, .31], [.75, -.08, .32], [.78, .34, .35]], n: [.85, .54, .25], h: [.98, .90, .17], m: [.88, 1.25, .08], c: [.44, 1.12], w: .32, s: .45, L: 1.08, fl: .45, hl: -.58, lr: .09 },
  lion:  { t: [[.60, -.50, .20], [.64, -.08, .16], [.60, .32, .21]], n: [.70, .46, .13], h: [.79, .78, .11], m: [.75, .99, .06], c: [.36, .80], w: .16, s: .38, L: .92, fl: .37, hl: -.52, lr: .06 },
};
const BAL = { v0: 820, k: .00095, g: 9.81, zero: 100 };
const rifleTime = d => (Math.exp(BAL.k * d) - 1) / (BAL.k * BAL.v0);
const rifleDrop = d => { const t = rifleTime(d); return .5 * BAL.g * t * t; };
const RIFLE_ZERO = rifleDrop(BAL.zero) / BAL.zero;            // the scope is set so the bullet and the crosshair meet at 100 m
// How far the line o + t*d passes from the segment a-b (2D arrays are [x,y,z]); returns [distance, t]
function lineSeg(ox, oy, oz, dx, dy, dz, ay, az, by, bz) {
  const uy = by - ay, uz = bz - az, wx = ox, wy = oy - ay, wz = oz - az;
  const a = dx * dx + dy * dy + dz * dz, b = dy * uy + dz * uz, c = uy * uy + uz * uz, d = dx * wx + dy * wy + dz * wz, e = uy * wy + uz * wz, D = a * c - b * b;
  let s = D > 1e-9 ? (a * e - b * d) / D : 0; s = s < 0 ? 0 : s > 1 ? 1 : s;
  const t = (s * b - d) / a, px = wx + dx * t, py = wy + dy * t - uy * s, pz = wz + dz * t - uz * s;
  return [Math.sqrt(px * px + py * py + pz * pz), t];
}
// o: where the shot is now, d: unit direction, both relative to the animal's feet in world axes.
// h: which way it faces. down 0..1: head lowered to feed. lie 0..1: bedded. pad: forgiveness in metres.
// Returns { zone:'vital'|'head'|'body'|'leg', org, t, y, z } or null.
function hitAnatomy(sp, h, o, d, down, lie, pad, pen) {
  const A = ANAT[sp]; if (!A) return null; pad = pad || 0; pen = pen || 9;
  const sh = Math.sin(h), ch = Math.cos(h), sc = 1 / 1;
  const oz = o[0] * sh + o[2] * ch, ox = o[0] * ch - o[2] * sh, dz = d[0] * sh + d[2] * ch, dx = d[0] * ch - d[2] * sh;
  const c0 = A.c[0], cH = A.c[1] - A.c[0], oy = o[1] * sc + (lie || 0) * (c0 - .06), dy = d[1];
  let t = 1e9, zone = null, org = null;
  const take = (r, seg, z, g) => { if (seg[0] < r) { const e = seg[1] - Math.sqrt(r * r - seg[0] * seg[0]); if (e < t) { t = e; zone = z; org = g; } } };
  // torso: rounder up and down than it is side to side, so squeeze the sideways axis to make it round
  const q = A.t[2][2] / A.w;
  for (let i = 0; i < 2; i++) { const a = A.t[i], b = A.t[i + 1]; take(Math.max(a[2], b[2]) * .96 + pad, lineSeg(ox * q, oy, oz, dx * q, dy, dz, a[0], a[1], b[0], b[1]), 'body', i ? 'body' : 'rump'); }
  // neck and head swing down together when it feeds
  const dn = (down || 0) * 1.25, cs = Math.cos(dn), sn = Math.sin(dn), ny = A.n[0], nz = A.n[1];
  const sw = p => { const y = p[0] - ny, z = p[1] - nz; return [ny + y * cs - z * sn, nz + z * cs + y * sn]; };
  const hd = sw(A.h), mz = sw(A.m), ne = sw([ny + (A.h[0] - ny) * .8, nz + (A.h[1] - nz) * .8]);
  take(A.n[2] * .8 + pad, lineSeg(ox, oy, oz, dx, dy, dz, ny, nz, ne[0], ne[1]), 'body', 'neck');
  take((A.h[2] + A.m[2]) / 2 + pad * .8, lineSeg(ox, oy, oz, dx, dy, dz, hd[0], hd[1], mz[0], mz[1]), 'head', 'head');
  take(A.h[2] + pad * .8, lineSeg(ox, oy, oz, dx, dy, dz, hd[0], hd[1], hd[0], hd[1] + .001), 'head', 'head');
  if (!(lie > .5)) for (const s of [-1, 1]) for (const lz of [A.fl, A.hl]) take(A.lr + pad * .5, lineSeg(ox - s * A.w * .5, oy, oz, dx, dy, dz, c0 + .06, lz, .02, lz), 'leg', 'leg');
  if (!zone) return null;
  const R = (g, z) => ({ zone: z, org: g, t, y: oy + dy * t, z: oz + dz * t });
  if (zone === 'leg') return R('leg', 'leg');
  if (zone === 'head') return R('brain', 'head');
  if (org === 'neck' && lineSeg(ox, oy, oz, dx, dy, dz, ny, nz, ne[0], ne[1])[0] < A.n[2] * .3 + pad * .4) return R('neck', 'head');
  // inside the body: does the line go on to pass through something that matters?
  const through = (y, z, rx, ry, rz) => { const p = pad * .6; rx += p; ry += p; rz += p;
    const a = (dx / rx) ** 2 + (dy / ry) ** 2 + (dz / rz) ** 2, b = ox * dx / rx / rx + (oy - y) * dy / ry / ry + (oz - z) * dz / rz / rz, c = (ox / rx) ** 2 + ((oy - y) / ry) ** 2 + ((oz - z) / rz) ** 2 - 1, D = b * b - a * c;
    return D > 0 && (-b - Math.sqrt(D)) / a < t + pen; };
  const zs = A.s, L = A.L;
  if (through(c0 + cH * .30, zs - L * .05, A.w * .42, cH * .17, L * .085)) return R('heart', 'vital');
  if (through(c0 + cH * .52, zs - L * .15, A.w * .82, cH * .32, L * .19)) return R('lung', 'vital');
  if (lineSeg(ox, oy, oz, dx, dy, dz, A.c[1] - cH * .15, A.hl + .1, A.c[1] - cH * .13, zs + .08)[0] < cH * .06 + pad * .3) return R('spine', 'vital');
  if (through(c0 + cH * .48, zs - L * .40, A.w * .8, cH * .30, L * .075)) return R('liver', 'body');
  if (org === 'neck') return R('neck', 'body');
  const z = oz + dz * t;
  return R(z > zs - .02 ? 'shoulder' : z < A.hl + L * .22 ? 'rump' : 'gut', 'body');
}
// ===== END SHARED =====

// The hit test. Everything a client can influence is checked here.
function resolveShotGeneric(room, p, m) { return resolveShot(room, p, m, { paced: true }); }
// How much a shot takes out of a bear or a cat. The head is the best shot
// there is; inside 50 m anything that connects counts; beyond it, only a shot
// to the head or the vitals will slow one down — a body shot at range just
// makes it angry.
function predDamage(zone, dist, m, mul) {
  const base = zone === 'head' ? 3.4 : zone === 'vital' ? 2.6 : zone === 'body' ? (m && m.magnum ? 1.6 : 1.2) : .6;
  if (dist > 50 && (zone === 'body' || zone === 'leg')) return 0;
  return base * (mul || 1);
}
// Shots are paced in real time, not game time: the game clock can run a touch
// slow under load, and two shots sent half a second apart can arrive closer
// together than that. Allow for both, so a player firing at the proper rhythm
// is never told "too fast".
function tooFast(p, seconds) {
  const t = Date.now();
  if (t - (p.lastShotAt || 0) < seconds * 1000 * .8) return true;
  p.lastShotAt = t; return false;
}
function resolveShot(room, p, m, opts) {
  const weapon = m.weapon === 'bow' ? 'bow' : 'rifle';
  if (!(opts && opts.paced) && tooFast(p, weapon === 'bow' ? 1.0 : 0.8)) return { ok: false, why: 'too fast' };
  // Where the client says it fired from must agree with where the server has seen it.
  const cx = +m.x, cz = +m.z;
  if (!Number.isFinite(cx) || !Number.isFinite(cz)) return { ok: false, why: 'bad position' };
  if (Math.hypot(cx - p.x, cz - p.z) > 8) {
    p.x = cx; p.z = cz; p.drift = 0;          // trust it once, so one hiccup does not cost a whole match
    return { ok: false, why: 'catching up — try that again' };
  }
  const yaw = +m.yaw, pitch = Math.max(-.7, Math.min(.7, +m.pitch || 0));
  // Where the eye was when the shot left: crouched is about a metre, standing 1.6.
  // Taken from the client but held to what a body can do, so it cannot be abused.
  const eye = Number.isFinite(+m.eye) ? Math.max(.8, Math.min(1.75, +m.eye)) : 1.6;
  if (!Number.isFinite(yaw)) return { ok: false, why: 'bad aim' };
  spook(room, p.x, p.z, weapon === 'bow' ? 14 : 150);
  let best = null, near = null;
  // Where each animal was a moment ago, as well as where it is now. The player
  // aims at what their screen shows, and their screen is a few frames behind
  // the server. Testing only the newest position is how a crosshair sitting
  // squarely on a running bear came back as a miss.
  const wall = Date.now();
  // How far back to look: the few frames the picture on their screen is behind,
  // plus however long their own line takes to carry the shot here. A player on
  // a slow connection gets the same shot a player next to the server gets.
  const lag = Math.min(950, 260 + (p.ws && p.ws.rtt ? p.ws.rtt : 60));
  const ZONE_RANK = { head: 4, vital: 3, body: 2, leg: 1 };
  for (const a of room.animals) {
    if (a.state === 'dead') continue;
    const s = SP[a.sp];
    const spots = [{ x: a.x, z: a.z }];
    if (a.hist) for (const h of a.hist) if (wall - h.t <= lag) spots.push(h);
    let mine = null;
    for (const sp of spots) {
      const dx = sp.x - p.x, dz = sp.z - p.z, dist = Math.hypot(dx, dz);
      if (dist < .25 || dist > 230) continue;
      if (dist > 9 && Math.abs(wrap(Math.atan2(dx, dz) - yaw)) > .5) continue;
      // The shot as a line through the animal's real anatomy, the same table the
      // game itself uses. What it passes through is what it hit. A little
      // forgiveness makes up for the picture on the other end being a few frames
      // old: about a hand's width up close, a touch more at range.
      const bow = weapon === 'bow', v = bow ? (m.bowSpeed ? Math.min(80, Math.max(40, +m.bowSpeed) || 58) : 58) : 0;
      const drop = bow ? 4.905 * (dist / v) ** 2 + .06 : rifleDrop(dist) - dist * RIFLE_ZERO;
      const cp = Math.cos(pitch), dir = [Math.sin(yaw) * cp, Math.sin(pitch), Math.cos(yaw) * cp];
      const o = [-dx, eye - drop, -dz], face = sp.h === undefined ? a.heading : sp.h;
      const pad = (dist <= 50 ? .10 : .07) + dist * .0009 + (a.pred ? .05 : 0);
      let got = hitAnatomy(a.sp, face, o, dir, 0, 0, pad);
      // Feeding animals drop their heads on the player's screen; count a shot to either place.
      if (a.state === 'graze') { const low = hitAnatomy(a.sp, face, o, dir, 1, 0, pad); if (low && (!got || (low.zone === 'head' && got.zone !== 'vital'))) got = low; }
      const zone = got && got.t > -1 ? got.zone : null;
      if (zone) { const c = { a, zone, dist, org: got.org, y: +got.y.toFixed(2), z: +got.z.toFixed(2) };
        if (!mine || ZONE_RANK[zone] > ZONE_RANK[mine.zone]) mine = c; }
      // remember the nearest thing we did NOT hit, and by how much, so a miss
      // can tell the player what went wrong instead of just saying "miss"
      const A = ANAT[a.sp], fx = A.s - A.L * .12, tx = dx + Math.sin(face) * fx, tz = dz + Math.cos(face) * fx, along = tx * Math.sin(yaw) + tz * Math.cos(yaw), lat = tx * Math.cos(yaw) - tz * Math.sin(yaw);
      const up = eye - drop + along * Math.tan(pitch) - (A.c[0] + A.c[1]) / 2, off = along > 0 ? Math.hypot(lat, up) : 99;
      if (!near || off < near.off) near = { off, side: lat < 0 ? 'right' : 'left', lateral: Math.abs(lat), high: up > 0, vert: Math.abs(up), dist, sp: a.sp };
    }
    if (mine && (!best || mine.dist < best.dist)) best = mine;
  }
  if (!best) return { ok: true, hit: null, near: near && near.off < 6 ? {
    by: +near.off.toFixed(1), dist: Math.round(near.dist), sp: near.sp,
    where: near.vert > near.lateral ? (near.high ? 'high' : 'low') : near.side } : null };
  if (best.a.pred && room.mode !== 'defense') {      // a roaming arena bear is worth real points
    const a = best.a, dmg = predDamage(best.zone, best.dist, m, 1);
    if (!dmg) return { ok: true, hit: { id: a.id, zone: best.zone, org: best.org, y: best.y, z: best.z, dist: best.dist, killed: false, nodmg: true,
      note: 'Past 50 m only a head or vital shot stops a ' + a.sp } };
    a.hp -= dmg;
    if (a.hp > 0) return { ok: true, hit: { id: a.id, zone: best.zone, org: best.org, y: best.y, z: best.z, dist: best.dist, killed: false, hpFrac: a.hp / a.hpMax, took: +(dmg / a.hpMax).toFixed(2) } };
    a.state = 'dead'; a.deadT = 0; a.speed = 0; a.lead = false; a.leadT = 0; a.by = p.id;
    const pts = Math.round(SP.bear.pts * 3 * (1 + best.dist / 100));
    p.score += pts; p.kills++;
    setTimeout(() => { if (rooms.has(room.name) && room.running) { room.animals = room.animals.filter(x => x.id !== a.id); const b = spawnPredator(room, Math.random() < .45 ? 'lion' : 'bear', 1); b.roamer = true; b.cool = 2; room.animals.push(b); } }, 5000);
    return { ok: true, hit: { id: a.id, zone: best.zone, org: best.org, y: best.y, z: best.z, dist: best.dist, killed: true, pts, species: a.sp === 'lion' ? 'lion' : 'bear' } };
  }
  if (room.mode === 'defense') return { ok: true, hit: { a: best.a, zone: best.zone, org: best.org, y: best.y, z: best.z, dist: best.dist } };   // caller applies damage
  const { a, zone, dist } = best, s = SP[a.sp];
  const magnum = !!m.magnum;
  const dmg = zone === 'vital' ? 10 : zone === 'head' ? (weapon === 'rifle' ? 10 : 3) : zone === 'body' ? (weapon === 'rifle' ? (magnum ? 2.2 : 1.2) : .9) : .5;
  a.hp -= dmg;
  if (a.hp > 0) { a.state = 'flee'; a.t = rnd(6, 9); a.wounded = true; return { ok: true, hit: { id: a.id, zone, org: best.org, y: best.y, z: best.z, dist, killed: false } }; }
  a.state = 'dead'; a.deadT = 0; a.speed = 0; a.by = p.id;
  const bonus = zone === 'vital' ? 2 : zone === 'head' ? 1.4 : 1;
  const pts = Math.round(s.pts * (1 + dist / 100) * bonus * (weapon === 'bow' ? 1.6 : 1) * (a.trophy ? 2 : 1));
  p.score += pts; p.kills++;
  if (a.trophy) p.trophies++;
  p.longest = Math.max(p.longest, dist);
  // The carcass stays out there long enough to walk to and tag; a fresh animal
  // comes in straight away so the ridge never empties.
  room.animals.push(spawnAnimal(room));
  setTimeout(() => { if (rooms.has(room.name)) room.animals = room.animals.filter(x => x.id !== a.id); }, CARCASS_MS);
  return { ok: true, hit: { id: a.id, zone, org: best.org, y: best.y, z: best.z, dist, killed: true, pts, species: a.sp, trophy: a.trophy } };
}

// ---------------------------------------------------------------- Ridge Defense
// Co-op. Two to six hunters hold a valley against waves of bears and lions
// that come straight for them. Kills and tags earn points; between waves the
// points buy gear. Everyone down at once and the run is over. Runs on the
// server so every player fights the same animals at the same moment.
const DEF_WARMUP = 12, DEF_BREAK = 20, DEF_MAX = 6, BOT_REVIVES = 2;
// Twenty seconds between waves is enough to read the shop and buy something.
// When every real player has pressed Ready the next wave comes in 3 seconds,
// so nobody sits waiting on the clock.
const SHOP = {
  // Priced so a clean first wave (two bears, about 420 points) buys one real
  // upgrade. Ammo is no longer for sale: every wave starts with a full
  // magazine and a full quiver.
  damage: { name: 'Heavier loads',     cost: w => 300 + 90 * w,   max: 5,  desc: '+25% damage per level' },
  rate:   { name: 'Faster action',     cost: w => 260 + 80 * w,   max: 4,  desc: 'Shoot sooner after each shot' },
  health: { name: 'Thicker hide',      cost: w => 320 + 100 * w,  max: 5,  desc: '+40 max health, healed now' },
  revive: { name: 'Second wind',       cost: w => 200 + 60 * w,   max: 2,  desc: 'Get up once on your own' },
  flare:  { name: 'Spare flare',       cost: w => 180 + 40 * w,   max: 3,  desc: 'One more flare for when you are down' },
};
function isDefense(room) { return room.mode === 'defense'; }
function defPlayerInit(p) {
  p.hp = 100; p.maxHp = 100; p.down = false; p.downT = 0; p.reviveT = 0;
  p.pts = 0; p.up = { damage: 0, rate: 0, health: 0, revive: 0, flare: 0 };
  p.flares = 1;   // one flare a run: fire it when you are down to get yourself back up
}
function teamCentre(room) {
  let x = 0, z = 0, n = 0;
  for (const p of room.players.values()) if (!p.bot) { x += p.x; z += p.z; n++; }
  return n ? { x: x / n, z: z / n } : { x: 0, z: 0 };
}
const COMPASS = ['north', 'north-east', 'east', 'south-east', 'south', 'south-west', 'west', 'north-west'];
const bearingName = a => COMPASS[Math.round(wrap(a) / (TAU / 8) + 8) % 8];
function spawnPredator(room, sp, wave, bearing, arc) {
  const s = SP[sp];
  const c = teamCentre(room);
  // A wave that arrives from every direction at once is not a fight you can
  // hold — it is an ambush with no answer, and the first you know of it is
  // teeth in your back. Most of a wave now comes from one quarter, so there is
  // a line to hold and being flanked means something.
  const a = bearing == null ? Math.random() * TAU : bearing + (Math.random() - .5) * (arc == null ? 1.2 : arc);
  const d = (room.mode === 'defense' ? 75 : 45) + Math.random() * 55;
  const hpMul = 1 + 0.16 * (wave - 1), spMul = Math.min(1.35, 1 + 0.035 * (wave - 1));
  let px = c.x + Math.sin(a) * d, pz = c.z + Math.cos(a) * d; const rr = Math.hypot(px, pz); if (rr > MAP_R - 10) { px *= (MAP_R - 10) / rr; pz *= (MAP_R - 10) / rr; }
  return { id: animalId++, sp, x: px, z: pz, heading: a + Math.PI,
    speed: 0, state: 'stalk', t: 0, hp: s.hp * hpMul, hpMax: s.hp * hpMul, spMul,
    pred: true, wave, cool: 1.5 + Math.random(), retreatT: 0, tagged: false, trophy: false, wounded: false };
}
function waveRoster(n, players) {
  // Solo: 2 bears on wave 1, rising to about 9 by wave 12. A full squad of six
  // faces roughly two and a half times that. Lions arrive at wave 4 and are the
  // fast flankers, never the bulk.
  const team = Math.max(1, players | 0);
  const scale = 1 + .38 * (team - 1);
  let bears = Math.max(1, Math.round((1.4 + n * .7) * scale));
  let lions = n < 4 ? 0 : Math.max(1, Math.round((n - 3) * .45 * scale));
  // However far the waves climb, no more than this many on the ground at once —
  // past a point it stops being a fight and becomes a wall.
  const capTotal = Math.round(11 * scale);
  if (bears + lions > capTotal) {
    const keepLions = Math.min(lions, Math.floor(capTotal * .4));
    lions = keepLions; bears = Math.max(1, capTotal - keepLions);
  }
  return { bears: Math.min(bears, 12), lions: Math.min(lions, 8) };
}
function defStartWave(room) {
  room.wave++; room.phase = 'wave'; room.running = true;
  for (const p of room.players.values()) p.botRevives = 0;
  // Bots fight, but badly on purpose — they are worth about a third of a person
  // when sizing a wave, or a lobby full of them makes solo play harder than
  // being genuinely alone.
  const r = waveRoster(room.wave, realCount(room) + [...room.players.values()].filter(p => p.bot).length * .3);
  room.animals = room.animals.filter(a => !a.pred);
  // The bulk comes up one side; a couple swing round to keep you honest.
  const bearing = Math.random() * TAU;
  room.waveBearing = bearing;
  const flankers = Math.min(2, Math.floor((r.bears + r.lions) / 4));
  let placed = 0;
  for (let i = 0; i < r.bears; i++) {
    const flank = placed++ < flankers ? bearing + Math.PI + (Math.random() - .5) * 1.4 : bearing;
    room.animals.push(spawnPredator(room, 'bear', room.wave, flank, 1.2));
  }
  for (let i = 0; i < r.lions; i++) {
    // lions are the fast ones that come round the side
    room.animals.push(spawnPredator(room, 'lion', room.wave, bearing + (Math.random() < .5 ? 1.4 : -1.4), 1.0));
  }
  while (room.animals.filter(a => !a.pred && a.state !== 'dead').length < 6) room.animals.push(spawnAnimal(room));
  broadcast(room, { t: 'wave', n: room.wave, bears: r.bears, lions: r.lions,
                    from: bearingName(bearing), bearing: +bearing.toFixed(2), flankers });
  console.log(`[defense] ${room.name} wave ${room.wave}: ${r.bears} bears, ${r.lions} lions from the ${bearingName(bearing)}`);
}
function defStartBreak(room) {
  room.phase = 'break'; room.breakLeft = DEF_BREAK;
  for (const p of room.players.values()) { p.hp = p.maxHp; p.down = false; p.ready = false; p.reviveT = 0; }
  gatherBots(room);
  broadcast(room, { t: 'break', seconds: DEF_BREAK, wave: room.wave, shop: shopFor(room) });
}
function shopFor(room) {
  const out = {};
  for (const [k, it] of Object.entries(SHOP)) out[k] = { name: it.name, cost: it.cost(room.wave), max: it.max, desc: it.desc };
  return out;
}
function defStartRun(room, secs) {
  secs = secs || DEF_WARMUP;
  balanceBots(room);
  room.phase = 'warm'; room.warmLeft = secs; room.wave = 0; room.running = false; room.time = 0;
  room.animals = [];
  for (let i = 0; i < 8; i++) room.animals.push(spawnAnimal(room));
  balanceBots(room);
  for (const p of room.players.values()) defPlayerInit(p);
  gatherBots(room);
  broadcast(room, { t: 'warmup', seconds: secs, players: room.players.size, defense: true,
    team: [...room.players.values()].map(q => ({ id: q.id, name: q.name, bot: !!q.bot, color: q.color })) });
}
function defEnd(room) {
  room.phase = 'over'; room.running = false;
  const board = [...room.players.values()]
    .map(p => ({ id: p.id, name: p.name, kills: p.kills, tags: p.tags, pts: p.ptsEarned | 0, bot: !!p.bot }))
    .sort((a, b) => b.pts - a.pts);
  for (const p of room.players.values()) {
    if (p.bot || !p.user) continue;
    const st = p.user.stats; st.bestWave = Math.max(st.bestWave | 0, room.wave); st.harvests += p.kills;
    seasonBump(p.user, 'harvests', p.kills + p.tags, false);
    seasonBump(p.user, 'bestWave', room.wave, true);
    p.user.lastSeen = Date.now();
  }
  persist();
  broadcast(room, { t: 'over', wave: room.wave, board });
  console.log(`[defense] ${room.name} over at wave ${room.wave}`);
  if (room.party) { partyBack(room); return; }   // a party goes back to its waiting room, not straight into another run
  setTimeout(() => { if (rooms.has(room.name) && realCount(room) > 0 && room.phase === 'over') defStartRun(room); }, 15000);
}
function stepPredator(room, a, dt) {
  const s = SP[a.sp];
  if (!Number.isFinite(a.x) || !Number.isFinite(a.z)) {   // never let one bad number strand a predator
    const c = teamCentre(room), ang = Math.random() * TAU, d = 90 + Math.random() * 40;
    a.x = c.x + Math.sin(ang) * d; a.z = c.z + Math.cos(ang) * d; a.heading = ang + Math.PI;
  }
  if (a.retreatT > 0) { a.retreatT -= dt; a.x += Math.sin(a.heading) * s.charge * .6 * dt; a.z += Math.cos(a.heading) * s.charge * .6 * dt; return; }
  let tgt = null, bd = 1e9;
  const dist = p => Math.hypot(p.x - a.x, p.z - a.z);
  if (a.roamer) {
    // Arena predators hunt people, not the lodge's stand-ins, and they spread
    // out: every hunter in the match has something coming for them, not just
    // whoever happens to be nearest the spawn ring.
    const humans = [...room.players.values()].filter(p => !p.bot && !p.gone && !p.down && !p.out && p.hp > 0);
    if (humans.length) {
      tgt = humans.find(p => p.id === a.tgtId) || null;
      a.retarget = (a.retarget || 0) - dt;
      if (!tgt || a.retarget <= 0) {
        const load = new Map();
        for (const o of room.animals) if (o !== a && o.pred && o.roamer && o.state !== 'dead' && o.tgtId) load.set(o.tgtId, (load.get(o.tgtId) || 0) + 1);
        humans.sort((p, q) => ((load.get(p.id) || 0) - (load.get(q.id) || 0)) || (dist(p) - dist(q)));
        tgt = humans[0]; a.tgtId = tgt.id; a.retarget = 6 + Math.random() * 4;
      }
      bd = dist(tgt);
      // Three animals arriving together is not a fight, it is an ambush with no
      // answer. Exactly one closes and bites; the others stalk at the edge of
      // things, circling, and take their turn when it backs off or goes down.
      const pack = room.animals.filter(o => o.pred && o.roamer && o.state !== 'dead' && o.tgtId === tgt.id);
      let lead = pack.find(o => o.lead);
      if (!lead || lead.state === 'dead' || lead.leadT <= 0) {
        if (lead) { lead.lead = false; lead.holdOff = 8 + Math.random() * 6; }
        const next = pack.filter(o => o !== lead && (o.holdOff || 0) <= 0)
                         .sort((o, q) => Math.hypot(o.x - tgt.x, o.z - tgt.z) - Math.hypot(q.x - tgt.x, q.z - tgt.z))[0]
                  || pack.sort((o, q) => Math.hypot(o.x - tgt.x, o.z - tgt.z) - Math.hypot(q.x - tgt.x, q.z - tgt.z))[0];
        if (next) { next.lead = true; next.leadT = 14 + Math.random() * 10; lead = next; }
      }
      if (a.holdOff > 0) a.holdOff -= dt;
      if (a.lead) a.leadT -= dt;
      if (!a.lead) {
        // stalking: hold at the edge of the fight and circle, so the player can
        // see it coming and choose which one to deal with
        const ring = 34 + (a.id % 4) * 9;
        const to = Math.atan2(tgt.x - a.x, tgt.z - a.z);
        a.heading += wrap(to - a.heading) * Math.min(1, dt * 1.8);
        const drift = bd > ring + 6 ? 1 : bd < ring - 6 ? -1 : 0;
        const v = s.charge * a.spMul * (drift ? .5 : .32);
        a.speed = Math.abs(v);
        a.x += Math.sin(a.heading) * v * drift * dt + Math.cos(a.heading) * v * .7 * dt;
        a.z += Math.cos(a.heading) * v * drift * dt - Math.sin(a.heading) * v * .7 * dt;
        const rr = Math.hypot(a.x, a.z); if (rr > MAP_R - 10) { a.x *= (MAP_R - 10) / rr; a.z *= (MAP_R - 10) / rr; }
        return;
      }
    }
  } else {
    // Hold-the-ridge is about the people holding it. Stand-ins wander, and a
    // wave that spends itself chasing them leaves the player watching a fight
    // they are not in. Real hunters come first; bots only when there is nobody.
    const live = [...room.players.values()].filter(p => !p.down && !p.out && p.hp > 0 && !p.gone);
    const people = live.filter(p => !p.bot);
    for (const p of (people.length ? people : live)) {
      const d = dist(p); if (d < bd) { bd = d; tgt = p; }
    }
  }
  if (!tgt) { a.heading += (Math.random() - .5) * dt; a.x += Math.sin(a.heading) * 1.5 * dt; a.z += Math.cos(a.heading) * 1.5 * dt; return; }
  const want = Math.atan2(tgt.x - a.x, tgt.z - a.z);
  a.heading += wrap(want - a.heading) * Math.min(1, dt * 3.2);
  if (bd > s.reach) {
    const v = s.charge * a.spMul * (bd < 30 ? 1 : .78);
    a.speed = v; a.x += Math.sin(a.heading) * v * dt; a.z += Math.cos(a.heading) * v * dt;
    return;
  }
  a.speed = 0; a.cool -= dt;
  if (a.cool > 0) return;
  a.cool = a.sp === 'lion' ? 1.35 : 1.7;
  if (a.roamer) {
    tgt.hp -= a.sp === 'lion' ? 15 : 22;      // five or six bites a life — pressure, not a meat grinder
    tgt.hurtT = 6;                              // no healing while something has its teeth in you
    send(tgt.ws, { t: 'hp', hp: Math.max(0, tgt.hp), max: tgt.maxHp, by: a.sp, lives: tgt.lives, ax: +a.x.toFixed(1), az: +a.z.toFixed(1) });
    broadcast(room, { t: 'feed', name: tgt.name, text: 'is being worked over by a ' + a.sp }, tgt.id);
    if (tgt.hp <= 0) arenaKillPlayer(room, tgt, a.sp);
    a.bites = (a.bites | 0) + 1;
    a.retreatT = 1.1; a.heading += Math.PI; a.cool = 2.4 + Math.random() * 1.2;
    if (a.bites >= 3) { a.bites = 0; a.leadT = 0; }   // after a few, it gives way to the next one
    return;
  }
  tgt.hp -= Math.round(s.bite * (1 + .05 * (a.wave - 1)));
  send(tgt.ws, { t: 'hp', hp: Math.max(0, tgt.hp), max: tgt.maxHp, by: a.sp, ax: +a.x.toFixed(1), az: +a.z.toFixed(1) });
  if (tgt.hp <= 0 && tgt.bot && tgt.reviving) tgt.hp = 1;   // it stays on its feet until you are up
  if (tgt.hp <= 0 && !tgt.down) {
    if (tgt.up && tgt.up.revive > 0) { tgt.up.revive--; tgt.hp = Math.round(tgt.maxHp * .5); send(tgt.ws, { t: 'secondwind', hp: tgt.hp }); }
    else { tgt.down = true; tgt.downT = 0; tgt.reviveT = 0; broadcast(room, { t: 'down', id: tgt.id, name: tgt.name }); }
  }
  if (Math.random() < (a.sp === 'lion' ? .8 : .5)) { a.retreatT = a.sp === 'lion' ? 2.2 : 1.6; a.heading += Math.PI; }
}
function defTick(room, dt) {
  if (room.phase === 'warm') {
    room.warmLeft -= dt;
    for (const a of room.animals) updateAnimal(room, a, dt);
    if (room.warmLeft <= 0) defStartWave(room);
    return;
  }
  if (room.phase === 'break') {
    room.breakLeft -= dt;
    // everybody real has pressed Ready: no point making them watch the clock
    const people = [...room.players.values()].filter(p => !p.bot && !p.gone);
    if (people.length && people.every(p => p.ready) && room.breakLeft > 3) {
      room.breakLeft = 3; broadcast(room, { t: 'readyall', seconds: 3 });
    }
    for (const a of room.animals) if (!a.pred) updateAnimal(room, a, dt);
    if (room.breakLeft <= 0) defStartWave(room);
    return;
  }
  if (room.phase !== 'wave') return;
  room.time += dt;
  for (const a of room.animals) { if (a.state === 'dead') continue; if (a.pred) stepPredator(room, a, dt); else updateAnimal(room, a, dt); }
  // revives: a standing teammate close by for three seconds
  for (const p of room.players.values()) {
    if (!p.down) continue;
    p.downT += dt;
    // Who is beside them: a real teammate always counts; a bot counts only
    // while it still has a rescue to give this person this wave (two). Past
    // that it is your flare or a real person — or standing still would win.
    let helper = 0, byPerson = false;
    const botOk = !p.bot && (p.botRevives | 0) < BOT_REVIVES;
    for (const q of room.players.values()) {
      if (q === p || q.down || Math.hypot(q.x - p.x, q.z - p.z) >= 4) continue;
      if (!q.bot) { helper = Math.max(helper, 1); byPerson = true; }
      else if (botOk) helper = Math.max(helper, 1.5);
    }
    // A bot lying down gets itself up after a while, as long as a real player
    // is still on their feet — a squad of bodies should not stay bodies, but a
    // wipe is still a wipe.
    const humanUp = [...room.players.values()].some(q => !q.bot && !q.down && !q.gone);
    if (p.bot && !helper && p.downT > 12 && humanUp) helper = 1;
    p.reviveT = helper ? p.reviveT + dt * helper : Math.max(0, p.reviveT - dt * 2);
    p.revBy = helper ? (byPerson ? 'person' : 'bot') : null;
    if (p.reviveT >= 3) {
      if (!p.bot && p.revBy === 'bot') p.botRevives = (p.botRevives | 0) + 1; p.down = false; p.hp = Math.round(p.maxHp * .6); p.reviveT = 0; broadcast(room, { t: 'revived', id: p.id, name: p.name, hp: p.hp }); }
  }
  // bots in defense fight too, crudely
  for (const p of room.players.values()) if (p.bot && !p.down) stepDefenseBot(room, p, dt);
  const alivePred = room.animals.some(a => a.pred && a.state !== 'dead');
  if (!alivePred) { defStartBreak(room); return; }
  const anyoneUp = [...room.players.values()].some(p => !p.down);
  if (anyoneUp) { room.lastChance = 0; return; }
  // Everyone is down. If somebody still has a flare, give them a moment to use
  // it rather than ending the run under them.
  const flareLeft = [...room.players.values()].some(p => p.down && !p.bot && (p.flares | 0) > 0);
  if (flareLeft) {
    if (!room.lastChance) { room.lastChance = 12; broadcast(room, { t: 'lastchance', seconds: 12 }); }
    room.lastChance -= dt;
    if (room.lastChance > 0) return;
  }
  room.lastChance = 0;
  defEnd(room);
}
// Down, and nobody coming? Fire the flare: it lights up the sky over you,
// sends whatever is chewing on you running, and gets you back on your feet.
function defFlare(room, p) {
  if (!p.down || (p.flares | 0) <= 0) return { ok: false, why: p.down ? 'No flares left' : 'You are not down' };
  p.flares--; p.down = false; p.downT = 0; p.reviveT = 0;
  p.hp = Math.round(p.maxHp * .45);
  for (const a of room.animals) {
    if (!a.pred || a.state === 'dead') continue;
    const d = Math.hypot(a.x - p.x, a.z - p.z);
    if (d < 32) { a.retreatT = 4 + Math.random() * 1.5; a.heading = Math.atan2(a.x - p.x, a.z - p.z); a.cool = Math.max(a.cool || 0, 3); }
  }
  broadcast(room, { t: 'flare', id: p.id, name: p.name, x: +p.x.toFixed(1), z: +p.z.toFixed(1) });
  console.log(`[defense] ${p.name} fired a flare`);
  return { ok: true, hp: p.hp, flares: p.flares };
}
// Where a bot should stand: in a loose ring round the nearest real player,
// each bot in its own slot, close enough to reach them in a couple of seconds.
function botSlot(room, b) {
  const people = [...room.players.values()].filter(q => !q.bot && !q.gone);
  if (!people.length) return null;
  let anchor = people[0], ad = 1e9;
  for (const q of people) { const d = Math.hypot(q.x - b.x, q.z - b.z); if (d < ad) { ad = d; anchor = q; } }
  const bots = [...room.players.values()].filter(q => q.bot);
  const i = Math.max(0, bots.indexOf(b)), n = Math.max(1, bots.length);
  const ang = (room.waveBearing || 0) + Math.PI + (i - (n - 1) / 2) * 1.1;   // behind the line the wave comes at, fanned out
  return { x: anchor.x + Math.sin(ang) * 11, z: anchor.z + Math.cos(ang) * 11, anchor };
}
// Pull every bot in beside the people — at the start of a run and between
// waves — so no bot starts a wave a hundred metres from anyone it could help.
function gatherBots(room) {
  for (const b of room.players.values()) {
    if (!b.bot) continue;
    const sl = botSlot(room, b); if (!sl) continue;
    b.x = sl.x + (Math.random() - .5) * 3; b.z = sl.z + (Math.random() - .5) * 3;
    b.down = false; b.reviving = null;
  }
}
function stepDefenseBot(room, b, dt) {
  // A teammate on the ground comes first: the nearest standing bot sprints
  // over and stays beside them until they are up. If a second person is down,
  // the next-nearest bot goes for them.
  const downed = [...room.players.values()].filter(q => q.down && !q.bot && !q.gone && (q.botRevives | 0) < BOT_REVIVES);
  if (downed.length) {
    const free = [...room.players.values()].filter(q => q.bot && !q.down);
    const taken = new Set();
    for (const v of downed) {
      const helper = free.filter(q => !taken.has(q))
        .sort((x, y) => Math.hypot(x.x - v.x, x.z - v.z) - Math.hypot(y.x - v.x, y.z - v.z))[0];
      if (!helper) break;
      taken.add(helper);
      if (helper === b) {
        const d = Math.hypot(v.x - b.x, v.z - b.z);
        b.yaw = Math.atan2(v.x - b.x, v.z - b.z);
        if (d > 1.8) { const sp = Math.min(8.5, d / dt); b.x += Math.sin(b.yaw) * sp * dt; b.z += Math.cos(b.yaw) * sp * dt; }
        b.firing = 0; b.reviving = v.id;
        return;
      }
    }
  }
  b.reviving = null;
  // otherwise keep station near the people
  const sl = botSlot(room, b);
  if (sl) {
    const d = Math.hypot(sl.x - b.x, sl.z - b.z);
    if (d > 3) { const h = Math.atan2(sl.x - b.x, sl.z - b.z), sp = d > 25 ? 7 : 4.2;
      b.x += Math.sin(h) * Math.min(sp, d) * dt; b.z += Math.cos(h) * Math.min(sp, d) * dt; }
  }
  let best = null, bd = 1e9;
  for (const a of room.animals) { if (!a.pred || a.state === 'dead') continue; const d = Math.hypot(a.x - b.x, a.z - b.z); if (d < bd) { bd = d; best = a; } }
  b.firing = 0;
  if (!best) return;
  const want = Math.atan2(best.x - b.x, best.z - b.z);
  b.yaw += wrap(want - b.yaw) * Math.min(1, dt * 2.5);
  b.cool -= dt; if (b.cool > 0) return;
  b.cool = 1.6 + Math.random();
  b.firing = 1;
  if (bd < 120 && Math.random() < b.skill * .5) {           // bots chip away; the people finish the job
    best.hp -= .5;
    if (best.hp <= 0) { best.state = 'dead'; best.deadT = 0; predKilled(room, b, best, 'body', bd); }
  }
}
function predKilled(room, p, a, zone, dist) {
  const s = SP[a.sp];
  const pts = Math.round(s.pts * (1 + .16 * (a.wave - 1)) * (zone === 'vital' || zone === 'head' ? 1.3 : 1));
  p.pts = (p.pts | 0) + pts; p.ptsEarned = (p.ptsEarned | 0) + pts; p.kills++;
  broadcast(room, { t: 'kill', id: p.id, name: p.name, species: a.sp, points: pts, animal: a.id, pred: true });
}
function defShot(room, p, m) {
  if (p.down) return { ok: false, why: 'You are down' };
  const rateMul = 1 - .15 * (p.up.rate | 0);
  const weapon = m.weapon === 'bow' ? 'bow' : 'rifle';
  if (tooFast(p, (weapon === 'bow' ? .75 : 0.5) * rateMul)) return { ok: false, why: 'too fast' };
  const base = resolveShotGeneric(room, p, m);          // same aim maths as the arena
  if (!base.ok || !base.hit) return base;
  const a = base.hit.a;
  if (!a.pred) {                                        // ordinary game still earns a little
    a.state = 'dead'; a.deadT = 0; a.speed = 0; a.by = p.id;
    const pts = Math.round(SP[a.sp].pts * .25); p.pts = (p.pts | 0) + pts; p.ptsEarned = (p.ptsEarned | 0) + pts; p.kills++;
    setTimeout(() => { if (rooms.has(room.name)) { room.animals = room.animals.filter(x => x.id !== a.id); room.animals.push(spawnAnimal(room)); } }, 5000);
    return { ok: true, hit: { id: a.id, zone: base.hit.zone, org: base.hit.org, y: base.hit.y, z: base.hit.z, dist: base.hit.dist, killed: true, pts, species: a.sp } };
  }
  const zone = base.hit.zone;
  const dmgMul = 1 + .25 * (p.up.damage | 0);
  const dmg = predDamage(zone, base.hit.dist, m, dmgMul * (weapon === 'bow' ? .8 : 1));
  if (!dmg) return { ok: true, hit: { id: a.id, zone, org: base.hit.org, y: base.hit.y, z: base.hit.z, dist: base.hit.dist, killed: false, nodmg: true,
    note: 'Past 50 m only a head or vital shot stops a ' + a.sp } };
  a.hp -= dmg;
  const took = +(dmg / a.hpMax).toFixed(2);
  if (a.hp > 0) return { ok: true, hit: { id: a.id, zone, org: base.hit.org, y: base.hit.y, z: base.hit.z, dist: base.hit.dist, killed: false, hpFrac: a.hp / a.hpMax, took } };
  a.state = 'dead'; a.deadT = 0; a.speed = 0; a.by = p.id;
  predKilled(room, p, a, zone, base.hit.dist);
  return { ok: true, hit: { id: a.id, zone, org: base.hit.org, y: base.hit.y, z: base.hit.z, dist: base.hit.dist, killed: true, species: a.sp, pts: 0, took } };
}
function defBuy(room, p, item) {
  const it = SHOP[item]; if (!it) return { ok: false, why: 'No such item' };
  if (room.phase !== 'break') return { ok: false, why: 'Shop opens between waves' };
  const lvl = p.up[item] | 0; if (lvl >= it.max) return { ok: false, why: 'Maxed out' };
  const cost = it.cost(room.wave); if ((p.pts | 0) < cost) return { ok: false, why: 'Not enough points' };
  p.pts -= cost; p.up[item] = lvl + 1;
  if (item === 'health') { p.maxHp += 40; p.hp = p.maxHp; }
  if (item === 'flare') p.flares = (p.flares | 0) + 1;
  return { ok: true, item, level: p.up[item], pts: p.pts, hp: p.hp, maxHp: p.maxHp, flares: p.flares | 0 };
}
// ---------------------------------------------------------------- rooms
function adminOk(given) {
  // Constant-time: a plain !== comparison returns faster on an early mismatch,
  // which leaks the key one character at a time to anyone patient.
  if (!ADMIN_KEY || !given) return false;
  const a = Buffer.from(String(given)), b = Buffer.from(ADMIN_KEY);
  if (a.length !== b.length) return false;
  try { return crypto.timingSafeEqual(a, b); } catch (e) { return false; }
}
const BOT_NAMES = ['Dale', 'Marisol', 'Otis', 'Rennick', 'Sable', 'Hutch', 'Wren', 'Cobb'];
const BOT_COLORS = ['#e2542b', '#2b7fe2', '#8e2be2', '#e2c02b', '#2be29a', '#e22b7f'];
const MIN_PARTICIPANTS = 4;           // a match should never feel empty
function realCount(room) { let n = 0; for (const p of room.players.values()) if (!p.bot && !p.gone) n++; return n; }
function addBot(room) {
  const used = new Set([...room.players.values()].map(p => p.name));
  const name = BOT_NAMES.find(n => !used.has(n)) || ('Hunter' + (nextPid % 99));
  const a = Math.random() * Math.PI * 2, d = 40 + Math.random() * 60;
  const b = {
    id: 'b' + (nextPid++), name, bot: true, user: null,
    color: BOT_COLORS[room.players.size % BOT_COLORS.length],
    x: Math.sin(a) * d, z: Math.cos(a) * d, yaw: a,
    score: 0, kills: 0, tags: 0, trophies: 0, longest: 0, firing: 0,
    lastShot: -9, lastState: Date.now(),
    skill: 0.45 + Math.random() * 0.3, cool: 3 + Math.random() * 5, ws: null,
  };
  room.players.set(b.id, b);
  broadcast(room, { t: 'joined', player: { id: b.id, name: b.name, color: b.color, bot: true } });
  return b;
}
function dropBot(room) {
  for (const p of room.players.values()) {
    if (!p.bot) continue;
    room.players.delete(p.id);
    broadcast(room, { t: 'left', id: p.id });
    return true;
  }
  return false;
}
// Keep the headcount sensible: top up with bots, retire them as people arrive.
function balanceBots(room) {
  const real = realCount(room);
  if (real === 0) {                       // nobody here: no need to simulate anyone
    while (dropBot(room));
    return;
  }
  if (room.party) {                       // a party only gets bots if the host asked, and only once it has started
    const pa = room.party;
    if (!pa.started || !pa.bots) { while (dropBot(room)); return; }
    const wantP = Math.max(0, pa.size - real);
    let botsP = room.players.size - real;
    while (botsP < wantP) { addBot(room); botsP++; }
    while (botsP > wantP) { if (!dropBot(room)) break; botsP--; }
    return;
  }
  const want = Math.max(0, (room.mode === 'defense' ? 4 : MIN_PARTICIPANTS) - real);
  let bots = room.players.size - real;
  while (bots < want) { addBot(room); bots++; }
  while (bots > want) { if (!dropBot(room)) break; bots--; }
}
function stepBot(room, b, dt) {
  b.firing = 0;
  let best = null, bd = 1e9;
  const holding = isDefense(room) && room.phase === 'wave';
  for (const a of room.animals) {
    if (a.state === 'dead') continue;
    if (holding && !a.pred) continue;          // during a wave they shoot the wave, not the deer
    const d = Math.hypot(a.x - b.x, a.z - b.z);
    if (d < bd) { bd = d; best = a; }
  }
  if (holding && !best) { for (const a of room.animals) { if (a.state === 'dead') continue;
    const d = Math.hypot(a.x - b.x, a.z - b.z); if (d < bd) { bd = d; best = a; } } }
  if (!best) { b.x += Math.sin(b.yaw) * 1.6 * dt; b.z += Math.cos(b.yaw) * 1.6 * dt; return; }
  const want = Math.atan2(best.x - b.x, best.z - b.z);
  b.yaw += wrap(want - b.yaw) * Math.min(1, dt * 1.8);
  if (bd > 16) {
    b.x += Math.sin(b.yaw) * 3.6 * dt;
    b.z += Math.cos(b.yaw) * 3.6 * dt;
    const rr = Math.hypot(b.x, b.z);
    if (rr > MAP_R - 10) { b.x *= (MAP_R - 10) / rr; b.z *= (MAP_R - 10) / rr; b.yaw += Math.PI; }
    return;
  }
  b.cool -= dt;
  if (b.cool > 0) return;
  b.cool = 3 + Math.random() * 5;
  b.firing = 1;
  spook(room, b.x, b.z, 90);
  if (Math.random() < b.skill) {
    const sp = SP[best.sp];
    // A stand-in used to delete whatever it shot, bear included, so a squad of
    // them cleared the wave before it reached the player and there was nothing
    // left to do. They chip in now; finishing things is the player's job.
    best.hp -= best.pred ? 1.15 : 1.3;
    if (best.hp > 0) {
      if (!best.pred) { best.state = 'flee'; best.t = rnd(5, 8); best.wounded = true; }
      return;
    }
    best.state = 'dead'; best.deadT = 0; best.speed = 0;
    const pts = Math.round(sp.pts * (1 + bd / 100));
    b.score += pts; b.kills++;
    broadcast(room, { t: 'kill', id: b.id, name: b.name, species: best.sp, points: pts, animal: best.id });
    setTimeout(() => { if (rooms.has(room.name)) { room.animals = room.animals.filter(x => x.id !== best.id); room.animals.push(spawnAnimal(room)); } }, 5000);
    if (Math.random() < 0.6) { b.tags++; best.tagged = true; }   // bots walk theirs out too, sometimes
  }
}
const rooms = new Map();
let nextPid = 1;
function getRoom(name) {
  let r = rooms.get(name);
  if (!r) {
    r = { name, seed: (Math.random() * 0xffffffff) >>> 0, players: new Map(), animals: [], time: 0, timeLeft: MATCH_SECONDS, running: false, emptiedAt: 0 };
    rooms.set(name, r);
    console.log(`[room] ${name} created`);
  }
  r.emptiedAt = 0;
  return r;
}
// ---------------------------------------------------------------- live presence
// Everyone with the game open (lobby, menus, a solo hunt) checks in every 20 s
// with a random tab id. Nothing personal is kept: an id and the time we last
// heard from it, forgotten after a minute and a half.
const PRESENCE = new Map();
const PRESENCE_TTL = 90e3;
function presenceTouch(sid, where) {
  if (!/^[a-z0-9]{8,24}$/i.test(sid || '')) return;
  if (!PRESENCE.has(sid) && PRESENCE.size > 20000) return;      // a flood of fake ids cannot grow this without bound
  PRESENCE.set(sid, { t: Date.now(), where: String(where || '').slice(0, 10) });
}
function liveCounts() {
  const now = Date.now();
  for (const [k, v] of PRESENCE) if (now - v.t > PRESENCE_TTL) PRESENCE.delete(k);
  let arena = 0, squad = 0, parties = 0, searching = 0;
  for (const r of rooms.values()) {
    const n = realCount(r); if (!n) continue;
    if (r.party) parties += n; else if (isDefense(r)) squad += n; else arena += n;
    if (!r.party && (r.phase === 'warm' || r.phase === 'over' || !r.phase)) searching += n;
  }
  const inMatch = arena + squad + parties;
  // people in a match also have the page open, so "online" is whichever is bigger
  return { online: Math.max(PRESENCE.size, inMatch), inMatch, arena, squad, parties, searching };
}

// ---------------------------------------------------------------- matchmaking
// PLAY in Arena or Squad is a quick match. It used to drop everybody into one
// room called RIDGE, which was full at 8 (bots included) and turned the ninth
// person away. Now it looks for the public room with the most live hunters
// that still has space and enough time left to be worth joining, and only
// opens a new room when there is none. Bots never take a live player's place.
const ARENA_JOIN_MIN_LEFT = 30;     // don't drop someone into the last 30 s of a match
const SQUAD_JOIN_MAX_WAVE = 4;      // joining a squad on wave 9 is no fun for anyone
function publicRoomOpen(r, defense) {
  if (r.party || !!isDefense(r) !== !!defense) return false;
  if (!/^(D_)?RIDGE\d*$/.test(r.name)) return false;             // named rooms from old builds are left alone
  const cap = defense ? DEF_MAX : MAX_PER_ROOM;
  if (realCount(r) >= cap) return false;
  if (defense) return !r.phase || r.phase === 'warm' || r.phase === 'over' || (r.wave | 0) <= SQUAD_JOIN_MAX_WAVE;
  return !r.running || r.timeLeft > ARENA_JOIN_MIN_LEFT;
}
function pickPublicRoom(defense) {
  let best = null;
  for (const r of rooms.values()) {
    if (!publicRoomOpen(r, defense)) continue;
    const n = realCount(r);
    // most live hunters first; between equals, one still warming up beats one mid-match
    const score = n * 10 + (r.phase === 'warm' ? 3 : 0) + (r.running ? 0 : 1);
    if (!best || score > best.score) best = { r, score };
  }
  if (best) return best.r.name;
  const base = (defense ? 'D_' : '') + 'RIDGE';
  if (!rooms.has(base) || publicRoomOpen(rooms.get(base), defense) || realCount(rooms.get(base)) === 0) return base;
  for (let i = 2; i < 500; i++) { const n = base + i; if (!rooms.has(n) || realCount(rooms.get(n)) === 0) return n; }
  return base;
}
// While a public room is warming up it is also searching: the countdown is
// longer when you are the only live hunter, and when somebody new arrives it
// never has less than a few seconds left, so they can find their feet.
const SEARCH_SECONDS = 20, ARRIVAL_GRACE = 8;
function searchUpdate(room) {
  if (room.party) return;
  const live = realCount(room), bots = [...room.players.values()].filter(q => q.bot).length;
  broadcast(room, { t: 'search', live, bots, online: liveCounts().online, seconds: Math.ceil(isDefense(room) ? room.warmLeft : room.warmLeft) });
}

function send(ws, o) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(o)); }
function broadcast(room, o, except) { const m = JSON.stringify(o); for (const p of room.players.values()) if (p.id !== except && p.ws && p.ws.readyState === 1) p.ws.send(m); }
const WARMUP_SECONDS = 12;   // same wait as Ridge Defense, so both modes feel alike
// A match should not begin the instant you arrive. Everyone gets a warm-up:
// you are in the world, you can move and look around and watch the others
// turn up, and a shared countdown starts the round for all of you at once.
function startWarmup(room, secs) {
  secs = secs || WARMUP_SECONDS;
  room.phase = 'warm';
  room.warmLeft = secs;
  room.running = false;
  room.animals = [];
  for (let i = 0; i < 18; i++) room.animals.push(spawnAnimal(room));
  for (const p of room.players.values()) { p.score = 0; p.kills = 0; p.tags = 0; p.trophies = 0; p.longest = 0; }
  broadcast(room, { t: 'warmup', seconds: secs, players: room.players.size });
  console.log(`[match] ${room.name} warm-up (${room.players.size} in the lobby)`);
}
const ARENA_LIVES = 3;
// The arena is a hunt with something hunting back. Everyone gets three lives; a
// predator that finishes you takes one. Lose all three and you are out until the
// match ends — you still watch, but the valley is done with you.
function arenaPlayerInit(p) { p.hp = 100; p.maxHp = 100; p.lives = ARENA_LIVES; p.out = false; p.deadT = 0; }
function arenaRespawn(room, p) {
  const a = Math.random() * TAU, d = MAP_R * .45 + Math.random() * MAP_R * .3;
  p.x = Math.sin(a) * d; p.z = Math.cos(a) * d; p.hp = p.maxHp; p.deadT = 0; p.synced = false;
  send(p.ws, { t: 'respawn', x: +p.x.toFixed(1), z: +p.z.toFixed(1), hp: p.hp, lives: p.lives });
}
function arenaKillPlayer(room, p, by) {
  p.lives--;
  if (p.lives <= 0) {
    p.out = true; p.hp = 0;
    broadcast(room, { t: 'eliminated', id: p.id, name: p.name, by });
    console.log(`[arena] ${p.name} is out (three lives to ${by}s)`);
    return;
  }
  p.hp = 0; p.deadT = 0;
  broadcast(room, { t: 'mauledDown', id: p.id, name: p.name, by, lives: p.lives });
  setTimeout(() => { if (rooms.has(room.name) && room.running && !p.out) arenaRespawn(room, p); }, 4000);
}
// Keep game in front of people, and a predator working on somebody, at all times.
function stockArena(room) {
  // Judge the country by what is actually near somebody, not by the raw count:
  // forty animals spread over 300 m of map still feels like an empty valley.
  const live = [...room.players.values()].filter(p => !p.out);
  // Count only what is actually in view — 90 m, not the whole map.
  const near = a => live.some(p => Math.hypot(a.x - p.x, a.z - p.z) < 90);
  const close = room.animals.filter(a => !a.pred && a.state !== 'dead' && near(a)).length;
  for (let i = close; i < 20; i++) room.animals.push(spawnAnimal(room));
  const standing = live.filter(p => !p.bot).length || 1;
  const preds = room.animals.filter(a => a.pred && a.state !== 'dead');
  const want = Math.min(7, standing + 2);          // solo: three things hunting you; a full lobby: seven
  for (let i = preds.length; i < want; i++) {
    const b = spawnPredator(room, Math.random() < .5 ? 'lion' : 'bear', 1);
    b.roamer = true; b.cool = 1 + Math.random() * 1.5;
    room.animals.push(b);
  }
  if (room.animals.length > 72) { const keep = a => a.pred || a.state !== 'dead' || (a.by && !a.tagged && (a.deadT || 0) < CARCASS_MS / 1000);
    const live = room.animals.filter(keep); room.animals = live.length > 80 ? live.slice(-80) : live; }
}
function startMatch(room) {
  room.phase = 'live';
  room.running = true; room.time = 0; room.timeLeft = MATCH_SECONDS; room.animals = []; room.warned10 = false;
  for (const p of room.players.values()) { p.score = 0; p.kills = 0; p.tags = 0; p.trophies = 0; p.longest = 0; arenaPlayerInit(p); }
  for (let i = 0; i < 18; i++) room.animals.push(spawnAnimal(room));
  stockArena(room);
  broadcast(room, { t: 'start', seconds: MATCH_SECONDS, players: room.players.size });
  console.log(`[match] ${room.name} started with ${room.players.size}`);
}
function endMatch(room) {
  room.running = false; room.phase = 'over';
  const board = [...room.players.values()]
    .map(p => ({ id: p.id, name: p.name, score: p.score, kills: p.kills, tags: p.tags | 0, total: p.kills + (p.tags | 0), bot: !!p.bot }))
    .sort((a, b) => b.total - a.total || b.score - a.score);
  for (const p of room.players.values()) {
    if (p.bot || !p.user) continue;                            // bots and guests are not recorded
    const st = p.user.stats; st.arenaMatches++; st.arenaKills += p.kills; st.harvests += p.kills;
    st.trophies += p.trophies; st.longest = Math.max(st.longest, Math.round(p.longest));
    st.bestArena = Math.max(st.bestArena, p.score);
    seasonBump(p.user, 'bestArena', p.score, true);
    seasonBump(p.user, 'harvests', p.kills + p.tags, false);
    if (board[0] && board[0].id === p.id && room.players.size > 1) { st.arenaWins++; seasonBump(p.user, 'arenaWins', 1, false); }
  }
  persist();
  broadcast(room, { t: 'end', board });
  console.log(`[match] ${room.name} ended: ${board.map(b => b.name + ' ' + b.score).join(', ')}`);
  if (room.party) { partyBack(room); return; }
  setTimeout(() => { if (rooms.has(room.name) && realCount(room) > 0 && !room.running) startWarmup(room); }, 12000);
}

// ---------------------------------------------------------------- parties
// A private room made for friends. The host picks how many are playing; the
// server hands out a short code that goes into a link. Everyone who opens it
// waits together until the host starts, or until every place is filled and
// everyone has pressed Ready. After a match the party goes back to waiting,
// together, instead of being thrown into the next round.
const PARTY_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';   // no 0/O or 1/I to misread
const PARTY_WARMUP = 6;
function newPartyCode() {
  for (;;) {
    let c = ''; for (let i = 0; i < 6; i++) c += PARTY_CHARS[crypto.randomInt(PARTY_CHARS.length)];
    if (!rooms.has('P_' + c) && !rooms.has('D_P_' + c)) return c;
  }
}
function partyCap(room) { return isDefense(room) ? DEF_MAX : MAX_PER_ROOM; }
function partyPeople(room) { return [...room.players.values()].filter(q => !q.bot); }
function partyState(room) {
  const pa = room.party;
  return { t: 'party', code: pa.code, mode: room.mode || 'arena', size: pa.size, bots: pa.bots, max: partyCap(room),
    hostId: pa.hostId, started: pa.started,
    players: partyPeople(room).map(q => ({ id: q.id, name: q.name, color: q.color, ready: !!q.pready, host: q.id === pa.hostId, away: !!q.gone })) };
}
function partyBroadcast(room) {
  const pa = room.party; if (!pa) return;
  const here = partyPeople(room).filter(q => !q.gone);
  if (!here.find(q => q.id === pa.hostId) && here.length) pa.hostId = here[0].id;   // the host left: next in line takes over
  broadcast(room, partyState(room));
  if (!pa.started && here.length >= pa.size && here.every(q => q.pready)) startParty(room);
}
function startParty(room) {
  const pa = room.party; if (!pa || pa.started) return;
  pa.started = true;
  for (const q of room.players.values()) q.pready = false;
  broadcast(room, partyState(room));
  console.log(`[party] ${pa.code} started with ${realCount(room)} of ${pa.size}${pa.bots ? ' (bots fill the rest)' : ''}`);
  if (isDefense(room)) defStartRun(room, PARTY_WARMUP);
  else { balanceBots(room); startWarmup(room, PARTY_WARMUP); }
}
function partyBack(room) {
  const pa = room.party; if (!pa) return;
  pa.started = false; room.phase = 'party'; room.running = false; room.animals = [];
  for (const q of room.players.values()) q.pready = false;
  balanceBots(room);
  partyBroadcast(room);
}
function partyEmptied(room) {   // nobody left: the next person in finds a fresh waiting room
  if (room.party && realCount(room) === 0) { room.party.started = false; room.phase = 'party'; room.running = false; }
}

const wss = new WebSocketServer({ server, maxPayload: 4096 });
// Some networks and load balancers drop a quiet socket without telling either
// end. Ping every 25s and cut the ones that stop answering, so a dead
// connection becomes a reconnect instead of a frozen game.
setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) { try { ws.terminate(); } catch (e) {} continue; }
    ws.isAlive = false; try { ws.ping(); } catch (e) {}
  }
}, 25000);
// How long this connection takes to answer. A player on a slow line is aiming
// at a picture of the world that is already old, so the hit test has to look
// that far back for them — see resolveShot. Measured, not taken on trust.
setInterval(() => {
  for (const ws of wss.clients) { try { ws.ping(String(Date.now())); } catch (e) {} }
}, 4000);
wss.on('connection', (ws, req) => {
  ws.isAlive = true; ws.rtt = 60;
  ws.on('pong', d => { ws.isAlive = true;
    const sent = +String(d || ''); if (sent > 0) { const r = Date.now() - sent;
      if (r >= 0 && r < 2000) ws.rtt = ws.rtt * .6 + r * .4; } });
  const ip = ipOf(req);
  // Whole offices, schools and mobile networks share one address, so the limit
  // has to allow a crowd arriving together — and when it does bite, say so
  // instead of dropping the socket silently and leaving the game to guess.
  if (limited('ws:' + ip, 90, 60e3)) {
    send(ws, { t: 'error', message: 'Too many connections from your network just now — wait a minute and try again' });
    return setTimeout(() => { try { ws.close(); } catch (e) {} }, 100);
  }
  let p = null, room = null;
  ws.on('message', raw => {
    if (raw.length > 2048) return;
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (m.t === 'join') {
      if (p) return;
      const user = userFromToken(m.token);
      let defense = m.mode === 'defense';
      const pj = (m.party && typeof m.party === 'object') ? m.party : null;
      if (pj && pj.create) {
        const code = newPartyCode();
        room = getRoom((defense ? 'D_' : '') + 'P_' + code);
        if (defense) { room.mode = 'defense'; room.wave = 0; }
        room.party = { code, size: Math.max(2, Math.min(partyCap(room), pj.size | 0 || 4)), bots: !!pj.bots, hostId: null, started: false };
        room.phase = 'party';
        console.log(`[party] ${code} made for ${room.party.size} (${defense ? 'squad' : 'arena'})`);
      } else if (pj && pj.code) {
        const code = String(pj.code).toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6);
        const name = rooms.has('P_' + code) ? 'P_' + code : rooms.has('D_P_' + code) ? 'D_P_' + code : null;
        if (!name || !rooms.get(name).party) { send(ws, { t: 'error', code: 'noparty', message: 'That party has ended, or the code is wrong' }); return setTimeout(() => { try { ws.close(); } catch (e) {} }, 100); }
        room = getRoom(name); defense = isDefense(room);
      } else {
        const asked = String(m.room || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
        // no room asked for (or the old default) = quick match: find live hunters
        // Coming back from a dropped connection? Go back to the match you were
        // in, wherever it is - quick match used to pick a room afresh, which
        // could be a different one, and "back in the match" started you at zero.
        const rkey = String(m.resume || '');
        let back = null;
        if (user || rkey) for (const r of rooms.values()) {
          if (r.party || !!isDefense(r) !== !!defense) continue;
          if ([...r.players.values()].some(q => q.gone && !q.bot && (user ? (q.user && q.user.name === user.name) : (q.resumeKey && q.resumeKey === rkey)))) { back = r.name; break; }
        }
        const roomName = back || ((!asked || asked === 'RIDGE') ? pickPublicRoom(defense) : (defense ? 'D_' : '') + asked);
        room = getRoom(roomName);
        if (defense && !room.mode) { room.mode = 'defense'; room.wave = 0; }
      }
      const cap = defense ? DEF_MAX : MAX_PER_ROOM;
      let gname = String(m.name || '').replace(/[^A-Za-z0-9_]/g, '').slice(0, 10);
      if (gname && nameProblem(gname)) gname = '';
      let name = user ? user.name : ('Guest' + (gname || nextPid));
      // two guests both called Hunter used to show up as two "GuestHunter"s
      if (!user) { const taken = new Set([...room.players.values()].filter(q => !q.gone).map(q => q.name)); if (taken.has(name)) { let i = 2; while (taken.has(name + i)) i++; name = name + i; } }
      // Coming back from a dropped connection: same person, same match, same score.
      // Identity has to be proved, not claimed. A signed-in player is already
      // proved by their token; everyone else gets a one-off key at join and has
      // to hand it back, otherwise anybody could type a stranger's name and
      // walk off with their score.
      const key = String(m.resume || '');
      const held = [...room.players.values()].find(q => q.gone && !q.bot &&
        (user ? (q.user && q.user.name === user.name)
              : (key && q.resumeKey && q.resumeKey === key)));
      if (held) {
        held.gone = 0; held.ws = ws; held.lastState = Date.now(); held.seen = new Set(); p = held;
        send(ws, { t: 'welcome', id: p.id, seed: room.seed, authoritative: true, build: BUILD, resumed: true, resume: p.resumeKey,
          mode: room.mode || 'arena', seconds: room.running ? room.timeLeft : MATCH_SECONDS, guest: !user,
          players: [...room.players.values()].filter(q => !q.gone).map(q => ({ id: q.id, name: q.name, color: q.color, bot: !!q.bot })) });
        broadcast(room, { t: 'joined', player: { id: p.id, name: p.name, color: p.color } }, p.id);
        if (room.party) partyBroadcast(room);
        console.log(`[net] ${p.name} came back to ${room.name} with ${p.score} points`);
        return;
      }
      if (room.party && partyPeople(room).length >= room.party.size) {
        send(ws, { t: 'error', code: 'full', message: 'This party is full (' + room.party.size + ' of ' + room.party.size + ')' });
        return setTimeout(() => { try { ws.close(); } catch (e) {} }, 100);
      }
      if (room.players.size >= cap && !dropBot(room)) {
        send(ws, { t: 'error', message: 'Room is full' }); return setTimeout(() => { try { ws.close(); } catch (e) {} }, 100); }
      p = { id: 'p' + (nextPid++), name, user, resumeKey: crypto.randomBytes(9).toString('hex'), color: COLORS[room.players.size % COLORS.length], ws,
            x: 0, z: 0, yaw: 0, score: 0, kills: 0, tags: 0, trophies: 0, longest: 0, firing: 0, lastShot: -9, lastState: Date.now() };
      // Without this, anyone who joined a match already in progress arrived with
      // no health and no lives: the game showed them permanently DOWN, they could
      // not fire a shot all match, and nothing could kill them either because the
      // comparisons were all against undefined. Matches run back to back, so
      // joining mid-match is the normal way in, not the edge case.
      if (defense) defPlayerInit(p); else arenaPlayerInit(p);
      room.players.set(p.id, p);
      send(ws, { t: 'welcome', id: p.id, seed: room.seed, authoritative: true, build: BUILD, resume: p.resumeKey, mode: room.mode || 'arena', seconds: room.running ? room.timeLeft : MATCH_SECONDS, guest: !user,
                 players: [...room.players.values()].map(q => ({ id: q.id, name: q.name, color: q.color, bot: !!q.bot })),
                 party: room.party ? partyState(room) : undefined });
      broadcast(room, { t: 'joined', player: { id: p.id, name: p.name, color: p.color } }, p.id);
      if (room.party) {
        partyBroadcast(room);
        if (!room.party.started) { console.log(`[party] ${p.name} is waiting in ${room.party.code}`); return; }
      }
      if (isDefense(room)) {
        if (!room.phase || room.phase === 'over') defStartRun(room, (!room.party && realCount(room) <= 1) ? SEARCH_SECONDS : undefined);
        else if (room.phase === 'warm') send(ws, { t: 'warmup', seconds: Math.ceil(room.warmLeft), players: room.players.size, defense: true,
          team: [...room.players.values()].map(q => ({ id: q.id, name: q.name, bot: !!q.bot, color: q.color })) });
        else send(ws, { t: 'wave', n: room.wave, late: true });
      }
      else if (room.phase === 'warm') { room.warmLeft = Math.max(room.warmLeft, ARRIVAL_GRACE); send(ws, { t: 'warmup', seconds: Math.ceil(room.warmLeft), players: room.players.size }); }
      else if (!room.running) startWarmup(room, (!room.party && realCount(room) <= 1) ? SEARCH_SECONDS : WARMUP_SECONDS);
      else send(ws, { t: 'start', seconds: room.timeLeft });
      if (isDefense(room) && room.phase === 'warm' && !room.party) room.warmLeft = Math.max(room.warmLeft, ARRIVAL_GRACE);
      if (!room.party && room.phase === 'warm') searchUpdate(room);
      console.log(`[join] ${p.name}${user ? '' : ' (guest)'} -> ${room.name} (${realCount(room)} live)`);
      return;
    }
    if (!p || !room) return;
    if (m.t === 'state') {
      // Clamp movement to a sane speed so nobody teleports across the map.
      const now = Date.now(), dt = Math.max(.02, (now - p.lastState) / 1000); p.lastState = now;
      const nx = +m.x, nz = +m.z; if (!Number.isFinite(nx) || !Number.isFinite(nz)) return;
      // Headroom over the client's real top speed (8.4 m/s sprinting) plus slack
      // for network jitter. The old 6.5 limit was BELOW sprint speed, so anyone
      // running online was pulled backwards and their shots were rejected as
      // position mismatches. It still stops teleporting.
      // The first report from a player IS their spawn — take it as given. Until
      // this existed the server kept everyone at the origin and crawled toward
      // wherever they actually were, rejecting every shot as a position
      // mismatch on the way. That looked, from the player's side, like bullets
      // passing straight through animals.
      if (!p.synced) { p.synced = true; p.x = nx; p.z = nz; }
      else {
        const dx = nx - p.x, dz = nz - p.z, dist = Math.hypot(dx, dz), maxD = 10 * dt + 1.2;
        if (dist > maxD) {
          p.x += dx / dist * maxD; p.z += dz / dist * maxD;
          // Persistent disagreement means something is out of step rather than
          // someone cheating — resync instead of refusing their shots forever.
          p.drift = (p.drift || 0) + 1;
          if (p.drift > 45) { p.x = nx; p.z = nz; p.drift = 0; }
        } else { p.x = nx; p.z = nz; p.drift = 0; }
      }
      const rr = Math.hypot(p.x, p.z); if (rr > MAP_R) { p.x *= MAP_R / rr; p.z *= MAP_R / rr; }
      p.yaw = +m.yaw || 0; p.firing = m.firing ? 1 : 0;
      return;
    }
    if (m.t === 'shot' && isDefense(room)) {
      if (room.phase !== 'wave') { send(ws, { t: 'shotResult', ok: false, why: room.phase === 'break' ? 'Between waves — spend your points' : 'Not yet' }); return; }
      const r = defShot(room, p, m); if (r.ok) p.lastShot = room.time;
      send(ws, { t: 'shotResult', ...r, pts: p.pts | 0 });
      return;
    }
    if (m.t === 'buy' && isDefense(room)) { send(ws, { t: 'bought', ...defBuy(room, p, String(m.item || '')) }); return; }
    if (m.t === 'flare' && isDefense(room)) { send(ws, { t: 'flared', ...defFlare(room, p) }); return; }
    if (m.t === 'ready' && isDefense(room)) {
      if (room.phase === 'break') { p.ready = true;
        const people = [...room.players.values()].filter(q => !q.bot && !q.gone);
        broadcast(room, { t: 'ready', id: p.id, name: p.name, n: people.filter(q => q.ready).length, of: people.length }); }
      return; }
    if (m.t === 'shot' && p.out) { send(ws, { t: 'shotResult', ok: false, why: 'You are out — watching until the match ends' }); return; }
    if (m.t === 'shot' && p.hp <= 0 && !isDefense(room)) { send(ws, { t: 'shotResult', ok: false, why: 'Down — back on your feet in a moment' }); return; }
    if (m.t === 'shot' && room.phase === 'warm') { send(ws, { t: 'shotResult', ok: false, why: 'Warm-up — the match has not started' }); return; }
    if (m.t === 'shot') {
      if (!room.running) return;
      const r = resolveShot(room, p, m);
      send(ws, { t: 'shotResult', ok: r.ok, why: r.why, hit: r.hit, near: r.near, score: p.score });
      if (r.hit && r.hit.killed) broadcast(room, { t: 'kill', id: p.id, name: p.name, species: r.hit.species, points: r.hit.pts, animal: r.hit.id }, p.id);
      return;
    }
    // Walking out to a carcass is half the work, so it counts toward the win.
    if (m.t === 'tag') {
      if (!room.running) return;
      const a = room.animals.find(x => x.id === (m.id | 0));
      if (!a || a.state !== 'dead' || a.tagged) return;
      if (Math.hypot(a.x - p.x, a.z - p.z) > 6) return;     // must actually be there
      // Your kill is yours. Without this anyone could jog round the map claiming
      // everybody else's animals, which in a "most brought in wins" match is the
      // whole game handed to whoever runs fastest.
      if (a.by && a.by !== p.id && !isDefense(room)) {
        send(ws, { t: 'tagged', id: a.id, ok: false, why: 'Not your animal — that one is somebody else\'s' });
        return;
      }
      a.tagged = true; p.tags++;
      if (!isDefense(room)) setTimeout(() => { if (rooms.has(room.name)) room.animals = room.animals.filter(x => x.id !== a.id); }, 3000);
      if (isDefense(room)) { const bonus = Math.round(SP[a.sp].pts * .4 * (a.pred ? (1 + .16 * ((a.wave | 1) - 1)) : .3)); p.pts = (p.pts | 0) + bonus; p.ptsEarned = (p.ptsEarned | 0) + bonus; }
      p.score += Math.round(SP[a.sp].pts * 0.15);
      send(ws, { t: 'tagged', id: a.id, tags: p.tags, score: p.score, pts: p.pts | 0 });
      broadcast(room, { t: 'feed', name: p.name, text: 'tagged a ' + a.sp }, p.id);
      return;
    }
    if (room.party && (m.t === 'pready' || m.t === 'pstart' || m.t === 'pset')) {
      const pa = room.party, host = p.id === pa.hostId;
      if (pa.started) return;
      if (m.t === 'pready') { p.pready = !!m.on; partyBroadcast(room); return; }
      if (m.t === 'pstart') { if (host) startParty(room); return; }
      if (host) {
        if (m.size != null) pa.size = Math.max(2, partyPeople(room).length, Math.min(partyCap(room), m.size | 0));
        if (m.bots != null) pa.bots = !!m.bots;
        partyBroadcast(room);
      }
      return;
    }
    if (m.t === 'leave') {          // quitting on purpose is not a dropped connection
      if (p && room) { p.gone = 0; room.players.delete(p.id); broadcast(room, { t: 'left', id: p.id });
        if (realCount(room) === 0) { room.emptiedAt = Date.now(); room.running = false; }
        partyEmptied(room); if (room.party) partyBroadcast(room);
        console.log(`[net] ${p.name} left ${room.name}`); p = null; }
      try { ws.close(); } catch (e) {}
      return;
    }
  });
  ws.on('close', () => {
    if (!p || !room) return;
    if (p.bot) return;
    // A dropped connection is usually a blip — a tunnel, a redeploy, a phone
    // changing masts. Hold the player's score and lives for a while so coming
    // back puts them where they were instead of starting them over.
    if (room.running && !room.dead) {
      p.gone = Date.now(); p.ws = null;
      broadcast(room, { t: 'left', id: p.id });
      if (room.party) partyBroadcast(room);
      console.log(`[net] ${p.name} dropped — holding their place for ${RESUME_SECONDS}s`);
      return;
    }
    room.players.delete(p.id);
    broadcast(room, { t: 'left', id: p.id });
    if (realCount(room) === 0) { room.emptiedAt = Date.now(); room.running = false; room.seed = (Math.random() * 0xffffffff) >>> 0; }
    else if (!room.party && room.phase === 'warm') searchUpdate(room);
    partyEmptied(room); if (room.party) partyBroadcast(room);
  });
  ws.on('error', () => {});
});

setInterval(() => { for (const r of rooms.values()) if (!r.party && r.phase === 'warm' && realCount(r) > 0) searchUpdate(r); }, 3000);
// Simulation + broadcast tick.
setInterval(() => {
  const dt = TICK_MS / 1000;
  for (const room of rooms.values()) {
    if (room.players.size === 0) continue;
    balanceBots(room);
    if (isDefense(room)) { defTick(room, dt); }
    else if (room.phase === 'warm') {
      room.warmLeft -= dt;
      for (const a of room.animals) if (!a.pred) updateAnimal(room, a, dt);
      for (const p of room.players.values()) if (p.bot) stepBot(room, p, dt);
      if (room.warmLeft <= 0) startMatch(room);
    }
    if (room.running && !isDefense(room)) {
      room.time += dt; room.timeLeft -= dt;
      room.stockT = (room.stockT || 0) - dt;
      if (room.stockT <= 0) { room.stockT = 1; stockArena(room); }
      // A mauling heals over time if you get away — so shooting a predator or
      // out-running it actually buys you something.
      for (const p of room.players.values()) {
        if (p.bot) continue;
        if (!Number.isFinite(p.hp) || !Number.isFinite(p.maxHp)) arenaPlayerInit(p);   // should never happen; costs nothing to be sure
        if (!p.out && p.hp > 0 && p.hp < p.maxHp) { if (p.hurtT > 0) p.hurtT -= dt; else p.hp = Math.min(p.maxHp, p.hp + 2.5 * dt); }
      }
      for (const a of room.animals) { if (a.pred) stepPredator(room, a, dt); else updateAnimal(room, a, dt); }
      for (const p of room.players.values()) if (p.bot) stepBot(room, p, dt);
      if (room.timeLeft <= 10 && !room.warned10) { room.warned10 = true; broadcast(room, { t: 'final', seconds: 10 }); }
      if (room.timeLeft <= 0) endMatch(room);
    }
    // Everyone used to get every animal on the map, twice a car's worth of JSON
    // a second. On a phone that is what "glitchy" feels like. Now each player
    // gets what they could actually shoot (the server ignores hits past 230 m),
    // at ten updates a second, rounded to 10 cm, with the flags left out when
    // they are false. Same game, a fifth of the traffic.
    if (room.phase === 'party') continue;   // a waiting room has no world to send
    room.animTick = (room.animTick | 0) + 1;
    const nowMs = Date.now();
    for (const a of room.animals) {
      if (a.state === 'dead') { a.hist = null; continue; }
      const h = a.hist || (a.hist = []);
      h.push({ t: nowMs, x: a.x, z: a.z, h: a.heading });
      while (h.length && nowMs - h[0].t > 1100) h.shift();
    }
    const withAnimals = room.animTick % 3 !== 0;
    const head = {
      t: 'states',
      seconds: Math.max(0, room.phase === 'warm' ? room.warmLeft : room.phase === 'break' ? room.breakLeft : room.timeLeft),
      phase: room.phase || 'live', mode: room.mode || 'arena', wave: room.wave | 0,
      predsLeft: room.mode === 'defense' ? room.animals.filter(a => a.pred && a.state !== 'dead').length : 0,
      players: [...room.players.values()].filter(q => !q.gone).map(q => {
        const o = { id: q.id, x: +q.x.toFixed(1), z: +q.z.toFixed(1), yaw: +q.yaw.toFixed(2), score: q.score, kills: q.kills, hp: q.hp | 0, max: q.maxHp | 0 };
        if (q.tags) o.tags = q.tags | 0;
        if (q.firing) o.firing = 1;
        if (q.bot) o.bot = 1;
        if (q.down) { o.down = 1; o.rv = +Math.min(1, (q.reviveT || 0) / 3).toFixed(2); }
        if (q.flares != null && isDefense(room)) { o.fl = q.flares | 0; if (!q.bot) o.brl = Math.max(0, BOT_REVIVES - (q.botRevives | 0)); }
        if (q.reviving) o.rvg = q.reviving;
        if (q.pts) o.pts = q.pts | 0;
        if (q.out) o.out = 1;
        o.lives = q.lives == null ? 3 : q.lives;
        return o;
      }),
    };
    for (const q of room.players.values()) {
      if (q.bot || q.gone || !q.ws) continue;
      let msg = head;
      if (withAnimals) {
        // What an animal IS never changes, so it is sent the first time this
        // player sees it and left out of every update after that.
        const had = q.seen || (q.seen = new Set()), now = new Set(), list = [];
        for (const a of room.animals) {
          if (Math.abs(a.x - q.x) > 240 || Math.abs(a.z - q.z) > 240) continue;
          now.add(a.id);
          // Something 200 m off moves a few pixels a second. Update what is close
          // every time, and everything further out proportionally less often —
          // spread across ticks by id so it never arrives in a lump.
          const far = Math.hypot(a.x - q.x, a.z - q.z);
          const every = far < 70 ? 1 : far < 140 ? 2 : 4;
          if (every > 1 && (room.animTick + a.id) % every !== 0 && had.has(a.id)) continue;
          const o = { id: a.id, x: +a.x.toFixed(1), z: +a.z.toFixed(1), h: +a.heading.toFixed(2) };
          if (!had.has(a.id)) { o.sp = a.sp; if (a.trophy) o.tr = 1; if (a.male) o.m = 1; if (a.pred) o.pr = 1; }
          if (a.speed) o.v = +a.speed.toFixed(1);
          const st = a.state === 'dead' ? 'd' : a.state === 'flee' ? 'f' : a.state === 'walk' ? 'w' : 'g';
          if (st !== 'g') o.st = st;
          if (a.tagged) o.tg = 1;
          if (a.wounded) o.wd = 1;
          if (a.pred) { const hf = +(a.hp / a.hpMax).toFixed(2); if (hf < 1) o.hf = hf; }
          const hp = +(a.hp / a.maxhp).toFixed(2); if (hp < 1) o.hp = hp;
          list.push(o);
        }
        q.seen = now;
        msg = { ...head, animals: list };
      }
      send(q.ws, msg);
    }
    for (const q of room.players.values()) q.firing = 0;
  }
}, TICK_MS);

const RESUME_SECONDS = 45;
setInterval(() => {
  const now = Date.now();
  for (const r of rooms.values()) for (const q of [...r.players.values()])
    if (q.gone && now - q.gone > RESUME_SECONDS * 1000) {
      r.players.delete(q.id); broadcast(r, { t: 'left', id: q.id });
      console.log(`[net] ${q.name} did not come back — place released`);
      if (realCount(r) === 0) { r.emptiedAt = now; r.running = false; }
      partyEmptied(r); if (r.party) partyBroadcast(r);
    }
  for (const [name, r] of rooms) if (realCount(r) === 0 && r.emptiedAt && now - r.emptiedAt > 300e3) { rooms.delete(name); console.log(`[room] ${name} removed`); }
  for (const [tok, t] of Object.entries(DB.tokens)) if (now - t.at > 30 * 86400e3) delete DB.tokens[tok];
}, 60e3);

// Connect to the database BEFORE accepting a single player. Starting up with an
// empty account list and taking sign-ins is how people lose their progress.
(async () => {
  if (DATABASE_URL) {
    // A few quick tries (a free database can take a moment to wake). If it
    // still will not answer, start the game anyway — a server that exits here
    // fails its deploy, and a failed deploy is what gets rolled back to an old
    // build. Accounts stay switched off until the database answers.
    for (let tries = 1; tries <= 3; tries++) {
      try { await dbConnect(); dbDown = null; break; }
      catch (e) {
        dbDown = dbProblem(e.message);
        console.error(`[data] database not reachable (attempt ${tries}): ${e.message}`);
        if (tries < 3) await new Promise(r => setTimeout(r, 4000));
      }
    }
    if (!dbReady) {
      console.error('[data] starting WITHOUT accounts — the game is playable, sign-in is paused. ' + dbDown);
      const retry = setInterval(async () => {
        try { if (pool) { try { await pool.end(); } catch (e) {} pool = null; }
          await dbConnect(); dbDown = null; clearInterval(retry);
          console.log('[data] database is back — accounts are on again'); }
        catch (e) { dbDown = dbProblem(e.message); console.error('[data] database still not reachable: ' + e.message); }
      }, 30000);
    }
  } else {
    console.error('\n  ⚠  DATABASE_URL is not set. Accounts are being written to a file inside');
    console.error('     the container. On DigitalOcean App Platform that file is DELETED every');
    console.error('     time the app deploys or restarts, so everyone has to sign up again.');
    console.error('     Attach a database to the app and this fixes itself.\n');
  }
  await backup('boot');
  setInterval(() => backup('scheduled'), (dbReady ? 6 : 1) * 3600e3);   // every save already goes to the database
  startListening();
})();
function startListening() {
server.listen(PORT, () => {
  console.log(`Ridgeline Season server on port ${PORT}`);
  // Say plainly what is not yet locked down, rather than failing quietly.
  const warn = [];
  if (!ADMIN_KEY) warn.push('ADMIN_KEY is not set — /admin and the admin API are switched OFF.');
  else if (ADMIN_KEY.length < 16) warn.push('ADMIN_KEY is short. Use 24+ random characters.');
  if (ORIGIN === '*') warn.push('ORIGIN is "*" — any website can call this server. Set it to your game URL.');
  if (STRIPE_KEY && !STRIPE_WEBHOOK_SECRET) warn.push('STRIPE_SECRET_KEY is set but STRIPE_WEBHOOK_SECRET is not — purchases will never complete.');
  if (!STRIPE_KEY && !PAYPAL_ID) warn.push('No payment provider configured — the buy button will say so honestly.');
  if (warn.length) { console.log('\n  ⚠  Before taking this live:'); for (const w of warn) console.log('     - ' + w); console.log(''); }
  console.log(`  Game connects to:  ws://localhost:${PORT}   (wss:// behind HTTPS)`);
  console.log(`  API / status:      http://localhost:${PORT}/api/status`);
  console.log(`  Accounts stored:   ${dbReady ? 'Postgres (safe across deploys)' : DATA_FILE + '  ⚠ lost on restart'}`);
  console.log(`  Build:             ${BUILD}`);
});
}
