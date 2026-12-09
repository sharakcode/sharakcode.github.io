// Marathon Coach - relay (a Cloudflare Worker, free plan). It does two separate jobs;
// set up either or both.
//
// 1) GARMIN. Garmin's Personal API does not allow calls from web pages, so the app
//    asks this relay and the relay asks Garmin. Your Garmin API key stays here.
//    Secrets (Settings -> Variables and Secrets):
//      GARMIN_API_KEY   the key from connect.garmin.com/app/settings/personalApiToken
//      RELAY_PASSWORD   a password you make up; type the same one into the app
//    Requests (read only):
//      GET /ping                                    checks the key and password
//      GET /activities?start=0&limit=20&startDate=YYYY-MM-DD&endDate=YYYY-MM-DD
//      GET /activity/<id>/file                      the original activity file (.zip)
//
// 2) FRIENDS GROUP. Friends' apps post a small summary of their plan and recent runs
//    (no GPS tracks, no notes) and read everyone else's. Friends never get the
//    relay password, so they cannot reach your Garmin data.
//    Needs: a KV namespace bound as FRIENDS (Settings -> Bindings -> KV namespace)
//    and a secret FRIENDS_CODE = a group code you give your friends.
//    Requests (Authorization: Bearer <FRIENDS_CODE>):
//      GET  /friends                  everyone's summaries
//      POST /friends   {card, tok}    add or update your own summary
//      POST /friends/leave {id, tok}  remove your own summary
//
// Optional plain variable:
//   ALLOWED_ORIGINS  sites allowed to use the relay, comma separated
//                    (default https://sharakcode.github.io)

const GARMIN = 'https://personal.connectapi.garmin.com';
const TOKEN_PATH = '/personalapitoken-service/personal-api/personal-api-key/token';
let cached = { key: '', token: '', exp: 0 };

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const allowed = String(env.ALLOWED_ORIGINS || 'https://sharakcode.github.io').split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean);
    const cors = {
      'Access-Control-Allow-Origin': allowed.includes(origin) ? origin : allowed[0],
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin',
      'Cache-Control': 'no-store',
    };
    const reply = (body, status = 200, extra = {}) => new Response(body, { status, headers: { ...cors, ...extra } });
    const json = (obj, status = 200) => reply(JSON.stringify(obj), status, { 'Content-Type': 'application/json' });

    if (req.method === 'OPTIONS') return reply(null, 204);
    const url = new URL(req.url);
    const given = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');

    if (url.pathname === '/friends' || url.pathname === '/friends/leave') {
      if (!env.FRIENDS || !env.FRIENDS_CODE) return json({ error: 'Friends group not set up on this relay: bind a KV namespace as FRIENDS and add the FRIENDS_CODE secret.' }, 501);
      if (!(await same(given, env.FRIENDS_CODE))) return json({ error: 'Wrong group code.' }, 401);
      try { return await friends(req, url, env, json); } catch (e) { return json({ error: e.message || 'Friends group error.' }, e.status || 500); }
    }

    if (req.method !== 'GET') return json({ error: 'The relay only reads (GET).' }, 405);
    if (!env.GARMIN_API_KEY || !env.RELAY_PASSWORD) return json({ error: 'Garmin is not set up on this relay: add the GARMIN_API_KEY and RELAY_PASSWORD secrets in Cloudflare.' }, 500);
    if (!(await same(given, env.RELAY_PASSWORD))) return json({ error: 'Wrong relay password.' }, 401);

    const base = String(env.GARMIN_BASE || GARMIN).replace(/\/$/, '');
    try {
      if (url.pathname === '/ping') { await token(env, base, false); return json({ ok: true }); }

      if (url.pathname === '/activities') {
        const q = new URLSearchParams();
        q.set('start', String(clamp(url.searchParams.get('start'), 0, 0, 100000)));
        q.set('limit', String(clamp(url.searchParams.get('limit'), 20, 1, 100)));
        for (const k of ['startDate', 'endDate']) {
          const v = url.searchParams.get(k);
          if (v == null || v === '') continue;
          if (!/^\d{4}-\d\d-\d\d$/.test(v)) return json({ error: `${k} must look like 2026-12-01` }, 400);
          q.set(k, v);
        }
        return pass(await garmin(env, base, '/activitylist-service/activities/search/activities?' + q, 'application/json'), reply, json);
      }

      const m = url.pathname.match(/^\/activity\/([1-9]\d{0,19})\/file$/);
      if (m) return pass(await garmin(env, base, '/download-service/files/activity/' + m[1], 'application/zip, application/x-zip-compressed, application/octet-stream'), reply, json);

      return json({ error: 'Unknown request.' }, 404);
    } catch (e) {
      return json({ error: e.message || 'Relay error.' }, e.status || 502);
    }
  },
};

// ---- friends group: one KV entry per member, "f:<id>" -> {h: sha256(tok), card, at} ----
const MAX_MEMBERS = 30, MAX_CARD = 24 * 1024, STALE_DAYS = 120;
const hex = async s => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(s))))].map(b => b.toString(16).padStart(2, '0')).join('');
const fail = (msg, status) => Object.assign(new Error(msg), { status });

async function friends(req, url, env, json) {
  const KV = env.FRIENDS;
  if (req.method === 'GET' && url.pathname === '/friends') {
    const cut = Date.now() - STALE_DAYS * 864e5, keys = (await KV.list({ prefix: 'f:' })).keys, cards = [];
    for (const k of keys.slice(0, MAX_MEMBERS * 2)) {
      const v = await KV.get(k.name, 'json');
      if (!v) continue;
      if (Date.parse(v.at) < cut) { await KV.delete(k.name); continue; }
      cards.push(v.card);
    }
    return json({ cards });
  }
  if (req.method !== 'POST') throw fail('Use GET or POST.', 405);
  const text = await req.text();
  if (text.length > MAX_CARD) throw fail('Summary too large.', 413);
  let body; try { body = JSON.parse(text); } catch (e) { throw fail('Not JSON.', 400); }
  const id = url.pathname === '/friends' ? body?.card?.id : body?.id, tok = body?.tok;
  if (!/^[a-z0-9]{8,32}$/.test(String(id || '')) || typeof tok !== 'string' || tok.length < 16 || tok.length > 128) throw fail('Bad id or token.', 400);
  const key = 'f:' + id, old = await KV.get(key, 'json'), h = await hex(tok);
  if (old && old.h !== h) throw fail('That member id belongs to someone else.', 403);
  if (url.pathname === '/friends/leave') { await KV.delete(key); return json({ ok: true }); }
  if (!old && (await KV.list({ prefix: 'f:' })).keys.length >= MAX_MEMBERS) throw fail(`The group is full (${MAX_MEMBERS}).`, 409);
  const card = body.card;
  if (typeof card !== 'object' || Array.isArray(card)) throw fail('Bad summary.', 400);
  const at = new Date().toISOString();
  await KV.put(key, JSON.stringify({ h, at, card: { ...card, id, at } }));
  return json({ ok: true, at });
}

function clamp(v, dflt, lo, hi) { const n = parseInt(v ?? '', 10); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : dflt; }

// Compare passwords without leaking how much of it matched.
async function same(a, b) {
  const h = async s => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(s))));
  const [x, y] = await Promise.all([h(a), h(b)]);
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0 && String(a).length > 0;
}

// Garmin access tokens last 24 hours; keep one and renew it a few minutes early.
async function token(env, base, force) {
  const now = Date.now() / 1000;
  if (!force && cached.key === env.GARMIN_API_KEY && cached.token && cached.exp - now > 300) return cached.token;
  const r = await fetch(base + TOKEN_PATH, { method: 'POST', headers: { Accept: '*/*', Authorization: 'ApiKey ' + env.GARMIN_API_KEY } });
  if (!r.ok) {
    const e = new Error(r.status === 401 || r.status === 403
      ? 'Garmin did not accept the API key. It may have expired or been deleted: make a new one in Garmin Connect and update GARMIN_API_KEY.'
      : `Garmin token service answered ${r.status}.`);
    e.status = 502; throw e;
  }
  const t = (await r.text()).trim();
  let exp = now + 23 * 3600;
  try { const p = JSON.parse(atob(t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); if (p.exp) exp = p.exp; } catch (e) { /* not a JWT: assume 23 h */ }
  cached = { key: env.GARMIN_API_KEY, token: t, exp };
  return t;
}

async function garmin(env, base, path, accept) {
  let r = await fetch(base + path, { headers: { Accept: accept, Authorization: 'Bearer ' + await token(env, base, false) } });
  if (r.status === 401) r = await fetch(base + path, { headers: { Accept: accept, Authorization: 'Bearer ' + await token(env, base, true) } });
  return r;
}

function pass(r, reply, json) {
  if (r.ok) return reply(r.body, 200, { 'Content-Type': r.headers.get('Content-Type') || 'application/octet-stream' });
  const msg = r.status === 429 ? 'Garmin says too many requests - try again later.'
    : r.status === 404 ? 'Garmin has no such activity or file.'
    : `Garmin answered ${r.status}.`;
  return json({ error: msg, garminStatus: r.status }, r.status === 404 ? 404 : r.status === 429 ? 429 : 502);
}
