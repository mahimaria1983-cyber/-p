// BlockID server — Node.js 18+ ، بدون أي مكتبات خارجية
const http = require('http'), fs = require('fs'), path = require('path'), net = require('net'), dns = require('dns').promises, crypto = require('crypto');
const PORT = process.env.PORT || 3000;
// مجلد البيانات: على الاستضافة اربطه بقرص دائم (Volume) حتى لا تضيع الحسابات عند إعادة النشر
const DATA = process.env.DATA_DIR || __dirname;
fs.mkdirSync(DATA, { recursive: true });
const DB = path.join(DATA, 'names.json');           // سجل الأسماء الذي يبنيه الخادم بنفسه
// الصفحة: index.html بجانب server.js (أو داخل public/ للنسخ القديمة)
const PAGE = fs.existsSync(path.join(__dirname, 'index.html')) ? path.join(__dirname, 'index.html') : path.join(__dirname, 'public', 'index.html');
const MC_PORT = +process.env.MC_PORT || 25565;
const verify = require('./verify');
const codes = new Map();   // رمز التوثيق -> حساب ماين كرافت، صالح 10 دقائق

let names = {};
try { names = JSON.parse(fs.readFileSync(DB, 'utf8')); } catch {}

// كاش بسيط في الذاكرة لمدة 5 دقائق حتى لا نتجاوز حدود Mojang
const cache = new Map(), TTL = 5 * 60 * 1000;
async function cached(key, fn, ttl = TTL) {
  const c = cache.get(key);
  if (c && Date.now() - c.t < ttl) return c.v;
  const v = await fn();
  cache.set(key, { v, t: Date.now() });
  return v;
}

const clean = u => u.replace(/-/g, '').toLowerCase();
const dash = u => u.replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, '$1-$2-$3-$4-$5');

async function getJSON(url) {
  const r = await fetch(url, { headers: { 'User-Agent': 'BlockID/1.0' } });
  if (r.status === 204 || r.status === 404) return null;
  if (!r.ok) throw new Error('upstream ' + r.status);
  return r.json();
}

async function profile(id) {
  const p = await cached('p:' + id, () =>
    getJSON('https://sessionserver.mojang.com/session/minecraft/profile/' + id));
  if (!p) return null;
  const prop = p.properties.find(x => x.name === 'textures');
  const tex = JSON.parse(Buffer.from(prop.value, 'base64').toString()).textures || {};
  return { p, tex };
}

function record(id, name) {
  const h = names[id] || (names[id] = []);
  if (!h.length || h[0].name !== name) {
    h.unshift({ name, seen: new Date().toISOString().slice(0, 10) });
    fs.writeFile(DB, JSON.stringify(names), () => {});
  }
}

async function lookup(q) {
  q = q.trim();
  let id;
  if (/^[0-9a-f]{32}$/i.test(clean(q))) id = clean(q);
  else {
    if (!/^\w{1,16}$/.test(q)) return null;
    const r = await cached('n:' + q.toLowerCase(), () =>
      getJSON('https://api.minecraftservices.com/minecraft/profile/lookup/name/' + encodeURIComponent(q)));
    if (!r) return null;
    id = r.id;
  }
  const res = await profile(id);
  if (!res) return null;
  const { p, tex } = res;
  record(p.id, p.name);
  return {
    uuid: dash(p.id),
    name: p.name,
    slim: tex.SKIN?.metadata?.model === 'slim',
    hasSkin: !!tex.SKIN,
    hasCape: !!tex.CAPE,
    history: names[p.id] || []
  };
}

// يجلب صورة السكن أو الكاب ويمرّرها للمتصفح (يحل مشكلة CORS)
async function texture(id, kind) {
  const res = await profile(id);
  const url = res?.tex[kind]?.url;
  if (!url) return null;
  const u = new URL(url);
  if (u.hostname !== 'textures.minecraft.net') return null;   // حماية: لا نجلب إلا من Mojang
  return cached('t:' + u.pathname, async () => {
    const r = await fetch('https://textures.minecraft.net' + u.pathname);
    return r.ok ? Buffer.from(await r.arrayBuffer()) : null;
  });
}


// ===== متصفح السيرفرات: بروتوكول Server List Ping الخاص بماين كرافت =====
function varint(n) { const b = []; do { let t = n & 0x7f; n >>>= 7; if (n) t |= 0x80; b.push(t); } while (n); return Buffer.from(b); }
function readVar(buf, o) { let n = 0, sh = 0, b; do { if (o >= buf.length) return null; b = buf[o++]; n |= (b & 0x7f) << sh; sh += 7; if (sh > 35) throw new Error('bad varint'); } while (b & 0x80); return [n, o]; }
const pkt = (id, data) => { const body = Buffer.concat([varint(id), data]); return Buffer.concat([varint(body.length), body]); };
const mcStr = s => { const b = Buffer.from(s, 'utf8'); return Buffer.concat([varint(b.length), b]); };

// حماية: لا نسمح بالاتصال بعناوين الشبكات الداخلية
const isPrivate = ip => /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|f[cd]|fe80)/i.test(ip);

async function resolveMC(host, port) {
  if (!port) {
    try { const r = await dns.resolveSrv('_minecraft._tcp.' + host); if (r[0]) { host = r[0].name; port = r[0].port; } } catch {}
  }
  const { address } = await dns.lookup(host);
  if (isPrivate(address)) throw new Error('blocked');
  return { host, ip: address, port: port || 25565 };
}

function slp(host, ip, port, timeout = 5000) {
  return new Promise((ok, no) => {
    const s = net.connect(port, ip);
    let buf = Buffer.alloc(0), t0;
    const tm = setTimeout(() => done(new Error('timeout')), timeout);
    function done(e, v) { clearTimeout(tm); s.destroy(); e ? no(e) : ok(v); }
    s.on('connect', () => {
      const p = Buffer.alloc(2); p.writeUInt16BE(port);
      s.write(pkt(0, Buffer.concat([varint(767), mcStr(host), p, varint(1)])));
      t0 = Date.now();
      s.write(pkt(0, Buffer.alloc(0)));
    });
    s.on('data', d => {
      buf = Buffer.concat([buf, d]);
      try {
        const a = readVar(buf, 0); if (!a) return;
        const [len, o] = a; if (buf.length < o + len) return;
        const [, o2] = readVar(buf, o); const [sl, o3] = readVar(buf, o2);
        done(null, { json: JSON.parse(buf.slice(o3, o3 + sl).toString('utf8')), ms: Date.now() - t0 });
      } catch (e) { done(e); }
    });
    s.on('error', done);
  });
}

const flat = d => typeof d === 'string' ? d : !d ? '' : (d.text || '') + (d.extra || []).map(flat).join('');

async function serverStatus(addr) {
  const m = /^([a-z0-9.-]{1,253})(?::(\d{1,5}))?$/i.exec(addr);
  if (!m) return null;
  return cached('s:' + addr.toLowerCase(), async () => {
    try {
      const { host, ip, port } = await resolveMC(m[1], m[2] && +m[2]);
      const { json, ms } = await slp(host, ip, port);
      return {
        address: addr, online: true, ping: ms,
        version: json.version?.name || '',
        players: { online: json.players?.online ?? 0, max: json.players?.max ?? 0 },
        motd: flat(json.description).replace(/\u00a7./g, '').trim(),
        icon: typeof json.favicon === 'string' && json.favicon.startsWith('data:image/png') ? json.favicon : null
      };
    } catch { return { address: addr, online: false }; }
  }, 60 * 1000);
}

// ===== الحسابات: تسجيل، دخول، ملف شخصي، أصدقاء =====
const UDB = path.join(DATA, 'users.json');
let db = { users: {}, sessions: {} };
try { db = JSON.parse(fs.readFileSync(UDB, 'utf8')); } catch {}
let saveT;
const saveDB = () => { clearTimeout(saveT); saveT = setTimeout(() => fs.writeFile(UDB, JSON.stringify(db), () => {}), 200); };

// كلمات المرور تُحفظ مشفّرة بـ scrypt مع ملح عشوائي، ولا تُحفظ أبداً كنص
const hashPw = (pw, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
const checkPw = (pw, stored) => { const [salt, h] = stored.split(':'); return crypto.timingSafeEqual(Buffer.from(h, 'hex'), crypto.scryptSync(pw, salt, 64)); };

function readBody(req) {
  return new Promise((ok, no) => {
    let d = '';
    req.on('data', c => { d += c; if (d.length > 10000) { no(new Error('too big')); req.destroy(); } });
    req.on('end', () => { try { ok(JSON.parse(d || '{}')); } catch { no(new Error('bad json')); } });
  });
}
function sessionOf(req) {
  const m = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie || '');
  const s = m && db.sessions[m[1]];
  if (!s || s.exp < Date.now() || !db.users[s.user]) return null;
  return { sid: m[1], u: db.users[s.user] };
}
function newSession(req, res, key) {
  const sid = crypto.randomBytes(32).toString('hex');
  db.sessions[sid] = { user: key, exp: Date.now() + 30 * 864e5 };
  saveDB();
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${secure}`);
}
const pub = u => ({ username: u.username, mc: u.mc || null, bio: u.bio || '', joined: u.joined });
const priv = (res, code, body) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(body)); };

// حد للمحاولات: 10 محاولات دخول أو تسجيل لكل IP كل 15 دقيقة
const tries = new Map();
function limited(req) {
  const ip = req.socket.remoteAddress, a = tries.get(ip) || { n: 0, t: Date.now() };
  if (Date.now() - a.t > 15 * 60e3) { a.n = 0; a.t = Date.now(); }
  a.n++; tries.set(ip, a); return a.n > 10;
}
const pull = (arr, k) => { const i = arr.indexOf(k); if (i >= 0) arr.splice(i, 1); };

async function accounts(req, res, parts) {
  const route = parts.slice(1).join('/'), POST = req.method === 'POST';
  const known = ['verify', 'verify/info', 'register', 'login', 'logout', 'me', 'friends/request', 'friends/accept', 'friends/remove'];
  if (!known.includes(route) && parts[1] !== 'user') return false;
  // حماية من CSRF: الطلبات المعدِّلة يجب أن تكون JSON (لا يرسلها موقع آخر بدون إذن CORS)
  if (POST && !(req.headers['content-type'] || '').startsWith('application/json')) return priv(res, 415, { error: 'json_only' }), true;
  const body = POST ? await readBody(req) : {};
  const me = sessionOf(req);

  if (route === 'register' && POST) {
    if (limited(req)) return priv(res, 429, { error: 'too_many' }), true;
    const name = String(body.username || ''), pw = String(body.password || '');
    if (!/^\w{3,16}$/.test(name)) return priv(res, 400, { error: 'bad_username' }), true;
    if (pw.length < 8) return priv(res, 400, { error: 'short_password' }), true;
    const key = name.toLowerCase();
    if (db.users[key]) return priv(res, 409, { error: 'taken' }), true;
    db.users[key] = { username: name, pw: hashPw(pw), joined: new Date().toISOString().slice(0, 10), friends: [], incoming: [], outgoing: [] };
    newSession(req, res, key);
    return priv(res, 200, { ok: true }), true;
  }
  if (route === 'login' && POST) {
    if (limited(req)) return priv(res, 429, { error: 'too_many' }), true;
    const key = String(body.username || '').toLowerCase(), u = db.users[key];
    if (!u || !checkPw(String(body.password || ''), u.pw)) return priv(res, 401, { error: 'wrong' }), true;
    newSession(req, res, key);
    return priv(res, 200, { ok: true }), true;
  }
  if (route === 'verify/info') {
    const host = process.env.VERIFY_HOST || String(req.headers.host || 'localhost').split(':')[0];
    return priv(res, 200, { address: MC_PORT === 25565 ? host : host + ':' + MC_PORT }), true;
  }
  if (parts[1] === 'user' && parts[2]) {
    const u = db.users[parts[2].toLowerCase()];
    return priv(res, u ? 200 : 404, u ? pub(u) : { error: 'not_found' }), true;
  }
  if (!me) return priv(res, 401, { error: 'login_required' }), true;
  const u = me.u, ukey = u.username.toLowerCase();

  if (route === 'logout' && POST) {
    delete db.sessions[me.sid]; saveDB();
    res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
    return priv(res, 200, { ok: true }), true;
  }
  if (route === 'me' && !POST) {
    const list = ks => ks.map(k => db.users[k]).filter(Boolean).map(pub);
    return priv(res, 200, { ...pub(u), friends: list(u.friends), incoming: list(u.incoming), outgoing: list(u.outgoing) }), true;
  }
  if (route === 'verify' && POST) {
    const c = codes.get(String(body.code || '').trim());
    if (!c || c.exp < Date.now()) return priv(res, 400, { error: 'bad_code' }), true;
    codes.delete(String(body.code).trim());
    // نزيل نفس حساب ماين كرافت من أي مستخدم آخر ادّعاه
    Object.values(db.users).forEach(x => { if (x !== u && x.mc && clean(x.mc.uuid) === clean(c.uuid)) x.mc = null; });
    u.mc = { name: c.name, uuid: dash(c.uuid), verified: true };
    saveDB();
    return priv(res, 200, pub(u)), true;
  }
  if (route === 'me' && POST) {
    if (typeof body.bio === 'string') u.bio = body.bio.slice(0, 160);
    if (typeof body.mc === 'string') {
      if (!body.mc.trim()) u.mc = null;
      else {
        const p = await lookup(body.mc);
        if (!p) return priv(res, 404, { error: 'mc_not_found' }), true;
        if (!(u.mc && u.mc.verified && u.mc.uuid === p.uuid)) u.mc = { name: p.name, uuid: p.uuid, verified: false };
      }
    }
    saveDB();
    return priv(res, 200, pub(u)), true;
  }
  const okey = String(body.username || '').toLowerCase(), other = db.users[okey];
  if (!other || okey === ukey) return priv(res, 404, { error: 'user_not_found' }), true;
  if (route === 'friends/request' && POST) {
    if (u.friends.includes(okey)) return priv(res, 200, { ok: true }), true;
    if (u.incoming.includes(okey)) { // كان قد أرسل لي طلباً: نصبح أصدقاء مباشرة
      pull(u.incoming, okey); pull(other.outgoing, ukey); u.friends.push(okey); other.friends.push(ukey);
    } else if (!u.outgoing.includes(okey)) { u.outgoing.push(okey); other.incoming.push(ukey); }
  } else if (route === 'friends/accept' && POST) {
    if (!u.incoming.includes(okey)) return priv(res, 400, { error: 'no_request' }), true;
    pull(u.incoming, okey); pull(other.outgoing, ukey); u.friends.push(okey); other.friends.push(ukey);
  } else if (route === 'friends/remove' && POST) { // حذف صديق، أو رفض طلب، أو إلغاء طلب
    [u.friends, u.incoming, u.outgoing].forEach(a => pull(a, okey));
    [other.friends, other.incoming, other.outgoing].forEach(a => pull(a, ukey));
  } else return priv(res, 405, { error: 'method' }), true;
  saveDB();
  return priv(res, 200, { ok: true }), true;
}

// ===== متجر الكوزمتكس: كابات خاصة بـ BlockID تُشترى بعملات داخل الموقع =====
const CATALOG = [
  // مجانية: تصاميم بسيطة
  { id: 'grey',   name: 'رمادي باهت',  price: 0, pat: { type: 'solid',  c1: '#8a8a8a', c2: '#7a7a7a' } },
  { id: 'mud',    name: 'طين',         price: 0, pat: { type: 'solid',  c1: '#6b4a2b', c2: '#5a3c22' } },
  { id: 'box',    name: 'كرتون',       price: 0, pat: { type: 'check',  c1: '#c8a97a', c2: '#bb9a6a', c3: '#a88752' } },
  { id: 'plain',  name: 'أبيض عادي',   price: 0, pat: { type: 'solid',  c1: '#e8e8e8', c2: '#d6d6d6' } },
  // مميزة: السعر بالسنت الأمريكي
  { id: 'night',  name: 'ليل الصحراء', price: 299, pat: { type: 'grad',   c1: '#141a4a', c2: '#6b2fa8', c3: '#ffffff' } },
  { id: 'sunrise',name: 'شروق',        price: 199, pat: { type: 'grad',   c1: '#ff8a3d', c2: '#e8457c', c3: '#ffe3b0' } },
  { id: 'forest', name: 'غابة',        price: 199, pat: { type: 'check',  c1: '#2f7d3a', c2: '#1f5a29', c3: '#9bd46b' } },
  { id: 'neon',   name: 'نيون',        price: 399, pat: { type: 'stripe', c1: '#0d0d14', c2: '#22e6d8', c3: '#e622b8' } },
  { id: 'ember',  name: 'جمر',         price: 349, pat: { type: 'flame',  c1: '#7a0f0f', c2: '#ff5a1f', c3: '#ffd23f' } },
  { id: 'gold',   name: 'ذهبي ملكي',   price: 499, pat: { type: 'border', c1: '#c9a227', c2: '#5a3d00', c3: '#fff2a8' } }
];
function wallet(u) { if (!u.owned) { u.owned = []; u.equipped = null; u.elytra = false; } return u; }
const shopState = u => ({ owned: u.owned, equipped: u.equipped, elytra: u.elytra, payments: !!STRIPE_KEY });

// ===== الدفع عبر Stripe Checkout =====
const STRIPE_KEY = process.env.STRIPE_SECRET_KEY, STRIPE_WH = process.env.STRIPE_WEBHOOK_SECRET;
const SITE = process.env.SITE_URL || 'http://localhost:' + PORT;
async function checkout(ukey, item) {
  const f = new URLSearchParams({
    mode: 'payment', success_url: SITE + '/?paid=' + item.id, cancel_url: SITE + '/?shop=1',
    client_reference_id: ukey, 'metadata[item]': item.id, 'metadata[user]': ukey,
    'line_items[0][quantity]': '1', 'line_items[0][price_data][currency]': 'usd',
    'line_items[0][price_data][unit_amount]': String(item.price),
    'line_items[0][price_data][product_data][name]': 'BlockID cape: ' + item.id
  });
  const r = await fetch('https://api.stripe.com/v1/checkout/sessions', { method: 'POST', body: f,
    headers: { Authorization: 'Bearer ' + STRIPE_KEY, 'Content-Type': 'application/x-www-form-urlencoded' } });
  const d = await r.json();
  if (!r.ok) throw new Error('stripe ' + (d.error && d.error.message));
  return d.url;
}
const rawBody = req => new Promise((ok, no) => { const c = []; let n = 0;
  req.on('data', d => { n += d.length; if (n > 1e6) { no(new Error('too big')); req.destroy(); } else c.push(d); });
  req.on('end', () => ok(Buffer.concat(c))); });
// Stripe يرسل إشعاراً موقّعاً بعد الدفع؛ نتحقق من التوقيع ثم نعطي الكاب
async function stripeWebhook(req, res) {
  const raw = await rawBody(req), sig = String(req.headers['stripe-signature'] || '');
  const t = /t=(\d+)/.exec(sig)?.[1], v1s = [...sig.matchAll(/v1=([a-f0-9]+)/g)].map(m => m[1]);
  const exp = STRIPE_WH && t ? crypto.createHmac('sha256', STRIPE_WH).update(t + '.' + raw).digest('hex') : '';
  const good = exp && Math.abs(Date.now() / 1000 - t) < 300 &&
    v1s.some(v => v.length === exp.length && crypto.timingSafeEqual(Buffer.from(v), Buffer.from(exp)));
  if (!good) return priv(res, 400, { error: 'bad_signature' });
  const ev = JSON.parse(raw);
  if (ev.type === 'checkout.session.completed' && ev.data.object.payment_status === 'paid') {
    const { user, item } = ev.data.object.metadata || {}, u = db.users[user];
    if (u && CATALOG.some(c => c.id === item)) { wallet(u); if (!u.owned.includes(item)) u.owned.push(item); u.equipped = item; saveDB(); }
  }
  priv(res, 200, { received: true });
}

async function shopRoutes(req, res, parts) {
  const route = parts.slice(1).join('/'), POST = req.method === 'POST';
  if (route === 'shop' && !POST) {
    const me = sessionOf(req);
    return priv(res, 200, { catalog: CATALOG, me: me ? shopState(wallet(me.u)) : null }), true;
  }
  if (parts[1] === 'cosmetic' && parts[2]) {   // الكاب المفعّل لحساب ماين كرافت معيّن
    const id = clean(parts[2]);
    const u = Object.values(db.users).find(x => x.mc && x.mc.verified && clean(x.mc.uuid) === id && x.equipped);  // للحسابات الموثّقة فقط
    const item = u && CATALOG.find(c => c.id === u.equipped);
    return priv(res, 200, item ? { item, elytra: !!u.elytra, by: u.username } : { item: null }), true;
  }
  if (!['shop/buy', 'shop/equip'].includes(route)) return false;
  if (!POST) return priv(res, 405, { error: 'method' }), true;
  if (!(req.headers['content-type'] || '').startsWith('application/json')) return priv(res, 415, { error: 'json_only' }), true;
  const body = await readBody(req), me = sessionOf(req);
  if (!me) return priv(res, 401, { error: 'login_required' }), true;
  const u = wallet(me.u);
  if (route === 'shop/buy') {
    const item = CATALOG.find(c => c.id === body.id);
    if (!item) return priv(res, 404, { error: 'no_item' }), true;
    if (u.owned.includes(item.id)) return priv(res, 200, shopState(u)), true;
    if (item.price > 0) {   // مدفوع: نحوّل المستخدم لصفحة الدفع، والكاب يُعطى بعد إشعار Stripe
      if (!STRIPE_KEY) return priv(res, 503, { error: 'payments_off' }), true;
      return priv(res, 200, { url: await checkout(u.username.toLowerCase(), item) }), true;
    }
    u.owned.push(item.id); u.equipped = item.id;
  } else {
    if (body.id !== null && !u.owned.includes(body.id)) return priv(res, 403, { error: 'not_owned' }), true;
    u.equipped = body.id;
    if (typeof body.elytra === 'boolean') u.elytra = body.elytra;
  }
  saveDB();
  return priv(res, 200, shopState(u)), true;
}

function send(res, code, body, type = 'application/json; charset=utf-8') {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'public, max-age=300' });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  const parts = u.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  try {
    if (u.pathname === '/api/stripe/webhook' && req.method === 'POST') return await stripeWebhook(req, res);
    if (parts[0] === 'api' && await shopRoutes(req, res, parts)) return;
    if (parts[0] === 'api' && await accounts(req, res, parts)) return;
    if (parts[0] === 'api' && parts[1] === 'player' && parts[2]) {
      const data = await lookup(parts[2]);
      return data ? send(res, 200, data) : send(res, 404, { error: 'not_found' });
    }
    if (parts[0] === 'api' && (parts[1] === 'skin' || parts[1] === 'cape') && parts[2]) {
      const id = clean(parts[2]);
      if (!/^[0-9a-f]{32}$/.test(id)) return send(res, 400, { error: 'bad_uuid' });
      const png = await texture(id, parts[1].toUpperCase());
      return png ? send(res, 200, png, 'image/png') : send(res, 404, { error: 'no_texture' });
    }
    if (parts[0] === 'api' && parts[1] === 'server' && parts[2]) {
      const st = await serverStatus(parts[2]);
      return st ? send(res, 200, st) : send(res, 400, { error: 'bad_address' });
    }
    if (u.pathname === '/' || u.pathname === '/index.html') {
      return send(res, 200, fs.readFileSync(PAGE), 'text/html; charset=utf-8');
    }
    send(res, 404, { error: 'not_found' });
  } catch (e) {
    console.error(e.message);
    send(res, 502, { error: 'upstream_error' });
  }
}).listen(PORT, () => console.log('BlockID يعمل على http://localhost:' + PORT));

verify.start(MC_PORT, (uuid, name) => {
  let code; do { code = String(crypto.randomInt(100000, 1000000)); } while (codes.has(code));
  for (const [k, v] of codes) if (v.exp < Date.now()) codes.delete(k);
  codes.set(code, { uuid, name, exp: Date.now() + 10 * 60e3 });
  return code;
});
