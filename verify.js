// سيرفر التوثيق: سيرفر ماين كرافت مصغّر. اللاعب يدخله، فنتحقق من Mojang أن الحساب له،
// ثم نطرده برسالة فيها رمز من 6 أرقام يكتبه في الموقع.
const net = require('net'), crypto = require('crypto');

const varint = n => { const b = []; do { let t = n & 0x7f; n >>>= 7; if (n) t |= 0x80; b.push(t); } while (n); return Buffer.from(b); };
function readVar(buf, o) { let n = 0, sh = 0, b; do { if (o >= buf.length) return null; b = buf[o++]; n |= (b & 0x7f) << sh; sh += 7; if (sh > 35) throw new Error('bad varint'); } while (b & 0x80); return [n, o]; }
const pkt = (id, data) => { const body = Buffer.concat([varint(id), data]); return Buffer.concat([varint(body.length), body]); };
const mcStr = s => { const b = Buffer.from(s, 'utf8'); return Buffer.concat([varint(b.length), b]); };
const bytes = b => Buffer.concat([varint(b.length), b]);
function readBytes(buf, o) { const [len, p] = readVar(buf, o); return [buf.slice(p, p + len), p + len]; }

// مفتاح RSA يُولَّد عند كل تشغيل، كما تفعل سيرفرات ماين كرافت
const keys = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
const PUB = keys.publicKey.export({ type: 'spki', format: 'der' });
const jwk = keys.privateKey.export({ format: 'jwk' });
const big = s => BigInt('0x' + Buffer.from(s, 'base64url').toString('hex'));
const N = big(jwk.n), D = big(jwk.d);
function modpow(b, e, m) { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }
// فك تشفير RSA PKCS#1 v1.5 يدوياً (بعض إصدارات Node تمنعه في crypto.privateDecrypt)
function rsaDecrypt(c) {
  const m = modpow(BigInt('0x' + c.toString('hex')), D, N);
  const out = Buffer.from(m.toString(16).padStart(256, '0'), 'hex');
  if (out[0] !== 0 || out[1] !== 2) throw new Error('bad padding');
  const z = out.indexOf(0, 2);
  if (z < 10) throw new Error('bad padding');
  return out.slice(z + 1);
}
// بصمة السيرفر بطريقة ماين كرافت (SHA-1 كعدد سالب أو موجب بالست عشري)
function mcHash(...parts) {
  const h = crypto.createHash('sha1'); parts.forEach(p => h.update(p));
  let d = h.digest();
  const neg = d[0] & 0x80;
  if (neg) { d = Buffer.from(d.map(x => ~x & 0xff)); for (let i = d.length - 1; i >= 0; i--) { d[i] = (d[i] + 1) & 0xff; if (d[i]) break; } }
  return (neg ? '-' : '') + d.toString('hex').replace(/^0+/, '');
}

const SESSION = process.env.MOJANG_SESSION || 'https://sessionserver.mojang.com';

function start(port, onVerified) {
  const srv = net.createServer(s => {
    let buf = Buffer.alloc(0), state = 'hs', proto = 0, name = '', token = crypto.randomBytes(4), busy = false;
    s.setTimeout(15000, () => s.destroy());
    s.on('error', () => {});
    const kick = (text, secret) => {
      const p = pkt(0, mcStr(JSON.stringify({ text })));
      s.end(secret ? crypto.createCipheriv('aes-128-cfb8', secret, secret).update(p) : p);
    };
    s.on('data', d => {
      if (busy) return;
      buf = Buffer.concat([buf, d]);
      if (buf.length > 4096) return s.destroy();
      try {
        for (;;) {
          const a = readVar(buf, 0); if (!a) return;
          const [len, o] = a; if (buf.length < o + len) return;
          const body = buf.slice(o, o + len); buf = buf.slice(o + len);
          const [id, p] = readVar(body, 0);
          if (state === 'hs') {
            let q; [proto, q] = readVar(body, p);
            const [hl, q2] = readVar(body, q); const [next] = readVar(body, q2 + hl + 2);
            state = next === 1 ? 'status' : 'login';
          } else if (state === 'status') {
            if (id === 0) s.write(pkt(0, mcStr(JSON.stringify({
              version: { name: 'BlockID', protocol: proto },
              players: { max: 0, online: 0 },
              description: { text: 'BlockID - join to get your verification code' }
            }))));
            else if (id === 1) { s.end(pkt(1, body.slice(p))); return; }
          } else if (state === 'login' && id === 0) {
            const [nl, q] = readVar(body, p); name = body.slice(q, q + nl).toString('utf8');
            const extra = proto >= 766 ? Buffer.from([1]) : Buffer.alloc(0);   // 1.20.5+: يجب التحقق من Mojang
            s.write(pkt(1, Buffer.concat([mcStr(''), bytes(PUB), bytes(token), extra])));
            state = 'enc';
          } else if (state === 'enc' && id === 1) {
            const [encSecret, q] = readBytes(body, p); const [encToken] = readBytes(body, q);
            const secret = rsaDecrypt(encSecret);
            if (secret.length !== 16 || !rsaDecrypt(encToken).equals(token)) return s.destroy();
            busy = true;
            const url = `${SESSION}/session/minecraft/hasJoined?username=${encodeURIComponent(name)}&serverId=${mcHash('', secret, PUB)}`;
            fetch(url).then(r => r.status === 200 ? r.json() : null).then(prof => {
              if (!prof) return kick('Could not verify your account with Mojang. Try again.', secret);
              const code = onVerified(prof.id, prof.name);
              kick(`BlockID verification code: ${code}\nEnter it on the website. Valid for 10 minutes.`, secret);
            }).catch(() => kick('Verification failed. Try again later.', secret));
            return;
          }
        }
      } catch { s.destroy(); }
    });
  });
  srv.listen(port, () => console.log('سيرفر التوثيق يعمل على المنفذ ' + port));
  return srv;
}

module.exports = { start, mcHash };
