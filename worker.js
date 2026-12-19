/* MyICU Worker: เสิร์ฟไฟล์แอป + ส่งแจ้งเตือน (Web Push) ให้ Apps Script
   ต้องตั้ง Secret ใน Cloudflare: VAPID_PRIVATE, PUSH_SECRET */
const VAPID_PUBLIC = 'BLVZdjkfDi3g_84r5rkN1ffQq3vxZpGIusPJCKQ-LPlYsRuWQClxxcJnXqqfWt-MucAgDrH4vWZRJfPNinNtFvE'; /* กุญแจสาธารณะ (ไม่ใช่ความลับ) */
const enc = new TextEncoder();
const b64u = b => { let s = ''; new Uint8Array(b).forEach(c => s += String.fromCharCode(c)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; a.forEach(x => { o.set(x, i); i += x.length; }); return o; };
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}
let VKEY = null;
async function vapidKey(env) {
  if (VKEY) return VKEY;
  const p = unb64u(VAPID_PUBLIC);
  VKEY = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: b64u(p.slice(1, 33)), y: b64u(p.slice(33, 65)), d: env.VAPID_PRIVATE, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return VKEY;
}
async function vapidAuth(env, endpoint) {
  const h = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const c = b64u(enc.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT || 'mailto:admin@example.com' })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, await vapidKey(env), enc.encode(h + '.' + c));
  return 'vapid t=' + h + '.' + c + '.' + b64u(sig) + ', k=' + VAPID_PUBLIC;
}
/* RFC 8291 (aes128gcm) */
async function encrypt(sub, text) {
  const ua = unb64u(sub.p256dh), auth = unb64u(sub.auth);
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const as = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(auth, shared, cat(enc.encode('WebPush: info\0'), ua, as), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(enc.encode(text), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([as.length]), as, ct);
}
async function sendOne(env, sub, text) {
  const r = await fetch(sub.ep, { method: 'POST', headers: { Authorization: await vapidAuth(env, sub.ep), TTL: '86400', Urgency: 'high', 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream' }, body: await encrypt(sub, text) });
  return r.status;
}
const J = (o, st) => new Response(JSON.stringify(o), { status: st || 200, headers: { 'Content-Type': 'application/json' } });
export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (u.pathname === '/api/push') {
      if (req.method !== 'POST') return J({ ok: true, ready: !!(env.VAPID_PRIVATE && env.PUSH_SECRET), VAPID_PRIVATE: !!env.VAPID_PRIVATE, PUSH_SECRET: !!env.PUSH_SECRET });
      let b; try { b = await req.json(); } catch (e) { return J({ error: 'bad json' }, 400); }
      if (!env.PUSH_SECRET || !env.VAPID_PRIVATE) return J({ error: 'ยังไม่ได้ตั้ง Secret VAPID_PRIVATE / PUSH_SECRET ใน Cloudflare' }, 500);
      if (b.secret !== env.PUSH_SECRET) return J({ error: 'PUSH_SECRET ไม่ตรงกับ Code.gs' }, 403);
      const text = JSON.stringify(b.msg || {}), gone = [], err = []; let sent = 0;
      await Promise.all((b.subs || []).slice(0, 500).map(async s => {
        try { const st = await sendOne(env, s, text); if (st === 404 || st === 410) gone.push(s.ep); else if (st >= 200 && st < 300) sent++; else err.push(st); }
        catch (e) { err.push(String(e && e.message || e)); }
      }));
      return J({ ok: true, sent, gone, err });
    }
    return env.ASSETS.fetch(req);
  }
};
