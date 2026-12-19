// The service worker of the locked site. The repository holds only ciphertext (d/*.bin, written by encrypt_site.mjs); with
// the keys a password yields, this worker answers each request of the app with the decrypted file. It alone derives and
// stores the keys (the lock page and owner_unlock.js send it the password), so the format is read in one place, and
// encrypt_site.test.mjs runs this same source in Node. Plaintext is never put into Cache Storage.
'use strict';
const BASE = new URL('./', self.location).href;
const PASS = /^(|index\.html|404\.html|k\.json|sw\.js|d\/.*)$/;   // the lock page and the public files: the network answers
const HOUR = 3600e3, SHORT = 12 * HOUR, LONG = 30 * 24 * HOUR;
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  json: 'application/json', svg: 'image/svg+xml', pdf: 'application/pdf', jpg: 'image/jpeg', png: 'image/png',
  webp: 'image/webp', woff2: 'font/woff2', glb: 'model/gltf-binary', csv: 'text/csv; charset=utf-8', txt: 'text/plain; charset=utf-8' };
const enc = (s) => new TextEncoder().encode(s);
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// ---------------------------------------------------------------- the format (encrypt_site.mjs writes it)
function ownerOnly(path) { return /^drawings\/[^/]+\.pdf$|\.dxf$/i.test(path); }

// One tier's keys from its 32 secret bytes: an AES-256-GCM key and an HMAC key for the file names. Neither is extractable,
// so what is stored on the device can be used but not read back.
async function tierKeys(raw, salt) {
  const base = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
  const part = (info, alg, use) => crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc(info) }, base, alg, false, [use]);
  return { enc: await part('tour/enc', { name: 'AES-GCM', length: 256 }, 'decrypt'),
    name: await part('tour/name', { name: 'HMAC', hash: 'SHA-256', length: 256 }, 'sign') };
}
async function fileName(nameKey, path) {
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', nameKey, enc('name:' + path)));
  return Array.from(mac.subarray(0, 16), (b) => b.toString(16).padStart(2, '0')).join('');
}
async function open(encKey, place, box) {                // box: nonce ‖ ciphertext ‖ tag; a wrong key or a moved file throws
  const alg = { name: 'AES-GCM', iv: box.subarray(0, 12), additionalData: enc(place) };
  return new Uint8Array(await crypto.subtle.decrypt(alg, encKey, box.subarray(12)));
}
async function openFile(encKey, path, box) {             // a Response body: the first plain byte says gzip (1) or raw (0)
  const plain = await open(encKey, path, box);
  return plain[0] ? new Blob([plain.subarray(1)]).stream().pipeThrough(new DecompressionStream('gzip')) : plain.subarray(1);
}
// The password's tier, from k.json: `check` opens with the viewer's key; `wrap` opens with the owner's and holds the
// viewer's secret, so the owner has both. One PBKDF2 run answers for both tiers.
async function unlock(pw, k) {
  const salt = b64(k.salt);
  const base = await crypto.subtle.importKey('raw', enc(pw.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const raw = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: k.iter }, base, 256);
  const mine = await tierKeys(raw, salt);
  try { await open(mine.enc, 'k:check', b64(k.check)); return { viewer: mine }; } catch (e) { /* not the viewer's password */ }
  try { return { viewer: await tierKeys(await open(mine.enc, 'k:wrap', b64(k.wrap)), salt), owner: mine }; } catch (e) { return null; }
}

// ---------------------------------------------------------------- the stored keys: one IndexedDB record, expiry enforced here
function db(op, val) {                                   // get, put or delete the record
  return new Promise((done, bad) => {
    const req = indexedDB.open('tour', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('k');
    req.onerror = () => bad(req.error);
    req.onsuccess = () => {
      const tx = req.result.transaction('k', op === 'get' ? 'readonly' : 'readwrite'), st = tx.objectStore('k');
      const got = op === 'put' ? st.put(val, 'k') : st[op]('k');
      tx.oncomplete = () => { req.result.close(); done(got.result); };
      tx.onerror = tx.onabort = () => bad(tx.error);
    };
  });
}
let mem;                                                 // the record, kept while this worker lives
async function keep(rec) {                               // a browser that refuses storage keeps the keys until the worker stops
  mem = rec;
  await (rec ? db('put', rec) : db('delete')).catch(() => {});
}
async function loadKeys() {
  if (mem === undefined) mem = (await db('get').catch(() => null)) || null;
  if (!mem) return null;
  const now = Date.now();
  if (mem.viewer.exp <= now) await keep(null);
  else if (mem.owner && mem.owner.exp <= now) { delete mem.owner; await keep(mem); }
  return mem;
}
const roleOf = (k) => (k ? (k.owner ? 'owner' : 'viewer') : null);

// ---------------------------------------------------------------- messages from the lock page and owner_unlock.js
async function publicKeys() {
  const r = await fetch(BASE + 'k.json', { cache: 'no-store' });
  if (!r.ok) throw new Error('k.json');
  return r.json();
}
async function onMessage(d) {
  if (d.type === 'lock') { await keep(null); return {}; }
  if (d.type === 'role') {                               // asked by the lock page: keys of a replaced password are dropped
    const k = await loadKeys(), pub = k && await publicKeys().catch(() => null);
    if (pub && k.viewer.id !== pub.check) await keep(null);
    else if (pub && k.owner && k.owner.id !== pub.wrap) { delete k.owner; await keep(k); }
    return { role: roleOf(mem) };
  }
  if (d.type !== 'unlock') return {};
  const pub = await publicKeys(), got = await unlock(String(d.pw), pub);
  if (!got || (d.owner && !got.owner)) return { error: 'bad' };
  const now = Date.now(), old = await loadKeys();
  got.viewer.id = pub.check;
  got.viewer.exp = Math.max(now + (d.remember ? LONG : SHORT), old ? old.viewer.exp : 0);   // the owner's entry never shortens a remembered visit
  if (got.owner) { got.owner.id = pub.wrap; got.owner.exp = now + SHORT; }
  await keep(got);
  return { role: roleOf(got) };
}
self.addEventListener('message', (e) => {
  const port = e.ports[0];
  e.waitUntil(onMessage(e.data || {}).catch(() => ({ error: 'net' })).then((m) => port && port.postMessage(m)));
});

// ---------------------------------------------------------------- requests
const head = (path) => ({ 'Content-Type': TYPES[path.split('.').pop().toLowerCase()] || 'application/octet-stream',
  'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
function tell(msg) {
  self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((all) => all.forEach((c) => c.postMessage(msg)));
}
// shortcut: AES-GCM opens only a complete file, so the app page arrives whole before it is parsed; seal it in chunks if it
// must render while it downloads. Until then the lock page shows this progress.
async function pull(r, report) {
  if (!report || !r.body) return new Uint8Array(await r.arrayBuffer());
  const total = Number(r.headers.get('Content-Length')) || 0, rd = r.body.getReader(), parts = [];
  let got = 0, told = 0;
  for (let c = await rd.read(); !c.done; c = await rd.read()) {
    parts.push(c.value);
    got += c.value.length;
    if (total && got - told >= total / 50) { told = got; tell({ type: 'progress', p: Math.min(99, Math.round(100 * got / total)) }); }
  }
  return new Uint8Array(await new Blob(parts).arrayBuffer());
}
async function serve(path, nav) {
  const k = await loadKeys(), home = () => Response.redirect(BASE, 302);
  if (path === '__role') return new Response(roleOf(k) || '', { status: k ? 200 : 401, headers: head('.txt') });
  if (!k) return nav ? home() : new Response(null, { status: 401 });
  if (path === 'app.html') path = 'index.html';          // here the name index.html belongs to the lock page
  const tiers = [k.viewer, k.owner].filter(Boolean);
  if (ownerOnly(path)) tiers.reverse();
  for (const t of tiers) {
    const r = await fetch(BASE + 'd/' + await fileName(t.name, path) + '.bin');
    if (r.ok) return new Response(await openFile(t.enc, path, await pull(r, nav)), { headers: head(path) });
  }
  if (ownerOnly(path) && !k.owner) return new Response(null, { status: 403 });
  return nav ? home() : new Response(null, { status: 404 });
}
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (e) => {
  const url = e.request.url.split(/[?#]/)[0];
  if (e.request.method !== 'GET' || !url.startsWith(BASE)) return;
  let path;
  try { path = decodeURIComponent(url.slice(BASE.length)).normalize('NFC'); } catch (err) { return; }
  if (PASS.test(path)) return;
  e.respondWith(serve(path, e.request.mode === 'navigate').catch(() => new Response(null, { status: 502 })));
});
