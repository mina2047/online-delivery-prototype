/* Serves the locked prototype under app/ from the encrypted vault.json, after a sign-in on index.html.
   The key comes from the sign-in page through IndexedDB; plain pages live only in this worker's memory. */
'use strict';
const DB = "lock-online-delivery-prototype";
const SCOPE = self.registration.scope;
const APP = new URL('app/', SCOPE).href;
const APP_PATH = new URL(APP).pathname;
const TYPES = {
  html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  json: 'application/json; charset=utf-8', svg: 'image/svg+xml', txt: 'text/plain; charset=utf-8',
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', ico: 'image/x-icon', woff2: 'font/woff2',
};
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
  + "font-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; worker-src 'none'; "
  + "object-src 'none'; base-uri 'none'; form-action 'self'";
const BASE_HEADERS = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

let held = { id: '', promise: null };
self.addEventListener('message', (event) => {
  if (event.data === 'forget') held = { id: '', promise: null };
});

const readKey = () => new Promise((resolve) => {
  const req = indexedDB.open(DB, 1);
  req.onupgradeneeded = () => req.result.createObjectStore('k');
  req.onerror = () => resolve(null);
  req.onsuccess = () => {
    const db = req.result;
    try {
      const get = db.transaction('k', 'readonly').objectStore('k').get('current');
      get.onsuccess = () => { db.close(); resolve(get.result || null); };
      get.onerror = () => { db.close(); resolve(null); };
    } catch (e) { db.close(); resolve(null); }
  };
});

async function unlock(rec) {
  const res = await fetch(new URL('vault.json', SCOPE).href, { cache: 'no-cache' });
  if (!res.ok) throw new Error('vault ' + res.status);
  const box = await res.json();
  if (box.salt !== rec.salt) throw new Error('key from another version');
  const key = rec.key || await crypto.subtle.importKey('raw', rec.raw, 'AES-GCM', false, ['decrypt']);
  const zipped = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(box.iv) }, key, bytes(box.ct));
  const text = await new Response(new Blob([zipped]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
  const files = new Map();
  for (const [path, f] of Object.entries(JSON.parse(text).files)) {
    const ext = path.slice(path.lastIndexOf('.') + 1).toLowerCase();
    files.set(path, { type: TYPES[ext] || 'application/octet-stream', html: ext === 'html', body: typeof f.t === 'string' ? f.t : bytes(f.b) });
  }
  return files;
}

async function bundle() {
  const rec = await readKey();
  if (!rec || !(rec.exp > Date.now()) || !(rec.key || rec.raw)) return null;
  const id = rec.stamp + ':' + rec.salt;
  if (held.id !== id || !held.promise) held = { id, promise: unlock(rec).catch(() => null) };
  const mine = held;
  const files = await mine.promise;
  if (!files && held === mine) held = { id: '', promise: null };
  return files;
}

async function serve(req) {
  const url = new URL(req.url);
  if (req.method !== 'GET' && req.method !== 'HEAD') return new Response(null, { status: 405, headers: BASE_HEADERS });
  const files = await bundle();
  if (!files) {
    if (req.mode === 'navigate') {
      const back = 'app/' + url.pathname.slice(APP_PATH.length) + url.search;
      return Response.redirect(new URL('index.html?next=' + encodeURIComponent(back), SCOPE).href, 302);
    }
    return new Response('Locked', { status: 403, headers: Object.assign({ 'Content-Type': TYPES.txt }, BASE_HEADERS) });
  }
  let path = '';
  try { path = decodeURIComponent(url.pathname.slice(APP_PATH.length)); } catch (e) { path = '\u0000'; }
  if (path === '' || path.endsWith('/')) path += 'index.html';
  const file = files.get(path);
  if (!file) return new Response('Not found', { status: 404, headers: Object.assign({ 'Content-Type': TYPES.txt }, BASE_HEADERS) });
  const headers = Object.assign({ 'Content-Type': file.type }, BASE_HEADERS);
  if (file.html) headers['Content-Security-Policy'] = CSP;
  return new Response(req.method === 'HEAD' ? null : file.body, { status: 200, headers });
}

self.addEventListener('fetch', (event) => {
  if (event.request.url.startsWith(APP)) event.respondWith(serve(event.request));
});
