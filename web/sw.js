// NoiseIRC service worker: keeps the app shell available offline.
// Network first (so updates show up), falling back to the cache when offline or slow.
'use strict';
const CACHE = 'noiseirc-v1';
const SHELL = ['/app', '/app/app.css', '/app/app.js', '/app/theme.js', '/manifest.webmanifest',
  '/icons/icon.svg', '/icons/icon-192.png', '/icons/apple-touch-icon.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin || url.pathname.startsWith('/api/')) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const fromNet = fetch(e.request).then(r => {
      if (r.ok) cache.put(e.request, r.clone());
      return r;
    });
    const cached = await cache.match(e.request, { ignoreSearch: true });
    if (!cached) return fromNet;
    const slow = new Promise(res => setTimeout(() => res(cached), 3000));
    try { return await Promise.race([fromNet, slow]); } catch { return cached; }
  })());
});

// The app asks for this before it reloads to update itself.  The normal fallback to the cache on a
// slow network would bring back the old version, so store the new one first: all of it, or nothing.
self.addEventListener('message', e => {
  if (e.data !== 'update') return;
  e.waitUntil(caches.open(CACHE)
    .then(c => c.addAll(SHELL.map(u => new Request(u, { cache: 'reload' }))))
    .then(() => e.ports[0].postMessage(true), () => e.ports[0].postMessage(false)));
});
