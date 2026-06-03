// LawPro service worker — minimal app shell cache + network-first for API
// v3 — bumped to flush stale index.html that referenced CDN pdf.js (now local /lib/)
const CACHE = 'lawpro-shell-v3';
const SHELL = ['/', '/index.html', '/manifest.webmanifest'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const url = event.request.url;
  // Skip non-http(s) — blob:, data:, chrome-extension:, etc.
  if (!url.startsWith('http://') && !url.startsWith('https://')) return;
  // API requests → always network
  const u = new URL(url);
  if (u.pathname.startsWith('/api/')) return;
  // Same-origin static GETs only — let the browser handle the rest
  if (u.origin !== self.location.origin) return;
  if (event.request.method !== 'GET') return;
  // Navigation: try network, NO fallback (don't return index.html for non-app navigations)
  if (event.request.mode === 'navigate') {
    // Only intercept navigation to the app shell itself — leave other navigations alone
    if (u.pathname === '/' || u.pathname === '/index.html') {
      event.respondWith(fetch(event.request).catch(() => caches.match('/index.html')));
    }
    return;
  }
  // Static GETs: cache-first then refresh in background
  event.respondWith(
    caches.match(event.request).then(cached => {
      const network = fetch(event.request).then(resp => {
        if (resp && resp.ok) {
          const copy = resp.clone();
          caches.open(CACHE).then(c => c.put(event.request, copy));
        }
        return resp;
      }).catch(() => cached);
      return cached || network;
    })
  );
});
