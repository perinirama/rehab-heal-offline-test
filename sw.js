// Keeps a copy of the app itself on the device, so it opens with no internet.
// It never stores or sends form answers. Change VERSION whenever a file changes.
const VERSION = 'rh-offline-test-1';
const FILES = ['./', 'index.html', 'app.js', 'style.css', 'inter.woff2', 'manifest.webmanifest', 'icon-180.png', 'icon-512.png'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(VERSION).then((cache) => cache.addAll(FILES.map((f) => new Request(f, { cache: 'reload' }))))
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith('rh-offline-test-') && k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== location.origin) return;
  if (url.searchParams.has('connection-check')) return; // must reach the real network
  event.respondWith(
    caches.open(VERSION).then(async (cache) => {
      const key = event.request.mode === 'navigate' ? 'index.html' : event.request;
      return (await cache.match(key, { ignoreSearch: true })) || fetch(event.request);
    })
  );
});
