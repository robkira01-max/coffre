// Coffre — service worker : l'application fonctionne hors ligne. Ne met en cache que le code (jamais de données).
const VERSION = 'coffre-v1.4.1';
const SHELL = ['./', 'index.html', 'app.css', 'manifest.webmanifest', 'icon.svg', 'icon-192.png', 'icon-512.png',
  'src/app.js', 'src/crypto.js', 'src/vault.js', 'src/tools.js', 'src/store.js', 'src/assistant.js', 'src/sync.js',
  'vendor/argon2.umd.min.js'];

self.addEventListener('install', (e) => {
  // cache: 'reload' contourne le cache HTTP du navigateur (GitHub Pages : max-age=600). Sans cela, une mise à jour
  // pourrait enregistrer d'anciens fichiers sous la nouvelle version et mélanger deux versions du code.
  e.waitUntil(caches.open(VERSION)
    .then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: 'reload' }))))
    .then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin) return; // HIBP passe directement au réseau
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then((hit) => hit || fetch(e.request)));
});
