// 全ファイルを端末に保存し、オフラインで動かす。
// ファイルを変更して公開するときは VERSION を必ず上げること。
const VERSION = 'mfa-app-6';
const FILES = [
  './', 'style.css', 'app.js', 'lib/otp.js', 'lib/vault.js', 'lib/records.js', 'lib/config.js', 'lib/onedrive.js', 'lib/import.js', 'lib/argon2.js',
  'vendor/jsQR.js',
  'manifest.webmanifest', 'icons/icon.svg', 'icons/icon-180.png', 'icons/icon-192.png', 'icons/icon-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(VERSION).then((cache) => (
    cache.addAll(FILES.map((file) => new Request(file, { cache: 'reload' })))
  )));
});
self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys().then((keys) => Promise.all(
    keys.filter((key) => key.startsWith('mfa-app-') && key !== VERSION).map((key) => caches.delete(key)),
  )));
});
self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET' || new URL(event.request.url).origin !== location.origin) return;
  const target = event.request.mode === 'navigate' ? './' : event.request;
  event.respondWith(caches.open(VERSION)
    .then((cache) => cache.match(target))
    .then((hit) => hit ?? fetch(event.request)));
});
