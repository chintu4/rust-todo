/* Rust Todo service worker.
 *
 * Strategy, deliberately split by resource type:
 *   - navigations: network-first, so a new deploy is picked up immediately,
 *     falling back to the cached shell when offline
 *   - hashed build assets (.wasm, .js, .css with a content hash): cache-first,
 *     because the name changes whenever the bytes do
 *   - everything else: network, then cache
 */

const VERSION = "rust-todo-v5";
const SHELL = [
  "/",
  "/index.html",
  "/manifest.webmanifest",
  "/pwa.js",
  "/qrcode.js",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
];

function isHashedAsset(url) {
  return /-[a-z0-9]{8,}\.(js|wasm|css)$/.test(url.pathname);
}

async function precacheShellAndHashedAssets(cache) {
  await cache.addAll(SHELL).catch(() => {});
  try {
    const res = await fetch("/index.html", { cache: "no-store" });
    if (!res.ok) return;
    await cache.put("/index.html", res.clone());
    const html = await res.text();
    const matches = html.matchAll(/(?:href|src)=["'](?:\.\/|\/)?([^"'\s]+-[a-z0-9]{8,}\.(?:js|wasm|css))["']/gi);
    const assets = [...new Set([...matches].map((m) => "/" + m[1].replace(/^\/+/, "")))];
    if (assets.length > 0) {
      await cache.addAll(assets).catch(() => {});
    }
  } catch {
    // Offline during install: SHELL entries already cached above.
  }
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(VERSION);
      await precacheShellAndHashedAssets(cache);
      await self.skipWaiting();
    })(),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k)));
      await self.clients.claim();
    })(),
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  if (request.mode === "navigate") {
    event.respondWith(
      (async () => {
        try {
          const fresh = await fetch(request);
          const cache = await caches.open(VERSION);
          cache.put("/index.html", fresh.clone());
          return fresh;
        } catch {
          const cache = await caches.open(VERSION);
          return (
            (await cache.match("/index.html")) ??
            (await cache.match("/")) ??
            new Response("offline", { status: 503 })
          );
        }
      })(),
    );
    return;
  }

  if (isHashedAsset(url)) {
    event.respondWith(
      (async () => {
        const cache = await caches.open(VERSION);
        const hit = await cache.match(request);
        if (hit) return hit;
        const fresh = await fetch(request);
        if (fresh.ok) cache.put(request, fresh.clone());
        return fresh;
      })(),
    );
    return;
  }

  event.respondWith(
    (async () => {
      try {
        return await fetch(request);
      } catch {
        const cache = await caches.open(VERSION);
        return (await cache.match(request)) ?? new Response("offline", { status: 503 });
      }
    })(),
  );
});
