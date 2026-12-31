/* NEXUS-NET service worker 3.6.0: offline for local tools after first load.
   Same-origin GET only. External requests (disclosed tool sends, map tiles,
   heavy-engine downloads) are never intercepted or cached here. */
const CACHE = "nexus-net-3.6.0";
const CORE = ["./", "./index.html", "./manifest.webmanifest", "./icon.svg", "./og-image.svg", "./icon-maskable.svg", "./vendor/dexie/dexie.min.js?v=3.6.0", "./vendor/minisearch/minisearch.min.js?v=3.6.0"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(CORE)).then(() => self.skipWaiting())
  );
});

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SKIP_WAITING") self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return; /* disclosed external sends pass through untouched */
  event.respondWith(
    caches.match(req, { ignoreSearch: false }).then((hit) => {
      const network = fetch(req).then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put(req, copy));
        }
        return res;
      }).catch(() => hit);
      /* stale-while-revalidate: instant offline copy, fresh copy next visit */
      return hit || network;
    })
  );
});
