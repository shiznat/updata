/* updata service worker — served at /sw.js so its scope covers the whole
   app (a /static/ copy would be scoped to /static/ only).

   Pages: network-first, falling back to the last cached copy when the
   network fails. Static assets: cache-first (style.css is version-queried,
   so every release is automatically a cache-bust). POSTs and /api/ pass
   straight through — live data is never cached.

   Service workers need a secure context: on the plain-HTTP LAN address
   this stays dormant until updata is reached over HTTPS or localhost. */
const VERSION = "updata-v0.48.0";
const SHELL = ["/", "/static/manifest.webmanifest"];

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(VERSION)
      .then((c) => c.addAll(SHELL))
      .catch(() => {})  // a failed shell fetch must not block install
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;  // live data — never cached
  if (url.pathname.startsWith("/static/")) {
    e.respondWith(
      caches.match(req).then((hit) => hit || fetch(req).then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(VERSION).then((c) => c.put(req, copy));
        }
        return res;
      }))
    );
    return;
  }
  e.respondWith(
    fetch(req).then((res) => {
      if (res.ok && res.type === "basic") {
        const copy = res.clone();
        caches.open(VERSION).then((c) => c.put(req, copy));
      }
      return res;
    }).catch(() =>
      caches.match(req).then((hit) =>
        hit || caches.match("/").then((shell) =>
          shell || new Response("updata — offline",
                                { headers: { "Content-Type": "text/plain" } }))))
  );
});