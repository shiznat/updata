/* updata service worker — served at /sw.js so its scope covers the whole
   app (a /static/ copy would be scoped to /static/ only).

   Pages: network-first with NO stale-shell fallback — when the server
   can't be reached the worker answers with a self-contained can't-connect
   page, so an open PWA off wifi never masquerades as live. Static assets:
   cache-first (style.css is version-queried, so every release is
   automatically a cache-bust). POSTs and /api/ pass straight through —
   live data is never cached.

   Service workers need a secure context: on the plain-HTTP LAN address
   this stays dormant until updata is reached over HTTPS or localhost. */
const VERSION = "updata-v0.73.0";
const SHELL = ["/static/manifest.webmanifest"];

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

/* the can't-connect page — self-contained (no external assets, no cache
   dependency), themed to match the app */
const OFFLINE_PAGE = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#0e1116">
  <title>updata — can't connect</title>
  <style>
    body { margin: 0; min-height: 100vh; display: flex; align-items: center;
      justify-content: center; background: #0e1116; color: #e6e8ec;
      font: 15px/1.5 system-ui, sans-serif; }
    .box { max-width: 420px; padding: 28px; text-align: center; }
    .mark { color: #e8823c; margin-bottom: 14px; }
    h1 { font-size: 22px; margin: 0 0 8px; }
    p { color: #8b94a3; margin: 0 0 20px; }
    button { background: #1c2129; color: #e6e8ec; border: 1px solid #2a3039;
      border-radius: 8px; padding: 9px 22px; font-size: 14px; cursor: pointer; }
    button:hover { border-color: #8b94a3; }
  </style>
</head>
<body>
  <div class="box">
    <svg class="mark" width="40" height="40" viewBox="0 0 64 64" aria-hidden="true">
      <path d="M32 5 L48 24 L16 24 Z" fill="currentColor"/>
      <rect x="16" y="28" width="32" height="8" rx="2.5" fill="currentColor"/>
      <rect x="16" y="40" width="32" height="8" rx="2.5" fill="currentColor" opacity="0.85"/>
      <rect x="16" y="52" width="32" height="8" rx="2.5" fill="currentColor" opacity="0.7"/>
    </svg>
    <h1>Can't connect</h1>
    <p>updata isn't answering at <span id="host"></span>. The server may be
      down or unreachable — nothing on this page is live.</p>
    <button onclick="location.reload()">Try again</button>
  </div>
  <script>document.getElementById("host").textContent = location.host;</script>
</body>
</html>`;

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
  // pages: network-first, and a network failure means the can't-connect
  // page — never a stale shell (it would look interactive but isn't)
  e.respondWith(
    fetch(req).catch(() => new Response(OFFLINE_PAGE,
      { headers: { "Content-Type": "text/html; charset=utf-8" } }))
  );
});
