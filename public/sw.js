// Service worker SIAP Aman — cangkang aplikasi offline + muat ulang cepat.
// Strategi: navigasi network-first (cadangan cangkang), aset statis stale-while-revalidate, API network-only.
const CACHE = "siap-aman-v1.18.0";
const SHELL = ["/", "/app.js", "/theme.js", "/manifest.webmanifest", "/logo-wordmark.webp", "/logo-wordmark-putih.webp", "/icon-192.png", "/logo-icon.webp"];
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => Promise.all(SHELL.map((u) => c.add(u).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/badge/")) return; // selalu jaringan
  if (req.mode === "navigate") {
    e.respondWith(fetch(req).then((r) => {
      // Hanya cangkang beranda yang boleh menimpa kunci "/" — bukan /r/<id> atau 404.
      if (r && r.ok && url.pathname === "/") { const copy = r.clone(); caches.open(CACHE).then((c) => c.put("/", copy)); }
      return r;
    }).catch(async () => (await caches.match("/")) || new Response("<h1>SIAP Aman</h1><p>Kamu sedang luring dan aplikasi belum tersimpan di perangkat ini. Sambungkan internet lalu muat ulang.</p>", { headers: { "Content-Type": "text/html; charset=utf-8" } })));
    return;
  }
  if (!/\.(js|css|png|webp|svg|ico|webmanifest)$/.test(url.pathname)) return; // robots/sitemap/security.txt selalu segar
  e.respondWith(caches.match(req).then((hit) => {
    const net = fetch(req).then((r) => {
      if (r && r.ok) { const copy = r.clone(); caches.open(CACHE).then(async (c) => { await c.put(req, copy); const keys = await c.keys(); const extra = keys.filter((k) => !SHELL.includes(new URL(k.url).pathname)); if (extra.length > 40) await Promise.all(extra.slice(0, extra.length - 40).map((k) => c.delete(k))); }).catch(() => {}); }
      return r;
    }).catch(() => hit || new Response("", { status: 504 }));
    return hit || net;
  }));
});
