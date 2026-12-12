// Service worker SIAP Aman — cangkang aplikasi offline + muat ulang cepat.
// Strategi: navigasi network-first (cadangan cangkang), aset statis stale-while-revalidate, API network-only.
const CACHE = "siap-aman-v1.17.16";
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
      const copy = r.clone();
      caches.open(CACHE).then((c) => c.put("/", copy));
      return r;
    }).catch(async () => (await caches.match("/")) || new Response("<h1>SIAP Aman</h1><p>Kamu sedang luring dan aplikasi belum tersimpan di perangkat ini. Sambungkan internet lalu muat ulang.</p>", { headers: { "Content-Type": "text/html; charset=utf-8" } })));
    return;
  }
  e.respondWith(caches.match(req).then((hit) => {
    const net = fetch(req).then((r) => {
      if (r && r.ok) { const copy = r.clone(); caches.open(CACHE).then(async (c) => { await c.put(req, copy); const keys = await c.keys(); if (keys.length > 60) await Promise.all(keys.slice(0, keys.length - 60).map((k) => c.delete(k))); }).catch(() => {}); }
      return r;
    }).catch(() => hit);
    return hit || net;
  }));
});
