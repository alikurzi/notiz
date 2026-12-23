/* Notiz – Offline-Speicher für die App selbst (nicht für Notizen) */
const V = 'notiz-v5';
const SHELL = ['./', './index.html', './app.js', './config.js', './manifest.webmanifest', './icon-192.png', './icon-512.png', './icon-maskable.png', './apple-touch-icon.png'];
const LIB = 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.49.4/dist/umd/supabase.js';

self.addEventListener('install', e => {
  e.waitUntil((async () => {
    const c = await caches.open(V);
    await c.addAll(SHELL.map(u => new Request(u, { cache: 'reload' })));
    try { await c.add(new Request(LIB, { mode: 'cors' })); } catch (err) {}
    self.skipWaiting();
  })());
});

self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (k !== V) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET') return;
  if (url.hostname.endsWith('.supabase.co')) return; // Datenbank & Anmeldung nie aus dem Speicher
  // Eigene Dateien: immer zuerst die neueste Version aus dem Netz, offline die gespeicherte
  if (url.origin === location.origin) {
    e.respondWith((async () => {
      const c = await caches.open(V);
      try {
        const r = await fetch(req, { cache: 'no-cache' });
        if (r.ok) c.put(req.mode === 'navigate' ? './index.html' : req, r.clone());
        return r;
      } catch (err) {
        return (await c.match(req.mode === 'navigate' ? './index.html' : req, { ignoreSearch: true })) || Response.error();
      }
    })());
    return;
  }
  // Bibliothek (feste Version) und Schrift: aus dem Speicher
  if (url.hostname === 'cdn.jsdelivr.net' || url.hostname.endsWith('fonts.googleapis.com') || url.hostname.endsWith('fonts.gstatic.com')) {
    e.respondWith((async () => {
      const c = await caches.open(V), hit = await c.match(req);
      if (hit) return hit;
      try { const r = await fetch(req); if (r.ok || r.type === 'opaque') c.put(req, r.clone()); return r; } catch (err) { return Response.error(); }
    })());
  }
});
