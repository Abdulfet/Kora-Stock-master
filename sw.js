// =============================================================================
// ኮራ ስቶክ (Kora Stock) — Atomic Network-First Service Worker (sw.js — v51)
// Exact asset manifest matching repository files (Zero 404 / Zero Stale Rollback)
// =============================================================================
const SHELL_CACHE = 'korastock-shell-v51-workspace-auth-rc1';
const CDN_CACHE = 'korastock-cdn-v51-workspace-auth-rc1';
const VOICE_CACHE = 'korastock-voice-v51';

const SHELL_ASSETS = [
  './',
  './index.html',
  './auth-onboarding.html',
  './auth-entry.js',
  './manifest.json',
  './icon.svg',
  './kora-core.js',
  './kora-auth.js',
  './kora-auth.css',
  './kora-auth-config.js',
  './vendor/supabase.min.js',
  './kora-workspace.js',
  './kora-workspace.css',
  './kora-events.js',
  './kora-grid.js',
  './kora-trade.js',
  './kora-ops.js',
  './kora-admin.js',
  './kora-escrow.js',
  './kora-media-affiliate.js',
  './kora-discovery-engine.js',
  './kora-commerce.js',
  './kora-commerce-pdp.js',
  './kora-freight.js',
  './kora-freight-matcher.js',
  './kora-freight-driver.js',
  './kora-platform.js',
  './kora-doc-engine.js',
  './kora-message-templates.js',
  './kora-comm-hub.js',
  './kora-intelligence.js',
  './kora-design-system.js'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE).then(async (cache) => {
      await Promise.all(
        SHELL_ASSETS.map(async (url) => {
          const res = await fetch(url, { cache: 'no-store' });
          if (!res.ok) throw new Error(`Precache failed: ${url} (${res.status})`);
          await cache.put(url, res);
        })
      );
    })
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => /^korastock-(shell|cdn|voice)-v\d+(?:-|$)/.test(k) && k !== SHELL_CACHE && k !== CDN_CACHE && k !== VOICE_CACHE)
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (!url.protocol.startsWith('http')) return;
  // OAuth/invite callbacks, authorization headers, signed or query-bearing URLs
  // are never put in an origin-wide service-worker cache.
  if (url.search || url.hash || req.headers.has('Authorization') || req.headers.has('apikey')) return;

  // Never cache live API, Auth, RPC, or OSRM Routing calls
  if (
    url.hostname.includes('supabase.co') ||
    url.hostname.includes('project-osrm.org') ||
    url.pathname.includes('/rest/v1/') ||
    url.pathname.includes('/functions/v1/')
  ) {
    return;
  }

  // External CDN libraries & map tiles: Stale-While-Revalidate
  if (url.origin !== self.location.origin) {
    if (!['script','style','font'].includes(req.destination) ||
        !['cdn.jsdelivr.net','cdnjs.cloudflare.com','unpkg.com','fonts.googleapis.com','fonts.gstatic.com'].includes(url.hostname)) return;
    event.respondWith(
      caches.open(CDN_CACHE).then((cache) =>
        cache.match(req).then((hit) => {
          const net = fetch(req)
            .then((res) => { if (res && res.ok) cache.put(req, res.clone()); return res; })
            .catch(() => hit || new Response('', { status: 503, statusText: 'Offline' }));
          return hit || net;
        })
      )
    );
    return;
  }

  // Same-origin Studio Amharic Voice Clips (/voice/*.mp3): Cache-First for <10ms offline tally
  if (url.pathname.includes('/voice/') && url.pathname.startsWith(new URL('./voice/', self.registration.scope).pathname) && url.pathname.endsWith('.mp3')) {
    event.respondWith(
      caches.open(VOICE_CACHE).then((cache) =>
        cache.match(req).then((hit) => {
          if (hit) return hit;
          return fetch(req).then((res) => {
            if (res && res.ok) cache.put(req, res.clone());
            return res;
          }).catch(() => new Response('', { status: 503, statusText: 'Offline' }));
        })
      )
    );
    return;
  }

  // Only explicitly listed static files may be cached.
  if (!SHELL_ASSETS.some(asset=>new URL(asset,self.registration.scope).pathname===url.pathname)) return;
  // Same-origin App Shell: Strictly Network-First
  event.respondWith(
    fetch(req, { cache: 'no-store' })
      .then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(SHELL_CACHE).then((cache) => cache.put(req, copy));
        }
        return res;
      })
      .catch(() =>
        caches.match(req).then((cached) => {
          if (cached) return cached;
          if (req.mode === 'navigate') return caches.match('./index.html');
          return new Response('', { status: 503, statusText: 'Offline' });
        })
      )
  );
});
