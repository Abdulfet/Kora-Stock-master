// =============================================================================
// ኮራ ስቶክ (Kora Stock) — Atomic Network-First Service Worker (sw.js — v51)
// Exact asset manifest matching repository files (Zero 404 / Zero Stale Rollback)
// =============================================================================
// CacheStorage is shared by an origin; a repository-path change creates a new
// service-worker registration. Never reuse or delete another scope's cache.
const SCOPE = new URL(self.registration.scope);
const CACHE_PREFIX = 'korastock-scope:' + encodeURIComponent(SCOPE.href) + ':';
const SHELL_CACHE = CACHE_PREFIX + 'korastock-shell-v51-domain-review';
const CDN_CACHE = CACHE_PREFIX + 'korastock-cdn-v51-domain-review';
const VOICE_CACHE = CACHE_PREFIX + 'korastock-voice-v51';
const INDEX = new URL('./index.html', SCOPE).href;

function safePublic(res, url) {
  if (!res || !res.ok || res.status !== 200 || res.redirected || res.type === 'opaque') return false;
  const path = new URL(url, SCOPE).pathname;
  const type = res.headers.get('content-type') || '';
  if (path.endsWith('/') || path.endsWith('.html')) return /^text\/html\b/i.test(type);
  if (path.endsWith('.js')) return /^(application|text)\/(javascript|ecmascript|x-javascript)\b/i.test(type);
  if (path.endsWith('.css')) return /^text\/css\b/i.test(type);
  if (path.endsWith('.json')) return /^(application\/(manifest\+json|json))\b/i.test(type);
  if (path.endsWith('.svg')) return /^image\/svg\+xml\b/i.test(type);
  if (path.endsWith('.mp3')) return /^audio\/(mpeg|mp3)\b/i.test(type);
  return false;
}
function publicFetch(url) {
  return fetch(url, { cache:'no-store', credentials:'omit', redirect:'manual' });
}
function unavailableStatic(req) {
  // An explicit HTTP error, redirect or wrong MIME is not an offline signal.
  // Never start a cached operational client at a removed/redirected old path.
  if (req.mode === 'navigate') return new Response(
    '<!doctype html><html lang="am"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>KoraStock</title><main><h1>የገጹ አድራሻ አልተረጋገጠም / App address unavailable</h1><p>ያልተላኩ ሥራዎችን አያጥፉ። የአፑን ዳታ አይሰርዙ። የተረጋገጠውን አድራሻ ይጠይቁ።</p><p>Keep unsent records and site data. Ask for the verified address; do not re-enter posted documents or clear this browser.</p></main></html>',
    {status:503,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}});
  return new Response('', {status:503,statusText:'Static resource unavailable'});
}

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
          const absolute = new URL(url, SCOPE).href;
          const res = await publicFetch(absolute);
          if (!safePublic(res, absolute)) throw new Error(`Precache failed: ${url} (${res.status})`);
          await cache.put(absolute, res);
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
            .filter((k) => k.startsWith(CACHE_PREFIX) && k !== SHELL_CACHE && k !== CDN_CACHE && k !== VOICE_CACHE)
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
  if (url.pathname.includes('/voice/') && url.pathname.startsWith(new URL('./voice/', SCOPE).pathname) && url.pathname.endsWith('.mp3')) {
    event.respondWith(
      caches.open(VOICE_CACHE).then((cache) =>
        cache.match(req).then((hit) => {
          if (hit) return hit;
          return publicFetch(req.url).then((res) => {
            if (safePublic(res, req.url)) cache.put(req, res.clone());
            return res;
          }).catch(() => new Response('', { status: 503, statusText: 'Offline' }));
        })
      )
    );
    return;
  }

  // Only explicitly listed static files may be cached.
  if (!SHELL_ASSETS.some(asset=>new URL(asset,SCOPE).pathname===url.pathname)) return;
  // Same-origin App Shell: Strictly Network-First
  event.respondWith(
    publicFetch(req.url)
      .then((res) => {
        if (safePublic(res, req.url)) {
          const copy = res.clone();
          caches.open(SHELL_CACHE).then((cache) => cache.put(req, copy));
        }
        if (!safePublic(res, req.url)) return unavailableStatic(req);
        return res;
      })
      .catch(() => caches.open(SHELL_CACHE).then(async cache => {
        const cached=await cache.match(req.url);
        if (safePublic(cached, req.url)) return cached;
        const shell=req.mode==='navigate'?await cache.match(INDEX):null;
        if (safePublic(shell, INDEX)) return shell;
        return unavailableStatic(req);
      }).catch(() => unavailableStatic(req)))
  );
});
