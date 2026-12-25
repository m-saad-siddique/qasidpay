// W6: QasidPay service worker. Money must never come from a cache, so the rules are:
//  * navigations: always the network; only when the network fails, show /offline.html
//    (a static page that says you are offline - never a stale balance);
//  * the offline page, its icon and the manifest are the ONLY things precached;
//  * everything else (pages, /api, turbo frames, fetch/XHR, POSTs) is not touched at all:
//    the browser goes to the network as if there were no service worker.
const VERSION = "qasidpay-sw-v1"
const OFFLINE = "/offline.html"
const PRECACHE = [OFFLINE, "/icon.svg", "/icon-192.png"]

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(VERSION).then((c) => c.addAll(PRECACHE)).then(() => self.skipWaiting()))
})

self.addEventListener("activate", (event) => {
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()))
})

self.addEventListener("fetch", (event) => {
  const req = event.request
  if (req.method !== "GET") return
  const url = new URL(req.url)
  if (url.origin !== self.location.origin) return
  if (req.mode === "navigate") {
    event.respondWith(fetch(req).catch(() => caches.match(OFFLINE)))
    return
  }
  if (PRECACHE.includes(url.pathname)) event.respondWith(caches.match(req).then((hit) => hit || fetch(req)))
})
