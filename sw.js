const C="erp-v13";const CORE=["./","index.html","manifest.webmanifest","icon.svg"];
const ICONS=["icon-192.png","icon-512.png","icon-maskable-512.png"];
/* icons cached best-effort: a missing icon must never fail SW install */
self.addEventListener("install",e=>e.waitUntil(caches.open(C)
 .then(c=>c.addAll(CORE).then(()=>Promise.all(ICONS.map(u=>c.add(u).catch(()=>{})))))
 .then(()=>self.skipWaiting())));
self.addEventListener("activate",e=>e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==C).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener("fetch",e=>{const u=new URL(e.request.url);
 if(e.request.method!=="GET"||u.pathname.includes("/api/"))return;
 e.respondWith(fetch(e.request).then(r=>{const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp));return r;}).catch(()=>caches.match(e.request,{ignoreSearch:true})));});
