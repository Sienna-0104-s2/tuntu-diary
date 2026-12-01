const CACHE='tuntu-shell-v1';
const FILES=['./','./index.html','./style.css','./app.js','./quotes.js','./manifest.webmanifest','./assets/capybara-rabbit-hero.png','./assets/icons/tuntu.svg','./assets/icons/icon-192.png','./assets/icons/icon-512.png','./vendor/webawesome/theme.css','./vendor/webawesome/dialog.js'];
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(FILES))));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(key=>key.startsWith('tuntu-shell-')&&key!==CACHE).map(key=>caches.delete(key))))));
const STATIC_URLS=new Set(FILES.map(file=>new URL(file,self.registration.scope).href));
self.addEventListener('fetch',event=>{const req=event.request,url=new URL(req.url);if(req.method!=='GET'||url.origin!==self.location.origin||!STATIC_URLS.has(url.href))return;event.respondWith(fetch(req).then(res=>{if(res.ok){let copy=res.clone();caches.open(CACHE).then(cache=>cache.put(req,copy)).catch(()=>{});}return res}).catch(async()=>await caches.match(req)||(req.mode==='navigate'?await caches.match('./index.html'):Response.error())));});
