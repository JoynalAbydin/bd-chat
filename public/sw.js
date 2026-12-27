const CACHE = 'bdchat-v1';
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(['/', '/icon-192.png', '/manifest.webmanifest'])).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x)))).then(() => self.clients.claim()));
});
// নেটওয়ার্ক আগে (নতুন ভার্সন সাথে সাথে আসে), অফলাইনে ক্যাশ
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || u.origin !== location.origin || /^\/(api|socket\.io|admin)/.test(u.pathname)) return;
  e.respondWith(fetch(r).then(res => {
    if (res.ok) { const c = res.clone(); caches.open(CACHE).then(x => x.put(r, c)); }
    return res;
  }).catch(() => caches.match(r).then(m => m || caches.match('/'))));
});
// পুশ নোটিফিকেশন
self.addEventListener('push', e => {
  let d = {}; try { d = e.data.json(); } catch (x) {}
  e.waitUntil((async () => {
    const cl = await clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (cl.some(c => c.visibilityState === 'visible' && c.focused)) return; // অ্যাপ সামনে খোলা — ভেতরেই দেখানো হবে
    await self.registration.showNotification(d.title || 'নতুন মেসেজ', {
      body: d.body || '', icon: '/icon-192.png', badge: '/badge.png',
      tag: d.chatId || 'msg', renotify: true, data: { chatId: d.chatId }
    });
  })());
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const id = e.notification.data && e.notification.data.chatId;
  e.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then(cl => {
    if (cl.length) { cl[0].focus(); cl[0].postMessage({ type: 'open', chatId: id }); return; }
    return clients.openWindow('/?chat=' + encodeURIComponent(id || ''));
  }));
});
