/* MyICU service worker — แจ้งเตือนเท่านั้น (ไม่เก็บแคช) */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => {
  let d = {}; try { d = e.data ? e.data.json() : {}; } catch (_) { d = { body: e.data && e.data.text() }; }
  e.waitUntil((async () => {
    try { if (d.badge != null && self.navigator.setAppBadge) { d.badge ? await self.navigator.setAppBadge(d.badge) : await self.navigator.clearAppBadge(); } } catch (_) {}
    await self.registration.showNotification(d.title || 'MyICU', { body: d.body || '', tag: d.tag || 'myicu', renotify: true, icon: 'icon-192.png?v=4', badge: 'icon-192.png?v=4', data: { go: d.go || '' } });
  })());
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const go = (e.notification.data || {}).go || '';
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(ws => {
    for (const w of ws) { if ('focus' in w) { w.postMessage({ go }); return w.focus(); } }
    return self.clients.openWindow(new URL('./' + (go ? '?go=' + go : ''), self.registration.scope).href);
  }));
});
