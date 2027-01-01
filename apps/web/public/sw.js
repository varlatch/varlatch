// SPDX-License-Identifier: AGPL-3.0-or-later
// The dashboard's service worker, for phone notifications only (ADR-0082
// Decision 5). It has no fetch handler and caches nothing: pages and secrets
// never pass through it.

const FALLBACK = "/account/machines";

/** Only this dashboard's own pages are ever opened. */
function page(navigate) {
  try {
    const url = new URL(navigate, self.location.origin);
    if (url.origin === self.location.origin) return url.href;
  } catch {
    // Not a URL.
  }
  return new URL(FALLBACK, self.location.origin).href;
}

self.addEventListener("push", (event) => {
  let n = {};
  try {
    n = event.data.json().notification ?? {};
  } catch {
    // A browser wants every push shown, also one it cannot read.
  }
  event.waitUntil(
    self.registration.showNotification(n.title || "A computer asks for more time", {
      body: n.body || "Tap to answer.",
      tag: n.tag,
      lang: n.lang,
      icon: "/brand/icon-192.png",
      data: { page: page(n.navigate) },
    }),
  );
});

// Always a page of its own: one that is open may hold something half typed.
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(self.clients.openWindow(page(event.notification.data?.page)));
});
