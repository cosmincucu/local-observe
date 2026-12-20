/* local-observe Console: service worker.
 *
 * Runs on the person's device and does three things:
 *
 *   1. `push`: show a Web Push notification. The browser has already decrypted the
 *      payload (RFC 8291) with the device's own key, so this worker sees only the
 *      text that was meant to be shown.
 *   2. `notificationclick`: open the console at the exact item the notification
 *      names. A press is never a decision. This worker holds no human credential,
 *      so it opens the signed-in view of the request and the page asks the backend
 *      to decide.
 *   3. `fetch`: keep a fallback copy of the static shell so the installed app
 *      opens without a connection.
 */
// Every cache this app owns starts with CACHE_PREFIX. Raise the version when CORE changes.
const CACHE_PREFIX = "lo-console-";
const CACHE = CACHE_PREFIX + "v2";
// The inbox data itself is never cached: every call it makes is under /api/, which the
// fetch handler below passes straight to the network, so a request's text never lands
// in this cache and the views are read fresh whenever the app is opened. The chat's
// messages and its producer route are under /api/ too, for the same reason.
// `/inbox.js`, `/inbox.css`, `/chat.js` and `/chat.css` are deliberately NOT precached,
// for two reasons: with their switch off they answer 404, and `addAll` rejects the whole
// install on a 404, which would break the app this worker exists for; and the injected
// tabs ship hidden, so a cached page whose script no longer loads shows no dead tabs.
const CORE = ["/", "/index.html", "/manifest.webmanifest", "/app.js", "/theme.css", "/theme.js"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(CORE)).then(() => self.skipWaiting()));
});

// Remove only this app's own older caches. Another app on the same origin keeps its caches.
self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

function legacyApprovalUrl(actionToken) {
  // "APPROVE:<id>" / "DENY:<id>" -> "/?legacy_approval=<id>" — a reference to
  // open, never a decision. Anything that is not a bare single-use token opens
  // the console with no pre-selected request.
  const match = /^(APPROVE|DENY):([A-Za-z0-9][A-Za-z0-9_.:-]{0,63})$/.exec(actionToken || "");
  return match ? "/?legacy_approval=" + match[2] : "/";
}

self.addEventListener("push", (event) => {
  let payload;
  try {
    payload = event.data ? event.data.json() : {};
  } catch (e) {
    payload = {};
  }
  const title = payload.title || "Console";
  const body = (payload.body || []).join("\n");
  const actions = payload.actions || [];
  const tag = payload.tag || "lo-console";
  // Approval pushes carry single-use APPROVE/DENY actions. A press of one
  // opens the review below; the token is decided only by the authenticated page.
  const opts = {
    body,
    tag,
    renotify: true,
    icon: "/icons/icon-192.png",
    badge: "/icons/icon-192.png",
    data: { url: safeNotificationUrl(payload.url) },
    actions: actions.map((a) => ({ action: a.action, title: a.title })),
  };
  event.waitUntil(self.registration.showNotification(title, opts));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const action = event.action; // "" (body click) | "APPROVE:<id>" | "DENY:<id>"
  const url = safeNotificationUrl((event.notification.data && event.notification.data.url) || "/");
  if (/^SERVICE_REVIEW:[a-f0-9]{32}$/.test(action)) {
    // A push reference is never approval. Open the authenticated human view.
    event.waitUntil(openOrFocus("/?service_job_plan=" + action.split(":")[1]));
    return;
  }
  if (/^(APPROVE|DENY):/.test(action)) {
    // A notification press is not an approval. This worker cannot authenticate a
    // human, so it opens the authenticated view of the exact request instead of
    // deciding on the phone's behalf.
    event.waitUntil(openOrFocus(legacyApprovalUrl(action)));
    return;
  }
  event.waitUntil(openOrFocus(url));
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  // Nothing under /api/ is ever cached, and this worker holds no credential. A cached
  // answer could show a stale request or replay a press. The check is on the path and
  // not on response headers because a review response can carry a Set-Cookie session,
  // and a cache that kept it would hand a remembered sign-in to whatever else asked
  // for that URL, including after the person signed out.
  if (new URL(event.request.url).pathname.startsWith('/api/')) return;
  // Home first, the stored copy only when home does not answer: a reload or the Refresh
  // button brings the newest version of the app, and the app still opens offline.
  const path = new URL(event.request.url).pathname;
  event.respondWith(
    fetch(event.request).then((response) => {
      if (response && response.ok && CORE.includes(path)) {
        const copy = response.clone();
        caches.open(CACHE).then((c) => c.put(path, copy)).catch(() => {});
      }
      return response;
    }).catch(() => caches.match(event.request)
      .then((hit) => hit || caches.match(path))
      .then((hit) => hit || Response.error()))
  );
});

function safeNotificationUrl(value) {
  try {
    // Same-origin, console root, and one of the known references: an exact chat
    // message, an exact service-job plan, an exact inbox request, or a legacy
    // approval. A notification is allowed to name WHICH thing to open, never where
    // to send a decision — so the only paths worth honouring are these.
    const url = new URL(value || '/', self.location.origin);
    if (url.origin !== self.location.origin) return '/';
    const path = url.pathname === '/' ? '/' + (url.search || '') : '/';
    if (/^\/\?(?:chat=msg_[0-9a-f]{16}|service_job_plan=[0-9a-f]{32}|inbox=req_[0-9a-f]{16})$/
        .test(path)) return path;
    const plan = url.pathname === '/' ? url.searchParams.get('service_job_plan') : null;
    if (/^[a-f0-9]{32}$/.test(plan || '')) return '/?service_job_plan=' + plan;
    const legacy = url.pathname === '/' ? url.searchParams.get('legacy_approval') : null;
    return /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(legacy || '')
      ? '/?legacy_approval=' + legacy : '/';
  } catch (_) { return '/'; }
}

/**
 * Open the console at `path`, or bring the window that already has it to the front.
 * A notification that names an exact message must land on that message, so a window
 * that is already open is moved there rather than left where it was.
 */
async function openOrFocus(path) {
  try {
    if (self.clients && typeof self.clients.matchAll === 'function') {
      const windows = await self.clients.matchAll({type: 'window', includeUncontrolled: true});
      for (const client of windows) {
        if (!client || typeof client.focus !== 'function') continue;
        if (typeof client.navigate === 'function') {
          try { await client.navigate(path); } catch (_) { /* the window may not move */ }
        }
        await client.focus();
        return;
      }
    }
  } catch (_) { /* fall through to a new window */ }
  await self.clients.openWindow(path);
}
