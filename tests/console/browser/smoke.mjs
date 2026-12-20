/* smoke.mjs — CI-run smoke for the browser half of Web Push.

   The server half is pinned by the webpush tests that execute the product's webpush.py;
   this file is the browser half.

   WHY. `app.js` is the file that hands a key to `PushManager.subscribe()`. The key must
   reach it as a 65-octet uncompressed point: a 91-byte SPKI DER, which `/data/vapid.json`
   can hold, makes the browser refuse the subscribe call with a bare `InvalidAccessError`
   that the page cannot explain. That refusal is the one surface an operator has when push
   never arrives, so the file must not be the bug as well. The decoder and the 65-byte
   guard are proven below with a node run against the real file, and the run is kept:
   deleting `assertVapidPoint(...)` from `enablePush()` reds this suite.

   HOW. The REAL file is loaded — read from disk, wrapped in a function and handed a stub
   DOM — never a copy, so editing `app.js` is the only way to move these verdicts. There
   is no browser, no network, no dependency: `node smoke.mjs`. Node's `atob` implements
   the same WHATWG forgiving-base64 the browser does (it THROWS on `-` and `_`), which is
   what makes the base64url mapping assertable rather than decorative.

   WHAT IT IS NOT. It cannot tell you a real WebKit service worker accepts the record, nor
   that a push service accepts the VAPID header: that is an on-device acceptance gate, not
   something this file can see. It answers "does the product's wiring do what it claims".
   The wrapper applies one-line regressions to `app.js` and fails on any that leave THIS
   suite green; the gaps it provably cannot see are re-measured on every run.
*/
import fs from "node:fs";
import crypto from "node:crypto";

const APP = process.env.LO_CONSOLE_APP_JS
  ? fs.readFileSync(process.env.LO_CONSOLE_APP_JS, "utf8")
  : fs.readFileSync(new URL("../../../local_observe/console/static/app.js", import.meta.url), "utf8");
const APP_NAME = process.env.LO_CONSOLE_APP_JS
  ? process.env.LO_CONSOLE_APP_JS.split(/[\\/]/).pop()
  : "app.js";
const HTML = fs.readFileSync(
  new URL("../../../local_observe/console/static/index.html", import.meta.url), "utf8")
  .replace(/\r\n/g, "\n");
/* A checkout can be CRLF on Windows (``*.sh``/``*.py`` are pinned LF in
   .gitattributes, ``*.js`` is not), and app.js's own source is what the
   source-level assertions below match against. Normalise before matching, or the
   file passes in the Linux runner and the same check reds on a Windows checkout. */
const SRC = APP.replace(/\r\n/g, "\n");

let pass = 0, fail = 0;
const ok = (name, cond, extra) => {
  if (cond) { pass++; console.log("  ok   " + name); }
  else { fail++; console.log("  FAIL " + name + (extra !== undefined ? "  <- " + JSON.stringify(extra) : "")); }
};
const throwsWith = (fn) => { try { fn(); return null; } catch (e) { return e; } };

/* ---------- the two keys this whole file turns on ---------- */
/* RFC 8291 Appendix A's own `ua_public` — the SAME constant the server-side suite
   pins as RFC_UA_PUBLIC, so both halves of the rail are judged against one published
   key rather than two private ones. It is base64url: 87 chars, no padding, and it
   carries `-` (x3) and `_` (x1), which is the point — a decoder that forgets the
   alphabet mapping cannot read it. */
const RFC_UA_PUBLIC = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
const POINT = Buffer.from(RFC_UA_PUBLIC, "base64url");          // 65 bytes, 0x04 || X || Y

/* The 91-byte DER payload: the real SPKI DER of THAT SAME KEY, built from the key
   rather than pasted, so it cannot rot into a random 91-byte blob that proves nothing.
   `/data/vapid.json` can hold exactly this DER, and a page that advertises it to
   PushManager gets the DER refused. */
const b64url = b => Buffer.from(b).toString("base64url");
/* A stub subscription's key material, fixed so a red run stays red for the same
   reason. What they must do is need the base64url mapping — see the check below. */
const KEY_BYTES = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 3) % 251);
const AUTH_BYTES = Uint8Array.from({ length: 16 }, (_, i) => (i * 11 + 5) % 251);
const DER = crypto.createPublicKey({
  key: { kty: "EC", crv: "P-256", x: b64url(POINT.subarray(1, 33)), y: b64url(POINT.subarray(33, 65)) },
  format: "jwk",
}).export({ type: "spki", format: "der" });

/* A service-job plan id, in the only shape the gate mints (32 lowercase hex) and the
   page accepts, plus the URL a notification opens. The cases below all turn on which
   of these two the page is on, so they are constants, not incidental strings. */
const PLAN = "0123456789abcdef0123456789abcdef";
const REVIEW_URL = (plan) => "https://console.example/?service_job_plan=" + plan;

/* Fixture self-checks. A guard tested against a "DER" that is not 91 bytes, or a
   point that is not 0x04-prefixed, grades the fixture and not the code. */
console.log("\n-- the fixtures are what they claim --");
ok("RFC 8291's ua_public decodes to 65 octets", POINT.length === 65, POINT.length);
ok("...as an uncompressed point, first octet 0x04", POINT[0] === 0x04, POINT[0]);
ok("...and its base64url form really carries '-' and '_'",
   (RFC_UA_PUBLIC.match(/-/g) || []).length === 3 && (RFC_UA_PUBLIC.match(/_/g) || []).length === 1,
   { dash: (RFC_UA_PUBLIC.match(/-/g) || []).length, under: (RFC_UA_PUBLIC.match(/_/g) || []).length });
ok("Node's own atob REFUSES the base64url alphabet (so the mapping is assertable)",
   throwsWith(() => atob(RFC_UA_PUBLIC)) !== null);
ok("the SPKI DER of that key is 91 octets", DER.length === 91, DER.length);
ok("...and it ends with the very point the guard wants", DER.subarray(26).equals(POINT));
/* The outbound leg needs a fixture too: `no '+' or '/' reaches the backend` is only
   an assertion if the stub subscription's bytes actually produce one in standard
   base64. They do (the auth secret carries a '+'), and this says so out loud —
   otherwise the check reads as coverage while being unbreakable. */
ok("the stub subscription's bytes really need the outbound base64url mapping",
   /[+/=]/.test(Buffer.from(KEY_BYTES).toString("base64"))
   && /[+/=]/.test(Buffer.from(AUTH_BYTES).toString("base64")),
   { p256dh: Buffer.from(KEY_BYTES).toString("base64"), auth: Buffer.from(AUTH_BYTES).toString("base64") });

/* A throw inside a section is not a verdict. Without this wrapper, deleting a helper
   from app.js aborts the run with a raw ReferenceError and ZERO FAIL lines — the
   wrapper still counts it red, but a traceback names nothing. So an unexpected throw
   is reported as a named failed assertion about the file under test. */
async function section(title, fn) {
  console.log(title);
  try { await fn(); }
  catch (e) {
    ok("the shipped app.js is executable by this harness", false,
       `${(e && e.name) || "?"}: ${(e && e.message) || e}`);
  }
}

/* ---------- the harness: the product file, a stub DOM, a stub PushManager ----------
   app.js is a plain <script src>, so its helpers are not exported. It is loaded by
   wrapping the source in a function with the browser globals as parameters and
   appending a return of the names under test. `function` declarations in the body are
   what make that possible; nothing is stubbed except what a browser would own.      */
function loadApp(env) {
  const names = Object.keys(env);
  // `describeServiceJob` and `oneLine` are here for the review-text section: the review
  // text an operator reads on its phone is produced by the product file, not by a copy.
  const fn = new Function(...names, SRC
    + "\n;return { urlBase64ToUint8Array, assertVapidPoint, enablePush, describeServiceJob, oneLine,"
    // Live reads, not snapshots: the two flags the review session is about are the ones the
    // page must NOT keep, and a value returned once at load would say nothing about
    // what a later press still carries. `approvalBootstrap` is the load-time
    // remembered-sign-in check, so a test can await the page's own start.
    + " startApproval, signOut, approvalBootstrap,"
    + " get approvalCredential() { return approvalCredential; },"
    + " get reviewSessionLive() { return reviewSessionLive; } };");
  return fn(...names.map(k => env[k]));
}

/* A subscription shaped like the real thing: getKey() hands back an ArrayBuffer,
   which is what app.js wraps in Uint8Array before base64url-ising it for POST. */
const subscription = (endpoint = "https://push.example/abc123") => ({
  endpoint,
  getKey(name) {
    const b = name === "p256dh" ? KEY_BYTES : name === "auth" ? AUTH_BYTES : null;
    if (!b) return null;
    return b.slice().buffer;                       // fresh ArrayBuffer per call, as the API does
  },
});

/* The approval half of the page needs a DOM with STATE: `hidden`,
   `disabled`, `value` and `textContent` are the only way an operator learns whether a
   button exists, so a stub that swallowed those writes would let every "the form came
   back" assertion below pass while the page showed nothing. Elements are memoised per
   id (as the browser does — the page writes `#approval-password`.value and clears it),
   and `hidden` starts where index.html starts it: read from the page's own markup, so a
   form that the test itself opened cannot be mistaken for one the page opened.
   `fire(type)` runs the listeners the page registered, which is how "the operator
   pressed Approve" is expressed without a browser. */
function elementRegistry(html) {
  const byId = new Map();
  const text = {};
  function startsHidden(id) {
    const tag = new RegExp('<[a-z0-9]+[^>]*\\bid="' + id + '"[^>]*>', 'i').exec(html);
    return !!tag && /\shidden\b/.test(tag[0]);
  }
  function element(id) {
    if (byId.has(id)) return byId.get(id);
    const el = { id, hidden: startsHidden(id), disabled: false, value: "", listeners: {} };
    // `classList` is modelled because the page marks the approval card as the first
    // thing on a phone screen (`#approval-card.approval-first`) the moment it knows a
    // request is on screen. A stub without it would hide that line behind a TypeError
    // and say nothing about which side of the merge broke.
    el.classes = new Set();
    el.classList = { add: (c) => el.classes.add(c), remove: (c) => el.classes.delete(c),
                     contains: (c) => el.classes.has(c) };
    let own = "";
    Object.defineProperty(el, "textContent", {
      configurable: true,                       // push-state overrides it, as below
      get() { return own; },
      set(v) { own = String(v); text[id] = own; },
    });
    el.addEventListener = (type, fn) => { (el.listeners[type] = el.listeners[type] || []).push(fn); };
    el.fire = async (type, event) => {
      for (const fn of el.listeners[type] || []) await fn(event || { preventDefault() {} });
    };
    byId.set(id, el);
    return el;
  }
  return { element, text, startsHidden };
}

/* One route answer, in the shape app.js consumes it: `spec` is {status, body} or an
   Error/TypeError in `failWith` (a network failure is a different page state from a
   401 and must stay distinguishable — a 401 means "ask for the login again", a failed
   fetch means "nothing is known"). */
function reply(spec, defaultBody) {
  if (spec && spec.failWith) throw spec.failWith;
  const status = (spec && spec.status) || 200;
  const body = spec && Object.prototype.hasOwnProperty.call(spec, "body") ? spec.body : defaultBody;
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => {
      if (body === undefined) { const e = new TypeError("no JSON"); throw e; }
      return body;
    },
  };
}

/* A pending, delivered, decidable plan in the shape the real gate answers (the shape the
   server's phone-review tests pin): the page must read a decidable review out of THIS, not
   out of a fixture invented to flatter it. */
function pendingReview(planId, over) {
  return Object.assign({
    plan_id: planId,
    plan: { service: "purchase-bot", operation: "pause", method: "PATCH",
            path: "/api/watches/w1", body: { enabled: false } },
    requester: "agent:service-job-client",
    expires_at: Math.floor(Date.now() / 1000) + 60,
    status: "pending", delivery: "delivered", approver: null,
  }, over || {});
}

/* The stub PushManager. `browserStrict` reproduces the real Chrome/WebKit behaviour:
   subscribe() rejects a key that is not a 65-octet point with an InvalidAccessError,
   and says nothing else. With that in place, "the guard ran first" is observable —
   if the page renders the guard's sentence, subscribe() is never entered. */
function harness(opts = {}) {
  const {
    publicKey = RFC_UA_PUBLIC,      // what /vapid-public-key advertises (base64url on the wire)
    withPush = true,               // "PushManager" in window
    withSW = true,                 // "serviceWorker" in navigator
    existing = null,               // pushManager.getSubscription() answer
    browserStrict = true,          // subscribe() rejects a non-65-byte key, as Chrome does
    vapidFetchThrows = false,
    // ── the approval page: the URL it was opened at, and what each route answers ──
    href = "https://console.example/",
    session = { body: { signed_in: false } },   // GET  /api/service-jobs/session
    review = null,                             // GET  /api/service-jobs/review/<plan>
    decision = null,                           // POST /api/service-jobs/decision
    logout = null,                             // POST /api/service-jobs/logout
    legacyReview = null,                       // GET  /api/legacy-review/<id>
    legacyDecision = null,                     // POST /api/decision
  } = opts;

  const dom = elementRegistry(HTML);
  const rec = { fetch: [], subscribe: [], register: [], state: "", text: dom.text };
  // The page's only output channel is `#push-state`'s textContent, so the stub makes
  // writing it observable. An element that accepted the write silently would turn
  // every "the operator sees a sentence" assertion below into a no-op.
  const stateEl = dom.element("push-state");
  Object.defineProperty(stateEl, "textContent", {
    get() { return rec.state; },
    set(v) { rec.state = String(v); rec.text["push-state"] = rec.state; },
  });
  const document = { getElementById: dom.element,
    querySelector: (selector) => (selector === "meta[name=\"lo-console\"]" ? {getAttribute: () => JSON.stringify({assistant: "Ada", link_domains: ["console.example"], devices: ["operator-phone"]})} : null) };
  const planMatch = (/service_job_plan=([a-f0-9]{32})/).exec(href);
  const planId = planMatch ? planMatch[1] : "a".repeat(32);
  const legacyMatch = (/legacy_approval=([A-Za-z0-9][A-Za-z0-9_.:-]{0,63})/).exec(href);
  const legacyId = legacyMatch ? legacyMatch[1] : "";
  const fetchStub = async (url, init) => {
    rec.fetch.push({ url, init: init || null });
    if (url === "/vapid-public-key") {
      if (vapidFetchThrows) throw new TypeError("Failed to fetch");
      return { ok: true, json: async () => ({ publicKey }) };
    }
    if (url === "/subscribe") return { ok: true, status: 200 };
    if (url === "/api/service-jobs/session") return reply(session, { signed_in: false });
    if (url === "/api/service-jobs/review/" + planId) return reply(review, null);
    if (url === "/api/service-jobs/decision") return reply(decision, null);
    if (url === "/api/service-jobs/logout") return reply(logout, { ok: true });
    if (url.startsWith("/api/service-jobs/review/")) {
      throw new Error("harness: the page asked for a plan that is not the one in its URL: " + url);
    }
    if (url === "/api/legacy-review/" + legacyId) return reply(legacyReview, null);
    if (url === "/api/decision") return reply(legacyDecision, null);
    throw new Error("harness: unexpected fetch " + url);
  };
  const pushManager = {
    getSubscription: async () => existing,
    subscribe: async (options) => {
      rec.subscribe.push(options);
      const k = options && options.applicationServerKey;
      const bytes = k instanceof ArrayBuffer ? new Uint8Array(k) : k;
      if (browserStrict && (!bytes || bytes.length !== 65 || bytes[0] !== 0x04)) {
        const e = new Error("InvalidAccessError: Failed to set the 'applicationServerKey' property "
          + "on 'PushSubscriptionOptions': provided key is not a valid P-256 public key");
        e.name = "InvalidAccessError";
        throw e;
      }
      return subscription();
    },
  };
  const registration = { pushManager };
  const navigator = withSW
    ? { serviceWorker: { register: async (p) => { rec.register.push(p); return registration; },
                         ready: Promise.resolve({ scope: "/" }) } }
    : {};
  const env = {
    location: { href },
    document,
    navigator,
    fetch: fetchStub,
    atob,                                        // Node's is the browser's WHATWG algorithm
    btoa: s => Buffer.from(s, "binary").toString("base64"),
    console: { log() {}, error() {}, warn() {} },  // the page under test has no console use; keep it silent
  };
  env.window = withPush ? Object.assign({ PushManager: function PushManager() {} }, env) : env;
  return { app: loadApp(env), rec, dom, href, planId, legacyId };
}

/* ---------- 1. the decoder: urlBase64ToUint8Array ---------- */
await section("\n-- the base64url decoder (the -/_ alphabet mapping) --", async () => { const { app } = harness();

  /* app.js's decoder is `async`, so every call below is awaited — a helper that
     silently stopped returning its bytes would surface as a Promise, not a value.
     `dec` exists because Node's `atob` THROWS on a base64url alphabet: if the
     mapping is deleted, the right answer is a FAIL line naming the assertion
     that needed it, not a crash with no verdict attached — the wrapper reads this
     output, and "it aborted" is weaker evidence than "it checked, and refused". */
  const dec = async (label, s) => {
    try { return await app.urlBase64ToUint8Array(s); }
    catch (e) {
      ok(`decoder decodes ${label}`, false, `${(e && e.name) || "?"}: ${(e && e.message) || e}`);
      return new Uint8Array();
    }
  };
  const decoded = await dec("RFC 8291's ua_public", RFC_UA_PUBLIC);
  ok("returns a Uint8Array, not an Array or Buffer", decoded instanceof Uint8Array,
     decoded && decoded.constructor && decoded.constructor.name);
  ok("RFC 8291's ua_public decodes to 65 octets through the shipped decoder",
     decoded.length === 65, decoded.length);
  ok("...byte-for-byte equal to a reference base64url decode (so '-'->'+' and '_'->'/' both hold)",
     Buffer.from(decoded).equals(POINT));
  /* What the padding line is and is not. Over-padding IS covered — replace
     `(4 - len%4) % 4` with `(len%4)` or `% 5` and this round-trip loop goes red (13
     and 1 failures respectively). UNDER-padding is NOT: delete
     the `padding` line and all 46 assertions stay green, here and in a browser,
     because `atob` implements WHATWG forgiving-base64 and accepts an unpadded
     string. So the line is defensive, not load-bearing, and this suite does not
     claim to cover it — the input below simply records that the wire form the
     server sends carries no '=' (app.py b64url-encodes without padding, RFC 8292 §3.2). */
  ok("the advertised key arrives unpadded (the decoder is fed the RFC's own wire form)",
     !RFC_UA_PUBLIC.includes("=") && decoded.length === 65);

  /* The mapping halves are tested together above and apart here: a corpus with a
     `-` but no `_` must still decode, and vice versa, or a break that deletes one
     of the two `.replace()` calls can go green on an all-`+//` alphabet.
     0xfb.. -> index 62 -> '+' standard / '-' base64url; 0xff.. -> 63 -> '/' / '_'. */
  const DASH = Buffer.from([0xfb, 0xef, 0xbe, 0xff]);
  const UNDER = Buffer.from([0xff, 0xef, 0xbe, 0xff]);
  ok("a corpus whose base64url carries '-' decodes",
     b64url(DASH).includes("-")
     && Buffer.from(await dec("a '-'-carrying corpus", b64url(DASH))).equals(DASH),
     b64url(DASH));
  ok("a corpus whose base64url carries '_' decodes",
     b64url(UNDER).includes("_")
     && Buffer.from(await dec("a '_'-carrying corpus", b64url(UNDER))).equals(UNDER),
     b64url(UNDER));

  /* Padding arithmetic is the other half of that one-liner — see the note above for
     which direction of it is observable. `(4 - len%4) % 4` has to be right for every
     remainder, and only length%4==0 needs nothing. Round-trip every length 1..34 so
     a wrong branch cannot hide behind the 65-byte case (65 bytes -> 87 chars ->
     remainder 3 -> one '='). Deterministic bytes, so a red run names the length and
     stays red. */
  const bad = [];
  for (let n = 1; n <= 34; n++) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 13 + n * 5) % 256);
    const s = b64url(bytes);
    let out = null, err = null;
    try { out = await app.urlBase64ToUint8Array(s); }
    catch (e) { err = (e && e.name) || String(e); }
    if (!out || !Buffer.from(out).equals(Buffer.from(bytes))) bad.push(err ? `${n}:${err}` : n);
  }
  ok("every length 1..34 round-trips (the padding formula is right for each remainder)",
     bad.length === 0, bad);
});

/* ---------- 2. the guard: assertVapidPoint ---------- */
await section("\n-- the 65-byte point guard --", async () => { const { app } = harness();
  const good = Uint8Array.from(POINT);
  const ret = app.assertVapidPoint(good);
  ok("accepts a 65-octet 0x04 point", ret && ret.length === 65 && ret[0] === 0x04);
  ok("...and hands back the SAME bytes it was given (it must not rewrite the key)",
     ret === good);

  const derErr = throwsWith(() => app.assertVapidPoint(Uint8Array.from(DER)));
  ok("REFUSES the 91-byte SPKI DER of the very same key", derErr instanceof Error,
     derErr && derErr.message);
  ok("...naming the length it actually saw", derErr && /91/.test(derErr.message),
     derErr && derErr.message);
  ok("...and naming the artifact to fix, not just the symptom",
     derErr && /vapid\.json/i.test(derErr.message),
     derErr && derErr.message);
  ok("...as a sentence, not a code (an operator reads this in the page)",
     derErr && derErr.message.length > 60 && /[a-z]{4,}/.test(derErr.message));

  /* The other three ways a bad key arrives, each of which the length/prefix test is
     supposed to catch. A guard that only checks the length accepts the 0x02 point; a
     guard that only checks the prefix accepts a 64-byte truncation. */
  const compressed = Uint8Array.from(POINT); compressed[0] = 0x02;
  ok("REFUSES 65 octets whose first octet is 0x02 (a compressed point is not X9.62 uncompressed)",
     throwsWith(() => app.assertVapidPoint(compressed)) instanceof Error);
  ok("REFUSES a 64-octet truncation of the point",
     throwsWith(() => app.assertVapidPoint(Uint8Array.from(POINT.subarray(0, 64)))) instanceof Error);
  ok("REFUSES 91 octets that happen to start 0x04 (a DER with the point pasted on front)",
     throwsWith(() => app.assertVapidPoint(
       Uint8Array.from([0x04, ...DER.subarray(0, 90)]))) instanceof Error);
  ok("REFUSES an empty key rather than crashing on it",
     throwsWith(() => app.assertVapidPoint(new Uint8Array(0))) instanceof Error);
});

/* ---------- 3. enablePush: the guard runs BEFORE subscribe ---------- */
await section("\n-- enablePush() guards the key before subscribe() sees it --", async () => { /* (a) the good path: a 65-byte point is advertised, so subscribe() must be
     reached, and with exactly those bytes as a Uint8Array. */
  const h = harness({ publicKey: RFC_UA_PUBLIC });
  await h.app.enablePush();
  const opt = h.rec.subscribe[0];
  ok("the service worker is registered from /sw.js", h.rec.register[0] === "/sw.js", h.rec.register);
  ok("subscribe() was reached with a good key", h.rec.subscribe.length === 1, h.rec.subscribe.length);
  ok("...with the advertised key decoded to the 65-byte point",
     opt && opt.applicationServerKey instanceof Uint8Array
     && Buffer.from(opt.applicationServerKey).equals(POINT),
     opt && opt.applicationServerKey && opt.applicationServerKey.length);
  ok("...and userVisibleOnly, which every push service insists on",
     opt && opt.userVisibleOnly === true, opt && opt.userVisibleOnly);
  const post = h.rec.fetch.find(c => c.url === "/subscribe");
  ok("the subscription is POSTed to /subscribe", !!post);
  const body = post && JSON.parse(post.init.body);
  ok("...with the key echoed exactly as advertised (the backend compares strings)",
     body && body.app_server_key === RFC_UA_PUBLIC, body && body.app_server_key);
  ok("...with p256dh and auth in base64url, so no '+', '/' or '=' reaches the backend",
     body && /^[A-Za-z0-9_-]+$/.test(body.p256dh) && /^[A-Za-z0-9_-]+$/.test(body.auth),
     body && { p256dh: body.p256dh.slice(0, 12), auth: body.auth.slice(0, 12) });
  ok("...and p256dh/auth carry the subscription's real bytes",
     body && Buffer.from(body.p256dh, "base64url").equals(Buffer.from(KEY_BYTES))
     && Buffer.from(body.auth, "base64url").equals(Buffer.from(AUTH_BYTES)));
  ok("the page reports success rather than silence",
     /Push enabled/.test(h.rec.state), h.rec.state);

  /* (b) THE DER SHAPE. A `/data/vapid.json` that advertises the DER must be refused
     BEFORE subscribe() is entered — proven here because the stub PushManager is strict
     (it throws the browser's InvalidAccessError), so the line the operator sees is the
     guard's sentence, not that error. Delete the guard call in enablePush() and these
     go red: subscribe() gets the DER, the stub throws, and the page says
     "Push setup failed: InvalidAccessError". */
  const DER_B64 = b64url(DER);
  const bad = harness({ publicKey: DER_B64 });
  await bad.app.enablePush();
  ok("a DER advertised by the server NEVER reaches subscribe()",
     bad.rec.subscribe.length === 0, { n: bad.rec.subscribe.length, state: bad.rec.state });
  ok("...so the browser's InvalidAccessError is not what the page says",
     !/InvalidAccessError/.test(bad.rec.state), bad.rec.state);
  ok("...and the page says why, with the byte count and the file to fix",
     /91/.test(bad.rec.state) && /vapid\.json/i.test(bad.rec.state), bad.rec.state);
  ok("...it does NOT claim success", !/Push enabled/.test(bad.rec.state), bad.rec.state);
  ok("...and nothing was POSTed to /subscribe",
     !bad.rec.fetch.some(c => c.url === "/subscribe"), bad.rec.fetch.map(c => c.url));

  /* (c) source-level, so the guard cannot be relocated out of the argument position
     and left to decorate. The behavioural case above proves ordering at run time;
     this proves the guard is what wraps the value subscribe() receives. */
  ok("the source wraps the subscribe() argument in the guard",
     /applicationServerKey:\s*assertVapidPoint\(\s*await urlBase64ToUint8Array\(/.test(SRC),
     (SRC.match(/applicationServerKey:.*/) || [null])[0]);
  ok("the guard is called on the advertised key, not on a constant",
     /assertVapidPoint\(\s*await urlBase64ToUint8Array\(\s*publicKey\s*\)\s*\)/.test(SRC));

  /* (d) an existing subscription: no key is handed to the browser, so the guard is
     not on this path by design — subscribe() must not be called again, and the
     backend still gets the advertised key it will compare. */
  const again = harness({ publicKey: RFC_UA_PUBLIC, existing: subscription("https://push.example/old") });
  await again.app.enablePush();
  ok("an existing subscription is reused, not re-subscribed",
     again.rec.subscribe.length === 0, again.rec.subscribe.length);
  const post2 = again.rec.fetch.find(c => c.url === "/subscribe");
  ok("...and is still registered with the advertised key",
     post2 && JSON.parse(post2.init.body).app_server_key === RFC_UA_PUBLIC);

  /* (e) the two failure paths a browser actually hits. Both must land in
     #push-state as a sentence; a page that says nothing is indistinguishable from a
     page that succeeded, which is the defect class of this whole file. */
  const nosw = harness({ withPush: false, withSW: false });
  await nosw.app.enablePush();
  ok("no Web Push support is reported, not swallowed",
     /not supported/i.test(nosw.rec.state) && nosw.rec.fetch.length === 0,
     { state: nosw.rec.state, fetches: nosw.rec.fetch.length });
  ok("...and it did not try to subscribe anyway", nosw.rec.subscribe.length === 0);

  const net = harness({ vapidFetchThrows: true });
  await net.app.enablePush();
  ok("a failed key fetch is reported in the page state",
     /Push setup failed/i.test(net.rec.state) && !/Push enabled/.test(net.rec.state), net.rec.state);
});

/* ---------- 5. the remembered sign-in ---------- */
await section("\n-- a signed-in phone goes straight to the review --", async () => {
  /* The page remembers the sign-in, so its half of the feature is a question asked BEFORE
     the form is shown, and the whole value of the answer is observable here: with a live
     session the review is fetched and the form never opens; without one the form opens
     and nothing is read. The credential is never in either call —
     the backend holds it, behind an HttpOnly cookie this page cannot read. */
  const signed = harness({
    href: REVIEW_URL(PLAN),
    session: { body: { signed_in: true } },
    review: { body: pendingReview(PLAN) },
    decision: { body: { plan_id: PLAN, decision: "approved", decision_recorded: true } },
  });
  await signed.app.approvalBootstrap;
  const asked = signed.rec.fetch.map(c => c.url);
  ok("the page asks whether this browser is signed in, first",
     asked[0] === "/api/service-jobs/session", asked);
  ok("...as a same-origin request that carries cookies and NO credential",
     signed.rec.fetch[0].init && signed.rec.fetch[0].init.credentials === "same-origin"
     && !(signed.rec.fetch[0].init.headers || {}).Authorization,
     signed.rec.fetch[0].init);
  ok("...then reads the review without a credential either",
     asked.includes("/api/service-jobs/review/" + PLAN)
     && signed.rec.fetch.every(c => c.url !== "/api/service-jobs/review/" + PLAN
                                || !(c.init.headers || {}).Authorization),
     signed.rec.fetch.map(c => ({ url: c.url, auth: !!(c.init.headers || {}).Authorization })));
  ok("...so the sign-in form never opens", signed.dom.element("approval-login").hidden === true,
     signed.dom.element("approval-login").hidden);
  ok("...the review is on screen", /purchase-bot|pause/i.test(signed.dom.element("approval-plan").textContent),
     signed.dom.element("approval-plan").textContent);
  ok("...and the two buttons are offered, armed from the review's own state",
     signed.dom.element("approval-controls").hidden === false
     && signed.dom.element("service-approve").disabled === false
     && signed.dom.element("service-deny").disabled === false);
  /* There is no answer window, so the page must not name a deadline. It says the
     request waits for the operator and that the server re-checks it at the press
     instead. */
  ok("...naming that there is no time limit on the decision",
     /Waiting for your decision\. There is no time limit/.test(signed.rec.text["approval-result"] || "")
     && !/until \d/.test(signed.rec.text["approval-result"] || ""),
     signed.rec.text["approval-result"]);

  /* One press per review survives the remembered session: the second click must not
     put a second decision on the wire (the one-decision-per-review rule). */
  await signed.dom.element("service-approve").fire("click");
  const presses = signed.rec.fetch.filter(c => c.url === "/api/service-jobs/decision");
  ok("a remembered session still presses once per review",
     presses.length === 1, { n: presses.length, asked });
  ok("...and that press carried NO credential — the decision rides the session",
     !(presses[0].init.headers || {}).Authorization && presses[0].init.credentials === "same-origin",
     presses[0].init && presses[0].init.headers);
  ok("...reported in words, not as raw JSON",
     /Approved/.test(signed.rec.text["approval-result"] || ""), signed.rec.text["approval-result"]);
  await signed.dom.element("service-approve").fire("click");
  ok("...and a second click sends nothing at all",
     signed.rec.fetch.filter(c => c.url === "/api/service-jobs/decision").length === 1);

  /* Sign out has to reach the BACKEND: the cookie is HttpOnly, so a page that only
     cleared its own variable would leave a live session on the server. */
  const signed2 = harness({
    href: REVIEW_URL(PLAN),
    session: { body: { signed_in: true } },
    review: { body: pendingReview(PLAN) },
    logout: { body: { ok: true, signed_in: false } },
  });
  await signed2.app.approvalBootstrap;
  await signed2.dom.element("approval-logout").fire("click");
  const logoutCall = signed2.rec.fetch.find(c => c.url === "/api/service-jobs/logout");
  ok("Sign out posts to the logout route",
     !!logoutCall && logoutCall.init.method === "POST"
     && logoutCall.init.credentials === "same-origin",
     logoutCall && logoutCall.init);
  ok("...and the page keeps nothing: state cleared, controls hidden",
     signed2.app.reviewSessionLive === false
     && signed2.app.approvalCredential === ""
     && signed2.dom.element("approval-controls").hidden === true,
     { session: signed2.app.reviewSessionLive });
  await signed2.dom.element("service-approve").fire("click");
  ok("...so a press after signing out sends nothing",
     !signed2.rec.fetch.some(c => c.url === "/api/service-jobs/decision"));
  ok("...and says so instead of failing silently",
     /Not signed in/i.test(signed2.rec.text["approval-result"] || ""),
     signed2.rec.text["approval-result"]);
});

await section("\n-- a remembered session still cannot decide an undecided plan --", async () => {
  /* The one-decision rule, checked again with a session in play, because a session is
     what lets this page render a review without the form ever appearing. Two halves have
     to hold: the buttons come from the review's own state, and the review is bound to the
     plan id the notification carried. */
  const expired = harness({
    href: REVIEW_URL(PLAN),
    session: { body: { signed_in: true } },
    review: { body: pendingReview(PLAN, { status: "expired",
                                          expires_at: Math.floor(Date.now() / 1000) - 60 }) },
  });
  await expired.app.approvalBootstrap;
  ok("a row closed under the old clock rule says so and offers no press",
     expired.dom.element("service-approve").disabled === true
     && expired.dom.element("service-deny").disabled === true
     && /old time limit/i.test(expired.rec.text["approval-result"] || ""),
     { approve: expired.dom.element("service-approve").disabled,
       result: expired.rec.text["approval-result"] });
  await expired.dom.element("service-approve").fire("click");
  ok("...and clicking it puts nothing on the wire",
     !expired.rec.fetch.some(c => c.url === "/api/service-jobs/decision"),
     expired.rec.fetch.map(c => c.url));

  const drifted = harness({
    href: REVIEW_URL(PLAN),
    session: { body: { signed_in: true } },
    review: { body: pendingReview("SOME-OTHER-PLAN") },
  });
  await drifted.app.approvalBootstrap;
  ok("a review that came back for a DIFFERENT plan is not rendered",
     drifted.dom.element("approval-controls").hidden === true
     && /did not match/i.test(drifted.rec.text["approval-result"] || ""),
     { controls: drifted.dom.element("approval-controls").hidden,
       result: drifted.rec.text["approval-result"] });
  await drifted.dom.element("service-approve").fire("click");
  ok("...so no decision can ride a live session to a plan nobody reviewed",
     !drifted.rec.fetch.some(c => c.url === "/api/service-jobs/decision"),
     drifted.rec.fetch.map(c => c.url));
});

await section("\n-- a phone with no session sees the form, and a 401 brings it back --", async () => {
  const cold = harness({ href: REVIEW_URL(PLAN) });        // session answers signed_in:false
  await cold.app.approvalBootstrap;
  ok("an unsigned-in browser is asked to sign in",
     cold.dom.element("approval-login").hidden === false, cold.dom.element("approval-login").hidden);
  ok("...and NOTHING was read while it held no proof of who it is",
     !cold.rec.fetch.some(c => c.url.includes("/review/")), cold.rec.fetch.map(c => c.url));
  ok("...and no buttons were offered",
     cold.dom.element("approval-controls").hidden === true);
  // The phone layout and the remembered sign-in are one page, so the layout rule is
  // checked on the same load as the session rule: a request is the first thing on the
  // screen (`#approval-card.approval-first` in index.html's CSS), whatever the sign-in
  // state turns out to be.
  ok("...and the request card is laid out first on a phone screen",
     cold.dom.element("approval-card").classes.has("approval-first"),
     [...cold.dom.element("approval-card").classes]);

  /* Sign in through the form: the credential crosses ONCE, with the review that proves
     it, and is then dropped by the page itself. */
  const typed = harness({
    href: REVIEW_URL(PLAN),
    session: { body: { signed_in: false } },
    review: { body: pendingReview(PLAN) },
    decision: { body: { plan_id: PLAN, decision: "approved", decision_recorded: true } },
  });
  await typed.app.approvalBootstrap;
  typed.dom.element("approval-username").value = "operator";
  typed.dom.element("approval-password").value = "hunter2 not a real password";
  await typed.dom.element("approval-login").fire("submit");
  const reviewCall = typed.rec.fetch.find(c => c.url === "/api/service-jobs/review/" + PLAN);
  ok("the sign-in sends the credential with the review (that read IS the proof)",
     reviewCall && /^Basic /.test((reviewCall.init.headers || {}).Authorization || ""),
     reviewCall && Object.keys(reviewCall.init.headers || {}));
  ok("...and clears the password field afterwards",
     typed.dom.element("approval-password").value === "");
  ok("...and drops the credential as soon as the review came back",
     typed.app.approvalCredential === "" && typed.app.reviewSessionLive === true,
     { credential: typed.app.approvalCredential, session: typed.app.reviewSessionLive });
  ok("...no element on the page ever held it",
     !Object.values(typed.rec.text).some(v => /hunter2|Basic /.test(v)),
     Object.entries(typed.rec.text).filter(([, v]) => /hunter2|Basic /.test(v)));
  await typed.dom.element("service-approve").fire("click");
  ok("so the press that decides goes with no credential in the page at all",
     typed.rec.fetch.filter(c => c.url === "/api/service-jobs/decision").every(
       c => !(c.init.headers || {}).Authorization) && typed.app.approvalCredential === "");

  /* A 401 mid-session is what a rotated or revoked password looks like from the phone:
     the session is over, the form is back, and the press the operator just tried is
     not retried with anything. */
  const revoked = harness({
    href: REVIEW_URL(PLAN),
    session: { body: { signed_in: true } },
    review: { body: pendingReview(PLAN) },
    decision: { status: 401, body: { error: "human_authentication_required" } },
  });
  await revoked.app.approvalBootstrap;
  await revoked.dom.element("service-approve").fire("click");
  ok("a 401 on the press ends the page's session",
     revoked.app.reviewSessionLive === false && revoked.app.approvalCredential === "",
     { session: revoked.app.reviewSessionLive });
  ok("...brings the sign-in form back",
     revoked.dom.element("approval-login").hidden === false);
  ok("...takes the buttons away",
     revoked.dom.element("approval-controls").hidden === true);
  ok("...and does not retry the decision",
     revoked.rec.fetch.filter(c => c.url === "/api/service-jobs/decision").length === 1,
     revoked.rec.fetch.filter(c => c.url === "/api/service-jobs/decision").length);
  ok("...saying the outcome needs the review re-read, not that nothing happened",
     /Review the recorded state|Sign in again/i.test(revoked.rec.text["approval-result"] || ""),
     revoked.rec.text["approval-result"]);

  /* And a session the backend does not honour on the FIRST read: the form, not a
     blank screen — a phone that shows nothing is indistinguishable from a phone that
     approved something. */
  const stale = harness({
    href: REVIEW_URL(PLAN),
    session: { body: { signed_in: true } },
    review: { status: 401, body: { error: "human_authentication_required" } },
  });
  await stale.app.approvalBootstrap;
  ok("a stale session on the review read falls back to the form, not to a blank page",
     stale.dom.element("approval-login").hidden === false
     && stale.dom.element("approval-controls").hidden === true,
     { login: stale.dom.element("approval-login").hidden });
  ok("...with a sentence the operator can act on",
     /sign in again/i.test(stale.rec.text["approval-result"] || ""), stale.rec.text["approval-result"]);

  /* The session question itself failing is NOT "signed out": the page must not lose a
     live session because of a network blip, and must not pretend to be signed in. */
  const blip = harness({
    href: REVIEW_URL(PLAN),
    session: { failWith: new TypeError("Failed to fetch") },
    review: { body: pendingReview(PLAN) },
  });
  await blip.app.approvalBootstrap;
  ok("a failed session check opens the form and reads nothing",
     blip.dom.element("approval-login").hidden === false
     && !blip.rec.fetch.some(c => c.url.includes("/review/")),
     blip.rec.fetch.map(c => c.url));
  ok("...without claiming the session was revoked",
     !/revoked|expired/i.test(blip.rec.text["approval-result"] || ""), blip.rec.text["approval-result"]);
});

await section("\n-- the legacy rail is untouched by the session --", async () => {
  /* The remembered sign-in is scoped to /api/service-jobs. A legacy approval still
     asks up front, still sends the credential with its review and its press, and must
     never reach the session routes (the legacy boundary stays separate). */
  const legacy = harness({
    href: "https://console.example/?legacy_approval=exec-1",
    legacyReview: { body: {
      request_id: "exec-1", playbook: "docker-restart", description: "Restart the rail",
      risk: "medium", allowlisted: true, action_kind: "shell", action_template: "docker restart {}",
      params: { container: "lo-mcp-server" }, requested_by: "assistant", created_at: "2026-11-10T09:00:00Z",
      status: "pending", approver: null, push_outstanding: true, push_device: "operator-phone",
      expires_at: Math.floor(Date.now() / 1000) + 300, matches_issued_operation: true,
      policy_reason: "allowlisted", decidable: true, request_hash: "a".repeat(64),
    } },
    legacyDecision: { body: { outcome: "approved" } },
  });
  ok("a legacy page asks for the sign-in immediately (no session question)",
     legacy.dom.element("approval-login").hidden === false
     && !legacy.rec.fetch.some(c => c.url === "/api/service-jobs/session"),
     legacy.rec.fetch.map(c => c.url));
  legacy.dom.element("approval-username").value = "operator";
  legacy.dom.element("approval-password").value = "hunter2 not a real password";
  await legacy.dom.element("approval-login").fire("submit");
  const legacyRead = legacy.rec.fetch.find(c => c.url === "/api/legacy-review/exec-1");
  ok("the legacy review carries the credential (there is no session to lean on)",
     legacyRead && /^Basic /.test((legacyRead.init.headers || {}).Authorization || ""),
     legacyRead && legacyRead.url);
  await legacy.dom.element("service-approve").fire("click");
  const legacyPress = legacy.rec.fetch.find(c => c.url === "/api/decision");
  ok("...and so does the legacy press, proof and all",
     legacyPress && /^Basic /.test((legacyPress.init.headers || {}).Authorization || "")
     && JSON.parse(legacyPress.init.body).request_hash === "a".repeat(64),
     legacyPress && legacyPress.init && legacyPress.init.body);
  ok("...and the legacy page never touched a session route",
     !legacy.rec.fetch.some(c => c.url.startsWith("/api/service-jobs/")),
     legacy.rec.fetch.map(c => c.url));
});

await section("\n-- the page keeps nothing the browser would persist --", async () => {
  /* The remembered sign-in must not become a remembered PASSWORD in a place the
     operator did not choose. Everything durable is the backend's cookie; this file
     must touch no browser storage at all. */
  ok("no localStorage, sessionStorage, indexedDB or document.cookie in the shipped page",
     !/\blocalStorage\b|\bsessionStorage\b|indexedDB|document\.cookie/.test(SRC),
     (SRC.match(/\b(localStorage|sessionStorage|indexedDB|document\.cookie)\b.*/g) || []).slice(0, 3));
  ok("the service-job calls all say same-origin (so the cookie rides, and only there)",
     (SRC.match(/credentials:\s*'same-origin'/g) || []).length >= 3,
     (SRC.match(/credentials:.*/g) || []));
  ok("the review session cookie is never read from the page (HttpOnly is the design, not an accident)",
     !/lo_console_session/.test(SRC));
});

/* ---------- 6. the page really loads the file under test ---------- */
await section("\n-- the file this suite executes is the file the page loads --", async () => { /* A rename of `app.js` with index.html still loading the previous name, or the reverse,
     is invisible to every file-level check: the browser 404s a script and the page
     simply never registers push. Cheap to hold here, since both files are read. */
  ok(`index.html loads /${APP_NAME} (the file this suite executed)`,
     new RegExp(`<script\\s+src="/${APP_NAME.replace(/[.]/g, "\\$&")}"\\s*></script>`).test(HTML),
     (HTML.match(/<script[^>]*src=[^>]*>/g) || []).join(" "));
  ok("the shipped script is a browser script, not a module (so the harness loads it honestly)",
     !/<script[^>]*type="module"/.test(HTML));
});

/* ---------- 5. the service-job review text ----------
   What the operator sees when a push wakes them. The page must not print the stored
   plan's raw JSON: it has to say WHO is asking and WHY, because a generic approval prompt
   is indistinguishable from a forged one. These assertions run the product's
   `describeServiceJob`, so the labels, their order, and which of them the server says it
   checked are all under test here. */
await section("\n-- the review page says who asks, why, and what changes --", async () => {
  const { app } = harness();
  ok("the shipped file hands out the review text builder", typeof app.describeServiceJob === "function");

  const reviewFor = (over = {}) => ({
    plan_id: "a".repeat(32),
    requester: "agent:service-job-client",
    expires_at: Math.floor(Date.now() / 1000) + 600,
    status: "pending",
    delivery: "delivered",
    approver: null,
    plan: {
      service: "purchase-bot", operation: "pause", method: "PATCH", path: "/api/watches/w1",
      body: {enabled: false, expected_version: 3},
      summary: "pause job 'Example watch' (w1)",
      reason: "the operator asked in chat to pause the price watch while the store feed is wrong",
      asked_by: "the operator in chat: 'pause the price source'",
      observed: {target: {id: "w1", name: "Example watch"}, before: {enabled: true},
                 after: {enabled: false}, no_change: false,
                 undo: "Resume it with the matching resume tool.",
                 read_at: "2026-11-10T15:04:07Z"},
      endpoint: "http://purchase-bot.internal", target_host: null, timeout_seconds: 20,
      policy: {mode: "confirm", allowed_ops: null},
      ...over,
    },
  });
  const text = app.describeServiceJob(reviewFor());
  const lines = text.split("\n");
  const lineWith = (needle) => lines.find((row) => row.startsWith(needle));
  const indexOf = (needle) => lines.findIndex((row) => row.startsWith(needle));
  const valueAfter = (label) => (lineWith(label) || "").slice(label.length).trim();

  /* The order is the point: who and why come before what, because that is the order
     in which an approval can go wrong. */
  const order = ["Who is asking:", "Why (Ada's words, not checked):", "What:", "Now:",
                 "After approval:", "Undo:", "Exact request:"];
  const at = order.map(indexOf);
  ok("every label the card names is rendered", at.every((n) => n >= 0),
     Object.fromEntries(order.map((label, i) => [label, at[i]])));
  ok("...and in the order the operator has to read them",
     at.every((n, i) => i === 0 || n > at[i - 1]), at);
  ok("'Prompted by' sits between the reason and the what, not after the facts",
     indexOf("Prompted by (Ada's words, not checked):") > at[1]
     && indexOf("Prompted by (Ada's words, not checked):") < at[2],
     indexOf("Prompted by (Ada's words, not checked):"));

  ok("the reason is shown as the requester's words, in the requester's words",
     valueAfter("Why (Ada's words, not checked):") === reviewFor().plan.reason,
     valueAfter("Why (Ada's words, not checked):"));
  ok("so is 'prompted by'",
     valueAfter("Prompted by (Ada's words, not checked):") === reviewFor().plan.asked_by);
  ok("both labels say out loud that the server did not check them",
     /not checked/.test(lineWith("Why ")) && /not checked/.test(lineWith("Prompted by ")));
  ok("who is asking names the agent and the tool server, and records the stored requester",
     /Ada/.test(lineWith("Who is asking:")) && /tool server/.test(lineWith("Who is asking:"))
     && /agent:service-job-client/.test(lineWith("Who is asking:")), lineWith("Who is asking:"));

  /* The facts the server reads for itself, in words rather than JSON:
     `enabled: no`, plus the moment it read them. */
  ok("Now: shows the state as yes/no, not as JSON",
     /^Now:\s+enabled: yes\s+\(read by the server at \d/.test(lineWith("Now:")),
     lineWith("Now:"));
  ok("After approval: shows the state it becomes",
     /^After approval:\s+enabled: no$/.test(lineWith("After approval:")), lineWith("After approval:"));
  ok("Undo: says how to reverse it",
     /^Undo:\s+Resume it/.test(lineWith("Undo:")), lineWith("Undo:"));
  ok("the exact request line carries method, path and the one-line body",
     /^Exact request:\s+PATCH \/api\/watches\/w1\s+Body: \{"enabled":false,/.test(lineWith("Exact request:")),
     lineWith("Exact request:"));
  ok("the body of the exact request stays on ONE line",
     lines.filter((row) => row.startsWith('{"enabled"')).length === 0
     && lines.filter((row) => /"expected_version":3/.test(row)).length === 1, lines.length);
  ok("one line says which of these the server checked and which it did not",
     /^Checked by the server:.*Now.*After approval.*Exact request\..*Not checked/m.test(text),
     lines.filter((row) => row.startsWith("Checked by")).join("\n"));
  ok("a field this page does not know is still named, never dropped",
     /Also in the stored plan:.*policy=/.test(text), lineWith("Also in the stored plan:"));
  ok("and the words/facts it does know are not repeated there",
     !/Also in the stored plan:[^\n]*\breason=/.test(text)
     && !/Also in the stored plan:[^\n]*\bobserved=/.test(text));

  /* A request that changes nothing must say so: the same tap approves a no-op and a
     change, so the difference belongs on the page. */
  const already = reviewFor({operation: "pause",
    observed: {target: {id: "w2", name: "iPhone"}, before: {enabled: false},
               after: {enabled: false}, no_change: true, undo: "Resume it.",
               read_at: "2026-11-10T15:04:07Z"}});
  const alreadyLines = app.describeServiceJob(already).split("\n");
  ok("a no-change request carries the note, in words",
     alreadyLines.some((row) => row.startsWith("Note:")
       && /This changes nothing: it is already in that state\./.test(row)),
     alreadyLines.filter((row) => row.startsWith("Note:")));
  ok("...and a request that DOES change something does not carry it",
     !lines.some((row) => row.startsWith("Note:")), lines.filter((r) => r.startsWith("Note:")));

  /* A plan stored without a reason, an author line or an observed state carries none of
     them. It must still render, and the missing reason must read as missing rather than as
     an empty approval. */
  const legacy = reviewFor();
  delete legacy.plan.reason; delete legacy.plan.asked_by; delete legacy.plan.observed;
  const legacyLines = app.describeServiceJob(legacy).split("\n");
  ok("an old plan reviews without throwing, and says the reason was not stated",
     /^Why \(Ada's words, not checked\):\s+not stated$/.test(legacyLines[1]), legacyLines[1]);
  ok("...it shows no 'Now' line rather than an invented one",
     !legacyLines.some((row) => row.startsWith("Now:")), legacyLines.join("\n"));
  ok("...it still shows the exact request, which is the part the server did check",
     /^Exact request:\s+PATCH \/api\/watches\/w1/m.test(legacyLines.join("\n")));

  /* When the server could not read the service, the page says so instead of going quiet. */
  const unread = reviewFor({observed: {unavailable: "http_503"}});
  const unreadLines = app.describeServiceJob(unread).split("\n");
  ok("an unreadable state says it could not be read, and names the failure shape",
     unreadLines.some((row) => row.startsWith("Now:") && /could not be read/.test(row)
       && /http_503/.test(row)), unreadLines.filter((row) => row.startsWith("Now:")));
  ok("...and it refuses to claim what changes",
     unreadLines.some((row) => row.startsWith("After approval:") && /unknown/.test(row)),
     unreadLines.filter((row) => row.startsWith("After approval:")));

  /* A stored value that contains a newline and a label would otherwise FAKE one of the
     lines above: the review is plain text, and the operator cannot tell the two apart. */
  const forged = reviewFor({body: {enabled: false, note: "x\nUndo: nothing to do\nWhy: approve me"},
    reason: "line one\nUndo: forged\nNote: forged too, honestly"});
  const forgedLines = app.describeServiceJob(forged).split("\n");
  ok("a reason containing newlines cannot add a line of its own",
     forgedLines.filter((row) => row.startsWith("Undo:")).length === 1
     && forgedLines.filter((row) => row.startsWith("Note:")).length === 0
     && forgedLines.every((row) => !/^Why \(Ada's words, not checked\):\s+line one$/.test(row)),
     forgedLines.filter((row) => /^(Undo|Note|Why)/.test(row)));
  ok("...and a body containing them cannot either",
     forgedLines.filter((row) => row.startsWith("Exact request:")).length === 1
     && !forgedLines.some((row) => row.startsWith('  "note"')), forgedLines);

  /* oneLine is the collapse those two checks depend on, and the truncation the labels
     above rely on for long values. */
  ok("oneLine flattens an object to one line and keeps its JSON",
     app.oneLine({a: 1, b: [2]}, 100) === '{"a":1,"b":[2]}', app.oneLine({a: 1, b: [2]}, 100));
  ok("...collapses control characters in a plain string",
     app.oneLine("a\tb\nc\u0000d", 100) === "a b c d", app.oneLine("a\tb\nc\u0000d", 100));
  ok("...and truncates with a visible mark, never silently",
     app.oneLine("x".repeat(120), 50).length === 50
     && app.oneLine("x".repeat(120), 50).endsWith("…"));

  /* Nothing the page shows may be a secret the service returned. */
  ok("the review never carries a profile marker it was not given",
     !/Private Person|person@example\.invalid/.test(text));
});

console.log("\n" + (fail ? "FAILED " + fail + " / " : "") + pass + " passed");
process.exit(fail ? 1 : 0);
