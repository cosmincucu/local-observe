/* Console chat — smoke run for the BROWSER half of the Chat tab.

   The server half is chat.py, served beside it. This file is the half the operator
   touches: chat.js renders a conversation from the shipped routes, and inbox.js renders
   Needs you / Running. Two defects matter most: an empty list with no error on a mobile
   connection while home cannot be reached, and text fed by a worker becoming MARKUP. So
   the shipped files are loaded — read from disk, never copied — into one stub DOM that
   carries the injected inbox shell, with a stub `fetch` that answers the shipped routes.

   The check that runs this file also applies two realistic one-line regressions to
   copies of chat.js (textContent -> innerHTML; the unreachable branch also rendering
   the empty state) and requires each to go RED: a check nobody has watched fail is
   documentation.

   Run: node chat-smoke.mjs [--chat PATH] [--inbox PATH]
*/
import {readFileSync} from "node:fs";
import {dirname, resolve} from "node:path";
import {fileURLToPath} from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
function argPath(flag, fallback) {
  const at = args.indexOf(flag);
  return at >= 0 ? resolve(args[at + 1]) : resolve(HERE, "../../../local_observe/console/static/" + fallback);
}
const CHAT_FILE = argPath("--chat", "chat.js");
const INBOX_FILE = argPath("--inbox", "inbox.js");
const SW_FILE = resolve(HERE, "../../../local_observe/console/static/sw.js");
const CSS_FILE = resolve(HERE, "../../../local_observe/console/static/chat.css");

let pass = 0, fail = 0;
const ok = (name, cond, extra) => {
  if (cond) { pass++; console.log("  ok   " + name); }
  else { fail++; console.log("  FAIL " + name + (extra !== undefined ? "  <- " + JSON.stringify(extra) : "")); }
};
function section(title, fn) {
  console.log(title);
  try { fn(); }
  catch (e) {
    ok("the shipped file is executable by this harness", false,
       `${(e && e.name) || "?"}: ${(e && e.message) || e}`);
  }
}
async function asyncSection(title, fn) {
  console.log(title);
  try { await fn(); }
  catch (e) {
    ok("the shipped file is executable by this harness", false,
       `${(e && e.name) || "?"}: ${(e && e.message) || e}`);
  }
}

const MAIN = "thr_main000000000000";
const CHAT_ID = "msg_0123456789abcdef";
const OTHER_ID = "msg_fedcba9876543210";
const REQ_ID = "req_0123456789abcdef";
const PLAN_ID = "0123456789abcdef0123456789abcdef";

/* ── a DOM stub small enough to read ─────────────────────────────────────────
   Two properties matter. An element has no children unless appendChild was
   called, so "no markup was created" is observable; and `textContent` folds in
   the children, as the browser's does, so "the sentence arrived as text" is
   observable after an element was cleared and refilled. `innerHTML` exists so a
   one-line regression to it is visible here rather than silently swallowed: it
   records the string and creates an IMG child for an <img ...> value, which is
   what a browser would do with it. */
function makeDom() {
  const created = [];
  const roots = [];

  function childrenOf(el) {
    return el.children;
  }

  function makeText(text) {
    const el = {tagName: "#TEXT", children: [], attributes: {}, className: "",
      ownText: String(text)};
    return el;
  }

  function node(tag) {
    const el = {
      tagName: String(tag || "").toUpperCase(), id: "", children: [], attributes: {},
      className: "", href: "", type: "", value: "", rows: 0, style: {},
      disabled: false, hidden: false, listeners: {}, ownText: null,
      innerHTMLSet: [], scrolled: false, scrollTop: 0, clientHeight: NaN,
      _scrollHeight: null,
    };
    // A transcript's height grows with what is in it, as a browser's does; a test that
    // needs an exact height sets `scrollHeight` and gets exactly that.
    Object.defineProperty(el, "scrollHeight", {
      get() {
        if (el._scrollHeight !== null) return el._scrollHeight;
        return el.children.length * 100;
      },
      set(value) { el._scrollHeight = Number(value); },
    });
    Object.defineProperty(el, "childNodes", {get() { return childrenOf(el); }});
    Object.defineProperty(el, "firstChild", {get() { return el.children[0] || null; }});
    Object.defineProperty(el, "textContent", {
      get() {
        const own = el.ownText === null ? "" : el.ownText;
        return own + el.children.map((child) => child.textContent).join("");
      },
      set(value) {
        el.ownText = String(value);
        el.children.length = 0;          // the browser drops the children too
      },
    });
    Object.defineProperty(el, "innerHTML", {
      get() { return el.innerHTMLSet.join(""); },
      set(value) {
        el.innerHTMLSet.push(String(value));
        if (/<img/i.test(String(value))) {
          const img = node("img");
          img.setAttribute("src", "x");
          el.children.push(img);
        }
      },
    });
    el.appendChild = (child) => { child.parentNode = el; el.children.push(child); return child; };
    el.insertBefore = (child, before) => {
      // As a browser does it: an element that is already here moves, it is not copied.
      const was = el.children.indexOf(child);
      if (was >= 0) el.children.splice(was, 1);
      const at = el.children.indexOf(before);
      child.parentNode = el;
      if (at < 0) el.children.push(child);
      else el.children.splice(at, 0, child);
      return child;
    };
    el.removeChild = (child) => {
      const at = el.children.indexOf(child);
      if (at >= 0) el.children.splice(at, 1);
      child.parentNode = null;
      return child;
    };
    el.setAttribute = (name, value) => { el.attributes[name] = String(value); };
    el.getAttribute = (name) => (name in el.attributes ? el.attributes[name] : null);
    el.removeAttribute = (name) => { delete el.attributes[name]; };
    el.addEventListener = (type, fn) => {
      (el.listeners[type] = el.listeners[type] || []).push(fn);
    };
    el.dispatch = (type, extra) => {
      const event = Object.assign({type, target: el, preventDefault() {},
        stopPropagation() {}}, extra || {});
      for (const fn of el.listeners[type] || []) fn(event);
    };
    el.scrollIntoView = () => { el.scrolled = true; };
    el.querySelectorAll = (selector) => {
      const out = [];
      const walk = (item) => {
        for (const child of item.children) {
          if (matches(child, selector)) out.push(child);
          walk(child);
        }
      };
      walk(el);
      return out;
    };
    el.querySelector = (selector) => el.querySelectorAll(selector)[0] || null;
    el.classList = {
      add: (name) => { if (!el.className.split(/\s+/).includes(name)) el.className = (el.className + " " + name).trim(); },
      remove: (name) => { el.className = el.className.split(/\s+/).filter((n) => n && n !== name).join(" "); },
      contains: (name) => el.className.split(/\s+/).includes(name),
    };
    created.push(el);
    return el;
  }

  function matches(el, selector) {
    const sel = String(selector || "").trim();
    if (!sel) return false;
    if (sel.includes(">")) return false;              // "main > .card": no main in the stub
    if (sel.startsWith("[") && sel.endsWith("]")) {
      return sel.slice(1, -1) in el.attributes || sel.slice(1, -1) === "id" && el.id !== "";
    }
    if (sel.startsWith(".")) return el.className.split(/\s+/).includes(sel.slice(1));
    return el.tagName === sel.toUpperCase();
  }

  function allNodes() {
    const out = [];
    const walk = (item) => {
      out.push(item);
      for (const child of item.children) walk(child);
    };
    for (const root of roots) walk(root);
    return out;
  }

  const document = {
    visibilityState: "visible",
    createElement: (tag) => node(tag),
    createTextNode: (text) => makeText(text),
    getElementById: (id) => allNodes().find((el) => el.id === id) || null,
    querySelector: (selector) => (selector === "meta[name=\"lo-console\"]" ? {getAttribute: () => JSON.stringify({assistant: "Ada", link_domains: ["console.example"], devices: ["operator-phone"]})}
      : allNodes().find((el) => matches(el, selector)) || null),
    querySelectorAll: (selector) => allNodes().filter((el) => matches(el, selector)),
    addEventListener: () => {},
    bodyChildren: roots,
  };
  return {document, created, roots, node, matches};
}

/* ── the page: the injected inbox shell, the inbox script, then the chat script ── */

function jsonResponse(status, body) {
  return {ok: status >= 200 && status < 300, status, json: async () => body};
}

function htmlResponse(status, text) {
  return {ok: false, status, json: async () => { throw new SyntaxError(text || "not JSON"); }};
}

function thread(over) {
  return Object.assign({thread_id: MAIN, title: "Ada", agent_session_id: "",
    created: 1790000000, updated: 1790000100}, over || {});
}

function message(over) {
  return Object.assign({
    message_id: CHAT_ID, thread_id: MAIN, seq: 1, author: "owner", kind: "text",
    text: "Are you there?", revision: 1, reply_to: "", client_message_id: "c-0001",
    status: "saved", status_detail: "", job_id: "", request_id: "", link: "",
    created: Math.floor(Date.now() / 1000), updated: Math.floor(Date.now() / 1000),
    change: 1,
  }, over || {});
}

function messagesPage(more) {
  return Object.assign({thread: thread(), messages: [], cursor: 0, more: false,
    assistant: "ok", checked_at: Math.floor(Date.now() / 1000)}, more || {});
}

/* The client message ids this harness hands out: distinct on every press and in every page
   instance, as a browser's are. */
let chatClientIds = 0;

function makePage(options) {
  const o = options || {};  const dom = makeDom();
  const doc = dom.document;
  const net = {calls: [], overrides: [], fallback: null};
  for (const [prefix, fn] of (o.overrides || [])) net.overrides.push([String(prefix), fn]);
  const store = new Map(o.session || []);
  const liveStore = new Map(o.device || []);   // what this device kept from an earlier visit
  const windowStub = {
    location: {href: o.href || "https://console.example/"},
    // The draft is kept for the session; the dismissed runs are kept on the device.
    sessionStorage: {
      getItem: (key) => (store.has(key) ? store.get(key) : null),
      setItem: (key, value) => { store.set(key, String(value)); },
      removeItem: (key) => { store.delete(key); },
    },
    localStorage: {
      getItem: (key) => (liveStore.has(key) ? liveStore.get(key) : null),
      setItem: (key, value) => { liveStore.set(key, String(value)); },
      removeItem: (key) => { liveStore.delete(key); },
    },
    // Narrow unless a test says otherwise: the strip, not the second column.
    matchMedia: (query) => ({matches: Boolean(o.wide) && String(query).includes("min-width")}),
    consoleInbox: undefined,
  };

  /* The injected inbox shell, as inbox.py ships it (hidden until a script reveals it). */
  const shell = dom.node("div");
  shell.className = "inbox-shell";
  shell.id = "inbox-shell";
  shell.hidden = true;
  dom.roots.push(shell);
  const nav = dom.node("nav");
  nav.className = "inbox-tabs";
  nav.setAttribute("role", "tablist");
  shell.appendChild(nav);
  const tabs = {};
  for (const [name, label] of [["needs", "Needs you"], ["running", "Running"], ["usage", "Usage"], ["push", "Settings"]]) {
    const button = dom.node("button");
    button.className = "inbox-tab";
    button.setAttribute("role", "tab");
    button.setAttribute("data-inbox-view", name);
    button.setAttribute("aria-selected", name === "needs" ? "true" : "false");
    button.textContent = label;
    nav.appendChild(button);
    tabs[name] = button;
  }
  const needsView = dom.node("div");
  needsView.className = "inbox-view";
  needsView.id = "inbox-view-needs";
  shell.appendChild(needsView);
  const runningView = dom.node("div");
  runningView.className = "inbox-view";
  runningView.id = "inbox-view-running";
  runningView.hidden = true;
  shell.appendChild(runningView);
  const usageView = dom.node("div");
  usageView.className = "inbox-view";
  usageView.id = "inbox-view-usage";
  usageView.hidden = true;
  shell.appendChild(usageView);
  for (const id of ["inbox-usage-state", "inbox-usage-plans", "inbox-usage-compare"]) {
    const el = dom.node("div");
    el.id = id;
    usageView.appendChild(el);
  }
  const byId = {};
  const add = (id, parent, className, text) => {
    const el = dom.node("div");
    el.id = id;
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    (parent || shell).appendChild(el);
    byId[id] = el;
    return el;
  };
  add("inbox-signin", needsView, "card").hidden = true;
  const loginForm = add("inbox-login", needsView, null);
  const username = dom.node("input");
  username.id = "inbox-username";
  byId["inbox-username"] = username;
  const password = dom.node("input");
  password.id = "inbox-password";
  byId["inbox-password"] = password;
  loginForm.appendChild(username);
  loginForm.appendChild(password);
  add("inbox-signin-error", needsView);
  add("inbox-needs-state", needsView, "muted");
  add("inbox-needs-list", needsView);
  add("inbox-count", needsView);
  add("inbox-signout", needsView).hidden = true;
  add("inbox-refresh", needsView);
  add("inbox-running-state", runningView, "muted");
  add("inbox-running-list", runningView);
  add("inbox-running-refresh", runningView);

  const page = {
    dom, doc, shell, nav, tabs, needsView, runningView, net, store, liveStore, window: windowStub,
    calls: net.calls, signedIn: Boolean(o.signedIn),
    defaultAnswer(path, init) {
      const url = String(path);
      const options = init || {};
      if (url.startsWith("/api/service-jobs/inbox/needs")) {
        if (options.headers && options.headers.Authorization) page.signedIn = true;
        if (!page.signedIn) {
          return jsonResponse(401, {error: "unauthorised", detail: "Sign in first."});
        }
        return jsonResponse(200, {requests: [], total: 0, truncated: false});
      }
      if (url.startsWith("/api/service-jobs/inbox/running")) {
        if (!page.signedIn) {
          return jsonResponse(401, {error: "unauthorised", detail: "Sign in first."});
        }
        return jsonResponse(200, {jobs: [], stale_after_s: 1800});
      }
      if (url === "/api/service-jobs/inbox/live") {
        if (!page.signedIn) {
          return jsonResponse(401, {error: "unauthorised", detail: "Sign in first."});
        }
        return jsonResponse(200, {runs: [], checked_at: Math.floor(Date.now() / 1000),
          keep_after_s: 120});
      }
      if (url.startsWith("/api/service-jobs/inbox/runs/")) {
        if (!page.signedIn) {
          return jsonResponse(401, {error: "unauthorised", detail: "Sign in first."});
        }
        return jsonResponse(404, {error: "unknown_run", detail: "No such run."});
      }
      if (url === "/api/service-jobs/chat/threads") {
        return jsonResponse(200, {threads: [thread()],
          checked_at: Math.floor(Date.now() / 1000)});
      }
      if (url.startsWith("/api/service-jobs/chat/threads/")) {
        return jsonResponse(200, messagesPage());
      }
      if (url.startsWith("/api/service-jobs/chat/messages/")) {
        return jsonResponse(404, {error: "unknown_message", detail: "No such message."});
      }
      return jsonResponse(404, {error: "unhandled", detail: "this harness has no answer"});
    },
    /** Answer the routes a test cares about; `prefix` is matched from the start. A later
        answer for the same prefix replaces the earlier one, as a route can have one answer. */
    override(prefix, fn) {
      net.overrides = net.overrides.filter(([had]) => had !== String(prefix));
      net.overrides.push([String(prefix), fn]);
      return page;
    },
    reset() {
      net.calls.length = 0;
      net.overrides.length = 0;
    },
    settle(rounds) {
      let chain = Promise.resolve();
      for (let i = 0; i < (rounds || 4); i += 1) {
        chain = chain.then(() => new Promise((done) => setTimeout(done, 0)));
      }
      return chain;
    },
    /** A fetch effect the shipped scripts see, routed through the overrides. */
    async fetch(path, init) {
      const url = String(path);
      const options = init || {};
      net.calls.push({path: url, init: options});
      // The most specific answer wins: a test that overrides the threads list must not
      // swallow the per-thread messages route just because it is a prefix of it.
      const overrides = net.overrides.slice().sort((left, right) => right[0].length - left[0].length);
      for (const [prefix, fn] of overrides) {
        if (url.startsWith(prefix)) {
          const answer = await fn(url, options);
          if (answer !== undefined) return answer;
        }
      }
      return page.defaultAnswer(url, options);
    },
    chatPosts() {
      return net.calls.filter((call) => call.path.startsWith("/api/service-jobs/chat/threads/")
        && String(call.path).includes("/messages") && call.init
        && call.init.method === "POST");
    },
    chatReads() {
      return net.calls.filter((call) => String(call.path).includes("/messages")
        && (!call.init || !call.init.method || call.init.method === "GET"));
    },
  };

  const inboxSource = readFileSync(INBOX_FILE, "utf8").replace(/\r\n/g, "\n");
  const inboxFactory = new Function("document", "window", "fetch", "crypto", "navigator",
    "location", "AbortController", "setTimeout", "clearTimeout",
    inboxSource + "\n;return { inboxLoadNeeds, inboxLoadRunning, inboxSetView,"
    + " inboxRequireSignIn, inboxDeepLinkState: () => inboxDeepLink, INBOX_UNREACHABLE,"
    + " INBOX_VIEWS, inboxLimits, inboxRead, inboxLoadUsage };");
  page.inbox = inboxFactory(doc, windowStub, page.fetch,
    {randomUUID: () => "00000000-0000-4000-8000-000000000000"},
    {}, windowStub.location, AbortController, setTimeout, clearTimeout);

  const chatSource = readFileSync(CHAT_FILE, "utf8").replace(/\r\n/g, "\n");
  const chatFactory = new Function("document", "window", "fetch", "crypto", "navigator",
    "location", "AbortController", "setTimeout", "clearTimeout",
    chatSource + "\n;return { chatState, chatNodes, chatElement, chatMessageNode,"
    + " chatUpdateNode, chatApply, chatSend, chatRetry, chatRefresh, chatQueue,"
    + " chatConfirmed, chatStatusWord, chatAuthor, chatTime, chatLinkAllowed,"
    + " chatPollDelay, chatShowUnreachable, chatClearUnreachable, chatSetEmpty,"
    + " chatThinkingState, chatRenderThinking, chatElapsedWords, chatNewestOwner,"
    + " chatNearEnd, chatScrollNewest, chatJumpRender, CHAT_FOLLOW_SLACK_PX,"
    + " chatReaderGone, chatHoldsEnd, chatOrder, chatKeepEnd,"
    + " CHAT_THINKING_STALE_MS, CHAT_THINKING_SENTENCES,"
    + " chatShow, chatHide, chatFocus, chatDeepLinkId, chatRequireSignIn,"
    + " chatBoot, chatBuild, CHAT_UNREACHABLE, CHAT_EMPTY, CHAT_STATUS_WORDS,"
    + " CHAT_MAIN_THREAD, CHAT_UNKNOWN_QUESTION, chatLiveState, chatLiveRead,"
    + " chatLiveRender, chatLiveApplyList, chatLiveApplyActivity, chatLiveShow,"
    + " chatLiveWatch,"
    + " chatLiveClose, chatLiveToggle, chatLiveSchedule, chatLiveStopPolling,"
    + " chatLiveIsLive, chatLiveElapsed, chatLiveDelay, chatLiveCheckClose,"
    + " chatLiveClock, chatLiveNewestText, chatLiveLimits, chatLiveMoney,"
    + " CHAT_LIVE_STALE_MS, CHAT_LIVE_POLL_MS, CHAT_LIVE_IDLE_POLL_MS,"
    + " chatAttach, CHAT_ATTACH_MAX,"
    + " CHAT_LIVE_WINDOW_MS, CHAT_LIVE_KEEP, CHAT_LIVE_KIND_WORDS, CHAT_LIVE_NOT_LIVE, CHAT_LIVE_LAST_KEY,"
    + " CHAT_LIVE_DISMISS_KEY, chatLoadOlder, chatReadNewest, chatTrim,"
    + " chatPendingStored, chatPendingSave, chatReconcilePending, chatReadOneMessage,"
    + " chatJumpLatest, chatReplaceWindow, CHAT_WINDOW, CHAT_PENDING_KEY,"
    + " CHAT_LOAD_SLACK_PX, chatAtTop, chatSteer, chatTrace, CHAT_SHOW_TOOLS_KEY,"
    + " CHAT_SHOW_REASONING_KEY, chatState };")
  page.chat = chatFactory(doc, windowStub, page.fetch,
    // A different client message id on every press, as a browser gives, and across page
    // instances too: a test can tell a fresh send from a reused id.
    {randomUUID: () => "ffffffff-0000-4000-8000-"
      + String(chatClientIds++).padStart(12, "0")},
    {}, windowStub.location, AbortController, setTimeout, clearTimeout);
  page.source = chatSource;
  page.inboxSource = inboxSource;
  page.window.consoleInbox = page.window.consoleInbox || null;
  return page;
}

/** The exported internals of chat.js, read once for the tests that do not need a page. */
const plainDom = makeDom();
const chatOnly = (() => {
  const source = readFileSync(CHAT_FILE, "utf8").replace(/\r\n/g, "\n");
  const factory = new Function("document", "window", "fetch", "crypto", "navigator",
    "location", "AbortController", "setTimeout", "clearTimeout",
    source + "\n;return { chatState, chatElement, chatMessageNode, chatUpdateNode,"
    + " chatApply, chatStatusWord, chatAuthor, chatTime, chatLinkAllowed,"
    + " chatPollDelay, chatSetEmpty, CHAT_UNREACHABLE, CHAT_EMPTY, CHAT_STATUS_WORDS,"
    + " chatThinkingState, chatRenderThinking, chatElapsedWords, chatNewestOwner,"
    + " chatNearEnd, chatScrollNewest, chatJumpRender, CHAT_FOLLOW_SLACK_PX,"
    + " chatReaderGone, chatHoldsEnd, chatOrder, chatKeepEnd,"
    + " CHAT_THINKING_STALE_MS, CHAT_THINKING_SENTENCES,"
    + " CHAT_MAIN_THREAD, CHAT_UNKNOWN_QUESTION };");
  const windowStub = {location: {href: "https://console.example/"}};
  const result = factory(plainDom.document, windowStub,
    () => Promise.reject(new Error("no network in this harness")),
    {randomUUID: () => "00000000-0000-4000-8000-000000000000"},
    {}, windowStub.location, AbortController, setTimeout, clearTimeout);
  result.source = source;
  result.dom = plainDom;
  return result;
})();
const REFUSED = "<img src=x onerror=alert(1)> and a newline\nsecond line";

/* ── 1. the file cannot build markup ───────────────────────────────────────── */
section("\n-- chat.js cannot build markup, and keeps no long-term storage --", () => {
  for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]) {
    ok("chat.js does not use " + forbidden, !chatOnly.source.includes(forbidden));
  }
  // A dismissed live session must not come back on this device, so the run ids this
  // device dismissed are the one thing chat.js keeps. Nothing of the conversation, and
  // nothing under a name it did not choose, is stored there.
  ok("chat.js reaches localStorage in one place, behind a try/catch",
     (chatOnly.source.match(/localStorage/g) || []).length === 1
     && /try \{[^}]*localStorage/.test(chatOnly.source));
  ok("...and writes nothing to it but the runs this device dismissed",
     chatOnly.source.includes(".setItem(CHAT_LIVE_DISMISS_KEY")
     && (chatOnly.source.match(/CHAT_LIVE_DISMISS_KEY/g) || []).length === 3);
  // the two switches of the trace are remembered on the device too, as "1" or
  // not at all, through the same one guarded place. Nothing of a trace is stored.
  ok("...and the two trace switches, each written in one place as a flag",
     (chatOnly.source.match(/\.setItem\(/g) || []).length === 5
     && chatOnly.source.includes('if (on) store.setItem(key, "1");')
     && !/setItem\([^)]*(detail|body|items|summary)/.test(chatOnly.source));
  ok("...and uses no other long-term store",
     !/document\.cookie|indexedDB/.test(chatOnly.source));
  ok("chat.js never forwards a path to the relay",
     !/console-chat-relay|\/v1\/runs/.test(chatOnly.source));
  const el = chatOnly.chatElement("p", null, REFUSED);
  ok("a value put into an element is its textContent", el.textContent === REFUSED);
  ok("...and creates no child element", el.children.length === 0, el.children.length);
  const node = chatOnly.chatMessageNode(message({text: REFUSED}), {});
  ok("a message whose text looks like markup is not markup",
     node.textContent.includes(REFUSED)
     && !node.children.some((child) => child.tagName === "IMG"));
});

/* ── 2. who wrote it, when, and in which of the five words ─────────────────── */
section("\n-- a message says who, when, and what happened to it --", () => {
  ok("the five owner words are the contract's words",
     JSON.stringify(chatOnly.CHAT_STATUS_WORDS) === JSON.stringify({saved: "saved",
       working: "working", replied: "replied", interrupted: "interrupted",
       unknown: "outcome unknown"}));
  for (const [status, word] of [["saved", "saved"], ["working", "working"],
      ["replied", "replied"], ["interrupted", "interrupted"],
      ["unknown", "outcome unknown"]]) {
    ok("an owner message in " + status + " reads " + word,
       chatOnly.chatStatusWord(message({status})) === word);
  }
  ok("Ada's own message carries no status word",
     chatOnly.chatStatusWord(message({author: "assistant", status: "posted"})) === "");
  ok("a producer's message carries no status word",
     chatOnly.chatStatusWord(message({author: "night-fixer", status: "posted"})) === "");

  const now = Math.floor(Date.now() / 1000);
  const mine = chatOnly.chatMessageNode(message({author: "owner", created: now,
    status: "working"}), {});
  ok("the operator is named You", mine.textContent.includes("You"));
  ok("the time is the device's own clock, not a UTC stamp",
     mine.textContent.includes(new Date(now * 1000).toLocaleTimeString([],
       {hour: "2-digit", minute: "2-digit"})));
  ok("the time carries the date, not only the clock",
     mine.textContent.includes(new Date(now * 1000).toLocaleDateString([],
       {day: "2-digit", month: "short"})));
  const older = 1790000000;                       // a message from months ago
  const olderSaid = chatOnly.chatTime(older);
  ok("an older message carries its own date",
     olderSaid.includes(new Date(older * 1000).toLocaleDateString([],
       {day: "2-digit", month: "short"})), olderSaid);
  ok("...and its clock, in one readable line",
     olderSaid.includes(new Date(older * 1000).toLocaleTimeString([],
       {hour: "2-digit", minute: "2-digit"})), olderSaid);
  ok("the status word is shown", mine.textContent.includes("working"));
  ok("a first revision is not called edited", !mine.textContent.includes("edited"));

  const theirs = chatOnly.chatMessageNode(message({author: "assistant", seq: 2}), {});
  ok("Ada is named Ada", theirs.textContent.includes("Ada"));
  const produced = chatOnly.chatMessageNode(message({author: "night-fixer", seq: 3,
    kind: "progress", status: "posted"}), {});
  ok("a producer is named by its own name", produced.textContent.includes("night-fixer"));

  const revised = chatOnly.chatMessageNode(message({revision: 2}), {});
  ok("a message above revision 1 says edited", revised.textContent.includes("edited"));

  const textNode = chatOnly.chatMessageNode(message({text: "two lines\nand a third"}), {});
  const p = textNode.children.find((child) => child.className === "chat-text");
  ok("line breaks stay in the text", p && p.textContent === "two lines\nand a third");
  ok("...and the page keeps them with pre-wrap in chat.css",
     readFileSync(CSS_FILE, "utf8").includes("white-space: pre-wrap"));
  ok("an unknown created time says so", chatOnly.chatTime(undefined) === "time unknown");
});

/* ── 2b. work in progress is announced, and not announced when it cannot be known ── */
section("\n-- Ada working is shown while this page has a live read, and never faked when it does not --", () => {
  const state = chatOnly.chatState;
  const nowS = () => Math.floor(Date.now() / 1000);
  const fresh = () => { state.assistant = "ok"; state.lastReadAt = Date.now() / 1000; };
  state.messages.clear();
  fresh();
  ok("nothing of the operator's means nothing to announce",
     chatOnly.chatThinkingState().show === false);

  state.messages.set(CHAT_ID, message({status: "working", created: nowS() - 42}));
  const working = chatOnly.chatThinkingState();
  ok("a working turn is announced", working.show === true && working.live === true);
  ok("...and says Ada is working", working.sentence.includes("Ada is working"));
  ok("...with how long it has been running",
     working.elapsed >= 42 && working.elapsed < 60, working.elapsed);
  ok("elapsed reads in seconds and in minutes",
     chatOnly.chatElapsedWords(42) === "42s" && chatOnly.chatElapsedWords(125) === "2m 5s"
     && chatOnly.chatElapsedWords(3900) === "1h 5m");

  state.messages.set(CHAT_ID, message({status: "saved", created: nowS()}));
  ok("a saved turn says it is being handed over, not that Ada is working",
     chatOnly.chatThinkingState().sentence.includes("Handing this to Ada"));

  state.messages.set(CHAT_ID, message({status: "replied", created: nowS() - 90}));
  ok("a replied turn announces nothing", chatOnly.chatThinkingState().show === false);

  state.messages.set(CHAT_ID, message({status: "interrupted", created: nowS() - 90}));
  const stopped = chatOnly.chatThinkingState();
  ok("an interrupted turn says Ada is not working on it",
     stopped.show === true && stopped.live === false
     && stopped.sentence.includes("not working on this"));
  ok("...and says nothing was applied", stopped.sentence.includes("Nothing was applied"));

  state.messages.set(CHAT_ID, message({status: "unknown", created: nowS() - 90}));
  ok("an unknown outcome says so instead of claiming work",
     chatOnly.chatThinkingState().sentence.includes("may or may not have acted"));

  // A known-unreachable home is never announced as live work.
  state.messages.set(CHAT_ID, message({status: "working", created: nowS() - 5}));
  fresh();
  state.assistant = "unreachable";
  const away = chatOnly.chatThinkingState();
  ok("an unreachable home is never announced as live",
     away.show === true && away.live === false);
  ok("...and the sentence says it is not live", away.sentence.includes("not live"));
  state.assistant = "ok";

  // A read older than three active polls is not live either.
  state.lastReadAt = Date.now() / 1000 - (chatOnly.CHAT_THINKING_STALE_MS / 1000) - 5;
  ok("a read older than three polls is not live",
     chatOnly.chatThinkingState().live === false);
  state.lastReadAt = 0;
  ok("no successful read at all is not live",
     chatOnly.chatThinkingState().live === false);
  fresh();
  ok("...and a fresh read makes it live again", chatOnly.chatThinkingState().live === true);

  // The newest operator message is the turn worth showing, by the server's seq.
  state.messages.set(CHAT_ID, message({seq: 1, status: "replied", created: nowS() - 200}));
  state.messages.set(OTHER_ID, message({message_id: OTHER_ID, seq: 9, status: "working",
    created: nowS() - 5}));
  ok("the newest owner message is the turn announced",
     chatOnly.chatThinkingState().status === "working"
     && chatOnly.chatNewestOwner().seq === 9);
  state.messages.set(OTHER_ID, message({message_id: OTHER_ID, seq: 9, status: "replied",
    created: nowS() - 5}));
  ok("the indicator goes away when the newest turn is answered",
     chatOnly.chatThinkingState().show === false);

  state.messages.clear();
  state.lastReadAt = 0;
  state.assistant = "unknown";
});

/* ── 3. the link rule, as the browser applies it ───────────────────────────── */
section("\n-- a link is an anchor only when it passes the rule --", () => {
  const allowed = [
    "/?chat=" + CHAT_ID,
    "/?service_job_plan=" + PLAN_ID,
    "/?inbox=" + REQ_ID,
    "https://console.example/plan",
    "https://board.console.example/issues/1893",
  ];
  for (const link of allowed) {
    ok("a message link is kept: " + link, chatOnly.chatLinkAllowed(link) === link);
  }
  const refused = [
    "https://console.example.evil.example/x",
    "http://console.example/x",
    "javascript:alert(1)",
    "//evil.example/?chat=" + CHAT_ID,
    "https://evil.example/?console.example",
    "/?chat=msg_0123456789ABCDEF",
    "/?chat=msg_short",
    "/?next=" + CHAT_ID,
    "",
  ];
  for (const link of refused) {
    ok("a message link is refused: " + (link || "(empty)"),
       chatOnly.chatLinkAllowed(link) === "");
  }
  const node = chatOnly.chatMessageNode(message({link: "javascript:alert(1)"}), {});
  ok("a refused link renders no anchor",
     !node.children.some((child) => child.tagName === "A"));
  const linked = chatOnly.chatMessageNode(message({link: "https://console.example/plan"}), {});
  const anchor = linked.children.find((child) => child.tagName === "A");
  ok("an allowed link renders exactly one anchor", anchor
     && linked.children.filter((child) => child.tagName === "A").length === 1
     && anchor.href === "https://console.example/plan");
});

/* ── 4. the retry controls say what they mean ──────────────────────────────── */
section("\n-- a retry is offered only where the contract allows one --", () => {
  const calls = [];
  const handlers = {retry: (msg) => calls.push(msg.message_id)};
  const answered = message({status: "replied"});
  const plain = chatOnly.chatMessageNode(answered, handlers);
  ok("a replied message offers no retry", plain.querySelectorAll("button").length === 0);

  const interrupted = chatOnly.chatMessageNode(message({status: "interrupted"}), handlers);
  const again = interrupted.querySelectorAll("button").find(
    (button) => button.textContent === "Send again");
  ok("an interrupted message offers Send again", Boolean(again));
  again.dispatch("click");
  ok("...and one press sends it again", calls.length === 1);

  const unknown = chatOnly.chatMessageNode(message({status: "unknown"}), handlers);
  const ask = unknown.querySelectorAll("button").find(
    (button) => button.textContent === "Send it again?");
  ok("an unknown outcome offers Send it again? first", Boolean(ask));
  ask.dispatch("click");
  ok("...which asks before anything is sent", calls.length === 1,
     calls.length);
  ok("...and shows the question in the contract's words",
     unknown.textContent.includes(chatOnly.CHAT_UNKNOWN_QUESTION));
  const confirm = unknown.querySelectorAll("button").find(
    (button) => button.textContent === "Send it again");
  ok("...with a confirm button", Boolean(confirm));
  confirm.dispatch("click");
  ok("...and only the confirmation sends it", calls.length === 2);
  const assistantNode = chatOnly.chatMessageNode(message({author: "assistant", status: "posted"}),
    handlers);
  ok("Ada's message offers no retry", assistantNode.querySelectorAll("button").length === 0);
});

/* ── 5. a revised progress message is the same element ─────────────────────── */
section("\n-- a progress message is updated in place --", () => {
  const dom = makeDom();
  const list = dom.node("div");
  list.id = "chat-messages";
  dom.roots.push(list);
  const chat = loadChatFor(dom, {path: () => Promise.reject(new Error("no network"))});
  chat.chatState.threadId = MAIN;
  const first = message({message_id: OTHER_ID, author: "night-fixer", kind: "progress",
    status: "posted", seq: 4, revision: 1, text: "Reading the diff"});
  chat.chatApply([first]);
  const shown = chat.chatState.nodes.get(OTHER_ID);
  ok("the progress message is on screen once", list.children.length === 1 && Boolean(shown));
  chat.chatApply([Object.assign({}, first, {revision: 2, text: "Reading the diff, 2 files",
    change: 9})]);
  ok("its revision rewrites the same element",
     chat.chatState.nodes.get(OTHER_ID) === shown && list.children.length === 1);
  ok("...with the new text", shown.children.some(
    (child) => child.className === "chat-progress" && child.textContent === "Reading the diff, 2 files"));
  ok("...and says edited", shown.textContent.includes("edited"));
  ok("...and the element keeps its message id",
     shown.getAttribute("data-message-id") === OTHER_ID);
});

/* ── 6. the polling cadence, as the contract measures it ───────────────────── */
section("\n-- polling is quick only while a turn is in flight --", () => {
  const chat = chatOnly;
  chat.chatState.messages.clear();
  chat.chatState.messages.set(CHAT_ID, message({status: "saved"}));
  ok("a saved turn polls every 3 seconds", chat.chatPollDelay() === 3000);
  chat.chatState.messages.set(CHAT_ID, message({status: "working"}));
  ok("a working turn polls every 3 seconds", chat.chatPollDelay() === 3000);
  chat.chatState.messages.set(CHAT_ID, message({status: "replied"}));
  ok("a finished turn polls every 15 seconds", chat.chatPollDelay() === 15000);
  chat.chatState.messages.clear();
  ok("nothing in flight polls every 15 seconds", chat.chatPollDelay() === 15000);
});

/* ── 7. sending: one message, one client_message_id ────────────────────────── */
function loadChatFor(dom, options) {
  const o = options || {};
  const source = readFileSync(CHAT_FILE, "utf8").replace(/\r\n/g, "\n");
  const factory = new Function("document", "window", "fetch", "crypto", "navigator",
    "location", "AbortController", "setTimeout", "clearTimeout",
    source + "\n;return { chatState, chatNodes, chatElement, chatMessageNode,"
    + " chatApply, chatSend, chatRetry, chatRefresh, chatSetEmpty, chatShowUnreachable,"
    + " chatClearUnreachable, chatStatusWord, chatPollDelay, chatShow, chatHide,"
    + " CHAT_UNREACHABLE, CHAT_EMPTY, CHAT_MAIN_THREAD, CHAT_UNKNOWN_QUESTION };");
  const windowStub = o.window || {location: {href: "https://console.example/"}};
  const chat = factory(dom.document, windowStub, o.path || (() => Promise.reject(new Error("no network"))),
    {randomUUID: () => "99999999-0000-4000-8000-000000000000"}, {},
    windowStub.location, AbortController, setTimeout, clearTimeout);
  chat.source = source;
  return chat;
}

/** A page carrying only the chat view's own elements, as chat.js builds them. */
/* ── 8. an unreachable home, and the empty state only from a 200 ───────────── */
await asyncSection("\n-- home is unreachable: one sentence, a Retry, no empty state --", async () => {
  const page = makePage({href: "https://console.example/"});
  page.override("/api/service-jobs/chat/", () => Promise.reject(new Error("offline")));
  await page.settle();
  page.chat.chatState.threadKnown = false;
  await page.chat.chatRefresh();
  const box = page.doc.getElementById("chat-unreachable");
  ok("the unreachable sentence is exactly the contract's",
     box.children.some((child) => child.textContent === page.chat.CHAT_UNREACHABLE));
  ok("...and the box is shown", box.hidden === false);
  ok("...with a Retry button",
     box.children.some((child) => child.tagName === "BUTTON"
       && child.textContent === "Retry"));
  ok("the empty conversation is never shown for a failed read",
     page.doc.getElementById("chat-empty").hidden === true);
  ok("...and the state does not claim nothing was said",
     !page.doc.getElementById("chat-state").textContent.includes("No messages yet"));
});

await asyncSection("\n-- a 502 with an HTML body is not an answer, a 200 with nothing is --", async () => {
  const page = makePage();
  page.reset();
  page.override("/api/service-jobs/chat/threads", () => htmlResponse(502, "<html>bad gateway</html>"));
  await page.chat.chatRefresh();
  ok("a 502 renders no empty conversation",
     page.doc.getElementById("chat-empty").hidden === true);
  ok("a 502 shows the unreachable sentence",
     page.doc.getElementById("chat-unreachable").textContent
       .includes(page.chat.CHAT_UNREACHABLE));
  page.reset();
  page.chat.chatState.threadKnown = false;
  await page.chat.chatRefresh();
  await page.settle();
  ok("an empty valid 200 renders the empty state",
     page.doc.getElementById("chat-empty").hidden === false
     && page.doc.getElementById("chat-empty").textContent === page.chat.CHAT_EMPTY);
  ok("...and clears the unreachable box",
     page.doc.getElementById("chat-unreachable").hidden === true);
});

/* ── 9. a failed send keeps the draft, then a 200 clears it ────────────────── */
await asyncSection("\n-- a failed send keeps the draft and shows the message as unsent --", async () => {
  const page = makePage();
  page.reset();
  const area = page.doc.getElementById("chat-text");
  area.value = "Did the fixer finish?";
  page.override("/api/service-jobs/chat/threads/", () => Promise.reject(new Error("offline")));
  await page.chat.chatSend();
  const list = page.doc.getElementById("chat-messages");
  const unsent = list.children.find((child) => child.className.includes("chat-unsent"));
  ok("the message is shown at once, as unsent", Boolean(unsent)
     && unsent.textContent.includes("unsent"));
  ok("the draft is kept in the composer", area.value === "Did the fixer finish?");
  ok("...and in sessionStorage", page.store.get("console-chat-draft") === "Did the fixer finish?");
  ok("the unreachable sentence is shown",
     page.doc.getElementById("chat-unreachable").textContent
       .includes(page.chat.CHAT_UNREACHABLE));
  ok("no empty state is rendered", page.doc.getElementById("chat-empty").hidden === true);
  // The draft and the id of the message still on its way are the only things kept: the id
  // is what stops a reload from sending the same words a second time.
  ok("the draft and the pending message id are the only things kept",
     page.store.size === 2 && page.store.has("console-chat-draft")
     && page.store.has("console-chat-pending"),
     Array.from(page.store.keys()));
  const keptPending = JSON.parse(page.store.get("console-chat-pending") || "null");
  ok("...and the stored id is the one the request carried",
     keptPending && keptPending.id === JSON.parse(page.chatPosts()[0].init.body).client_message_id
     && keptPending.text === "Did the fixer finish?", keptPending);

  page.reset();
  let seen = null;
  page.override("/api/service-jobs/chat/threads/", async (url, init) => {
    seen = JSON.parse(init.body);
    return jsonResponse(200, {message: message({message_id: OTHER_ID, seq: 7,
      text: seen.text, client_message_id: seen.client_message_id, status: "saved"}),
      replayed: true});
  });
  await page.chat.chatSend();
  ok("a later 200 clears the draft", area.value === ""
     && !page.store.has("console-chat-draft"),
     {value: area.value, store: Array.from(page.store.keys())});
  ok("...hides the unreachable sentence",
     page.doc.getElementById("chat-unreachable").hidden === true);
  ok("...and shows the server's message instead of the unsent one",
     list.children.every((child) => !child.className.includes("chat-unsent"))
     && page.chat.chatState.nodes.has(OTHER_ID));
});

/* ── 10. a double tap is one message, one client_message_id ────────────────── */
await asyncSection("\n-- a double tap sends one message with one client_message_id --", async () => {
  const page = makePage();
  page.reset();
  const area = page.doc.getElementById("chat-text");
  area.value = "Two taps, one message";
  page.override("/api/service-jobs/chat/threads/", async (url, init) => {
    const body = JSON.parse(init.body);
    await new Promise((done) => setTimeout(done, 2));
    return jsonResponse(200, {message: message({message_id: OTHER_ID, seq: 3,
      text: body.text, client_message_id: body.client_message_id, status: "saved"}),
      replayed: true});
  });
  const first = page.chat.chatSend();
  const second = page.chat.chatSend();
  await Promise.all([first, second]);
  const posts = page.chatPosts();
  const ids = posts.map((call) => JSON.parse(call.init.body).client_message_id);
  ok("both taps put a request on the wire", posts.length === 2, posts.length);
  ok("...with one and the same client_message_id",
     ids.length === 2 && ids[0] === ids[1], ids);
  ok("...and one message on screen",
     page.doc.getElementById("chat-messages").children.length === 1);
  ok("the client_message_id is in the contract's alphabet",
     /^[A-Za-z0-9_.:-]{8,64}$/.test(ids[0] || ""), ids[0]);
  ok("the request body is exactly the contract's three fields",
     JSON.stringify(Object.keys(JSON.parse(posts[0].init.body)).sort())
       === JSON.stringify(["client_message_id", "reply_to", "text"]));
});

/* ── usage: the subscription windows in the header, and the Usage tab ─────────── */
await asyncSection("\n-- subscription usage is in the header on every tab, and the Usage tab compares the providers --", async () => {
  // Usage is a glance-level reading: the subscription windows of each coding agent in use,
  // and normalised usage per provider (local and each subscription), compared at one API
  // price so it reads as a yardstick, not as a bill.
  const nowS = Math.floor(Date.now() / 1000);
  const usage = {schema: 1, generated_at: nowS - 120, errors: [],
    yardstick: {price_in: "3", price_out: "15"},
    plans: [
      {vendor: "claude", window: "five_hour", label: "5 hours", used_percent: 5, resets_at: nowS + 9000, plan: "MAX 5x"},
      {vendor: "claude", window: "seven_day", label: "week", used_percent: 48, resets_at: nowS + 400000, plan: "MAX 5x"},
      {vendor: "claude", window: "seven_day_fable", label: "Fable", used_percent: 94, resets_at: nowS + 400000, plan: "MAX 5x"},
      {vendor: "codex", window: "5h", label: "5 hours", used_percent: 28, resets_at: nowS + 3000, plan: "plus"},
      {vendor: "codex", window: "7d", label: "week", used_percent: 72, plan: "plus"},
      {vendor: "antigravity", window: "weekly", label: "gemini-weekly", used_percent: 37,
       resets_at: nowS + 259200, plan: "Gemini Models"}],
    ranges: [{name: "last 24 hours", providers: [
      {provider: "Claude", yardstick_usd: 179.47, share_percent: 47.8, calls: 1114, prompt_m: 518.9, output_m: 1.04},
      {provider: "Codex", yardstick_usd: 4.71, share_percent: 1.3, calls: 95, prompt_m: 10.4, output_m: 0.03},
      {provider: "Antigravity", yardstick_usd: null, share_percent: null, own_list_usd: null,
       calls: 8, prompt_m: 0.9, output_m: 0.02},
      {provider: "Local", yardstick_usd: 191.11, share_percent: 50.9, calls: 4034, prompt_m: 420.1, output_m: 2.15}]}],
    days: [{day: "2026-11-20", providers: [{provider: "Claude", yardstick_usd: 124.07},
                                           {provider: "Local", yardstick_usd: 240.53}]},
           {day: "2026-11-21", providers: [{provider: "Claude", yardstick_usd: 74.04},
                                           {provider: "Local", yardstick_usd: 5.79}]}]};
  const page = makePage({signedIn: true});
  await page.settle();
  page.override("/api/service-jobs/inbox/usage", () => jsonResponse(200,
    {available: true, age_s: 120, stale: false, usage: usage}));
  // The strip is built into the page's header by inboxHeaderBuild; this harness has no
  // header, so the element it fills is put there as that function makes it.
  const strip = page.dom.node("div");
  strip.id = "app-usage";
  strip.hidden = true;
  page.dom.roots.push(strip);
  await page.inbox.inboxLoadUsage({quiet: true});
  ok("the header has a usage strip", Boolean(strip) && strip.hidden === false);
  ok("...naming each plan window with its percentage",
     strip.textContent.includes("Claude") && strip.textContent.includes("week") && strip.textContent.includes("48%")
     && strip.textContent.includes("Fable") && strip.textContent.includes("94%")
     && strip.textContent.includes("Codex") && strip.textContent.includes("28%")
     && strip.textContent.includes("Antigravity") && strip.textContent.includes("37%"), strip.textContent);
  ok("...with a bar per window, and a window near its limit marked",
     strip.querySelectorAll(".inbox-usage-bar").length === 6
     && strip.querySelectorAll(".inbox-usage-high").length === 1
     && strip.querySelectorAll(".inbox-usage-warm").length === 1);
  const tab = page.doc.querySelectorAll("[data-inbox-view]").find((b) => b.getAttribute("data-inbox-view") === "usage");
  ok("there is a Usage tab", Boolean(tab));
  page.inbox.inboxSetView("usage");
  await page.settle();
  const plans = page.doc.getElementById("inbox-usage-plans");
  ok("the Usage tab has one card per subscription, with the plan's name",
     plans.querySelectorAll(".inbox-usage-card").length === 3
     && plans.textContent.includes("MAX 5x") && plans.textContent.includes("plus")
     && plans.textContent.includes("Gemini Models"), plans.textContent);
  ok("...a row per window with when it resets, and none invented where none was published",
     plans.querySelectorAll(".inbox-usage-row").length === 6
     && plans.querySelectorAll(".inbox-usage-resets").filter((n) => /^resets /.test(n.textContent)).length === 5);
  const compare = page.doc.getElementById("inbox-usage-compare");
  ok("the providers are compared at one API price, and it says it is not a bill",
     compare.textContent.includes("$3 in, $15 out") && compare.textContent.includes("not a bill"));
  ok("...Claude, Codex and Local with cost, share, calls and tokens",
     compare.textContent.includes("$179") && compare.textContent.includes("$4.71")
     && compare.textContent.includes("$191") && compare.textContent.includes("51%")
     && compare.textContent.includes("4,034") && compare.textContent.includes("518.9 M"), compare.textContent.slice(0, 400));
  ok("...and Antigravity's row says its API price is unknown, never $0.00",
     compare.textContent.includes("Antigravity") && compare.textContent.includes("not measured")
     && !/Antigravity[^]*?\$0\.00/.test(compare.textContent));
  ok("...and a column per day", compare.querySelectorAll(".inbox-usage-day").length === 2);
  ok("the tab says how old the reading is",
     page.doc.getElementById("inbox-usage-state").textContent === "Read 2 minutes ago.",
     page.doc.getElementById("inbox-usage-state").textContent);

  page.override("/api/service-jobs/inbox/usage", () => jsonResponse(200,
    {available: true, age_s: 3600, stale: true, usage: usage}));
  await page.inbox.inboxLoadUsage();
  ok("an old reading is said to be old, in the tab and on the strip",
     page.doc.getElementById("inbox-usage-state").textContent.startsWith("Not current: this reading is 60 minutes old")
     // The strip's state is per window: one item carries it per plan window,
     // and the strip as a whole is not greyed, so a healthy provider keeps its status.
     && strip.querySelectorAll(".app-usage-item-stale").length
        + strip.querySelectorAll(".app-usage-item-unknown").length === 6);
  page.override("/api/service-jobs/inbox/usage", () => jsonResponse(200,
    {available: false, reason: "no usage reading has been written yet"}));
  await page.inbox.inboxLoadUsage();
  ok("no reading means no numbers, and the reason in words",
     strip.hidden === true && plans.children.length === 0
     && page.doc.getElementById("inbox-usage-state").textContent
        === "Usage is not available: no usage reading has been written yet.");
});

/* ── attachments: paste a snip, pick a file ─────────────────────────────────── */
await asyncSection("\n-- an image pasted from the clipboard rides the message to Ada --", async () => {
  // The composer offers a button that adds images and text files to the message, and a
  // pasted image is taken from the clipboard as an attachment, without saving it first.
  const page = makePage();
  page.reset();
  const area = page.doc.getElementById("chat-text");
  const tray = page.doc.getElementById("chat-attachments");
  const attach = page.doc.getElementById("chat-attach");
  ok("the composer has an Attach button, and says a paste works too",
     Boolean(attach) && attach.textContent === "Attach+"
     && /paste an image/.test(attach.getAttribute("aria-label") || ""));
  ok("...a file picker that takes several images and text files",
     page.doc.getElementById("chat-attach-input").multiple === true
     && /image\/png/.test(page.doc.getElementById("chat-attach-input").getAttribute("accept")));
  ok("...and nothing in the tray", Boolean(tray) && tray.hidden === true);

  let stopped = 0;
  area.dispatch("paste", {preventDefault() { stopped += 1; },
    clipboardData: {files: [], items: [{kind: "string"}]}});
  await page.settle();
  ok("a paste of words is left to the text box",
     stopped === 0 && tray.hidden === true && page.chat.chatState.attachments.length === 0);

  const uploads = [];
  page.override("/api/service-jobs/chat/attachments", async (url, init) => {
    uploads.push({url: String(url), init});
    return jsonResponse(200, {attachment: {attachment_id: "att_00000000000000a1",
      name: "Screenshot.png", mime: "image/png", size: 20480, kind: "image"}});
  });
  const snip = {name: "Screenshot.png", type: "image/png", size: 20480};
  area.dispatch("paste", {preventDefault() { stopped += 1; },
    clipboardData: {files: [], items: [{kind: "file", getAsFile: () => snip}]}});
  await page.settle();
  ok("a pasted image is taken as an attachment, not as text", stopped === 1 && uploads.length === 1);
  ok("...uploaded at once, as the file itself, with its type and its name",
     uploads[0].init.method === "POST" && uploads[0].init.body === snip
     && uploads[0].init.headers["Content-Type"] === "image/png"
     && uploads[0].init.headers["X-Attachment-Name"] === "Screenshot.png",
     JSON.stringify(uploads[0].init.headers));
  ok("...and shown in the tray with its size and a Remove button",
     tray.hidden === false && tray.textContent.includes("Screenshot.png")
     && tray.textContent.includes("20 KB") && tray.textContent.includes("Remove"), tray.textContent);

  page.override("/api/service-jobs/chat/threads/", async (url, init) => {
    const body = JSON.parse(init.body);
    return jsonResponse(200, {message: message({message_id: OTHER_ID, seq: 3, text: body.text,
      client_message_id: body.client_message_id, status: "saved",
      attachments: [{attachment_id: "att_00000000000000a1", name: "Screenshot.png",
        mime: "image/png", size: 20480, kind: "image"},
        {attachment_id: "att_00000000000000a2", name: "run.log", mime: "text/plain",
         size: 2048, kind: "text"}]}), replayed: false});
  });
  await page.chat.chatSend();
  const sent = JSON.parse(page.chatPosts()[0].init.body);
  ok("Send with only an attachment still sends, with a few words in place of the text",
     sent.text === "(see the attachment)" && JSON.stringify(sent.attachments)
       === JSON.stringify(["att_00000000000000a1"]), JSON.stringify(sent));
  ok("...and the tray is empty once the message is stored",
     tray.hidden === true && page.chat.chatState.attachments.length === 0);
  const bubble = page.doc.getElementById("chat-messages").children[0];
  const picture = bubble.querySelectorAll(".chat-attachment-image")[0];
  ok("the message shows its picture, read from home",
     Boolean(picture) && picture.src === "/api/service-jobs/chat/attachments/att_00000000000000a1"
     && picture.alt === "Screenshot.png");
  const file = bubble.querySelectorAll(".chat-attachment-file")[0];
  ok("...and its file by name and size", Boolean(file) && file.textContent === "run.log · 2 KB",
     file && file.textContent);

  // A file the assistant cannot take: the server's sentence is shown, and Send waits until it is removed.
  page.override("/api/service-jobs/chat/attachments", async () => jsonResponse(415,
    {error: "unsupported_attachment", detail: "Images (PNG, JPEG, WebP, GIF)"
      + " and text files; this file is neither"}));
  await page.chat.chatAttach([{name: "archive.zip", type: "application/zip", size: 900}]);
  ok("a refused file says why, in the server's words",
     tray.textContent.includes("archive.zip") && tray.textContent.includes("this file is neither"),
     tray.textContent);
  area.value = "with a bad file";
  const before = page.chatPosts().length;
  await page.chat.chatSend();
  ok("...and Send waits until it is removed", page.chatPosts().length === before);
  tray.querySelectorAll("button")[0].dispatch("click");
  ok("Remove takes it out of the tray", tray.hidden === true);
  ok("at most four attachments on one message (chat.js and chat.css agree on the tray)",
     page.chat.CHAT_ATTACH_MAX === 4
     && /\.chat-attach-tray \{[^}]*overflow-x: auto;/.test(readFileSync(CSS_FILE, "utf8")));
});

/* ── 10b. the indicator in the tab: shown, then stopped honestly ────────────── */
await asyncSection("\n-- the Chat tab announces Ada working, then stops when it ends or home is lost --", async () => {
  const page = makePage();
  page.chat.chatState.threadKnown = true;
  const box = page.doc.getElementById("chat-thinking");
  const nowS = () => Math.floor(Date.now() / 1000);
  ok("the Chat tab has an indicator slot, announced politely",
     Boolean(box) && box.getAttribute("role") === "status"
     && box.getAttribute("aria-live") === "polite");
  ok("...hidden while nothing is being worked on", box.hidden === true);

  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
    messagesPage({messages: [message({status: "working", created: nowS() - 30, change: 1})],
      cursor: 1})));
  await page.chat.chatRefresh();
  ok("a working turn shows the indicator",
     box.hidden === false && box.textContent.includes("Ada is working"));
  ok("...with three dots", box.querySelectorAll(".chat-thinking-dot").length === 3);
  ok("...and the time it has been running",
     /\b3\ds\b/.test((box.querySelectorAll(".chat-thinking-elapsed")[0] || {}).textContent || ""),
     box.textContent);
  ok("...as live, not stale", !box.className.includes("chat-thinking-stale"));

  // A run can be stopped from Chat, and a command the assistant needs approved is shown
  // and answered here instead of expiring where nobody could see it.
  const buttonsOf = () => box.querySelectorAll("button");
  const stop = buttonsOf().find((b) => b.getAttribute("data-chat-action") === "stop");
  ok("a working turn offers Stop", Boolean(stop) && stop.textContent === "Stop");
  // The card is looked for where it is shown: among the conversation's own items.
  const cardNow = () => page.doc.getElementById("chat-messages").children
    .find((child) => child.id === "chat-approval") || null;
  ok("...and no approval card while Ada asks for nothing", !cardNow());
  const waiting = {message_id: CHAT_ID, run_id: "run_" + "a".repeat(32),
    request_id: "ad98840c9cd045f88b0275f4fd18286f",
    command: "ssh host-b sudo -n console-launcher start --agent codex",
    description: "sudo with a privilege flag",
    choices: ["once", "session", "always", "deny"], since: nowS()};
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
    messagesPage({messages: [], cursor: 1, approval: waiting})));
  await page.chat.chatRefresh();
  const card = cardNow();
  const listed = page.doc.getElementById("chat-messages").children;
  ok("Ada's approval request is shown in the Chat tab", Boolean(card));
  ok("...as the last item of the conversation, so it scrolls with it",
     Boolean(card) && listed[listed.length - 1] === card);
  ok("...with the exact command", Boolean(card)
     && card.querySelectorAll(".chat-approval-command")[0].textContent === waiting.command);
  ok("...and why it was flagged", Boolean(card) && card.textContent.includes("privilege flag"));
  ok("...and the line says Ada is waiting for the answer",
     box.textContent.includes("waiting for your answer"));
  const answers = card ? card.querySelectorAll("button").map((b) => b.textContent) : [];
  ok("...with every answer Ada offers, and no other",
     answers.join("|") === "Allow once|Allow for this session|Always allow|Deny", answers.join("|"));
  ok("the answers are buttons of their own size, not bars across the card (chat.css)",
     /\.chat-approval \.chat-approval-actions button \{[^}]*flex: 0 1 auto;[^}]*width: auto;/
       .test(readFileSync(CSS_FILE, "utf8")));
  let posted = null;
  page.override("/api/service-jobs/chat/messages/", async (url, init) => {
    posted = {url: String(url), method: init && init.method, body: JSON.parse(init.body)};
    return jsonResponse(200, {answered: true, choice: "once", request_id: waiting.request_id});
  });
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
    messagesPage({messages: [], cursor: 1, approval: null})));
  card.querySelectorAll("button").find((b) => b.textContent === "Allow once").dispatch("click");
  await page.settle();
  ok("Allow once posts that request's id and the choice, once",
     Boolean(posted) && posted.method === "POST"
     && posted.url.endsWith("/messages/" + CHAT_ID + "/approval")
     && posted.body.choice === "once" && posted.body.request_id === waiting.request_id,
     JSON.stringify(posted));
  ok("...and the card goes when Ada no longer waits", !cardNow());
  ok("...and the page says what was sent", box.textContent.includes("Allowed once"));
  posted = null;
  page.override("/api/service-jobs/chat/messages/", async (url, init) => {
    posted = {url: String(url), method: init && init.method, body: JSON.parse(init.body)};
    return jsonResponse(200, {stopping: true});
  });
  buttonsOf().find((b) => b.getAttribute("data-chat-action") === "stop").dispatch("click");
  await page.settle();
  ok("Stop posts a stop for that message",
     Boolean(posted) && posted.url.endsWith("/messages/" + CHAT_ID + "/stop")
     && Object.keys(posted.body).length === 0, JSON.stringify(posted));
  ok("...and says Ada is stopping", box.textContent.includes("Ada is stopping"));

  const css = readFileSync(CSS_FILE, "utf8");
  ok("the dots animate above, and stand still when stale (chat.css)",
     css.includes("@keyframes chat-thinking-pulse")
     && css.includes(".chat-thinking-stale .chat-thinking-dot"));
  ok("a device that asks for less motion gets no animation (chat.css)",
     css.includes("prefers-reduced-motion: reduce"));

  page.reset();
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
    messagesPage({messages: [message({status: "replied", created: nowS() - 40, change: 2})],
      cursor: 2})));
  await page.chat.chatRefresh();
  ok("an answered turn takes the indicator away", box.hidden === true);

  page.reset();
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
    messagesPage({messages: [message({status: "working", created: nowS() - 5, change: 3})],
      cursor: 3})));
  await page.chat.chatRefresh();
  ok("a working turn shows it again", box.hidden === false);
  page.reset();
  page.override("/api/service-jobs/chat/threads/",
    () => Promise.reject(new Error("offline")));
  await page.chat.chatRefresh();
  await page.settle();
  ok("an unreachable read keeps the indicator, marked not live",
     box.hidden === false && box.className.includes("chat-thinking-stale"));
  ok("...and says in words that it is not live", box.textContent.includes("not live"));

  page.reset();
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
    messagesPage({messages: [message({status: "interrupted", created: nowS() - 60, change: 5})],
      cursor: 5})));
  await page.chat.chatRefresh();
  ok("an interrupted turn reads as stopped, not as work in progress",
     box.hidden === false && box.className.includes("chat-thinking-stopped")
     && box.textContent.includes("not working on this"));
  ok("...and still offers Send again on the message itself",
     page.doc.getElementById("chat-messages").children
       .some((child) => child.textContent.includes("Send again")));
});

/* ── 10c. where the conversation stands: the rules chat products settle on ────────────
   The transcript is its own scroll area and the page is never moved; it stays at the end
   only for a reader who is at the end, and only when something arrived; a reader who
   scrolled back is left alone and gets a "jump to latest" button with a count. */
await asyncSection("\n-- Chat keeps its place: the transcript scrolls, the page and the text box do not --", async () => {
  const page = makePage();
  page.chat.chatState.threadKnown = true;
  const list = page.doc.getElementById("chat-messages");
  const jump = page.doc.getElementById("chat-jump");
  const nowS = () => Math.floor(Date.now() / 1000);
  const answerWith = (messages, cursor) => {
    page.reset();
    page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
      messagesPage({messages, cursor})));
  };
  const pageMoved = () => Array.from(list.children).some((node) => node.scrolled === true);
  list.scrollHeight = 1000;
  list.clientHeight = 200;
  list.scrollTop = 0;
  answerWith([
    message({seq: 1, created: nowS() - 600, text: "first", status: "replied"}),
    message({message_id: OTHER_ID, seq: 2, author: "assistant", status: "posted", created: nowS() - 300, text: "second"}),
  ], 2);
  await page.chat.chatRefresh();
  ok("the conversation opens at its end, by scrolling the transcript itself",
     list.scrollTop === 1000 && page.chat.chatState.pinned === true);
  ok("...and never by scrolling the page to a message (the text box would leave the screen)",
     pageMoved() === false);
  ok("at the end there is no jump button", jump.hidden === true);

  // The page moving the transcript, or its box changing size, is not the reader scrolling
  // away: a scroll event inside the settling window leaves a reader at the end at the end.
  list.scrollTop = 960;                                // not quite settled yet
  list.dispatch("scroll");
  ok("a scroll event caused by the page's own move does not release the end",
     page.chat.chatState.pinned === true);
  list.scrollTop = 1000;

  // Where the transcript stands decides, told or not. The
  // page used to learn that the reader left only from a scroll event; one that came late,
  // inside the page's own settling window or not at all, left it holding the end for
  // somebody who was reading far above, and the next message took them back.
  page.chat.chatState.settleUntil = Date.now() + 250;  // the page moved just now
  page.chat.chatState.readerAt = 0;                    // and no input was seen
  list.scrollTop = 300;
  ok("a transcript far above the end it was left at means the reader has gone",
     page.chat.chatReaderGone(list) === true);
  list.dispatch("scroll");
  ok("...and a scroll event that finds it there releases the end, settling window or not",
     page.chat.chatState.pinned === false && jump.hidden === false);
  page.chat.chatState.pinned = true;
  ok("...as does the page's own look, with no scroll event at all",
     page.chat.chatHoldsEnd(list) === false && page.chat.chatState.pinned === false
     && jump.hidden === false);
  page.chat.chatState.pinned = true;
  page.chat.chatScrollNewest();
  list.scrollHeight = 1400;                            // two messages arrived below
  ok("a reader at the end of what the page last saw is still there after more arrived below",
     list.scrollTop === 1000 && page.chat.chatReaderGone(list) === false
     && page.chat.chatHoldsEnd(list) === true);
  list.clientWidth = 640;                              // the window is another width now
  list.scrollTop = 300;
  ok("another width is another layout: where the lines went is not the reader's doing",
     page.chat.chatReaderGone(list) === false);
  delete list.clientWidth;
  list.scrollHeight = 1000;
  list.scrollTop = 1000;
  page.chat.chatScrollNewest();

  // Putting the messages in order moves only the one that is out of place.
  {
    const kids = Array.from(list.children);
    const moves = [];
    const realInsert = list.insertBefore;
    const realRemove = list.removeChild;
    list.insertBefore = (child, before) => { moves.push(child); return realInsert(child, before); };
    list.removeChild = (child) => { moves.push(child); return realRemove(child); };
    const tail = page.doc.createElement("div");        // an unsent message: no seq yet, sits last
    tail.setAttribute("data-seq", "unsent");
    list.appendChild(tail);
    const late = page.doc.createElement("div");
    late.setAttribute("data-seq", "2.5");
    list.appendChild(late);                            // arrives after the indicator
    page.chat.chatOrder(list);
    ok("a message that arrives behind the indicator is the only element moved",
       moves.length === 1 && moves[0] === late
       && list.children.indexOf(late) < list.children.indexOf(tail)
       && kids.every((node, index) => index === 0
         || list.children.indexOf(kids[index - 1]) < list.children.indexOf(node)),
       moves.length);
    list.insertBefore = realInsert;
    list.removeChild = realRemove;
    list.removeChild(tail);
    list.removeChild(late);
  }

  // The reader's own hand inside that same window is theirs: before, a wheel
  // within a quarter second of the page's move scrolled the text and left the page
  // believing the reader was at the end, so the next message took them back there.
  for (const gesture of ["wheel", "touchmove", "keydown", "pointerdown"]) {
    list.scrollTop = 1000;                             // the page's own move, just now
    page.chat.chatState.settleUntil = Date.now() + 250;
    page.chat.chatState.pinned = true;
    page.chat.chatState.readerAt = 0;
    list.dispatch(gesture);
    list.scrollTop = 500;
    list.dispatch("scroll");
    ok("a " + gesture + " during the page's own move releases the end at once",
       page.chat.chatState.pinned === false && jump.hidden === false);
  }
  jump.dispatch("click");
  page.chat.chatState.readerAt = 0;
  ok("...until they ask for the end again",
     list.scrollTop === 1000 && page.chat.chatState.pinned === true);

  // A scroll event with nobody's hand on the transcript and the text a different height is
  // the browser laying it out again (a fold closing, a phone turning). It let go of the end
  // about one time in five in the layout check; the reader at the end is put back there.
  page.chat.chatState.settleUntil = 0;                 // long after the page's last move
  list.scrollHeight = 1300;                            // every message reflowed taller
  list.scrollTop = 900;                                // where the browser left the view
  list.dispatch("scroll");
  ok("a re-layout does not release the end, and the reader is put back at it",
     page.chat.chatState.pinned === true && list.scrollTop === 1300 && jump.hidden === true,
     [page.chat.chatState.pinned, list.scrollTop]);
  list.scrollHeight = 1000;
  list.scrollTop = 1000;
  list.dispatch("scroll");
  page.chat.chatState.settleUntil = 0;

  // A poll that brings nothing moves nothing, even for a reader standing at the end.
  list.scrollTop = 770;                               // within the slack of the end: still following
  page.chat.chatState.settleUntil = 0;
  list.dispatch("scroll");
  answerWith([], 2);
  await page.chat.chatRefresh();
  await page.chat.chatRefresh();
  ok("a poll that brought nothing leaves the transcript exactly where it was",
     list.scrollTop === 770 && page.chat.chatState.pinned === true);

  // A reader who scrolled back is left alone.
  list.scrollTop = 0;
  page.chat.chatState.settleUntil = 0;
  list.dispatch("scroll");
  ok("scrolling back stops the following", page.chat.chatState.pinned === false);
  ok("...and offers a way back", jump.hidden === false && jump.textContent === "Jump to latest");
  answerWith([message({message_id: "msg_8899aabbccddeeff", seq: 3, author: "assistant", status: "posted",
    created: nowS(), text: "third"})], 3);
  await page.chat.chatRefresh();
  ok("a new message does not move a reader who scrolled back", list.scrollTop === 0 && pageMoved() === false);
  ok("...it is counted on the button instead", jump.textContent === "1 new message");
  answerWith([message({message_id: "msg_1122334455667788", seq: 4, author: "alerts", status: "posted",
    created: nowS(), text: "fourth"})], 4);
  await page.chat.chatRefresh();
  ok("...and the count grows", jump.textContent === "2 new messages" && list.scrollTop === 0);
  answerWith([], 4);
  await page.chat.chatRefresh();
  ok("an empty poll changes neither the place nor the count",
     list.scrollTop === 0 && jump.textContent === "2 new messages");

  // The button goes back to the end and starts following again.
  jump.dispatch("click");
  ok("pressing it goes to the end and follows again",
     list.scrollTop === 1000 && page.chat.chatState.pinned === true && jump.hidden === true
     && page.chat.chatState.unseen === 0);
  answerWith([message({message_id: "msg_99aabbccddeeff00", seq: 5, author: "assistant", status: "posted",
    created: nowS(), text: "fifth"})], 5);
  list.scrollHeight = 1200;                            // the new message made the transcript longer
  await page.chat.chatRefresh();
  ok("at the end, a new message keeps the reader at the end", list.scrollTop === 1200);

  // Scrolling back to the end by hand clears the count without the button.
  list.scrollTop = 0;
  page.chat.chatState.settleUntil = 0;
  list.dispatch("scroll");
  answerWith([message({message_id: "msg_aabbccddeeff0011", seq: 6, author: "assistant", status: "posted",
    created: nowS(), text: "sixth"})], 6);
  await page.chat.chatRefresh();
  list.scrollTop = 1000;
  page.chat.chatState.settleUntil = 0;
  list.dispatch("scroll");
  ok("reaching the end by hand clears the count and hides the button",
     page.chat.chatState.unseen === 0 && jump.hidden === true);

  // Sending a message is asking to see the answer arrive.
  list.scrollTop = 0;
  page.chat.chatState.settleUntil = 0;
  list.dispatch("scroll");
  page.reset();
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
    {message: message({message_id: "msg_bbccddeeff001122", seq: 7, text: "And now?", status: "saved"}), replayed: false}));
  const area = page.doc.getElementById("chat-text");
  area.value = "And now?";
  area.dispatch("input");
  await page.chat.chatSend();
  ok("sending a message goes back to the end and follows",
     page.chat.chatState.pinned === true && list.scrollTop === list.scrollHeight);

  // Opening the tab puts the reader back at the newest message.
  page.chat.chatState.pinned = false;
  list.scrollTop = 0;
  page.chat.chatShow();
  ok("opening the tab starts at the end again",
     page.chat.chatState.pinned === true && list.scrollTop === list.scrollHeight);
  page.chat.chatHide();
});

/* ── 11. inbox.js: Needs you says it cannot reach home ─────────────────────── */
function inboxRequest(over) {
  return Object.assign({
    request_id: REQ_ID, run_id: "run_0123456789abcdef", job_id: "job_0123456789abcdef",
    provider_request_id: "", kind: "question", text: "May I delete the staging copy?",
    allowed_responses: ["approve", "deny"], recommendation: "approve",
    recommendation_reason: "It is a copy", blocked: "Nothing else would run",
    continues: "The read-only checks carry on", blocking: true, revision: 1,
    state: "open", created: Math.floor(Date.now() / 1000) - 120, waited_s: 120,
    answerable: true, supersedes: null, superseded_by: null,
    job: {job_id: "job_0123456789abcdef", title: "Night fixer", host: "host-d",
          session: "pi-session-1", card: "", pr: "",
          created: Math.floor(Date.now() / 1000) - 400,
          progress: {text: "Reading the diff", at: Math.floor(Date.now() / 1000) - 60}},
    run: {run_id: "run_0123456789abcdef", job_id: "job_0123456789abcdef",
          parent_run_id: null, title: "Night shift", agent_kind: "pi", host: "host-d",
          launch_mode: "local", state: "waiting",
          last_contact: Math.floor(Date.now() / 1000) - 30,
          state_at: Math.floor(Date.now() / 1000) - 30, created: 0,
          accepts_answers: true, view_only: false, stale: false, silent_for_s: 30,
          outcome_unknown: false, state_label: "waiting"},
  }, over || {});
}

await asyncSection("\n-- Needs you: a failed read never says nothing is waiting --", async () => {
  const page = makePage();
  await page.settle();
  page.reset();
  page.override("/api/service-jobs/inbox/needs", () => Promise.reject(new Error("no network")));
  await page.inbox.inboxLoadNeeds();
  const state = page.doc.getElementById("inbox-needs-state");
  ok("the unreachable sentence is exactly the contract's",
     state.textContent.includes(page.inbox.INBOX_UNREACHABLE));
  ok("...and it never claims nothing is waiting",
     !state.textContent.includes("Nothing is waiting"));
  ok("...with a Retry button",
     state.querySelectorAll("button").some((button) => button.textContent === "Retry"));
  page.reset();
  page.signedIn = true;
  await page.inbox.inboxLoadNeeds();
  ok("an empty valid 200 is the only thing that says nothing is waiting",
     state.textContent.includes("Nothing is waiting for you."));

  page.reset();
  const list = page.doc.getElementById("inbox-needs-list");
  list.appendChild(page.dom.node("div"));
  page.override("/api/service-jobs/inbox/needs", () => htmlResponse(503, "<html>gateway</html>"));
  await page.inbox.inboxLoadNeeds();
  ok("a 5xx with an HTML body is unreachable, not empty",
     state.textContent.includes(page.inbox.INBOX_UNREACHABLE));
  ok("...and what was on screen is kept but marked as not current",
     list.children.length === 1 && list.getAttribute("data-not-current") === "1");
  page.reset();
  await page.inbox.inboxLoadNeeds();
  ok("...and a valid 200 makes it current again",
     list.getAttribute("data-not-current") === null);
});

await asyncSection("\n-- /?inbox=<request_id> opens Needs you at that request --", async () => {
  const page = makePage({href: "https://console.example/?inbox=" + REQ_ID, signedIn: true,
    overrides: [["/api/service-jobs/inbox/needs", () => jsonResponse(200,
      {requests: [inboxRequest()], total: 1, truncated: false})]]});
  await page.settle();
  await page.settle();
  const list = page.doc.getElementById("inbox-needs-list");
  const shown = list.children.find(
    (child) => child.getAttribute("data-request-id") === REQ_ID);
  ok("the request the link named is on screen", Boolean(shown));
  ok("...and is marked and scrolled to", shown
     && shown.getAttribute("data-inbox-target") === "1" && shown.scrolled === true);
  ok("...in the Needs view", page.needsView.hidden === false);

  // A link whose request is no longer waiting says so instead of showing nothing.
  const stale = makePage({href: "https://console.example/?inbox=" + REQ_ID, signedIn: true});
  await stale.settle();
  await stale.settle();
  const note = stale.doc.getElementById("inbox-needs-list").querySelectorAll("p")
    .find((child) => child.getAttribute("data-inbox-missing") === REQ_ID);
  ok("a request that is not waiting any more is said out loud", Boolean(note)
     && note.textContent.includes(REQ_ID));

  // The link survives an unreachable read and applies when home is back.
  const patchy = makePage({href: "https://console.example/?inbox=" + REQ_ID,
    overrides: [
      ["/api/service-jobs/inbox/needs", () => jsonResponse(200,
        {requests: [inboxRequest()], total: 1, truncated: false})],
    ]});
  await patchy.settle();
  patchy.reset();
  patchy.override("/api/service-jobs/inbox/needs", () => Promise.reject(new Error("no network")));
  await patchy.inbox.inboxLoadNeeds();
  ok("a failed read keeps the link in memory",
     patchy.inbox.inboxDeepLinkState() === REQ_ID, patchy.inbox.inboxDeepLinkState());
  patchy.reset();
  patchy.override("/api/service-jobs/inbox/needs", () => jsonResponse(200,
    {requests: [inboxRequest()], total: 1, truncated: false}));
  await patchy.inbox.inboxLoadNeeds();
  const back = patchy.doc.getElementById("inbox-needs-list").children.find(
    (child) => child.getAttribute("data-request-id") === REQ_ID);
  ok("...and applies again when home answers", back
     && back.getAttribute("data-inbox-target") === "1");
});

await asyncSection("\n-- Running: the same rule --", async () => {
  const page = makePage();
  await page.settle();
  page.reset();
  page.override("/api/service-jobs/inbox/running", () => Promise.reject(new Error("no network")));
  await page.inbox.inboxLoadRunning();
  const state = page.doc.getElementById("inbox-running-state");
  ok("a failed Running read says home cannot be reached",
     state.textContent.includes(page.inbox.INBOX_UNREACHABLE));
  ok("...and does not claim no job has registered",
     !state.textContent.includes("No job has registered"));
});

await asyncSection("\n-- a read that never answers is not waited for for ever --", async () => {
  const page = makePage();
  await page.settle();
  page.reset();
  page.inbox.inboxLimits.timeoutMs = 20;
  page.chat.chatState.timeoutMs = 20;
  const hang = (url, init) => new Promise((resolve, reject) => {
    setImmediate(() => {});
    if (init && init.signal) {
      init.signal.addEventListener("abort", () => reject(new Error("aborted")));
    }
  });
  page.override("/api/service-jobs/inbox/needs", hang);
  await page.inbox.inboxLoadNeeds();
  ok("the inbox read times out into the unreachable sentence",
     page.doc.getElementById("inbox-needs-state").textContent
       .includes(page.inbox.INBOX_UNREACHABLE));
  page.override("/api/service-jobs/chat/threads", hang);
  await page.chat.chatRefresh();
  ok("the chat read times out into the unreachable sentence",
     page.doc.getElementById("chat-unreachable").textContent
       .includes(page.chat.CHAT_UNREACHABLE));
  page.inbox.inboxLimits.timeoutMs = 10000;
  page.chat.chatState.timeoutMs = 10000;
});

/* ── 12. the Chat tab, and the deep link across a 401 ──────────────────────── */
await asyncSection("\n-- the Chat tab is first and takes part in the switching --", async () => {
  const page = makePage();
  await page.settle();
  const first = page.nav.children[0];
  ok("the first tab is Chat", first && first.getAttribute("data-inbox-view") === "chat"
     && first.textContent === "Chat");
  const panel = page.doc.getElementById("inbox-view-chat");
  ok("the chat view sits beside the other views",
     panel && panel.className.includes("inbox-view") && panel.id === "inbox-view-chat");
  ok("...inside the injected shell",
     page.shell.children.includes(panel));
  ok("...and ships hidden", panel.hidden === true);
  first.dispatch("click");
  await page.settle();
  ok("pressing Chat shows the chat view", panel.hidden === false);
  ok("...and hides Needs you", page.needsView.hidden === true);
  ok("...and marks the tab selected", first.getAttribute("aria-selected") === "true");
  ok("...and the shell is revealed", page.shell.hidden === false);
  page.tabs.running.dispatch("click");
  await page.settle();
  ok("pressing Running hides the chat view", panel.hidden === true);
  ok("...and stops the chat's polling", page.chat.chatState.view === false
     && page.chat.chatState.pollTimer === 0);
});

await asyncSection("\n-- /?chat=<id> survives a 401 and a failed read, and comes back --", async () => {
  let chatReads = 0;
  const page = makePage({href: "https://console.example/?chat=" + CHAT_ID,
    overrides: [
      // The per-thread routes are registered first so the threads list below cannot
      // answer them: an override is matched from the start of the path.
      ["/api/service-jobs/chat/threads/", () => jsonResponse(200,
        messagesPage({messages: [message({message_id: CHAT_ID, seq: 1,
          text: "Where am I?"})], cursor: 4}))],
      ["/api/service-jobs/chat/threads",
        () => (chatReads++ === 0
          ? jsonResponse(401, {error: "unauthorised", detail: "sign in"})
          : jsonResponse(200, {threads: [thread()], checked_at: 1790000100}))],
    ]});
  await page.settle();
  await page.settle();
  ok("the deep link is remembered across the 401",
     page.chat.chatState.deepLink === CHAT_ID);
  ok("...and the reader was sent to the sign-in form",
     page.doc.getElementById("inbox-signin").hidden === false);
  ok("...in the Needs view, where the form lives", page.needsView.hidden === false);
  ok("...and the conversation is not rendered as empty",
     page.doc.getElementById("chat-empty").hidden === true);

  // The operator signs in: the form posts with the typed credential, the container
  // accepts, and the page returns to Chat at the same message.
  page.doc.getElementById("inbox-username").value = "operator";
  page.doc.getElementById("inbox-password").value = "the-password";
  page.doc.getElementById("inbox-login").dispatch("submit");
  await page.settle();
  await page.settle();
  ok("signing in returns to the Chat tab",
     page.doc.getElementById("inbox-view-chat").hidden === false);
  ok("...at the same message", page.chat.chatState.deepLink === CHAT_ID);
  const shown = page.doc.getElementById("chat-messages").children.find(
    (child) => child.getAttribute("data-message-id") === CHAT_ID);
  ok("...scrolled to and marked", shown
     && shown.getAttribute("data-chat-target") === "1" && shown.scrolled === true);
  ok("the typed credential was dropped from the form",
     page.doc.getElementById("inbox-password").value === "");

  // A read that cannot reach home keeps the link: the page is a link, not a reload.
  page.reset();
  page.chat.chatState.threadKnown = true;
  page.override("/api/service-jobs/chat/", () => Promise.reject(new Error("offline")));
  await page.chat.chatRefresh();
  ok("a failed read keeps the deep link", page.chat.chatState.deepLink === CHAT_ID);
  ok("...and shows the unreachable sentence",
     page.doc.getElementById("chat-unreachable").textContent
       .includes(page.chat.CHAT_UNREACHABLE));
  ok("...and does not navigate away",
     page.window.location.href === "https://console.example/?chat=" + CHAT_ID);
});

/* ── 12b. an inbox notice is labelled Needs you and opens its question ─────── */
await asyncSection("\n-- a Needs you notice is labelled, and its link opens the question in place --", async () => {
  const page = makePage({href: "https://console.example/", signedIn: true,
    overrides: [
      ["/api/service-jobs/inbox/needs", () => jsonResponse(200,
        {requests: [inboxRequest()], total: 1, truncated: false})],
    ]});
  await page.settle();
  const notice = message({message_id: OTHER_ID, seq: 1, author: "inbox", kind: "text",
    status: "posted", text: "Night fixer: May I delete the staging copy?\n"
      + "Waiting for your answer.", request_id: REQ_ID,
    job_id: "job_0123456789abcdef", link: "/?inbox=" + REQ_ID});
  page.chat.chatApply([notice]);
  const list = page.doc.getElementById("chat-messages");
  const shown = list.children.find((child) => child.getAttribute("data-message-id") === OTHER_ID);
  ok("the notice is in the conversation", Boolean(shown));
  ok("it is labelled Needs you, not by the internal author word",
     shown.textContent.includes("Needs you") && !shown.textContent.includes("inbox"));
  ok("it keeps the server's two lines as text",
     shown.children.some((child) => child.className === "chat-text"
       && child.textContent.includes("Waiting for your answer.")));
  const anchor = shown.children.find((child) => child.tagName === "A");
  ok("its link reads Open the question",
     anchor && anchor.textContent === "Open the question");
  ok("...and points at that exact request", anchor.href === "/?inbox=" + REQ_ID);

  anchor.dispatch("click");
  await page.settle();
  await page.settle();
  ok("pressing it shows the Needs you view", page.needsView.hidden === false);
  ok("...reveals the shell", page.shell.hidden === false);
  ok("...leaves the Chat view", page.doc.getElementById("inbox-view-chat").hidden === true);
  ok("...without a page load", page.window.location.href === "https://console.example/");
  const focused = page.doc.getElementById("inbox-needs-list").children.find(
    (child) => child.getAttribute("data-request-id") === REQ_ID);
  ok("...with that request marked and scrolled to", focused
     && focused.getAttribute("data-inbox-target") === "1" && focused.scrolled === true);

  // Every other message keeps its label and the plain "Open".
  const produced = page.chat.chatMessageNode(message({author: "night-fixer", seq: 2,
    status: "posted", link: "/?service_job_plan=" + PLAN_ID}), {});
  const planLink = produced.children.find((child) => child.tagName === "A");
  ok("another message still reads Open", planLink && planLink.textContent === "Open");
  ok("...and its plan link is a plain navigation, not a view change",
     planLink.href === "/?service_job_plan=" + PLAN_ID
     && Object.keys(planLink.listeners).length === 0);
  ok("...and its author label is its own name",
     produced.textContent.includes("night-fixer")
     && !produced.textContent.includes("Needs you"));

  // A notice's own words arrive as text, never as markup.
  const markup = page.chat.chatMessageNode(message({message_id: OTHER_ID, author: "inbox",
    kind: "text", status: "posted", text: REFUSED, link: "/?inbox=" + REQ_ID}), {});
  ok("a notice whose text looks like markup is not markup",
     markup.textContent.includes(REFUSED)
     && !markup.children.some((child) => child.tagName === "IMG"));
  ok("...and it renders exactly one anchor",
     markup.children.filter((child) => child.tagName === "A").length === 1);

  // Without the inbox script on the page the anchor is an ordinary link: the press is not
  // swallowed, so the browser follows the href it was given.
  const lone = loadChatFor(makeDom(), {path: () => Promise.reject(new Error("no network"))});
  const plain = lone.chatMessageNode(message({author: "inbox", status: "posted",
    link: "/?inbox=" + REQ_ID}), {});
  const plainLink = plain.children.find((child) => child.tagName === "A");
  let prevented = false;
  for (const handler of (plainLink.listeners.click || [])) {
    handler.call(plainLink, {preventDefault: () => { prevented = true; }});
  }
  ok("with no inbox script the notice's link is still followed by the browser",
     plainLink && plainLink.href === "/?inbox=" + REQ_ID && prevented === false);
});

/* ── 13. the live view of a session the assistant starts ────────────────────────────
   A session the launcher starts reports plain lines here: one per step, its time in this
   device's clock, the run's own figures and the state. The pane follows the end only for a
   reader who is there, never moves the conversation, and closes itself two minutes after
   the run ended or when the operator dismisses it. */
const RUN_ID = "run_0123456789abcdef";
const RUN_ID2 = "run_fedcba9876543210";

/** A timestamp the routes send, as they send it: seconds, no fractional part. */
function iso(ms) {
  return new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");
}

function liveRun(over) {
  const now = Date.now();
  return Object.assign({
    run_id: RUN_ID, job_id: "job_0123456789abcdef", title: "Tidy the runbook headings",
    agent_kind: "claude", state: "running", started_at: iso(now - 62000),
    last_activity_at: iso(now - 2000), ended_at: null, last_seq: 3,
    stats: {elapsed_s: 62, cost_usd: 0.34, budget_usd: 5, minutes: 60,
      model: "gpt-6-astra", effort: "xhigh", turns: 4},
  }, over || {});
}

function liveLines() {
  const now = Date.now();
  return [
    {seq: 1, at: iso(now - 60000), kind: "say", text: "Reading the runbook headings."},
    {seq: 2, at: iso(now - 40000), kind: "command", text: "npm test -- console"},
    {seq: 3, at: iso(now - 2000), kind: "result", text: "12 headings renamed"},
  ];
}

function activityPage(over) {
  const run = liveRun();
  return Object.assign({run_id: RUN_ID, state: "running", stats: run.stats,
    lines: liveLines(), last_seq: 3}, over || {});
}

function liveList(runs) {
  return jsonResponse(200, {runs: runs || [liveRun()],
    checked_at: Math.floor(Date.now() / 1000), keep_after_s: 120});
}

/** A page holding the pane on one live run, with the routes answering it. */
async function pageWithLiveRun(options) {
  const o = options || {};
  const page = makePage(Object.assign({signedIn: true}, o.page || {}));
  await page.settle();
  page.reset();
  page.override("/api/service-jobs/inbox/live", () => liveList(o.runs));
  page.override("/api/service-jobs/inbox/runs/", () => jsonResponse(200,
    o.activity || activityPage()));
  page.chat.chatShow();
  await page.chat.chatLiveRead();
  return page;
}

await asyncSection("\n-- a session Ada started shows beside the conversation --", async () => {
  const page = await pageWithLiveRun();
  const pane = page.doc.getElementById("chat-live");
  ok("the pane is shown while a run is live", pane.hidden === false);
  ok("it names the run", page.doc.getElementById("chat-live-title").textContent
     === "Tidy the runbook headings");
  ok("it names the agent, the model and the effort",
     page.doc.getElementById("chat-live-meta").textContent
       === "claude · gpt-6-astra · effort xhigh");
  const stats = page.doc.getElementById("chat-live-stats").textContent;
  ok("it shows the cost against both limits",
     stats.includes("cost 0.34 of 5.00 US dollars, 60 minutes"), stats);
  ok("...and the elapsed time", stats.includes("Elapsed 1m 2s"), stats);
  ok("...and the turns", stats.includes("4 turns"), stats);
  ok("the state is the run's own word",
     page.doc.getElementById("chat-live-state").textContent === "running");
  const lines = page.doc.getElementById("chat-live-lines");
  const shown = lines.querySelectorAll(".chat-live-line");
  ok("every step is one line", shown.length === 3, shown.length);
  ok("...in the order it happened",
     shown.map((node) => node.getAttribute("data-seq")).join(",") === "1,2,3");
  ok("...with the time in this device's clock",
     /^\d{2}:\d{2}:\d{2}$/.test(shown[0].children[0].textContent), shown[0].children[0].textContent);
  ok("...a plain word for each kind",
     shown.map((node) => node.children[1].textContent).join(",") === "claude says,claude ran,result",
     shown.map((node) => node.children[1].textContent).join(","));
  ok("...and the step's own text as text",
     shown[1].children[2].textContent === "npm test -- console");
  ok("the line's text is monospace and wraps (chat.css)",
     /\.chat-live-line-text[^}]*white-space: pre-wrap/.test(readFileSync(CSS_FILE, "utf8")));
  ok("the empty line is hidden while there are steps",
     page.doc.getElementById("chat-live-empty").hidden === true);
  ok("the conversation beside it was not touched",
     page.doc.getElementById("chat-messages").children.length === 0);
  page.chat.chatHide();
});

await asyncSection("\n-- the pane is laid out beside Chat, and a narrow screen keeps the text box --", async () => {
  const page = await pageWithLiveRun();
  const pane = page.doc.getElementById("chat-live");
  const card = page.doc.getElementById("inbox-view-chat").children[0];
  const panes = card.children.find((child) => child.className.includes("chat-panes"));
  const conversation = panes.children.find(
    (child) => child.className.includes("chat-conversation"));
  ok("the pane is a sibling of the conversation, not part of it",
     panes.children.includes(pane) && panes.children.includes(conversation)
     && conversation.children.includes(page.doc.getElementById("chat-messages")));
  ok("it sits between the conversation and the text box",
     panes.children.indexOf(pane) < panes.children.indexOf(
       page.doc.getElementById("chat-composer")));
  const css = readFileSync(CSS_FILE, "utf8");
  ok("a wide screen is two columns, the conversation the wider one (chat.css)",
     css.includes("@media (min-width: 840px) and (min-height: 480px)")
     && css.includes("minmax(0, 3fr) minmax(0, 2fr)"));
  ok("a wide screen puts the text box under the conversation (chat.css)",
     /grid-template-areas:\s*"conversation live"\s*"composer live"/.test(css));
  const sheetRule = (css.match(/\.chat-live\.chat-live-open \{[^}]*\}/) || [""])[0];
  ok("a narrow screen opens the steps as a sheet of at most half the height (chat.css)",
     /max-height: 30vh/.test(sheetRule) && /max-height: 30dvh/.test(sheetRule)
     && !/max-height: (?:[5-9]\d|\d{3,})(?:d?vh)/.test(sheetRule), sheetRule);
  ok("a narrow screen keeps the steps collapsed until told (chat.css)",
     /\.chat-live-lines \{[^}]*display: none/.test(css));
  ok("the strip shows the newest step and the elapsed time",
     page.doc.getElementById("chat-live-newest").textContent.includes("12 headings renamed")
     && page.doc.getElementById("chat-live-now").textContent === "1m 2s");
  ok("the strip is closed to begin with",
     !pane.className.includes("chat-live-open")
     && page.doc.getElementById("chat-live-toggle").textContent === "Show the steps");
  page.doc.getElementById("chat-live-toggle").dispatch("click");
  ok("one press opens the sheet", pane.className.includes("chat-live-open")
     && page.doc.getElementById("chat-live-toggle").textContent === "Hide the steps"
     && page.doc.getElementById("chat-live-toggle").getAttribute("aria-expanded") === "true");
  page.doc.getElementById("chat-live-toggle").dispatch("click");
  ok("and one press closes it again", !pane.className.includes("chat-live-open"));
  page.chat.chatHide();

  const wide = await pageWithLiveRun({page: {wide: true}});
  const widePane = wide.doc.getElementById("chat-live");
  const wideToggle = wide.doc.getElementById("chat-live-toggle");
  ok("on a wide screen the steps are always shown",
     !widePane.className.includes("chat-live-open"));
  wideToggle.dispatch("click");
  ok("...and the strip's control does nothing there",
     !widePane.className.includes("chat-live-open"));
  wide.chat.chatHide();
});

await asyncSection("\n-- a second live run is counted, not drawn over the first --", async () => {
  const page = await pageWithLiveRun({runs: [liveRun(),
    liveRun({run_id: RUN_ID2, title: "Check the backups"})]});
  ok("the newest run is the one shown",
     page.doc.getElementById("chat-live-title").textContent === "Tidy the runbook headings");
  ok("...and the other is named as being under Running",
     page.doc.getElementById("chat-live-note").textContent
       === "+1 more under Running"
     && page.doc.getElementById("chat-live-note").hidden === false);
  page.chat.chatHide();

  const alone = await pageWithLiveRun();
  ok("one live run says nothing about others",
     alone.doc.getElementById("chat-live-note").hidden === true);
  alone.chat.chatHide();
});

await asyncSection("\n-- the run ends: the outcome stays until it is dismissed or replaced --", async () => {
  const ended = Date.now() - 30000;
  const page = await pageWithLiveRun({runs: [liveRun({state: "completed",
    ended_at: iso(ended), stats: Object.assign({}, liveRun().stats, {elapsed_s: 300})})],
    activity: activityPage({state: "completed",
      stats: Object.assign({}, liveRun().stats, {elapsed_s: 300})})});
  const pane = page.doc.getElementById("chat-live");
  ok("an ended run is still shown, with its outcome",
     page.doc.getElementById("chat-live").hidden === false
     && page.doc.getElementById("chat-live-state").textContent === "completed");
  ok("...its stored lines",
     page.doc.getElementById("chat-live-lines").querySelectorAll(".chat-live-line").length === 3);
  ok("...and an elapsed time that no longer ticks",
     page.doc.getElementById("chat-live-stats").textContent.includes("Elapsed 5m")
     && page.chat.chatLiveElapsed() === 300);
  ok("it is still on screen inside the two minutes", pane.hidden === false);
  const later = await pageWithLiveRun({runs: [liveRun({state: "completed",
    ended_at: iso(Date.now() - page.chat.CHAT_LIVE_WINDOW_MS - 5000)})],
    activity: activityPage({state: "completed"})});
  later.chat.chatLiveCheckClose();
  // The run's output must stay readable after the run ends: the pane keeps the stored
  // lines and the outcome until it is dismissed or replaced.
  ok("a run that has been over for longer than that is STILL shown",
     later.doc.getElementById("chat-live").hidden === false
     && later.doc.getElementById("chat-live-lines").querySelectorAll(".chat-live-line").length === 3);
  later.override("/api/service-jobs/inbox/live", () => liveList([]));
  await later.chat.chatLiveRead();
  ok("...and when the live list no longer carries it",
     later.doc.getElementById("chat-live").hidden === false
     && later.doc.getElementById("chat-live-title").textContent === "Tidy the runbook headings");
  ok("the device remembers which session it showed",
     JSON.parse(later.liveStore.get(later.chat.CHAT_LIVE_LAST_KEY) || "{}").run_id === RUN_ID);
  later.override("/api/service-jobs/inbox/live", () => liveList([liveRun({run_id: RUN_ID2,
    title: "Check the backups"})]));
  await later.chat.chatLiveRead();
  ok("a session Ada starts after it takes its place",
     later.doc.getElementById("chat-live-title").textContent === "Check the backups");
  later.chat.chatHide();

  // After a reload, with nothing live, the last session is read again from home.
  const again = makePage({signedIn: true});
  await again.settle();
  again.reset();
  again.liveStore.set(again.chat.CHAT_LIVE_LAST_KEY, JSON.stringify({run_id: RUN_ID,
    title: "Tidy the runbook headings", agent_kind: "claude"}));
  again.override("/api/service-jobs/inbox/live", () => liveList([]));
  again.override("/api/service-jobs/inbox/runs/", () => jsonResponse(200,
    activityPage({state: "completed"})));
  again.chat.chatShow();
  await again.chat.chatLiveRead();
  ok("after a reload the last session is shown again, with its lines and its outcome",
     again.doc.getElementById("chat-live").hidden === false
     && again.doc.getElementById("chat-live-title").textContent === "Tidy the runbook headings"
     && again.doc.getElementById("chat-live-state").textContent === "completed"
     && again.doc.getElementById("chat-live-lines").querySelectorAll(".chat-live-line").length === 3,
     again.doc.getElementById("chat-live-state").textContent);
  again.doc.getElementById("chat-live-dismiss").dispatch("click");
  await again.chat.chatLiveRead();
  ok("...and Dismiss takes it away for good",
     again.doc.getElementById("chat-live").hidden === true
     && !again.liveStore.has(again.chat.CHAT_LIVE_LAST_KEY));
  again.chat.chatHide();
  page.chat.chatHide();
});

await asyncSection("\n-- Dismiss closes it, and the device remembers which run --", async () => {
  const page = await pageWithLiveRun();
  const pane = page.doc.getElementById("chat-live");
  page.doc.getElementById("chat-live-dismiss").dispatch("click");
  ok("Dismiss closes the pane", pane.hidden === true);
  ok("...and the run id is kept on the device",
     JSON.parse(page.liveStore.get(page.chat.CHAT_LIVE_DISMISS_KEY) || "[]").includes(RUN_ID));
  await page.chat.chatLiveRead();
  ok("a dismissed run does not come back on the next read", pane.hidden === true);
  await page.chat.chatLiveRead();
  ok("...nor on the one after it", pane.hidden === true);

  page.override("/api/service-jobs/inbox/live", () => liveList([liveRun({run_id: RUN_ID2,
    title: "Check the backups"})]));
  await page.chat.chatLiveRead();
  ok("a different run still shows", pane.hidden === false
     && page.doc.getElementById("chat-live-title").textContent === "Check the backups");

  // A store that refuses to be written is a lost memory, not a broken pane.
  page.window.localStorage.setItem = () => { throw new Error("quota"); };
  page.doc.getElementById("chat-live-dismiss").dispatch("click");
  ok("a full or refused store still closes the pane", pane.hidden === true);
  page.chat.chatHide();

  // A store that cannot be read at all is the same.
  const broken = makePage({signedIn: true});
  broken.window.localStorage.getItem = () => { throw new Error("denied"); };
  ok("an unreadable store is not an error", Array.isArray(broken.chat.chatLiveState.dismissed));
});

await asyncSection("\n-- 12 seconds without a read is not live, and the clock stops --", async () => {
  const page = await pageWithLiveRun();
  const note = page.doc.getElementById("chat-live-note");
  ok("a fresh read is live", page.chat.chatLiveIsLive() === true && note.hidden === true);
  ok("the clock is counting from the read", page.chat.chatLiveElapsed() >= 62);
  page.chat.chatLiveState.lastReadAt = (Date.now() - page.chat.CHAT_LIVE_STALE_MS - 1000) / 1000;
  page.chat.chatLiveRender();
  ok("after 12 seconds it says in words that it is not live",
     note.hidden === false && note.textContent === page.chat.CHAT_LIVE_NOT_LIVE, note.textContent);
  ok("...and the elapsed clock stops rather than guessing",
     page.chat.chatLiveElapsed() === 62);
  ok("the figures say the clock has stopped",
     page.doc.getElementById("chat-live-stats").textContent.includes("(stopped)"));

  const lost = await pageWithLiveRun();
  lost.override("/api/service-jobs/inbox/live", () => Promise.reject(new Error("offline")));
  lost.override("/api/service-jobs/inbox/runs/", () => Promise.reject(new Error("offline")));
  lost.chat.chatLiveState.listReadAt = 0;
  await lost.chat.chatLiveRead();
  ok("a read that cannot reach home keeps the pane and its steps",
     lost.doc.getElementById("chat-live").hidden === false
     && lost.doc.getElementById("chat-live-lines").querySelectorAll(".chat-live-line").length === 3);
  ok("...and says it is not live",
     lost.doc.getElementById("chat-live-note").textContent === lost.chat.CHAT_LIVE_NOT_LIVE);
  lost.chat.chatHide();
  page.chat.chatHide();
});

await asyncSection("\n-- Watch opens Chat on exactly that run, ended or not --", async () => {
  const page = makePage({signedIn: true});
  await page.settle();
  page.reset();
  const ended = liveRun({state: "failed", ended_at: iso(Date.now() - 20000)});
  page.override("/api/service-jobs/inbox/live", () => liveList([ended]));
  page.override("/api/service-jobs/inbox/runs/", () => jsonResponse(200,
    activityPage({state: "failed"})));
  page.window.consoleChat.watchRun(RUN_ID);
  await page.settle();
  const pane = page.doc.getElementById("chat-live");
  ok("the Watch press opens the Chat tab",
     page.doc.getElementById("inbox-view-chat").hidden === false);
  ok("...with the pane on that run", pane.hidden === false
     && page.doc.getElementById("chat-live-title").textContent === "Tidy the runbook headings");
  ok("...its steps opened, not left as a closed strip",
     pane.className.includes("chat-live-open"));
  ok("an ended run shows its stored steps",
     page.doc.getElementById("chat-live-lines").querySelectorAll(".chat-live-line").length === 3
     && page.doc.getElementById("chat-live-state").textContent === "failed");

  const gone = await pageWithLiveRun({runs: []});
  gone.window.consoleChat.watchRun(RUN_ID);
  await gone.settle();
  ok("a run the live list no longer carries is still read back",
     gone.doc.getElementById("chat-live").hidden === false
     && gone.doc.getElementById("chat-live-lines").querySelectorAll(".chat-live-line").length === 3,
     gone.chat.chatLiveState.runId);
  gone.window.consoleChat.watchRun("not-a-run-id");
  ok("Watch ignores anything that is not a run id",
     gone.chat.chatLiveState.runId === RUN_ID);
  gone.chat.chatHide();
  page.chat.chatHide();
});

await asyncSection("\n-- the pane polls every 5 seconds while live, the list every 15 otherwise --", async () => {
  const page = await pageWithLiveRun();
  ok("a live run polls every 5 seconds", page.chat.chatLiveDelay() === 5000);
  page.chat.chatLiveState.state = "completed";
  ok("an ended run polls the list every 15 seconds", page.chat.chatLiveDelay() === 15000);
  page.chat.chatLiveState.state = "running";
  page.override("/api/service-jobs/inbox/live", () => liveList());
  page.reset();
  await page.chat.chatLiveRead();
  await page.chat.chatLiveRead();
  const listReads = page.calls.filter((call) => call.path === "/api/service-jobs/inbox/live");
  ok("the list is not re-read on every 5-second tick", listReads.length === 0, listReads.length);
  const activityReads = page.calls.filter(
    (call) => call.path.startsWith("/api/service-jobs/inbox/runs/"));
  ok("only the steps are", activityReads.length === 2, activityReads.length);
  ok("...asking for what it does not already hold",
     String(activityReads[1].path).endsWith("?after=3"), activityReads[1].path);

  page.doc.visibilityState = "hidden";
  page.chat.chatLiveSchedule();
  ok("a hidden document does not poll", page.chat.chatLiveState.timer === 0);
  page.doc.visibilityState = "visible";
  page.chat.chatLiveSchedule();
  ok("a shown one does", Boolean(page.chat.chatLiveState.timer));
  page.chat.chatHide();
  ok("leaving the tab stops it", page.chat.chatLiveState.timer === 0);
});

await asyncSection("\n-- the pane keeps 300 lines, and line text is never markup --", async () => {
  const many = [];
  for (let seq = 1; seq <= 305; seq += 1) {
    many.push({seq, at: iso(Date.now() - (305 - seq) * 1000), kind: "read",
      text: seq === 305 ? REFUSED : "file " + seq});
  }
  const page = await pageWithLiveRun({activity: activityPage({lines: many, last_seq: 305})});
  const list = page.doc.getElementById("chat-live-lines");
  const shown = list.querySelectorAll(".chat-live-line");
  ok("the newest 300 lines are kept on screen", shown.length === page.chat.CHAT_LIVE_KEEP,
     shown.length);
  ok("...which are the newest ones",
     shown.map((node) => Number(node.getAttribute("data-seq")))[0] === 6);
  const last = shown[shown.length - 1];
  ok("a step whose text looks like markup is text",
     last.children[2].textContent === REFUSED
     && !last.children.some((child) => child.tagName === "IMG"));
  page.chat.chatHide();
});

await asyncSection("\n-- the pane follows its own end, and only for a reader who is there --", async () => {
  const page = await pageWithLiveRun();
  const list = page.doc.getElementById("chat-live-lines");
  const chatList = page.doc.getElementById("chat-messages");
  const chatTop = chatList.scrollTop;
  list.scrollHeight = 900;
  list.clientHeight = 300;
  list.scrollTop = 900;
  page.chat.chatLiveState.settleUntil = 0;
  list.dispatch("scroll");
  ok("a reader at the end is following", page.chat.chatLiveState.pinned === true);
  page.reset();
  page.override("/api/service-jobs/inbox/live", () => liveList());
  page.override("/api/service-jobs/inbox/runs/", () => jsonResponse(200,
    activityPage({lines: [{seq: 4, at: iso(Date.now()), kind: "note", text: "Next: the cards"}],
      last_seq: 4})));
  list.scrollHeight = 1000;
  await page.chat.chatLiveRead();
  ok("a new step follows the end for them", list.scrollTop === 1000);

  list.scrollTop = 0;
  page.chat.chatLiveState.settleUntil = 0;
  list.dispatch("scroll");
  ok("scrolling back stops the following", page.chat.chatLiveState.pinned === false);
  page.reset();
  page.override("/api/service-jobs/inbox/live", () => liveList());
  page.override("/api/service-jobs/inbox/runs/", () => jsonResponse(200,
    activityPage({lines: [{seq: 5, at: iso(Date.now()), kind: "say", text: "Carrying on"}],
      last_seq: 5})));
  list.scrollHeight = 1100;
  await page.chat.chatLiveRead();
  ok("a new step does not drag a reader who scrolled back", list.scrollTop === 0);
  ok("...and the conversation beside it did not move", chatList.scrollTop === chatTop);
  page.chat.chatHide();
});

await asyncSection("\n-- Running offers Watch on a run that is publishing steps --", async () => {
  const page = makePage({signedIn: true});
  await page.settle();
  page.reset();
  page.override("/api/service-jobs/inbox/running", () => jsonResponse(200, {jobs: [
    {job: {job_id: "job_0123456789abcdef", title: "Night fixer", host: "host-b",
      session: "s1", card: "", pr: "", created: Math.floor(Date.now() / 1000),
      progress: {text: "Reading the diff", at: Math.floor(Date.now() / 1000)}},
      runs: [
        {run_id: RUN_ID, job_id: "job_0123456789abcdef", parent_run_id: null,
          title: "Night shift", agent_kind: "claude", host: "host-b", launch_mode: "local",
          state: "running", last_contact: Math.floor(Date.now() / 1000), state_at: 0,
          created: 0, accepts_answers: true, view_only: false, stale: false,
          silent_for_s: 0, outcome_unknown: false},
        {run_id: RUN_ID2, job_id: "job_0123456789abcdef", parent_run_id: null,
          title: "Quiet shift", agent_kind: "codex", host: "host-b", launch_mode: "local",
          state: "running", last_contact: Math.floor(Date.now() / 1000), state_at: 0,
          created: 0, accepts_answers: true, view_only: false, stale: false,
          silent_for_s: 0, outcome_unknown: false},
      ]},
  ], stale_after_s: 1800}));
  page.override("/api/service-jobs/inbox/live", () => liveList());
  page.override("/api/service-jobs/inbox/runs/", () => jsonResponse(200, activityPage()));
  await page.inbox.inboxLoadRunning();
  const list = page.doc.getElementById("inbox-running-list");
  const watches = list.querySelectorAll("button")
    .filter((button) => button.textContent === "Watch");
  ok("a run publishing steps has a Watch control", watches.length === 1, watches.length);
  ok("...on that exact run", watches[0].getAttribute("data-run-id") === RUN_ID);
  ok("a run with no activity has none",
     !list.querySelectorAll("button").some((button) =>
       button.textContent === "Watch" && button.getAttribute("data-run-id") === RUN_ID2));
  watches[0].dispatch("click");
  await page.settle();
  ok("pressing it opens Chat on that run",
     page.doc.getElementById("inbox-view-chat").hidden === false
     && page.chat.chatLiveState.runId === RUN_ID);
  page.chat.chatHide();

  page.reset();
  page.override("/api/service-jobs/inbox/running", () => jsonResponse(200, {jobs: [
    {job: {job_id: "job_0123456789abcdef", title: "Night fixer", host: "host-b"},
      runs: [{run_id: RUN_ID, job_id: "job_0123456789abcdef", state: "running",
        title: "Night shift", agent_kind: "claude", host: "host-b"}]},
  ], stale_after_s: 1800}));
  page.override("/api/service-jobs/inbox/live", () => Promise.reject(new Error("offline")));
  await page.inbox.inboxLoadRunning();
  ok("a live list that cannot be read leaves the Running view honest, with no Watch",
     list.querySelectorAll("button").every((button) => button.textContent !== "Watch")
     // The Running summary counts the run in its summary line, as "1 live run".
     && page.doc.getElementById("inbox-running-state").textContent.includes("1 live run"));
});

/* ── 14. sw.js: /api/ stays uncached, and a notification opens the exact message ── */
await asyncSection("\n-- the service worker keeps chat out of its cache and opens the right message --", async () => {
  const source = readFileSync(SW_FILE, "utf8").replace(/\r\n/g, "\n");
  const opened = [];
  const client = {
    focus: async () => {},
    navigate: async (url) => { opened.push(url); return null; },
  };
  const clients = {
    matchAll: async () => [client],
    openWindow: async (url) => { opened.push(url); return null; },
  };
  const listeners = {};
  const self = {
    location: {origin: "https://console.example"},
    clients,
    registration: {showNotification: async () => {}},
    addEventListener: (type, fn) => { listeners[type] = fn; },
    skipWaiting: async () => {},
  };
  const factory = new Function("self", "caches", "fetch", source
    + "\n;return {CACHE, CORE, safeNotificationUrl, openOrFocus, legacyApprovalUrl};");
  const sw = factory(self, {open: async () => ({addAll: async () => {}}), keys: async () => [],
    delete: async () => {}, match: async () => null}, () => Promise.reject(new Error("no network")));
  ok("the cache name carries the prefix that scopes cache cleanup to this app",
     /^lo-console-v\d+$/.test(sw.CACHE), sw.CACHE);
  ok("chat.js is not precached", !sw.CORE.includes("/chat.js"));
  ok("chat.css is not precached", !sw.CORE.includes("/chat.css"));
  ok("inbox.js is still not precached", !sw.CORE.includes("/inbox.js"));

  ok("a notification may open an exact chat message",
     sw.safeNotificationUrl("/?chat=" + CHAT_ID) === "/?chat=" + CHAT_ID);
  ok("...an exact inbox request",
     sw.safeNotificationUrl("/?inbox=" + REQ_ID) === "/?inbox=" + REQ_ID);
  ok("...an exact service-job plan",
     sw.safeNotificationUrl("/?service_job_plan=" + PLAN_ID)
       === "/?service_job_plan=" + PLAN_ID);
  ok("...and nothing else", sw.safeNotificationUrl("/?chat=msg_short") === "/"
     && sw.safeNotificationUrl("https://evil.example/?chat=" + CHAT_ID) === "/"
     && sw.safeNotificationUrl("/?next=" + CHAT_ID) === "/");

  const press = listeners.notificationclick;
  ok("the worker listens for a notification press", typeof press === "function");
  const pressAgain = async (url, action) => {
    opened.length = 0;
    let waited = null;
    press({action: action || "", notification: {close() {}, data: {url: url}},
      waitUntil: (promise) => { waited = promise; }});
    if (waited) await waited;
    return waited !== null;
  };
  if (typeof press === "function") {
    const waited = await pressAgain("/?chat=" + CHAT_ID);
    ok("a press opens the message the notification named, once",
       opened.length === 1 && opened[0] === "/?chat=" + CHAT_ID, opened);
    ok("...through one waitUntil", Boolean(waited));
    await pressAgain("/?chat=msg_short");
    ok("a press naming anything else opens the console root",
       opened.length === 1 && opened[0] === "/", opened);
    await pressAgain("/?inbox=" + REQ_ID);
    ok("a press may name an inbox request too", opened[0] === "/?inbox=" + REQ_ID, opened);
  }

  // Activation removes this app's own older caches and nothing else on the origin.
  const removed = [];
  const owned = new Function("self", "caches", "fetch", source + "\n;return CACHE;");
  const activations = {};
  owned({...self, addEventListener: (type, fn) => { activations[type] = fn; }, clients: {claim: async () => {}}},
    {open: async () => ({addAll: async () => {}}),
     keys: async () => ["lo-console-v0", sw.CACHE, "another-app-v3", "workbox-precache"],
     delete: async (key) => { removed.push(key); return true; }, match: async () => null},
    () => Promise.reject(new Error("no network")));
  let settled = null;
  activations.activate({waitUntil: (promise) => { settled = promise; }});
  await settled;
  ok("activation removes this app's older cache", removed.includes("lo-console-v0"), removed);
  ok("...keeps the current one", !removed.includes(sw.CACHE), removed);
  ok("...and leaves every other cache on the origin alone",
     !removed.includes("another-app-v3") && !removed.includes("workbox-precache"), removed);

  const fetchListener = listeners.fetch;
  let responded = false;
  if (typeof fetchListener === "function") {
    fetchListener({request: {method: "GET", url: "https://console.example/api/service-jobs/chat/threads"},
      respondWith: () => { responded = true; }});
  }
  ok("nothing under /api/ is answered from the cache", responded === false);
  const assetCached = [];
  if (typeof fetchListener === "function") {
    fetchListener({request: {method: "GET", url: "https://console.example/chat.js"},
      respondWith: (answer) => {
        assetCached.push("chat.js");
        // This harness's fetch only fails; the worker's own promise is settled here so a
        // rejection cannot escape as an unhandled one in a later section.
        Promise.resolve(answer).catch(() => {});
      }});
  }
  ok("a static asset still goes through the cache-or-network path",
     assetCached.length === 1);
});

/* The conversation the server holds, read the way the shipped routes read it: one page of
   updates after a change cursor, the page that ends at the newest message, or the page that
   ends just before a seq. */
function pagedServer(records) {
  return async (url) => {
    const params = new URL(String(url), "https://console.example").searchParams;
    const asked = Number(params.get("limit") || 100);
    const limit = Number.isFinite(asked) && asked > 0 ? Math.min(200, asked) : 100;
    const all = records.messages;
    const newestChange = all.length ? all[all.length - 1].change : 0;
    const page = (list, more) => messagesPage({messages: list, cursor: newestChange,
      more: more, oldest_seq: list.length ? list[0].seq : 0,
      newest_seq: list.length ? list[list.length - 1].seq : 0});
    if (params.get("newest")) {
      const shown = all.slice(-limit);
      return jsonResponse(200, page(shown, shown.length ? shown[0].seq > 1 : false));
    }
    if (params.get("before")) {
      const older = all.filter((item) => item.seq < Number(params.get("before")));
      const shown = older.slice(-limit);
      return jsonResponse(200, page(shown, older.length > limit));
    }
    const after = Number(params.get("after") || 0);
    const grown = all.filter((item) => item.change > after);
    const shown = grown.slice(0, limit);
    // A read after a change cursor carries the cursor of what it returned, as the route does.
    return jsonResponse(200, Object.assign(page(shown, grown.length > limit), {
      cursor: shown.length ? shown[shown.length - 1].change : after}));
  };
}

/** A conversation of 10,000 messages, as the page would read it back. */
const LONG_COUNT = 10000;
function longMessages(count) {
  const out = [];
  const now = Math.floor(Date.now() / 1000);
  for (let seq = 1; seq <= count; seq += 1) {
    const theirs = seq % 2 === 0;
    out.push(message({message_id: "msg_" + String(seq).padStart(16, "0"), seq: seq,
      change: seq, author: theirs ? "assistant" : "owner",
      status: theirs ? "posted" : "replied", text: "message " + seq,
      created: now - (count - seq)}));
  }
  return out;
}

/* ── 15. a lost send answer, and the reload after it ───────────────────────────
   The draft is persisted with the client message id, so a reload after a lost answer
   sends the same words under the same id and the server does not store a second message.
   The id is reconciled by the first read of the new page, and a deliberate later send of
   the same words is still a new message. */
function storeMessageOn(server, body) {
  const already = server.messages.find(
    (item) => item.client_message_id === body.client_message_id);
  if (already) return {message: already, replayed: true};
  server.seq += 1;
  const saved = message({message_id: "msg_" + String(server.seq).padStart(16, "0"),
    seq: server.seq, change: server.seq, text: body.text, status: "saved",
    client_message_id: body.client_message_id});
  server.messages.push(saved);
  return {message: saved, replayed: false};
}

await asyncSection("\n-- /?watch=<run_id>, the View session link, opens Chat on that run --", async () => {
  const page = makePage({href: "https://console.example/?watch=" + RUN_ID, signedIn: true,
    overrides: [["/api/service-jobs/inbox/live", () => liveList()],
      ["/api/service-jobs/inbox/runs/", () => jsonResponse(200, activityPage())]]});
  await page.settle();
  await page.settle();
  ok("the link opens the Chat view", page.doc.getElementById("inbox-view-chat").hidden === false);
  ok("...with the live view on that exact run", page.chat.chatLiveState.runId === RUN_ID);
  const odd = makePage({href: "https://console.example/?watch=not-a-run", signedIn: true});
  await odd.settle();
  ok("a link that names no run opens nothing", !odd.chat.chatLiveState.runId);
});

await asyncSection("\n-- 6. a reload after a lost answer sends one message, not two --", async () => {
  const server = {messages: [], seq: 0};
  const first = makePage({signedIn: true});
  first.chat.chatState.threadKnown = true;
  first.override("/api/service-jobs/chat/threads/", async (url, init) => {
    if (init && init.method === "POST") {
      storeMessageOn(server, JSON.parse(init.body));   // stored, and the answer never arrives
      return Promise.reject(new Error("the answer was lost"));
    }
    return pagedServer(server)(url);
  });
  const area = first.doc.getElementById("chat-text");
  area.value = "Did the fixer finish?";
  area.dispatch("input");
  await first.chat.chatSend();
  await first.settle();
  const sentId = JSON.parse(first.store.get("console-chat-pending") || "{}").id;
  ok("the message was stored on the server", server.messages.length === 1);
  ok("...the lost answer left it as unsent on the page",
     first.doc.getElementById("chat-messages").children.some(
       (child) => child.className.includes("chat-unsent")));
  ok("...and the id it was sent under is stored with the draft",
     Boolean(sentId)
     && sentId === JSON.parse(first.chatPosts()[0].init.body).client_message_id,
     {sentId: sentId, stored: Array.from(first.store.keys())});

  // The page is reloaded: the same session storage, a new page instance.
  const second = makePage({signedIn: true, session: Array.from(first.store)});
  second.chat.chatState.threadKnown = true;
  second.override("/api/service-jobs/chat/threads/", async (url, init) => {
    if (init && init.method === "POST") {
      return jsonResponse(200, storeMessageOn(server, JSON.parse(init.body)));
    }
    return pagedServer(server)(url);
  });
  second.chat.chatShow();
  await second.settle(10);
  ok("the reload sees the server already has that id", second.chatPosts().length === 0,
     second.chatPosts().length);
  ok("...so nothing is sent a second time", server.messages.length === 1,
     server.messages.length);
  ok("...the stored id and the draft are gone",
     !second.store.has("console-chat-pending") && !second.store.has("console-chat-draft"),
     Array.from(second.store.keys()));
  const list = second.doc.getElementById("chat-messages");
  ok("...the conversation shows the one message",
     list.children.length === 1
     && list.children[0].getAttribute("data-message-id") === server.messages[0].message_id,
     list.children.length);
  ok("...with no unsent bubble beside it",
     !list.children.some((child) => child.className.includes("chat-unsent")));

  // One message, one assistant run: the turn is the one the server stored, and the same
  // words may still be sent again on purpose, as a new message.
  const again = second.doc.getElementById("chat-text");
  again.value = "Did the fixer finish?";
  again.dispatch("input");
  await second.chat.chatSend();
  const ids = second.chatPosts().map((call) => JSON.parse(call.init.body).client_message_id);
  ok("the same words can be sent again on purpose",
     ids.length === 1 && ids[0] !== sentId, {ids: ids, first: sentId});
  ok("...and land as a second message, not a replay of the first",
     server.messages.length === 2, server.messages.length);

  // The other half: the server did NOT store it, so the reload retries under the SAME id.
  const lost = {messages: [], seq: 0};
  const third = makePage({signedIn: true, session: Array.from(first.store)});
  third.chat.chatState.threadKnown = true;
  third.override("/api/service-jobs/chat/threads/", async (url, init) => {
    if (init && init.method === "POST") {
      return jsonResponse(200, storeMessageOn(lost, JSON.parse(init.body)));
    }
    return pagedServer(lost)(url);
  });
  third.chat.chatShow();
  await third.settle(10);
  const retried = third.chatPosts().map((call) => JSON.parse(call.init.body).client_message_id);
  ok("a message the server does not hold is sent again under the SAME id",
     retried.length === 1 && retried[0] === sentId, {retried: retried, first: sentId});
  ok("...and lands as one message", lost.messages.length === 1, lost.messages.length);
});

/* ── 16. Retry after a direct read that did not reach home ────────────────────── */
await asyncSection("\n-- 7. a failed direct read, then Retry, lands on that message --", async () => {
  const linkedMessage = () => message({message_id: OTHER_ID, seq: 500, author: "assistant",
    status: "posted", text: "the linked message", change: 900});
  const nearbyPage = () => messagesPage({messages: [message({seq: 1, text: "far away",
    status: "replied"})], cursor: 900, more: false});

  const page = makePage({href: "https://console.example/?chat=" + OTHER_ID});
  page.chat.chatState.threadKnown = true;
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200, nearbyPage()));
  let directReads = 0;
  page.override("/api/service-jobs/chat/messages/", () => {
    directReads += 1;
    if (directReads === 1) return Promise.reject(new Error("offline"));
    return jsonResponse(200, {message: linkedMessage(), thread: thread()});
  });
  // The page opens on its own: this is the read the deep link causes at boot.
  await page.settle(10);
  const box = page.doc.getElementById("chat-unreachable");
  const retry = box.children.find((child) => child.tagName === "BUTTON"
    && child.textContent === "Retry");
  ok("a direct read that did not reach home says so", box.hidden === false && Boolean(retry));
  ok("...having asked home once", directReads === 1, directReads);
  retry.dispatch("click");
  await page.settle(10);
  ok("Retry asks home again", directReads === 2, directReads);
  const list = page.doc.getElementById("chat-messages");
  const shown = list.children.find(
    (child) => child.getAttribute("data-message-id") === OTHER_ID);
  ok("...and lands on that exact message", Boolean(shown));
  ok("...marked as the link's target", Boolean(shown)
     && shown.getAttribute("data-chat-target") === "1" && shown.scrolled === true);

  // The same link with a sign-in BETWEEN the two attempts: the page is signed in and reads
  // its conversation, the direct read cannot reach home, and the Retry answers 401 because
  // the session expired in between.
  const away = makePage({href: "https://console.example/?chat=" + OTHER_ID});
  away.chat.chatState.threadKnown = true;
  let signed = true;
  let attempts = 0;
  away.override("/api/service-jobs/chat/threads/", () => (signed
    ? jsonResponse(200, nearbyPage())
    : jsonResponse(401, {error: "unauthorised", detail: "Sign in first."})));
  away.override("/api/service-jobs/chat/messages/", () => {
    attempts += 1;
    if (attempts === 1) return Promise.reject(new Error("offline"));
    if (!signed) return jsonResponse(401, {error: "unauthorised", detail: "Sign in first."});
    return jsonResponse(200, {message: linkedMessage(), thread: thread()});
  });
  await away.settle(10);
  const awayBox = away.doc.getElementById("chat-unreachable");
  const awayRetry = awayBox.children.find((child) => child.tagName === "BUTTON"
    && child.textContent === "Retry");
  ok("the link survives a direct read that could not reach home",
     awayBox.hidden === false && Boolean(awayRetry));
  signed = false;                            // the session expires between the attempts
  awayRetry.dispatch("click");
  await away.settle(10);
  ok("the Retry says the sign-in is needed",
     away.doc.getElementById("inbox-signin").hidden === false);
  ok("...and the link is kept for after it", away.chat.chatState.deepLink === OTHER_ID);
  away.doc.getElementById("inbox-username").value = "operator";
  away.doc.getElementById("inbox-password").value = "the-password";
  signed = true;
  away.doc.getElementById("inbox-login").dispatch("submit");
  await away.settle(16);
  const shownAway = away.doc.getElementById("chat-messages").children.find(
    (child) => child.getAttribute("data-message-id") === OTHER_ID);
  ok("signing in lands on the linked message", Boolean(shownAway), attempts);
  ok("...marked and scrolled to", Boolean(shownAway)
     && shownAway.getAttribute("data-chat-target") === "1" && shownAway.scrolled === true);
});

/* ── 17. a long conversation opens at its newest message ──────────────────────── */
await asyncSection("\n-- 8. a long conversation opens at its true newest message --", async () => {
  const records = {messages: longMessages(LONG_COUNT)};
  const page = makePage({signedIn: true});
  page.chat.chatState.threadKnown = true;
  page.override("/api/service-jobs/chat/threads/", pagedServer(records));
  await page.chat.chatRefresh();
  await page.settle(8);
  const list = page.doc.getElementById("chat-messages");
  const bound = Number(page.chat.CHAT_WINDOW);
  const seqs = list.children.map((child) => Number(child.getAttribute("data-seq")));
  ok("the file states the number of messages it keeps", Number.isFinite(bound) && bound > 0,
     bound);
  ok("the true newest message is the last one on screen",
     seqs[seqs.length - 1] === LONG_COUNT, seqs[seqs.length - 1]);
  ok("the reader is at the end", page.chat.chatState.pinned === true
     && list.scrollTop === list.scrollHeight, {top: list.scrollTop, end: list.scrollHeight});
  ok("the transcript holds a bounded number of messages",
     page.chat.chatState.nodes.size <= bound && list.children.length <= bound,
     {nodes: page.chat.chatState.nodes.size, bound: bound});
  ok("...and they are the newest ones",
     seqs[0] === LONG_COUNT - list.children.length + 1, seqs[0]);
  ok("one read opened the conversation, not six", page.chatReads().length === 1,
     page.chatReads().length);
  ok("the cursor is the newest change, so nothing is replayed",
     page.chat.chatState.cursor === LONG_COUNT, page.chat.chatState.cursor);
  ok("the poll returns to the idle interval", page.chat.chatPollDelay() === 15000,
     page.chat.chatPollDelay());

  // The reader reaches the top: older history is read and their place is kept.
  list.clientHeight = 400;
  list.dispatch("wheel");                              // the reader's own hand, as in a browser
  list.scrollTop = 0;
  page.chat.chatState.settleUntil = 0;
  list.dispatch("scroll");
  await page.settle(10);
  const older = list.children.map((child) => Number(child.getAttribute("data-seq")));
  ok("older history is read when the reader reaches the top",
     older[0] < seqs[0], {was: seqs[0], now: older[0]});
  ok("...the message under their eye does not move",
     list.scrollTop === 200 * 100, {top: list.scrollTop, height: list.scrollHeight});
  ok("...and one page was added", older.length === seqs.length + 200, older.length);

  list.scrollTop = 30;                 // within the slack of the top: still asking for older
  page.chat.chatState.settleUntil = 0;
  list.dispatch("scroll");
  await page.settle(10);
  ok("the transcript stays bounded as more history is read",
     page.chat.chatState.nodes.size <= bound, page.chat.chatState.nodes.size);
  ok("...dropping the newest end, not the history being read",
     page.chat.chatState.oldestSeq === LONG_COUNT - 600 + 1,
     {oldest: page.chat.chatState.oldestSeq});
  ok("...and the message under their eye did not move",
     list.scrollTop === 30 + 200 * 100, list.scrollTop);

  // A new message arrives while the reader is in history: nothing moves under them.
  const topBefore = list.scrollTop;
  records.messages.push(message({
    message_id: "msg_" + String(LONG_COUNT + 1).padStart(16, "0"), seq: LONG_COUNT + 1,
    change: LONG_COUNT + 1, author: "assistant", status: "posted", text: "a new answer",
    created: Math.floor(Date.now() / 1000)}));
  await page.chat.chatRefresh();
  await page.settle(8);
  const jump = page.doc.getElementById("chat-jump");
  ok("a new message does not move a reader reading history", list.scrollTop === topBefore,
     {was: topBefore, now: list.scrollTop});
  ok("...it is counted on the jump button",
     jump.hidden === false && jump.textContent === "1 new message", jump.textContent);

  // A notification link to a message outside the window opens the page around it.
  const targetId = "msg_" + String(5000).padStart(16, "0");
  const linked = makePage({signedIn: true,
    href: "https://console.example/?chat=" + targetId});
  linked.chat.chatState.threadKnown = true;
  linked.override("/api/service-jobs/chat/threads/", pagedServer(records));
  linked.override("/api/service-jobs/chat/messages/", (url) => {
    const id = String(url).split("/").pop();
    const found = records.messages.find((item) => item.message_id === id);
    return found ? jsonResponse(200, {message: found, thread: thread()})
      : jsonResponse(404, {error: "unknown_message", detail: "No such message."});
  });
  linked.chat.chatShow();
  await linked.settle(14);
  const linkedList = linked.doc.getElementById("chat-messages");
  const target = linkedList.children.find(
    (child) => child.getAttribute("data-message-id") === targetId);
  ok("a link to an old message opens the page around it", Boolean(target));
  ok("...in the conversation, not alone in it",
     linkedList.children.length === 200 && Boolean(target), linkedList.children.length);
  ok("...marked and scrolled to, without being dragged to the end",
     Boolean(target) && target.getAttribute("data-chat-target") === "1"
     && target.scrolled === true && linked.chat.chatState.pinned === false);
  linked.doc.getElementById("chat-jump").dispatch("click");
  await linked.settle(10);
  const latest = linkedList.children.map((child) => Number(child.getAttribute("data-seq")));
  ok("Jump to latest reads the newest page from a window in history",
     latest[latest.length - 1] === LONG_COUNT + 1, latest[latest.length - 1]);
  ok("...and the transcript is bounded again",
     linkedList.children.length <= Number(linked.chat.CHAT_WINDOW),
     linkedList.children.length);
});


// ---- answers that arrive after the selection moved on ----
/* A read is answered for the run and the selection that asked for it. An answer that
   arrives after the operator moved on is discarded before it can touch what is shown. */
function chatLiveDeferredAnswer() {
  let resolve = null, reject = null;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return {promise, resolve, reject};
}

await asyncSection("\n-- 3. a session answer belongs to the run that asked for it --", async () => {
  // A -> B: A's slow answer must not land on B.
  const across = await pageWithLiveRun();
  const aAnswer = chatLiveDeferredAnswer();
  across.reset();
  across.override("/api/service-jobs/inbox/runs/", () => aAnswer.promise);
  const clockBefore = across.chat.chatLiveState.lastReadAt;
  const readingA = across.chat.chatLiveRead();
  await across.settle(1);
  ok("the read for A is on the wire", across.calls.some(
    (call) => String(call.path).includes(RUN_ID)));
  across.chat.chatLiveShow(RUN_ID2);
  across.chat.chatLiveState.view = liveRun({run_id: RUN_ID2, title: "Check the backups"});
  across.chat.chatLiveState.state = "running";
  across.chat.chatLiveState.stats = liveRun().stats;
  across.chat.chatLiveRender();
  aAnswer.resolve(jsonResponse(200, activityPage({state: "completed", last_seq: 81,
    stats: {elapsed_s: 999},
    lines: [{seq: 81, at: iso(Date.now()), kind: "say", text: "A's last line"}]})));
  await readingA;
  ok("A's slower answer adds no line to B",
     across.chat.chatLiveState.lines.size === 0
     && across.chat.chatLiveState.lastSeq === 0,
     {lines: across.chat.chatLiveState.lines.size,
      cursor: across.chat.chatLiveState.lastSeq});
  ok("...does not change B's state or its end time",
     across.chat.chatLiveState.state === "running"
     && across.chat.chatLiveState.endedAt === 0,
     across.chat.chatLiveState.state);
  ok("...does not overwrite B's figures or its read clock",
     Number((across.chat.chatLiveState.stats || {}).elapsed_s) === 62
     && across.chat.chatLiveState.lastReadAt === clockBefore,
     across.chat.chatLiveState.stats);
  ok("...and the pane still names B",
     across.doc.getElementById("chat-live-title").textContent === "Check the backups");

  // A -> B -> A: the answer from before the trip is not the new A selection's answer.
  const back = await pageWithLiveRun();
  const backAnswer = chatLiveDeferredAnswer();
  back.reset();
  back.override("/api/service-jobs/inbox/runs/", () => backAnswer.promise);
  const backClock = back.chat.chatLiveState.lastReadAt;
  const backReading = back.chat.chatLiveRead();
  await back.settle(1);
  back.chat.chatLiveShow(RUN_ID2);
  back.chat.chatLiveState.view = liveRun({run_id: RUN_ID2, title: "Check the backups"});
  back.chat.chatLiveShow(RUN_ID);
  back.chat.chatLiveState.view = liveRun({run_id: RUN_ID, title: "Tidy the runbook headings"});
  back.chat.chatLiveState.state = "running";
  back.chat.chatLiveRender();
  backAnswer.resolve(jsonResponse(200, activityPage({state: "completed", last_seq: 82,
    lines: [{seq: 82, at: iso(Date.now()), kind: "say", text: "A's old line"}]})));
  await backReading;
  ok("an answer read before a trip to B is not used when A is selected again",
     back.chat.chatLiveState.runId === RUN_ID
     && back.chat.chatLiveState.lines.size === 0
     && back.chat.chatLiveState.lastSeq === 0
     && back.chat.chatLiveState.state === "running"
     && back.chat.chatLiveState.lastReadAt === backClock,
     {run: back.chat.chatLiveState.runId,
      lines: back.chat.chatLiveState.lines.size,
      cursor: back.chat.chatLiveState.lastSeq,
      state: back.chat.chatLiveState.state});
  ok("...and the pane still names A",
     back.doc.getElementById("chat-live-title").textContent === "Tidy the runbook headings");

  // Dismiss while a read is in flight: nothing the answer carries comes back on screen.
  const gone = await pageWithLiveRun();
  const goneAnswer = chatLiveDeferredAnswer();
  gone.reset();
  gone.override("/api/service-jobs/inbox/runs/", () => goneAnswer.promise);
  const goneClock = gone.chat.chatLiveState.lastReadAt;
  const goneReading = gone.chat.chatLiveRead();
  await gone.settle(1);
  gone.doc.getElementById("chat-live-dismiss").dispatch("click");
  goneAnswer.resolve(jsonResponse(200, activityPage({state: "completed", last_seq: 83,
    lines: [{seq: 83, at: iso(Date.now()), kind: "say", text: "too late"}]})));
  await goneReading;
  ok("a dismissed pane stays dismissed when its read answers",
     gone.chat.chatLiveState.runId === ""
     && gone.doc.getElementById("chat-live").hidden === true);
  ok("...with no lines, cursor, state or clock from that answer",
     gone.chat.chatLiveState.lines.size === 0
     && gone.chat.chatLiveState.lastSeq === 0
     && gone.chat.chatLiveState.lastReadAt === goneClock
     && gone.chat.chatLiveState.state === ""
     && gone.chat.chatLiveState.unreachable === false,
     {lines: gone.chat.chatLiveState.lines.size,
      cursor: gone.chat.chatLiveState.lastSeq,
      clock: gone.chat.chatLiveState.lastReadAt, was: goneClock});

  // Reconnect: a failed answer for the session the operator left does not mark the new one
  // not live, and the next reachable read comes back live with its steps.
  const lost = await pageWithLiveRun();
  const lostAnswer = chatLiveDeferredAnswer();
  lost.reset();
  lost.override("/api/service-jobs/inbox/runs/", () => lostAnswer.promise);
  const lostReading = lost.chat.chatLiveRead();
  await lost.settle(1);
  lost.chat.chatLiveShow(RUN_ID2);
  lost.chat.chatLiveState.view = liveRun({run_id: RUN_ID2, title: "Check the backups"});
  lost.chat.chatLiveState.state = "running";
  lost.chat.chatLiveRender();
  lostAnswer.reject(new Error("offline"));
  await lostReading;
  ok("a failed answer for A does not say B's session is not live",
     lost.chat.chatLiveState.unreachable === false
     && lost.doc.getElementById("chat-live-note").textContent !== lost.chat.CHAT_LIVE_NOT_LIVE,
     lost.doc.getElementById("chat-live-note").textContent);
  lost.reset();
  lost.override("/api/service-jobs/inbox/live", () => liveList([liveRun({run_id: RUN_ID2,
    title: "Check the backups"})]));
  lost.override("/api/service-jobs/inbox/runs/", () => jsonResponse(200,
    activityPage({lines: [{seq: 4, at: iso(Date.now()), kind: "note", text: "Reconnected"}],
      last_seq: 4})));
  lost.chat.chatLiveState.listReadAt = 0;
  await lost.chat.chatLiveRead();
  ok("a reachable read after the failure is live again, with its new step",
     lost.chat.chatLiveState.unreachable === false
     && lost.chat.chatLiveState.lines.size === 1
     && lost.doc.getElementById("chat-live-note").hidden === true);

  // A slower old live-list answer must not replace what the newer one left on screen.
  const slow = await pageWithLiveRun();
  slow.chat.chatLiveState.state = "completed";
  slow.chat.chatLiveState.view = liveRun({run_id: RUN_ID, state: "completed",
    ended_at: iso(Date.now() - 5000)});
  slow.chat.chatLiveState.endedAt = Date.now() - 5000;
  slow.reset();
  const oldList = chatLiveDeferredAnswer(), newList = chatLiveDeferredAnswer();
  let listReads = 0;
  slow.override("/api/service-jobs/inbox/live", () => {
    listReads += 1;
    return listReads === 1 ? oldList.promise : newList.promise;
  });
  slow.override("/api/service-jobs/inbox/runs/", () => jsonResponse(200,
    activityPage({state: "completed"})));
  slow.chat.chatLiveState.listReadAt = 0;
  const firstRead = slow.chat.chatLiveRead();
  await slow.settle(1);
  const secondRead = slow.chat.chatLiveRead();
  await slow.settle(1);
  newList.resolve(liveList([]));
  await secondRead;
  oldList.resolve(liveList([liveRun({run_id: RUN_ID2, title: "A newer session"})]));
  await firstRead;
  ok("a slower old list answer does not replace the session the newer answer left",
     slow.chat.chatLiveState.runId === RUN_ID
     && slow.doc.getElementById("chat-live-title").textContent === "Tidy the runbook headings",
     {run: slow.chat.chatLiveState.runId,
      title: slow.doc.getElementById("chat-live-title").textContent});
});

// ---- end of the stale-answer cases ----

// ---- the text, files and retries a send carries ----
function chatSendDeferredAnswer() {
  let resolve = null, reject = null;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return {promise, resolve, reject};
}

/* A send is its text, reply target and ordered attachment ids. A retry replays only that
   combination; a newer draft or a file picked after Send survives an older answer. */
await asyncSection("\n-- 5. a send carries exactly the files the operator selected, in order --", async () => {
  // Uploads complete in reverse order: the tray and the send keep the selection order.
  const page = makePage({signedIn: true});
  await page.settle();
  page.reset();
  const firstId = "att_0000000000000b01";
  const secondId = "att_0000000000000b02";
  const byName = {"first.txt": firstId, "second.txt": secondId};
  const uploadWaiters = new Map();
  page.override("/api/service-jobs/chat/attachments", (url, init) => {
    const name = decodeURIComponent(String(init.headers["X-Attachment-Name"]));
    const waiter = chatSendDeferredAnswer();
    uploadWaiters.set(name, waiter);
    return waiter.promise;
  });
  const firstUpload = page.chat.chatAttach([{name: "first.txt", type: "text/plain", size: 11}]);
  const secondUpload = page.chat.chatAttach([{name: "second.txt", type: "text/plain", size: 12}]);
  await page.settle(2);
  ok("both uploads are in flight", uploadWaiters.size === 2, uploadWaiters.size);
  uploadWaiters.get("second.txt").resolve(jsonResponse(200, {attachment: {
    attachment_id: secondId, name: "second.txt", mime: "text/plain", size: 12, kind: "text"}}));
  await secondUpload;
  uploadWaiters.get("first.txt").resolve(jsonResponse(200, {attachment: {
    attachment_id: firstId, name: "first.txt", mime: "text/plain", size: 11, kind: "text"}}));
  await firstUpload;
  ok("a file that finishes second keeps the operator's selection order in the tray",
     page.chat.chatState.attachments.map((item) => item.name).join(",")
       === "first.txt,second.txt",
     page.chat.chatState.attachments.map((item) => item.name));

  page.override("/api/service-jobs/chat/threads/", (url, init) => {
    const body = JSON.parse(init.body);
    const carried = (body.attachments || []).map((attachment_id) => ({
      attachment_id: attachment_id, name: attachment_id === firstId ? "first.txt" : "second.txt",
      mime: "text/plain", size: 11, kind: "text"}));
    return jsonResponse(200, {message: message({message_id: OTHER_ID, seq: 2,
      text: body.text, client_message_id: body.client_message_id, status: "saved",
      attachments: carried}), replayed: false});
  });
  const area = page.doc.getElementById("chat-text");
  area.value = "Two files";
  area.dispatch("input");
  await page.chat.chatSend();
  const sent = JSON.parse(page.chatPosts()[0].init.body);
  ok("the send freezes the ordered ids, whatever order the uploads answered in",
     JSON.stringify(sent.attachments) === JSON.stringify([firstId, secondId]),
     sent.attachments);
  const bubble = page.doc.getElementById("chat-messages").children
    .find((child) => child.getAttribute("data-message-id") === OTHER_ID);
  const files = bubble.querySelectorAll(".chat-attachment-file");
  ok("the transcript shows the files in that same order",
     files.map((node) => node.textContent.split(" · ")[0]).join(",")
       === "first.txt,second.txt",
     files.map((node) => node.textContent));

  // A retry after a lost answer keeps the id and the ordered attachments it was sent with.
  const retry = makePage({signedIn: true});
  await retry.settle();
  retry.reset();
  const retryId = "att_0000000000000b03";
  retry.override("/api/service-jobs/chat/attachments", () => jsonResponse(200, {
    attachment: {attachment_id: retryId, name: "retry.txt", mime: "text/plain",
      size: 5, kind: "text"}}));
  await retry.chat.chatAttach([{name: "retry.txt", type: "text/plain", size: 5}]);
  const retryArea = retry.doc.getElementById("chat-text");
  retryArea.value = "Send me again";
  retryArea.dispatch("input");
  let tries = 0;
  retry.override("/api/service-jobs/chat/threads/", (url, init) => {
    tries += 1;
    if (tries === 1) return Promise.reject(new Error("offline"));
    const body = JSON.parse(init.body);
    return jsonResponse(200, {message: message({message_id: OTHER_ID, seq: 2,
      text: body.text, client_message_id: body.client_message_id, status: "saved",
      attachments: (body.attachments || []).map((attachment_id) => ({
        attachment_id: attachment_id, name: "retry.txt", mime: "text/plain",
        size: 5, kind: "text"}))}), replayed: true});
  });
  await retry.chat.chatSend();
  const firstAttempt = JSON.parse(retry.chatPosts()[0].init.body);
  const stored = JSON.parse(retry.store.get(retry.chat.CHAT_PENDING_KEY) || "null");
  ok("a failed send keeps its id together with its ordered attachments",
     stored && stored.id === firstAttempt.client_message_id
     && JSON.stringify(stored.attachments) === JSON.stringify([retryId])
     && stored.reply_to === "", stored);
  await retry.chat.chatSend();
  const attempts = retry.chatPosts().map((call) => JSON.parse(call.init.body));
  ok("a retry replays the same id and the same ordered files",
     attempts.length === 2
     && attempts[0].client_message_id === attempts[1].client_message_id
     && JSON.stringify(attempts[1].attachments) === JSON.stringify([retryId]),
     attempts);
  ok("...and the tray is empty once the retry is stored",
     retry.chat.chatState.attachments.length === 0);

  // A file added after a failed send is a different send, not a replay without it.
  const changed = makePage({signedIn: true});
  await changed.settle();
  changed.reset();
  const addedId = "att_0000000000000b04";
  changed.override("/api/service-jobs/chat/attachments", () => jsonResponse(200, {
    attachment: {attachment_id: addedId, name: "added.txt", mime: "text/plain",
      size: 6, kind: "text"}}));
  changed.override("/api/service-jobs/chat/threads/", () => Promise.reject(new Error("offline")));
  const changedArea = changed.doc.getElementById("chat-text");
  changedArea.value = "Same words";
  changedArea.dispatch("input");
  await changed.chat.chatSend();
  const beforeFile = JSON.parse(changed.chatPosts()[0].init.body);
  await changed.chat.chatAttach([{name: "added.txt", type: "text/plain", size: 6}]);
  await changed.chat.chatSend();
  const changedBodies = changed.chatPosts().map((call) => JSON.parse(call.init.body));
  ok("a file added after Send is a new send, not the old one without it",
     changedBodies.length === 2
     && changedBodies[1].client_message_id !== beforeFile.client_message_id
     && JSON.stringify(changedBodies[1].attachments) === JSON.stringify([addedId]),
     changedBodies);

  // Adding a file and a newer draft while an older send is pending: its answer clears only
  // that message's file, and leaves the newer text and tray exactly as the operator made them.
  const pending = makePage({signedIn: true});
  await pending.settle();
  pending.reset();
  const oldId = "att_0000000000000b05";
  const newId = "att_0000000000000b06";
  pending.override("/api/service-jobs/chat/attachments", (url, init) => {
    const name = decodeURIComponent(String(init.headers["X-Attachment-Name"]));
    return jsonResponse(200, {attachment: {attachment_id: name === "old.txt" ? oldId : newId,
      name: name, mime: "text/plain", size: 6, kind: "text"}});
  });
  await pending.chat.chatAttach([{name: "old.txt", type: "text/plain", size: 6}]);
  const pendingArea = pending.doc.getElementById("chat-text");
  pendingArea.value = "Older words";
  pendingArea.dispatch("input");
  const oldAnswer = chatSendDeferredAnswer();
  pending.override("/api/service-jobs/chat/threads/", () => oldAnswer.promise);
  const sending = pending.chat.chatSend();
  await pending.settle(2);
  const sentOld = JSON.parse(pending.chatPosts()[0].init.body);
  pendingArea.value = "Newer words";
  pendingArea.dispatch("input");
  await pending.chat.chatAttach([{name: "new.txt", type: "text/plain", size: 6}]);
  ok("the tray holds the pending file and the newer one before the older answer",
     pending.chat.chatState.attachments.map((item) => item.name).join(",")
       === "old.txt,new.txt");
  oldAnswer.resolve(jsonResponse(200, {message: message({message_id: OTHER_ID, seq: 2,
    text: "Older words", client_message_id: sentOld.client_message_id, status: "saved",
    attachments: [{attachment_id: oldId, name: "old.txt", mime: "text/plain",
      size: 6, kind: "text"}]}), replayed: false}));
  await sending;
  ok("an older answer clears only the file that message carried",
     pending.chat.chatState.attachments.map((item) => item.name).join(",") === "new.txt",
     pending.chat.chatState.attachments.map((item) => item.name));
  ok("...and leaves the newer draft, in the box and in the session store",
     pendingArea.value === "Newer words"
     && pending.store.get("console-chat-draft") === "Newer words",
     {box: pendingArea.value, draft: pending.store.get("console-chat-draft")});
});

// ---- end of the send-and-attachment cases ----

// ---- what a run's outcome says, and the offer answered ----
/* A run that ended with a tool invocation recorded, or with no effect record at all,
   reads as "outcome unknown" with a deliberate resend, never as "Nothing was applied"
   with a one-tap retry. The offer on screen is the offer answered, and an unrecognised
   choice list gets no invented answers. */
await asyncSection("\n-- a run's outcome reads what is known, and the offer answered is the one shown --", async () => {
  const page = makePage();
  page.chat.chatState.threadKnown = true;
  const box = page.doc.getElementById("chat-thinking");
  const nowS = () => Math.floor(Date.now() / 1000);

  /* The same server shape for failed, cancelled, stopped and interrupted with a tool
     invocation recorded, and for a record that says nothing. */
  for (const ended of ["failed", "cancelled", "stopped", "interrupted"]) {
    for (const effects of ["ran", "unknown"]) {
      const detail = "The run ended as " + ended
        + (effects === "ran" ? "; the run's record shows a tool ran"
          : "; the run's record does not say what it did");
      const shown = page.chat.chatMessageNode(message({status: "unknown",
        status_detail: detail, outcome: {reason: ended, effects}}), {});
      ok("a " + ended + " run with effects " + effects + " reads as outcome unknown",
         shown.textContent.includes("outcome unknown"));
      ok("...and never promises that nothing was applied",
         !shown.textContent.includes("Nothing was applied"));
      ok("...and says why it ended, in the harness's own words",
         shown.textContent.includes(detail), shown.textContent);
      ok("...and offers the deliberate resend, not a one-tap retry",
         shown.querySelectorAll("button").map((b) => b.textContent).join("|")
           === "Send it again?");

      page.chat.chatState.messages.set(CHAT_ID, message({status: "unknown", created: nowS() - 30,
        status_detail: detail, outcome: {reason: ended, effects}}));
      page.chat.chatState.lastReadAt = Date.now() / 1000;
      page.chat.chatState.assistant = "ok";
      const sentence = page.chat.chatThinkingState().sentence;
      ok("...the line says the outcome is unknown and repeats may duplicate the action",
         sentence.includes("may or may not have acted")
         && sentence.includes("repeat an action already taken"), sentence);
    }
  }

  // Positive evidence that no tool ran is the only case that may promise nothing ran.
  const safe = page.chat.chatMessageNode(message({status: "interrupted",
    status_detail: "The run ended as failed: nothing was started",
    outcome: {reason: "failed", effects: "none"}}), {});
  ok("positive evidence that no tool ran reads as interrupted",
     safe.textContent.includes("interrupted"));
  ok("...with the one-tap Send again",
     safe.querySelectorAll("button").map((b) => b.textContent).join("|") === "Send again");
  page.chat.chatState.messages.set(CHAT_ID, message({status: "interrupted",
    created: nowS() - 30, outcome: {reason: "failed", effects: "none"}}));
  page.chat.chatState.lastReadAt = Date.now() / 1000;
  page.chat.chatState.assistant = "ok";
  ok("...and the line is the only one that says nothing was applied",
     page.chat.chatThinkingState().sentence.includes("Nothing was applied"));

  // One press, one resend: the control disables itself as it asks.
  const asked = [];
  const oneTap = page.chat.chatMessageNode(message({status: "interrupted"}),
    {retry: (msg) => asked.push(msg.message_id)});
  const again = oneTap.querySelectorAll("button").find((b) => b.textContent === "Send again");
  again.dispatch("click");
  ok("a press on Send again asks for one resend and disables the control",
     asked.length === 1 && again.disabled === true);
  const deliberate = page.chat.chatMessageNode(message({status: "unknown"}),
    {retry: (msg) => asked.push(msg.message_id)});
  const ask = deliberate.querySelectorAll("button").find(
    (b) => b.textContent === "Send it again?");
  ask.dispatch("click");
  ok("...and an unknown outcome asks first, saying a repeat may duplicate the action",
     asked.length === 1
     && deliberate.textContent.includes(page.chat.CHAT_UNKNOWN_QUESTION)
     && page.chat.CHAT_UNKNOWN_QUESTION.includes("repeat an action already taken"));

  /* The same request id, a new generation and a changed command. */
  const appr = makePage();
  appr.chat.chatState.threadKnown = true;
  const list = appr.doc.getElementById("chat-messages");
  const cardNow = () => list.children.find((child) => child.id === "chat-approval") || null;
  const buttonsNow = () => (cardNow() ? cardNow().querySelectorAll("button") : []);
  const buttonNamed = (label) => buttonsNow().find((b) => b.textContent === label);
  const commandOf = () => (cardNow()
    ? cardNow().querySelectorAll(".chat-approval-command")[0].textContent : "");
  const offerA = {message_id: CHAT_ID, run_id: "run_" + "a".repeat(32),
    request_id: "ad98840c9cd045f88b0275f4fd18286f", generation: 7,
    command: "ssh host-b sudo -n console-launcher start",
    description: "sudo with a privilege flag",
    choices: ["once", "deny", "session", "always"], since: nowS()};
  const offerB = Object.assign({}, offerA, {generation: 8,
    command: "ssh host-b sudo -n console-launcher stop",
    choices: ["once", "deny"]});
  const withOffer = (held) => appr.override("/api/service-jobs/chat/threads/",
    () => jsonResponse(200, messagesPage({messages: [message({
      status: "working", created: nowS() - 5})], cursor: 1, approval: held})));

  withOffer(offerA);
  await appr.chat.chatRefresh();
  const cardA = cardNow();
  ok("generation 7 is shown with its own command",
     Boolean(cardA) && commandOf() === offerA.command);
  ok("...and every answer it offered", buttonsNow().length === 4);

  withOffer(offerB);
  await appr.chat.chatRefresh();
  ok("generation 8 under the same request id replaces the card",
     Boolean(cardNow()) && cardNow() !== cardA && commandOf() === offerB.command,
     commandOf());
  ok("...and the card's signature carries that difference, so a stale offer cannot stand",
     commandOf() === offerB.command
     && cardNow().getAttribute("data-signature")
       !== (cardA ? cardA.getAttribute("data-signature") : null));
  ok("...so the old offer is no longer anywhere in the conversation",
     Boolean(cardA) && !list.children.includes(cardA));
  ok("...and only the answers generation 8 offered are shown",
     buttonsNow().map((b) => b.textContent).join("|") === "Allow once|Deny");

  let posted = null;
  appr.override("/api/service-jobs/chat/messages/", async (url, init) => {
    posted = {url: String(url), method: init && init.method, body: JSON.parse(init.body)};
    return jsonResponse(200, {answered: true, choice: "once",
      request_id: offerB.request_id});
  });
  withOffer(null);
  buttonNamed("Allow once").dispatch("click");
  await appr.settle();
  ok("the answer carries the run, message, request and generation it displayed",
     Boolean(posted) && posted.body.choice === "once"
     && posted.body.message_id === offerB.message_id
     && posted.body.run_id === offerB.run_id
     && posted.body.request_id === offerB.request_id
     && posted.body.generation === 8, JSON.stringify(posted && posted.body));

  // A late answer to A, after B has been displayed: B stays on screen.
  appr.reset();
  withOffer(offerA);
  await appr.chat.chatRefresh();
  ok("...and A is shown again for the late-answer case", commandOf() === offerA.command);
  let release = null;
  const late = [];
  appr.override("/api/service-jobs/chat/messages/", async (url, init) => {
    late.push(JSON.parse(init.body));
    await new Promise((resolve) => { release = resolve; });
    return jsonResponse(200, {answered: true, choice: "once",
      request_id: offerA.request_id});
  });
  buttonNamed("Allow once").dispatch("click");
  await appr.settle(2);
  ok("the late answer is in flight and names A",
     late.length === 1 && late[0].request_id === offerA.request_id
     && late[0].generation === 7);
  withOffer(offerB);
  await appr.chat.chatRefresh();
  ok("...while the poll has already put B on screen", commandOf() === offerB.command);
  if (release) release();
  await appr.settle(6);
  ok("A's late success does not take B off the screen",
     Boolean(cardNow()) && commandOf() === offerB.command, commandOf());

  // iPad and desktop pressing together: the first press is in flight, so one request.
  appr.reset();
  withOffer(offerB);
  await appr.chat.chatRefresh();
  let releaseTogether = null;
  const together = [];
  appr.override("/api/service-jobs/chat/messages/", async (url, init) => {
    together.push(JSON.parse(init.body));
    await new Promise((resolve) => { releaseTogether = resolve; });
    return jsonResponse(200, {answered: true, choice: "once",
      request_id: offerB.request_id});
  });
  buttonNamed("Allow once").dispatch("click");
  await appr.settle(2);
  buttonNamed("Deny") && buttonNamed("Deny").dispatch("click");
  await appr.settle(2);
  ok("a second press while the first is in flight sends nothing",
     together.length === 1, together.length);
  if (releaseTogether) releaseTogether();
  await appr.settle(4);

  // An unrecognised choice list reaches the page as no recognised choice at all, and gets
  // no invented answers.
  appr.reset();
  withOffer(Object.assign({}, offerA, {generation: 9, choices: []}));
  await appr.chat.chatRefresh();
  ok("an unrecognised choice list shows no buttons at all",
     Boolean(cardNow()) && buttonsNow().length === 0, buttonsNow().length);
  ok("...and says why, instead of inventing allow/deny",
     cardNow().textContent.includes("cannot send")
     && !cardNow().textContent.includes("Allow once"));
});
// ---- end of the outcome and offer cases ----

/* ── what the assistant did during a turn, and adding to a turn ──────────────
   The server half is pinned in local-observe/tests/unit/test_lo_console_chat_trace.py. This is
   the half the operator touches: the two switches start off and the conversation is then exactly
   the conversation it was; a strip is one line until it is pressed; the detail is read only
   when asked for; what came from the assistant's tools is text; and an addition never costs the
   owner the words they typed. */
const TRACE_SUMMARY = {rev: 3, tools: 2, failed: 1, reasoning: 0, notes: 0, events: 4,
  closed: true, ended: true};
const TRACE_MARKUP = "<img src=x onerror=alert(1)> --since yesterday";
function traceDetail(over) {
  return Object.assign({message_id: CHAT_ID, summary: TRACE_SUMMARY, pruned: false,
    limits: {events: 400, bytes: 512000, text: 4000, turns: 50},
    items: [
      {type: "tool", tool: "terminal", call_id: "call-a", input: TRACE_MARKUP,
       input_cut: true, at: 10, state: "ok", duration: 2.4, result: "", result_cut: false},
      {type: "steer", at: 11},
      {type: "tool", tool: "read_file", call_id: "call-b", input: "notes.md",
       input_cut: false, at: 12, state: "failed", duration: 0.3,
       result: "No such file or directory", result_cut: true, result_len: 9100,
       result_omitted: 4100, result_tail: "exit status 2"},
    ]}, over || {});
}
function tracedTurn(features, summary) {
  return messagesPage({cursor: 2, features: features, messages: [
    message({status: "replied", trace: summary === undefined ? TRACE_SUMMARY : summary}),
    message({message_id: OTHER_ID, seq: 2, author: "assistant", status: "posted", change: 2,
      text: "Both checked.", reply_to: CHAT_ID, trace: null})]});
}
const traceReads = (page) => page.calls.filter((call) => String(call.path).endsWith("/trace"));
const stripsOf = (page) => page.doc.getElementById("chat-messages").children
  .filter((child) => child.className.split(/\s+/).includes("chat-trace"));
const pressNamed = (root, label) => {
  const found = root.querySelectorAll("button").find((b) => b.textContent.includes(label));
  if (found) found.dispatch("click");
  return Boolean(found);
};

await asyncSection("\n-- the trace is absent until the server AND this device switch it on --", async () => {
  const page = makePage();
  page.chat.chatState.threadKnown = true;
  const list = page.doc.getElementById("chat-messages");
  const options = page.doc.getElementById("chat-view-options");
  const tools = page.doc.getElementById("chat-show-tools");
  const reasoning = page.doc.getElementById("chat-show-reasoning");

  // A server without the switch: the summary may even be there, and nothing is offered.
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200, tracedTurn(undefined)));
  await page.chat.chatRefresh();
  ok("with the server's switch off the two switches are not shown",
     options.hidden === true && tools.hidden === true && reasoning.hidden === true);
  ok("...and the conversation holds its two messages and nothing else",
     list.children.length === 2 && stripsOf(page).length === 0, list.children.length);

  // The server's switch on, this device's still off: that is how it starts.
  page.chat.chatState.cursor = 0;
  page.override("/api/service-jobs/chat/threads/",
    () => jsonResponse(200, tracedTurn({trace: true, reasoning: false, steer: false})));
  await page.chat.chatRefresh();
  ok("the server's switch shows the Tool calls switch, not pressed",
     options.hidden === false && tools.hidden === false
     && tools.getAttribute("aria-pressed") === "false");
  ok("...and no Reasoning switch while the server's reasoning switch is off",
     reasoning.hidden === true);
  ok("a device that has not pressed it sees today's conversation, unchanged",
     list.children.length === 2 && stripsOf(page).length === 0, list.children.length);
  ok("...and nothing was read about any turn", traceReads(page).length === 0);

  tools.dispatch("click");
  const strip = stripsOf(page)[0];
  ok("pressing it adds ONE line under the turn that used tools",
     stripsOf(page).length === 1 && strip.querySelectorAll("button").length === 1
     && strip.querySelectorAll("button")[0].textContent === "2 tool calls · 1 failed",
     strip && strip.textContent);
  ok("...placed after the operator's message and before the assistant's reply",
     list.children.indexOf(strip) === 1
     && list.children[0].getAttribute("data-message-id") === CHAT_ID
     && list.children[2].getAttribute("data-message-id") === OTHER_ID);
  ok("...and the detail is still not read: one line costs nothing",
     traceReads(page).length === 0);
  ok("the switch is remembered on this device",
     page.liveStore.get(page.chat.CHAT_SHOW_TOOLS_KEY) === "1"
     && tools.getAttribute("aria-pressed") === "true");

  page.override("/api/service-jobs/chat/messages/", (url) => (String(url).endsWith("/trace")
    ? jsonResponse(200, traceDetail()) : undefined));
  pressNamed(strip, "2 tool calls");
  await page.settle();
  const now = stripsOf(page)[0];
  const calls = now.querySelectorAll(".chat-trace-call");
  ok("pressing the line reads that turn's detail once, from its own route",
     traceReads(page).length === 1
     && traceReads(page)[0].path === "/api/service-jobs/chat/messages/" + CHAT_ID + "/trace",
     traceReads(page).map((call) => call.path));
  ok("each call is a line with its tool and how it ended",
     calls.length === 2 && calls[0].textContent.includes("terminal")
     && calls[0].textContent.includes("2.4s") && calls[1].textContent.includes("read_file")
     && calls[1].textContent.includes("failed"), calls.map((call) => call.textContent));
  ok("what a tool was asked to do is text, never markup",
     now.textContent.includes("<img src=x") && now.querySelectorAll("img").length === 0);
  ok("the operator's own addition landing is a line of the list",
     now.textContent.includes("Ada took your addition to this turn."));
  ok("...and the list says what its lines are",
     now.textContent.includes("secrets masked"));

  calls[0].querySelectorAll("button")[0].dispatch("click");
  const opened = stripsOf(page)[0].querySelectorAll(".chat-trace-call-detail");
  ok("pressing a call shows what it was asked to do, and says when that was shortened",
     opened.length === 1 && opened[0].textContent.includes("Asked to do (shortened)")
     && opened[0].querySelectorAll("pre")[0].textContent === TRACE_MARKUP,
     opened[0] && opened[0].textContent);
  // a finished call with nothing kept says so. An empty space under "Asked to do"
  // was what the operator read as "I don't see the actual tool output".
  ok("...and a finished call with no kept result says nothing was kept",
     opened[0].textContent.includes("Result")
     && opened[0].textContent.includes("Nothing was kept of what this call returned."));
  stripsOf(page)[0].querySelectorAll(".chat-trace-call")[1].querySelectorAll("button")[0]
    .dispatch("click");
  ok("a result the assistant did publish is shown under its call",
     stripsOf(page)[0].textContent.includes("No such file or directory"));
  // a long result is its first and last part, and the page says what is missing.
  const kept = stripsOf(page)[0].querySelectorAll(".chat-trace-call-detail")[1];
  ok("a long result says how long it was and that the middle was left out",
     kept && kept.textContent.includes("Result (9,100 characters, the middle left out)"),
     kept && kept.textContent);
  ok("...shows how many characters were not kept, between the two parts",
     kept && kept.querySelectorAll(".chat-trace-gap").length === 1
     && kept.querySelectorAll(".chat-trace-gap")[0].textContent.includes("4,100 characters not kept"));
  ok("...and ends with the last part of what the tool returned",
     kept && kept.querySelectorAll("pre").length === 3
     && kept.querySelectorAll("pre")[2].textContent === "exit status 2");

  // The same counts again: nothing is read. Counts that moved on: the open detail is read again.
  await page.chat.chatRefresh();
  ok("a poll that brings nothing new reads no detail", traceReads(page).length === 1);
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200, messagesPage({
    cursor: 3, features: {trace: true, reasoning: false, steer: false},
    messages: [message({status: "replied", change: 3,
      trace: Object.assign({}, TRACE_SUMMARY, {rev: 4, tools: 3, dropped: 37, gap: true,
        incomplete: true})})]})));
  await page.chat.chatRefresh();
  await page.settle();
  ok("counts that moved on re-read the opened detail, once", traceReads(page).length === 2);
  const grown = stripsOf(page)[0];
  ok("...and the line follows them", grown.textContent.includes("3 tool calls · 1 failed"));
  ok("what did not fit, what the assistant no longer held and an unread end are each said",
     grown.textContent.includes("37 later events were not kept: one turn keeps at most 400.")
     && grown.textContent.includes("no longer held by Ada")
     && grown.textContent.includes("ended before its last events were read"),
     grown.textContent);
  ok("the calls that were open stay open across the update",
     grown.querySelectorAll(".chat-trace-call-detail").length === 2);

  tools.dispatch("click");
  ok("pressing the switch again takes every strip away and forgets the choice",
     stripsOf(page).length === 0 && list.children.length === 2
     && !page.liveStore.has(page.chat.CHAT_SHOW_TOOLS_KEY));

  // A turn still going says so, and a failed read of the detail says that instead of nothing.
  const live = makePage({device: [[page.chat.CHAT_SHOW_TOOLS_KEY, "1"]]});
  live.chat.chatState.threadKnown = true;
  live.override("/api/service-jobs/chat/threads/", () => jsonResponse(200, messagesPage({
    cursor: 1, features: {trace: true, reasoning: false, steer: false},
    messages: [message({status: "working", created: Math.floor(Date.now() / 1000) - 5,
      trace: {rev: 1, tools: 1, failed: 0, reasoning: 0, notes: 0, events: 1}})]})));
  await live.chat.chatRefresh();
  ok("the switch a device left on is on when the page opens again",
     stripsOf(live).length === 1 && stripsOf(live)[0].textContent === "1 tool call · so far",
     stripsOf(live).map((strip) => strip.textContent));
  live.override("/api/service-jobs/chat/messages/", () => Promise.reject(new Error("no route home")));
  pressNamed(stripsOf(live)[0], "1 tool call");
  await live.settle();
  ok("a detail that could not be read says so, with a Retry",
     stripsOf(live)[0].textContent.includes("could not be read from home")
     && stripsOf(live)[0].querySelectorAll("button").some((b) => b.textContent === "Retry"));
  ok("...and the conversation's own unreachable block is not raised for it",
     live.doc.getElementById("chat-unreachable").hidden === true);
});

await asyncSection("\n-- reasoning is its own switch and its own block --", async () => {
  const page = makePage();
  page.chat.chatState.threadKnown = true;
  const on = {trace: true, reasoning: true, steer: false};
  const summary = Object.assign({}, TRACE_SUMMARY, {reasoning: 1, notes: 1});
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200, tracedTurn(on, summary)));
  page.override("/api/service-jobs/chat/messages/", (url) => (String(url).endsWith("/trace")
    ? jsonResponse(200, traceDetail({summary: summary, items: [
      {type: "reasoning", text: "The backup unit is the likely cause.", cut: false, at: 9},
      {type: "tool", tool: "terminal", call_id: "call-a", input: "df -h", input_cut: false,
       at: 10, state: "ok", duration: 1, result: "", result_cut: false},
      {type: "note", text: "<b>Disk is fine</b>; checking the unit.", cut: true, at: 11}]}))
    : undefined));
  await page.chat.chatRefresh();
  const reasoning = page.doc.getElementById("chat-show-reasoning");
  ok("the server's reasoning switch shows the second switch, not pressed",
     reasoning.hidden === false && reasoning.getAttribute("aria-pressed") === "false"
     && stripsOf(page).length === 0);
  reasoning.dispatch("click");
  const strip = stripsOf(page)[0];
  ok("pressed alone it adds the reasoning line and no line of calls",
     stripsOf(page).length === 1 && strip.querySelectorAll("button").length === 1
     && strip.querySelectorAll("button")[0].textContent === "Reasoning · 2 notes",
     strip && strip.textContent);
  pressNamed(strip, "Reasoning");
  await page.settle();
  const open = stripsOf(page)[0];
  ok("opened, it is the model's own words in order, as text",
     open.textContent.includes("The backup unit is the likely cause.")
     && open.textContent.includes("<b>Disk is fine</b>")
     && open.textContent.includes("Said while working (shortened)")
     && !open.textContent.includes("df -h"), open.textContent);

  // A finished turn that published none says so once; a server without the switch shows nothing.
  page.chat.chatState.cursor = 0;
  page.override("/api/service-jobs/chat/threads/",
    () => jsonResponse(200, tracedTurn(on, TRACE_SUMMARY)));
  await page.chat.chatRefresh();
  ok("a finished turn with no published reasoning says exactly that",
     stripsOf(page).length === 1
     && stripsOf(page)[0].textContent === "No reasoning was published for this turn.",
     stripsOf(page).map((item) => item.textContent));
  page.chat.chatState.cursor = 0;
  page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200,
    tracedTurn({trace: true, reasoning: false, steer: false}, summary)));
  await page.chat.chatRefresh();
  ok("with the server's reasoning switch off a device that left it on shows nothing of it",
     stripsOf(page).length === 0 && reasoning.hidden === true);
});

await asyncSection("\n-- adding to the turn the assistant is working on --", async () => {
  const RUN = "run_" + "c".repeat(32);
  const nowS = () => Math.floor(Date.now() / 1000);
  const working = (over) => messagesPage(Object.assign({cursor: 1,
    features: {trace: false, reasoning: false, steer: true},
    messages: [message({status: "working", created: nowS() - 5})]}, over || {}));
  const steerRow = (page) => page.doc.getElementById("chat-steer-row");
  const steerPosts = (page) => page.calls.filter((call) => String(call.path).endsWith("/steer"));
  const stored = (over) => message(Object.assign({message_id: OTHER_ID, seq: 2, kind: "steer",
    reply_to: CHAT_ID, status: "added", change: 2, trace: null}, over || {}));
  const fresh = async (page_) => {
    const page = makePage();
    page.chat.chatState.threadKnown = true;
    page.override("/api/service-jobs/chat/threads/", () => jsonResponse(200, page_ || working()));
    await page.chat.chatRefresh();
    return page;
  };

  let page = await fresh();
  ok("while the assistant works on a message the box offers a second thing to do with the text",
     steerRow(page).hidden === false
     && page.doc.getElementById("chat-steer").textContent === "Add to this turn");
  ok("...and says which is which",
     steerRow(page).textContent.includes("Ada gets it now. Send waits for this turn to end."));
  ok("it is not offered when the server's switch is off",
     steerRow(await fresh(working({features: {trace: true, reasoning: true, steer: false}}))).hidden);
  ok("...nor once the turn has ended", steerRow(await fresh(working(
    {messages: [message({status: "replied"})]}))).hidden);
  ok("...nor while the message is only saved", steerRow(await fresh(working(
    {messages: [message({status: "saved"})]}))).hidden);
  ok("...nor while the assistant waits for an approval, when it takes no additions",
     steerRow(await fresh(working({approval: {message_id: CHAT_ID, run_id: RUN,
       request_id: "ad98840c9cd045f88b0275f4fd18286f", generation: 1, command: "sudo true",
       description: "", choices: ["once", "deny"], since: nowS()}}))).hidden);

  // The assistant takes it: one request to that message's own route, a line in the conversation,
  // and the box is cleared because the words are now its.
  const area = page.doc.getElementById("chat-text");
  const button = page.doc.getElementById("chat-steer");
  const waiting = chatSendDeferredAnswer();
  page.override("/api/service-jobs/chat/messages/", () => waiting.promise);
  area.value = "Also check the tape job.";
  area.dispatch("input");
  button.dispatch("click");
  button.dispatch("click");                       // a double tap while it is on its way
  await page.settle(2);
  ok("a press sends the text once, to the message the assistant is working on",
     steerPosts(page).length === 1
     && steerPosts(page)[0].path === "/api/service-jobs/chat/messages/" + CHAT_ID + "/steer"
     && steerPosts(page)[0].init.method === "POST", steerPosts(page).map((call) => call.path));
  const sentBody = JSON.parse(steerPosts(page)[0].init.body);
  ok("...carrying an id of its own and the text, and nothing else",
     JSON.stringify(Object.keys(sentBody).sort()) === '["client_message_id","text"]'
     && sentBody.text === "Also check the tape job.", sentBody);
  ok("...and it is not a message: Send's route was not used", page.chatPosts().length === 0);
  waiting.resolve(jsonResponse(200, {message: stored({text: "Also check the tape job.",
    client_message_id: sentBody.client_message_id}), replayed: false}));
  await page.settle();
  const list = page.doc.getElementById("chat-messages");
  const row = list.children.find((child) => child.getAttribute("data-message-id") === OTHER_ID);
  ok("the addition is a line of the conversation that says what became of it",
     Boolean(row) && row.className.includes("chat-is-steer")
     && row.textContent.includes("added to this turn")
     && row.textContent.includes("Also check the tape job."), row && row.textContent);
  ok("the box is cleared only now, when the assistant has the words",
     area.value === "" && page.chat.chatState.draft === "");
  page.chat.chatRenderThinking();
  const thinking = page.doc.getElementById("chat-thinking");
  ok("the turn shown as working is still the message, not the addition",
     thinking.hidden === false && thinking.textContent.includes("Ada is working on this")
     && thinking.querySelectorAll("button").some((b) => b.textContent === "Stop")
     && page.chat.chatNewestOwner().message_id === CHAT_ID);
  ok("...so another addition can follow", steerRow(page).hidden === false);

  // The assistant does not take it: the words stay in the box, and the line says why.
  page = await fresh();
  const refusedDetail = "The assistant was not taking additions at that moment: the turn had ended,"
    + " or it was waiting for an answer. Nothing was added.";
  page.override("/api/service-jobs/chat/messages/", (url, init) => jsonResponse(200, {
    message: stored({status: "not_added", status_detail: refusedDetail,
      text: JSON.parse(init.body).text}), replayed: false}));
  const box = page.doc.getElementById("chat-text");
  box.value = "Too late for this turn";
  box.dispatch("input");
  await page.chat.chatSteer();
  const missed = page.doc.getElementById("chat-messages").children
    .find((child) => child.getAttribute("data-message-id") === OTHER_ID);
  ok("an addition the assistant did not take says so, with its reason",
     Boolean(missed) && missed.textContent.includes("not added")
     && missed.textContent.includes(refusedDetail), missed && missed.textContent);
  ok("...and the words are still in the box, where Send makes them a message",
     box.value === "Too late for this turn"
     && page.doc.getElementById("chat-state").textContent.includes("still in the box"));
  box.value = "";
  ok("its line can put the words back in an empty box",
     pressNamed(missed, "Put it in the box") && box.value === "Too late for this turn");
  box.value = "Something else I was writing";
  pressNamed(missed, "Put it in the box");
  ok("...and adds them after what is already being written, replacing nothing",
     box.value === "Something else I was writing\n\nToo late for this turn", box.value);

  // The server says there is no turn to add to: nothing is lost and nothing is stored.
  page = await fresh();
  page.override("/api/service-jobs/chat/messages/", () => jsonResponse(409, {
    error: "not_running", detail: "The assistant is not working on this message now, so there is no"
      + " turn to add to. Send it as a new message."}));
  const kept = page.doc.getElementById("chat-text");
  kept.value = "It had just finished";
  kept.dispatch("input");
  await page.chat.chatSteer();
  ok("a refusal keeps the words and says what to do with them",
     kept.value === "It had just finished"
     && page.doc.getElementById("chat-state").textContent.includes("Send it as a new message.")
     && page.doc.getElementById("chat-state").textContent.includes("still in the box"),
     page.doc.getElementById("chat-state").textContent);

  // Home is out of reach: the same press again is the same addition, never a second one.
  page = await fresh();
  page.override("/api/service-jobs/chat/messages/", () => Promise.reject(new Error("no route home")));
  const lost = page.doc.getElementById("chat-text");
  lost.value = "Did this arrive?";
  lost.dispatch("input");
  await page.chat.chatSteer();
  ok("a press that did not reach home keeps the words and says home is out of reach",
     lost.value === "Did this arrive?"
     && page.doc.getElementById("chat-unreachable").hidden === false);
  ok("...and stops offering to add to a turn it can no longer see",
     steerRow(page).hidden === true);
  const retry = page.doc.getElementById("chat-unreachable").querySelectorAll("button")
    .find((b) => b.textContent === "Retry");
  page.override("/api/service-jobs/chat/messages/", (url, init) => jsonResponse(200, {
    message: stored({text: JSON.parse(init.body).text}), replayed: true}));
  retry.dispatch("click");                        // home answers again: the turn is still there
  await page.settle();
  ok("Retry reads the conversation again and sends nothing by itself",
     steerPosts(page).length === 1 && steerRow(page).hidden === false);
  await page.chat.chatSteer();
  const ids = steerPosts(page).map((call) => JSON.parse(call.init.body).client_message_id);
  ok("...and pressing again reuses the same id, so the server stores one addition",
     ids.length === 2 && ids[0] === ids[1], ids);

  // What is not an addition is not sent.
  page = await fresh();
  const long = page.doc.getElementById("chat-text");
  await page.chat.chatSteer();
  ok("an empty box sends nothing", steerPosts(page).length === 0
     && page.doc.getElementById("chat-state").textContent.includes("Write what to add"));
  long.value = "x".repeat(4001);
  await page.chat.chatSteer();
  ok("more than 4000 characters is not an addition, and the box keeps it",
     steerPosts(page).length === 0 && long.value.length === 4001
     && page.doc.getElementById("chat-state").textContent.includes("at most 4000"));
  long.value = "with a picture";
  page.chat.chatState.attachments.push({name: "snip.png", size: 9, status: "ready",
    id: "att_0000000000000c01", note: "", preview: ""});
  await page.chat.chatSteer();
  ok("an attachment is not an addition either: it is text only",
     steerPosts(page).length === 0
     && page.doc.getElementById("chat-state").textContent.includes("text only"));
});
// ---- end of the trace and addition checks ----

console.log("\n" + pass + " passed, " + fail + " failed");
process.exit(fail === 0 ? 0 : 1);
