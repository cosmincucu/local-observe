/* Console settings — CI-run smoke for the BROWSER half of the Settings view.

   The routes are pinned on the server side (the devices list, the sign-out of one device and
   the assistant's display name). This file is the half the operator touches: the shipped
   `local_observe/console/static/inbox.js` renders the two cards, and the defects that matter
   are behavioural — a sign-out that sends the wrong handle, a rename that leaves the old
   name on the page, a second press that sends a second request, and a read that did not
   reach home being shown as an empty list.

   The shipped file is loaded from disk, wrapped the way tests/console/browser/inbox-smoke.mjs
   loads it, with a stub DOM whose `textContent` is the only text channel, plus a stub network
   that answers the three routes and records every call.

   Run: node tests/console/browser/settings-smoke.mjs [--file PATH]
*/
import {readFileSync} from "node:fs";
import {dirname, resolve} from "node:path";
import {fileURLToPath} from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const fileArg = args.indexOf("--file");
const FILE = fileArg >= 0 ? resolve(args[fileArg + 1])
  : resolve(HERE, "../../../local_observe/console/static/inbox.js");

let pass = 0, fail = 0;
const ok = (name, cond, extra) => {
  if (cond) { pass++; console.log("  ok   " + name); }
  else { fail++; console.log("  FAIL " + name + (extra !== undefined ? "  <- " + JSON.stringify(extra) : "")); }
};
async function section(title, fn) {
  console.log(title);
  try { await fn(); }
  catch (e) {
    ok("the shipped inbox.js is executable by this harness", false,
       `${(e && e.name) || "?"}: ${(e && e.message) || e}`);
  }
}

/* The stub DOM, as in inbox-smoke.mjs: elements have no children unless appendChild made
   them, `textContent` is a stored string, and the selectors resolve against those children. */
function makeDom(byId = {}, options = {}) {
  const o = options;
  const created = [];
  function node(tag) {
    const el = {
      tagName: String(tag || "").toUpperCase(), children: [], attributes: {},
      className: "", href: "", type: "", style: {}, disabled: false, hidden: false,
      listeners: {}, ownText: null,
    };
    Object.defineProperty(el, "childNodes", {get() { return el.children; }});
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
    el.appendChild = (child) => { el.children.push(child); return child; };
    el.removeChild = (child) => {
      const at = el.children.indexOf(child);
      if (at >= 0) el.children.splice(at, 1);
      return child;
    };
    el.setAttribute = (name, value) => { el.attributes[name] = String(value); };
    el.getAttribute = (name) => (name in el.attributes ? el.attributes[name] : null);
    el.removeAttribute = (name) => { delete el.attributes[name]; };
    el.addEventListener = (type, fn) => { (el.listeners[type] = el.listeners[type] || []).push(fn); };
    const matches = (child, selector) => {
      if (selector === "button") return child.tagName === "BUTTON";
      if (selector.startsWith(".")) {
        const wanted = selector.slice(1);
        return String(child.className || "").split(" ").indexOf(wanted) >= 0;
      }
      return child.tagName === String(selector).toUpperCase();
    };
    const walk = (item, selector, out) => {
      for (const child of item.children) {
        if (matches(child, selector)) out.push(child);
        walk(child, selector, out);
      }
    };
    el.querySelectorAll = (selector) => { const out = []; walk(el, selector, out); return out; };
    el.querySelector = (selector) => el.querySelectorAll(selector)[0] || null;
    el.replaceWith = () => {};
    created.push(el);
    return el;
  }
  const document = {
    visibilityState: "visible",
    createElement: (tag) => node(tag),
    createTextNode: (text) => { const e = node("#text"); e.textContent = text; return e; },
    querySelector: (selector) => {
      if (selector === 'meta[name="lo-console"]') return o.meta || null;
      if (o.tablist && selector === ".inbox-tabs") return o.tablist;
      return null;
    },
    querySelectorAll: () => [],
    getElementById: (id) => byId[id] || null,
    addEventListener: (type, fn) => {
      (document.listenerList[type] = document.listenerList[type] || []).push(fn);
    },
    listenerList: {},
  };
  return {document, created};
}

/** The page's settings tag, mutable the way the shipped one is. */
function metaTag(settings) {
  return {
    attributes: {content: JSON.stringify(settings)},
    getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    settings() { return JSON.parse(this.attributes.content); },
  };
}

/** One response, shaped the way `inboxRead` reads it. */
function jsonResponse(status, body) {
  return {ok: status >= 200 && status < 300, status: status, json: async () => body};
}

/** Load the shipped file with the stub environment and hand back what the checks call. */
function loadInbox(byId, options) {
  const o = options || {};
  const source = readFileSync(FILE, "utf8").replace(/\r\n/g, "\n");
  const dom = makeDom(byId, o);
  const locationStub = {
    href: "https://console.example/", reloads: 0,
    reload() { this.reloads += 1; },
  };
  const windowStub = {
    location: locationStub,
    scrollY: 0, scrolledTo: [], listeners: {},
  };
  const names = ["document", "window", "fetch", "crypto", "navigator", "location"];
  const env = {
    document: dom.document,
    window: windowStub,
    fetch: o.fetch || (() => Promise.reject(new Error("no network in this harness"))),
    crypto: {randomUUID: () => "00000000-0000-4000-8000-000000000000"},
    navigator: {},
    location: locationStub,
  };
  const exports = ["inboxSetView", "inboxLoadSettings", "inboxSettingsSaveName",
    "inboxSettingsStaysSentence", "assistantName", "INBOX_UNREACHABLE",
    "inboxSettingsState", "inboxViewNow: () => inboxViewName"];
  const factory = new Function(...names, source + "\n;return {" + exports.join(", ") + "};");
  return Object.assign(factory(...names.map((name) => env[name])), {
    source, dom, window: windowStub, location: locationStub, meta: o.meta,
  });
}

/** Let every promise the file started settle: the stub network answers immediately. */
async function flush(turns = 8) {
  for (let turn = 0; turn < turns; turn += 1) {
    await new Promise((resolveTick) => setTimeout(resolveTick, 0));
  }
}

const NOW = Math.floor(Date.now() / 1000);

/* The two devices the list starts with. The times are fixed so the row's sentences can be
   read, and the handles are the 16 hex characters the route uses. */
const THIS_DEVICE = {
  device: "0123456789abcdef", label: "iPhone · Safari",
  signed_in_at: NOW - 600, last_used_at: NOW - 60,
  expires_at: NOW + 29 * 86400, this_device: true,
};
const OTHER_DEVICE = {
  device: "fedcba9876543210", label: "Linux · Firefox",
  signed_in_at: NOW - 1200, last_used_at: NOW - 120,
  expires_at: NOW + 29 * 86400, this_device: false,
};
const SETTINGS = {assistant: "Assistant", link_domains: ["console.example"]};

/** The stub network: the three routes, a switch for "home cannot be reached", and answers. */
function settingsFeed() {
  const feed = {
    calls: [], rows: [THIS_DEVICE, OTHER_DEVICE], stays: 30, unreachable: false,
    unauthorised: false, nameStatus: 200, nameDetail: "", onName: null, onDevices: null,
    during: {},
  };
  const readBody = (init) => {
    try { return JSON.parse((init && init.body) || "null"); } catch (_) { return null; }
  };
  feed.fetch = async (path, init) => {
    const url = String(path);
    feed.calls.push({path: url, init: init || {}, body: readBody(init)});
    if (feed.unreachable) throw new Error("no network");
    if (feed.unauthorised) return jsonResponse(401, {error: "unauthorised"});
    if (url === "/api/service-jobs/devices") {
      if (typeof feed.onDevices === "function") feed.onDevices();
      return jsonResponse(200, {devices: feed.rows, stays_signed_in_days: feed.stays});
    }
    if (url === "/api/service-jobs/devices/sign-out") {
      feed.rows = feed.rows.filter((row) => row.device !== (feed.calls[feed.calls.length - 1].body || {}).device);
      return jsonResponse(200, {ok: true});
    }
    if (url === "/api/service-jobs/assistant-name") {
      if (typeof feed.onName === "function") feed.onName();
      if (feed.nameStatus !== 200) {
        return jsonResponse(feed.nameStatus, {error: "invalid_name", detail: feed.nameDetail});
      }
      const typed = (feed.calls[feed.calls.length - 1].body || {}).display_name;
      return jsonResponse(200, {assistant: typed, assistant_id: "assistant"});
    }
    return jsonResponse(404, {error: "not_found"});
  };
  feed.callsOn = (path) => feed.calls.filter((call) => call.path === path);
  feed.reads = () => feed.callsOn("/api/service-jobs/devices").length;
  feed.nameCalls = () => feed.callsOn("/api/service-jobs/assistant-name").length;
  feed.signOutCalls = () => feed.callsOn("/api/service-jobs/devices/sign-out").length;
  return feed;
}

/** The page nodes the Settings view reads and writes, made by the same stub. */
function settingsNodes() {
  const dom = makeDom();
  const byId = {};
  const add = (id, tag, className, text) => {
    const el = dom.document.createElement(tag);
    el.id = id;
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    byId[id] = el;
    return el;
  };
  add("inbox-view-settings", "div", "inbox-view");
  add("inbox-settings-name", "input");
  add("inbox-settings-name-save", "button", "inbox-primary", "Save name");
  add("inbox-settings-name-state", "p", "muted");
  add("inbox-settings-devices-state", "p", "muted", "Reading the signed-in devices…");
  add("inbox-settings-devices", "div");
  add("inbox-settings-devices-refresh", "button", "inbox-secondary", "Check again");
  add("inbox-settings-stays", "p", "muted");
  add("inbox-signin", "div", "card");
  add("inbox-signout", "button");
  add("inbox-signin-error", "p");
  byId["inbox-signin"].hidden = true;
  byId["inbox-signout"].hidden = true;
  return {byId, document: dom.document};
}

/** The device rows currently in the list. */
function rowsOf(nodes) {
  return nodes.byId["inbox-settings-devices"].children.filter((child) =>
    String(child.className || "").split(" ").indexOf("inbox-settings-device") >= 0);
}

const inbox = loadInbox();

await section("\n-- the view keeps server values as text --", () => {
  for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]) {
    ok("inbox.js does not use " + forbidden, !inbox.source.includes(forbidden));
  }
});

await section("\n-- opening Settings reads the devices and names the current device --", async () => {
  const nodes = settingsNodes();
  const feed = settingsFeed();
  const meta = metaTag(SETTINGS);
  const page = loadInbox(nodes.byId, {fetch: feed.fetch, meta: meta});
  await page.inboxSetView("push");
  await flush();
  ok("the Settings view is the one on screen", page.inboxViewNow() === "push",
     page.inboxViewNow());
  ok("showing the view reads the devices once", feed.reads() === 1, feed.reads());
  ok("the name field starts with the name the page carries",
     nodes.byId["inbox-settings-name"].value === "Assistant",
     nodes.byId["inbox-settings-name"].value);
  ok("the lifetime sentence uses the server's days",
     nodes.byId["inbox-settings-stays"].textContent
       === "A device stays signed in for 30 days after it was last used.",
     nodes.byId["inbox-settings-stays"].textContent);
  ok("the state line counts what is signed in",
     nodes.byId["inbox-settings-devices-state"].textContent === "2 devices are signed in.",
     nodes.byId["inbox-settings-devices-state"].textContent);
  const rows = rowsOf(nodes);
  ok("both devices are listed", rows.length === 2, rows.length);
  ok("this device is marked as this device",
     rows[0].textContent.includes("iPhone · Safari")
     && rows[0].textContent.includes("This device"), rows[0].textContent);
  ok("...and when it signed in and was last used",
     rows[0].textContent.includes("Signed in")
     && rows[0].textContent.includes("last used")
     && !rows[0].textContent.includes("time unknown"), rows[0].textContent);
  ok("this device's row has no second way out", rows[0].querySelectorAll("button").length === 0);
  ok("the other device is not marked as this device",
     rows[1].textContent.includes("Linux · Firefox")
     && !rows[1].textContent.includes("This device"), rows[1].textContent);
  const out = rows[1].querySelectorAll("button");
  ok("only the other device offers Sign out",
     out.length === 1 && out[0].textContent === "Sign out", out.map((b) => b.textContent));

  // ---- signing that device out ----
  await out[0].listeners.click[0]();
  await flush();
  const posts = feed.signOutCalls();
  ok("Sign out sends one request", posts === 1, posts);
  const posted = feed.callsOn("/api/service-jobs/devices/sign-out")[0];
  ok("...to the sign-out route",
     posted.path === "/api/service-jobs/devices/sign-out" && posted.init.method === "POST");
  ok("...with exactly that device's handle",
     JSON.stringify(posted.body) === JSON.stringify({device: "fedcba9876543210"}), posted.body);
  ok("...and then reads the list again", feed.reads() === 2, feed.reads());
  ok("the list now shows only what is still signed in",
     rowsOf(nodes).length === 1 && rowsOf(nodes)[0].textContent.includes("iPhone · Safari"),
     rowsOf(nodes).map((row) => row.textContent));
});

await section("\n-- a new name is saved, put in the page, and reloaded once --", async () => {
  const nodes = settingsNodes();
  const feed = settingsFeed();
  const meta = metaTag(SETTINGS);
  const page = loadInbox(nodes.byId, {fetch: feed.fetch, meta: meta});
  feed.onName = () => { feed.during.saveDisabled = nodes.byId["inbox-settings-name-save"].disabled; };
  nodes.byId["inbox-settings-name"].value = "Ada";
  await page.inboxSettingsSaveName();
  await flush();
  ok("saving sends one request", feed.nameCalls() === 1, feed.nameCalls());
  const posted = feed.callsOn("/api/service-jobs/assistant-name")[0];
  ok("...to the assistant-name route",
     posted.path === "/api/service-jobs/assistant-name" && posted.init.method === "POST");
  ok("...with exactly the typed name",
     JSON.stringify(posted.body) === JSON.stringify({display_name: "Ada"}), posted.body);
  ok("the button is off while the request is in flight", feed.during.saveDisabled === true,
     feed.during);
  ok("the page's settings tag carries the new name", meta.settings().assistant === "Ada",
     meta.attributes.content);
  ok("...and the tag keeps what else it carried",
     JSON.stringify(meta.settings().link_domains) === JSON.stringify(["console.example"]),
     meta.attributes.content);
  ok("assistantName() answers with the new name", page.assistantName() === "Ada",
     page.assistantName());
  ok("the page reloads once so every view shows it", page.location.reloads === 1,
     page.location.reloads);
  ok("the status line says what was saved",
     nodes.byId["inbox-settings-name-state"].textContent.includes("Ada"),
     nodes.byId["inbox-settings-name-state"].textContent);
});

await section("\n-- a name the server refuses stays put, with the server's sentence --", async () => {
  const nodes = settingsNodes();
  const feed = settingsFeed();
  const meta = metaTag(SETTINGS);
  const page = loadInbox(nodes.byId, {fetch: feed.fetch, meta: meta});
  const refused = "the name must be a single line of 1 to 40 characters";
  feed.nameStatus = 400;
  feed.nameDetail = refused;
  nodes.byId["inbox-settings-name"].value = "<b>Ada</b>";
  await page.inboxSettingsSaveName();
  await flush();
  ok("the server's own sentence is shown",
     nodes.byId["inbox-settings-name-state"].textContent.includes(refused),
     nodes.byId["inbox-settings-name-state"].textContent);
  ok("...and the page is not reloaded", page.location.reloads === 0, page.location.reloads);
  ok("...and the old name is still what the page carries",
     meta.settings().assistant === "Assistant", meta.attributes.content);
});

await section("\n-- a second press while saving sends nothing --", async () => {
  const nodes = settingsNodes();
  const feed = settingsFeed();
  const meta = metaTag(SETTINGS);
  let release = null;
  const held = new Promise((resolveHeld) => { release = resolveHeld; });
  const inner = feed.fetch;
  // The name request is held open, so the second press happens while the first is in flight.
  const gateFetch = async (path, init) => {
    if (String(path) === "/api/service-jobs/assistant-name") {
      feed.calls.push({path: String(path), init: init || {},
                       body: JSON.parse((init && init.body) || "null")});
      await held;
      return jsonResponse(200, {assistant: "Ada", assistant_id: "assistant"});
    }
    return inner(path, init);
  };
  const page = loadInbox(nodes.byId, {fetch: gateFetch, meta: meta});
  nodes.byId["inbox-settings-name"].value = "Ada";
  const first = page.inboxSettingsSaveName();
  const second = page.inboxSettingsSaveName();
  await flush(2);
  ok("one request is in flight", feed.nameCalls() === 1, feed.nameCalls());
  ok("the Save button is off while it is in flight",
     nodes.byId["inbox-settings-name-save"].disabled === true);
  release();
  await Promise.all([first, second]);
  await flush();
  ok("a second press sent nothing", feed.nameCalls() === 1, feed.nameCalls());
  ok("the Save button is usable again once it is saved",
     nodes.byId["inbox-settings-name-save"].disabled === false);
  ok("the page reloaded for the saved name", page.location.reloads === 1, page.location.reloads);
});

await section("\n-- not signed in: the existing sign-in form --", async () => {
  const nodes = settingsNodes();
  const feed = settingsFeed();
  const meta = metaTag(SETTINGS);
  const page = loadInbox(nodes.byId, {fetch: feed.fetch, meta: meta});
  feed.unauthorised = true;
  await page.inboxSetView("push");
  await flush();
  ok("the sign-in form is shown", nodes.byId["inbox-signin"].hidden === false);
  ok("...and the Settings view stays where it is", page.inboxViewNow() === "push",
     page.inboxViewNow());
  ok("...with the sentence that asks for it",
     nodes.byId["inbox-signin-error"].textContent === "Sign in to see the settings.",
     nodes.byId["inbox-signin-error"].textContent);
  ok("the state line says the same",
     nodes.byId["inbox-settings-devices-state"].textContent.includes("Sign in to see the settings"),
     nodes.byId["inbox-settings-devices-state"].textContent);
});

await section("\n-- home that did not answer keeps what is on screen --", async () => {
  const nodes = settingsNodes();
  const feed = settingsFeed();
  const meta = metaTag(SETTINGS);
  const page = loadInbox(nodes.byId, {fetch: feed.fetch, meta: meta});
  await page.inboxLoadSettings();
  await flush();
  ok("the list was read first", rowsOf(nodes).length === 2, rowsOf(nodes).length);
  feed.unreachable = true;
  await page.inboxLoadSettings();
  await flush();
  ok("the page says it cannot reach home",
     nodes.byId["inbox-settings-devices-state"].textContent.includes(page.INBOX_UNREACHABLE),
     nodes.byId["inbox-settings-devices-state"].textContent);
  ok("...and keeps the two devices that were on screen", rowsOf(nodes).length === 2,
     rowsOf(nodes).length);
  ok("...marks the list as not current",
     nodes.byId["inbox-settings-devices"].getAttribute("data-not-current") === "1",
     nodes.byId["inbox-settings-devices"].getAttribute("data-not-current"));
  const retry = nodes.byId["inbox-settings-devices-state"].querySelectorAll("button");
  ok("...and offers a retry", retry.length === 1 && retry[0].textContent === "Retry",
     retry.map((b) => b.textContent));
});

await section("\n-- the lifetime sentence is a sentence for every answer --", () => {
  ok("30 days", inbox.inboxSettingsStaysSentence(30)
     === "A device stays signed in for 30 days after it was last used.");
  ok("one day", inbox.inboxSettingsStaysSentence(1)
     === "A device stays signed in for 1 day after it was last used.");
  ok("an unread lifetime does not invent days",
     inbox.inboxSettingsStaysSentence(undefined) === "A device stays signed in until it lapses or is signed out.",
     inbox.inboxSettingsStaysSentence(undefined));
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
