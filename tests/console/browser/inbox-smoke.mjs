/* inbox-smoke.mjs — CI-run smoke for the browser half of Needs you / Running.

   The server half is pinned by the inbox unit tests for `inbox.py`. This file is the other
   half: the product's `inbox.js` renders a worker's sentence into a page the operator reads,
   and the one defect that matters most is a request's text becoming MARKUP. So the product
   file is loaded here, wrapped the way `smoke.mjs` loads `app.js`, with a stub DOM whose
   `textContent` is the only text channel, and the rendering functions are called with a
   request whose text is an `<img onerror>`.

   The Running view is driven here too, because the defects it must not carry are behavioural
   rather than textual: a live job hidden behind finished history, a run whose progress
   replaced its sibling's, a list that refreshes once and then never follows the session. The
   stub network and the stub timers below are what make those observable: the view is read,
   the 10-second timer is fired, the document is hidden, the reader's scroll position is
   restored, and the pin and unpin presses are pressed.

   A CI runner runs it and then applies realistic one-line regressions (textContent ->
   innerHTML, the view-only label removed, the delivery steps collapsed, the not-live
   sentence dropped) to copies and requires each to go RED: a check nobody has watched fail
   is documentation.

   Run: node inbox-smoke.mjs [--file PATH]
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

/* A DOM stub small enough to read. Three properties matter: an element has no children
   unless appendChild is called (so "no markup was created" is observable), `textContent`
   is a stored string (so "the sentence arrived as text" is observable, and reading an
   element's text folds in its children), and the selectors the product file uses resolve
   against those children. */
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
    el.insertBefore = (child, before) => {
      const at = el.children.indexOf(before);
      if (at < 0) el.children.push(child);
      else el.children.splice(at, 0, child);
      return child;
    };
    // Geometry for the checks that need it: every element is 300 px tall, stacked in its
    // parent in order, and the window's scroll position moves them all.
    el.scrollIntoView = () => { el.scrolled = (el.scrolled || 0) + 1; };
    created.push(el);
    return el;
  }
  const document = {
    visibilityState: "visible",
    createElement: (tag) => node(tag),
    createTextNode: (text) => { const e = node("#text"); e.textContent = text; return e; },
    // The page wiring boots only when the injected tab row exists; a harness that needs
    // the boot's listeners passes one in, and otherwise the harness stays un-booted.
    querySelector: (selector) => (selector === "meta[name=\"lo-console\"]" ? {getAttribute: () => JSON.stringify({assistant: "Ada", link_domains: ["console.example"], devices: ["operator-phone"]})}
      : (o.tablist && selector === ".inbox-tabs" ? o.tablist : null)),
    querySelectorAll: () => [],
    getElementById: (id) => byId[id] || null,
    addEventListener: (type, fn) => {
      (document.listenerList[type] = document.listenerList[type] || []).push(fn);
    },
    listenerList: {},
  };
  return {document, created};
}

/** One response, shaped the way `inboxRead` reads it. */
function jsonResponse(status, body) {
  return {ok: status >= 200 && status < 300, status: status, json: async () => body};
}

/** Load the product's file with the stub environment and hand back what the checks call. */
function loadInbox(byId, options) {
  const o = options || {};
  const source = readFileSync(FILE, "utf8").replace(/\r\n/g, "\n");
  const dom = makeDom(byId, o);
  const timers = [];
  const windowStub = {
    location: {href: "https://console.example/"},
    scrollY: 0, scrolledTo: [], listeners: {},
    localStorage: o.storage ? {
      getItem: (key) => (key in o.storage ? o.storage[key] : null),
      setItem: (key, value) => { o.storage[key] = String(value); },
    } : undefined,
    scrollTo(x, y) { windowStub.scrolledTo.push([x, y]); windowStub.scrollY = y; },
    setTimeout(fn, ms) { timers.push({fn: fn, ms: ms, id: timers.length + 1, cleared: false}); return timers.length; },
    clearTimeout(id) { const found = timers.find((item) => item.id === id); if (found) found.cleared = true; },
    addEventListener(type, fn) {
      (windowStub.listeners[type] = windowStub.listeners[type] || []).push(fn);
    },
  };
  // A harness that cares how wide the window is says so; the others have no matchMedia.
  if (o.matchMedia) windowStub.matchMedia = o.matchMedia;
  const names = ["document", "window", "fetch", "crypto", "navigator", "location"];
  const env = {
    document: dom.document,
    window: windowStub,
    fetch: o.fetch || (() => Promise.reject(new Error("no network in this harness"))),
    crypto: {randomUUID: () => "00000000-0000-4000-8000-000000000000"},
    navigator: o.navigator || {},
    location: {href: "https://console.example/"},
  };
  const exports = ["inboxElement", "inboxWaited", "inboxSpan", "inboxDelivery",
    "inboxDisabledReason", "inboxRequestNode", "inboxRunCard", "inboxRunStateWord",
    "inboxRunStep", "inboxRunTiming", "inboxRunLimits", "inboxMilestoneNode",
    "inboxSetView", "inboxFocusRequest", "inboxTabsNeeds", "inboxTabsRunning", "inboxTabsLive", "inboxLoadRunning", "inboxLoadOlder", "inboxLoadNeeds",
    "inboxSetPin", "inboxOpenRunSteps", "inboxRunningView", "inboxRunningSchedule",
    "inboxRunningStop", "inboxRunningVisible", "INBOX_STEPS", "inboxStoredView",
    "inboxRequireSignIn", "inboxViewNow: () => inboxViewName",
    "inboxDeepLinkState: () => inboxDeepLink",
    "inboxUsageStrip", "inboxUsagePlans", "inboxUsageWindow", "inboxUsageReading",
    "inboxUsageCompare", "inboxUsageMoney", "inboxUsageVendorLabel",
    "inboxTermState", "inboxTermShow", "inboxTermClose", "inboxTermSideShow",
    "inboxTermSideClose", "inboxTermSideSwap", "inboxTermSideRestore",
    "inboxTermViewport", "inboxTermHoldStill",
    "inboxFoldRead", "inboxFoldApply", "inboxFold", "inboxFactsLines", "inboxProblems",
    "inboxTermKind", "inboxTermClipboardText", "inboxTermHoldOrder", "inboxTermRow",
    "inboxTermMove", "inboxPrefsAdopt", "inboxSettings",
    "inboxTermSetViewForTest: (name) => { inboxViewName = name; }"];
  const factory = new Function(...names, source + "\n;return {" + exports.join(", ") + "};");
  return Object.assign(factory(...names.map((name) => env[name])), {
    source, dom, window: windowStub, timers,
  });
}

/** Let every promise the file started settle: the stub network answers immediately. */
async function flush() {
  for (let turn = 0; turn < 8; turn += 1) {
    await new Promise((resolveTick) => setTimeout(resolveTick, 0));
  }
}

const NOW = Math.floor(Date.now() / 1000);
const CSS_FILE = resolve(HERE, "../../../local_observe/console/static/inbox.css");
//: A snapshot in the shape `usage_snapshot.py` writes, with a plan bucket and a comparison row
//: for a provider that has no published API price. Its times are absolute, as the file's are;
//: `usageAt` moves them to the reading the check is about.
const USAGE_FIXTURE = JSON.parse(readFileSync(resolve(HERE, "usage-antigravity.json"), "utf8"));

function usageAt(snapshot, nowS) {
  const moved = JSON.parse(JSON.stringify(snapshot));
  const delta = nowS - Number(moved.generated_at);
  moved.generated_at = nowS;
  for (const plan of moved.plans || []) {
    for (const key of ["read_at", "resets_at"]) {
      if (Number.isFinite(Number(plan[key]))) plan[key] = Number(plan[key]) + delta;
    }
    if (Number.isFinite(Number(plan.read_at))) plan.age_s = Math.max(0, nowS - Number(plan.read_at));
  }
  for (const part of [...(moved.ranges || []), ...(moved.days || [])]) {
    for (const key of ["from", "to"]) {
      if (Number.isFinite(Number(part[key]))) part[key] = Number(part[key]) + delta;
    }
  }
  return moved;
}

function job(over) {
  return Object.assign({
    job_id: "job_0123456789abcdef", title: "Night fixer", host: "host-d",
    session: "pi-session-1", card: "https://board.example/issues/1894", pr: "",
    created: NOW - 4000, progress: {text: "Reading the diff", at: NOW - 60},
  }, over || {});
}

function run(over) {
  return Object.assign({
    run_id: "run_0123456789abcdef", job_id: "job_0123456789abcdef", parent_run_id: null,
    title: "Night shift", agent_kind: "pi", host: "host-d", launch_mode: "local",
    state: "working", phase: "working", last_contact: NOW - 30, state_at: NOW - 30,
    created: NOW - 600, accepts_answers: true, view_only: false, stale: false,
    silent_for_s: 30, outcome_unknown: false, state_label: "working",
    pinned: false, milestone: null, milestones_total: 0, newest_step: null, stats: {},
    question: null,
  }, over || {});
}

/** One read of the Running view: one live job with one run, one finished job. */
function runningBody(over) {
  const o = over || {};
  const live = o.live || run({milestones_total: 2});
  const done = o.done || run({run_id: "run_fedcba9876543210", title: "Yesterday's batch",
                              state: "completed", phase: "completed",
                              state_at: NOW - 7200, last_contact: NOW - 7200});
  return {
    jobs: [{job: job(), runs: [live]}],
    pinned: o.pinned ? [Object.assign({}, live, {pinned: true, job: job()})] : [],
    pins: o.pinned ? [live.run_id] : [],
    active: {jobs: 1, total: o.total || 1, limit: 200, runs: 1,
             truncated: Boolean(o.truncated)},
    finished: {jobs: [{job: job({job_id: "job_0011223344556677", title: "Yesterday",
                                 card: "", progress: {text: "", at: null}}), runs: [done]}],
               more: Boolean(o.more), cursor: o.cursor === undefined ? "1732123456789|job_0011223344556677" : o.cursor,
               limit: 25},
    checked_at: NOW, stale_after_s: 1800, unconfirmed_after_s: 600,
  };
}

/** The stub network: one counter, one switch for "home cannot be reached", and answers. */
function runningFeed(options) {
  const o = options || {};
  const feed = {
    calls: [], body: o.body || runningBody(), unreachable: false,
    milestones: o.milestones || [{seq: 1, at: NOW - 120, event: "progress",
                                  text: "Reading the diff"},
                                 {seq: 2, at: NOW - 60, event: "progress",
                                  text: "Rewriting the receipt"}],
    pinReply: {run_id: "run_0123456789abcdef", changed: true, pinned: [], replaced: "",
               limit: 2},
  };
  feed.fetch = async (path, init) => {
    const url = String(path);
    feed.calls.push({path: url, init: init || {}});
    if (feed.unreachable) throw new Error("no network");
    if (url.indexOf("/milestones") >= 0) {
      return jsonResponse(200, {run_id: "run_0123456789abcdef", state: "working",
                                milestones: feed.milestones, last_seq: feed.milestones.length,
                                kept: 200});
    }
    if (url === "/api/service-jobs/inbox/live") {
      return jsonResponse(200, {runs: [{run_id: "run_0123456789abcdef", state: "running"}],
                                checked_at: NOW, keep_after_s: 120});
    }
    if (url.indexOf("/pin") >= 0) {
      return jsonResponse(200, Object.assign({}, feed.pinReply,
        {changed: true, replaced: feed.pinReply.replaced}));
    }
    return jsonResponse(200, feed.body);
  };
  feed.reads = () => feed.calls.filter((call) => call.path.includes("/inbox/running")
    && call.init.method === undefined && !call.path.includes("cursor=")).length;
  return feed;
}

/** The page nodes the Running view reads and writes, made by the same stub. */
function runningNodes() {
  const created = makeDom();
  const make = (tag, className) => {
    const el = created.document.createElement(tag);
    if (className) el.className = className;
    return el;
  };
  const byId = {
    "inbox-running-state": make("p", "muted"),
    "inbox-running-list": make("div"),
    "inbox-signin": make("div"),
    "inbox-signout": make("button"),
    "inbox-signin-error": make("p"),
  };
  byId["inbox-signin"].hidden = true;
  byId["inbox-signout"].hidden = true;
  return {byId, document: created.document, state: byId["inbox-running-state"],
          list: byId["inbox-running-list"]};
}

/** Find one run's card in the list by the id it carries. Each section of the list is a box
    holding its own heading and cards, so the search walks into every box. */
function cardOf(list, runId) {
  for (const child of list.children) {
    if (child.getAttribute("data-run-id") === runId) return child;
    const inner = cardOf(child, runId);
    if (inner) return inner;
  }
  return null;
}

/* Every node under the list, in document order: the list is built from section boxes. */
function under(node) {
  const out = [];
  for (const child of (node.children || [])) {
    out.push(child);
    for (const inner of under(child)) out.push(inner);
  }
  return out;
}

function buttonsOf(card) {
  const actions = card.children.find((child) => child.className === "inbox-run-actions");
  return actions ? actions.children : [];
}

const REFUSED = "<img src=x onerror=\"alert('markup')\"> and a newline\nsecond line";
const inbox = loadInbox();

await section("\n-- the file cannot build markup --", () => {
  for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]) {
    ok("inbox.js does not use " + forbidden, !inbox.source.includes(forbidden));
  }
  const el = inbox.inboxElement("p", null, REFUSED);
  ok("a value put into an element is its textContent", el.textContent === REFUSED);
  ok("...and creates no child element", el.children.length === 0, el.children.length);
});

function item(over) {
  return Object.assign({
    request_id: "req_0123456789abcdef", run_id: "run_0123456789abcdef",
    job_id: "job_0123456789abcdef", provider_request_id: "", kind: "question",
    text: "May I delete the staging copy?", allowed_responses: ["approve", "deny"],
    recommendation: "approve", recommendation_reason: "It is a copy",
    blocked: "Nothing else would run", continues: "The read-only checks carry on",
    blocking: true, revision: 1, state: "open", created: NOW - 3725,
    waited_s: 3725, answerable: true, supersedes: null, superseded_by: null,
    job: job(),
    run: run({state: "waiting", phase: "waiting", state_label: "waiting"}),
  }, over || {});
}

await section("\n-- one request, at a glance --", () => {
  const node = inbox.inboxRequestNode(item(), {});
  const text = node.textContent;
  ok("the item keeps the worker's sentence as text",
     node.children.some((child) => child.className === "inbox-exact"
        && child.textContent === "May I delete the staging copy?"));
  ok("the job is named", text.includes("Night fixer"));
  ok("who needs what is named", text.includes("pi worker on host-d"));
  ok("how long it has waited is shown", text.includes("for 1 hour 2 minutes"), text);
  ok("the consequence is shown", text.includes("Blocked: Nothing else would run"));
  ok("the recommendation and its reason are shown",
     text.includes("Recommended: approve. It is a copy"));
  ok("the allowed answers are listed", text.includes("Allowed answers: approve, deny"));

  const blocking = node.children.find((child) => child.className.startsWith("inbox-kind"));
  ok("a blocking request is visibly blocking",
     blocking && blocking.className === "inbox-kind blocking" && blocking.textContent === "Blocking");

  const optional = inbox.inboxRequestNode(item({blocking: false, blocked: ""}), {});
  const label = optional.children.find((child) => child.className.startsWith("inbox-kind"));
  ok("an optional request is visibly optional",
     label && label.className === "inbox-kind optional" && label.textContent === "Optional");
  ok("...and says nothing is blocked", optional.textContent.includes("Nothing is blocked:"));

  const markup = inbox.inboxRequestNode(item({text: REFUSED, kind: "question"}), {});
  ok("a request whose text looks like markup is not markup",
     markup.textContent.includes(REFUSED)
     && !markup.children.some((child) => child.tagName === "IMG"));
});

await section("\n-- a control that is off says why --", () => {
  const closed = inbox.inboxRequestNode(item({state: "withdrawn", answerable: false}), {});
  ok("a withdrawn request explains itself",
     closed.textContent.includes("withdrew this request"));
  ok("...and offers no answer button", closed.querySelectorAll("button").length === 0);
  const approval = inbox.inboxRequestNode(
    item({kind: "approval", provider_request_id: "0123456789abcdef0123456789abcdef",
          answerable: false}), {readApproval: async () => "The review screen says this is pending."});
  ok("an exact approval says it is decided on its review screen",
     approval.textContent.includes("approved or denied on its review screen"));
  const link = approval.children.find((child) => child.tagName === "A");
  ok("...and links to that exact screen",
     link && link.href === "/?service_job_plan=0123456789abcdef0123456789abcdef");
  ok("...and offers no answer button", approval.querySelectorAll("button").length === 0);
  const wrongRevision = inbox.inboxDisabledReason(item({state: "open", answerable: false}));
  ok("a reason is always a sentence, never empty for an unusable request",
     typeof wrongRevision === "string" && wrongRevision.length > 0);
});

await section("\n-- the three delivery states, separately --", () => {
  const saved = inbox.inboxDelivery({state: "saved", waiting_s: 4, label: "saved by the console"});
  ok("saved is the first step and says it is not confirmed",
     saved.steps[0].done && !saved.steps[1].done
     && saved.sentence.includes("has not confirmed it yet"));
  const received = inbox.inboxDelivery({state: "received", waiting_s: 5});
  ok("received is the second step", received.steps[0].done && received.steps[1].done
     && !received.steps[2].done);
  const resumed = inbox.inboxDelivery({state: "resumed", waiting_s: 6});
  ok("resumed is the third step and names the work",
     resumed.steps.every((step) => step.done) && resumed.sentence.includes("carried on"));
  const failed = inbox.inboxDelivery({state: "dispatch_failed", waiting_s: 7});
  ok("a failed handover is a failure, not a step",
     failed.steps.some((step) => step.failed) && failed.sentence.includes("failed"));
  const unconfirmed = inbox.inboxDelivery({state: "unconfirmed", waiting_s: 4000});
  ok("an unconfirmed delivery is visible as unconfirmed",
     unconfirmed.sentence.includes("unconfirmed") && unconfirmed.steps[0].done
     && !unconfirmed.steps[1].done);
  ok("no delivery record is said out loud",
     inbox.inboxDelivery(null).sentence.includes("No delivery record"));
});

await section("\n-- Running: one card per run, and every state reads differently --", () => {
  const live = new Set(["run_0123456789abcdef"]);
  const working = inbox.inboxRunCard(run({milestone: {seq: 2, at: NOW - 60,
                                                     event: "progress",
                                                     text: "Parent: the diff is read"},
                                          milestones_total: 2,
                                          newest_step: {seq: 4, at: NOW - 8, kind: "command",
                                                        text: "git log --oneline -5"},
                                          stats: {elapsed_s: 620, cost_usd: 0.47,
                                                  budget_usd: 5, minutes: 60,
                                                  model: "gpt-6-astra", effort: "high"}}),
                                    job(), {live: live});
  const text = working.textContent;
  ok("the run names its own agent kind, job and host",
     text.includes("pi run") && text.includes("Night fixer") && text.includes("on host-d"));
  ok("a working run says Working", text.includes("Working"));
  ok("the newest live step is shown, not the older milestone",
     text.includes("Ran: git log --oneline -5") && !text.includes("Parent: the diff is read"));
  ok("elapsed time is shown", text.includes("Elapsed 10 minutes"), text);
  ok("the limit, the cost so far and the model with its effort are shown",
     text.includes("Limit 5.00 US dollars and 60 minutes") && text.includes("cost 0.47")
     && text.includes("gpt-6-astra, effort high"));
  ok("the card links to its card and not to a pull request",
     !!working.querySelector("a") && !text.includes("Pull request"));
  ok("a run publishing steps gets Watch",
     buttonsOf(working).some((button) => button.textContent === "Watch"));
  ok("a run with nothing to watch gets no Watch control",
     !buttonsOf(inbox.inboxRunCard(run({run_id: "run_0000000000000001"}), job(), {live: live}))
       .some((button) => button.textContent === "Watch"));
  ok("a run that published no step says so",
     inbox.inboxRunCard(run({run_id: "run_0000000000000001"}), job(), {})
       .textContent.includes("No step has been reported yet."));
  ok("a run with milestones can open its own steps",
     buttonsOf(inbox.inboxRunCard(run({milestones_total: 2}), job(), {}))
       .some((button) => button.textContent === "Show the steps"));

  const waiting = inbox.inboxRunCard(
    run({state: "waiting", phase: "waiting", milestones_total: 1,
         milestone: {seq: 1, at: NOW - 90, event: "waiting", text: "Waiting on the operator"},
         question: {request_id: "req_0123456789abcdef", blocking: true}}), job(), {});
  ok("a waiting run says waiting for you", waiting.textContent.includes("Waiting for you"));
  ok("...and links to the exact question under Needs you",
     !!waiting.querySelector("a")
     && waiting.querySelector("a").href === "/?inbox=req_0123456789abcdef");
  ok("...and shows its own waiting milestone as the newest step",
     waiting.textContent.includes("Waiting: Waiting on the operator"));
  const waitingAlone = inbox.inboxRunCard(
    run({state: "waiting", phase: "waiting", question: null}), job(), {});
  ok("a waiting run with no question open says so",
     waitingAlone.textContent.includes("No question is open under Needs you"));

  const silent = inbox.inboxRunCard(
    run({state: "working", phase: "silent", stale: true, outcome_unknown: true,
         silent_for_s: 4200}), job(), {});
  ok("a quiet run says no contact since a time, never still working",
     silent.textContent.includes("No contact since") && !silent.textContent.includes("Working"));
  ok("...and says its outcome is unknown", silent.textContent.includes("outcome is unknown"));

  const starting = inbox.inboxRunCard(run({phase: "starting"}), job(), {});
  ok("a run that has evidenced nothing says Starting", starting.textContent.includes("Starting"));
  ok("a starting run has no step line beyond the honest one",
     starting.textContent.includes("No step has been reported yet."));

  for (const [phase, word] of [["completed", "Completed"], ["failed", "Failed"],
                               ["cancelled", "Cancelled"]]) {
    const ended = inbox.inboxRunCard(run({phase: phase, state: phase}), job(), {});
    ok("an ended run reads " + word,
       ended.textContent.includes(word) && ended.textContent.includes("Finished "));
  }

  const pinned = inbox.inboxRunCard(run({pinned: true}), job(), {});
  ok("a pinned run offers Unpin",
     buttonsOf(pinned).some((button) => button.textContent === "Unpin"));
  ok("...and is marked as pinned", pinned.className.includes("inbox-run-pinned"));

  const viewOnly = inbox.inboxRunCard(run({view_only: true, accepts_answers: false}), job(), {});
  ok("a run that takes no answers is labelled view only",
     viewOnly.textContent.includes("view only"), viewOnly.textContent);

  const markup = inbox.inboxRunCard(run({newest_step: {seq: 1, at: NOW - 5, kind: "say",
                                                       text: REFUSED}}), job(), {live: live});
  ok("a step whose text looks like markup is not markup",
     markup.textContent.includes(REFUSED)
     && !markup.children.some((child) => child.tagName === "IMG"));
});

await section("\n-- Running follows while it is open --", async () => {
  const nodes = runningNodes();
  const feed = runningFeed();
  const page = loadInbox(nodes.byId, {fetch: feed.fetch, tablist: {querySelectorAll: () => []}});
  await page.inboxSetView("running");
  await flush();
  ok("entering the view reads it once", feed.reads() === 1, feed.reads());
  ok("the live run is on screen", !!cardOf(nodes.list, "run_0123456789abcdef"));
  ok("the state line counts the live runs and says when it read",
     nodes.state.textContent.includes("1 live run")
     && nodes.state.textContent.includes("read at"), nodes.state.textContent);
  ok("a refresh is scheduled ten seconds later",
     page.timers.length === 1 && page.timers[0].ms === 10000, page.timers);

  await page.timers[0].fn();
  await flush();
  ok("the timer reads it again", feed.reads() === 2, feed.reads());
  ok("...and schedules the next one", page.timers.length === 2, page.timers.length);

  // A hidden document is not read and schedules nothing: a sleeping phone does no work.
  page.dom.document.visibilityState = "hidden";
  const before = feed.reads();
  const scheduled = page.timers.length;
  await page.timers[page.timers.length - 1].fn();
  await flush();
  ok("a hidden document is not read", feed.reads() === before, feed.reads());
  ok("...and nothing is scheduled while it is hidden", page.timers.length === scheduled,
     page.timers.length);
  ok("the file listens for the connection coming back",
     Array.isArray(page.window.listeners.online) && page.window.listeners.online.length === 1);
  if (page.window.listeners.online) {
    await page.window.listeners.online[0]();
    await flush();
    ok("coming back online while hidden still reads nothing", feed.reads() === before);
  }

  page.dom.document.visibilityState = "visible";
  await page.inboxLoadRunning();
  await flush();
  ok("showing the document again reads it and schedules the next read",
     feed.reads() === before + 1 && page.timers.length === scheduled + 1,
     [feed.reads(), page.timers.length]);
  const beforeOnline = feed.reads();
  await page.window.listeners.online[0]();
  await flush();
  ok("coming back online reads it at once, not up to ten seconds later",
     feed.reads() === beforeOnline + 1, feed.reads());

  // The reader's place is kept, and a run they had open stays open.
  page.window.scrollY = 240;
  page.inboxRunningView.open.add("run_0123456789abcdef");
  await page.inboxLoadRunning();
  await flush();
  ok("a refresh keeps the reader's scroll position",
     page.window.scrolledTo.some((pair) => pair[0] === 0 && pair[1] === 240),
     page.window.scrolledTo);
  const card = cardOf(nodes.list, "run_0123456789abcdef");
  const steps = card && card.querySelector(".inbox-run-steps");
  ok("a run the reader had open is still open after a refresh",
     Boolean(steps) && steps.hidden === false);
  ok("...with its own milestones in order",
     steps.textContent.includes("Progress: Reading the diff")
     && steps.textContent.includes("Progress: Rewriting the receipt"));
  ok("...and the expand button says it will hide them",
     buttonsOf(card).some((button) => button.textContent === "Hide the steps"));

  // Home unreachable: the words the Chat tab uses, and the time of the last good read.
  feed.unreachable = true;
  await page.inboxLoadRunning();
  await flush();
  ok("an unreachable read says the list is not live",
     nodes.state.textContent.includes("Can't reach home.")
     && nodes.state.textContent.includes("Not live. This page has no recent read from home."),
     nodes.state.textContent);
  ok("...and says when the last read arrived",
     nodes.state.textContent.includes("The last read from home arrived at"));
  ok("...and the list it keeps is marked as not current",
     nodes.list.getAttribute("data-not-current") === "1");

  feed.unreachable = false;
  await page.inboxLoadRunning();
  await flush();
  ok("a valid read makes the list current again",
     nodes.list.getAttribute("data-not-current") === null);
});

await section("\n-- pinning, unpinning, and older work --", async () => {
  const nodes = runningNodes();
  const feed = runningFeed({body: runningBody({more: true})});
  const page = loadInbox(nodes.byId, {fetch: feed.fetch});
  await page.inboxSetView("running");
  await flush();
  const card = cardOf(nodes.list, "run_0123456789abcdef");
  const pinButton = buttonsOf(card).find((button) => button.className.includes("inbox-pin"));
  ok("the card carries a Pin control", Boolean(pinButton) && pinButton.textContent === "Pin");

  pinButton.listeners.click[0]();
  await flush();
  ok("pressing Pin posts to that run's pin route",
     feed.calls.some((call) => call.init.method === "POST"
       && call.path.endsWith("/run_0123456789abcdef/pin")), feed.calls);
  ok("...then reads the list again", feed.reads() >= 2, feed.reads());
  ok("...and says it is pinned", nodes.state.textContent.includes("Pinned."),
     nodes.state.textContent);

  // A pinned run is shown first, whatever its state, and offers Unpin.
  feed.body = runningBody({pinned: true});
  feed.pinReply = {run_id: "run_0123456789abcdef", changed: true,
                   pinned: ["run_0123456789abcdef"], replaced: "run_fedcba9876543210",
                   limit: 2};
  await page.inboxLoadRunning();
  await flush();
  const pinnedCard = cardOf(nodes.list, "run_0123456789abcdef");
  const firstCard = under(nodes.list).find((child) => child.getAttribute("data-run-id"));
  ok("a pinned run is the first card in the list", pinnedCard === firstCard,
     under(nodes.list).map((child) => child.getAttribute("data-run-id")));
  const unpin = buttonsOf(pinnedCard).find((button) => button.className.includes("inbox-pin"));
  ok("a pinned run offers Unpin", Boolean(unpin) && unpin.textContent === "Unpin");
  unpin.listeners.click[0]();
  await flush();
  ok("pressing Unpin posts to that run's unpin route",
     feed.calls.some((call) => call.init.method === "POST"
       && call.path.endsWith("/run_0123456789abcdef/unpin")));

  feed.body = runningBody({pinned: true});
  await page.inboxLoadRunning();
  await flush();
  const relabel = cardOf(nodes.list, "run_0123456789abcdef");
  buttonsOf(relabel).find((button) => button.className.includes("inbox-pin"))
    .listeners.click[0]();
  await flush();
  ok("unpinning says so", nodes.state.textContent.includes("Unpinned."),
     nodes.state.textContent);

  // A third pin replaces the one pinned longest ago, and the page says which happened.
  feed.body = runningBody({});
  feed.pinReply = {run_id: "run_0123456789abcdef", changed: true,
                   pinned: ["run_0123456789abcdef"], replaced: "run_fedcba9876543210",
                   limit: 2};
  await page.inboxLoadRunning();
  await flush();
  const again = cardOf(nodes.list, "run_0123456789abcdef");
  buttonsOf(again).find((button) => button.className.includes("inbox-pin"))
    .listeners.click[0]();
  await flush();
  ok("replacing a pin says that the oldest one was unpinned instead",
     nodes.state.textContent.includes("the run pinned longest ago was unpinned instead"),
     nodes.state.textContent);

  // History is separate and paged: the control is there only when the answer says more.
  // Finished work is folded away until the operator asks for it: the tab opens on what
  // is running, and neither the finished cards nor Load older are drawn.
  feed.body = runningBody({more: true});
  await page.inboxLoadRunning();
  await flush();
  ok("finished work is folded by default", !cardOf(nodes.list, "run_fedcba9876543210")
     && !under(nodes.list).some((child) => String(child.className).includes("inbox-running-older")));
  ok("...and the state line says so", nodes.state.textContent.includes("finished work is folded"),
     nodes.state.textContent);
  const fold = under(nodes.list).find((child) =>
    String(child.className).includes("inbox-running-fold"));
  ok("one control shows it", Boolean(fold) && fold.textContent === "Show finished work");
  fold.listeners.click[0]();
  await flush();
  ok("pressing it draws the finished run", Boolean(cardOf(nodes.list, "run_fedcba9876543210")));
  ok("...and the control now hides it", under(nodes.list).some((child) =>
    String(child.className).includes("inbox-running-fold")
    && child.textContent === "Hide finished work"));
  const older = under(nodes.list).find((child) =>
    String(child.className).includes("inbox-running-older"));
  ok("finished history is behind a Load older control when there is more", Boolean(older));
  const readsBefore = feed.reads();
  older.listeners.click[0]();
  await flush();
  ok("loading older work asks for the cursor the answer returned",
     feed.calls.some((call) => call.path.includes("cursor=1732123456789")), feed.calls);
  ok("...and reads the list again", feed.reads() > readsBefore);

  // Two taps before the first answer: one page is read, and each job is listed once.
  const olderAgain = under(nodes.list).find((child) =>
    String(child.className).includes("inbox-running-older"));
  const cursorReads = () => feed.calls.filter((call) => call.path.includes("cursor=")).length;
  const cursorBefore = cursorReads();
  olderAgain.listeners.click[0]();
  olderAgain.listeners.click[0]();
  await flush();
  ok("two overlapping taps on Load older read one page", cursorReads() === cursorBefore + 1,
     cursorReads() - cursorBefore);
  ok("...and no job of the older pages is listed twice",
     new Set(page.inboxRunningView.older.map((entry) => entry.job.job_id)).size
       === page.inboxRunningView.older.length && page.inboxRunningView.older.length >= 1,
     page.inboxRunningView.older.map((entry) => entry.job.job_id));

  feed.body = runningBody({more: false, cursor: ""});
  await page.inboxLoadRunning();
  await flush();
  ok("no Load older control when the answer holds the whole history",
     !under(nodes.list).some((child) => String(child.className).includes("inbox-running-older")));
});

await section("\n-- a reload comes back to the tab the operator was on --", async () => {
  // A refresh opens the tab this browser last chose, never Needs you by default.
  const storage = {};
  let nodes = runningNodes();
  let page = loadInbox(nodes.byId, {fetch: runningFeed().fetch, storage: storage});
  await page.inboxSetView("running");
  await flush();
  ok("choosing a tab stores it in this browser", storage["lo-console.view"] === "running", storage);
  page.inboxRequireSignIn("Sign in again.", "running");
  await flush();
  ok("being sent to the sign-in form does not overwrite it",
     storage["lo-console.view"] === "running" && page.inboxViewNow() === "needs", storage);
  // The next load of the page: the boot reads the stored tab and opens it.
  nodes = runningNodes();
  const feed = runningFeed();
  const tablist = {querySelectorAll: () => []};
  page = loadInbox(nodes.byId, {fetch: feed.fetch, storage: storage, tablist: tablist});
  await flush();
  ok("the page opens on that tab", page.inboxViewNow() === "running", page.inboxViewNow());
  // Needs you is still asked once, for the count on its tab; the list that is read first,
  // and the only one read twice, is the tab the operator was on.
  const paths = feed.calls.map((call) => call.path);
  const firstRunning = paths.indexOf("/api/service-jobs/inbox/running");
  const firstNeeds = paths.indexOf("/api/service-jobs/inbox/needs");
  ok("...and reads it before anything of Needs you",
     firstRunning !== -1 && (firstNeeds === -1 || firstRunning < firstNeeds), paths);
  ok("Needs you is asked at most once, for its tab's count",
     paths.filter((path) => path === "/api/service-jobs/inbox/needs").length <= 1, paths);
  // A browser with nothing stored opens on Needs you.
  nodes = runningNodes();
  page = loadInbox(nodes.byId, {fetch: runningFeed().fetch, storage: {}, tablist: tablist});
  await flush();
  ok("with nothing stored the page opens on Needs you", page.inboxViewNow() === "needs");
});

await section("\n-- the header says when home last answered --", async () => {
  const nodes = runningNodes();
  const line = {textContent: "", className: ""};
  nodes.byId["app-link"] = line;
  const feed = runningFeed();
  const page = loadInbox(nodes.byId, {fetch: feed.fetch});
  await page.inboxSetView("running");
  await flush();
  ok("an answered read is said with its time",
     /^Home answered at \d\d:\d\d:\d\d$/.test(line.textContent)
     && line.className.includes("app-link-up"), line.textContent);
  feed.unreachable = true;
  await page.inboxLoadRunning();
  await flush();
  ok("a read home did not answer is said, with the last answer",
     /^Home did not answer at \d\d:\d\d:\d\d \(last answer \d\d:\d\d:\d\d\)$/.test(line.textContent)
     && line.className.includes("app-link-down"), line.textContent);
});

await section("\n-- a run that lost contact is not running --", async () => {
  // A run with no contact for a long time has its own section and is never counted as
  // live: the Running section holds no card and says so.
  const nodes = runningNodes();
  const lostRun = run({state: "working", phase: "silent", stale: true,
                       outcome_unknown: true, silent_for_s: 40000});
  const feed = runningFeed({body: runningBody({live: lostRun})});
  const page = loadInbox(nodes.byId, {fetch: feed.fetch});
  await page.inboxSetView("running");
  await flush();
  ok("the state line says no run is live", nodes.state.textContent.includes("No run is live"),
     nodes.state.textContent);
  ok("...and counts the lost one apart", nodes.state.textContent.includes("1 lost contact"),
     nodes.state.textContent);
  const boxes = nodes.list.children.filter((child) =>
    String(child.className).includes("inbox-running-section"));
  const sectionOf = (title) => boxes.find((box) => box.getAttribute("data-section") === title);
  ok("the Running section holds no card and says so",
     Boolean(sectionOf("Running")) && !cardOf(sectionOf("Running"), lostRun.run_id)
     && sectionOf("Running").textContent.includes("No run is live now."));
  ok("the run is under Lost contact",
     Boolean(sectionOf("Lost contact")) && Boolean(cardOf(sectionOf("Lost contact"), lostRun.run_id)));
});

await section("\n-- a truncated active set is declared, never silent --", async () => {
  const nodes = runningNodes();
  const feed = runningFeed({body: runningBody({total: 3, truncated: true})});
  const page = loadInbox(nodes.byId, {fetch: feed.fetch});
  await page.inboxSetView("running");
  await flush();
  ok("the page says showing N of M active",
     nodes.state.textContent.includes("showing 1 of 3 active jobs"), nodes.state.textContent);
});

await section("\n-- the injected shell is hidden until this script reveals it --", () => {
  // inbox.py serves the tabs `hidden`, and this file is what reveals them, so a page a
  // service worker cached while the switch was off shows no dead tabs: with the switch off
  // this script answers 404 and the block stays hidden.
  const shell = {hidden: true};
  const page = loadInbox({"inbox-shell": shell});
  ok("the shell is hidden before the view is set", shell.hidden === true);
  page.inboxSetView("push");
  ok("setting a view is what reveals the shell", shell.hidden === false);
  ok("...and nothing else in the file reveals it",
     (page.source.match(/shell\.hidden = false/g) || []).length === 1);
});

await section("\n-- a Chat notice can open one request, without a page load --", () => {
  // `chat.js` calls this from a notice's "Open the question" link, so the press
  // is the same view change as opening `/?inbox=<id>`: the id is checked here too,
  // because it arrived from a stored message.
  const page = loadInbox();
  page.inboxFocusRequest("req_0123456789abcdef");
  ok("focusing a request remembers it for the Needs view",
     page.inboxDeepLinkState() === "req_0123456789abcdef", page.inboxDeepLinkState());
  for (const junk of ["", "req_short", "msg_0123456789abcdef", undefined,
                      "req_0123456789ABCDEF"]) {
    page.inboxFocusRequest(junk);
    ok("anything that is not a request id changes nothing: " + String(junk),
       page.inboxDeepLinkState() === "req_0123456789abcdef");
  }
});

await section("\n-- durations are durations --", () => {
  ok("less than a minute", inbox.inboxWaited(20) === "for less than a minute");
  ok("minutes", inbox.inboxWaited(65) === "for 1 minute", inbox.inboxWaited(65));
  ok("hours and minutes", inbox.inboxWaited(3725) === "for 1 hour 2 minutes", inbox.inboxWaited(3725));
  ok("days", inbox.inboxWaited(200000) === "for 2 days", inbox.inboxWaited(200000));
  ok("an unknown time says so", inbox.inboxWaited(undefined) === "for an unrecorded time");
  ok("the span a card shows has no leading 'for'", inbox.inboxSpan(3725) === "1 hour 2 minutes");
});

// ---- Usage windows carry their own age, beside a healthy one ----
await section("\n-- a Usage window carries its own age, beside a healthy one --", () => {
  // Each window carries its own age (its percentage's age plus the snapshot file's age) and
  // its own status. The header marks individual items, never the whole strip, so an old
  // percentage beside a fresh reset (or a fresh file) is not shown as current and a healthy
  // provider beside a stale one is not dulled by it.
  const created = makeDom();
  const strip = created.document.createElement("span");
  const page = loadInbox({"app-usage": strip});
  const answer = {
    available: true, age_s: 10, stale: false,
    usage: {plans: [
      {vendor: "claude", window: "seven_day", label: "week", plan: "MAX 5x",
       used_percent: 48.4, age_s: 7200, resets_at: NOW + 400000},
      {vendor: "codex", window: "7d", label: "week", plan: "plus",
       used_percent: 38, age_s: 40, resets_at: NOW + 500000},
      {vendor: "codex", window: "30d", label: "30d", plan: "plus",
       resets_at: NOW + 900000},
    ]},
  };
  page.inboxUsageStrip(answer);
  const items = under(strip).filter((node) =>
    String(node.className || "").split(" ").indexOf("app-usage-item") >= 0);
  ok("one header item per plan window", items.length === 3, items.length);
  const stale = items[0], healthy = items[1], empty = items[2];
  ok("an old percentage is marked stale in the header",
     String(stale.className).includes("app-usage-item-stale"), stale.className);
  ok("...and keeps its own number with the word that says so",
     stale.textContent.includes("48%") && stale.textContent.includes("old"), stale.textContent);
  ok("...and its title says how old that reading is",
     stale.title === "week: not current: read 2 hours ago", stale.title);
  ok("the same sentence is on the item for assistive technology",
     stale.getAttribute("aria-label") === stale.title, stale.getAttribute("aria-label"));
  ok("a healthy provider beside it is not marked stale",
     !String(healthy.className).includes("stale")
       && !String(healthy.className).includes("unknown"), healthy.className);
  ok("...and says when its own reading was taken",
     healthy.title === "week: read less than a minute ago", healthy.title);
  ok("an unread window says so in the header instead of showing 0%",
     empty.textContent.includes("not read")
       && String(empty.className).includes("app-usage-item-unknown"), empty.textContent);
  ok("the strip as a whole is not styled stale by the file's age",
     strip.className === "app-usage", strip.className);

  // A fresh file cannot rescue an old percentage, and an old file makes every window old: the
  // two ages add up, so a freshly written file cannot make a window current.
  const freshFile = page.inboxUsageWindow({age_s: 0}, answer.usage.plans[0]);
  ok("a two-hour-old percentage in a fresh file is stale",
     freshFile.stale && freshFile.age_s === 7200, freshFile);
  const oldFile = page.inboxUsageWindow({age_s: 7200}, answer.usage.plans[1]);
  ok("a fresh window in a two-hour-old file is stale",
     oldFile.stale && oldFile.age_s === 7240, oldFile);
  const undated = page.inboxUsageWindow({age_s: 10},
    {used_percent: 12, window: "5h", label: "5 hours"});
  ok("a percentage with no source time is unavailable, never current",
     undated.unavailable && !undated.stale && undated.age_s === null, undated);
  ok("...and its sentence says why", page.inboxUsageReading(undated)
     === "not current: when this reading was taken was not published",
     page.inboxUsageReading(undated));

  // The detail view spells out per window what the header abbreviates, in the same three states.
  const box = created.document.createElement("div");
  page.inboxUsagePlans(box, answer.usage.plans, answer);
  const rows = under(box).filter((node) =>
    String(node.className || "").split(" ").indexOf("inbox-usage-row") >= 0);
  ok("one detail row per plan window", rows.length === 3, rows.length);
  ok("the detail view says the old percentage is not current",
     rows[0].textContent.includes("not current: read 2 hours ago"), rows[0].textContent);
  ok("the detail view says when the healthy provider's reading was taken",
     rows[1].textContent.includes("read less than a minute ago")
       && !rows[1].textContent.includes("not current"), rows[1].textContent);
  ok("the detail view shows no number for a window that published none",
     rows[2].textContent.includes("—")
       && rows[2].textContent.includes("not read: no percentage was published for this window"),
     rows[2].textContent);
  ok("the unavailable detail row is marked as such",
     String(rows[2].className).includes("inbox-usage-row-unknown"), rows[2].className);
  const undatedBox = created.document.createElement("div");
  page.inboxUsagePlans(undatedBox, [{vendor: "claude", window: "5h", label: "5 hours",
                                     used_percent: 12}], {age_s: 10});
  ok("an undated percentage is shown as read but not dated, in the detail view",
     under(undatedBox).some((node) => node.textContent.includes("12%"))
       && under(undatedBox).some((node) =>
         node.textContent.includes("when this reading was taken was not published")));
});
// ---- end Usage windows ----

// ---- a provider the snapshot names is rendered, known or not ----
await section("\n-- a provider the snapshot names is rendered, known or not --", () => {
  // The usage file is the installation's provider configuration: a vendor it names is shown
  // even when this page has never heard of it. The known ones get a name and a colour; one
  // with no published API price says that instead of showing a bill nobody measured.
  const created = makeDom();
  const page = loadInbox();
  const usage = usageAt(USAGE_FIXTURE, NOW);
  const answer = {available: true, age_s: 0, stale: false, usage: usage};

  const box = created.document.createElement("div");
  page.inboxUsagePlans(box, usage.plans, answer);
  const cards = under(box).filter((node) =>
    String(node.className || "").split(" ").indexOf("inbox-usage-card") >= 0);
  ok("the fixture draws one card per provider, including Antigravity", cards.length === 3,
     cards.map((card) => card.textContent.slice(0, 20)));
  const antiCard = cards.find((card) => card.textContent.includes("Antigravity"));
  ok("...named Antigravity, with its plan and its weekly window",
     Boolean(antiCard) && antiCard.textContent.includes("Gemini Models")
       && antiCard.textContent.includes("gemini-weekly"));
  ok("...and its own percentage, read recently",
     Boolean(antiCard) && antiCard.textContent.includes("38%")
       && antiCard.textContent.includes("read 2 minutes ago"), antiCard && antiCard.textContent);
  ok("the other two cards keep their names", cards.some((card) => card.textContent.includes("Claude"))
     && cards.some((card) => card.textContent.includes("Codex")));

  const compare = created.document.createElement("div");
  page.inboxUsageCompare(compare, usage);
  const rows = compare.querySelectorAll("tr");
  const antiRow = rows.find((row) => row.textContent.includes("Antigravity"));
  ok("the comparison has a row for Antigravity", Boolean(antiRow));
  ok("...whose API-price equivalent is unknown, never $0.00",
     Boolean(antiRow) && antiRow.textContent.includes("not measured")
       && !antiRow.textContent.includes("$0.00"), antiRow && antiRow.textContent);
  ok("...while the token volume it does publish is still shown",
     Boolean(antiRow) && antiRow.textContent.includes("8")
       && antiRow.textContent.includes("0.9 M") && antiRow.textContent.includes("0.02 M"),
     antiRow && antiRow.textContent);
  ok("a day whose total leaves an unknown cost out says so",
     compare.querySelectorAll(".inbox-usage-day-sum").every((cell) => /\+$/.test(cell.textContent)));
  ok("...and the legend names Antigravity's colour",
     compare.querySelectorAll(".inbox-usage-provider-antigravity").length >= 2);
  ok("the page defines that colour, and a neutral one for providers it does not know",
     /\.inbox-usage-provider-antigravity \{ background: var\(--k-a78bfa\); \}/.test(
       readFileSync(CSS_FILE, "utf8"))
     && /\.inbox-usage-part, \.inbox-usage-key \{ background: var\(--kind-other\); \}/.test(
       readFileSync(CSS_FILE, "utf8")));

  // A provider nobody named in the page's own map still renders, under the key the file uses.
  const unknownBox = created.document.createElement("div");
  page.inboxUsagePlans(unknownBox, [{vendor: "gemini-cli", window: "daily", label: "day",
                                     used_percent: 12, age_s: 40}], {age_s: 10, usage: {}});
  ok("an unknown provider is shown under its own key",
     under(unknownBox).some((node) => node.textContent.includes("gemini-cli"))
       && under(unknownBox).some((node) => node.textContent.includes("12%")));
  // A snapshot may carry the display label itself; that label wins over the key.
  const labelledBox = created.document.createElement("div");
  page.inboxUsagePlans(labelledBox, [{vendor: "gemini-cli", window: "daily", label: "day",
                                      used_percent: 12, age_s: 40}],
    {age_s: 10, usage: {vendors: {"gemini-cli": "Gemini CLI"}}});
  ok("a label the snapshot supplies is used",
     under(labelledBox).some((node) => node.textContent.includes("Gemini CLI")),
     under(labelledBox).map((node) => node.textContent).filter(Boolean).slice(0, 6));
});
// ---- end a provider the snapshot names ----

// ---- an open terminal belongs to the Terminals tab only ----
await section("\n-- a remembered terminal is not drawn over another tab --", () => {
  const make = () => makeDom().document.createElement("div");
  const els = {
    "inbox-term-open": make(), "inbox-term-list-view": make(), "inbox-term-frame": make(),
    "inbox-term-title": make(), "inbox-term-pane-title": make(),
  };
  const page = loadInbox(els);
  const marks = new Set();
  page.dom.document.body = {classList: {
    toggle: (name, on) => { if (on) marks.add(name); else marks.delete(name); },
    add: (name) => marks.add(name), remove: (name) => marks.delete(name),
    contains: (name) => marks.has(name),
  }};
  page.dom.document.documentElement = {style: {
    values: {},
    setProperty(name, value) { this.values[name] = value; },
    removeProperty(name) { delete this.values[name]; },
  }};
  const root = page.dom.document.documentElement.style;
  const tty = "/api/service-jobs/terminals/host-b/tty/";
  const hostB = {name: "host-b", reachable: true, tty: tty, sessions: [{name: "fixes"}]};
  page.inboxTermState.destinations = [hostB];

  // The page restores the terminal it remembers while another tab is the one showing.
  ok("the harness starts on another tab", page.inboxViewNow() !== "terminals", page.inboxViewNow());
  page.inboxTermShow(hostB, "fixes");
  ok("a terminal opened while another tab shows does not take the page",
     !marks.has("term-open"), Array.from(marks));

  // With a keyboard attached an iPad keeps a small bar at the bottom: the visible part of
  // the page is a little shorter than the page, and the page can be dragged under it.
  page.window.innerHeight = 1000;
  page.window.visualViewport = {height: 945, offsetTop: 40};
  page.inboxTermViewport();
  ok("another tab is never pinned to the visible part of the screen",
     !marks.has("term-pinned") && !("--term-height" in root.values), root.values);
});

await section("\n-- an open terminal stays where it is when the screen is dragged --", () => {
  const make = () => makeDom().document.createElement("div");
  const els = {
    "inbox-term-open": make(), "inbox-term-list-view": make(), "inbox-term-frame": make(),
    "inbox-term-title": make(), "inbox-term-pane-title": make(),
  };
  const page = loadInbox(els, {view: "terminals"});
  const marks = new Set();
  page.dom.document.body = {classList: {
    toggle: (name, on) => { if (on) marks.add(name); else marks.delete(name); },
    add: (name) => marks.add(name), remove: (name) => marks.delete(name),
    contains: (name) => marks.has(name),
  }};
  page.dom.document.documentElement = {style: {
    values: {},
    setProperty(name, value) { this.values[name] = value; },
    removeProperty(name) { delete this.values[name]; },
  }};
  const root = page.dom.document.documentElement.style;
  const hostB = {name: "host-b", reachable: true,
    tty: "/api/service-jobs/terminals/host-b/tty/", sessions: [{name: "fixes"}]};
  page.inboxTermState.destinations = [hostB];
  page.inboxTermSetViewForTest("terminals");
  page.inboxTermShow(hostB, "fixes");
  ok("on the Terminals tab the open terminal has the page", marks.has("term-open"), Array.from(marks));

  page.window.innerHeight = 1000;
  page.window.visualViewport = {height: 945, offsetTop: 0};
  page.inboxTermViewport();
  ok("the page is as tall as what is visible above the keyboard bar",
     root.values["--term-height"] === "945px" && marks.has("term-pinned"), root.values);
  ok("a small bar is not the on-screen keyboard: the header stays", !marks.has("term-typing"));

  page.window.visualViewport = {height: 945, offsetTop: 55};
  page.inboxTermViewport();
  ok("when the screen is dragged the page follows the visible part",
     root.values["--term-top"] === "55px", root.values);

  const moved = {prevented: 0, preventDefault() { this.prevented += 1; }, cancelable: true,
                 target: {closest: () => null}};
  page.inboxTermHoldStill(moved);
  ok("a drag on the page around an open terminal does not move the page", moved.prevented === 1);
  const inList = {prevented: 0, preventDefault() { this.prevented += 1; }, cancelable: true,
                  target: {closest: (selector) => (selector.includes("select") ? {} : null)}};
  page.inboxTermHoldStill(inList);
  ok("a control that scrolls by itself keeps its own drag", inList.prevented === 0);
  // the Keys, Reconnect and back buttons are outside the key row. A finger moves
  // a little inside every press, and refusing that movement loses the press on a phone.
  const onButton = {prevented: 0, preventDefault() { this.prevented += 1; }, cancelable: true,
                    target: {closest: (selector) => (/(^|, )button(,|$)/.test(selector) ? {} : null)}};
  page.inboxTermHoldStill(onButton);
  ok("a finger moving inside a press on a button is left to the button", onButton.prevented === 0);

  page.window.visualViewport = {height: 1000, offsetTop: 0};
  page.inboxTermViewport();
  ok("with nothing covering the screen the page is not pinned",
     !marks.has("term-pinned") && !("--term-height" in root.values)
       && !("--term-top" in root.values), root.values);

  page.inboxTermClose();
  const after = {prevented: 0, preventDefault() { this.prevented += 1; }, cancelable: true,
                 target: {closest: () => null}};
  page.inboxTermHoldStill(after);
  ok("with no terminal open the page scrolls as before", after.prevented === 0);
});

// ---- two terminals side by side ----
await section("\n-- a wide window can show a second terminal beside the open one --", () => {
  const make = () => makeDom().document.createElement("div");
  const els = {
    "inbox-term-open": make(), "inbox-term-list-view": make(), "inbox-term-frame": make(),
    "inbox-term-frame-side": make(), "inbox-term-side": make(), "inbox-term-panes": make(),
    "inbox-term-side-pick": make(), "inbox-term-side-title": make(),
    "inbox-term-title": make(), "inbox-term-pane-title": make(),
  };
  els["inbox-term-side"].hidden = true;
  const screen = {wide: true};
  const page = loadInbox(els, {matchMedia: () => ({matches: screen.wide})});
  const tty = "/api/service-jobs/terminals/host-b/tty/";
  const hostB = {name: "host-b", reachable: true, tty: tty,
    sessions: [{name: "fixes"}, {name: "review"}, {name: "notes"}]};
  page.inboxTermState.destinations = [hostB];
  const side = els["inbox-term-side"], sideFrame = els["inbox-term-frame-side"];
  const pick = els["inbox-term-side-pick"];
  const offered = () => pick.children.map((option) => option.value);

  page.inboxTermShow(hostB, "fixes");
  ok("opening one terminal shows one box", side.hidden === true && !sideFrame.src, sideFrame.src);
  ok("the picker offers the other running terminals and never the open one",
     JSON.stringify(offered()) === JSON.stringify(["", "host-b/review", "host-b/notes"])
       && pick.hidden === false, offered());

  page.inboxTermSideShow(hostB, "review");
  ok("choosing one shows it in the second box, connected to its own terminal",
     side.hidden === false && sideFrame.src.startsWith(tty + "?arg=review"), sideFrame.src);
  ok("each box is named after its own terminal",
     els["inbox-term-side-title"].textContent === "review on host-b"
       && els["inbox-term-pane-title"].textContent === "fixes on host-b",
     els["inbox-term-side-title"].textContent);
  ok("the first box still shows the first terminal",
     els["inbox-term-frame"].src.startsWith(tty + "?arg=fixes"), els["inbox-term-frame"].src);

  page.inboxTermSideShow(hostB, "fixes");
  ok("the open terminal cannot be shown beside itself",
     page.inboxTermState.side.name === "review", page.inboxTermState.side);

  page.inboxTermSideSwap();
  ok("Swap exchanges the two boxes",
     page.inboxTermState.open.name === "review" && page.inboxTermState.side.name === "fixes"
       && els["inbox-term-frame"].src.startsWith(tty + "?arg=review")
       && sideFrame.src.startsWith(tty + "?arg=fixes"),
     [page.inboxTermState.open, page.inboxTermState.side]);

  screen.wide = false;
  page.inboxTermSideRestore();
  ok("a window that is no longer wide shows one terminal and lets go of the second connection",
     side.hidden === true && sideFrame.src === "about:blank"
       && page.inboxTermState.open.name === "review",
     sideFrame.src);
  screen.wide = true;
  page.inboxTermSideRestore();
  ok("...and the second terminal comes back when the window is wide again",
     side.hidden === false && sideFrame.src.startsWith(tty + "?arg=fixes"), sideFrame.src);

  hostB.sessions = [{name: "review"}, {name: "notes"}];
  page.inboxTermSideRestore();
  ok("a second terminal that has ended is not shown",
     side.hidden === true && page.inboxTermState.side === null, page.inboxTermState.side);

  page.inboxTermSideShow(hostB, "notes");
  page.inboxTermSideClose();
  ok("Close leaves the first terminal alone in the row",
     side.hidden === true && sideFrame.src === "about:blank"
       && page.inboxTermState.open.name === "review"
       && els["inbox-term-frame"].src.startsWith(tty + "?arg=review"), sideFrame.src);

  const narrow = {};
  for (const id of Object.keys(els)) narrow[id] = make();
  const small = loadInbox(narrow, {matchMedia: () => ({matches: false})});
  small.inboxTermState.destinations = [hostB];
  small.inboxTermShow(hostB, "review");
  small.inboxTermSideShow(hostB, "notes");
  ok("a window that is not wide never connects a second terminal",
     narrow["inbox-term-side"].hidden === true && !narrow["inbox-term-frame-side"].src,
     narrow["inbox-term-frame-side"].src);
});
// ---- end two terminals side by side ----

// ---- the app opens straight onto Terminals ----
await section("\n-- opening the app on the Terminals tab wires the whole terminal page --", async () => {
  // A Home Screen app reopens on the tab it was left on. The start-up call used to sit in
  // the middle of this file, above settings the terminal page reads (`INBOX_TERM_WIDE`,
  // `INBOX_TERM_KEYS_KEY`), so wiring that page at start-up stopped at the first of them:
  // Reconnect and the back button, wired before that line, worked; the Keys button and the
  // key row, wired after it, did not. Nothing showed, because the failure was inside a
  // promise nobody read. Opening Terminals from another tab never met it.
  const make = () => makeDom().document.createElement("div");
  const els = {};
  for (const id of ["inbox-term-new", "inbox-term-name", "inbox-term-dest", "inbox-term-start",
    "inbox-term-refresh", "inbox-term-back", "inbox-term-reconnect", "inbox-term-frame",
    "inbox-term-keys", "inbox-term-keys-toggle", "inbox-term-state", "inbox-term-list",
    "inbox-term-open", "inbox-term-list-view", "inbox-view-terminals"]) els[id] = make();
  const page = loadInbox(els, {
    storage: {"lo-console.view": "terminals"},
    tablist: {querySelectorAll: () => []},
    matchMedia: () => ({matches: false, addEventListener() {}}),
    fetch: async () => jsonResponse(200, {configured: true, destinations: []}),
  });
  await flush();
  ok("the page opened on Terminals", page.inboxViewNow() === "terminals", page.inboxViewNow());
  const toggle = els["inbox-term-keys-toggle"], keys = els["inbox-term-keys"];
  ok("Reconnect is wired", (els["inbox-term-reconnect"].listeners.click || []).length > 0);
  ok("the Keys button is wired too", (toggle.listeners.click || []).length === 1,
     Object.keys(toggle.listeners));
  ok("the key row holds its keys (Esc, Tab, the arrows, the scroll and text-size tools)",
     keys.children.length >= 10, keys.children.length);
  keys.hidden = true;
  for (const fn of toggle.listeners.click || []) fn({});
  ok("pressing Keys shows the row", keys.hidden === false
     && toggle.getAttribute("aria-expanded") === "true");
  for (const fn of toggle.listeners.click || []) fn({});
  ok("pressing it again folds it", keys.hidden === true);
});

// ---- nothing this file declares comes after its own start-up call ----
await section("\n-- the start-up call is the last statement of the file --", () => {
  const at = inbox.source.lastIndexOf("\n  inboxBoot();\n");
  const after = at >= 0 ? inbox.source.slice(at) : "";
  ok("the file calls its start-up", at > 0);
  ok("no setting, function or class is declared after that call",
     !/\n(const|let|var|function|async function|class) /.test(after), after.slice(0, 200));
  ok("...and it is called once", inbox.source.split("\n  inboxBoot();\n").length === 2);
});

// ---- a phone partly closed like a laptop ----
await section("\n-- a fold is acted on only when the browser reports one --", () => {
  const rootOf = () => {
    const marks = new Set(), values = {};
    return {marks, values,
      classList: {toggle(name, on) { if (on) marks.add(name); else marks.delete(name); }},
      style: {setProperty(k, v) { values[k] = v; }, removeProperty(k) { delete values[k]; }}};
  };
  const open = (navigator, shape) => {
    const page = loadInbox({}, {navigator: navigator || {}, matchMedia: () => ({matches: false})});
    Object.assign(page.window, {innerWidth: 951, innerHeight: 585}, shape || {});
    page.dom.document.documentElement = rootOf();
    page.dom.document.body = {scrollTop: 0};
    return page;
  };
  const halves = (w, h) => [{left: 0, top: 0, width: w, height: h / 2},
    {left: 0, top: h / 2, width: w, height: h / 2}];

  let page = open();
  let seen = page.inboxFoldApply();
  ok("a browser that says nothing about a fold changes nothing",
     seen.on === false && !page.dom.document.documentElement.marks.has("fold-laptop")
       && /does not report a fold/.test(seen.why), seen);

  page = open({devicePosture: {type: "folded"}}, {viewport: {segments: halves(950, 584)}});
  seen = page.inboxFoldApply();
  const root = page.dom.document.documentElement;
  ok("folded with one half above the other: the page is held to the upper half",
     seen.on === true && root.marks.has("fold-laptop") && root.values["--fold-top"] === "292px"
       && root.values["--fold-low"] === "292px", [seen, root.values]);
  page.dom.document.body.scrollTop = 140;
  page.window.scrollY = 0;
  ok("...and a re-read keeps the reader's place by the body, which is what scrolls then",
     page.inboxFold.on === true);

  page.window.viewport = {segments: [{left: 0, top: 0, width: 475, height: 585},
    {left: 475, top: 0, width: 476, height: 585}]};
  seen = page.inboxFoldApply();
  ok("folded like a book (halves side by side): the arrangement goes away",
     seen.on === false && !root.marks.has("fold-laptop") && !("--fold-top" in root.values)
       && /book/.test(seen.why), [seen, root.values]);

  page.window.viewport = {segments: halves(950, 584)};
  page.inboxFoldApply();
  page.window.visualViewport = {height: 280, width: 951, offsetTop: 0, offsetLeft: 0};
  seen = page.inboxFoldApply();
  ok("with the keyboard up the arrangement steps aside",
     seen.on === false && !root.marks.has("fold-laptop") && /keyboard/.test(seen.why), seen);
  page.window.visualViewport = {height: 585, width: 951, offsetTop: 0, offsetLeft: 0};
  ok("...and comes back when the keyboard goes", page.inboxFoldApply().on === true
     && root.marks.has("fold-laptop"));

  page = open({devicePosture: {type: "folded"}});
  seen = page.inboxFoldApply();
  ok("a posture with no halves given, in a window wider than tall: the halves are taken as equal",
     seen.on === true && page.dom.document.documentElement.values["--fold-top"] === "293px", seen);
  page = open({devicePosture: {type: "folded"}}, {innerWidth: 669, innerHeight: 867});
  ok("...and in a window taller than wide nothing is assumed", page.inboxFoldApply().on === false);
  page = open({devicePosture: {type: "continuous"}}, {viewport: {segments: [{left: 0, top: 0, width: 951, height: 585}]}});
  ok("open flat: nothing changes", page.inboxFoldApply().on === false);

  // The readout: what the screen is, and the errors nothing else shows.
  for (const fn of page.window.listeners.unhandledrejection || []) {
    fn({reason: new ReferenceError("Cannot access 'INBOX_TERM_WIDE' before initialization")});
  }
  const text = page.inboxFactsLines().join("\n");
  ok("the readout names the window, the posture and whether the arrangement is on",
     /window: 951 x 585/.test(text) && /posture: "continuous"/.test(text)
       && /fold arrangement: off/.test(text), text);
  ok("...and shows an error the page met, which the Keys fault never did",
     /promise: ReferenceError: Cannot access 'INBOX_TERM_WIDE'/.test(text), text);
});

// ---- a re-read of Needs you leaves the reader where they are ----
await section("\n-- Needs you: a re-read keeps the reader's place --", async () => {
  const ROW = 300;
  const ids = ["req_00000000000000a1", "req_00000000000000a2", "req_00000000000000a3",
    "req_00000000000000a4"];
  let waiting = ids.map((id, index) => item({request_id: id, text: "Question " + (index + 1)}));
  const els = {};
  const dom = makeDom(els);
  for (const id of ["inbox-needs-state", "inbox-needs-list", "inbox-count"]) {
    els[id] = dom.document.createElement("div");
  }
  const page = loadInbox(els, {
    fetch: async (path) => (String(path).includes("/inbox/needs")
      ? jsonResponse(200, {requests: waiting, total: waiting.length, truncated: false})
      : jsonResponse(200, {})),
  });
  const list = els["inbox-needs-list"];
  const rows = () => list.children.filter((node) => node.getAttribute("data-request-id"));
  const place = () => {
    list.children.forEach((node) => {
      node.getBoundingClientRect = () => {
        const top = list.children.indexOf(node) * ROW - page.window.scrollY;
        return {top, bottom: top + ROW, height: ROW};
      };
    });
  };
  const rowOf = (id) => rows().find((node) => node.getAttribute("data-request-id") === id);

  page.inboxFocusRequest(ids[1]);          // what a notification or a chat link does
  await flush();
  place();
  ok("the request a link named is scrolled to", rowOf(ids[1]).scrolled === 1, rows().length);

  // The reader goes back to the top and the list is read again (the codex-agent repro on
  // the card: the page went from 0 to 779 px).
  page.window.scrollY = 0;
  page.window.scrolledTo.length = 0;
  const kept = rowOf(ids[1]);
  await page.inboxLoadNeeds();
  place();
  ok("a later read does not scroll to the named request again",
     rowOf(ids[1]).scrolled === 1 && page.window.scrolledTo.length === 0,
     [rowOf(ids[1]).scrolled, page.window.scrolledTo]);
  ok("...and a request that did not change keeps its element, so focus stays on it",
     rowOf(ids[1]) === kept && rows().length === 4);
  ok("...while it is still marked as the one the link named",
     rowOf(ids[1]).getAttribute("data-inbox-target") === "1");

  // Reading the third request when the first is answered elsewhere: the third stays put.
  page.window.scrollY = 2 * ROW + 40;
  place();
  waiting = waiting.slice(1);
  await page.inboxLoadNeeds();
  place();
  ok("a request that left the list above the reader does not move what they are reading",
     page.window.scrollY === ROW + 40 && rows().length === 3,
     [page.window.scrollY, page.window.scrolledTo]);

  // The request being read is itself withdrawn: the nearest one still waiting takes its place.
  const third = rowOf(ids[2]);
  waiting = waiting.filter((entry) => entry.request_id !== ids[2]);
  await page.inboxLoadNeeds();
  place();
  ok("when the request being read goes, the next one is where it was",
     page.window.scrollY === ROW + 40 && !rows().includes(third)
       && rows()[1].getAttribute("data-request-id") === ids[3], page.window.scrollY);

  // A request home now describes differently is rebuilt; its neighbour is not.
  const before = rows().slice();
  waiting = waiting.map((entry) => (entry.request_id === ids[3]
    ? Object.assign({}, entry, {text: "Question 4, reworded"}) : entry));
  await page.inboxLoadNeeds();
  ok("a changed request is rebuilt with its new words and an unchanged one is kept",
     rows()[0] === before[0] && rows()[1] !== before[1]
       && rows()[1].textContent.includes("reworded"));

  // Pressing the link again is a new request to go there.
  page.inboxFocusRequest(ids[1]);
  await flush();
  ok("pressing the link again scrolls to it again", rowOf(ids[1]).scrolled === 2,
     rowOf(ids[1]).scrolled);

  waiting = [];
  await page.inboxLoadNeeds();
  ok("an empty answer empties the list and says the named request is not waiting",
     rows().length === 0 && list.textContent.includes("is not waiting for you"));
  await page.inboxLoadNeeds();
  ok("...once, however often it is read",
     list.children.filter((node) => node.getAttribute("data-inbox-missing")).length === 1);
});

// ---- the kind of a terminal, and the order the operator gave ----
await section("Terminals: kinds and order", async () => {
  const page = loadInbox({});
  const kind = (start, running, said) => page.inboxTermKind({start: start, running: running, kind: said});
  ok("what host-b found running decides the kind, whatever the terminal was started as",
     kind("shell", "bash", "claude").kind === "claude" && kind("claude", "bash", "shell").kind === "shell"
     && kind("claude", "bash", "claude").word === "Claude Code");
  // An agent terminal is the agent under a shell, so tmux says "bash" for it: that alone
  // must never turn a Claude Code row into a Shell row.
  ok("without that, a terminal is what it was started as, even when tmux names its shell",
     kind("claude", "bash").kind === "claude" && kind("codex", "node").kind === "codex"
     && kind("shell", "vim").kind === "shell");
  ok("...unless the program in front is plainly an agent",
     kind("shell", "claude").kind === "claude" && kind("shell", "codex").kind === "codex");
  const unknown = kind("gemini", "node");
  ok("a start this page does not know is its own kind with its own word, never another's",
     unknown.kind === "other" && unknown.word === "gemini", JSON.stringify(unknown));

  const dest = {name: "host-b", tty: "/t/", sessions: [
    {name: "a", start: "shell", running: "bash", activity: NOW},
    {name: "b", start: "codex", running: "codex", activity: NOW}]};
  const row = page.inboxTermRow(dest, dest.sessions[1], 1, 2);
  ok("a row carries its kind as a class for the colour and as a word for the reader",
     row.className.includes("inbox-term-kind-codex") && row.textContent.includes("Codex"),
     row.className + " | " + row.textContent);
  ok("...and offers Open and End while the list is in use",
     under(row).filter((node) => node.tagName === "BUTTON").map((b) => b.textContent).join(",")
       === "Open,End");

  page.inboxTermState.arranging = true;
  const arranging = page.inboxTermRow(dest, dest.sessions[1], 1, 2);
  const moves = under(arranging).filter((node) => node.tagName === "BUTTON");
  ok("while arranging, a row offers up and down, named for a screen reader",
     moves.length === 2 && moves[0].getAttribute("aria-label") === "Move b up"
     && moves[1].getAttribute("aria-label") === "Move b down");
  ok("...and the last row cannot go further down", moves[1].disabled === true && !moves[0].disabled);
  page.inboxTermState.arranging = false;

  // A poll that left home before the new order arrived does not undo the move on screen.
  page.inboxTermState.localOrder = ["host-b/b", "host-b/a"];
  const polled = [{name: "host-b", sessions: [{name: "a"}, {name: "c"}, {name: "b"}]}];
  page.inboxTermHoldOrder(polled);
  ok("the order being saved holds against an older answer, new rows after it",
     polled[0].sessions.map((s) => s.name).join("") === "bac");
  page.inboxTermState.localOrder = null;
});

await section("Terminals: a move is sent home whole", async () => {
  const sent = [];
  const page = loadInbox({}, {fetch: (path, init) => {
    sent.push([path, init && init.method, init && init.body]);
    return Promise.resolve(jsonResponse(200, {terminal_order: []}));
  }});
  const dest = {name: "host-b", reachable: true, tty: "/t/",
    sessions: [{name: "a"}, {name: "b"}, {name: "c"}]};
  page.inboxTermState.destinations = [dest];
  await page.inboxTermMove(dest, 2, -1);
  await flush();
  const order = sent.filter(([path]) => path === "/api/service-jobs/settings/terminal-order");
  ok("moving a row up posts the whole new order, by destination and name",
     order.length === 1 && order[0][1] === "POST"
     && order[0][2] === JSON.stringify({order: ["host-b/a", "host-b/c", "host-b/b"]}),
     JSON.stringify(order));
  ok("...and the list on screen is already in that order",
     dest.sessions.map((s) => s.name).join("") === "acb");
  ok("...with nothing held back once home has answered", page.inboxTermState.localOrder === null);
  const before = sent.length;
  await page.inboxTermMove(dest, 0, -1);
  ok("the first row cannot move up, and nothing is sent", sent.length === before);
});

// ---- copying out of a terminal ----
await section("Terminals: what tmux selected reaches the clipboard", async () => {
  const page = loadInbox({});
  const b64 = (text) => Buffer.from(text, "utf8").toString("base64");
  ok("an OSC 52 write is decoded as UTF-8 text",
     page.inboxTermClipboardText("c;" + b64("ls -la \u2192 caf\u00e9")) === "ls -la \u2192 caf\u00e9");
  ok("tmux's form with no selection named is read the same",
     page.inboxTermClipboardText(";" + b64("plain")) === "plain");
  ok("a program asking to READ the clipboard is never answered",
     page.inboxTermClipboardText("c;?") === null);
  ok("something that is not base64, or nothing at all, is ignored",
     page.inboxTermClipboardText("c;%%%") === null && page.inboxTermClipboardText("c;") === null
     && page.inboxTermClipboardText("") === null);
  ok("the handler is wired when the terminal's page loads",
     /inboxTermClipboardHook\(0, box\)/.test(page.source)
     && /registerOscHandler\(52,/.test(page.source));
});

await section("\n-- the tabs say what waits and what is live --", async () => {
  const nodes = runningNodes();
  const made = makeDom();
  nodes.byId["inbox-count"] = made.document.createElement("span");
  nodes.byId["inbox-running-count"] = made.document.createElement("span");
  const needs = nodes.byId["inbox-count"];
  const running = nodes.byId["inbox-running-count"];
  const page = loadInbox(nodes.byId, {fetch: runningFeed().fetch, tablist: {querySelectorAll: () => []}});
  page.inboxTabsNeeds([{request_id: "a", blocking: false}, {request_id: "b", blocking: false}]);
  ok("optional requests are counted in amber",
     needs.textContent === "2" && needs.hidden === false && needs.className === "inbox-count",
     [needs.textContent, needs.className]);
  page.inboxTabsNeeds([{request_id: "a", blocking: false}, {request_id: "b", blocking: true}]);
  ok("one blocking request turns the count red",
     needs.textContent === "2" && needs.className === "inbox-count inbox-count-blocking",
     needs.className);
  page.inboxTabsNeeds([]);
  ok("nothing waiting shows no count", needs.hidden === true);
  const body = {pinned: [{run_id: "p1", phase: "running"}],
    jobs: [{runs: [{run_id: "p1", phase: "running"}, {run_id: "r2", phase: "waiting"},
                   {run_id: "r3", phase: "silent"}, {run_id: "r4", phase: "completed"}]}]};
  ok("a live run is counted once; lost contact and finished runs are not",
     page.inboxTabsLive(body) === 2, page.inboxTabsLive(body));
  page.inboxTabsRunning(body);
  ok("Running shows the live count", running.textContent === "2" && running.hidden === false);
  page.inboxTabsRunning({jobs: []});
  ok("no live run shows no count", running.hidden === true);
  ok("no panel is built beside Chat any more",
     !/chat-side/.test(page.source) && !/renderDigest/.test(page.source));
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
