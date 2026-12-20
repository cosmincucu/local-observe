/* Console inbox — the "Needs you" and "Running" views.
 *
 * This file is loaded only when LO_CONSOLE_INBOX_ENABLED is on (app.py swaps two markers
 * in index.html; with the switch off neither this file nor its stylesheet is served and
 * the page stays as it is without them).
 *
 * Throughout this file, home is the app this page is served from.
 *
 * WHAT THE OPERATOR GETS
 *   Needs you  one item per request that is still waiting: the job, who needs what,
 *              how long it has waited, what is blocked (or that nothing is), the
 *              recommended answer and its reason, and the answers that are allowed.
 *              Answering is one action, and the item then shows three separate
 *              delivery states as they happen: saved by the assistant, received by the
 *              original session, work resumed.
 *   Running    the runs that are still going, at the top and in full, each with its own
 *              state word (starting, working, waiting for you, no contact since <time>,
 *              completed, failed, cancelled), its own latest evidenced step, the card or
 *              pull request when there is one, and "view only" for a run that accepts no
 *              answers. Finished work is a separate history below, paged behind a "Load
 *              older" control. The operator may pin two runs, which stay at the top whether
 *              they are live or finished. Watch opens the live view beside Chat.
 *              While this view is on screen and the document is visible it re-reads every
 *              10 seconds, keeps the reader's place and any run they had opened, and says
 *              "not live" with the time of its last read when home cannot be reached.
 *
 * THE RULES THIS FILE KEEPS
 *   - Every value that came from the record is written with textContent, never as
 *     HTML. A request's text is a worker's sentence, not markup.
 *   - A read that does not reach home says so in one sentence, INBOX_UNREACHABLE
 *     (which asks the reader to reconnect and retry), with a Retry button, and never
 *     shows an empty list as if it were the answer: only a valid 200 may say nothing
 *     is waiting.
 *   - The inbox never stores anything: no local or session storage, and nothing from
 *     a request is ever put into the service worker's cache. Opening the app fetches
 *     the outstanding decisions every time, which is why this works with push off.
 *   - One press is one answer: the controls are disabled while a press is in flight,
 *     and the idempotency key is kept so a retry after a lost connection sends the
 *     SAME answer instead of a second one.
 *   - The tabs are this file's, and `chat.js` adds a Chat tab to them: it
 *     registers its view here, and this file keeps one sign-in for every tab and
 *     returns to the tab the operator was reading once the form is accepted. A Chat notice
 *     about a question calls `focusRequest` here, so pressing its link is the same view
 *     change as opening `/?inbox=<id>` and never a reload.
 */

/* What this installation calls things. The server writes one <meta name="lo-console"> tag into
   the page: {"assistant": display name, "link_domains": [...], "devices": [...]}. Each script
   of the console declares these two functions identically, because each can be loaded without
   the others; a classic script may declare a function another script already declared. */
function consoleSetting(key, fallback) {
  try {
    const tag = document.querySelector('meta[name="lo-console"]');
    const value = tag ? JSON.parse(tag.getAttribute("content") || "{}")[key] : undefined;
    return value === undefined || value === null ? fallback : value;
  } catch (_) {
    return fallback;
  }
}
function assistantName() {
  const name = consoleSetting("assistant", "");
  return typeof name === "string" && name ? name : "Assistant";
}

const INBOX_VIEWS = ["terminals", "needs", "running", "usage", "push"];
const INBOX_USAGE_PATH = "/api/service-jobs/inbox/usage";
const INBOX_SETTINGS_NAME_PATH = "/api/service-jobs/assistant-name";
const INBOX_SETTINGS_DEVICES_PATH = "/api/service-jobs/devices";
const INBOX_SETTINGS_SIGN_OUT_PATH = "/api/service-jobs/devices/sign-out";
// Terminals: declared here, before anything runs, because the page may open on that tab.
const INBOX_TERMINALS_PATH = "/api/service-jobs/terminals";
const INBOX_TERM_OPEN_KEY = "console-terminal-open";
const INBOX_TERM_SIDE_KEY = "console-terminal-side";
const INBOX_TERM_KEYS = [
  ["Esc", ["Escape"]], ["Tab", ["Tab"]], ["Ctrl+C", ["C-c"]], ["Ctrl+D", ["C-d"]],
  ["↑", ["Up"]], ["↓", ["Down"]], ["←", ["Left"]], ["→", ["Right"]],
  ["Enter", ["Enter"]], ["Ctrl+R", ["C-r"]], ["Ctrl+L", ["C-l"]], ["Shift+Tab", ["BTab"]],
];
const inboxTermState = {reading: false, destinations: [], open: null, side: null, wired: false,
  arranging: false, localOrder: null};
const INBOX_TERM_ORDER_PATH = "/api/service-jobs/settings/terminal-order";
/* The one sentence the operator sees when a read never reached home, and the read budget
   that decides when a read has not answered: the Chat tab uses the same sentence and budget. */
const INBOX_UNREACHABLE = "Can't reach home. Check your connection and retry.";
const inboxLimits = {timeoutMs: 10000};
const INBOX_FETCH = (path, init) => fetch(path, Object.assign({cache: "no-store",
  credentials: "same-origin"}, init || {}));

/* ── one read, and how its failure is told apart ───────────────────────────── */

/** One read: `ok`, `unauthorised`, `unreachable` or `refused` (a real 4xx answer). */
async function inboxRead(path, init) {
  const result = await inboxReadOnce(path, init);
  inboxLinkNote(result);
  return result;
}

async function inboxReadOnce(path, init) {
  const options = Object.assign({cache: "no-store", credentials: "same-origin"}, init || {});
  let controller = null;
  if (typeof AbortController === "function") {
    controller = new AbortController();
    options.signal = controller.signal;
  }
  let timer = 0;
  if (controller) timer = setTimeout(() => controller.abort(), inboxLimits.timeoutMs);
  try {
    const response = await fetch(path, options);
    const body = await response.json().catch(() => null);
    if (response.status === 401) return {kind: "unauthorised", status: 401, body: body};
    if (!response.ok) {
      // A 5xx is the gateway answering instead of this app, and a body that is not
      // JSON is a page we cannot read: neither is an answer about the inbox.
      if (response.status >= 500 || body === null) {
        return {kind: "unreachable", status: response.status};
      }
      return {kind: "refused", status: response.status, body: body};
    }
    if (body === null) return {kind: "unreachable", status: response.status};
    return {kind: "ok", status: response.status, body: body};
  } catch (_) {
    return {kind: "unreachable", status: 0};    // refused socket, timeout, abort
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/* ── the line in the header: did home answer, and when ────────────────────────────
   Every view reads home through `inboxRead` or the chat's own reader, and both report here.
   The header then says, on every tab, when home last answered, or that it has stopped
   answering and since when: the operator does not have to reload to find out whether the page
   is still working. It is a statement about reads this page made, never a guess. */
const inboxLink = {lastOk: 0, lastFail: 0};

function inboxLinkRender() {
  if (typeof document === "undefined") return;
  const line = document.getElementById("app-link");
  if (!line) return;
  const ok = inboxLink.lastOk;
  const failed = inboxLink.lastFail;
  let text = "Not read from home yet";
  let tone = "app-link-unknown";
  if (failed > ok) {
    text = "Home did not answer at " + inboxClockSeconds(failed)
      + (ok ? " (last answer " + inboxClockSeconds(ok) + ")" : "");
    tone = "app-link-down";
  } else if (ok) {
    text = "Home answered at " + inboxClockSeconds(ok);
    tone = "app-link-up";
  }
  line.textContent = text;
  line.className = "app-link " + tone;
}

/** One read's outcome: an answer of any kind from the app is home answering. */
function inboxLinkNote(result) {
  const now = Date.now() / 1000;
  if (result && result.kind === "unreachable") inboxLink.lastFail = now;
  else inboxLink.lastOk = now;
  inboxLinkRender();
}

function inboxClockSeconds(epochSeconds) {
  const when = new Date(Number(epochSeconds) * 1000);
  if (Number.isNaN(when.getTime())) return "an unknown time";
  const two = (n) => String(n).padStart(2, "0");
  return two(when.getHours()) + ":" + two(when.getMinutes()) + ":" + two(when.getSeconds());
}

/* ── the view the operator was on ───────────────────────────────────────────────
   Kept in this browser so a reload, the Refresh button, or opening the installed app again
   comes back to the same tab instead of always landing on Needs you. A link that names an
   exact request, message or session still wins over it. */
const INBOX_VIEW_KEY = "lo-console.view";

function inboxStoredView() {
  try {
    if (typeof window === "undefined" || !window.localStorage) return "";
    return String(window.localStorage.getItem(INBOX_VIEW_KEY) || "");
  } catch (_) { return ""; }
}

function inboxRememberView(name) {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    window.localStorage.setItem(INBOX_VIEW_KEY, String(name || ""));
  } catch (_) { /* a browser that refuses storage simply opens on Needs you */ }
}

function inboxStoredFlag(key) {
  try {
    if (typeof window === "undefined" || !window.localStorage) return false;
    return window.localStorage.getItem(key) === "1";
  } catch (_) { return false; }
}

function inboxStoreFlag(key, on) {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    window.localStorage.setItem(key, on ? "1" : "0");
  } catch (_) { /* not remembered, still works */ }
}

function inboxRefusedSentence(result) {
  const body = (result && result.body) || {};
  const said = body.detail || body.error;
  if (said) return String(said);
  if (result && result.status) return "The container answered " + result.status + ".";
  return "The container did not answer readably.";
}

/**
 * The unreachable state: the sentence, a Retry button, and the content already on
 * screen kept but marked as not current. Nothing here is an empty state. `extra` is
 * one more sentence under it, which the Running view uses to say when its last read
 * arrived: a list that is not current has to say how old it is.
 */
function inboxShowUnreachable(state, list, retry, extra) {
  if (!state) return;
  const block = inboxElement("span", "inbox-unreachable");
  block.appendChild(inboxElement("span", "inbox-unreachable-said", INBOX_UNREACHABLE));
  if (extra) {
    block.appendChild(inboxElement("span", "inbox-unreachable-note", extra));
  }
  if (list && list.childNodes.length) {
    block.appendChild(inboxElement("span", "inbox-unreachable-note",
      "What is below was read before this check. It is not current."));
    list.setAttribute("data-not-current", "1");
  }
  const button = inboxElement("button", "inbox-secondary", "Retry");
  button.type = "button";
  button.addEventListener("click", () => {
    if (typeof retry === "function") retry();
  });
  block.appendChild(button);
  state.textContent = "";
  state.appendChild(block);
}

/** A valid 200 makes what is on screen current again. */
function inboxMarkCurrent(list) {
  if (list) list.removeAttribute("data-not-current");
}

/* ── the deep link: /?inbox=<request_id> opens Needs you at that request ───── */

function inboxDeepLinkId() {
  try {
    const page = new URL(window.location.href).searchParams;
    const id = page.get("inbox");
    return /^req_[0-9a-f]{16}$/.test(id || "") ? id : "";
  } catch (_) {
    return "";
  }
}

/**
 * Scroll to the request a notification or a link named. Kept in memory, so it still
 * applies after a sign-in or after a read that could not reach home, and a request
 * that is not waiting any more is said out loud rather than silently ignored.
 */
function inboxFocusDeepLink() {
  if (!inboxDeepLink) return;
  const list = inboxNodes.needsList();
  if (!list) return;
  for (const node of inboxNeedsRows(list)) {
    if (node.getAttribute("data-request-id") !== inboxDeepLink) continue;
    node.setAttribute("data-inbox-target", "1");
    // Once per link: a later read of the list must not take the reader back to it.
    if (inboxDeepLinkShown === inboxDeepLink) return;
    inboxDeepLinkShown = inboxDeepLink;
    if (typeof node.scrollIntoView === "function") node.scrollIntoView({block: "center"});
    return;
  }
  inboxDeepLinkShown = inboxDeepLink;
  const missing = inboxElement("p", "inbox-meta inbox-warn",
    "The request " + inboxDeepLink + " is not waiting for you: it has been answered,"
    + " withdrawn, replaced, or it never reached this console.");
  missing.setAttribute("data-inbox-missing", inboxDeepLink);
  list.appendChild(missing);
}

/**
 * Open one request in Needs you, the way `/\?inbox=<id>` does on load. Used by the Chat
 * tab's notice link, so pressing it is one view change and no page load; the id is
 * checked here too, because the caller's value came from a stored message.
 */
function inboxFocusRequest(requestId) {
  const id = String(requestId || "");
  if (!/^req_[0-9a-f]{16}$/.test(id)) return;
  inboxDeepLink = id;
  inboxDeepLinkShown = "";          // a press on the link is a new request to go there
  inboxSetView("needs");
}

/* ── what the tabs say ───────────────────────────────────────────────────────────
   The two tabs carry the news on every tab and every screen. Needs you shows how many
   requests wait, red when one of them blocks a job and amber when all are optional; Running
   shows how many runs are live, in blue. The state colours are the ones the lists use. Read
   when the operator signs in, every 30 seconds while the page is on screen, and by the two
   lists whenever they read. A failed read leaves the counts as they were and never signs the
   operator out. */
const INBOX_TABS_REFRESH_MS = 30000;
const inboxTabsState = {timer: 0, reading: false};

function inboxTabsNeeds(requests) {
  const badge = inboxNodes.count();
  if (!badge) return;
  const list = Array.isArray(requests) ? requests : [];
  const blocking = list.filter((item) => item && item.blocking === true).length;
  badge.textContent = String(list.length);
  badge.hidden = list.length === 0;
  badge.className = "inbox-count" + (blocking ? " inbox-count-blocking" : "");
  badge.setAttribute("aria-label", list.length === 0 ? "" : ", " + list.length + " waiting"
    + (blocking ? ", " + blocking + " blocking" : ""));
}

/** How many runs are live in a `running` answer: not finished, and not lost contact. */
function inboxTabsLive(body) {
  const seen = new Set();
  let live = 0;
  const take = (run) => {
    const id = String((run && run.run_id) || "");
    if (!id || seen.has(id)) return;
    seen.add(id);
    const phase = String(run.phase || run.state || "");
    if (phase === "completed" || phase === "failed" || phase === "cancelled"
        || phase === "silent") return;
    live += 1;
  };
  const answer = body || {};
  for (const run of (Array.isArray(answer.pinned) ? answer.pinned : [])) take(run);
  for (const entry of (Array.isArray(answer.jobs) ? answer.jobs : [])) {
    for (const run of (Array.isArray(entry.runs) ? entry.runs : [])) take(run);
  }
  return live;
}

function inboxTabsRunning(body) {
  const badge = document.getElementById("inbox-running-count");
  if (!badge) return;
  const live = inboxTabsLive(body);
  badge.textContent = String(live);
  badge.hidden = live === 0;
  badge.setAttribute("aria-label", live === 0 ? "" : ", " + live + " live");
}

async function inboxTabsRead() {
  if (!inboxSignedIn || inboxTabsState.reading) return;
  if (typeof document.visibilityState === "string"
      && document.visibilityState !== "visible") return;
  inboxTabsState.reading = true;
  try {
    // The list that is on screen reads for itself and sets its own tab's count, so only
    // the other one is asked for here: home is never asked the same thing twice at once.
    const skip = {ok: false, kind: "skipped"};
    const answers = await Promise.all([
      inboxViewName === "needs" ? skip : inboxRead("/api/service-jobs/inbox/needs"),
      inboxViewName === "running" ? skip : inboxRead("/api/service-jobs/inbox/running"),
    ]);
    if (answers[0].kind === "ok") inboxTabsNeeds((answers[0].body || {}).requests);
    if (answers[1].kind === "ok") inboxTabsRunning(answers[1].body);
  } catch (_) { /* the next tick reads again */ } finally {
    inboxTabsState.reading = false;
  }
}

function inboxTabsSchedule() {
  if (inboxTabsState.timer) clearInterval(inboxTabsState.timer);
  inboxTabsState.timer = setInterval(inboxTabsRead, INBOX_TABS_REFRESH_MS);
  if (inboxTabsState.timer && typeof inboxTabsState.timer.unref === "function") {
    inboxTabsState.timer.unref();
  }
}

/* ── text, never markup ─────────────────────────────────────────────────────── */

function inboxElement(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function inboxClock(epochSeconds) {
  if (!Number.isFinite(epochSeconds)) return "time unknown";
  return new Date(epochSeconds * 1000).toLocaleString([], {
    weekday: "short", hour: "2-digit", minute: "2-digit"});
}

/** "2 hours 5 minutes" — a duration the operator can act on, not a timestamp. */
function inboxSpan(seconds) {
  if (!Number.isFinite(seconds)) return "an unrecorded time";
  const total = Math.max(0, Math.round(seconds));
  if (total < 60) return "less than a minute";
  const minutes = Math.round(total / 60);
  if (minutes < 60) return minutes + (minutes === 1 ? " minute" : " minutes");
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  if (hours < 48) {
    return hours + (hours === 1 ? " hour" : " hours")
      + (rest ? " " + rest + (rest === 1 ? " minute" : " minutes") : "");
  }
  const days = Math.floor(hours / 24);
  return days + (days === 1 ? " day" : " days");
}

/** "for 2 hours 5 minutes" — the same span, as the Needs you list reads it. */
function inboxWaited(seconds) {
  return "for " + inboxSpan(seconds);
}

/** Who is asking, in the words the record holds (agent kind, host, run id). */
function inboxAsking(item) {
  const run = (item && item.run) || {};
  const kind = run.agent_kind ? run.agent_kind + " worker" : "a worker";
  const where = run.host ? " on " + run.host : "";
  const which = run.run_id ? " (" + run.run_id + ")" : "";
  return kind + where + which + " needs an answer";
}

/** The three delivery steps, kept separate so that each one is visible on its own. */
const INBOX_STEPS = [
  {state: "saved", label: "Saved by the console"},
  {state: "received", label: "Received by the original session"},
  {state: "resumed", label: "Work resumed"},
];

const INBOX_REACHED = {saved: 0, unconfirmed: 0, dispatch_failed: 0, received: 1, resumed: 2};

/** The step list and one honest sentence for a delivery state. */
function inboxDelivery(delivery) {
  if (!delivery || !delivery.state) {
    return {steps: [], sentence: "No delivery record was written for this answer."};
  }
  const state = delivery.state;
  const reached = Object.prototype.hasOwnProperty.call(INBOX_REACHED, state)
    ? INBOX_REACHED[state] : -1;
  const steps = INBOX_STEPS.map((step, index) => ({
    label: step.label,
    done: reached >= index,
    failed: state === "dispatch_failed" && index > 0,
  }));
  const sentences = {
    saved: "Your answer is saved by the console. The original session has not confirmed it yet.",
    received: "The original session received your answer.",
    resumed: "The original session received your answer and the work carried on.",
    dispatch_failed: "The console saved your answer, but handing it to the original session failed."
      + " Read that run before asking again: it did not get this answer.",
    unconfirmed: "Your answer is saved by the console, but the original session has not confirmed it"
      + " after " + inboxWaited(delivery.waiting_s) + ". Treat the delivery as unconfirmed.",
  };
  return {steps: steps, sentence: sentences[state]
    || "Delivery state: " + String(state) + "."};
}

/** Why a control is off, in words — the page never disables a button silently. */
function inboxDisabledReason(item) {
  if (!item) return "This item could not be read.";
  if (item.kind === "approval") {
    return "This is a service approval. It is approved or denied on its review screen,"
      + " never in this inbox.";
  }
  if (item.state === "answered") return "This was answered; the answer already stands.";
  if (item.state === "withdrawn") return "The worker withdrew this request; nothing was answered.";
  if (item.state === "superseded") return "The worker replaced this with a revised request.";
  if (item.state !== "open") return "This request is " + String(item.state) + ", so nothing can be answered.";
  if (!item.answerable) return "This request takes no answer here.";
  return "";
}

/** The authoritative result of a service approval, read from its own review screen. */
async function inboxApprovalState(providerId) {
  try {
    const response = await INBOX_FETCH("/api/service-jobs/review/" + encodeURIComponent(providerId));
    const result = await response.json().catch(() => null);
    if (!response.ok || !result) {
      return "The review screen could not be read, so its state here is unknown.";
    }
    const status = typeof result.status === "string" ? result.status : "unknown";
    const approver = result.approver ? " by " + result.approver : "";
    if (result.decidable === true) return "The review screen says this is still pending and can be decided there.";
    const said = {
      approved: "The review screen says this was approved" + approver + ".",
      denied: "The review screen says this was denied" + approver + ".",
      executed: "The review screen says this was approved" + approver + " and carried out.",
      failed: "The review screen says this was approved" + approver + ", and the service failed it.",
      uncertain: "The review screen says this was approved" + approver
        + ", but the service call could not be confirmed.",
      expired: "The review screen says this expired; nothing was sent.",
      pending: "The review screen says this is pending but cannot be decided there right now.",
    };
    return said[status] || "The review screen says its recorded state is " + status + ".";
  } catch (_) {
    return "The review screen could not be reached, so its state here is unknown.";
  }
}

/** One request, as the operator reads it. `handlers` is the page wiring (absent in tests). */
function inboxRequestNode(item, handlers) {
  const h = handlers || {};
  const node = inboxElement("div", "inbox-item");
  const blocking = item.blocking === true;
  node.appendChild(inboxElement("span", "inbox-kind " + (blocking ? "blocking" : "optional"),
    blocking ? "Blocking" : "Optional"));
  const title = item.job && item.job.title ? item.job.title : "A job";
  node.appendChild(inboxElement("h3", null, title));
  node.appendChild(inboxElement("p", "inbox-headline", inboxAsking(item)));
  node.appendChild(inboxElement("p", "inbox-meta",
    "Waiting " + inboxWaited(item.waited_s) + " · opened " + inboxClock(item.created)));
  if (blocking) {
    node.appendChild(inboxElement("p", "inbox-meta inbox-warn",
      "Blocked: " + (item.blocked || "the worker cannot carry on until you answer")));
    if (item.continues) {
      node.appendChild(inboxElement("p", "inbox-meta", "Continuing meanwhile: " + item.continues));
    }
  } else {
    node.appendChild(inboxElement("p", "inbox-meta",
      "Nothing is blocked: " + (item.continues || "the job carries on and you can answer later")));
  }
  if (item.recommendation) {
    node.appendChild(inboxElement("p", "inbox-headline",
      "Recommended: " + item.recommendation
      + (item.recommendation_reason ? ". " + item.recommendation_reason : "")));
  }
  node.appendChild(inboxElement("p", "inbox-exact", item.text));
  const answers = Array.isArray(item.allowed_responses) ? item.allowed_responses : [];
  node.appendChild(inboxElement("p", "inbox-meta", "Allowed answers: " + answers.join(", ")));

  const reason = inboxDisabledReason(item);
  if (reason) {
    node.appendChild(inboxElement("p", "inbox-meta", reason));
  }

  if (item.kind === "approval" && item.provider_request_id) {
    const link = inboxElement("a", "inbox-link", "Open the exact review screen");
    link.href = "/?service_job_plan=" + encodeURIComponent(item.provider_request_id);
    node.appendChild(link);
    const state = inboxElement("p", "inbox-meta", "Reading the review screen…");
    node.appendChild(state);
    if (typeof h.readApproval === "function") {
      Promise.resolve(h.readApproval(item.provider_request_id)).then((sentence) => {
        state.textContent = sentence;
      });
    } else {
      state.textContent = "The review screen holds the authoritative state.";
    }
  }

  if (item.answerable && answers.length) {
    const status = inboxElement("p", "inbox-meta", "");
    status.setAttribute("role", "status");
    const controls = inboxElement("div", "inbox-answer");
    let busy = false;
    for (const answer of answers) {
      const button = inboxElement("button",
        answer === item.recommendation ? "approve" : "neutral", answer);
      button.type = "button";
      button.addEventListener("click", async () => {
        if (busy || typeof h.answer !== "function") return;
        busy = true;
        for (const other of controls.querySelectorAll("button")) other.disabled = true;
        status.textContent = "Sending " + answer + "…";
        const result = await h.answer(item, answer, status);
        busy = false;
        if (!result || result.failed) {
          for (const other of controls.querySelectorAll("button")) other.disabled = false;
        }
      });
      controls.appendChild(button);
    }
    node.appendChild(controls);
    node.appendChild(status);
  } else {
    const status = inboxElement("p", "inbox-meta", "");
    status.setAttribute("role", "status");
    node.appendChild(status);
  }

  if (item.answer) {
    const delivery = inboxDelivery(item.delivery || (item.answer && item.answer.delivery));
    node.appendChild(inboxElement("p", "inbox-headline",
      "Answered: " + item.answer.response
      + (item.answer.answered_by ? " (" + item.answer.answered_by + ")" : "")
      + " at " + inboxClock(item.answer.answered_at)));
    node.appendChild(inboxElement("p", "inbox-meta", delivery.sentence));
    const steps = inboxElement("ol", "inbox-steps");
    for (const step of delivery.steps) {
      const line = inboxElement("li", step.failed ? "inbox-fail" : (step.done ? "inbox-ok" : ""),
        (step.done ? "✓ " : "· ") + step.label + (step.failed ? " (failed)" : ""));
      steps.appendChild(line);
    }
    if (steps.childNodes.length) node.appendChild(steps);
  }
  return node;
}

/* ── the Running view: live work first, history below ────────────────────────── */

/** How often the Running view re-reads while it is on screen. */
const INBOX_RUNNING_REFRESH_MS = 10000;
/** What a list that has not reached home says: the same pattern the Chat tab uses. */
const INBOX_RUNNING_NOT_LIVE = "Not live. This page has no recent read from home.";

/** The one word a run card carries, so no two states read alike. */
const INBOX_PHASE_WORDS = {
  starting: {label: "Starting", className: "inbox-state-starting"},
  working: {label: "Working", className: "inbox-state-working"},
  waiting: {label: "Waiting for you", className: "inbox-state-waiting"},
  silent: {label: "No contact since", className: "inbox-state-silent"},
  completed: {label: "Completed", className: "inbox-state-completed"},
  failed: {label: "Failed", className: "inbox-state-failed"},
  cancelled: {label: "Cancelled", className: "inbox-state-cancelled"},
};

/** How each kind of live step is written, and how each kind of milestone reads. */
const INBOX_STEP_KINDS = {say: "Said", command: "Ran", edit: "Edited", read: "Read",
                          tool: "Used a tool", result: "Result", note: "Note"};
const INBOX_MILESTONE_WORDS = {progress: "Progress", waiting: "Waiting",
                               completed: "Completed", failed: "Failed",
                               cancelled: "Cancelled"};

/** The word and the note for one run: silent means no contact since a time, never
    "still working", and a run that says it is waiting but has no question open says so. */
function inboxRunStateWord(run) {
  const phase = String((run && run.phase) || (run && run.state) || "");
  const known = INBOX_PHASE_WORDS[phase];
  if (phase === "silent") {
    return {phase: phase, className: known.className,
            label: "No contact since " + inboxClock(run.last_contact),
            note: "It has not contacted home " + inboxWaited(run.silent_for_s)
              + " and published no ending, so its outcome is unknown."};
  }
  if (!known) {
    return {phase: phase || "unknown", className: "inbox-state-unknown",
            label: phase ? "State: " + phase : "The state is not recorded", note: ""};
  }
  const note = phase === "waiting" && !run.question
    ? "No question is open under Needs you for this run." : "";
  return {phase: phase, className: known.className, label: known.label, note: note};
}

/** The run's own newest evidenced step: a live line when it has one, else its milestone. */
function inboxRunStep(run) {
  const step = run && run.newest_step;
  if (step) {
    return {at: step.at, label: (INBOX_STEP_KINDS[step.kind] || "Step") + ": " + step.text};
  }
  const milestone = run && run.milestone;
  if (milestone) {
    return {at: milestone.at,
            label: (INBOX_MILESTONE_WORDS[milestone.event] || "Progress") + ": "
              + (milestone.text || "no text was reported")};
  }
  return null;
}

/** Elapsed while it runs, the ending time once it has one. */
function inboxRunTiming(run) {
  const phase = String((run && run.phase) || "");
  if (phase === "completed" || phase === "failed" || phase === "cancelled") {
    return "Finished " + inboxClock(run.state_at);
  }
  const stats = (run && run.stats) || {};
  if (Number.isFinite(Number(stats.elapsed_s))) {
    return "Elapsed " + inboxSpan(Number(stats.elapsed_s));
  }
  return "Started " + inboxClock(run && run.created);
}

/** A money figure at two decimals, as the limits are written elsewhere in the app. */
function inboxMoney(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "";
  if (number !== 0 && Math.abs(number) < 0.01) return "less than 0.01";
  return number.toFixed(2);
}

/** "Limit 5.00 US dollars and 60 minutes · cost 0.47 · gpt-6-astra, effort high". */
function inboxRunLimits(run) {
  const stats = (run && run.stats) || {};
  const parts = [];
  const limit = [];
  if (Number.isFinite(Number(stats.budget_usd))) {
    limit.push(inboxMoney(stats.budget_usd) + " US dollars");
  }
  if (Number.isFinite(Number(stats.minutes))) {
    limit.push(Math.round(Number(stats.minutes)) + " minutes");
  }
  if (limit.length) parts.push("Limit " + limit.join(" and "));
  if (Number.isFinite(Number(stats.cost_usd))) {
    parts.push("cost " + inboxMoney(stats.cost_usd));
  }
  const model = [];
  if (stats.model) model.push(String(stats.model));
  if (stats.effort) model.push("effort " + String(stats.effort));
  if (model.length) parts.push(model.join(", "));
  return parts.join(" · ");
}

/** One milestone of a run, as the expanded card lists it. */
function inboxMilestoneNode(line) {
  const node = inboxElement("p", "inbox-step");
  node.appendChild(inboxElement("span", "inbox-step-when", inboxClock(line && line.at)));
  node.appendChild(inboxElement("span", "inbox-step-text",
    (INBOX_MILESTONE_WORDS[line && line.event] || "Progress") + ": "
      + ((line && line.text) || "no text was reported")));
  return node;
}

/**
 * One run, as the operator reads it. `options` carries the runs publishing live steps (so
 * only those get Watch), the actions a test substitutes, and whether the reader had this
 * run open before the last refresh.
 */
function inboxRunCard(run, job, options) {
  const o = options || {};
  const act = o.actions || {};
  const heldJob = job || run.job || {};
  const runId = String((run && run.run_id) || "");
  const state = inboxRunStateWord(run);
  const card = inboxElement("div", "inbox-run-card" + (run.pinned ? " inbox-run-pinned" : ""));
  card.setAttribute("data-run-id", runId);
  card.setAttribute("data-phase", state.phase);

  const name = run.title || ((run.agent_kind || "A worker")
    + (run.host ? " on " + run.host : ""));
  card.appendChild(inboxElement("p", "inbox-headline", name));
  const meta = [(run.agent_kind || "unknown") + " run", heldJob.title || "a job"];
  if (run.host) meta.push("on " + run.host);
  if (run.view_only) meta.push("view only");
  card.appendChild(inboxElement("p", "inbox-meta", meta.join(" · ")));

  // The state word and the elapsed or finished time, on one line.
  const status = inboxElement("p", "inbox-meta");
  status.appendChild(inboxElement("span", "inbox-state " + state.className, state.label));
  status.appendChild(inboxElement("span", "inbox-state-when", " · " + inboxRunTiming(run)));
  card.appendChild(status);
  if (state.note) {
    card.appendChild(inboxElement("p", "inbox-meta inbox-warn", state.note));
  }

  const step = inboxRunStep(run);
  card.appendChild(inboxElement("p", step ? "inbox-headline" : "inbox-meta",
    step ? step.label + (Number.isFinite(step.at) ? " (" + inboxClock(step.at) + ")" : "")
      : "No step has been reported yet."));

  const limits = inboxRunLimits(run);
  if (limits) card.appendChild(inboxElement("p", "inbox-meta", limits));

  if (state.phase === "waiting" && run.question) {
    const link = inboxElement("a", "inbox-link", "Open the question under Needs you");
    link.href = "/?inbox=" + encodeURIComponent(run.question.request_id);
    card.appendChild(link);
  }

  const links = inboxElement("p", "inbox-meta");
  const addLink = (href, text) => {
    const a = inboxElement("a", "inbox-link", text);
    a.href = href;
    links.appendChild(a);
  };
  if (heldJob.card) addLink(heldJob.card, "Card");
  if (heldJob.card && heldJob.pr) links.appendChild(document.createTextNode(" · "));
  if (heldJob.pr) addLink(heldJob.pr, "Pull request");
  if (links.childNodes.length) card.appendChild(links);

  const actions = inboxElement("div", "inbox-run-actions");
  const button = (className, label, onClick) => {
    const node = inboxElement("button", "inbox-secondary " + className, label);
    node.type = "button";
    node.setAttribute("data-run-id", runId);
    node.addEventListener("click", onClick);
    actions.appendChild(node);
    return node;
  };

  // Watch opens Chat with the live view on this run: the steps are worth more than the
  // state word, and the same control is what opens a run that has just ended. A run with
  // no live steps has nothing to watch, so it gets no control rather than an empty one.
  if (o.live && typeof o.live.has === "function" && o.live.has(runId)) {
    button("inbox-watch", "Watch", () => {
      if (typeof act.watch === "function") { act.watch(runId); return; }
      const api = typeof window !== "undefined" ? window.consoleChat : null;
      if (api && typeof api.watchRun === "function") api.watchRun(runId);
    });
  }

  button("inbox-pin", run.pinned ? "Unpin" : "Pin", () => {
    if (typeof act.pin === "function") { act.pin(runId, !run.pinned); return; }
    inboxSetPin(runId, !run.pinned);
  });

  const steps = inboxElement("div", "inbox-run-steps");
  const total = Number(run.milestones_total || 0);
  const open = Boolean(o.open);
  steps.hidden = !open;
  if (total > 0) {
    button("inbox-expand", open ? "Hide the steps" : "Show the steps", () => {
      if (typeof act.steps === "function") { act.steps(runId, !steps.hidden); return; }
      inboxOpenRunSteps(runId, card, steps);
    });
    if (total > 20) {
      card.appendChild(inboxElement("p", "inbox-meta",
        "This run holds the last " + total + " steps (the record keeps " + total
          + " of a longer series)."));
    }
  }
  card.appendChild(actions);
  if (open && total > 0) {
    const known = o.steps;
    if (Array.isArray(known)) {
      for (const line of known) steps.appendChild(inboxMilestoneNode(line));
    } else {
      steps.appendChild(inboxElement("p", "inbox-meta", "Reading this run's steps…"));
    }
    card.appendChild(steps);
  } else if (total > 0) {
    card.appendChild(steps);
  }
  return card;
}

/* ── the page wiring ─────────────────────────────────────────────────────────── */

const inboxNodes = {
  count: () => document.getElementById("inbox-count"),
  needsState: () => document.getElementById("inbox-needs-state"),
  needsList: () => document.getElementById("inbox-needs-list"),
  runningState: () => document.getElementById("inbox-running-state"),
  runningList: () => document.getElementById("inbox-running-list"),
  signIn: () => document.getElementById("inbox-signin"),
  signOut: () => document.getElementById("inbox-signout"),
  loginForm: () => document.getElementById("inbox-login"),
  loginError: () => document.getElementById("inbox-signin-error"),
};

let inboxSignedIn = false;
let inboxViewName = "needs";
let inboxPendingView = "";
let inboxBootChat = false;
let inboxDeepLink = "";
let inboxDeepLinkShown = "";        // the link the page has already scrolled to, once
const inboxAnswerKeys = new Map();
/* A view another file owns (the Chat tab) registers how to open and leave itself, so this
   file keeps the tabs, the sign-in and the hidden shell while that file keeps its
   content. Nothing is registered unless its own switch served it. */
const inboxViewHooks = new Map();

function inboxRegisterView(name, hook) {
  if (name) inboxViewHooks.set(String(name), hook || {});
}

/** The views the page actually has: the injected tabs, plus any a script added. */
function inboxViewNames() {
  const names = [];
  const add = (name) => {
    if (name && !names.includes(name)) names.push(name);
  };
  for (const button of document.querySelectorAll("[data-inbox-view]")) {
    add(button.getAttribute("data-inbox-view"));
  }
  for (const view of document.querySelectorAll(".inbox-view")) {
    add(String(view.id || "").replace(/^inbox-view-/, ""));
  }
  return names.length ? names : INBOX_VIEWS.slice();
}

function inboxSetView(name, options) {
  const names = inboxViewNames();
  const previous = inboxViewName;
  inboxViewName = names.includes(name) ? name : "needs";
  // Only a view the operator chose is remembered: the page sending them to the sign-in
  // form, or opening at boot, must not overwrite the tab they were on.
  if (!(options && options.remember === false)) inboxRememberView(inboxViewName);
  // The injected shell ships hidden (inbox.py), so a copy of the page a service worker
  // still holds while the switch is off shows no dead tabs: without this script the block
  // stays hidden. Revealing it here is the only thing that does.
  const shell = document.getElementById("inbox-shell");
  if (shell) shell.hidden = false;
  for (const button of document.querySelectorAll("[data-inbox-view]")) {
    const active = button.getAttribute("data-inbox-view") === inboxViewName;
    button.setAttribute("aria-selected", active ? "true" : "false");
  }
  for (const view of names) {
    const panel = document.getElementById("inbox-view-" + view);
    if (panel) panel.hidden = view !== inboxViewName;
  }
  // The shell's own cards (Notifications, Approval requests, About) are the Push view.
  for (const card of document.querySelectorAll("main > .card")) {
    card.hidden = inboxViewName !== "push";
  }
  if (previous !== inboxViewName) {
    const leaving = inboxViewHooks.get(previous);
    if (leaving && typeof leaving.hide === "function") leaving.hide();
    // Only the view on screen is followed: leaving Running stops its timer.
    if (previous === "running") inboxRunningStop();
  }
  const hook = inboxViewHooks.get(inboxViewName);
  if (hook) {
    if (typeof hook.show === "function") hook.show();
    return;
  }
  if (inboxViewName === "needs") inboxLoadNeeds();
  if (inboxViewName === "running") inboxLoadRunning();
  if (inboxViewName === "usage") inboxLoadUsage();
  if (inboxViewName === "terminals") inboxLoadTerminals();
  // One Settings view: the shell's own cards, what the settings file holds, the assistant's
  // name and the signed-in devices.
  if (inboxViewName === "push") {
    inboxSettingsLoad();
    inboxSettingsPrefill();
    inboxLoadSettings();
  }
  inboxTermMark(inboxViewName === "terminals" && Boolean(inboxTermState.open));
}

/** The sign-in form is in the Needs view, so a chat read that answers 401 comes here. */
function inboxRequireSignIn(sentence, returnTo) {
  inboxPendingView = returnTo || "";
  inboxShowSignIn(sentence);
  inboxSetView("needs", {remember: false});
}

function inboxShowSignIn(sentence) {
  inboxSignedIn = false;
  const form = inboxNodes.signIn();
  if (form) form.hidden = false;
  const out = inboxNodes.signOut();
  if (out) out.hidden = true;
  if (sentence) {
    const line = inboxNodes.loginError();
    if (line) line.textContent = sentence;
  }
}

function inboxShowSignedIn() {
  const first = !inboxSignedIn;
  inboxSignedIn = true;
  // The header strip is read once the page knows the operator is signed in, on any tab.
  if (first && typeof inboxLoadUsage === "function") inboxLoadUsage({quiet: true});
  // ...and what the Needs you and Running tabs say.
  if (first && typeof inboxTabsRead === "function") inboxTabsRead();
  // ...and so are the operator's appearance and Chat switches: the read at start-up
  // answers 401 on a device that had not signed in yet.
  if (first && typeof inboxPrefsRead === "function" && !inboxSettings.prefs) inboxPrefsRead();
  const form = inboxNodes.signIn();
  if (form) form.hidden = true;
  const out = inboxNodes.signOut();
  if (out) out.hidden = false;
}


/* ── usage: the subscription windows at a glance, and the providers compared ────────────
   The subscription windows are a strip in the header on every tab and a set of cards in the
   Usage tab, with normalised usage per provider — the local models and each subscription — at
   API-equivalent cost below them. The numbers are a snapshot home writes every five minutes;
   the page says how old it is and never shows a number it did not read. */
const INBOX_USAGE_POLL_MS = 120000;
/* The providers the console knows how to name and colour. A provider the snapshot names is not
   limited to these: one it does not know is shown under its own key, so an installation's new
   subscription appears as soon as the file names it. */
const INBOX_USAGE_VENDORS = {claude: "Claude", codex: "Codex", antigravity: "Antigravity"};
//: The two letters the header has room for on a phone, where the name does not fit.
const INBOX_USAGE_VENDOR_SHORT = {claude: "Cl", codex: "Cx", antigravity: "Ag"};
const inboxUsageState = {timer: 0, last: null, reading: false};

/** One provider's name: the snapshot's own label when it carries one, then the name this page
    knows for the key, then the key itself. */
function inboxUsageVendorLabel(usage, vendor) {
  const named = usage && usage.vendors ? usage.vendors[vendor] : null;
  const label = typeof named === "string" ? named : (named && named.label);
  if (typeof label === "string" && label.trim()) return label.trim();
  return INBOX_USAGE_VENDORS[vendor] || String(vendor);
}

/** The header's short form of the same name. */
function inboxUsageVendorShort(usage, vendor) {
  return INBOX_USAGE_VENDOR_SHORT[vendor] || inboxUsageVendorLabel(usage, vendor).slice(0, 2);
}

function inboxUsageTone(percent) {
  const used = Number(percent);
  if (percent === null || percent === undefined || !Number.isFinite(used)) return "unknown";
  if (used >= 90) return "high";
  if (used >= 70) return "warm";
  return "ok";
}

function inboxUsageResets(at) {
  const stamp = Number(at);
  if (!Number.isFinite(stamp) || stamp <= 0) return "";
  const when = new Date(stamp * 1000);
  const two = (n) => (n < 10 ? "0" : "") + n;
  const clock = two(when.getHours()) + ":" + two(when.getMinutes());
  const soon = stamp * 1000 - Date.now() < 20 * 3600 * 1000;
  if (soon) return "resets " + clock;
  return "resets " + ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][when.getDay()] + " " + clock;
}

/* A window is current only if its OWN percentage was read recently. The snapshot keeps each
   percentage's source time and the app adds the snapshot file's own age, so a window cannot
   look current while the file it came from is old. The limit is the same 20 minutes home uses
   for the file (app.py USAGE_STALE_S): the snapshot is written and the poller publishes every
   five minutes, so four missed writes is the point where a number stops being a reading. */
const INBOX_USAGE_WINDOW_STALE_S = 20 * 60;

/** A number from the snapshot, or null: a missing, null or non-numeric value is not a zero. */
function inboxUsageFinite(value) {
  if (value === null || value === undefined) return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

/** One plan window's reading: its own age, and whether it may be shown as current at all. */
function inboxUsageWindow(answer, plan) {
  const used = inboxUsageFinite(plan && plan.used_percent);
  const read = inboxUsageFinite(plan && plan.age_s);
  const file = inboxUsageFinite(answer && answer.age_s);
  // A percentage whose source time was not published is undated, not fresh: there is nothing
  // to age it from, so the page says that instead of showing it as current.
  const dated = used !== null && read !== null;
  const age = dated ? Math.max(0, read + (file === null ? 0 : file)) : null;
  return {used_percent: used, age_s: age,
          stale: dated && age > INBOX_USAGE_WINDOW_STALE_S, unavailable: !dated};
}

/** What the operator is owed about one window: when it was read, or why it was not dated. */
function inboxUsageReading(window) {
  if (window.unavailable) {
    return window.used_percent === null
      ? "not read: no percentage was published for this window"
      : "not current: when this reading was taken was not published";
  }
  const when = "read " + inboxSpan(window.age_s) + " ago";
  return window.stale ? "not current: " + when : when;
}

/** The header's number, with a short word when the window is not current (its title says more). */
function inboxUsageNumber(window) {
  if (window.used_percent === null) return "not read";
  const used = Math.round(window.used_percent) + "%";
  if (window.unavailable) return used + " ?";   // read, but when it was read is unknown
  return window.stale ? used + " old" : used;
}

function inboxUsageBar(percent) {
  const known = percent !== null && percent !== undefined && Number.isFinite(Number(percent));
  const used = known ? Math.max(0, Math.min(100, Number(percent))) : 0;
  const bar = inboxElement("span", "inbox-usage-bar inbox-usage-" + inboxUsageTone(percent));
  bar.setAttribute("role", "img");
  bar.setAttribute("aria-label", known ? Math.round(used) + " percent used" : "usage not read");
  if (!known) return bar;      // an unread window shows an empty track, not a 0% reading
  const fill = inboxElement("span", "inbox-usage-fill");
  fill.style.width = used + "%";
  bar.appendChild(fill);
  return bar;
}

function inboxUsageMoney(value) {
  // A missing cost is not zero: the snapshot publishes null for a provider whose API price is
  // unknown, and the page says so instead of showing a bill nobody measured.
  const n = inboxUsageFinite(value);
  if (n === null) return "not measured";
  return "$" + (n >= 100 ? Math.round(n).toLocaleString("en-GB") : n.toFixed(2));
}

/** One table cell's number, or a dash when the snapshot did not publish it. */
function inboxUsageCell(value, format) {
  const n = inboxUsageFinite(value);
  return n === null ? "—" : format(n);
}

/** The strip in the header: one small bar per plan window, on every tab. */
function inboxUsageStrip(answer) {
  const strip = document.getElementById("app-usage");
  if (!strip) return;
  while (strip.firstChild) strip.removeChild(strip.firstChild);
  const plans = answer && answer.available && answer.usage && Array.isArray(answer.usage.plans)
    ? answer.usage.plans : [];
  strip.hidden = plans.length === 0;
  if (!plans.length) return;
  // The strip as a whole is not greyed by the file's age: each window carries its own status,
  // so one subscription's stale window cannot dull another's healthy reading.
  strip.className = "app-usage";
  strip.title = answer.stale ? "The usage file is " + Math.round(Number(answer.age_s) / 60)
    + " minutes old. Each window says when its own reading was taken."
    : "Subscription usage. Open the Usage tab for detail.";
  const usage = answer && answer.usage;
  let vendor = "";
  let group = strip;
  for (const plan of plans) {
    if (plan.vendor !== vendor) {
      vendor = plan.vendor;
      // One group per subscription, so a narrow header wraps between them, not inside one.
      group = inboxElement("span", "app-usage-group");
      strip.appendChild(group);
      group.appendChild(inboxElement("span", "app-usage-vendor",
        inboxUsageVendorLabel(usage, vendor)));
      // A phone's header has room for two letters, not the name.
      group.appendChild(inboxElement("span", "app-usage-short",
        inboxUsageVendorShort(usage, vendor)));
    }
    const reading = inboxUsageWindow(answer, plan);
    const item = inboxElement("span", "app-usage-item"
      + (reading.unavailable ? " app-usage-item-unknown"
        : (reading.stale ? " app-usage-item-stale" : "")));
    const said = String(plan.label || plan.window) + ": " + inboxUsageReading(reading);
    item.title = said;
    item.setAttribute("aria-label", said);
    item.appendChild(inboxElement("span", "app-usage-label", String(plan.label || plan.window)));
    item.appendChild(inboxUsageBar(reading.used_percent));
    item.appendChild(inboxElement("span", "app-usage-number inbox-usage-text-"
      + inboxUsageTone(reading.used_percent), inboxUsageNumber(reading)));
    group.appendChild(item);
  }
}

function inboxUsagePlans(box, plans, answer) {
  while (box.firstChild) box.removeChild(box.firstChild);
  const usage = answer && answer.usage;
  const byVendor = new Map();
  for (const plan of plans) {
    if (!byVendor.has(plan.vendor)) byVendor.set(plan.vendor, []);
    byVendor.get(plan.vendor).push(plan);
  }
  for (const [vendor, held] of byVendor) {
    const card = inboxElement("section", "inbox-usage-card");
    const head = inboxElement("h3", "inbox-usage-vendor", inboxUsageVendorLabel(usage, vendor));
    if (held[0].plan) head.appendChild(inboxElement("span", "inbox-usage-plan", String(held[0].plan)));
    card.appendChild(head);
    for (const plan of held) {
      const reading = inboxUsageWindow(answer, plan);
      const row = inboxElement("div", "inbox-usage-row"
        + (reading.unavailable ? " inbox-usage-row-unknown"
          : (reading.stale ? " inbox-usage-row-stale" : "")));
      row.appendChild(inboxElement("span", "inbox-usage-label", String(plan.label || plan.window)));
      row.appendChild(inboxUsageBar(reading.used_percent));
      row.appendChild(inboxElement("span", "inbox-usage-number inbox-usage-text-"
        + inboxUsageTone(reading.used_percent), reading.used_percent === null ? "—"
          : Math.round(reading.used_percent) + "%"));
      row.appendChild(inboxElement("span", "inbox-usage-resets", inboxUsageResets(plan.resets_at)));
      // The detail view spells out the state the header only abbreviates.
      row.appendChild(inboxElement("span", "inbox-usage-reading", inboxUsageReading(reading)));
      card.appendChild(row);
    }
    box.appendChild(card);
  }
}

/** The providers compared: one table per range, and the last days side by side. */
function inboxUsageCompare(box, usage) {
  while (box.firstChild) box.removeChild(box.firstChild);
  const ranges = Array.isArray(usage.ranges) ? usage.ranges : [];
  const days = Array.isArray(usage.days) ? usage.days : [];
  if (!ranges.length && !days.length) return;
  box.appendChild(inboxElement("h3", "inbox-usage-heading", "Providers compared"));
  box.appendChild(inboxElement("p", "muted inbox-usage-method",
    "What each provider's tokens would cost at one and the same API price"
    + (usage.yardstick ? " ($" + usage.yardstick.price_in + " in, $" + usage.yardstick.price_out
      + " out per million tokens)" : "")
    + ". It makes a subscription, and the free local models, comparable. It is not a bill."));
  for (const range of ranges) {
    const table = inboxElement("table", "inbox-usage-table");
    const caption = inboxElement("caption", "", String(range.name || ""));
    table.appendChild(caption);
    const head = inboxElement("tr", "");
    for (const word of ["Provider", "Cost at API price", "Share", "Calls", "Prompt", "Output"]) {
      head.appendChild(inboxElement("th", "", word));
    }
    table.appendChild(head);
    for (const row of (range.providers || [])) {
      const line = inboxElement("tr", "");
      line.appendChild(inboxElement("th", "", String(row.provider)));
      line.appendChild(inboxElement("td", "inbox-usage-cost", inboxUsageMoney(row.yardstick_usd)));
      line.appendChild(inboxElement("td", "", inboxUsageCell(row.share_percent,
        (n) => Math.round(n) + "%")));
      line.appendChild(inboxElement("td", "", inboxUsageCell(row.calls,
        (n) => Math.round(n).toLocaleString("en-GB"))));
      line.appendChild(inboxElement("td", "", inboxUsageCell(row.prompt_m,
        (n) => n.toFixed(1) + " M")));
      line.appendChild(inboxElement("td", "", inboxUsageCell(row.output_m,
        (n) => n.toFixed(2) + " M")));
      table.appendChild(line);
    }
    box.appendChild(table);
  }
  if (days.length) {
    const names = [];
    for (const day of days) {
      for (const row of (day.providers || [])) if (!names.includes(row.provider)) names.push(row.provider);
    }
    let top = 0;
    for (const day of days) {
      let sum = 0;
      for (const row of (day.providers || [])) sum += Number(row.yardstick_usd) || 0;
      top = Math.max(top, sum);
    }
    const chart = inboxElement("div", "inbox-usage-days");
    chart.setAttribute("role", "img");
    chart.setAttribute("aria-label", "Cost at API price per day and provider, last "
      + days.length + " days (UTC)");
    for (const day of days) {
      const column = inboxElement("div", "inbox-usage-day");
      const stack = inboxElement("div", "inbox-usage-stack");
      let sum = 0;
      let unknown = false;
      const said = [];
      for (const name of names) {
        const row = (day.providers || []).find((item) => item.provider === name);
        // A provider with no row that day used nothing, which is a zero; a row that publishes
        // no cost is unknown, and the total is then marked incomplete.
        const measured = row ? inboxUsageFinite(row.yardstick_usd) : 0;
        const value = measured === null ? 0 : measured;
        if (row && measured === null) unknown = true;
        sum += value;
        said.push(name + " " + inboxUsageMoney(measured));
        const part = inboxElement("span", "inbox-usage-part inbox-usage-provider-"
          + String(name).toLowerCase().replace(/[^a-z]/g, ""));
        part.style.height = (top > 0 ? Math.round(100 * value / top) : 0) + "%";
        stack.appendChild(part);
      }
      stack.title = String(day.day) + ": " + said.join(", ");
      column.appendChild(stack);
      // A day whose total leaves out a provider without a published price says so, rather
      // than presenting the smaller number as the whole day.
      column.appendChild(inboxElement("span", "inbox-usage-day-sum",
        inboxUsageMoney(sum) + (unknown ? "+" : "")));
      column.appendChild(inboxElement("span", "inbox-usage-day-name", String(day.day).slice(5)));
      chart.appendChild(column);
    }
    box.appendChild(chart);
    const legend = inboxElement("p", "muted inbox-usage-legend");
    for (const name of names) {
      const key = inboxElement("span", "inbox-usage-key inbox-usage-provider-"
        + String(name).toLowerCase().replace(/[^a-z]/g, ""));
      legend.appendChild(key);
      legend.appendChild(document.createTextNode(" " + name + "  "));
    }
    legend.appendChild(document.createTextNode("Days are UTC days."
      + " A + means one provider's cost was not published, so the day's total is incomplete."));
    box.appendChild(legend);
  }
}

/** One read of the snapshot: the strip always, the tab's cards when the tab is open. */
async function inboxLoadUsage(options) {
  if (inboxUsageState.reading) return;
  inboxUsageState.reading = true;
  const quiet = options && options.quiet;
  const state = document.getElementById("inbox-usage-state");
  try {
    if (state && !quiet) state.textContent = "Reading the usage…";
    const result = await inboxRead(INBOX_USAGE_PATH);
    if (result.kind === "unauthorised") {
      // The strip is not worth a sign-in form on its own: it simply shows nothing.
      inboxUsageStrip(null);
      if (state) state.textContent = "Sign in to see the usage.";
      if (inboxViewName === "usage") inboxShowSignIn("Sign in to see the usage.");
      return;
    }
    if (result.kind !== "ok") {
      if (state) {
        state.textContent = result.kind === "unreachable" ? INBOX_UNREACHABLE
          : "The usage could not be read: " + inboxRefusedSentence(result);
      }
      return;
    }
    const answer = result.body || {};
    inboxUsageState.last = answer;
    inboxUsageStrip(answer);
    const plans = document.getElementById("inbox-usage-plans");
    const compare = document.getElementById("inbox-usage-compare");
    if (!answer.available) {
      if (state) state.textContent = "Usage is not available: " + String(answer.reason || "") + ".";
      if (plans) while (plans.firstChild) plans.removeChild(plans.firstChild);
      if (compare) while (compare.firstChild) compare.removeChild(compare.firstChild);
      return;
    }
    const usage = answer.usage || {};
    if (plans) inboxUsagePlans(plans, Array.isArray(usage.plans) ? usage.plans : [], answer);
    if (compare) inboxUsageCompare(compare, usage);
    if (state) {
      const minutes = Math.round(Number(answer.age_s) / 60);
      const missing = Array.isArray(usage.errors) && usage.errors.length
        ? " Some of it could not be read: " + usage.errors.length + " part(s) are missing." : "";
      state.textContent = (answer.stale ? "Not current: this reading is " + minutes
        + " minutes old." : "Read " + (minutes < 1 ? "less than a minute" : minutes
        + (minutes === 1 ? " minute" : " minutes")) + " ago.") + missing;
    }
  } finally {
    inboxUsageState.reading = false;
  }
}

function inboxUsageSchedule() {
  if (inboxUsageState.timer) clearInterval(inboxUsageState.timer);
  inboxUsageState.timer = setInterval(() => {
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    if (inboxSignedIn) inboxLoadUsage({quiet: true});
  }, INBOX_USAGE_POLL_MS);
}

/* ── settings: what the assistant is called, and every device that is signed in ─────────
   The name is presentation only, so a rename changes the settings tag this page already
   carries and then reloads: after that every script and every view reads the new name, with
   no manual step. The device list is a read of the operator's own remembered sign-ins; each
   row offers its own sign-out except the row for the device reading it, whose sign-out is
   the one in the header. */
const inboxSettingsState = {reading: false, savingName: false, signingOut: false};

/** "for 30 days" — the lifetime the server reports, as the sentence above the list. */
function inboxSettingsStaysSentence(days) {
  const number = Math.round(Number(days));
  if (!Number.isFinite(number) || number < 1) {
    return "A device stays signed in until it lapses or is signed out.";
  }
  return "A device stays signed in for " + number
    + (number === 1 ? " day" : " days") + " after it was last used.";
}

function inboxSettingsCountSentence(count) {
  if (count === 0) return "No device is signed in.";
  if (count === 1) return "One device is signed in.";
  return count + " devices are signed in.";
}

/** One signed-in device: what it is, when it signed in and was last used, and its way out. */
function inboxSettingsDeviceRow(device) {
  const row = inboxElement("div", "inbox-settings-device");
  const what = inboxElement("div", "inbox-settings-device-what");
  what.appendChild(inboxElement("strong", null, device.label || "Unknown device"));
  if (device.this_device === true) {
    what.appendChild(inboxElement("span", "inbox-settings-this", "This device"));
  }
  what.appendChild(inboxElement("p", "inbox-meta",
    "Signed in " + inboxClock(Number(device.signed_in_at))
    + " · last used " + inboxClock(Number(device.last_used_at))));
  row.appendChild(what);
  // This device signs out in the header, so its row carries no second way out.
  if (device.this_device !== true && device.device) {
    const out = inboxElement("button", "inbox-secondary", "Sign out");
    out.type = "button";
    out.addEventListener("click", () => inboxSettingsSignOut(device.device, out));
    row.appendChild(out);
  }
  return row;
}

/** The list from one read: one row per device, or one sentence when none is signed in. */
function inboxSettingsRenderDevices(list, devices) {
  if (!list) return;
  while (list.firstChild) list.removeChild(list.firstChild);
  if (!devices.length) {
    list.appendChild(inboxElement("p", "muted", "No device is signed in."));
    return;
  }
  for (const device of devices) list.appendChild(inboxSettingsDeviceRow(device));
}

/** The name from the settings tag, in the field the first time the view is shown. */
function inboxSettingsPrefill() {
  const input = document.getElementById("inbox-settings-name");
  if (input && !input.value) input.value = assistantName();
}

/** One read of the signed-in devices: a 200 alone may say the list is current. */
async function inboxLoadSettings() {
  if (inboxSettingsState.reading) return;
  inboxSettingsState.reading = true;
  const state = document.getElementById("inbox-settings-devices-state");
  const list = document.getElementById("inbox-settings-devices");
  const stays = document.getElementById("inbox-settings-stays");
  try {
    if (state) state.textContent = "Reading the signed-in devices…";
    const result = await inboxRead(INBOX_SETTINGS_DEVICES_PATH);
    if (result.kind === "unauthorised") {
      if (state) state.textContent = "Sign in to see the settings.";
      inboxShowSignIn("Sign in to see the settings.");
      return;
    }
    if (result.kind === "unreachable") {
      inboxShowUnreachable(state, list, () => inboxLoadSettings());
      return;
    }
    if (result.kind !== "ok") {
      if (state) state.textContent = "The signed-in devices could not be read: "
        + inboxRefusedSentence(result);
      return;
    }
    const answer = result.body || {};
    const devices = Array.isArray(answer.devices) ? answer.devices : [];
    if (stays) stays.textContent = inboxSettingsStaysSentence(answer.stays_signed_in_days);
    if (list) {
      inboxMarkCurrent(list);
      inboxSettingsRenderDevices(list, devices);
    }
    if (state) state.textContent = inboxSettingsCountSentence(devices.length);
  } finally {
    inboxSettingsState.reading = false;
  }
}

/** Put the saved name into the settings tag, so the page that reloads shows it everywhere. */
function inboxSettingsRememberName(name) {
  const tag = document.querySelector('meta[name="lo-console"]');
  if (!tag || typeof tag.setAttribute !== "function") return;
  let settings = {};
  try { settings = JSON.parse(tag.getAttribute("content") || "{}"); } catch (_) { settings = {}; }
  if (!settings || typeof settings !== "object" || Array.isArray(settings)) settings = {};
  settings.assistant = String(name);
  tag.setAttribute("content", JSON.stringify(settings));
}

/** Save the typed name once, then reload: a refused name stays on screen with its reason. */
async function inboxSettingsSaveName() {
  if (inboxSettingsState.savingName) return;
  const input = document.getElementById("inbox-settings-name");
  const button = document.getElementById("inbox-settings-name-save");
  const state = document.getElementById("inbox-settings-name-state");
  const typed = String((input && input.value) || "");
  inboxSettingsState.savingName = true;
  if (button) button.disabled = true;
  if (state) state.textContent = "Saving the name…";
  try {
    const result = await inboxRead(INBOX_SETTINGS_NAME_PATH,
      {method: "POST", headers: {"Content-Type": "application/json"},
       body: JSON.stringify({display_name: typed})});
    if (result.kind === "unauthorised") {
      if (state) state.textContent = "Sign in to save the name.";
      inboxShowSignIn("Sign in to save the name.");
      return;
    }
    if (result.kind === "unreachable") {
      if (state) state.textContent = INBOX_UNREACHABLE;
      return;
    }
    if (result.kind !== "ok") {
      if (state) state.textContent = inboxRefusedSentence(result);
      return;
    }
    const answer = result.body || {};
    const name = typeof answer.assistant === "string" && answer.assistant
      ? answer.assistant : typed;
    inboxSettingsRememberName(name);
    if (input) input.value = name;
    if (state) state.textContent = "Saved. The assistant is now called " + name + ".";
    location.reload();
  } finally {
    inboxSettingsState.savingName = false;
    if (button) button.disabled = false;
  }
}

/** Sign one device out, then read the list again; a 404 means it is already gone. */
async function inboxSettingsSignOut(handle, button) {
  if (!handle || inboxSettingsState.signingOut) return;
  inboxSettingsState.signingOut = true;
  const state = document.getElementById("inbox-settings-devices-state");
  if (button) {
    button.disabled = true;
    button.textContent = "Signing out…";
  }
  let signedOut = false;
  try {
    const result = await inboxRead(INBOX_SETTINGS_SIGN_OUT_PATH,
      {method: "POST", headers: {"Content-Type": "application/json"},
       body: JSON.stringify({device: String(handle)})});
    if (result.kind === "unauthorised") {
      if (state) state.textContent = "Sign in to sign a device out.";
      inboxShowSignIn("Sign in to sign a device out.");
      return;
    }
    if (result.kind === "unreachable") {
      if (state) state.textContent = INBOX_UNREACHABLE;
      return;
    }
    if (result.kind === "refused" && result.status !== 404) {
      if (state) state.textContent = "That device was not signed out: "
        + inboxRefusedSentence(result);
      return;
    }
    signedOut = true;
  } finally {
    inboxSettingsState.signingOut = false;
    if (button) {
      button.disabled = false;
      button.textContent = "Sign out";
    }
  }
  if (signedOut) await inboxLoadSettings();
}

/** One answer press: same key on a retry, then watch the delivery states advance. */
async function inboxAnswer(item, answer, statusNode) {
  const key = item.request_id + "|" + item.revision + "|" + answer;
  const idempotency = inboxAnswerKeys.get(key) || inboxNewKey();
  inboxAnswerKeys.set(key, idempotency);
  try {
    const response = await INBOX_FETCH(
      "/api/service-jobs/inbox/requests/" + encodeURIComponent(item.request_id) + "/answer",
      {method: "POST", headers: {"Content-Type": "application/json"},
       body: JSON.stringify({revision: item.revision, answer: answer,
                             idempotency_key: idempotency})});
    const body = await response.json().catch(() => null);
    if (response.status === 401) {
      inboxShowSignIn("Sign in again to answer this request.");
      return {failed: true};
    }
    if (response.status === 409 && body && body.error === "stale_revision") {
      const current = body.current || {};
      statusNode.textContent = "This request was revised while you were reading it."
        + " Reading the current terms now: " + (current.text || "");
      await inboxLoadNeeds();
      return {failed: true};
    }
    if (!response.ok || !body) {
      statusNode.textContent = "Nothing was recorded: "
        + ((body && (body.detail || body.error)) || "the container did not answer readably") + ".";
      return {failed: true};
    }
    statusNode.textContent = body.changed === false
      ? "This request was already closed; the recorded state is shown below."
      : "Answer recorded. Watching the delivery.";
    await inboxWatchDelivery(item.request_id);
    return {failed: false};
  } catch (error) {
    statusNode.textContent = "Nothing was confirmed: the connection failed ("
      + error.message + "). Press again to send the same answer.";
    return {failed: true};
  }
}

/** Read one request until the delivery stops changing, or 60 s pass. */
async function inboxWatchDelivery(requestId) {
  for (let attempt = 0; attempt < 15; attempt += 1) {
    try {
      const response = await INBOX_FETCH(
        "/api/service-jobs/inbox/requests/" + encodeURIComponent(requestId));
      if (response.status === 401) { inboxShowSignIn("Sign in again to see this answer."); return; }
      const body = await response.json().catch(() => null);
      if (response.ok && body && body.request) {
        inboxReplaceRequest(body.request);
        const delivery = body.request.delivery || {};
        if (["received", "resumed", "dispatch_failed", "unconfirmed"].includes(delivery.state)) return;
      }
    } catch (_) {
      return;              // a failed read is not a state: stop, keep what was shown
    }
    await new Promise((resolve) => setTimeout(resolve, 4000));
  }
}

function inboxReplaceRequest(updated) {
  const list = inboxNodes.needsList();
  if (!list) return;
  for (const node of list.querySelectorAll("[data-request-id]")) {
    if (node.getAttribute("data-request-id") !== updated.request_id) continue;
    const fresh = inboxRequestNode(updated, inboxHandlers);
    fresh.setAttribute("data-request-id", updated.request_id);
    node.replaceWith(fresh);
    return;
  }
  if (updated.state !== "open" || updated.answer) {
    inboxLoadNeeds();
    return;
  }
  const fresh = inboxRequestNode(updated, inboxHandlers);
  fresh.setAttribute("data-request-id", updated.request_id);
  list.appendChild(fresh);
}

const inboxHandlers = {
  answer: inboxAnswer,
  readApproval: inboxApprovalState,
};

function inboxNewKey() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return "k-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 12);
}

async function inboxLoadNeeds() {
  const state = inboxNodes.needsState();
  const list = inboxNodes.needsList();
  if (!state || !list) return;
  state.textContent = "Reading the inbox…";
  const result = await inboxRead("/api/service-jobs/inbox/needs");
  if (result.kind === "unauthorised") {
    list.textContent = "";
    inboxShowSignIn("Sign in to see the requests waiting for you.");
    state.textContent = "Sign in to see the requests waiting for you.";
    return;
  }
  if (result.kind === "unreachable") {
    inboxShowUnreachable(state, list, inboxLoadNeeds);
    return;
  }
  if (result.kind !== "ok") {
    state.textContent = "The inbox could not be read: " + inboxRefusedSentence(result);
    return;
  }
  const body = result.body;
  inboxShowSignedIn();
  inboxMarkCurrent(list);
  const requests = Array.isArray(body.requests) ? body.requests : [];
  const anchor = inboxNeedsAnchor(list);
  inboxNeedsReconcile(list, requests);
  inboxNeedsRestore(list, anchor);
  const blocking = requests.filter((item) => item.blocking === true).length;
  const optional = requests.length - blocking;
  inboxTabsNeeds(requests);
  if (requests.length === 0) {
    state.textContent = "Nothing is waiting for you.";
    inboxFocusDeepLink();
    return;
  }
  state.textContent = [
    blocking ? blocking + " blocking" : "",
    optional ? optional + " optional" : "",
  ].filter(Boolean).join(", ")
    + (body.truncated ? " · showing the first " + requests.length + " of " + body.total : "");
  inboxFocusDeepLink();
}

/* ── a re-read leaves the reader where they are ──────────────────────
   Needs you is read again by the Refresh button, by coming back to the tab or the app, and
   after an answer. Each read used to empty the list and build every request again, and then
   scrolled to the request a notification had named, every time: a reader who had moved on
   was taken back to it, and the button under their finger was a different element. Now a
   request whose answer from home has not changed keeps its element (so focus and a press in
   flight stay with it), the request at the top of the screen is put back at the same place,
   and the named request is scrolled to once. */
const inboxNeedsShown = new WeakMap();        // element -> the request it was built from, as text

function inboxNeedsRows(list) {
  const rows = [];
  for (const node of Array.from(list.children || [])) {
    if (node && typeof node.getAttribute === "function"
        && node.getAttribute("data-request-id")) rows.push(node);
  }
  return rows;
}

/** Make the list hold exactly `requests`, in that order, reusing unchanged elements. */
function inboxNeedsReconcile(list, requests) {
  const have = new Map();
  for (const node of Array.from(list.children || [])) {
    const id = node && typeof node.getAttribute === "function"
      ? node.getAttribute("data-request-id") : "";
    // Anything that is not a request (the "is not waiting for you" line) is written again.
    if (!id || have.has(id)) list.removeChild(node);
    else have.set(id, node);
  }
  const wanted = [];
  for (const item of requests) {
    const text = JSON.stringify(item);
    const known = have.get(item.request_id);
    if (known && inboxNeedsShown.get(known) === text) {
      have.delete(item.request_id);
      wanted.push(known);
      continue;
    }
    const node = inboxRequestNode(item, inboxHandlers);
    node.setAttribute("data-request-id", item.request_id);
    inboxNeedsShown.set(node, text);
    wanted.push(node);
  }
  for (const node of have.values()) list.removeChild(node);     // answered, withdrawn or changed
  for (let index = 0; index < wanted.length; index += 1) {
    const at = list.children[index] || null;
    if (at === wanted[index]) continue;
    if (typeof list.insertBefore === "function") list.insertBefore(wanted[index], at);
    else list.appendChild(wanted[index]);
  }
}

/** The request at the top of the screen and where it sits, before a re-read. */
function inboxNeedsAnchor(list) {
  if (inboxScrollTop() <= 0) return null;      // a reader at the top stays at the top
  const rows = inboxNeedsRows(list);
  const order = rows.map((node) => node.getAttribute("data-request-id"));
  for (let index = 0; index < rows.length; index += 1) {
    if (typeof rows[index].getBoundingClientRect !== "function") return null;
    const box = rows[index].getBoundingClientRect();
    if (box.bottom > 0) return {order, index, top: box.top};
  }
  return null;
}

/** Put that request, or the nearest one still waiting, back where it was. */
function inboxNeedsRestore(list, anchor) {
  if (!anchor) return;
  const now = new Map();
  for (const node of inboxNeedsRows(list)) now.set(node.getAttribute("data-request-id"), node);
  let node = null;
  for (let step = 0; step < anchor.order.length && !node; step += 1) {
    node = now.get(anchor.order[anchor.index + step]) || now.get(anchor.order[anchor.index - step])
      || null;
  }
  if (!node || typeof node.getBoundingClientRect !== "function") return;
  const moved = node.getBoundingClientRect().top - anchor.top;
  if (Number.isFinite(moved) && Math.abs(moved) >= 1) inboxScrollTo(inboxScrollTop() + moved);
}

/** The runs that are publishing steps, best effort: a list that cannot be read means no
    Watch control, never a claim about whether home can be reached. */
async function inboxLiveRuns() {
  const result = await inboxRead("/api/service-jobs/inbox/live");
  if (result.kind !== "ok" || !result.body || !Array.isArray(result.body.runs)) {
    return new Set();
  }
  return new Set(result.body.runs
    .map((run) => String((run && run.run_id) || ""))
    .filter(Boolean));
}

/* The Running view's own state: what it last read, the history pages the reader asked
   for, which runs they opened, and its refresh timer. None of it survives a reload. */
const inboxRunningView = {
  reading: false,
  lastReadAt: 0,
  cursor: "",
  more: false,
  older: [],            // the history pages beyond the first the reader asked for
  loadingOlder: false,  // a page of older work is being read
  open: new Set(),      // the run ids whose steps the reader had open
  showFinished: inboxStoredFlag("lo-console.running.finished"),   // finished work is folded by default
  steps: new Map(),     // the steps already read for those runs
  notice: "",           // one sentence about the last pin or unpin, shown once
  timer: 0,
};

/** Is the reader looking at Running in a document the browser is showing? */
function inboxRunningVisible() {
  if (inboxViewName !== "running") return false;
  const seen = typeof document !== "undefined" ? document.visibilityState : "visible";
  return seen !== "hidden" && seen !== "prerender";
}

/** Stop the timer: the view was left, or the document was hidden. */
function inboxRunningStop() {
  if (inboxRunningView.timer && typeof window !== "undefined"
      && typeof window.clearTimeout === "function") {
    window.clearTimeout(inboxRunningView.timer);
  }
  inboxRunningView.timer = 0;
}

/** One timer set at a time, and only while the reader can see the view. */
function inboxRunningSchedule() {
  if (typeof window === "undefined" || typeof window.setTimeout !== "function") return;
  inboxRunningStop();
  if (!inboxRunningVisible()) return;
  inboxRunningView.timer = window.setTimeout(() => {
    inboxRunningView.timer = 0;
    if (inboxRunningVisible()) inboxLoadRunning();
  }, INBOX_RUNNING_REFRESH_MS);
}

function inboxScrollTop() {
  try {
    if (inboxFold.on && document.body && Number.isFinite(document.body.scrollTop)) {
      return document.body.scrollTop;          // the page is held in the upper half: the body scrolls
    }
    if (typeof window !== "undefined" && Number.isFinite(window.scrollY)) return window.scrollY;
    const root = typeof document !== "undefined" ? document.scrollingElement : null;
    return root && Number.isFinite(root.scrollTop) ? root.scrollTop : 0;
  } catch (_) {
    return 0;
  }
}

/** Put the reader back where they were: a refresh must not move the page under them. */
function inboxScrollTo(top) {
  if (!Number.isFinite(top) || top <= 0) return;
  try {
    if (inboxFold.on && document.body) {
      document.body.scrollTop = top;
      return;
    }
    if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
      window.scrollTo(0, top);
      return;
    }
    const root = typeof document !== "undefined" ? document.scrollingElement : null;
    if (root) root.scrollTop = top;
  } catch (_) { /* nothing to restore with: the browser keeps its own place */ }
}

/** The Running card list, from one answer: pinned first, then live, then history. */
async function inboxRenderRunning(body, list, live) {
  const jobs = Array.isArray(body.jobs) ? body.jobs : [];
  const pinned = Array.isArray(body.pinned) ? body.pinned : [];
  const finished = body.finished && Array.isArray(body.finished.jobs)
    ? body.finished.jobs : [];
  const open = inboxRunningView.open;
  const pinnedIds = new Set(pinned.map((run) => String(run && run.run_id)));
  const waiting = [];

  const add = (run, job) => {
    if (!run || !run.run_id) return;
    const id = String(run.run_id);
    const card = inboxRunCard(run, job, {live: live, open: open.has(id),
                                         steps: inboxRunningView.steps.get(id)});
    group.cards.appendChild(card);
    if (open.has(id) && !inboxRunningView.steps.has(id)) {
      waiting.push({run_id: id, card: card});
    }
  };
  // Each section is a box of its own holding its heading and its cards, so a wide window
  // can stand the sections side by side and a narrow one stacks them.
  let group = {box: list, cards: list};
  const section = (title, note, wide, control) => {
    const box = inboxElement("section", "inbox-running-section"
      + (wide ? " inbox-running-section-wide" : ""));
    box.setAttribute("data-section", title);
    box.appendChild(inboxElement("h3", "inbox-running-heading", title));
    if (note) box.appendChild(inboxElement("p", "inbox-meta", note));
    if (control) box.appendChild(control);
    const cards = inboxElement("div", "inbox-running-cards");
    box.appendChild(cards);
    list.appendChild(box);
    group = {box: box, cards: cards};
  };

  if (pinned.length) {
    section("Pinned", "Pinned runs stay at the top whether they are live or finished.");
    for (const run of pinned) add(run, run.job);
  }

  section("Running", null);
  let liveRuns = 0;
  const lost = [];
  for (const entry of jobs) {
    for (const run of (Array.isArray(entry.runs) ? entry.runs : [])) {
      if (pinnedIds.has(String(run && run.run_id))) continue;
      // A run that stopped reporting without an ending is not running: it gets its own
      // section below and is never counted as live.
      if (String((run && run.phase) || "") === "silent") {
        lost.push({run: run, job: entry.job});
        continue;
      }
      liveRuns += 1;
      add(run, entry.job);
    }
  }
  if (!liveRuns) group.box.appendChild(inboxElement("p", "inbox-meta", "No run is live now."));
  if (lost.length) {
    section("Lost contact", "These stopped reporting without publishing an ending, so their"
      + " outcome is unknown. They are not counted as running.");
    for (const item of lost) add(item.run, item.job);
  }

  const history = finished.concat(inboxRunningView.older);
  // Finished work is folded away until asked for, so the tab opens on what is running.
  const showFinished = Boolean(inboxRunningView.showFinished);
  let fold = null;
  if (history.length) {
    fold = inboxElement("button", "inbox-secondary inbox-running-fold",
      showFinished ? "Hide finished work" : "Show finished work");
    fold.type = "button";
    fold.setAttribute("aria-expanded", showFinished ? "true" : "false");
    fold.addEventListener("click", () => {
      inboxRunningView.showFinished = !inboxRunningView.showFinished;
      inboxStoreFlag("lo-console.running.finished", inboxRunningView.showFinished);
      inboxLoadRunning();
    });
  }
  section("Finished", history.length ? null : "No finished work is in the record yet.", true, fold);
  let shownFinished = 0;
  for (const entry of (showFinished ? history : [])) {
    for (const run of (Array.isArray(entry.runs) ? entry.runs : [])) {
      if (pinnedIds.has(String(run && run.run_id))) continue;
      shownFinished += 1;
      add(run, entry.job);
    }
  }
  if (inboxRunningView.more && showFinished) {
    const older = inboxElement("button", "inbox-secondary inbox-running-older",
      "Load older work");
    older.type = "button";
    older.addEventListener("click", () => inboxLoadOlder());
    group.box.appendChild(older);
  }

  for (const item of waiting) {
    await inboxLoadRunSteps(item.run_id, item.card);
  }
  return {jobs: jobs, liveRuns: liveRuns, finished: shownFinished, pinned: pinned,
          lost: lost.length, folded: !showFinished && history.length > 0};
}

/** The card's own steps, read from the run's milestones (bounded to the last 200). */
async function inboxLoadRunSteps(runId, card) {
  const holder = card && card.querySelector ? card.querySelector(".inbox-run-steps") : null;
  const result = await inboxRead(
    "/api/service-jobs/inbox/runs/" + encodeURIComponent(runId) + "/milestones");
  let container = holder;
  if (!container && card && Array.isArray(card.children)) {
    container = card.children.filter((child) => child.className === "inbox-run-steps")[0] || null;
  }
  if (!container) return;
  while (container.firstChild) container.removeChild(container.firstChild);
  if (result.kind === "unauthorised") {
    inboxRequireSignIn("Sign in again to see a run's steps.", "running");
    return;
  }
  if (result.kind !== "ok") {
    container.appendChild(inboxElement("p", "inbox-meta inbox-warn",
      "The steps could not be read: " + inboxRefusedSentence(result)));
    return;
  }
  const lines = Array.isArray(result.body.milestones) ? result.body.milestones : [];
  inboxRunningView.steps.set(String(runId), lines);
  container.hidden = false;
  if (!lines.length) {
    container.appendChild(inboxElement("p", "inbox-meta",
      "This run has published no milestones."));
    return;
  }
  for (const line of lines) container.appendChild(inboxMilestoneNode(line));
}

/** Show or hide one run's steps, and remember which so a refresh keeps it open. */
async function inboxOpenRunSteps(runId, card, steps) {
  const id = String(runId);
  const hidden = Boolean(steps && steps.hidden);
  if (steps) steps.hidden = false;
  if (hidden) inboxRunningView.open.add(id);
  else inboxRunningView.open.delete(id);
  for (const button of card.querySelectorAll("button")) {
    if (button.className.indexOf("inbox-expand") >= 0) {
      button.textContent = hidden ? "Hide the steps" : "Show the steps";
    }
  }
  if (hidden && !inboxRunningView.steps.has(id)) await inboxLoadRunSteps(id, card);
}

/** Pin or unpin one run, then read the list again so both devices agree. */
async function inboxSetPin(runId, pin) {
  const result = await inboxRead(
    "/api/service-jobs/inbox/runs/" + encodeURIComponent(runId) + "/" + (pin ? "pin" : "unpin"),
    {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
  if (result.kind === "unauthorised") {
    inboxRequireSignIn("Sign in again to pin a run.", "running");
    return null;
  }
  if (result.kind !== "ok") {
    inboxRunningView.notice = "The pin was not changed: " + inboxRefusedSentence(result)
      + " It is not current.";
    await inboxLoadRunning();
    return null;
  }
  const body = result.body || {};
  if (body.changed === false) {
    inboxRunningView.notice = pin ? "That run is already pinned." : "That run was not pinned.";
  } else if (pin) {
    inboxRunningView.notice = body.replaced
      ? "Pinned. Two runs may be pinned, so the run pinned longest ago was unpinned instead."
      : "Pinned. It stays at the top of Running.";
  } else {
    inboxRunningView.notice = "Unpinned.";
  }
  await inboxLoadRunning();
  return body;
}

/** One more page of finished work, appended under the history already shown. */
async function inboxLoadOlder() {
  // One page at a time: a second tap while the first is still being read would ask for the
  // same cursor and append the same jobs again.
  if (inboxRunningView.loadingOlder) return;
  inboxRunningView.loadingOlder = true;
  try {
    await inboxReadOlder();
  } finally {
    inboxRunningView.loadingOlder = false;
  }
}

async function inboxReadOlder() {
  const state = inboxNodes.runningState();
  const result = await inboxRead("/api/service-jobs/inbox/running?cursor="
    + encodeURIComponent(inboxRunningView.cursor));
  if (result.kind === "unreachable") {
    if (state) {
      inboxShowUnreachable(state, inboxNodes.runningList(), inboxLoadRunning,
        INBOX_RUNNING_NOT_LIVE + " Older work was not read.");
    }
    return;
  }
  if (result.kind !== "ok") {
    if (state) {
      state.textContent = "Older work could not be read: " + inboxRefusedSentence(result);
    }
    return;
  }
  const body = result.body || {};
  const page = body.finished && Array.isArray(body.finished.jobs) ? body.finished.jobs : [];
  // Merged by job id, so a job is listed once whatever order the answers arrive in.
  const held = new Set(inboxRunningView.older.map((entry) => entry && entry.job && entry.job.job_id));
  inboxRunningView.older = inboxRunningView.older.concat(
    page.filter((entry) => !(entry && entry.job && held.has(entry.job.job_id))));
  inboxRunningView.more = Boolean(body.finished && body.finished.more);
  inboxRunningView.cursor = (body.finished && body.finished.cursor) || "";
  await inboxLoadRunning({keepOlder: true, quiet: true});
}

/**
 * Read the Running view: active work in full, pinned runs, then the newest page of
 * finished work. While the view is on screen this is also the 10-second refresh, so it
 * keeps the reader's place, the runs they had open, and never re-reads while hidden.
 */
async function inboxLoadRunning(options) {
  const o = options || {};
  const state = inboxNodes.runningState();
  const list = inboxNodes.runningList();
  if (!state || !list) return;
  if (inboxRunningView.reading) return;
  inboxRunningView.reading = true;
  const wasAt = inboxScrollTop();
  try {
    if (!o.quiet) state.textContent = "Reading the running jobs…";
    const result = await inboxRead("/api/service-jobs/inbox/running");
    if (result.kind === "unauthorised") {
      inboxRunningStop();
      list.textContent = "";
      inboxShowSignIn("Sign in to see the running jobs.");
      state.textContent = "Sign in to see the running jobs.";
      return;
    }
    if (result.kind === "unreachable") {
      const last = inboxRunningView.lastReadAt;
      inboxShowUnreachable(state, list, inboxLoadRunning,
        last ? INBOX_RUNNING_NOT_LIVE + " The last read from home arrived at "
            + inboxClock(last) + "."
          : INBOX_RUNNING_NOT_LIVE + " Nothing has been read from home yet.");
      return;
    }
    if (result.kind !== "ok") {
      state.textContent = "The running jobs could not be read: " + inboxRefusedSentence(result);
      return;
    }
    const body = result.body || {};
    inboxShowSignedIn();
    inboxMarkCurrent(list);
    inboxRunningView.lastReadAt = Number.isFinite(Number(body.checked_at))
      ? Number(body.checked_at) : Math.floor(Date.now() / 1000);
    if (!o.keepOlder) {
      // A fresh read starts the history again from its newest page, and re-reads the
      // steps of any run the reader has open so a refresh never shows an old list.
      inboxRunningView.older = [];
      inboxRunningView.more = Boolean(body.finished && body.finished.more);
      inboxRunningView.cursor = (body.finished && body.finished.cursor) || "";
      inboxRunningView.steps.clear();
    }
    const live = await inboxLiveRuns();
    while (list.firstChild) list.removeChild(list.firstChild);
    inboxTabsRunning(body);
    const counted = await inboxRenderRunning(body, list, live);
    const active = body.active || {};
    const parts = [counted.liveRuns === 0 ? "No run is live"
      : counted.liveRuns + (counted.liveRuns === 1 ? " live run" : " live runs")];
    if (active.truncated && Number.isFinite(Number(active.total))) {
      parts.push("showing " + counted.jobs.length + " of " + active.total + " active jobs");
    }
    if (counted.pinned.length) {
      parts.push(counted.pinned.length + " pinned");
    }
    if (counted.lost) parts.push(counted.lost + " lost contact");
    parts.push(counted.folded ? "finished work is folded" : counted.finished + " finished shown");
    parts.push("read at " + inboxClock(inboxRunningView.lastReadAt));
    const notice = inboxRunningView.notice;
    inboxRunningView.notice = "";
    state.textContent = (notice ? notice + " · " : "") + parts.join(" · ");
    inboxScrollTo(wasAt);
  } finally {
    inboxRunningView.reading = false;
    inboxRunningSchedule();
  }
}

async function inboxSignIn(event) {
  event.preventDefault();
  const username = (document.getElementById("inbox-username") || {}).value || "";
  const passwordNode = document.getElementById("inbox-password");
  const password = (passwordNode || {}).value || "";
  if (passwordNode) passwordNode.value = "";
  const credential = "Basic " + btoa(String.fromCharCode(
    ...new TextEncoder().encode(username + ":" + password)));
  const line = inboxNodes.loginError();
  try {
    const response = await INBOX_FETCH("/api/service-jobs/inbox/needs",
      {headers: {Authorization: credential}});
    const body = await response.json().catch(() => null);
    if (response.ok && body) {
      inboxShowSignedIn();
      if (line) line.textContent = "";
      // The tab the operator was reading when the form appeared, so chat comes back.
      const back = inboxPendingView;
      inboxPendingView = "";
      const target = back || (inboxViewName === "push" ? "push" : inboxViewName);
      inboxSetView(target);
      if (target === "push") await inboxLoadNeeds();
      return;
    }
    if (line) {
      line.textContent = response.status === 401
        ? "The operator login was not accepted."
        : "The inbox could not be read: "
          + ((body && (body.detail || body.error)) || response.status) + ".";
    }
  } catch (error) {
    if (line) line.textContent = INBOX_UNREACHABLE;
  }
}

async function inboxSignOut() {
  try {
    await INBOX_FETCH("/api/service-jobs/logout", {method: "POST",
      headers: {"Content-Type": "application/json"}, body: "{}"});
  } catch (_) { /* the page signs out either way; the session expires on its own */ }
  // Sign out is in the header on every tab; the form is in Needs you, so go there and
  // remember the tab to come back to after the next sign-in.
  if (inboxViewName !== "needs") {
    inboxPendingView = inboxViewName;
    inboxSetView("needs", {remember: false});
  }
  inboxShowSignIn("");
  const list = inboxNodes.needsList();
  if (list) list.textContent = "";
  const state = inboxNodes.needsState();
  if (state) state.textContent = "Signed out. Sign in to see the requests waiting for you.";
}

function inboxBoot() {
  const tablist = document.querySelector(".inbox-tabs");
  if (!tablist) return;
  inboxHeaderBuild();
  inboxFoldWire();
  inboxFactsBuild();
  inboxSettingsBuild();
  // The operator's appearance and Chat switches, as home holds them. Without a
  // sign-in this answers 401 and the device keeps what it last read.
  inboxPrefsRead();
  for (const button of tablist.querySelectorAll("[data-inbox-view]")) {
    button.addEventListener("click", () => inboxSetView(button.getAttribute("data-inbox-view")));
  }
  const form = inboxNodes.loginForm();
  if (form) form.addEventListener("submit", inboxSignIn);
  const refresh = document.getElementById("inbox-refresh");
  if (refresh) refresh.addEventListener("click", () => inboxLoadNeeds());
  const runningRefresh = document.getElementById("inbox-running-refresh");
  if (runningRefresh) runningRefresh.addEventListener("click", () => inboxLoadRunning());
  const usageRefresh = document.getElementById("inbox-usage-refresh");
  if (usageRefresh) usageRefresh.addEventListener("click", () => inboxLoadUsage());
  const nameSave = document.getElementById("inbox-settings-name-save");
  if (nameSave) nameSave.addEventListener("click", () => inboxSettingsSaveName());
  const nameInput = document.getElementById("inbox-settings-name");
  if (nameInput && typeof nameInput.addEventListener === "function") {
    nameInput.addEventListener("keydown", (event) => {
      if (event.key !== "Enter") return;
      event.preventDefault();
      inboxSettingsSaveName();
    });
  }
  const settingsRefresh = document.getElementById("inbox-settings-devices-refresh");
  if (settingsRefresh) settingsRefresh.addEventListener("click", () => inboxLoadSettings());
  inboxUsageSchedule();
  inboxTabsSchedule();
  // The strip is part of the frame every tab shares, so it is read at the start whichever
  // tab opens (Push reads nothing else of the operator's): a header that grew when another tab
  // was visited would move the tab bar. Not signed in is simply no strip.
  inboxLoadUsage({quiet: true});
  const out = inboxNodes.signOut();
  if (out) out.addEventListener("click", inboxSignOut);
  document.addEventListener("visibilitychange", () => {
    if (typeof document.visibilityState === "string"
        && document.visibilityState !== "visible") {
      // Hidden: nothing is read and no timer runs, so a sleeping phone does no work.
      inboxRunningStop();
      return;
    }
    inboxTabsRead();
    if (inboxViewName === "needs") inboxLoadNeeds();
    if (inboxViewName === "running") inboxLoadRunning();
    if (inboxViewName === "usage") inboxLoadUsage();
    if (inboxViewName === "settings") inboxLoadSettings();
  });
  // A connection that comes back is the moment the operator is waiting for: re-read at once
  // rather than up to ten seconds later, as the Chat tab does.
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("online", () => {
      if (inboxRunningVisible()) inboxLoadRunning();
    });
  }
  // A notification that named an exact request opens on the Push view, because that
  // is the view holding the approval review app.js is already rendering.
  const page = new URL(window.location.href).searchParams;
  const review = page.get("service_job_plan") || page.get("legacy_approval");
  inboxDeepLink = inboxDeepLinkId();
  // A link that names something exact wins; otherwise the tab the operator was last on.
  const stored = inboxStoredView();
  let target = "needs";
  if (review) target = "push";
  else if (inboxDeepLink || page.get("watch") || page.get("chat")) target = "needs";
  else if (stored) target = stored;
  if (target === "chat" && !inboxViewNames().includes("chat")
      && document.querySelector('script[src="/chat.js"]')) {
    // The chat script builds its tab right after this one and opens it itself
    // (`wantsChat` below); reading Needs you first would only flash the wrong tab.
    inboxBootChat = true;
    return;
  }
  inboxSetView(target, {remember: false});
}

/** The header on every tab: when home last answered, Refresh, and Sign out. */
function inboxHeaderBuild() {
  const header = document.querySelector("header");
  if (!header || typeof header.appendChild !== "function"
      || document.getElementById("app-refresh")) return;
  const old = typeof header.querySelector === "function" ? header.querySelector(".status") : null;
  const line = inboxElement("span", "app-link app-link-unknown", "Not read from home yet");
  line.id = "app-link";
  line.setAttribute("role", "status");
  if (old && typeof old.replaceWith === "function") old.replaceWith(line);
  else header.appendChild(line);
  // Subscription usage at a glance, on every tab (filled once the operator is signed in).
  const usage = inboxElement("div", "app-usage");
  usage.id = "app-usage";
  usage.hidden = true;
  usage.addEventListener("click", () => inboxSetView("usage"));
  header.appendChild(usage);
  const actions = inboxElement("div", "app-actions");
  const refresh = inboxElement("button", "inbox-secondary app-action", "Refresh");
  refresh.type = "button";
  refresh.id = "app-refresh";
  refresh.setAttribute("aria-label", "Refresh: load the newest version of the app and read home again");
  refresh.addEventListener("click", () => inboxAppRefresh(refresh));
  actions.appendChild(refresh);
  // The single Sign out button is placed here, so it is on every tab.
  const out = inboxNodes.signOut();
  if (out) {
    out.className = "inbox-secondary app-action";
    actions.appendChild(out);
  }
  header.appendChild(actions);
}

/** Refresh: ask for the newest version of the app, then load the page again. The tab,
    a draft and an unsent message all survive it (each is stored in this browser). */
async function inboxAppRefresh(button) {
  if (button) {
    button.disabled = true;
    button.textContent = "Refreshing…";
  }
  try {
    if (typeof navigator !== "undefined" && navigator.serviceWorker
        && typeof navigator.serviceWorker.getRegistration === "function") {
      const registration = await navigator.serviceWorker.getRegistration();
      if (registration && typeof registration.update === "function") {
        await Promise.race([registration.update(),
                            new Promise((resolve) => setTimeout(resolve, 4000))]);
      }
    }
  } catch (_) { /* no worker, or home unreachable: the reload below still runs */ }
  window.location.reload();
}

/* The small surface another script needs: the tabs, the one sign-in, and the view a
   sign-in has to come back to. `chat.js` is the only caller. */
if (typeof window !== "undefined") {
  window.consoleInbox = {
    setView: inboxSetView,
    registerView: inboxRegisterView,
    requireSignIn: inboxRequireSignIn,
    focusRequest: inboxFocusRequest,
    isSignedIn: () => inboxSignedIn,
    noteSignedIn: inboxShowSignedIn,
    linkNote: inboxLinkNote,
    wantsChat: () => inboxBootChat,
  };
}

/* The start-up call is the LAST statement of this file. It used to stand here,
   above the terminal section, and a page that opens on the Terminals tab (a Home Screen app
   reopens on the tab it was left on) wired that page before the settings below existed: the
   wiring stopped at the first of them, inside a promise nobody read, with Reconnect and the
   back button working and the Keys button and the key row dead. */


// ── Terminals ─────────────────────────────────────────────────────────────────────────
// "tmux in the browser": each terminal is a tmux session on a destination host, kept running
// there whether or not this page is open, so losing signal loses nothing: the web terminal
// reconnects by itself and tmux has kept the screen. This tab lists them, starts and ends
// them, and shows one in a frame with the keys a phone keyboard does not have.
/** Mark the page as showing an open terminal, so the styles give it the room. */
function inboxTermMark(on) {
  const body = typeof document !== "undefined" ? document.body : null;
  if (body && body.classList) body.classList.toggle("term-open", Boolean(on));
}

function inboxTermRemember(open, key) {
  try {
    if (open) localStorage.setItem(key || INBOX_TERM_OPEN_KEY, JSON.stringify(open));
    else localStorage.removeItem(key || INBOX_TERM_OPEN_KEY);
  } catch (error) { /* private browsing: the tab simply opens on the list */ }
}

function inboxTermRemembered(key) {
  try {
    const held = JSON.parse(localStorage.getItem(key || INBOX_TERM_OPEN_KEY) || "null");
    if (held && /^[a-z0-9][a-z0-9-]{0,30}$/.test(String(held.dest || ""))
        && /^[a-z0-9][a-z0-9-]{0,30}$/.test(String(held.name || ""))) return held;
  } catch (error) { /* nothing remembered */ }
  return null;
}

function inboxTermAgo(seconds) {
  const age = Math.max(0, Math.floor(Date.now() / 1000) - Number(seconds || 0));
  if (age < 90) return "just now";
  if (age < 5400) return Math.round(age / 60) + " min ago";
  if (age < 129600) return Math.round(age / 3600) + " h ago";
  return Math.round(age / 86400) + " days ago";
}

async function inboxTermSend(path, body) {
  const result = await inboxRead(path, {method: "POST",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(body || {})});
  if (result.kind === "unauthorised") inboxShowSignIn("Sign in again to use the terminals.");
  return result;
}

function inboxTermSay(sentence) {
  const state = document.getElementById("inbox-term-state");
  if (state) state.textContent = sentence;
}

async function inboxLoadTerminals(options) {
  inboxTermWire();
  if (inboxTermState.reading) return;
  inboxTermState.reading = true;
  try {
    if (!(options && options.quiet)) inboxTermSay("Reading the terminals…");
    const result = await inboxRead(INBOX_TERMINALS_PATH);
    if (result.kind === "unauthorised") {
      inboxTermSay("Sign in to use the terminals.");
      if (inboxViewName === "terminals") inboxShowSignIn("Sign in to use the terminals.");
      return;
    }
    if (result.kind !== "ok") {
      inboxTermSay(result.kind === "unreachable" ? INBOX_UNREACHABLE
        : "The terminals could not be read: " + inboxRefusedSentence(result));
      return;
    }
    const answer = result.body || {};
    inboxTermState.destinations = Array.isArray(answer.destinations) ? answer.destinations : [];
    inboxTermRender(answer);
    inboxTermSideOptions();
    const held = inboxTermRemembered();
    if (held && !inboxTermState.open && !(options && options.quiet)) {
      const dest = inboxTermState.destinations.find((item) => item.name === held.dest);
      if (dest && (dest.sessions || []).some((item) => item.name === held.name)) {
        inboxTermShow(dest, held.name);
      } else {
        inboxTermRemember(null);
      }
    }
  } finally {
    inboxTermState.reading = false;
  }
}

function inboxTermRender(answer) {
  const list = document.getElementById("inbox-term-list");
  const destSelect = document.getElementById("inbox-term-dest");
  const startSelect = document.getElementById("inbox-term-start");
  const form = document.getElementById("inbox-term-new");
  if (!list) return;
  while (list.firstChild) list.removeChild(list.firstChild);
  const destinations = inboxTermState.destinations;
  if (form) form.hidden = !destinations.length;
  if (!answer.configured || !destinations.length) {
    inboxTermSay("Terminals are not set up on this app.");
    return;
  }
  if (destSelect) {
    const chosen = destSelect.value;
    while (destSelect.firstChild) destSelect.removeChild(destSelect.firstChild);
    for (const dest of destinations) {
      const option = inboxElement("option", "", dest.name);
      option.value = dest.name;
      destSelect.appendChild(option);
    }
    if (destinations.some((dest) => dest.name === chosen)) destSelect.value = chosen;
  }
  const current = destinations.find((dest) => destSelect && dest.name === destSelect.value)
    || destinations[0];
  if (startSelect) {
    const chosen = startSelect.value;
    const words = {shell: "a shell", claude: "Claude Code", codex: "Codex"};
    while (startSelect.firstChild) startSelect.removeChild(startSelect.firstChild);
    for (const start of (current.starts || ["shell"])) {
      const option = inboxElement("option", "", words[start] || start);
      option.value = start;
      startSelect.appendChild(option);
    }
    if ((current.starts || []).includes(chosen)) startSelect.value = chosen;
  }
  let count = 0;
  const unreachable = [];
  inboxTermHoldOrder(destinations);
  for (const dest of destinations) {
    if (!dest.reachable) {
      unreachable.push(dest.name);
      continue;
    }
    const sessions = dest.sessions || [];
    sessions.forEach((session, index) => {
      count += 1;
      list.appendChild(inboxTermRow(dest, session, index, sessions.length));
    });
  }
  inboxTermArrangeButton(list, count);
  const names = destinations.map((dest) => dest.name).join(", ");
  let sentence = count ? count + (count === 1 ? " terminal" : " terminals") + " running on " + names + "."
    : "No terminal is running on " + names + ". Start one below; it keeps running when you close this page.";
  if (unreachable.length) sentence = unreachable.join(", ") + " did not answer. " + (count ? sentence : "");
  inboxTermSay(sentence);
}

/**
 * What kind of terminal a row is, for its colour and its word. It is what runs in
 * it NOW: the destination host looks at the processes under the terminal and says so (`kind`), so a shell
 * where the operator typed `claude` is a Claude Code terminal and one whose Claude Code has exited
 * is a shell again. A destination that does not say leaves the page with what the terminal was
 * started as, corrected only when the program in front is plainly an agent. A kind this page
 * does not know gets its own neutral marking and its own word, never the look of another kind.
 */
function inboxTermKind(session) {
  const running = String(session.running || "").toLowerCase();
  const start = String(session.start || "shell").toLowerCase();
  let kind = String(session.kind || "").toLowerCase();
  if (!kind) {
    kind = start;
    if (/^claude/.test(running)) kind = "claude";
    else if (/^codex/.test(running)) kind = "codex";
  }
  const words = {shell: "Shell", claude: "Claude Code", codex: "Codex"};
  if (!words[kind]) return {kind: "other", word: kind.slice(0, 16) || "Other"};
  return {kind: kind, word: words[kind]};
}

/** While the operator's new order is on its way home, a poll's older order does not undo it. */
function inboxTermHoldOrder(destinations) {
  const held = inboxTermState.localOrder;
  if (!held) return;
  for (const dest of destinations) {
    const rank = (session) => {
      const at = held.indexOf(dest.name + "/" + session.name);
      return at < 0 ? held.length : at;
    };
    dest.sessions = (dest.sessions || []).slice().sort((a, b) => rank(a) - rank(b));
  }
}

/** One button above the list switches the rows between "use" and "put in order". */
function inboxTermArrangeButton(list, count) {
  let button = document.getElementById("inbox-term-arrange");
  if (!button && list.parentNode) {
    button = inboxElement("button", "inbox-secondary inbox-term-arrange", "");
    button.type = "button";
    button.id = "inbox-term-arrange";
    button.addEventListener("click", () => {
      inboxTermState.arranging = !inboxTermState.arranging;
      inboxTermRender({configured: true});
    });
    list.parentNode.insertBefore(button, list);
  }
  if (!button) return;
  if (count < 2) inboxTermState.arranging = false;
  button.hidden = count < 2;
  button.textContent = inboxTermState.arranging ? "Done arranging" : "Arrange";
  button.setAttribute("aria-pressed", inboxTermState.arranging ? "true" : "false");
}

/** Move one row one place and send the whole new order home, where every device reads it. */
async function inboxTermMove(dest, index, step) {
  const sessions = dest.sessions || [];
  const to = index + step;
  if (to < 0 || to >= sessions.length) return;
  const moved = sessions.splice(index, 1)[0];
  sessions.splice(to, 0, moved);
  const order = [];
  for (const each of inboxTermState.destinations) {
    for (const session of (each.sessions || [])) order.push(each.name + "/" + session.name);
  }
  inboxTermState.localOrder = order;
  inboxTermRender({configured: true});
  const focus = document.querySelector('[data-term-move="' + dest.name + "/" + moved.name
    + (step < 0 ? ":up" : ":down") + '"]');
  if (focus && !focus.disabled && typeof focus.focus === "function") focus.focus();
  const result = await inboxRead(INBOX_TERM_ORDER_PATH, {method: "POST",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify({order: order})});
  if (inboxTermState.localOrder === order) inboxTermState.localOrder = null;
  if (result.kind === "unauthorised") inboxShowSignIn("Sign in again to use the terminals.");
  if (result.kind !== "ok") {
    inboxTermSay("The new order was not saved: " + inboxRefusedSentence(result));
    await inboxLoadTerminals({quiet: true});
  }
}

function inboxTermRow(dest, session, index, total) {
  const kind = inboxTermKind(session);
  const row = inboxElement("div", "inbox-term-row inbox-term-kind-" + kind.kind);
  const text = inboxElement("div", "inbox-term-what");
  const head = inboxElement("span", "inbox-term-head");
  head.appendChild(inboxElement("strong", "", session.name));
  // The kind is a word as well as a colour: the colour is for the glance, the word for
  // anyone who cannot tell the colours apart.
  head.appendChild(inboxElement("span", "inbox-term-chip", kind.word));
  text.appendChild(head);
  const words = {shell: "shell", claude: "Claude Code", codex: "Codex"};
  const detail = [dest.name, "started as " + (words[session.start] || session.start)];
  if (session.running) detail.push("now running " + session.running);
  detail.push("last activity " + inboxTermAgo(session.activity));
  if (session.attached) detail.push("open on a screen");
  if (session.restored) detail.push("started again after its host restarted");
  text.appendChild(inboxElement("span", "muted", detail.join(" · ")));
  row.appendChild(text);
  const actions = inboxElement("div", "inbox-term-actions");
  if (inboxTermState.arranging) {
    for (const [step, word, label] of [[-1, "\u2191", "up"], [1, "\u2193", "down"]]) {
      const move = inboxElement("button", "inbox-secondary inbox-term-move", word);
      move.type = "button";
      move.setAttribute("aria-label", "Move " + session.name + " " + label);
      move.setAttribute("data-term-move", dest.name + "/" + session.name + ":" + label);
      move.disabled = step < 0 ? index === 0 : index === total - 1;
      move.addEventListener("click", () => inboxTermMove(dest, index, step));
      actions.appendChild(move);
    }
    row.appendChild(actions);
    return row;
  }
  const open = inboxElement("button", "inbox-primary", "Open");
  open.type = "button";
  open.addEventListener("click", () => inboxTermShow(dest, session.name));
  const end = inboxElement("button", "inbox-secondary", "End");
  end.type = "button";
  end.addEventListener("click", async () => {
    // Ending kills what runs in it: asked twice, on the same button, never by one tap.
    if (end.dataset.sure !== "1") {
      end.dataset.sure = "1";
      end.textContent = "End it?";
      setTimeout(() => { end.dataset.sure = ""; end.textContent = "End"; }, 4000);
      return;
    }
    end.disabled = true;
    const result = await inboxTermSend(INBOX_TERMINALS_PATH + "/" + dest.name + "/sessions/"
      + session.name + "/end");
    if (result.kind !== "ok") inboxTermSay("Not ended: " + inboxRefusedSentence(result));
    await inboxLoadTerminals({quiet: result.kind !== "ok"});
  });
  actions.appendChild(open);
  actions.appendChild(end);
  row.appendChild(actions);
  return row;
}

function inboxTermShow(dest, name) {
  const listView = document.getElementById("inbox-term-list-view");
  const openView = document.getElementById("inbox-term-open");
  const frame = document.getElementById("inbox-term-frame");
  const title = document.getElementById("inbox-term-title");
  if (!openView || !frame) return;
  inboxTermState.open = {dest: dest.name, name: name, tty: dest.tty};
  inboxTermRemember({dest: dest.name, name: name});
  if (listView) listView.hidden = true;
  openView.hidden = false;
  if (title) title.textContent = name + " on " + dest.name;
  const paneTitle = document.getElementById("inbox-term-pane-title");
  if (paneTitle) paneTitle.textContent = name + " on " + dest.name;
  inboxTermSay("The terminal keeps running on " + dest.name
    + " when this page is closed or the connection drops; it reconnects by itself.");
  frame.src = dest.tty + "?arg=" + encodeURIComponent(name) + "&fontSize=" + inboxTermFont(0);
  // The page restores the terminal it remembers whichever tab is showing; only the
  // Terminals tab gives it the page, so an open terminal never covers the conversation.
  inboxTermMark(inboxViewName === "terminals");
  inboxTermKeysShown();
  inboxTermViewport();
  inboxTermSideRestore();
}

// ── Two terminals side by side ────────────────────────────────────────────────────────
// On a wide window the open terminal can have a second one beside it, each in its own box
// with its own name. The first box is the main one: the key row and Image act on it, and
// Swap exchanges the two. Each box is its own connection to its own tmux session. A window
// that is no longer wide shows the main terminal alone and lets go of the second
// connection; the choice is remembered and comes back when the window is wide again.
const INBOX_TERM_WIDE = "(min-width: 1200px)";

function inboxTermWide() {
  return typeof window !== "undefined" && typeof window.matchMedia === "function"
    && window.matchMedia(INBOX_TERM_WIDE).matches;
}

/** The running terminals other than the main one, as [destination, session name] pairs. */
function inboxTermOthers() {
  const open = inboxTermState.open;
  const others = [];
  for (const dest of inboxTermState.destinations) {
    if (!dest.reachable && dest.reachable !== undefined) continue;
    for (const session of (dest.sessions || [])) {
      if (open && open.dest === dest.name && open.name === session.name) continue;
      others.push([dest, session.name]);
    }
  }
  return others;
}

/** Fill the picker in the bar: offered only when there is another terminal to show. */
function inboxTermSideOptions() {
  const pick = document.getElementById("inbox-term-side-pick");
  if (!pick || typeof pick.appendChild !== "function") return;
  const others = inboxTermState.open ? inboxTermOthers() : [];
  const side = inboxTermState.side;
  while (pick.firstChild) pick.removeChild(pick.firstChild);
  const first = inboxElement("option", "", side ? "One terminal" : "Side by side…");
  first.value = "";
  pick.appendChild(first);
  for (const [dest, name] of others) {
    const option = inboxElement("option", "", name + " on " + dest.name);
    option.value = dest.name + "/" + name;
    pick.appendChild(option);
  }
  pick.value = side ? side.dest + "/" + side.name : "";
  pick.hidden = !others.length;
}

/** Draw the second box as the state says: shown and connected only on a wide window. */
function inboxTermSideDraw() {
  const pane = document.getElementById("inbox-term-side");
  const panes = document.getElementById("inbox-term-panes");
  const frame = document.getElementById("inbox-term-frame-side");
  const title = document.getElementById("inbox-term-side-title");
  const side = inboxTermState.side;
  const shown = Boolean(side && inboxTermState.open && inboxTermWide());
  if (pane) pane.hidden = !shown;
  if (panes && panes.classList) panes.classList.toggle("inbox-term-split", shown);
  if (title) title.textContent = side ? side.name + " on " + side.dest : "";
  if (frame) {
    const want = shown ? side.tty + "?arg=" + encodeURIComponent(side.name)
      + "&fontSize=" + inboxTermFont(0) : "";
    if (!want) {
      // Taking the address away does not unload a frame; an empty page does, and that is
      // what ends the second connection to the destination host.
      if (frame.dataset) frame.dataset.shows = "";
      if (frame.src && frame.src !== "about:blank") frame.src = "about:blank";
    } else if (!frame.dataset || frame.dataset.shows !== want) {
      if (frame.dataset) frame.dataset.shows = want;
      frame.src = want;
    }
  }
  inboxTermSideOptions();
}

function inboxTermSideShow(dest, name) {
  const open = inboxTermState.open;
  if (!open || (open.dest === dest.name && open.name === name)) return;
  inboxTermState.side = {dest: dest.name, name: name, tty: dest.tty};
  inboxTermState.sideLostSince = 0;
  inboxTermRemember({dest: dest.name, name: name}, INBOX_TERM_SIDE_KEY);
  inboxTermSideDraw();
}

function inboxTermSideClose() {
  inboxTermState.side = null;
  inboxTermRemember(null, INBOX_TERM_SIDE_KEY);
  inboxTermSideDraw();
}

/** After the main terminal opens: bring back the second one the operator had beside it. */
function inboxTermSideRestore() {
  const open = inboxTermState.open;
  const held = inboxTermState.side || inboxTermRemembered(INBOX_TERM_SIDE_KEY);
  inboxTermState.side = null;
  if (open && held) {
    const found = inboxTermOthers().find(([dest, name]) => dest.name === held.dest && name === held.name);
    if (found) inboxTermState.side = {dest: found[0].name, name: found[1], tty: found[0].tty};
    else if (inboxTermState.destinations.length) inboxTermRemember(null, INBOX_TERM_SIDE_KEY);
  }
  inboxTermSideDraw();
}

/** Exchange the two boxes, so the key row and Image act on the other terminal. */
function inboxTermSideSwap() {
  const open = inboxTermState.open;
  const side = inboxTermState.side;
  if (!open || !side) return;
  const dest = inboxTermState.destinations.find((item) => item.name === side.dest)
    || {name: side.dest, tty: side.tty};
  inboxTermState.side = {dest: open.dest, name: open.name, tty: open.tty};
  inboxTermRemember({dest: open.dest, name: open.name}, INBOX_TERM_SIDE_KEY);
  inboxTermShow(dest, side.name);
}

/**
 * Whether the web terminal in the frame is connected. It is this app's own page (same origin),
 * so the page can look: no terminal drawn, an answer that is not the terminal at all (the app
 * was restarting, the sign-in lapsed), or ttyd's own "reconnect" notice all mean it is not.
 */
function inboxTermFrameLost(frame) {
  try {
    const doc = frame.contentDocument;
    if (!doc || !doc.body) return true;
    if (doc.readyState !== "complete") return false;
    if (!doc.querySelector(".xterm")) return true;
    const notice = doc.querySelector(".xterm-overlay");
    return Boolean(notice && /reconnect/i.test(notice.textContent || "")
      && notice.getBoundingClientRect().height > 0);
  } catch (error) {
    return true;
  }
}

/**
 * Keep an open terminal attached: after an app release, a restart of the terminal service or
 * of the destination host, a lost signal or a sleeping phone. The terminal itself is on the
 * destination host and is not touched by any of those; only this page's connection to it is,
 * and this brings it back.
 */
async function inboxTermWatch(reason) {
  if (!inboxTermState.open || inboxTermState.watching || inboxViewName !== "terminals") return;
  if (typeof document.hidden === "boolean" && document.hidden) return;
  inboxTermState.watching = true;
  try {
    await inboxTermWatchBox(reason, "open");
    if (inboxTermState.side && inboxTermWide()) await inboxTermWatchBox(reason, "side");
  } finally {
    inboxTermState.watching = false;
  }
}

/** One box of the watch: "open" is the main terminal, "side" the one beside it. */
async function inboxTermWatchBox(reason, box) {
  const shown = inboxTermState[box];
  const frame = document.getElementById(box === "side" ? "inbox-term-frame-side" : "inbox-term-frame");
  const since = box === "side" ? "sideLostSince" : "lostSince";
  if (!shown || !frame) return;
  if (!inboxTermFrameLost(frame)) {
    inboxTermState[since] = 0;
    return;
  }
  // Give ttyd's own 3-second reconnect the first go; step in when it has not managed.
  if (!inboxTermState[since]) inboxTermState[since] = Date.now();
  if (reason !== "now" && Date.now() - inboxTermState[since] < 8000) return;
  const result = await inboxReadOnce(INBOX_TERMINALS_PATH);
  if (inboxTermState[box] !== shown) return;
  if (result.kind === "unauthorised") {
    inboxShowSignIn("Sign in again to go back to the terminal.");
    return;
  }
  if (result.kind !== "ok") return;        // home is not answering yet: try again shortly
  const dest = ((result.body || {}).destinations || []).find((item) => item.name === shown.dest);
  if (!dest || !dest.reachable) return;    // the destination is restarting: keep trying
  if (!(dest.sessions || []).some((item) => item.name === shown.name)) {
    if (box === "side") {
      inboxTermState.destinations = (result.body || {}).destinations || inboxTermState.destinations;
      inboxTermSideClose();
      inboxTermNote("The terminal " + shown.name + " is no longer running on " + shown.dest + ".");
    } else {
      inboxTermClose();
      inboxTermSay("The terminal " + shown.name + " is no longer running on " + shown.dest + ".");
    }
    return;
  }
  inboxTermState[since] = 0;
  const again = shown.tty + "?arg=" + encodeURIComponent(shown.name) + "&r=" + Date.now();
  if (box === "side" && frame.dataset) frame.dataset.shows = again;
  frame.src = again;
}

function inboxTermClose() {
  const listView = document.getElementById("inbox-term-list-view");
  const openView = document.getElementById("inbox-term-open");
  const frame = document.getElementById("inbox-term-frame");
  inboxTermState.open = null;
  inboxTermRemember(null);
  // The second box goes with the main one; which terminal it showed stays remembered.
  inboxTermState.side = null;
  inboxTermSideDraw();
  if (frame) frame.removeAttribute("src");
  if (openView) openView.hidden = true;
  if (listView) listView.hidden = false;
  inboxTermMark(false);
  inboxTermViewport();
  inboxLoadTerminals();
}

function inboxTermWire() {
  if (inboxTermState.wired) return;
  const form = document.getElementById("inbox-term-new");
  if (!form) return;
  inboxTermState.wired = true;
  const nameInput = document.getElementById("inbox-term-name");
  const destSelect = document.getElementById("inbox-term-dest");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const dest = inboxTermState.destinations.find((item) => item.name === destSelect.value);
    if (!dest) return;
    const start = document.getElementById("inbox-term-start").value || "shell";
    let name = String(nameInput.value || "").trim().toLowerCase().replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+/, "").slice(0, 31);
    if (!name) {
      // No name given: the start word and the first free number.
      const taken = new Set((dest.sessions || []).map((item) => item.name));
      let n = 1;
      while (taken.has(start + "-" + n)) n += 1;
      name = start + "-" + n;
    }
    const button = document.getElementById("inbox-term-create");
    if (button) button.disabled = true;
    const result = await inboxTermSend(INBOX_TERMINALS_PATH + "/" + dest.name + "/sessions",
      {name: name, start: start});
    if (button) button.disabled = false;
    if (result.kind !== "ok") {
      inboxTermSay("Not started: " + inboxRefusedSentence(result));
      return;
    }
    nameInput.value = "";
    dest.sessions = (dest.sessions || []).concat([{name: name, start: start}]);
    inboxTermShow(dest, name);
  });
  if (destSelect) destSelect.addEventListener("change", () => inboxTermRender({configured: true}));
  const refresh = document.getElementById("inbox-term-refresh");
  if (refresh) refresh.addEventListener("click", () => inboxLoadTerminals());
  const back = document.getElementById("inbox-term-back");
  if (back) back.addEventListener("click", inboxTermClose);
  const reconnect = document.getElementById("inbox-term-reconnect");
  const frame = document.getElementById("inbox-term-frame");
  const reload = () => {
    const open = inboxTermState.open;
    if (open && frame) frame.src = open.tty + "?arg=" + encodeURIComponent(open.name);
  };
  if (reconnect) reconnect.addEventListener("click", reload);
  if (reconnect) reconnect.addEventListener("click", () => {
    const side = document.getElementById("inbox-term-frame-side");
    if (side && side.dataset) side.dataset.shows = "";
    inboxTermSideDraw();
  });
  const pick = document.getElementById("inbox-term-side-pick");
  if (pick) pick.addEventListener("change", () => {
    const chosen = inboxTermOthers().find(([dest, name]) => dest.name + "/" + name === pick.value);
    if (chosen) inboxTermSideShow(chosen[0], chosen[1]);
    else inboxTermSideClose();
  });
  const sideClose = document.getElementById("inbox-term-side-close");
  if (sideClose) sideClose.addEventListener("click", inboxTermSideClose);
  const sideSwap = document.getElementById("inbox-term-side-swap");
  if (sideSwap) sideSwap.addEventListener("click", inboxTermSideSwap);
  const sideFrame = document.getElementById("inbox-term-frame-side");
  if (sideFrame && typeof sideFrame.addEventListener === "function") {
    sideFrame.addEventListener("load", () => inboxTermHook("side"));
  }
  // A window that becomes wide or stops being wide shows or lets go of the second terminal.
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    const wide = window.matchMedia(INBOX_TERM_WIDE);
    if (wide && typeof wide.addEventListener === "function") {
      wide.addEventListener("change", () => {
        if (inboxTermState.open) inboxTermSideRestore();
      });
    }
  }
  inboxTermWirePhone();
  setInterval(() => inboxTermWatch("tick"), 4000);
  if (typeof window !== "undefined" && window.addEventListener) {
    window.addEventListener("online", () => inboxTermWatch("now"));
    window.addEventListener("pageshow", () => inboxTermWatch("now"));
  }
  if (document.addEventListener) {
    document.addEventListener("visibilitychange", () => inboxTermWatch("now"));
  }
  const keys = document.getElementById("inbox-term-keys");
  if (keys) {
    for (const [label, send] of INBOX_TERM_KEYS) {
      if (typeof keys.appendChild !== "function") break;
      const button = inboxElement("button", "inbox-term-key", label);
      button.type = "button";
      // The terminal keeps the keyboard: a key bar press must not take focus from it.
      button.addEventListener("pointerdown", (event) => event.preventDefault());
      button.addEventListener("click", async () => {
        const open = inboxTermState.open;
        if (!open) return;
        const result = await inboxTermSend(INBOX_TERMINALS_PATH + "/" + open.dest + "/sessions/"
          + open.name + "/keys", {keys: send});
        if (result.kind !== "ok") inboxTermSay("Key not sent: " + inboxRefusedSentence(result));
        if (frame && typeof frame.focus === "function") frame.focus();
      });
      keys.appendChild(button);
    }
  }
}


// ── Terminals on a phone ──────────────────────────────────────────────────────────────
// The key row folds away on any screen; scrolling back, the text size and a pasted image
// live in it. With the on-screen keyboard up the terminal has the whole visible screen.
const INBOX_TERM_KEYS_KEY = "console-terminal-keys";
const INBOX_TERM_FONT_KEY = "console-terminal-font";

function inboxTermNarrow() {
  return typeof window !== "undefined" && typeof window.matchMedia === "function"
    && window.matchMedia("(max-width: 599px)").matches;
}

function inboxTermStored(key) {
  try { return localStorage.getItem(key); } catch (error) { return null; }
}

function inboxTermStore(key, value) {
  try { localStorage.setItem(key, String(value)); } catch (error) { /* not remembered */ }
}

/** Show or fold the key row. Unless the operator chose, it starts folded on a narrow screen. */
function inboxTermKeysShown(set) {
  const keys = document.getElementById("inbox-term-keys");
  const toggle = document.getElementById("inbox-term-keys-toggle");
  if (!keys) return false;
  let shown;
  if (typeof set === "boolean") {
    shown = set;
    inboxTermStore(INBOX_TERM_KEYS_KEY, set ? "1" : "0");
  } else {
    const held = inboxTermStored(INBOX_TERM_KEYS_KEY);
    shown = held === null ? !inboxTermNarrow() : held === "1";
  }
  keys.hidden = !shown;
  if (toggle) {
    toggle.setAttribute("aria-expanded", shown ? "true" : "false");
    toggle.textContent = shown ? "Keys ▴" : "Keys ▾";
  }
  return shown;
}

function inboxTermFont(change) {
  const held = Number(inboxTermStored(INBOX_TERM_FONT_KEY));
  let size = held >= 8 && held <= 28 ? held : (inboxTermNarrow() ? 12 : 14);
  if (change) {
    size = Math.max(8, Math.min(28, size + change));
    inboxTermStore(INBOX_TERM_FONT_KEY, size);
  }
  return size;
}

/** Give the web terminal in the frame the chosen text size, once it has drawn itself. */
function inboxTermApplyFont(tries, box) {
  if (!box && inboxTermState.side) inboxTermApplyFont(0, "side");
  const frame = document.getElementById(box === "side" ? "inbox-term-frame-side" : "inbox-term-frame");
  if (box === "side" && !inboxTermState.side) return;
  let term = null;
  try { term = frame && frame.contentWindow ? frame.contentWindow.term : null; } catch (error) { term = null; }
  if (!term || !term.options) {
    if ((tries || 0) < 25) setTimeout(() => inboxTermApplyFont((tries || 0) + 1, box || "open"), 200);
    return;
  }
  const size = inboxTermFont(0);
  if (term.options.fontSize !== size) {
    term.options.fontSize = size;
    if (typeof term.fit === "function") term.fit();
  }
}

async function inboxTermSendImage(blob, box) {
  const open = box === "side" ? inboxTermState.side : inboxTermState.open;
  if (!open || !blob) return;
  if (blob.size > 10 * 1024 * 1024) {
    inboxTermNote("That image is larger than 10 MB.");
    return;
  }
  inboxTermNote("Sending the image to " + open.dest + "…");
  const result = await inboxRead(INBOX_TERMINALS_PATH + "/" + open.dest + "/sessions/"
    + open.name + "/image", {method: "POST",
    headers: {"Content-Type": blob.type || "application/octet-stream"}, body: blob});
  if (result.kind === "unauthorised") inboxShowSignIn("Sign in again to use the terminals.");
  inboxTermNote(result.kind === "ok" ? "Image saved on " + open.dest + "; its path is typed in the terminal."
    : "Image not sent: " + inboxRefusedSentence(result));
  const frame = document.getElementById(box === "side" ? "inbox-term-frame-side" : "inbox-term-frame");
  if (frame && typeof frame.focus === "function") frame.focus();
}

/**
 * Copying out of a terminal. The terminals run tmux with its mouse on, so a drag selects in tmux,
 * not in the browser, and tmux hands what was selected to the terminal as an OSC 52 sequence.
 * The web terminal (ttyd 1.7.7) has no handler for it and dropped it, so nothing reached the
 * clipboard. This is that handler: the selected text goes to this device's clipboard. Only a
 * write is honoured; a program asking to READ the clipboard ("?") is never answered.
 */
function inboxTermClipboardText(data) {
  const cut = String(data || "").indexOf(";");
  const body = cut < 0 ? "" : String(data).slice(cut + 1);
  if (!body || body === "?" || body.length > 1024 * 1024) return null;
  try {
    const raw = atob(body.replace(/\s+/g, ""));
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
    return new TextDecoder("utf-8").decode(bytes);
  } catch (error) {
    return null;
  }
}

async function inboxTermCopy(text, frame) {
  const places = [];
  try { if (frame && frame.contentWindow) places.push(frame.contentWindow.navigator); } catch (error) { /* top only */ }
  places.push(navigator);
  for (const place of places) {
    if (!place || !place.clipboard || typeof place.clipboard.writeText !== "function") continue;
    try {
      await place.clipboard.writeText(text);
      return true;
    } catch (error) { /* this place may not write now; try the next */ }
  }
  // A browser that refuses the modern call outside a press: the old way, from a hidden field.
  try {
    const doc = frame && frame.contentDocument ? frame.contentDocument : document;
    const field = doc.createElement("textarea");
    field.value = text;
    field.setAttribute("readonly", "");
    field.style.position = "fixed";
    field.style.opacity = "0";
    doc.body.appendChild(field);
    field.select();
    const done = doc.execCommand("copy");
    field.remove();
    return Boolean(done);
  } catch (error) {
    return false;
  }
}

function inboxTermClipboardHook(tries, box) {
  const frame = document.getElementById(box === "side" ? "inbox-term-frame-side" : "inbox-term-frame");
  let term = null;
  try { term = frame && frame.contentWindow ? frame.contentWindow.term : null; } catch (error) { term = null; }
  if (!term || !term.parser || typeof term.parser.registerOscHandler !== "function") {
    if ((tries || 0) < 25) setTimeout(() => inboxTermClipboardHook((tries || 0) + 1, box), 200);
    return;
  }
  if (term.consoleClipboard) return;
  term.consoleClipboard = true;
  term.parser.registerOscHandler(52, (data) => {
    const text = inboxTermClipboardText(data);
    if (text === null) return true;          // a read request or nothing readable: swallowed
    inboxTermCopy(text, frame).then((copied) => {
      if (copied) {
        inboxTermNote("Copied " + text.length + " character" + (text.length === 1 ? "" : "s") + ".");
      } else {
        inboxTermOfferCopy(text, frame);
      }
    });
    return true;
  });
}

/** The browser would not take the text without a press: keep it and offer one button. */
function inboxTermOfferCopy(text, frame) {
  const bar = document.getElementById("inbox-term-bar") || document.getElementById("inbox-term-title");
  if (!bar || !bar.parentNode) return;
  let offer = document.getElementById("inbox-term-copy-offer");
  if (!offer) {
    offer = document.createElement("button");
    offer.id = "inbox-term-copy-offer";
    offer.type = "button";
    offer.className = "inbox-secondary inbox-term-copy-offer";
    bar.parentNode.insertBefore(offer, bar.nextSibling);
  }
  offer.textContent = "Copy the " + text.length + " selected characters";
  offer.hidden = false;
  offer.onclick = async () => {
    const copied = await inboxTermCopy(text, null);
    offer.hidden = true;
    inboxTermNote(copied ? "Copied." : "This browser will not let the page write the clipboard.");
    if (frame && typeof frame.focus === "function") frame.focus();
  };
}

/** One short sentence in the terminal's title for a few seconds; the status line is hidden there. */
function inboxTermNote(sentence) {
  const title = document.getElementById("inbox-term-title");
  const open = inboxTermState.open;
  if (!title || !open) return;
  title.textContent = sentence;
  clearTimeout(inboxTermState.noteTimer);
  inboxTermState.noteTimer = setTimeout(() => {
    if (inboxTermState.open === open) title.textContent = open.name + " on " + open.dest;
  }, 5000);
}

/** The image on this device's clipboard, the way Alt+V gives it to a coding agent on the
    destination host itself. */
async function inboxTermPasteClipboard(box) {
  const frame = document.getElementById(box === "side" ? "inbox-term-frame-side" : "inbox-term-frame");
  const places = [];
  try { if (frame && frame.contentWindow) places.push(frame.contentWindow.navigator); } catch (error) { /* top only */ }
  places.push(navigator);
  for (const place of places) {
    if (!place || !place.clipboard || typeof place.clipboard.read !== "function") continue;
    try {
      const items = await place.clipboard.read();
      for (const item of items) {
        const type = (item.types || []).find((name) => /^image\//.test(name));
        if (type) {
          await inboxTermSendImage(await item.getType(type), box);
          return;
        }
      }
      inboxTermNote("There is no image on the clipboard.");
      return;
    } catch (error) { /* this place may not read the clipboard; try the next */ }
  }
  inboxTermNote("This browser will not let the page read the clipboard; use Image to pick a file.");
}

/** What the page adds inside the web terminal once it has loaded (it is this app's own page). */
function inboxTermHook(which) {
  const box = which === "side" ? "side" : "open";
  const frame = document.getElementById(box === "side" ? "inbox-term-frame-side" : "inbox-term-frame");
  let doc = null;
  try { doc = frame ? frame.contentDocument : null; } catch (error) { doc = null; }
  if (!doc || !doc.body || doc.consoleHooked) return;
  doc.consoleHooked = true;
  inboxTermApplyFont(0, box);
  inboxTermClipboardHook(0, box);
  // Ctrl+V with an image on the clipboard, and Alt+V, the key a coding agent on the
  // destination host uses for the same thing.
  doc.addEventListener("paste", (event) => {
    const items = event.clipboardData ? Array.from(event.clipboardData.items || []) : [];
    const picture = items.find((item) => item.kind === "file" && /^image\//.test(item.type));
    if (!picture) return;
    event.preventDefault();
    event.stopPropagation();
    inboxTermSendImage(picture.getAsFile(), box);
  }, true);
  doc.addEventListener("keydown", (event) => {
    if (event.altKey && !event.ctrlKey && !event.metaKey && String(event.key).toLowerCase() === "v") {
      event.preventDefault();
      event.stopPropagation();
      inboxTermPasteClipboard(box);
    }
  }, true);
  // A swipe scrolls back: tmux takes the wheel (its mouse mode is on), so a finger's travel
  // becomes wheel steps on the terminal itself.
  let lastY = null;
  let travelled = 0;
  doc.addEventListener("touchstart", (event) => {
    lastY = event.touches.length === 1 ? event.touches[0].clientY : null;
    travelled = 0;
  }, {passive: true});
  doc.addEventListener("touchmove", (event) => {
    if (lastY === null || event.touches.length !== 1) return;
    const touch = event.touches[0];
    travelled += touch.clientY - lastY;
    lastY = touch.clientY;
    const target = doc.querySelector(".xterm-screen") || doc.querySelector(".xterm");
    const Wheel = frame.contentWindow.WheelEvent;
    while (target && Wheel && Math.abs(travelled) >= 28) {
      const up = travelled > 0;
      travelled += up ? -28 : 28;
      target.dispatchEvent(new Wheel("wheel", {deltaY: up ? -60 : 60, deltaMode: 0,
        clientX: touch.clientX, clientY: touch.clientY, bubbles: true, cancelable: true}));
    }
    // The finger scrolls the terminal and nothing else: without this an iPad also drags
    // the whole page under its keyboard bar.
    if (event.cancelable !== false) event.preventDefault();
  }, {passive: false});
}

/** With the on-screen keyboard up, the terminal is exactly what is still visible. */
function inboxTermViewport() {
  const root = document.documentElement;
  const body = document.body;
  if (!root || !root.style || !body || !body.classList) return;
  const view = typeof window !== "undefined" ? window.visualViewport : null;
  const visible = view && Number(view.height) > 0 ? Math.round(Number(view.height)) : 0;
  const page = typeof window !== "undefined" ? Math.round(Number(window.innerHeight)) : 0;
  const open = Boolean(inboxTermState.open) && inboxViewName === "terminals";
  if (open && visible && page && visible < page - 1) {
    // Something covers part of the screen: the on-screen keyboard, or the small bar an iPad
    // keeps at the bottom while a keyboard is attached. The page is then exactly the part
    // still visible, and it follows that part when the browser lets the screen be dragged
    // under the bar, so the terminal neither moves nor changes size.
    const top = view && Number(view.offsetTop) > 0 ? Math.round(Number(view.offsetTop)) : 0;
    root.style.setProperty("--term-height", visible + "px");
    root.style.setProperty("--term-top", top + "px");
    body.classList.add("term-pinned");
    body.classList.toggle("term-typing", visible < page - 120);
    if (typeof window.scrollTo === "function") window.scrollTo(0, 0);
  } else {
    if (typeof root.style.removeProperty === "function") {
      root.style.removeProperty("--term-height");
      root.style.removeProperty("--term-top");
    }
    body.classList.remove("term-pinned");
    body.classList.remove("term-typing");
  }
}

/** A drag or a wheel on the page around an open terminal moves nothing: the page has no
    scroll there, and a browser that drags the whole screen anyway (an iPad with the keyboard
    bar showing) would slide the terminal out from under the finger. A control that scrolls
    by itself (a list of choices, a text box) keeps its own drag, and so does anything that
    is pressed: a finger never lands perfectly still, and a phone that is told the small
    movement inside a press was refused does not deliver the press (the Keys, Reconnect and
    back buttons sit outside the key row and were all covered by this). */
function inboxTermHoldStill(event) {
  if (!inboxTermState.open || inboxViewName !== "terminals") return;
  if (!event || event.cancelable === false) return;
  const target = event.target;
  if (target && typeof target.closest === "function"
      && target.closest("button, a, label, select, input, textarea, .inbox-term-keys")) return;
  if (typeof event.preventDefault === "function") event.preventDefault();
}

function inboxTermWirePhone() {
  const keys = document.getElementById("inbox-term-keys");
  const toggle = document.getElementById("inbox-term-keys-toggle");
  const frame = document.getElementById("inbox-term-frame");
  const file = document.getElementById("inbox-term-file");
  if (!keys || !frame) return;
  const extra = (label, title, run) => {
    const button = inboxElement("button", "inbox-term-key inbox-term-tool", label);
    button.type = "button";
    button.title = title;
    button.setAttribute("aria-label", title);
    button.addEventListener("pointerdown", (event) => event.preventDefault());
    button.addEventListener("click", run);
    keys.appendChild(button);
  };
  // A scroll press that did not reach the terminal says so, like a key that was not sent:
  // before, a refusal or a lost connection here looked exactly like a press that did nothing.
  const scroll = (key) => async () => {
    const open = inboxTermState.open;
    if (!open) return;
    const result = await inboxTermSend(INBOX_TERMINALS_PATH + "/" + open.dest + "/sessions/"
      + open.name + "/keys", {keys: [key]});
    if (result.kind !== "ok") inboxTermSay("Not scrolled: " + inboxRefusedSentence(result));
    if (typeof frame.focus === "function") frame.focus();
  };
  extra("⇞", "Scroll back half a page", scroll("ScrollUp"));
  extra("⇟", "Scroll forward half a page", scroll("ScrollDown"));
  extra("⤓", "Back to the live screen", scroll("ScrollEnd"));
  extra("A−", "Smaller text", () => { inboxTermFont(-1); inboxTermApplyFont(0); });
  extra("A+", "Larger text", () => { inboxTermFont(1); inboxTermApplyFont(0); });
  extra("Image", "Send an image to the terminal (Alt+V pastes the one on the clipboard)", () => {
    if (file && typeof file.click === "function") file.click();
  });
  if (file) {
    file.addEventListener("change", () => {
      const picked = file.files && file.files[0];
      file.value = "";
      if (picked) inboxTermSendImage(picked);
    });
  }
  if (toggle) toggle.addEventListener("click", () => {
    const shown = inboxTermKeysShown(keys.hidden);
    inboxNote("Keys pressed: the row is " + (shown ? "shown" : "folded") + ", holding "
      + (keys.children ? keys.children.length : 0) + " keys");
  });
  inboxTermKeysShown();
  frame.addEventListener("load", () => inboxTermHook("open"));
  if (typeof window !== "undefined" && window.visualViewport
      && typeof window.visualViewport.addEventListener === "function") {
    window.visualViewport.addEventListener("resize", inboxTermViewport);
    window.visualViewport.addEventListener("scroll", inboxTermViewport);
  }
  if (typeof document.addEventListener === "function") {
    document.addEventListener("touchmove", inboxTermHoldStill, {passive: false});
    document.addEventListener("wheel", inboxTermHoldStill, {passive: false});
  }
}

/* ── what this screen is, and a phone that is partly closed ─────────────────
   Some facts are only on the operator's phone: what the browser reports when the phone is
   bent, and an error at start-up that nothing showed. So the page keeps the errors it meets and can say what
   it is running on, in a "This screen" card on the Push tab: something to screenshot.

   A partly closed phone does not change the size of the window, so no width or height rule can
   see it. The browser says so in two other ways, both of which a page may only ask about:
   the posture (`navigator.devicePosture`, `(device-posture: folded)`) and the segments the
   fold divides the window into (`window.viewport.segments`, `(vertical-viewport-segments: 2)`).
   Safari 27.1 has both behind feature flags, off by default. Where they answer, and the two
   halves are one above the other, the page keeps itself in the upper half, the half that
   stands up like a laptop's screen, and puts the tabs at the top of the lower half; nothing
   lies across the bend. With the on-screen keyboard up the page is already only what is
   visible above it, so the arrangement steps aside until the keyboard goes. */
const inboxFold = {on: false, top: 0, low: 0, why: "not asked yet", wired: false};
const inboxProblems = [];            // errors this page met since it opened, newest last
const inboxNotes = [];               // what a few presses did, for the readout

function inboxClock() {
  try { return new Date().toISOString().slice(11, 19) + "Z"; } catch (_) { return ""; }
}

function inboxNote(sentence) {
  inboxNotes.push(inboxClock() + " " + String(sentence).slice(0, 200));
  while (inboxNotes.length > 8) inboxNotes.shift();
}

function inboxProblem(kind, what) {
  let text = "";
  try {
    text = what && what.stack ? String(what.stack).split("\n").slice(0, 3).join(" | ")
      : String((what && what.message) || what || "unknown");
  } catch (_) { text = "unreadable"; }
  inboxProblems.push(inboxClock() + " " + kind + ": " + text.slice(0, 300));
  while (inboxProblems.length > 8) inboxProblems.shift();
}

if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("error", (event) => {
    inboxProblem("error", (event && (event.error || event.message)) || "unknown");
  });
  window.addEventListener("unhandledrejection", (event) => {
    inboxProblem("promise", event && event.reason);
  });
}

function inboxMedia(query) {
  try {
    return typeof window.matchMedia === "function" && window.matchMedia(query).matches === true;
  } catch (_) { return false; }
}

/** What the browser says about a fold, read fresh: never kept from an earlier moment. */
function inboxFoldRead() {
  const out = {on: false, top: 0, low: 0, why: "", posture: "", segments: null};
  if (typeof window === "undefined") { out.why = "no window"; return out; }
  try {
    out.posture = navigator.devicePosture ? String(navigator.devicePosture.type || "") : "";
  } catch (_) { out.posture = ""; }
  try {
    const list = window.viewport && window.viewport.segments;
    if (list && list.length) {
      out.segments = Array.from(list).map((box) => ({
        left: Math.round(box.left), top: Math.round(box.top),
        width: Math.round(box.width), height: Math.round(box.height)}));
    }
  } catch (_) { out.segments = null; }
  const height = Math.round(Number(window.innerHeight)) || 0;
  const width = Math.round(Number(window.innerWidth)) || 0;
  const folded = out.posture === "folded" || inboxMedia("(device-posture: folded)");
  const two = out.segments && out.segments.length === 2 ? out.segments : null;
  const stacked = two ? two[1].top >= two[0].top + two[0].height - 1 && two[1].top > 0
    : inboxMedia("(vertical-viewport-segments: 2)");
  const beside = two ? two[1].left >= two[0].left + two[0].width - 1 && two[1].left > 0
    : inboxMedia("(horizontal-viewport-segments: 2)");
  if (!folded && !stacked) {
    out.why = out.posture || two || beside ? "open flat, or folded like a book"
      : "this browser does not report a fold";
    return out;
  }
  if (beside && !stacked) { out.why = "folded like a book: the halves are side by side"; return out; }
  // Folded, and no segments to say which way: the bend runs across a window wider than tall.
  if (!stacked && !(width > height)) { out.why = "folded, in a window taller than wide"; return out; }
  const view = window.visualViewport;
  const visible = view && Number(view.height) > 0 ? Math.round(Number(view.height)) : height;
  if (height && visible < height - 120) { out.why = "the keyboard is up"; return out; }
  out.top = two && stacked ? two[0].top + two[0].height : Math.round(height / 2);
  out.low = two && stacked ? two[1].top : out.top;
  if (!(out.top >= 160)) { out.why = "the upper half is too small to hold the page"; return out; }
  out.on = true;
  out.why = two && stacked ? "folded like a laptop (the browser gave the two halves)"
    : "folded like a laptop (the halves are taken as equal)";
  return out;
}

function inboxFoldApply() {
  const now = inboxFoldRead();
  const root = typeof document !== "undefined" ? document.documentElement : null;
  inboxFold.why = now.why;
  if (!root || !root.classList || !root.style) return now;
  const changed = now.on !== inboxFold.on || now.top !== inboxFold.top || now.low !== inboxFold.low;
  inboxFold.on = now.on;
  inboxFold.top = now.top;
  inboxFold.low = now.low;
  if (!changed) return now;
  root.classList.toggle("fold-laptop", now.on);
  if (now.on && typeof root.style.setProperty === "function") {
    root.style.setProperty("--fold-top", now.top + "px");
    root.style.setProperty("--fold-low", now.low + "px");
  } else if (typeof root.style.removeProperty === "function") {
    root.style.removeProperty("--fold-top");
    root.style.removeProperty("--fold-low");
  }
  inboxNote("fold arrangement " + (now.on ? "on, upper half " + now.top + " px" : "off") + ": " + now.why);
  return now;
}

function inboxFoldWire() {
  if (inboxFold.wired || typeof window === "undefined") return;
  inboxFold.wired = true;
  const again = () => inboxFoldApply();
  try {
    if (navigator.devicePosture && typeof navigator.devicePosture.addEventListener === "function") {
      navigator.devicePosture.addEventListener("change", again);
    }
  } catch (_) { /* no posture to follow */ }
  if (typeof window.addEventListener === "function") {
    window.addEventListener("resize", again);
    window.addEventListener("orientationchange", again);
  }
  if (window.visualViewport && typeof window.visualViewport.addEventListener === "function") {
    window.visualViewport.addEventListener("resize", again);
  }
  for (const query of ["(device-posture: folded)", "(vertical-viewport-segments: 2)",
    "(horizontal-viewport-segments: 2)"]) {
    try {
      const watch = typeof window.matchMedia === "function" ? window.matchMedia(query) : null;
      if (watch && typeof watch.addEventListener === "function") watch.addEventListener("change", again);
    } catch (_) { /* a query this browser does not know never changes */ }
  }
  again();
}

/** Every line of the "This screen" card. Numbers and names only: nothing of the operator's. */
function inboxFactsLines() {
  const lines = [];
  const say = (label, value) => lines.push(label + ": " + value);
  const fold = inboxFoldRead();
  try {
    const view = window.visualViewport;
    say("window", Math.round(window.innerWidth) + " x " + Math.round(window.innerHeight)
      + (view ? "; visible " + Math.round(view.width) + " x " + Math.round(view.height)
        + " at " + Math.round(view.offsetLeft) + "," + Math.round(view.offsetTop) : ""));
    say("screen", (window.screen ? window.screen.width + " x " + window.screen.height : "?")
      + ", pixel ratio " + (window.devicePixelRatio || "?"));
    say("opened as", (inboxMedia("(display-mode: standalone)") || navigator.standalone === true)
      ? "Home Screen app" : "browser tab");
    say("pointer", (inboxMedia("(pointer: coarse)") ? "finger" : "mouse or pen")
      + (inboxMedia("(hover: hover)") ? ", can hover" : ", cannot hover")
      + ", touch points " + (navigator.maxTouchPoints || 0));
  } catch (_) { say("window", "could not be read"); }
  say("posture", fold.posture ? "\"" + fold.posture + "\"" : "not reported (navigator.devicePosture is "
    + (typeof navigator !== "undefined" && navigator.devicePosture ? "there" : "missing") + ")");
  say("segments", fold.segments ? fold.segments.map((box) => box.width + " x " + box.height
    + " at " + box.left + "," + box.top).join("  |  ") : "not reported (window.viewport.segments is missing)");
  say("css sees", ["(device-posture: folded)", "(vertical-viewport-segments: 2)",
    "(horizontal-viewport-segments: 2)"].map((query) => query + " " + (inboxMedia(query) ? "yes" : "no"))
    .join(", "));
  say("fold arrangement", (inboxFold.on ? "ON, page held to the upper " + inboxFold.top + " px" : "off")
    + " (" + fold.why + ")");
  say("tab", inboxViewName + (inboxTermState.open ? "; terminal open: " + inboxTermState.open.name : ""));
  const keys = document.getElementById("inbox-term-keys");
  const toggle = document.getElementById("inbox-term-keys-toggle");
  say("terminal keys", keys ? (keys.children ? keys.children.length : 0) + " keys, row "
    + (keys.hidden ? "folded" : "shown") + ", page wired: " + (inboxTermState.wired ? "yes" : "not yet")
    + ", Keys button " + (toggle ? "there" : "missing") : "no terminal page here");
  say("errors since the page opened", inboxProblems.length ? "" : "none");
  for (const line of inboxProblems) lines.push("  " + line);
  if (inboxNotes.length) {
    lines.push("recent:");
    for (const line of inboxNotes) lines.push("  " + line);
  }
  try { say("browser", String(navigator.userAgent || "").slice(0, 220)); } catch (_) { /* none */ }
  return lines;
}

function inboxFactsBuild() {
  const main = typeof document !== "undefined" ? document.querySelector("main") : null;
  if (!main || typeof main.appendChild !== "function" || document.getElementById("screen-facts")) return;
  const card = inboxElement("div", "card");
  card.id = "screen-facts-card";
  card.hidden = true;                       // a Push view card: shown with that tab
  card.appendChild(inboxElement("h2", null, "This screen"));
  card.appendChild(inboxElement("p", "muted",
    "What the app can tell about the screen it is on, and any error it met since it opened."
    + " When something looks wrong, a screenshot of this card says why. It reads again every"
    + " second while it is on screen."));
  const facts = inboxElement("pre", "screen-facts");
  facts.id = "screen-facts";
  card.appendChild(facts);
  main.appendChild(card);
  const draw = () => {
    if (card.hidden || (typeof document.visibilityState === "string"
        && document.visibilityState !== "visible")) return;
    facts.textContent = inboxFactsLines().join("\n");
  };
  if (typeof setInterval === "function") {
    const tick = setInterval(draw, 1000);
    if (tick && typeof tick.unref === "function") tick.unref();
  }
}

/* ── Settings ────────────────────────────────────────────────────
   One place for how the app looks, what Chat shows, what the assistant is asked to follow, and what
   the server was started with. The cards stand in the tab that used to be called Push, above
   the notification cards that were already there, so nothing moved to a third screen.

   Each card says how far a change reaches, because one "Save" that quietly means "this phone
   only" is how a settings page misleads:
     Everywhere   saved at home, in force on every device at its next read;
     This device  kept in this browser only;
     Next message sent to the assistant with each Chat message from the next one on;
     Server       read-only here: changed where the server is started, and the card says where. */

const INBOX_SETTINGS_PATH = "/api/service-jobs/settings";
const inboxSettings = {view: null, prefs: null, reading: false, built: false, note: ""};

/** The operator's preferences as home holds them; adopted by the colours and by Chat's switches. */
async function inboxPrefsRead() {
  const result = await inboxReadOnce(INBOX_SETTINGS_PATH + "/prefs");
  if (result.kind !== "ok" || !result.body || !result.body.prefs) return null;
  const prefs = result.body.prefs;
  if (result.body.rev === 0) {
    // Nothing was ever saved at home: this device's own Chat switches are the operator's choice
    // so far, so they are kept and sent home once, not replaced by the defaults.
    const seed = {};
    try {
      if (window.localStorage.getItem("console-chat-show-tools") === "1") seed.show_tools = true;
      if (window.localStorage.getItem("console-chat-show-reasoning") === "1") seed.show_reasoning = true;
    } catch (error) { /* a refused store has nothing to keep */ }
    if (Object.keys(seed).length) {
      const kept = await inboxReadOnce(INBOX_SETTINGS_PATH + "/prefs", {method: "POST",
        headers: {"Content-Type": "application/json"}, body: JSON.stringify(seed)});
      if (kept.kind === "ok" && kept.body && kept.body.prefs) {
        inboxPrefsAdopt(kept.body.prefs);
        return kept.body.prefs;
      }
      Object.assign(prefs, seed);
    }
  }
  inboxPrefsAdopt(prefs);
  return prefs;
}

function inboxPrefsAdopt(prefs) {
  inboxSettings.prefs = prefs;
  if (typeof window !== "undefined" && typeof window.consoleThemeApply === "function") {
    window.consoleThemeApply(prefs, true);
  }
  if (typeof window !== "undefined" && typeof window.chatTraceAdoptPrefs === "function") {
    window.chatTraceAdoptPrefs(prefs);
  }
}

/** Save one or more preferences at home. The page already shows the choice; a refusal says so. */
async function inboxPrefsSave(change) {
  const result = await inboxRead(INBOX_SETTINGS_PATH + "/prefs", {method: "POST",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(change)});
  if (result.kind === "ok" && result.body && result.body.prefs) {
    inboxPrefsAdopt(result.body.prefs);
    inboxSettingsSay("Saved. In force on every device you are signed in on.");
  } else if (result.kind === "unauthorised") {
    inboxSettingsSay("Not saved: sign in again (Needs you tab).");
  } else {
    inboxSettingsSay("Not saved: " + inboxRefusedSentence(result));
  }
  inboxSettingsDraw();
  return result.kind === "ok";
}

function inboxSettingsSay(sentence) {
  inboxSettings.note = sentence;
  const node = document.getElementById("settings-note");
  if (node) node.textContent = sentence;
}

function inboxSettingsCard(id, title, reach, lead) {
  const card = inboxElement("div", "card settings-card");
  card.id = id;
  card.hidden = true;                        // a Settings view card: shown with that tab
  const head = inboxElement("div", "settings-head");
  head.appendChild(inboxElement("h2", null, title));
  head.appendChild(inboxElement("span", "settings-reach", reach));
  card.appendChild(head);
  if (lead) card.appendChild(inboxElement("p", "muted", lead));
  const body = inboxElement("div", "settings-body");
  body.id = id + "-body";
  card.appendChild(body);
  return card;
}

function inboxSettingsBuild() {
  const main = typeof document !== "undefined" ? document.querySelector("main") : null;
  if (!main || typeof main.insertBefore !== "function" || inboxSettings.built) return;
  inboxSettings.built = true;
  const cards = [
    inboxSettingsCard("settings-look", "Appearance", "Everywhere",
      "Light, dark, or whatever this device is set to; and the app's own colour. The colours"
      + " that mean something (red, amber, green, and blue for working) do not change."),
    inboxSettingsCard("settings-chat", "Chat", "Everywhere",
      ("What a turn shows under your message once " + assistantName() + " has worked on it.")),
    inboxSettingsCard("settings-follow", ("What " + assistantName() + " follows"), "Next message",
      ("Requirements you set here are sent to " + assistantName() + " with every Chat message, from the next")
      + " one on. They are preferences about how it answers and works. They cannot widen what"
      + " it may do: its approval prompts, its tool permissions and the installation's rules are"
      + " enforced elsewhere and win when they conflict; when two of these conflict it follows"
      + " the later one and says so. They apply to Chat in this app, not to its scheduled work."),
    inboxSettingsCard("settings-review", "Layout review", "For the next change",
      "Mark what is the wrong size or in the wrong place, on this screen. Press Start marking,"
      + " then tap anything in the app: it is picked instead of pressed, and you say what is"
      + " wrong with it. Use the app pauses marking so you can go to another tab. Nothing"
      + " changes in the app; the notes are the list the next layout change is made from."),
    inboxSettingsCard("settings-device", "This device", "This device",
      "Kept in this browser only, and not secret. Clearing one puts it back to its default here."),
    inboxSettingsCard("settings-server", "Server", "Read-only",
      "What the app was started with. Each is changed where the server is started, so there is"
      + " no switch for it here."),
  ];
  // The first of the shell's own cards, a child of <main>: the tabs' views hold cards too.
  const first = Array.from(main.children || []).find((node) => node.classList
    && node.classList.contains("card")) || null;
  const note = inboxElement("p", "muted settings-note");
  note.id = "settings-note";
  note.setAttribute("role", "status");
  cards[0].appendChild(note);
  for (const card of cards) main.insertBefore(card, first);
  inboxSettingsDraw();
}

function inboxSettingsChoice(label, name, options, current, words) {
  const group = inboxElement("div", "settings-choice");
  group.setAttribute("role", "radiogroup");
  group.setAttribute("aria-label", label);
  group.appendChild(inboxElement("span", "settings-label", label));
  const row = inboxElement("div", "settings-options");
  for (const option of options) {
    const button = inboxElement("button", "settings-option settings-option-" + name + "-" + option,
      (words && words[option]) || option);
    button.type = "button";
    button.setAttribute("role", "radio");
    button.setAttribute("aria-checked", option === current ? "true" : "false");
    button.addEventListener("click", () => {
      const change = {};
      change[name] = option;
      // Shown at once; home is told, and a refusal puts the old choice back.
      inboxPrefsAdopt(Object.assign({}, inboxSettings.prefs || {}, change));
      inboxSettingsDraw();
      inboxPrefsSave(change);
    });
    row.appendChild(button);
  }
  group.appendChild(row);
  return group;
}

function inboxSettingsSwitch(label, name, on, shown, absentWhy) {
  const row = inboxElement("div", "settings-switch");
  row.appendChild(inboxElement("span", "settings-label", label));
  if (!shown) {
    row.appendChild(inboxElement("span", "muted", absentWhy));
    return row;
  }
  const button = inboxElement("button", "settings-option", on ? "On" : "Off");
  button.type = "button";
  button.setAttribute("role", "switch");
  button.setAttribute("aria-checked", on ? "true" : "false");
  button.setAttribute("aria-label", label);
  button.addEventListener("click", () => {
    const change = {};
    change[name] = !on;
    inboxPrefsAdopt(Object.assign({}, inboxSettings.prefs || {}, change));
    inboxSettingsDraw();
    inboxPrefsSave(change);
  });
  row.appendChild(button);
  return row;
}

function inboxSettingsEmpty(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
  return node;
}

const INBOX_DEVICE_KEYS = [
  ["lo-console.theme", "The appearance last read from home, so the first paint is right"],
  ["console-chat-show-tools", "Chat: tool calls shown (a copy of the choice above)"],
  ["console-chat-show-reasoning", "Chat: reasoning shown (a copy of the choice above)"],
  ["console-chat-draft", "Chat: the message you were typing"],
  ["console-chat-pending", "Chat: messages typed while home could not be reached"],
  ["console-chat-live-dismissed", "Chat: activity lines you closed"],
  ["console-chat-live-last", "Chat: the last activity line seen"],
  ["console-terminal-open", "Terminals: the terminal that was open"],
  ["console-terminal-side", "Terminals: the second terminal beside it"],
  ["console-terminal-keys", "Terminals: whether the key row is shown"],
  ["console-terminal-font", "Terminals: text size on this screen"],
];

function inboxSettingsDraw() {
  if (!inboxSettings.built) return;
  const prefs = inboxSettings.prefs || (typeof window !== "undefined" && window.consoleThemeHeld
    ? window.consoleThemeHeld() : {}) || {};
  const view = inboxSettings.view;
  const look = inboxSettingsEmpty(document.getElementById("settings-look-body"));
  if (look) {
    look.appendChild(inboxSettingsChoice("Light or dark", "mode", ["system", "light", "dark"],
      prefs.mode || "system", {system: "Follow this device", light: "Light", dark: "Dark"}));
    look.appendChild(inboxSettingsChoice("Colour", "accent",
      ["blue", "teal", "violet", "graphite"], prefs.accent || "blue",
      {blue: "Blue", teal: "Teal", violet: "Violet", graphite: "Graphite"}));
  }
  const chat = inboxSettingsEmpty(document.getElementById("settings-chat-body"));
  if (chat) {
    const server = view ? view.server || [] : [];
    const on = (name) => server.some((row) => row.name === name && row.value === true);
    const known = Boolean(view);
    chat.appendChild(inboxSettingsSwitch(("Show what " + assistantName() + "'s tools did"), "show_tools",
      prefs.show_tools === true, !known || on("LO_CONSOLE_CHAT_TRACE_ENABLED"),
      "Off on the server (see Server below)."));
    chat.appendChild(inboxSettingsSwitch("Show the model's reasoning", "show_reasoning",
      prefs.show_reasoning === true, !known || on("LO_CONSOLE_CHAT_REASONING_ENABLED"),
      "Off on the server (see Server below)."));
  }
  inboxSettingsDrawFollow(view);
  inboxSettingsDrawReview(view);
  const device = inboxSettingsEmpty(document.getElementById("settings-device-body"));
  if (device) {
    let store = null;
    try { store = window.localStorage; } catch (error) { store = null; }
    const list = inboxElement("ul", "settings-list");
    for (const [key, what] of INBOX_DEVICE_KEYS) {
      let held = null;
      try { held = store ? store.getItem(key) : null; } catch (error) { held = null; }
      const item = inboxElement("li", "settings-row");
      const text = inboxElement("span", "settings-row-text");
      text.appendChild(inboxElement("span", null, what));
      text.appendChild(inboxElement("span", "muted", held === null ? "not set"
        : "set, " + held.length + " character" + (held.length === 1 ? "" : "s")));
      item.appendChild(text);
      if (held !== null) {
        const clear = inboxElement("button", "inbox-secondary settings-clear", "Clear");
        clear.type = "button";
        clear.setAttribute("aria-label", "Clear: " + what);
        clear.addEventListener("click", () => {
          try { store.removeItem(key); } catch (error) { /* nothing to clear */ }
          inboxSettingsDraw();
        });
        item.appendChild(clear);
      }
      list.appendChild(item);
    }
    device.appendChild(list);
  }
  const serverBody = inboxSettingsEmpty(document.getElementById("settings-server-body"));
  if (serverBody) {
    if (!view) {
      serverBody.appendChild(inboxElement("p", "muted", inboxSettings.reading
        ? "Reading…" : "Sign in (Needs you tab) to read this."));
    } else {
      const list = inboxElement("ul", "settings-list");
      for (const row of view.server || []) {
        const item = inboxElement("li", "settings-row");
        const text = inboxElement("span", "settings-row-text");
        text.appendChild(inboxElement("span", null, String(row.label || row.name)));
        text.appendChild(inboxElement("span", "muted settings-mono", String(row.name)
          + " · " + String(row.where || "")));
        item.appendChild(text);
        const value = row.value === true ? "On" : row.value === false ? "Off" : String(row.value);
        item.appendChild(inboxElement("span", "settings-value settings-value-"
          + (row.value === true ? "on" : row.value === false ? "off" : "text"), value));
        list.appendChild(item);
      }
      serverBody.appendChild(list);
    }
  }
  const note = document.getElementById("settings-note");
  if (note) note.textContent = inboxSettings.note;
}

function inboxSettingsDrawFollow(view) {
  const body = inboxSettingsEmpty(document.getElementById("settings-follow-body"));
  if (!body) return;
  if (!view) {
    body.appendChild(inboxElement("p", "muted", inboxSettings.reading
      ? "Reading…" : "Sign in (Needs you tab) to read and change this."));
    return;
  }
  const limits = view.limits || {requirements: 12, chars: 280};
  const send = async (path, payload) => {
    const result = await inboxRead(INBOX_SETTINGS_PATH + path, {method: "POST",
      headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload)});
    if (result.kind === "ok") {
      inboxSettings.view = result.body;
      inboxSettingsSay(("Saved. " + assistantName() + " gets it with your next Chat message."));
    } else {
      inboxSettingsSay("Not saved: " + (result.kind === "unauthorised"
        ? "sign in again (Needs you tab)." : inboxRefusedSentence(result)));
    }
    inboxSettingsDraw();
    return result.kind === "ok";
  };
  const list = inboxElement("ol", "settings-list settings-requirements");
  for (const item of view.requirements || []) {
    const row = inboxElement("li", "settings-row settings-requirement"
      + (item.on ? "" : " settings-requirement-off"));
    const field = inboxElement("textarea", "settings-text");
    field.value = item.text;
    field.rows = 2;
    field.maxLength = limits.chars;
    field.setAttribute("aria-label", "Requirement");
    row.appendChild(field);
    const actions = inboxElement("div", "settings-actions");
    const save = inboxElement("button", "inbox-secondary", "Save");
    save.type = "button";
    save.addEventListener("click", () => send("/requirements/" + item.id, {text: field.value}));
    const toggle = inboxElement("button", "inbox-secondary", item.on ? "Switch off" : "Switch on");
    toggle.type = "button";
    toggle.addEventListener("click", () => send("/requirements/" + item.id, {on: !item.on}));
    const remove = inboxElement("button", "inbox-secondary", "Remove");
    remove.type = "button";
    remove.addEventListener("click", () => {
      // Asked twice on the same button, like ending a terminal: never by one tap.
      if (remove.dataset.sure !== "1") {
        remove.dataset.sure = "1";
        remove.textContent = "Remove it?";
        setTimeout(() => { remove.dataset.sure = ""; remove.textContent = "Remove"; }, 4000);
        return;
      }
      send("/requirements/" + item.id, {remove: true});
    });
    actions.appendChild(save);
    actions.appendChild(toggle);
    actions.appendChild(remove);
    row.appendChild(actions);
    if (!item.on) row.appendChild(inboxElement("span", "muted", ("Switched off: not sent to " + assistantName() + ".")));
    list.appendChild(row);
  }
  if ((view.requirements || []).length) body.appendChild(list);
  else body.appendChild(inboxElement("p", "muted", ("No requirement is set. " + assistantName() + " gets your messages as they are.")));
  if ((view.requirements || []).length < limits.requirements) {
    const form = inboxElement("form", "settings-add");
    const field = inboxElement("textarea", "settings-text");
    field.rows = 2;
    field.maxLength = limits.chars;
    field.placeholder = "For example: answer in British English; lead with the result.";
    field.setAttribute("aria-label", "A new requirement");
    const add = inboxElement("button", "inbox-secondary", "Add requirement");
    add.type = "submit";
    form.appendChild(field);
    form.appendChild(add);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (field.value.trim()) send("/requirements", {text: field.value});
    });
    body.appendChild(form);
  }
  body.appendChild(inboxElement("p", "muted", (view.requirements || []).length + " of "
    + limits.requirements + " used; each up to " + limits.chars + " characters."));
  if ((view.history || []).length) {
    const fold = inboxElement("details", "settings-fold");
    fold.appendChild(inboxElement("summary", null, "Recent changes"));
    const changes = inboxElement("ul", "settings-list");
    for (const change of view.history) {
      changes.appendChild(inboxElement("li", "muted", inboxClock(Number(change.at)) + " · "
        + String(change.what) + ": " + String(change.after || change.before || "")));
    }
    fold.appendChild(changes);
    body.appendChild(fold);
  }
  // What the assistant already keeps, read-only: its own memory files, where the deployment shows them.
  const assistantKept = view.assistant || {};
  const kept = inboxElement("details", "settings-fold");
  kept.appendChild(inboxElement("summary", null, ("What " + assistantName() + " already keeps (read-only)")));
  if (!assistantKept.mounted) {
    kept.appendChild(inboxElement("p", "muted",
      (assistantName() + "'s own memory is not readable from this app. Ask it in Chat what it keeps about")
      + " how you want things; it changes it when you tell it to."));
  } else {
    kept.appendChild(inboxElement("p", "muted",
      (assistantName() + "'s own notes, which it writes itself and which have a fixed size. To change one,")
      + " tell it in Chat. A requirement above does not use this space."));
    for (const file of assistantKept.files || []) {
      kept.appendChild(inboxElement("p", "settings-label", String(file.label)
        + (file.readable ? " · " + file.used + (file.limit ? " of " + file.limit : "")
          + " characters" : " · not readable from this app")));
      if (file.readable) {
        kept.appendChild(inboxElement("pre", "settings-pre", String(file.text || "(empty)")
          + (file.cut ? "\n…" : "")));
      }
    }
  }
  body.appendChild(kept);
}

/* ── Layout review ───────────────────────────────────────────────────────────────
   The operator marks, on the screen it is holding, what is the wrong size or in the wrong place.
   While marking is on, a tap on anything picks it instead of pressing it; a sheet then asks
   what is wrong with it. Each answer is saved on the server as a note (what it was, where in
   the page, how big the browser drew it, on what size of screen). The notes change nothing in
   the app: they are the list an agent works from. "Use the app" pauses marking so it can go
   to another tab or open something, and "Mark" resumes it. */
const INBOX_REVIEW_VERDICTS = [
  ["too_big", "Too big"], ["too_small", "Too small"],
  ["too_much_space", "Too much space around it"], ["too_little_space", "Too cramped"],
  ["move", "Move it…"], ["hide", "Hide it"], ["note", "Just a note"],
];
const INBOX_REVIEW_WORDS = {too_big: "Too big", too_small: "Too small",
  too_much_space: "Too much space around it", too_little_space: "Too cramped",
  move_before: "Move it before", move_after: "Move it after", hide: "Hide it", note: "Note"};
const inboxReview = {on: false, marking: false, picked: null, moving: null, bar: null,
  sheet: null, said: ""};

/** The words a person would use for an element: its label, else its own text, else its kind. */
function inboxReviewWhat(node) {
  if (!node) return "";
  const label = (node.getAttribute && (node.getAttribute("aria-label") || node.getAttribute("title")
    || node.getAttribute("placeholder"))) || "";
  const text = String(label || node.textContent || "").replace(/\s+/g, " ").trim();
  const kind = String(node.tagName || "").toLowerCase();
  return (text ? text.slice(0, 120) : "(no text)") + " [" + kind + "]";
}

/** Where an element sits in the page: itself and up to four ancestors, outermost first. */
function inboxReviewWhere(node) {
  const steps = [];
  for (let at = node; at && at.tagName && steps.length < 5; at = at.parentElement) {
    const tag = String(at.tagName).toLowerCase();
    if (tag === "body" || tag === "html") break;
    const classes = String(at.className && at.className.baseVal !== undefined
      ? at.className.baseVal : at.className || "").split(/\s+/)
      .filter((name) => name && !name.startsWith("review-")).slice(0, 3);
    steps.unshift(tag + (at.id ? "#" + at.id : "") + (classes.length ? "." + classes.join(".") : ""));
  }
  return steps.join(" > ").slice(0, 300);
}

function inboxReviewMeasure(node) {
  const box = node && typeof node.getBoundingClientRect === "function"
    ? node.getBoundingClientRect() : {width: 0, height: 0};
  const view = typeof window !== "undefined" ? window : {innerWidth: 0, innerHeight: 0};
  return {what: inboxReviewWhat(node), where: inboxReviewWhere(node),
    size: Math.round(box.width) + " x " + Math.round(box.height) + " px",
    screen: (view.innerWidth || 0) + " x " + (view.innerHeight || 0) + " px"
      + (view.matchMedia && view.matchMedia("(pointer: coarse)").matches ? ", touch" : ", mouse")};
}

function inboxReviewOwn(node) {
  return Boolean(node && node.closest && node.closest(".review-bar, .review-sheet"));
}

function inboxReviewUnpick() {
  if (inboxReview.picked && inboxReview.picked.classList) {
    inboxReview.picked.classList.remove("review-picked");
  }
  inboxReview.picked = null;
  if (inboxReview.sheet) { inboxReview.sheet.remove(); inboxReview.sheet = null; }
}

function inboxReviewSay(sentence) {
  inboxReview.said = sentence;
  const node = inboxReview.bar ? inboxReview.bar.querySelector(".review-said") : null;
  if (node) node.textContent = sentence;
}

function inboxReviewBarDraw() {
  const bar = inboxReview.bar;
  if (!bar) return;
  bar.textContent = "";
  const said = inboxElement("p", "review-said", inboxReview.said || (inboxReview.marking
    ? "Marking is on: tap anything that is the wrong size or in the wrong place."
    : "Marking is paused: the app works as usual. Go where you need to, then press Mark."));
  said.setAttribute("role", "status");
  bar.appendChild(said);
  const actions = inboxElement("div", "review-actions");
  const toggle = inboxElement("button", "inbox-secondary", inboxReview.marking ? "Use the app" : "Mark");
  toggle.type = "button";
  toggle.addEventListener("click", () => {
    inboxReview.marking = !inboxReview.marking;
    inboxReview.moving = null;
    inboxReviewUnpick();
    document.body.classList.toggle("review-marking", inboxReview.marking);
    inboxReview.said = "";
    inboxReviewBarDraw();
  });
  const done = inboxElement("button", "inbox-secondary", "Finish");
  done.type = "button";
  done.addEventListener("click", () => inboxReviewStop());
  actions.appendChild(toggle);
  actions.appendChild(done);
  bar.appendChild(actions);
}

async function inboxReviewSave(verdict, picked, other, text) {
  const payload = Object.assign({verdict, view: String(inboxViewName || "unknown"), text: text || ""},
    picked);
  if (other) { payload.other_what = other.what; payload.other_where = other.where; }
  const result = await inboxRead(INBOX_SETTINGS_PATH + "/layout-notes", {method: "POST",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload)});
  if (result.kind === "ok") {
    inboxSettings.view = result.body;
    inboxReviewSay("Saved (" + ((result.body || {}).layout_notes || []).length + " so far). Tap the next thing.");
    inboxSettingsDraw();
  } else {
    inboxReviewSay("Not saved: " + (result.kind === "unauthorised"
      ? "sign in again (Needs you tab)." : inboxRefusedSentence(result)));
  }
  return result.kind === "ok";
}

/** The sheet for one picked element: what it is, how big, and the choices. */
function inboxReviewSheet(node) {
  inboxReviewUnpick();
  inboxReview.picked = node;
  node.classList.add("review-picked");
  const measured = inboxReviewMeasure(node);
  const sheet = inboxElement("div", "review-sheet");
  sheet.setAttribute("role", "dialog");
  sheet.setAttribute("aria-label", "What is wrong with this");
  sheet.appendChild(inboxElement("p", "review-what", measured.what));
  sheet.appendChild(inboxElement("p", "muted", "Drawn " + measured.size + " on a screen of " + measured.screen + "."));
  const note = inboxElement("input", "settings-text review-note");
  note.type = "text";
  note.maxLength = 280;
  note.placeholder = "Anything to add (optional)";
  note.setAttribute("aria-label", "Anything to add");
  const choices = inboxElement("div", "review-choices");
  for (const [verdict, words] of INBOX_REVIEW_VERDICTS) {
    const button = inboxElement("button", "inbox-secondary", words);
    button.type = "button";
    button.addEventListener("click", async () => {
      if (verdict === "move") {
        inboxReview.moving = {picked: measured, text: note.value.trim()};
        inboxReviewUnpick();
        inboxReviewSay("Now tap the thing it should sit next to.");
        return;
      }
      if (verdict === "note" && !note.value.trim()) {
        note.focus();
        inboxReviewSay("Write the note first, then press Just a note.");
        return;
      }
      if (await inboxReviewSave(verdict, measured, null, note.value.trim())) inboxReviewUnpick();
    });
    choices.appendChild(button);
  }
  sheet.appendChild(choices);
  sheet.appendChild(note);
  const foot = inboxElement("div", "review-actions");
  const wider = inboxElement("button", "inbox-secondary", "Pick the thing around it");
  wider.type = "button";
  wider.disabled = !node.parentElement || node.parentElement === document.body;
  wider.addEventListener("click", () => inboxReviewSheet(node.parentElement));
  const cancel = inboxElement("button", "inbox-secondary", "Cancel");
  cancel.type = "button";
  cancel.addEventListener("click", () => { inboxReviewUnpick(); inboxReviewSay(""); inboxReviewBarDraw(); });
  foot.appendChild(wider);
  foot.appendChild(cancel);
  sheet.appendChild(foot);
  document.body.appendChild(sheet);
  inboxReviewPlace(sheet, node);
  inboxReview.sheet = sheet;
}

/** Put the sheet where it does not cover what was picked: on the bar when that is in the upper half. */
function inboxReviewPlace(sheet, node) {
  const box = node && typeof node.getBoundingClientRect === "function" ? node.getBoundingClientRect() : null;
  const tall = typeof window !== "undefined" ? window.innerHeight || 0 : 0;
  if (!box || !tall || box.top + box.height / 2 >= tall / 2) return;
  sheet.classList.add("review-sheet-low");
  sheet.style.bottom = (inboxReview.bar ? inboxReview.bar.offsetHeight : 0) + "px";
}

/** Where a moved element goes: before or after the second thing tapped. */
function inboxReviewDestination(node) {
  inboxReviewUnpick();
  inboxReview.picked = node;
  node.classList.add("review-picked");
  const moving = inboxReview.moving;
  const other = inboxReviewMeasure(node);
  const sheet = inboxElement("div", "review-sheet");
  sheet.setAttribute("role", "dialog");
  sheet.setAttribute("aria-label", "Where it should go");
  sheet.appendChild(inboxElement("p", "review-what", "Move: " + moving.picked.what));
  sheet.appendChild(inboxElement("p", "muted", "Next to: " + other.what));
  const choices = inboxElement("div", "review-choices");
  for (const [verdict, words] of [["move_before", "Put it before this"], ["move_after", "Put it after this"]]) {
    const button = inboxElement("button", "inbox-secondary", words);
    button.type = "button";
    button.addEventListener("click", async () => {
      if (await inboxReviewSave(verdict, moving.picked, other, moving.text)) {
        inboxReview.moving = null;
        inboxReviewUnpick();
      }
    });
    choices.appendChild(button);
  }
  const cancel = inboxElement("button", "inbox-secondary", "Cancel the move");
  cancel.type = "button";
  cancel.addEventListener("click", () => { inboxReview.moving = null; inboxReviewUnpick(); inboxReviewSay(""); inboxReviewBarDraw(); });
  choices.appendChild(cancel);
  sheet.appendChild(choices);
  document.body.appendChild(sheet);
  inboxReviewPlace(sheet, node);
  inboxReview.sheet = sheet;
}

/** While marking, a tap picks instead of pressing. Registered in the capture phase. */
function inboxReviewTap(event) {
  if (!inboxReview.on || !inboxReview.marking || inboxReviewOwn(event.target)) return;
  event.preventDefault();
  event.stopPropagation();
  if (typeof event.stopImmediatePropagation === "function") event.stopImmediatePropagation();
  const node = event.target && event.target.nodeType === 1 ? event.target : event.target.parentElement;
  if (!node || node === document.body || node === document.documentElement) return;
  if (inboxReview.moving) inboxReviewDestination(node); else inboxReviewSheet(node);
}

function inboxReviewStart() {
  if (inboxReview.on || typeof document === "undefined") return;
  inboxReview.on = true;
  inboxReview.marking = true;
  inboxReview.said = "";
  inboxReview.bar = inboxElement("div", "review-bar");
  document.body.appendChild(inboxReview.bar);
  document.body.classList.add("review-on", "review-marking");
  document.addEventListener("click", inboxReviewTap, true);
  inboxReviewBarDraw();
}

function inboxReviewStop() {
  if (!inboxReview.on) return;
  inboxReview.on = false;
  inboxReview.marking = false;
  inboxReview.moving = null;
  inboxReviewUnpick();
  document.removeEventListener("click", inboxReviewTap, true);
  document.body.classList.remove("review-on", "review-marking");
  if (inboxReview.bar) { inboxReview.bar.remove(); inboxReview.bar = null; }
  inboxSettingsDraw();
}

/** One saved note as a sentence. */
function inboxReviewSentence(note) {
  const words = INBOX_REVIEW_WORDS[note.verdict] || String(note.verdict);
  const moved = note.verdict === "move_before" || note.verdict === "move_after";
  return words + (moved ? " “" + String(note.other_what || "") + "”" : "")
    + (note.text ? " · " + note.text : "");
}

/** The Settings card: start marking, and the notes kept so far. */
function inboxSettingsDrawReview(view) {
  const body = inboxSettingsEmpty(document.getElementById("settings-review-body"));
  if (!body) return;
  if (!view) {
    body.appendChild(inboxElement("p", "muted", inboxSettings.reading
      ? "Reading…" : "Sign in (Needs you tab) to use this."));
    return;
  }
  const notes = view.layout_notes || [];
  const limit = (view.limits || {}).layout_notes || 80;
  const start = inboxElement("button", "inbox-secondary", inboxReview.on ? "Marking is on (see the bar below)" : "Start marking");
  start.type = "button";
  start.disabled = inboxReview.on || notes.length >= limit;
  start.addEventListener("click", () => { inboxReviewStart(); inboxSettingsDraw(); });
  const actions = inboxElement("div", "settings-actions");
  actions.appendChild(start);
  body.appendChild(actions);
  if (!notes.length) {
    body.appendChild(inboxElement("p", "muted", "Nothing marked yet."));
    return;
  }
  const send = async (path, payload) => {
    const result = await inboxRead(INBOX_SETTINGS_PATH + path, {method: "POST",
      headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload)});
    if (result.kind === "ok") inboxSettings.view = result.body;
    inboxSettingsSay(result.kind === "ok" ? "Removed." : "Not removed: " + inboxRefusedSentence(result));
    inboxSettingsDraw();
  };
  const list = inboxElement("ol", "settings-list");
  for (const note of notes) {
    const row = inboxElement("li", "settings-row settings-requirement");
    const text = inboxElement("div", "settings-row-text");
    text.appendChild(inboxElement("span", null, String(note.what || "")));
    text.appendChild(inboxElement("span", "settings-value", inboxReviewSentence(note)));
    text.appendChild(inboxElement("span", "muted", String(note.view || "") + " tab · drawn "
      + String(note.size || "?") + " on " + String(note.screen || "?")));
    row.appendChild(text);
    const remove = inboxElement("button", "inbox-secondary", "Remove");
    remove.type = "button";
    remove.addEventListener("click", () => send("/layout-notes/" + note.id, {remove: true}));
    const rowActions = inboxElement("div", "settings-actions");
    rowActions.appendChild(remove);
    row.appendChild(rowActions);
    list.appendChild(row);
  }
  body.appendChild(list);
  const clear = inboxElement("button", "inbox-secondary", "Remove all " + notes.length);
  clear.type = "button";
  clear.addEventListener("click", () => send("/layout-notes", {clear: true}));
  const foot = inboxElement("div", "settings-actions");
  foot.appendChild(clear);
  body.appendChild(foot);
  body.appendChild(inboxElement("p", "muted", notes.length + " of " + limit + " used."));
}

/** Read everything the Settings tab shows. Called when the tab is opened. */
async function inboxSettingsLoad() {
  if (inboxSettings.reading) return;
  inboxSettings.reading = true;
  inboxSettingsDraw();
  try {
    const result = await inboxReadOnce(INBOX_SETTINGS_PATH);
    if (result.kind === "ok" && result.body) {
      inboxSettings.view = result.body;
      if (result.body.prefs) inboxPrefsAdopt(result.body.prefs);
    } else if (result.kind !== "unauthorised") {
      inboxSettingsSay("Settings could not be read: " + inboxRefusedSentence(result));
    }
  } finally {
    inboxSettings.reading = false;
    inboxSettingsDraw();
  }
}

/* Start-up, after everything above is defined: see the note where this call used to stand. */
if (typeof document !== "undefined" && document.querySelector(".inbox-tabs")) {
  inboxBoot();
}
