/* Console chat — the Chat tab.
 *
 * This file is loaded only when LO_CONSOLE_CHAT_ENABLED is on (app.py inserts one extra
 * `<link>`/`<script>` pair next to the inbox's; with the switch off neither this file
 * nor chat.css is served and index.html is exactly the page in the repo).
 *
 * WHAT THE OPERATOR GETS
 *   Chat   one conversation with the assistant, beside Needs you and Running. It opens with
 *          the main thread, shows every message with who wrote it and when, and says what
 *          happened to each message the operator sent: unsent, saved, working, replied,
 *          interrupted, outcome unknown. The assistant's reply appears where it belongs, a
 *          producer's progress message is updated in place rather than repeated, and a
 *          question waiting for the operator arrives as a Needs you notice whose link opens
 *          that question in the Needs you view, without reloading the page. While
 *          a message is saved or working an indicator below the conversation says so,
 *          with three moving dots and the time it has been running; the dots stop and
 *          the sentence turns honest when this page cannot reach home, and the
 *          indicator goes away when the turn ends or is known to have stopped.
 *          The tab opens at the newest message and follows new ones while the reader is
 *          at the end; scrolling back to read history stops the following, and every
 *          message carries its date as well as its clock. A long conversation opens at
 *          its true newest message in pages of CHAT_LIMIT (200), keeps at most CHAT_WINDOW
 *          messages on screen, reads older history when the reader reaches the top, and opens
 *          the page around a message a `/?chat=<message_id>` link names.
 *
 * THE RULES THIS FILE KEEPS
 *   - Every value that came from the record is written with textContent, never as HTML.
 *     A message's text is the assistant's or a producer's sentence, not markup.
 *   - A read that does not reach home says so in one sentence with a Retry button, and
 *     whatever the page already holds stays on screen, marked as not current. An empty
 *     conversation is only ever rendered from a valid 200. A read of one message is only
 *     marked as done when it succeeded, so Retry and the return from the sign-in form both
 *     ask home again.
 *   - Sending is safe to repeat: one client_message_id per message, held across taps,
 *     failed attempts and a reload, so a second tap, a retry, or a page that is lost before
 *     the answer arrived replays the same message instead of writing a second one.
 *   - The draft and the id of the message it is sending live in memory and in
 *     sessionStorage, and are cleared only after the server answered that id. Nothing else
 *     of the conversation outlives the tab.
 *   - This file reads and writes only chat routes. It never answers an inbox request or
 *     approves anything: a message that says "yes" changes nothing but the transcript.
 *
 * WHAT THE ASSISTANT DID, AND ADDING TO A TURN (each only when the server says it is on)
 *   Tool calls  a switch on this device. On, a turn that used tools gets ONE line under the
 *               owner's message ("3 tool calls · 1 failed"); pressing it lists the calls, and
 *               pressing a call shows what it was asked to do. Off, which is how it starts,
 *               the conversation is exactly the conversation it was.
 *   Reasoning   a second switch, for the model's own published reasoning of a turn, in a
 *               block of its own that also starts closed.
 *   Add to this turn   while the assistant works, the text in the box can go INTO the turn it is
 *               working on instead of waiting for it to end. Send still means what it always
 *               meant: a new message, after this turn. The addition is a line of the
 *               conversation that says what became of it, and the text stays in the box
 *               unless the assistant took it.
 *   The detail was masked and cut by the relay and the server before it was stored; this
 *   file only shows it, as text. Which switches are on is remembered on this device and
 *   nothing of a trace is.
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

const CHAT_MAIN_THREAD = "thr_main000000000000";
const CHAT_UNREACHABLE = "Can't reach home. Check your connection and retry.";
const CHAT_EMPTY = "No messages yet. Write the first one below.";
const CHAT_ACTIVE_POLL_MS = 3000;
const CHAT_IDLE_POLL_MS = 15000;
const CHAT_LIMIT = 200;
const CHAT_DRAFT_KEY = "console-chat-draft";
/* The client message id of the one message this device has sent but not seen confirmed,
   stored WITH its draft. A lost answer, or a reload before the answer arrived, must not
   turn one message into two: the stored id is reconciled before anything new is sent. */
const CHAT_PENDING_KEY = "console-chat-pending";
/* The messages the transcript keeps on screen. The conversation opens at its true newest
   message in pages of CHAT_LIMIT, older history is read on demand, and anything beyond
   this bound is dropped from the far end, so a long conversation never becomes an
   ever-growing page and the page always opens at the newest message, not at an old one. */
const CHAT_WINDOW = 500;
/* How close to the top of the transcript counts as asking for older history. */
const CHAT_LOAD_SLACK_PX = 48;
const CHAT_UNKNOWN_QUESTION = (assistantName() + " may or may not have acted on this. Sending it again may repeat an action already taken.");
/* A turn that is open is announced as motion only while this page has a fresh read: three
   active polls without a successful read, or an assistant the page knows it cannot reach,
   turns the sentence into "not live" and stops the dots. Motion is a claim about work
   happening now, so it must not outlive the knowledge behind it. A turn that has stopped is
   a finished fact and needs no fresh read. */
const CHAT_THINKING_STALE_MS = 12000;
const CHAT_THINKING_SENTENCES = {
  saved: ("Saved. Handing this to " + assistantName() + "…"),
  working: (assistantName() + " is working on this…"),
  interrupted: (assistantName() + " is not working on this. Nothing was applied."),
  unknown: (assistantName() + " may or may not have acted on this. Sending it again may repeat an action already taken."),
};
/* The assistant's own four answers, in the order they are offered, and what each press
   reports. */
const CHAT_APPROVAL_ORDER = ["once", "session", "always", "deny"];
const CHAT_APPROVAL_LABELS = {once: "Allow once", session: "Allow for this session",
  always: "Always allow", deny: "Deny"};
const CHAT_APPROVAL_DONE = {
  once: ("Allowed once. " + assistantName() + " is carrying on."),
  session: ("Allowed for this session. " + assistantName() + " is carrying on."),
  always: ("Always allowed from now on. " + assistantName() + " is carrying on."),
  deny: ("Denied. " + assistantName() + " was told not to run it."),
};
const CHAT_APPROVAL_SENTENCE = (assistantName() + " is waiting for your answer.");
/* What the card says when the assistant offers answers this app cannot send: no button is
   invented for it, because a made-up "once" or "deny" would be an answer it did not
   offer. */
const CHAT_APPROVAL_NO_CHOICE =
  (assistantName() + " offered answers this app cannot send. Answer in its terminal, or stop the run.");
const CHAT_THINKING_STALE_SENTENCES = {
  saved: "Saved on the server. This page cannot reach home, so the handover is not confirmed.",
  working: (assistantName() + " may still be working on this. This page cannot reach home, so this is not live."),
};
/* The same rule as the server's: a same-origin console path naming one known object, or
   an https link on the console's own domain or a subdomain of it. Anything else is not a
   link the page renders. */
const CHAT_LINK_RULE =
  /^\/\?(?:chat=msg_[0-9a-f]{16}|service_job_plan=[0-9a-f]{32}|inbox=req_[0-9a-f]{16})$/;
const CHAT_MESSAGE_ID = /^msg_[0-9a-f]{16}$/;
/* The five words the operator is owed for a message they sent, and nothing invented for
   the same word in another case. A message by the assistant or by a producer carries
   "posted", which the page does not show as a status. */
const CHAT_STATUS_WORDS = {
  saved: "saved",
  working: "working",
  replied: "replied",
  interrupted: "interrupted",
  unknown: "outcome unknown",
};
/* The words for an addition to a turn (a message of kind "steer"): what became of it. */
const CHAT_STEER_WORDS = {
  saved: "adding to this turn…",
  added: "added to this turn",
  not_added: "not added",
  unconfirmed: "not confirmed",
};
const CHAT_STEER_MAX = 4000;
/* The two switches of the trace, kept on this device so the phone and the desktop can differ. */
const CHAT_SHOW_TOOLS_KEY = "console-chat-show-tools";
const CHAT_SHOW_REASONING_KEY = "console-chat-show-reasoning";

const chatState = {
  view: false,
  threadId: CHAT_MAIN_THREAD,
  threadKnown: false,
  cursor: 0,
  messages: new Map(),        // message_id -> the record as the server last answered
  nodes: new Map(),           // message_id -> the element showing it
  oldestSeq: 0,               // the first message the transcript holds
  newestSeq: 0,               // the last message the transcript holds
  olderMore: false,           // the server said there is more history behind them
  loadingOlder: false,        // one read of older history is in flight
  windowAtEnd: true,          // the transcript holds the true newest message
  pending: null,              // the one operator message not yet confirmed by a 200
  draft: "",
  deepLink: "",
  deepLinkFetched: "",
  deepLinkLoading: "",        // one read of the linked message is in flight
  deepLinkShown: "",          // the linked message the page has already scrolled to, once
  assistant: "unknown",
  approval: null,             // the command the assistant is waiting for an answer on, if any
  attachments: [],            // what is attached to the message being written (see chatAttach)
  acting: "",                 // "once", "deny" or "stop" while that press is in flight
  actionNote: "",             // one sentence about the last press that did not go through
  checkedAt: 0,
  lastReadAt: 0,              // the device's own clock at the last successful read
  pinned: true,               // the reader is at the end, so keep them there
  unseen: 0,                  // messages that arrived below a reader who scrolled back
  settleUntil: 0,             // until then a scroll event is this page's own doing
  readerAt: 0,                // when the reader last moved the transcript themselves
  shapeFull: -1,              // the transcript's height and its box's height when the page
  shapeBox: -1,               //   last looked: a scroll event with these changed is a re-layout
  shapeWide: -1,              // ...and the box's width then: another width is another layout
  pollTimer: 0,
  timeoutMs: 10000,
  features: {trace: false, reasoning: false, steer: false},   // what the server switched on
  steering: null,             // the one addition being handed over: {id, text, target}
};

/* What the page holds about traces. Nothing here is the record: the counts arrive on each
   owner message, the detail is read when a line is opened, and both are dropped with the tab. */
const chatTrace = {
  showTools: false,           // this device's two switches
  showReasoning: false,
  loaded: false,
  nodes: new Map(),           // message_id -> the element under that message
  open: new Map(),            // message_id -> {tools, reasoning, calls: Set of indexes}
  detail: new Map(),          // message_id -> {rev, body, loading, failed}
};

/* ── text, never markup ─────────────────────────────────────────────────────── */

function chatElement(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function chatNodes() {
  return {
    state: document.getElementById("chat-state"),
    list: document.getElementById("chat-messages"),
    empty: document.getElementById("chat-empty"),
    unreachable: document.getElementById("chat-unreachable"),
    input: document.getElementById("chat-text"),
  };
}

/** How close to the end of the transcript counts as following it rather than reading back. */
const CHAT_FOLLOW_SLACK_PX = 48;
/* A message's own clock, in the device's own time and with its date: the tab keeps a whole
   conversation, so "14:15" alone cannot say whether the reply arrived today or last week. */
function chatTime(epochSeconds) {
  const seconds = Number(epochSeconds);
  if (!Number.isFinite(seconds)) return "time unknown";
  const when = new Date(seconds * 1000);
  const clock = when.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});
  const datePart = when.toLocaleDateString([], {day: "2-digit", month: "short"});
  if (when.getFullYear() !== new Date().getFullYear()) {
    return datePart + " " + when.getFullYear() + ", " + clock;
  }
  return datePart + ", " + clock;
}

function chatAuthor(message) {
  const author = String((message && message.author) || "");
  if (author === "owner") return "You";
  if (author === "assistant") return (assistantName());
  // The console's own notices about a question waiting for the operator: labelled by what
  // they are for, never by the internal author word "inbox".
  if (author === "inbox") return "Needs you";
  return author || "an unrecorded author";
}

/** The one status word the operator sees, or nothing for a message that is not theirs. */
function chatStatusWord(message) {
  if (!message || message.author !== "owner") return "";
  const status = String(message.status || "");
  if (message.kind === "steer") {
    return Object.prototype.hasOwnProperty.call(CHAT_STEER_WORDS, status)
      ? CHAT_STEER_WORDS[status] : status;
  }
  if (Object.prototype.hasOwnProperty.call(CHAT_STATUS_WORDS, status)) {
    return CHAT_STATUS_WORDS[status];
  }
  return status ? status : "";
}

/** The contract's link rule, applied again in the browser before an anchor is made. */
function chatLinkAllowed(link) {
  if (typeof link !== "string" || link.length === 0) return "";
  if (CHAT_LINK_RULE.test(link)) return link;
  if (!/^https:\/\//i.test(link)) return "";
  let url;
  try {
    url = new URL(link);
  } catch (_) {
    return "";
  }
  if (url.protocol !== "https:") return "";
  const host = url.hostname.toLowerCase();
  const domains = consoleSetting("link_domains", []);
  for (const domain of Array.isArray(domains) ? domains : []) {
    if (typeof domain === "string" && domain
        && (host === domain || host.endsWith("." + domain))) return link;
  }
  return "";
}

/* A message about an inbox question links to that question on this page: `/\?inbox=<id>`
   is opened in the Needs you view rather than by reloading. Captured here so the anchor's
   own href stays the real address (a middle-click or a copy still works). */
const CHAT_INBOX_LINK = /^\/\?inbox=(req_[0-9a-f]{16})$/;

function chatInboxTarget(link) {
  const match = CHAT_INBOX_LINK.exec(String(link || ""));
  return match ? match[1] : "";
}

/** The anchor's own text: a question says where it goes, everything else says "Open". */
function chatLinkLabel(message) {
  return message && message.author === "inbox" ? "Open the question" : "Open";
}

/** One anchor for a message's link, or nothing when the link fails the rule. */
function chatLinkNode(message) {
  const link = chatLinkAllowed(message.link);
  if (!link) return null;
  const anchor = chatElement("a", "chat-link", chatLinkLabel(message));
  anchor.href = link;
  const requestId = chatInboxTarget(link);
  if (!requestId) return anchor;                 // a plan link is a page of its own
  anchor.addEventListener("click", (event) => {
    const api = chatApi();
    // No inbox script on this page: let the browser follow its own href.
    if (!api || typeof api.focusRequest !== "function") return;
    if (event && typeof event.preventDefault === "function") event.preventDefault();
    api.focusRequest(requestId);
  });
  return anchor;
}

function chatWatchLinkId() {
  try {
    const id = new URL(window.location.href).searchParams.get("watch") || "";
    return CHAT_LIVE_RUN_ID.test(id) ? id : "";
  } catch (_) {
    return "";
  }
}

function chatDeepLinkId() {
  try {
    const page = new URL(window.location.href).searchParams;
    const id = page.get("chat");
    return CHAT_MESSAGE_ID.test(id || "") ? id : "";
  } catch (_) {
    return "";
  }
}

/* ── the draft ──────────────────────────────────────────────────────────────── */

function chatSessionStore() {
  try {
    return window.sessionStorage || null;
  } catch (_) {
    return null;                       // a browser with storage switched off is not an error
  }
}

function chatDraftSave(text) {
  const store = chatSessionStore();
  if (!store) return;
  try {
    if (text) store.setItem(CHAT_DRAFT_KEY, text);
    else store.removeItem(CHAT_DRAFT_KEY);
  } catch (_) { /* a full or refused store costs the draft, not the message */ }
}

function chatDraftStored() {
  const store = chatSessionStore();
  if (!store) return "";
  try {
    return String(store.getItem(CHAT_DRAFT_KEY) || "");
  } catch (_) {
    return "";
  }
}

/* The client message id is stored with the draft, from the moment Send is pressed until
   the server's answer for that id is seen. Without it a reload after a lost answer would
   send the same words under a new id, and the server would store a second message. */
function chatPendingSave(pending) {
  const store = chatSessionStore();
  if (!store) return;
  try {
    if (pending && pending.id && pending.text) {
      store.setItem(CHAT_PENDING_KEY, JSON.stringify(
        {id: String(pending.id), text: String(pending.text),
         reply_to: String(pending.replyTo || ""),
         attachments: Array.isArray(pending.attachments) ? pending.attachments : []}));
    } else {
      store.removeItem(CHAT_PENDING_KEY);
    }
  } catch (_) { /* a full or refused store costs the retry, not the message */ }
}

function chatPendingStored() {
  const store = chatSessionStore();
  if (!store) return null;
  try {
    const held = JSON.parse(String(store.getItem(CHAT_PENDING_KEY) || "null"));
    if (!held || typeof held !== "object") return null;
    const id = String(held.id || "");
    const text = String(held.text || "");
    // The same alphabet and length the route accepts, so a corrupted entry is no id at all.
    if (!/^[A-Za-z0-9_.:-]{8,64}$/.test(id) || !text) return null;
    const carried = (Array.isArray(held.attachments) ? held.attachments : [])
      .filter((item) => /^att_[0-9a-f]{16}$/.test(String(item))).slice(0, 4);
    return {id: id, text: text, replyTo: String(held.reply_to || ""), node: null,
      sent: false, attachments: carried};
  } catch (_) {
    return null;                     // an unreadable store is no pending message
  }
}

/* ── reading home, and saying when it cannot be reached ─────────────────────── */

/** One read: `ok`, `unauthorised`, `unreachable` or `refused` (a real 4xx answer). */
async function chatRequest(path, init) {
  const result = await chatRequestOnce(path, init);
  // The header line on every tab says when home last answered; an accepted read also
  // means the operator is signed in, which is what shows Sign out there.
  const api = chatApi();
  if (api && typeof api.linkNote === "function") api.linkNote(result);
  if (api && result.kind === "ok" && typeof api.noteSignedIn === "function") api.noteSignedIn();
  return result;
}

async function chatRequestOnce(path, init) {
  const options = Object.assign({cache: "no-store", credentials: "same-origin"}, init || {});
  let controller = null;
  if (typeof AbortController === "function") {
    controller = new AbortController();
    options.signal = controller.signal;
  }
  let timer = 0;
  if (controller) {
    timer = setTimeout(() => controller.abort(), chatState.timeoutMs);
  }
  try {
    const response = await fetch(path, options);
    const body = await response.json().catch(() => null);
    if (response.status === 401) return {kind: "unauthorised", status: 401, body: body};
    if (!response.ok) {
      // A 5xx is the gateway answering instead of this app, and a body that is not
      // JSON is a page we cannot read: neither is an answer about the conversation.
      if (response.status >= 500 || body === null) return {kind: "unreachable", status: response.status};
      return {kind: "refused", status: response.status, body: body};
    }
    if (body === null) return {kind: "unreachable", status: response.status};
    return {kind: "ok", status: response.status, body: body};
  } catch (_) {
    return {kind: "unreachable", status: 0};     // refused socket, timeout, abort
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function chatRefusedSentence(result) {
  const body = (result && result.body) || {};
  const said = body.detail || body.error;
  if (said) return String(said);
  if (result && result.status) return "The container answered " + result.status + ".";
  return "The container did not answer readably.";
}

/** The one sentence the operator sees for a request that never reached home, and a Retry. */
function chatShowUnreachableBlock(retry) {
  const box = chatNodes().unreachable;
  chatSetEmpty(false);
  // A read that did not arrive is the page's only knowledge that home is out of reach, so
  // the indicator stops claiming live work rather than animating on a stale read.
  chatState.assistant = "unreachable";
  chatRenderThinking();
  const state = chatNodes().state;
  if (state && state.textContent === "Reading the conversation…") state.textContent = "";
  if (!box) return;
  while (box.firstChild) box.removeChild(box.firstChild);
  box.appendChild(chatElement("p", "chat-unreachable-said", CHAT_UNREACHABLE));
  const list = chatNodes().list;
  if (list && list.childNodes.length) {
    box.appendChild(chatElement("p", "chat-meta chat-warn",
      "What is below was read before this check. It is not current."));
    list.setAttribute("data-not-current", "1");
  }
  const button = chatElement("button", "chat-secondary", "Retry");
  button.type = "button";
  button.addEventListener("click", () => {
    if (typeof retry === "function") retry();
  });
  box.appendChild(button);
  box.hidden = false;
}

function chatClearUnreachableBlock() {
  const box = chatNodes().unreachable;
  if (box) {
    while (box.firstChild) box.removeChild(box.firstChild);
    box.hidden = true;
  }
  const list = chatNodes().list;
  if (list) list.removeAttribute("data-not-current");
}

/** A valid 200 with nothing in it is the only thing that may show the empty state. */
function chatSetEmptyBlock(show) {
  const node = chatNodes().empty;
  if (!node) return;
  if (show) node.textContent = CHAT_EMPTY;
  node.hidden = !show;
}

function chatStatus(sentence) {
  const node = chatNodes().state;
  if (node) node.textContent = sentence || "";
}

function chatAssistantSentence(reach, checkedAt) {
  const when = Number(checkedAt) > 0 ? " Read at " + chatTime(checkedAt) + "." : "";
  if (reach === "ok") return (assistantName() + " is reachable.") + when;
  if (reach === "unreachable") {
    return (assistantName() + " cannot be reached right now. What you send is kept and handed over")
      + " when it is back." + when;
  }
  return (assistantName() + "'s state is unknown.") + when;
}

/* ── what is happening right now ────────────────────────────────────────────── */

/** The operator's newest message by the server's seq: the turn whose state is worth showing. */
function chatNewestOwner() {
  let newest = null;
  for (const message of chatState.messages.values()) {
    if (!message || message.author !== "owner") continue;
    // An addition to a turn is not a turn: the message it adds to is still the one whose
    // state is shown.
    if (message.kind === "steer") continue;
    const seq = Number(message.seq);
    if (!Number.isFinite(seq)) continue;
    if (!newest || seq > Number(newest.seq)) newest = message;
  }
  return newest;
}

/** Seconds as the operator reads them: "42s", "2m 5s", "1h 4m". */
function chatElapsedWords(seconds) {
  const total = Math.max(0, Math.floor(Number(seconds) || 0));
  if (total < 60) return total + "s";
  if (total < 3600) return Math.floor(total / 60) + "m " + (total % 60) + "s";
  return Math.floor(total / 3600) + "h " + Math.floor((total % 3600) / 60) + "m";
}

/** What the page can honestly say about work happening now, and nothing more. */
function chatThinkingState() {
  const newest = chatNewestOwner();
  if (!newest) return {show: false};
  const status = String(newest.status || "");
  if (!Object.prototype.hasOwnProperty.call(CHAT_STATUS_WORDS, status)) return {show: false};
  const open = status === "saved" || status === "working";
  if (!open && status === "replied") return {show: false};
  const readAt = Number(chatState.lastReadAt);
  const fresh = readAt > 0 && (Date.now() - readAt * 1000) <= CHAT_THINKING_STALE_MS;
  const live = open && fresh && chatState.assistant !== "unreachable";
  const created = Number(newest.created);
  const elapsed = Number.isFinite(created)
    ? Math.max(0, Math.floor(Date.now() / 1000 - created)) : 0;
  let sentence = open && !live
    ? CHAT_THINKING_STALE_SENTENCES[status] : CHAT_THINKING_SENTENCES[status];
  // The assistant stopped on a command it may not run without the operator: say so, and show
  // it.
  const held = chatState.approval;
  const approval = live && status === "working" && held
    && held.message_id === newest.message_id ? held : null;
  if (approval) sentence = CHAT_APPROVAL_SENTENCE;
  return {show: true, status: status, live: live, sentence: sentence, elapsed: elapsed,
          approval: approval, messageId: String(newest.message_id || ""),
          canStop: live && status === "working"};
}

/** One press on the working line: allow once, deny, or stop. Never sent twice at once, and
    it answers the exact offer shown to it: run, message, request and generation. */
async function chatRunAction(kind, messageId, offer) {
  if (chatState.acting || !messageId) return;
  const held = offer || null;
  chatState.acting = kind;
  chatState.actionNote = "";
  chatRenderThinkingBlock();
  const path = "/api/service-jobs/chat/messages/" + encodeURIComponent(messageId)
    + (kind === "stop" ? "/stop" : "/approval");
  const body = kind === "stop" ? {} : {
    choice: kind,
    request_id: held ? String(held.request_id || "") : "",
    message_id: String(messageId),
    run_id: held ? String(held.run_id || "") : "",
    generation: held && Number.isInteger(held.generation) ? held.generation : null,
  };
  const result = await chatRequest(path, {method: "POST",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  chatState.acting = "";
  if (result.kind === "unauthorised") {
    chatRequireSignIn();
    return;
  }
  if (result.kind === "ok") {
    if (kind !== "stop" && chatSameOffer(chatState.approval, held)) {
      chatState.approval = null;
    }
    chatState.actionNote = kind === "stop" ? ("Stop sent. " + assistantName() + " is stopping.")
      : (CHAT_APPROVAL_DONE[kind] || "Answered.");
  } else if (result.kind === "refused" && result.status === 409) {
    if (kind !== "stop" && chatSameOffer(chatState.approval, held)) {
      chatState.approval = null;
    }
    chatState.actionNote = kind === "stop" ? (assistantName() + " is no longer working on this.")
      : (assistantName() + " is no longer waiting on that request.");
  } else {
    chatState.actionNote = ("That did not reach " + assistantName() + " (") + chatRefusedSentence(result)
      + "). Nothing changed; press again.";
  }
  chatRenderThinkingBlock();
  chatRefresh();
}

/** One offer, by the four facts that identify it and the text shown to the operator: a new
    generation, command or choice list under the same request id is a DIFFERENT offer. */
function chatSameOffer(shown, answered) {
  if (!shown || !answered) return false;
  return String(shown.message_id || "") === String(answered.message_id || "")
    && String(shown.run_id || "") === String(answered.run_id || "")
    && String(shown.request_id || "") === String(answered.request_id || "")
    && String(shown.generation) === String(answered.generation);
}

/** The signature of what the card shows. A changed command, a changed choice list or a
    new generation replaces the visible offer instead of leaving the old one in place. */
function chatApprovalSignature(offer) {
  if (!offer) return "";
  return [offer.run_id, offer.message_id, offer.request_id, offer.generation,
    offer.command, offer.description,
    Array.isArray(offer.choices) ? offer.choices.join(",") : ""].join("|");
}

function chatActionButton(label, className, kind, state) {
  const button = chatElement("button", className, label);
  button.type = "button";
  button.disabled = Boolean(chatState.acting);
  button.setAttribute("data-chat-action", kind);
  const offer = state.approval || null;
  button.addEventListener("click", () => chatRunAction(kind, state.messageId, offer));
  return button;
}

/** Keep the approval card as the LAST item of the conversation while the assistant waits,
    and take it away when it no longer does. It scrolls with the conversation, so on a short
    screen it never takes the conversation's room the way a block beside it would. */
function chatApprovalPlace(state) {
  const list = chatNodes().list;
  const old = document.getElementById("chat-approval");
  const held = state && state.approval ? state.approval : null;
  if (!held || !list) {
    if (old) chatDetach(old.parentNode || list, old);
    return;
  }
  const signature = chatApprovalSignature(held) + "|" + chatState.acting;
  const children = list.children;
  const last = children.length ? children[children.length - 1] : null;
  if (old && last === old && old.getAttribute("data-signature") === signature) return;
  if (old && old.parentNode) chatDetach(old.parentNode, old);
  const card = chatApprovalNode(state);
  card.setAttribute("data-signature", signature);
  list.appendChild(card);
  // The request is the newest thing in the conversation: a reader at the end sees it arrive,
  // now and once more after the browser has laid it out.
  chatKeepEnd();
  if (typeof requestAnimationFrame === "function") requestAnimationFrame(() => chatKeepEnd());
}

/** The request the assistant is waiting on: what it wants to run, the reason it is flagged,
    and the answers it offered. */
function chatApprovalNode(state) {
  const held = state.approval;
  const card = chatElement("div", "chat-approval");
  card.id = "chat-approval";
  card.setAttribute("role", "group");
  card.setAttribute("aria-label", (assistantName() + " is asking to run a command"));
  card.appendChild(chatElement("p", "chat-approval-title", (assistantName() + " is asking to run this command")));
  if (held.description) {
    card.appendChild(chatElement("p", "chat-approval-why",
      "Why it needs you: " + String(held.description)));
  }
  const command = chatElement("pre", "chat-approval-command", String(held.command || ""));
  command.setAttribute("tabindex", "0");
  card.appendChild(command);
  const row = chatElement("div", "chat-approval-actions");
  // Only the assistant's own answers that it actually offered: a list this app cannot read
  // gets no buttons rather than made-up "once" and "deny" answers it never offered.
  const offered = Array.isArray(held.choices)
    ? held.choices.filter((choice) => CHAT_APPROVAL_ORDER.includes(choice)) : [];
  for (const choice of CHAT_APPROVAL_ORDER) {
    if (!offered.includes(choice)) continue;
    row.appendChild(chatActionButton(CHAT_APPROVAL_LABELS[choice],
      (choice === "once" ? "inbox-primary" : "inbox-secondary") + " chat-approval-" + choice,
      choice, state));
  }
  card.appendChild(row);
  if (!offered.length) {
    card.appendChild(chatElement("p", "chat-approval-note", CHAT_APPROVAL_NO_CHOICE));
  } else {
    card.appendChild(chatElement("p", "chat-approval-note", offered.includes("session")
      ? "\"For this session\" covers commands of this kind until this conversation's session"
        + (" with " + assistantName() + " ends; \"Always\" keeps it. " + assistantName() + " waits until you answer or stop the run.")
      : (assistantName() + " waits until you answer or stop the run.")));
  }
  return card;
}

/** The indicator below the conversation: one sentence, and dots only while it is live. */
function chatRenderThinkingBlock() {
  const node = document.getElementById("chat-thinking");
  if (!node) return;
  const state = chatThinkingState();
  chatApprovalPlace(state);
  chatSteerRender(state);
  if (!state.show) {
    node.hidden = true;
    node.setAttribute("data-signature", "");
    while (node.firstChild) node.removeChild(node.firstChild);
    return;
  }
  // The elapsed seconds change on every poll; rebuilding only when the sentence does
  // keeps a screen reader from re-announcing the same state every three seconds.
  const signature = state.sentence + "|" + (state.live ? state.elapsed : "") + "|"
    + (state.approval ? state.approval.request_id : "") + "|" + chatState.acting + "|"
    + chatState.actionNote + "|" + (state.canStop ? "s" : "");
  node.hidden = false;
  if (node.getAttribute("data-signature") === signature) return;
  node.setAttribute("data-signature", signature);
  let tone = "";
  if (!state.live) {
    if (state.status === "interrupted") tone = " chat-thinking-stopped";
    else if (state.status === "unknown") tone = " chat-thinking-unsure";
    else tone = " chat-thinking-stale";
  }
  node.className = "chat-thinking" + tone;
  while (node.firstChild) node.removeChild(node.firstChild);
  const dots = chatElement("span", "chat-thinking-dots");
  dots.setAttribute("aria-hidden", "true");
  for (let index = 0; index < 3; index += 1) {
    dots.appendChild(chatElement("span", "chat-thinking-dot"));
  }
  node.appendChild(dots);
  // What the last press did is the freshest fact, so it takes the sentence's place.
  const told = chatState.actionNote && (state.canStop || state.approval)
    ? chatState.actionNote : state.sentence;
  if (!state.canStop && !state.approval) chatState.actionNote = "";
  node.appendChild(chatElement("span", "chat-thinking-text", told));
  if (state.live && state.elapsed > 0) {
    // Hidden from a reader on purpose: the sentence is what is announced, not a
    // counter that changes every poll.
    const counter = chatElement("span", "chat-thinking-elapsed",
      " " + chatElapsedWords(state.elapsed));
    counter.setAttribute("aria-hidden", "true");
    node.appendChild(counter);
  }
  if (state.canStop) {
    node.appendChild(chatActionButton(chatState.acting === "stop" ? "Stopping…" : "Stop",
      "inbox-secondary chat-thinking-stop", "stop", state));
  }
}

/** One read that did not succeed ends here: sign-in, unreachable, or a plain sentence. */
function chatReadFailed(result, retry) {
  if (result.kind === "unauthorised") {
    chatRequireSignIn();
    chatRenderThinking();
    return true;
  }
  if (result.kind === "unreachable") {
    chatShowUnreachable(retry);
    return true;
  }
  chatStatus(chatRefusedSentence(result));
  chatRenderThinking();
  return true;
}

/* ── one message, as the operator reads it ──────────────────────────────── */

function chatFillMeta(meta, message) {
  while (meta.firstChild) meta.removeChild(meta.firstChild);
  meta.appendChild(chatElement("span", "chat-author", chatAuthor(message)));
  meta.appendChild(chatElement("span", "chat-sep", " · "));
  meta.appendChild(chatElement("span", "chat-time", chatTime(message.created)));
  const word = chatStatusWord(message);
  if (word) {
    meta.appendChild(chatElement("span", "chat-sep", " · "));
    meta.appendChild(chatElement("span",
      "chat-status chat-status-" + String(message.status || "unknown"), word));
  }
  if (Number(message.revision) > 1) {
    meta.appendChild(chatElement("span", "chat-edited", " · edited"));
  }
}

/** "Send again" for an interrupted message; a confirmation first for an unknown one. */
function chatRetryControl(message, handlers) {
  if (!message || message.author !== "owner") return null;
  const h = handlers || {};
  if (message.status === "interrupted") {
    const button = chatElement("button", "chat-retry", "Send again");
    button.type = "button";
    button.addEventListener("click", () => {
      // One press, one resend: the answer replaces this control with the queued message,
      // and a double tap must not become two executions on the server either.
      button.disabled = true;
      if (typeof h.retry === "function") h.retry(message, button);
    });
    return button;
  }
  if (message.status === "unknown") {
    const wrap = chatElement("div", "chat-confirm");
    const ask = chatElement("button", "chat-retry", "Send it again?");
    ask.type = "button";
    ask.addEventListener("click", () => {
      // The question comes first: the assistant may already have acted on the message,
      // so this press asks and never sends.
      ask.disabled = true;
      const sentence = chatElement("p", "chat-ask", CHAT_UNKNOWN_QUESTION);
      const confirm = chatElement("button", "chat-retry", "Send it again");
      confirm.type = "button";
      confirm.addEventListener("click", () => {
        confirm.disabled = true;
        if (typeof h.retry === "function") h.retry(message, confirm);
      });
      const cancel = chatElement("button", "chat-secondary", "Keep it as it is");
      cancel.type = "button";
      cancel.addEventListener("click", () => {
        wrap.removeChild(sentence);
        wrap.removeChild(confirm);
        wrap.removeChild(cancel);
        ask.disabled = false;
      });
      wrap.appendChild(sentence);
      wrap.appendChild(confirm);
      wrap.appendChild(cancel);
    });
    wrap.appendChild(ask);
    return wrap;
  }
  return null;
}

function chatFillNode(node, message, handlers) {
  while (node.firstChild) node.removeChild(node.firstChild);
  node.className = "chat-message" + (message.author === "owner" ? " chat-mine" : "")
    + (message.author === "inbox" ? " chat-from-inbox" : "")
    + (message.kind === "progress" ? " chat-is-progress" : "")
    + (message.kind === "steer" ? " chat-is-steer chat-steer-" + String(message.status || "") : "");
  node.setAttribute("data-message-id", String(message.message_id || ""));
  node.setAttribute("data-seq", String(message.seq === undefined ? "" : message.seq));
  const meta = chatElement("p", "chat-meta");
  chatFillMeta(meta, message);
  node.appendChild(meta);
  node.appendChild(chatElement("p",
    message.kind === "progress" ? "chat-progress" : "chat-text", message.text));
  const carried = chatAttachmentsNode(message);
  if (carried) node.appendChild(carried);
  const detail = chatDetailNode(message);
  if (detail) node.appendChild(detail);
  const anchor = chatLinkNode(message);
  if (anchor) node.appendChild(anchor);
  const retry = chatRetryControl(message, handlers);
  if (retry) node.appendChild(retry);
  const back = chatSteerBackControl(message);
  if (back) node.appendChild(back);
}

function chatMessageNode(message, handlers) {
  const node = chatElement("div", "chat-message");
  chatFillNode(node, message, handlers);
  return node;
}

/** Why a run ended, when the server recorded it: the harness's own word and reason. The
    status word above says what is known about its effects; this line says why it ended,
    so "failed" and "cancelled" do not read as the same thing. */
function chatDetailNode(message) {
  if (!message || message.author !== "owner") return null;
  const detail = String(message.status_detail || "").trim();
  if (!detail) return null;
  return chatElement("p", "chat-detail", detail);
}

/** An update rewrites the SAME element, so a revised progress message never doubles. */
function chatUpdateNode(node, message, handlers) {
  chatFillNode(node, message, handlers);
}

/* ── the conversation ───────────────────────────────────────────────────────── */

function chatSeqOf(node) {
  const seq = Number(node.getAttribute("data-seq"));
  return Number.isFinite(seq) ? seq : Number.POSITIVE_INFINITY;
}

/** Display order is the server's seq, and an unsent message sits at the end. */
function chatOrder(list) {
  if (!list) return;
  const ordered = Array.from(list.children).sort((left, right) => {
    const a = chatSeqOf(left);
    const b = chatSeqOf(right);
    if (a === b) return 0;
    return a < b ? -1 : 1;
  });
  const same = ordered.every((node, index) => node === list.children[index]);
  if (same) return;
  if (typeof list.insertBefore !== "function") {
    while (list.firstChild) list.removeChild(list.firstChild);
    for (const node of ordered) list.appendChild(node);
    return;
  }
  // Only what is out of place moves. A message that arrives
  // while the assistant's indicator or an unsent message sits at the end is one element in the wrong
  // place; taking every message off the page and putting them back to fix that emptied the
  // transcript for a moment, and a browser that holds the reader's place by the text they
  // are looking at lost it: the transcript jumped by most of a screen on every arrival.
  for (let index = 0; index < ordered.length; index += 1) {
    const at = list.children[index] || null;
    if (at !== ordered[index]) list.insertBefore(ordered[index], at);
  }
}

/* ── where the conversation stands ──────────────────────────────────────────────
   The rules every chat product settles on:
     * the transcript is its OWN scroll area; the page never moves, so the text box below
       it stays exactly where it is;
     * it stays at the end only while the reader is at the end, and only moves when
       something actually arrived or grew: a poll that brought nothing moves nothing;
     * a reader who scrolled back is left alone. New messages below them are counted on a
       "jump to latest" button, and pressing it, or sending a message, goes back to the end. */

function chatRenderThinking() {
  chatRenderThinkingBlock();
  chatKeepEnd();        // this block sits beside the conversation and just changed size
}

function chatShowUnreachable(retry) {
  chatShowUnreachableBlock(retry);
  chatKeepEnd();        // this block sits beside the conversation and just changed size
}

function chatClearUnreachable() {
  chatClearUnreachableBlock();
  chatKeepEnd();        // this block sits beside the conversation and just changed size
}

function chatSetEmpty(show) {
  chatSetEmptyBlock(show);
  chatKeepEnd();        // this block sits beside the conversation and just changed size
}

/** A reader at the end stays there when something beside the conversation changed its size. */
function chatKeepEnd() {
  const list = chatNodes().list;
  if (list && chatState.view && chatState.pinned) chatToEnd(list);
}

/* Whether the reader is still at the end is also read from the transcript itself. `pinned` is what the page was last told: it changes when a
   scroll event arrives. A browser that delivers that event late, or not at all, left the
   page believing in a reader who had long scrolled away, and the next message or resize
   took them back to the end. So the page remembers the transcript as it last saw it (its
   height, its box, its width) and, twice a second and whenever its box changes size, looks
   at where the transcript stands: a reader at the end of what the page last saw is still at
   the end, however much has arrived below since; one who stands above it has left, told or
   not.
   This is asked only while the page is at rest. In the middle of its own changes the answer
   is wrong: taking the approval card or an unsent message out of the end and putting it
   back makes the browser pull the transcript up for a moment, which looks exactly like a
   reader who left. Every such change ends by returning to the end (chatKeepEnd), so by the
   next look the transcript is where the page put it. */
function chatReaderGone(list) {
  const top = Number(list.scrollTop);
  const full = Number(chatState.shapeFull);
  const box = Number(chatState.shapeBox);
  if (!Number.isFinite(top) || !(full > 0) || !(box > 0)) return false;   // nothing seen yet
  const wide = Number(list.clientWidth);
  // Another width is another layout: every line moved, and that is not the reader's doing.
  if ((Number.isFinite(wide) ? wide : 0) !== chatState.shapeWide) return false;
  if (chatNearEnd(list)) return false;
  return top + box < full - CHAT_FOLLOW_SLACK_PX;
}

/** Does the reader still hold the end? Lets go of it, and offers the way back, if not. */
function chatHoldsEnd(list) {
  if (!chatState.pinned) return false;
  if (!list || !chatReaderGone(list)) return true;
  chatState.pinned = false;
  chatJumpRender();
  return false;
}

/** The reader asked for the end (Jump to latest, sending, opening the tab): where the
    transcript stood before says nothing about them any more. */
function chatClaimEnd() {
  chatState.pinned = true;
  chatState.shapeFull = -1;
  chatState.shapeBox = -1;
  chatState.shapeWide = -1;
}

/** Is the reader at the end of the conversation? A transcript too short to scroll is. */
function chatNearEnd(list) {
  if (!list) return true;
  const height = Number(list.clientHeight);
  const full = Number(list.scrollHeight);
  const top = Number(list.scrollTop);
  if (!Number.isFinite(height) || !Number.isFinite(full) || !Number.isFinite(top)) return true;
  if (full <= height + 1) return true;
  return (top + height) >= (full - CHAT_FOLLOW_SLACK_PX);
}

/** Move the transcript, and only the transcript, to its end. */
function chatScrollNewest() {
  const list = chatNodes().list;
  if (!list) return;
  chatToEnd(list);
  // Once more after the browser has laid the page out: on an iPhone the box the
  // conversation scrolls in gets its final size a frame later (the tab has just become
  // three fixed regions, the keyboard or the address bar is moving), and an end set before
  // that is no longer the end.
  if (typeof requestAnimationFrame === "function") {
    requestAnimationFrame(() => {
      if (chatState.pinned && !chatReaderMoving()) chatToEnd(list);
    });
  }
  chatState.unseen = 0;
  chatJumpRender();
}

function chatToEnd(list) {
  const full = Number(list.scrollHeight);
  if (!Number.isFinite(full)) return;
  // The scroll event this causes is the page's doing, not the reader's.
  chatState.settleUntil = Date.now() + 250;
  list.scrollTop = full;
  chatShapeNote(list);
}

/** Remember the transcript's size, and say whether it is not the size last remembered. */
function chatShapeNote(list) {
  const full = Number(list.scrollHeight);
  const box = Number(list.clientHeight);
  const changed = full !== chatState.shapeFull || box !== chatState.shapeBox;
  const wide = Number(list.clientWidth);
  chatState.shapeFull = full;
  chatState.shapeBox = box;
  chatState.shapeWide = Number.isFinite(wide) ? wide : 0;
  return changed;
}

/* The reader's own hand on the transcript. The page moves the transcript to
   its end and, for a quarter of a second, treats the scroll events that follow as its own.
   A wheel, a finger or a key inside that quarter second is not the page's doing: before
   this, such a scroll moved the text but left the page believing the reader was still at
   the end, and the next message or resize took them back there. Input from the reader
   ends the page's claim at once, and for a moment after it the position alone decides. */
const CHAT_READER_HOLD_MS = 1000;

function chatReaderMoving() {
  return Date.now() - (Number(chatState.readerAt) || 0) < CHAT_READER_HOLD_MS;
}

function chatReaderInput() {
  chatState.readerAt = Date.now();
  chatState.settleUntil = 0;
}

/** Put one message in the middle of the transcript by moving the transcript alone.
    `scrollIntoView` also moves every box above it, the page included, even one that is
    not allowed to scroll, which is how the text box ended up off the screen. */
function chatCentre(list, node) {
  if (!list || !node) return;
  if (typeof node.getBoundingClientRect !== "function"
      || typeof list.getBoundingClientRect !== "function") {
    if (typeof node.scrollIntoView === "function") node.scrollIntoView({block: "center"});
    return;
  }
  const box = list.getBoundingClientRect();
  const item = node.getBoundingClientRect();
  const top = Number(list.scrollTop) + (item.top - box.top)
    - (Number(list.clientHeight) - item.height) / 2;
  if (Number.isFinite(top)) list.scrollTop = Math.max(0, top);
}

/** The "jump to latest" button: shown only to a reader who is not at the end. */
function chatJumpRender() {
  const jump = document.getElementById("chat-jump");
  if (!jump) return;
  jump.hidden = Boolean(chatState.pinned);
  if (chatState.pinned) return;
  const count = Number(chatState.unseen) || 0;
  jump.textContent = count === 0 ? "Jump to latest"
    : (count === 1 ? "1 new message" : count + " new messages");
}

/** Jump to latest. The window may have moved back into history, in which case the newest
    page is read again; a window that still holds the newest message only scrolls. */
function chatJumpLatest() {
  chatClaimEnd();
  if (chatState.windowAtEnd) {
    chatScrollNewest();
    return;
  }
  chatState.cursor = 0;            // read the newest page, not forward from an old cursor
  chatReadNewest();
}

/** Keep the window's own bounds: the first and last seq the transcript holds. */
function chatTrackWindow(message) {
  const seq = Number(message && message.seq);
  if (!Number.isFinite(seq) || seq < 1) return;
  if (!chatState.oldestSeq || seq < chatState.oldestSeq) chatState.oldestSeq = seq;
  if (seq > chatState.newestSeq) chatState.newestSeq = seq;
}

/** Take one element out of the transcript, whether or not it is still there. */
function chatDetach(parent, node) {
  if (!parent || !node) return;
  try {
    parent.removeChild(node);
  } catch (_) { /* already gone: an element that is not a child has nothing to remove */ }
}

/** Recompute the window's bounds from what is on screen, after a trim. */
function chatWindowBounds() {
  let first = 0;
  let last = 0;
  for (const node of chatState.nodes.values()) {
    const seq = chatSeqOf(node);
    if (!Number.isFinite(seq)) continue;
    if (!first || seq < first) first = seq;
    if (seq > last) last = seq;
  }
  chatState.oldestSeq = first;
  chatState.newestSeq = last;
}

/** The transcript keeps CHAT_WINDOW messages: past that, the far end goes, never the part
    being read. A reader at the end loses the oldest lines; a reader reading history loses
    the newest ones, which is what the jump button reads back. */
function chatTrim() {
  const list = chatNodes().list;
  if (!list) return 0;
  let dropped = 0;
  let droppedNewest = false;
  while (chatState.nodes.size > CHAT_WINDOW) {
    const dropNewest = !chatState.pinned;
    let victim = null;
    let victimSeq = 0;
    for (const [id, node] of chatState.nodes) {
      const seq = chatSeqOf(node);
      if (victim === null) {
        victim = id;
        victimSeq = seq;
        continue;
      }
      if (dropNewest ? seq > victimSeq : seq < victimSeq) {
        victim = id;
        victimSeq = seq;
      }
    }
    if (victim === null) break;
    const node = chatState.nodes.get(victim);
    chatState.nodes.delete(victim);
    chatState.messages.delete(victim);
    chatDetach(list, node);
    chatTraceDrop(victim);
    dropped += 1;
    if (dropNewest) droppedNewest = true;
  }
  if (dropped) {
    chatWindowBounds();
    if (droppedNewest) chatState.windowAtEnd = false;
  }
  return dropped;
}

/** Is the reader at the top of the transcript, where older history is asked for? */
function chatAtTop(list) {
  if (!list) return false;
  const top = Number(list.scrollTop);
  if (!Number.isFinite(top)) return false;
  return top <= CHAT_LOAD_SLACK_PX;
}

function chatApply(messages, options) {
  const o = options || {};
  const quiet = Boolean(o.quiet);          // older history, not something that arrived
  const list = chatNodes().list;
  if (!list || !Array.isArray(messages)) return 0;
  const heightBefore = Number(list.scrollHeight);
  let added = 0;
  let addedFromOthers = 0;
  for (const message of messages) {
    if (!message || !message.message_id) continue;
    if (message.thread_id && message.thread_id !== chatState.threadId) continue;
    // The server already holds the message this page is sending: the stored id has done
    // its work, and the draft goes with it, so nothing is sent a second time.
    const held = chatState.pending;
    if (held && message.client_message_id
        && String(message.client_message_id) === String(held.id)) {
      chatPendingClear(held);
    }
    chatTrackWindow(message);
    const known = chatState.nodes.get(message.message_id);
    if (known) {
      chatState.messages.set(message.message_id, message);
      chatUpdateNode(known, message, chatHandlers);
      chatTraceSync(message);
      continue;
    }
    const node = chatMessageNode(message, chatHandlers);
    chatState.messages.set(message.message_id, message);
    chatState.nodes.set(message.message_id, node);
    list.appendChild(node);
    chatTraceSync(message);
    added += 1;
    if (message.author !== "owner") addedFromOthers += 1;
  }
  chatOrder(list);
  // Nothing arrived and nothing grew: leave the transcript exactly where it is.
  const grew = Number.isFinite(heightBefore) && Number(list.scrollHeight) > heightBefore;
  if (!added && !grew) return added;
  if (chatState.pinned && !quiet) {
    chatScrollNewest();
  } else if (!quiet && addedFromOthers) {
    chatState.unseen = (Number(chatState.unseen) || 0) + addedFromOthers;
    chatJumpRender();
  }
  return added;
}

/** The deep link's message, scrolled to and marked; read once if the page does not hold it. */
function chatFocus(messageId) {
  if (!messageId) return;
  const list = chatNodes().list;
  if (!list) return;
  for (const node of list.children) {
    if (node.getAttribute("data-message-id") !== messageId) continue;
    if (node.getAttribute("data-chat-target") === "1") return;  // already scrolled once
    node.setAttribute("data-chat-target", "1");
    // Once per link, not once per element: a window read again (Jump to latest, a re-read
    // after a gap) builds new elements, and the link must not take the reader back a second time.
    if (chatState.deepLinkShown === messageId) return;
    chatState.deepLinkShown = messageId;
    chatState.pinned = false;         // a named message is where the reader wants to be
    chatState.settleUntil = 0;
    chatCentre(list, node);
    chatJumpRender();
    return;
  }
  chatReadOneMessage(messageId);
}

/* A read of one message is only done when it SUCCEEDED. Marking the id as fetched before
   the request would make the Retry button call this method and return at the guard, so a
   link to a message outside the loaded page could do nothing at all. A failed read leaves
   the id unfetched, so Retry, or the return from the sign-in form, asks home again. */
async function chatReadOneMessage(messageId) {
  if (!messageId) return;
  if (chatState.deepLinkFetched === messageId) return;   // it is on screen already
  if (chatState.deepLinkLoading === messageId) return;   // one read is in flight
  chatState.deepLinkLoading = messageId;
  let result;
  try {
    result = await chatRequest(
      "/api/service-jobs/chat/messages/" + encodeURIComponent(messageId));
  } finally {
    chatState.deepLinkLoading = "";
  }
  if (result.kind === "unauthorised") {
    chatRequireSignIn();            // the id stays unfetched: the read happens after signing in
    return;
  }
  if (result.kind === "unreachable") {
    chatShowUnreachable(() => chatReadOneMessage(messageId));
    return;
  }
  if (result.kind !== "ok" || !result.body || !result.body.message) {
    // A refusal is final: asking again for the same id cannot change the answer.
    if (result.kind === "refused") {
      chatState.deepLinkFetched = messageId;
      chatStatus(chatRefusedSentence(result));
    }
    return;
  }
  const message = result.body.message;
  if (message.thread_id && message.thread_id !== chatState.threadId) return;
  chatState.deepLinkFetched = messageId;
  await chatShowMessageWindow(message);
}

/** Place a linked message the transcript does not hold: read the page AROUND it, so the
    reader sees the conversation it belongs to, then go to it. */
async function chatShowMessageWindow(message) {
  const messageId = String((message && message.message_id) || "");
  if (!messageId) return;
  const seq = Number(message.seq);
  if (chatState.nodes.has(messageId) || !Number.isFinite(seq) || seq < 1) {
    chatApply([message]);
    chatFocus(messageId);
    return;
  }
  const page = await chatRequest(chatThreadPath() + "/messages?before=" + (seq + 1)
    + "&limit=" + CHAT_LIMIT);
  if (page.kind === "unauthorised") {
    chatRequireSignIn();
    return;
  }
  if (page.kind !== "ok" || !page.body) {
    chatReadFailed(page, () => chatShowMessageWindow(message));
    // The message itself is known, so it is shown even when its neighbours could not be read.
    chatApply([message]);
    chatFocus(messageId);
    return;
  }
  const body = page.body || {};
  chatClearUnreachable();
  chatState.pinned = false;          // the reader asked for that message, not for the end
  chatReplaceWindow(Array.isArray(body.messages) ? body.messages : []);
  chatState.olderMore = body.more === true;
  chatApply([message]);              // a page that somehow missed it still shows it
  chatTrim();
  chatNoteRead(body);
  chatFocus(messageId);
}

/** Replace the transcript with one page: the window the reader asked for. */
function chatReplaceWindow(messages) {
  const list = chatNodes().list;
  if (!list) return;
  for (const node of Array.from(chatState.nodes.values())) chatDetach(list, node);
  for (const id of Array.from(chatTrace.nodes.keys())) chatTraceDrop(id);
  chatState.nodes.clear();
  chatState.messages.clear();
  chatState.oldestSeq = 0;
  chatState.newestSeq = 0;
  chatState.windowAtEnd = false;
  chatApply(Array.isArray(messages) ? messages : []);
}

/* ── the live view of a session the assistant started ───────────────────────────
   While a session is running, the Chat tab shows what it is doing beside the
   conversation: a second column on a wide screen, and a strip above the text box on a
   narrow one that opens into a sheet at most half the visible height. One plain line
   per step, its time in this device's own clock, the run's own figures (elapsed, cost,
   the two limits) and the state. It stays after the run ends, until Dismiss, until the
   operator dismisses it, or until the assistant starts another session, which takes its
   place; a dismissed run does not come back on this device.

   THE RULES THIS HALF KEEPS
     - Everything here came from a launcher that masked it before it left the host the
       session runs on. It is written with textContent and rendered as text, never as markup.
     - Live means this page has read home recently: the pane says it is not live after
       12 seconds without a successful read, as the working indicator does, and the
       elapsed clock stops rather than counting on knowledge the page no longer has.
     - The pane is its own scroller, and follows new steps only while the reader is at
       the end of it. It never moves the conversation beside it.
     - No polling while the document is hidden, and none when the tab is not showing. */
const CHAT_LIVE_POLL_MS = 5000;
const CHAT_LIVE_IDLE_POLL_MS = 15000;
const CHAT_LIVE_LIST_MS = 15000;
const CHAT_LIVE_STALE_MS = 12000;
const CHAT_LIVE_WINDOW_MS = 120000;
const CHAT_LIVE_KEEP = 300;
const CHAT_LIVE_FOLLOW_SLACK_PX = 48;
const CHAT_LIVE_DISMISS_KEY = "console-chat-live-dismissed";
const CHAT_LIVE_LAST_KEY = "console-chat-live-last";
const CHAT_LIVE_NOT_LIVE =
  "Not live. This page has no recent read from home, so this is not current.";
const CHAT_LIVE_RUN_ID = /^run_[0-9a-f]{16}$/;
const CHAT_LIVE_KIND_WORDS = {
  say: "says", command: "ran", edit: "edited", read: "read", tool: "used",
  result: "result", note: "launcher",
};

/** Who a line of the session view is from, and what they did: the agent's name as the session
    published it, followed by its word such as "says" or "ran", and "launcher" for the lines
    of the launcher that starts and supervises the session. */
function chatLiveWho(kind) {
  const word = CHAT_LIVE_KIND_WORDS[kind] || "step";
  if (kind === "note" || kind === "result") return word;
  const stats = chatLiveState.stats || {};
  const view = chatLiveState.view || {};
  const agent = String(stats.agent || view.agent_kind || "").trim().slice(0, 12) || "agent";
  return agent + " " + word;
}
const CHAT_LIVE_STATE_WORDS = {
  running: "running", completed: "completed", failed: "failed", cancelled: "cancelled",
};

const chatLiveState = {
  runId: "",             // the run the pane is showing
  selection: 0,           // changes whenever the selected run changes or is dismissed
  readSeq: 0,             // the newest read; an older answer must not apply after it
  view: null,             // that run's entry in the live list, as last read
  lines: new Map(),       // seq -> the line the app answered
  nodes: new Map(),       // seq -> the element showing it
  ordered: [],            // that run's seqs, ascending
  lastSeq: 0,
  stats: {},
  state: "",
  endedAt: 0,             // when the server says the run ended, in ms, or 0
  lastReadAt: 0,          // seconds on this page's own clock at its last successful read
  listReadAt: 0,          // the same for the live list, so it is not read every 5 seconds
  unreachable: false,
  others: 0,              // live runs other than the one shown
  pinned: true,           // the reader is at the end of the steps, so keep them there
  settleUntil: 0,
  open: false,            // the strip is opened into a sheet (narrow screens)
  pinnedOpen: false,      // opened by a Watch press: it stays until dismissed
  dismissed: [],
  timer: 0,
  tick: 0,
};

function chatLiveStore() {
  try {
    return window.localStorage || null;
  } catch (_) {
    return null;                 // a browser with storage switched off is not an error
  }
}

function chatLiveLoadDismissed() {
  const store = chatLiveStore();
  if (!store) return;
  try {
    const held = JSON.parse(String(store.getItem(CHAT_LIVE_DISMISS_KEY) || "[]"));
    if (Array.isArray(held)) {
      chatLiveState.dismissed = held
        .filter((id) => CHAT_LIVE_RUN_ID.test(String(id))).map(String);
    }
  } catch (_) {
    chatLiveState.dismissed = [];    // a refused or unreadable store means nothing is dismissed
  }
}

function chatLiveSaveDismissed() {
  const store = chatLiveStore();
  if (!store) return;
  try {
    store.setItem(CHAT_LIVE_DISMISS_KEY, JSON.stringify(chatLiveState.dismissed.slice(-50)));
  } catch (_) { /* a full or refused store costs the memory of a dismissal, not the pane */ }
}

function chatLiveDismissed(runId) {
  return chatLiveState.dismissed.includes(String(runId || ""));
}

/* A wide screen, and tall enough to hold two columns: the same boundary the stylesheet
   uses, read here so the strip's control is only offered where it does something. */
function chatLiveWide() {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  try {
    return Boolean(window.matchMedia("(min-width: 840px) and (min-height: 480px),"
      + " (min-width: 760px) and (max-height: 480px)").matches);
  } catch (_) {
    return false;
  }
}

/** A step's time in this device's own clock: HH:MM:SS, or "unknown" for one it cannot read. */
function chatLiveClock(at) {
  const when = new Date(String(at || ""));
  if (Number.isNaN(when.getTime())) return "unknown";
  return when.toLocaleTimeString([], {hour12: false, hour: "2-digit", minute: "2-digit",
    second: "2-digit"});
}

/** A money figure as the limits are written: two decimal places, and a figure too small to
    show that way is said rather than drawn as nothing. */
function chatLiveMoney(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "";
  if (number !== 0 && Math.abs(number) < 0.01) return "less than 0.01";
  return number.toFixed(2);
}

/** "5.00 US dollars, 60 minutes": the limits the contract fixes, when the run reported them. */
function chatLiveLimits(stats) {
  const held = stats || {};
  const parts = [];
  if (Number.isFinite(Number(held.budget_usd))) {
    parts.push(Number(held.budget_usd).toFixed(2) + " US dollars");
  }
  if (Number.isFinite(Number(held.minutes))) {
    parts.push(Math.round(Number(held.minutes)) + " minutes");
  }
  return parts.join(", ");
}

/** Is this page's knowledge of the run current? No fresh read means no live claim. */
function chatLiveIsLive() {
  const readAt = Number(chatLiveState.lastReadAt);
  if (!readAt || chatLiveState.unreachable) return false;
  if ((Date.now() - readAt * 1000) > CHAT_LIVE_STALE_MS) return false;
  return chatState.assistant !== "unreachable";
}

/** The run's elapsed seconds, ticking locally between reads and frozen when not live. */
function chatLiveElapsed() {
  const base = Number((chatLiveState.stats || {}).elapsed_s);
  if (!Number.isFinite(base)) return null;
  if (chatLiveState.state !== "running" || !chatLiveIsLive()) {
    return Math.max(0, Math.floor(base));
  }
  const readAt = Number(chatLiveState.lastReadAt);
  const since = readAt ? Math.max(0, Date.now() / 1000 - readAt) : 0;
  return Math.max(0, Math.floor(base + since));
}

function chatLiveLineNode(line) {
  const kind = String((line && line.kind) || "");
  const node = chatElement("p", "chat-live-line");
  node.appendChild(chatElement("span", "chat-live-when", chatLiveClock(line && line.at)));
  node.appendChild(chatElement("span",
    "chat-live-kind chat-live-kind-" + (CHAT_LIVE_KIND_WORDS[kind] ? kind : "tool"),
    chatLiveWho(kind)));
  node.appendChild(chatElement("span", "chat-live-line-text",
    String((line && line.text) || "")));
  return node;
}

/** The newest step, as the collapsed strip reads it. */
function chatLiveNewestText() {
  const last = chatLiveState.ordered.length
    ? chatLiveState.lines.get(chatLiveState.ordered[chatLiveState.ordered.length - 1])
    : null;
  if (!last) return "No step has been reported yet.";
  return chatLiveClock(last.at) + " " + chatLiveWho(String(last.kind))
    + " " + String(last.text || "");
}

function chatLiveNearEnd(list) {
  if (!list) return true;
  const height = Number(list.clientHeight);
  const full = Number(list.scrollHeight);
  const top = Number(list.scrollTop);
  if (!Number.isFinite(height) || !Number.isFinite(full) || !Number.isFinite(top)) return true;
  if (full <= height + 1) return true;
  return (top + height) >= (full - CHAT_LIVE_FOLLOW_SLACK_PX);
}

function chatLiveToEnd(list) {
  const full = Number(list.scrollHeight);
  if (!Number.isFinite(full)) return;
  chatLiveState.settleUntil = Date.now() + 250;   // this move is the page's, not the reader's
  list.scrollTop = full;
}

/** One line into the pane's own scroller, in seq order, and the newest 300 kept there too. */
function chatLiveRenderLines() {
  const list = document.getElementById("chat-live-lines");
  if (!list) return;
  let added = 0;
  for (const seq of chatLiveState.ordered) {
    if (chatLiveState.nodes.has(seq)) continue;
    const node = chatLiveLineNode(chatLiveState.lines.get(seq));
    node.setAttribute("data-seq", String(seq));
    chatLiveState.nodes.set(seq, node);
    list.appendChild(node);
    added += 1;
  }
  while (chatLiveState.ordered.length > CHAT_LIVE_KEEP) {
    const oldest = chatLiveState.ordered.shift();
    const node = chatLiveState.nodes.get(oldest);
    chatLiveState.nodes.delete(oldest);
    chatLiveState.lines.delete(oldest);
    if (node) list.removeChild(node);
  }
  const empty = document.getElementById("chat-live-empty");
  if (empty) empty.hidden = chatLiveState.ordered.length > 0;
  if (added) {
    const newest = document.getElementById("chat-live-newest");
    if (newest) newest.textContent = chatLiveNewestText();
    // Only a reader who is at the end of the steps follows the newest of them.
    if (chatLiveState.pinned) chatLiveToEnd(list);
  }
}

function chatLiveRenderStats() {
  const statsNode = document.getElementById("chat-live-stats");
  const nowNode = document.getElementById("chat-live-now");
  const stats = chatLiveState.stats || {};
  const live = chatLiveIsLive();
  const elapsed = chatLiveElapsed();
  const parts = [];
  if (elapsed !== null) {
    parts.push("Elapsed " + chatElapsedWords(elapsed) + (live ? "" : " (stopped)"));
  }
  if (stats.cost_usd !== null && stats.cost_usd !== undefined
      && Number.isFinite(Number(stats.cost_usd))) {
    const limits = chatLiveLimits(stats);
    parts.push("cost " + chatLiveMoney(stats.cost_usd)
      + (limits ? " of " + limits : " so far"));
  } else if (chatLiveLimits(stats)) {
    parts.push("limits " + chatLiveLimits(stats));
  }
  if (stats.turns !== null && stats.turns !== undefined && Number.isFinite(Number(stats.turns))) {
    const turns = Number(stats.turns);
    parts.push(turns + (turns === 1 ? " turn" : " turns"));
  }
  if (statsNode) {
    statsNode.textContent = parts.length ? parts.join(" · ")
      : "No figures have been reported yet.";
  }
  if (nowNode) nowNode.textContent = elapsed === null ? "" : chatElapsedWords(elapsed);
}

/** Who is doing the work, with which model and effort, when the run said so. */
function chatLiveMetaText() {
  const view = chatLiveState.view || {};
  const stats = chatLiveState.stats || {};
  const parts = [];
  if (view.agent_kind) parts.push(String(view.agent_kind));
  if (stats.model) parts.push(String(stats.model));
  if (stats.effort) parts.push("effort " + String(stats.effort));
  return parts.join(" · ") || "agent not reported";
}

/** Everything the pane says, from what the last read held. */
function chatLiveRender() {
  const pane = document.getElementById("chat-live");
  if (!pane) return;
  if (!chatLiveState.runId) {
    pane.hidden = true;
    return;
  }
  const live = chatLiveIsLive();
  const state = String(chatLiveState.state || "running");
  pane.hidden = false;
  pane.setAttribute("data-state", CHAT_LIVE_STATE_WORDS[state] || state);
  pane.className = "chat-live" + (chatLiveState.open ? " chat-live-open" : "")
    + (live ? "" : " chat-live-stale");
  const view = chatLiveState.view || {};
  const title = document.getElementById("chat-live-title");
  if (title) title.textContent = String(view.title || ("A session " + assistantName() + " started"));
  const stateNode = document.getElementById("chat-live-state");
  if (stateNode) stateNode.textContent = CHAT_LIVE_STATE_WORDS[state] || state;
  const meta = document.getElementById("chat-live-meta");
  if (meta) meta.textContent = chatLiveMetaText();
  const note = document.getElementById("chat-live-note");
  if (note) {
    const lines = [];
    if (!live && state === "running") lines.push(CHAT_LIVE_NOT_LIVE);
    if (chatLiveState.others > 0) {
      lines.push("+" + chatLiveState.others + " more under Running");
    }
    note.textContent = lines.join(" ");
    note.hidden = lines.length === 0;
  }
  const toggle = document.getElementById("chat-live-toggle");
  if (toggle) {
    toggle.textContent = chatLiveState.open ? "Hide the steps" : "Show the steps";
    toggle.setAttribute("aria-expanded", chatLiveState.open ? "true" : "false");
  }
  const newest = document.getElementById("chat-live-newest");
  if (newest) newest.textContent = chatLiveNewestText();
  chatLiveRenderStats();
  chatLiveRenderLines();
}

/** Show the pane for one run. `pinnedOpen` is a Watch press, which holds its run. */
function chatLiveShow(runId, options) {
  const o = options || {};
  const id = String(runId || "");
  if (!CHAT_LIVE_RUN_ID.test(id)) return;
  const changed = chatLiveState.runId !== id;
  if (changed) chatLiveState.selection += 1;
  chatLiveState.runId = id;
  chatLiveState.pinnedOpen = Boolean(o.pinnedOpen);
  if (changed) {
    chatLiveState.view = null;
    chatLiveState.lines.clear();
    chatLiveState.nodes.clear();
    chatLiveState.ordered.length = 0;
    chatLiveState.lastSeq = 0;
    chatLiveState.stats = {};
    chatLiveState.state = "";
    chatLiveState.endedAt = 0;
    chatLiveState.pinned = true;
    chatLiveState.open = Boolean(o.open);
  }
  chatLiveRender();
}

function chatLiveClose(dismiss) {
  chatLiveState.selection += 1;      // an answer already on its way is not this pane's
  if (dismiss && chatLiveState.runId) {
    chatLiveState.dismissed.push(chatLiveState.runId);
    chatLiveSaveDismissed();
    chatLiveForget();
  }
  chatLiveState.runId = "";
  chatLiveState.view = null;
  chatLiveState.lines.clear();
  chatLiveState.nodes.clear();
  chatLiveState.ordered.length = 0;
  chatLiveState.lastSeq = 0;
  chatLiveState.stats = {};
  chatLiveState.state = "";
  chatLiveState.endedAt = 0;
  chatLiveState.others = 0;
  chatLiveState.open = false;
  chatLiveState.pinnedOpen = false;
  chatLiveState.unreachable = false;
  const list = document.getElementById("chat-live-lines");
  if (list) {
    while (list.firstChild) list.removeChild(list.firstChild);
  }
  const pane = document.getElementById("chat-live");
  if (pane) pane.hidden = true;
}

/** The run's entry in the live list, if it names the run the pane is showing. */
function chatLiveFind(runs, runId) {
  for (const entry of runs) {
    if (entry && entry.run_id === runId) return entry;
  }
  return null;
}

/** The live list: the newest run that is not dismissed is the one the pane shows. */
function chatLiveApplyList(runs) {
  const listed = (Array.isArray(runs) ? runs : []).filter((run) => run && run.run_id);
  const open = listed.filter((run) => !chatLiveDismissed(run.run_id));
  const mine = chatLiveState.runId ? chatLiveFind(listed, chatLiveState.runId) : null;
  if (mine) {
    chatLiveState.view = mine;
    chatLiveState.state = String(mine.state || chatLiveState.state || "running");
    chatLiveState.stats = mine.stats && typeof mine.stats === "object" ? mine.stats : {};
    chatLiveState.endedAt = mine.ended_at ? Date.parse(String(mine.ended_at)) : 0;
    if (!Number.isFinite(chatLiveState.endedAt)) chatLiveState.endedAt = 0;
  }
  // A session the live list no longer carries stays on screen: it ended, and the operator
  // may not have read it yet. A session the assistant starts later takes its place.
  const held = chatLiveState.runId;
  const heldEnded = Boolean(held) && chatLiveState.state !== "running" && chatLiveState.state !== "";
  const fresh = open.length ? open[0] : null;      // the server lists them newest first
  const takeOver = Boolean(fresh) && Boolean(held) && fresh.run_id !== held && heldEnded
    && !chatLiveState.pinnedOpen && String(fresh.state || "running") === "running";
  if ((!held || takeOver) && open.length) {
    const newest = open[0];
    chatLiveShow(newest.run_id, {});
    chatLiveState.view = newest;
    chatLiveState.state = String(newest.state || "running");
    chatLiveState.stats = newest.stats && typeof newest.stats === "object" ? newest.stats : {};
    chatLiveState.endedAt = newest.ended_at ? Date.parse(String(newest.ended_at)) : 0;
    if (!Number.isFinite(chatLiveState.endedAt)) chatLiveState.endedAt = 0;
  }
  chatLiveState.others = open.filter((run) => run.run_id !== chatLiveState.runId).length;
  if (chatLiveState.runId) chatLiveRemember();
  else chatLiveRestore();
}

/** The stored lines and the figures for the run the pane is showing. */
function chatLiveApplyActivity(body) {
  const held = body || {};
  chatLiveState.state = String(held.state || chatLiveState.state || "running");
  chatLiveState.stats = held.stats && typeof held.stats === "object" ? held.stats : {};
  const lines = Array.isArray(held.lines) ? held.lines : [];
  for (const line of lines) {
    const seq = Number(line && line.seq);
    if (!Number.isFinite(seq) || chatLiveState.lines.has(seq)) continue;
    chatLiveState.lines.set(seq, line);
    chatLiveState.ordered.push(seq);
  }
  chatLiveState.ordered.sort((left, right) => left - right);
  const last = Number(held.last_seq);
  if (Number.isFinite(last)) chatLiveState.lastSeq = Math.max(chatLiveState.lastSeq, last);
  for (const seq of chatLiveState.ordered) {
    chatLiveState.lastSeq = Math.max(chatLiveState.lastSeq, seq);
  }
}

/** A read that did not arrive: the pane says it is not live and keeps what it has. */
function chatLiveFail() {
  chatLiveState.unreachable = true;
  chatLiveRender();
}

async function chatLiveRead() {
  if (!chatState.view) return;
  // Every answer belongs to the selection and the read that asked for it. A read that
  // started earlier, or for another run, is discarded before it can change a line, the
  // state, the cursor, the figures or this page's claim that it can reach home.
  const seq = ++chatLiveState.readSeq;
  const selection = chatLiveState.selection;
  const current = () => seq === chatLiveState.readSeq && chatState.view
    && selection === chatLiveState.selection;
  const now = Date.now();
  const needList = !chatLiveState.runId
    || chatLiveState.state !== "running"
    || (now - Number(chatLiveState.listReadAt)) >= CHAT_LIVE_LIST_MS;
  if (needList) {
    const listed = await chatRequest("/api/service-jobs/inbox/live");
    if (!current()) return;
    if (listed.kind === "unauthorised") {
      chatLiveFail();
      return;
    }
    if (listed.kind !== "ok" || !listed.body) {
      chatLiveFail();
      return;
    }
    chatLiveState.listReadAt = Date.now();
    chatLiveState.unreachable = false;
    chatLiveState.lastReadAt = Date.now() / 1000;
    chatLiveApplyList(listed.body.runs);
    chatLiveRender();
  }
  if (!chatLiveState.runId) return;
  const runId = chatLiveState.runId;
  const runSelection = chatLiveState.selection;
  const page = await chatRequest("/api/service-jobs/inbox/runs/"
    + encodeURIComponent(runId) + "/activity?after=" + chatLiveState.lastSeq);
  if (seq !== chatLiveState.readSeq || !chatState.view
      || chatLiveState.runId !== runId || chatLiveState.selection !== runSelection) return;
  if (page.kind === "unauthorised") {
    chatLiveFail();
    return;
  }
  if (page.kind !== "ok" || !page.body) {
    chatLiveFail();
    return;
  }
  chatLiveState.lastReadAt = Date.now() / 1000;
  chatLiveState.unreachable = false;
  chatLiveApplyActivity(page.body);
  chatLiveRender();
}

/** Kept for its callers; see the note inside. */
function chatLiveCheckClose() {
  // Nothing closes a finished session on its own: a run stays on screen, readable, until
  // Dismiss, or until the assistant starts another session, which takes its place.
}

/* The session the pane last showed, kept on this device so a reload or a new day still has
   it: its id and the words of its header. The lines are read again from home. */
function chatLiveRemember() {
  const store = chatLiveStore();
  if (!store || !chatLiveState.runId) return;
  const view = chatLiveState.view || {};
  try {
    store.setItem(CHAT_LIVE_LAST_KEY, JSON.stringify({run_id: chatLiveState.runId,
      title: String(view.title || ""), agent_kind: String(view.agent_kind || "")}));
  } catch (_) { /* a refused store costs the memory of the last session, not the pane */ }
}

function chatLiveForget() {
  const store = chatLiveStore();
  if (!store) return;
  try { store.removeItem(CHAT_LIVE_LAST_KEY); } catch (_) { /* nothing to forget */ }
}

/** With nothing live, show the last session again unless it is dismissed. */
function chatLiveRestore() {
  const store = chatLiveStore();
  if (!store || chatLiveState.runId) return false;
  let held = null;
  try { held = JSON.parse(store.getItem(CHAT_LIVE_LAST_KEY) || "null"); } catch (_) { held = null; }
  if (!held || !CHAT_LIVE_RUN_ID.test(String(held.run_id || ""))) return false;
  if (chatLiveDismissed(held.run_id)) return false;
  chatLiveShow(held.run_id, {});
  chatLiveState.view = {run_id: held.run_id, title: String(held.title || ""),
    agent_kind: String(held.agent_kind || "")};
  chatLiveState.state = "ended";         // not live; the activity read says how it ended
  return true;
}

function chatLiveStopPolling() {
  if (chatLiveState.timer) {
    clearTimeout(chatLiveState.timer);
    chatLiveState.timer = 0;
  }
}

/** Every 5 seconds while a run is live, the list every 15 seconds otherwise. */
function chatLiveDelay() {
  if (chatLiveState.runId && chatLiveState.state === "running") return CHAT_LIVE_POLL_MS;
  return CHAT_LIVE_IDLE_POLL_MS;
}

function chatLiveSchedule() {
  chatLiveStopPolling();
  if (!chatState.view) return;
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
  chatLiveState.timer = setTimeout(chatLivePoll, chatLiveDelay());
}

async function chatLivePoll() {
  chatLiveState.timer = 0;
  if (!chatState.view) return;
  await chatLiveRead();
  chatLiveSchedule();
}

/** The Watch press in Running: open Chat with the pane on that exact run. */
function chatLiveWatch(runId) {
  const id = String(runId || "");
  if (!CHAT_LIVE_RUN_ID.test(id)) return;
  chatLiveShow(id, {pinnedOpen: true, open: true});
  chatSetView();
  chatLiveRead();
  chatLiveSchedule();
}

function chatLiveToggle() {
  if (chatLiveWide()) return;      // at this width the steps are always shown
  chatLiveState.open = !chatLiveState.open;
  chatLiveRender();
}

function chatLiveTick() {
  if (!chatLiveState.runId) return;
  chatLiveRenderStats();
  chatLiveCheckClose();
}

/** The pane's own elements. It is built with the Chat tab and ships hidden. */
function chatLiveBuild(parent) {
  const pane = chatElement("aside", "chat-live");
  pane.id = "chat-live";
  pane.hidden = true;
  pane.setAttribute("aria-live", "polite");
  // The conversation has the whole card until a session is showing: the two-column
  // arrangement is switched by this class, never left reserving an empty column.
  const paneShown = () => {
    if (parent && parent.classList && typeof parent.classList.toggle === "function") {
      parent.classList.toggle("chat-has-live", !pane.hidden);
    }
  };
  if (typeof MutationObserver === "function") {
    try {
      new MutationObserver(paneShown).observe(pane, {attributes: true, attributeFilter: ["hidden"]});
    } catch (_) { /* a page without it keeps one column, which still works */ }
  }
  const head = chatElement("div", "chat-live-head");
  head.id = "chat-live-head";
  const top = chatElement("div", "chat-live-title-row");
  const title = chatElement("p", "chat-live-title", ("A session " + assistantName() + " started"));
  title.id = "chat-live-title";
  const state = chatElement("span", "chat-live-state", "running");
  state.id = "chat-live-state";
  const dismiss = chatElement("button", "chat-live-dismiss", "Dismiss");
  dismiss.type = "button";
  dismiss.id = "chat-live-dismiss";
  dismiss.setAttribute("aria-label", "Dismiss the live view of this session");
  dismiss.addEventListener("click", () => chatLiveClose(true));
  top.appendChild(title);
  top.appendChild(state);
  top.appendChild(dismiss);
  head.appendChild(top);
  const meta = chatElement("p", "chat-live-meta", "agent not reported");
  meta.id = "chat-live-meta";
  head.appendChild(meta);
  const stats = chatElement("p", "chat-live-stats", "No figures have been reported yet.");
  stats.id = "chat-live-stats";
  head.appendChild(stats);
  const note = chatElement("p", "chat-live-note", "");
  note.id = "chat-live-note";
  note.hidden = true;
  head.appendChild(note);
  // The collapsed strip on a narrow screen: the newest step and the elapsed time.
  const strip = chatElement("div", "chat-live-strip");
  strip.id = "chat-live-strip";
  const newest = chatElement("span", "chat-live-newest", "No step has been reported yet.");
  newest.id = "chat-live-newest";
  const now = chatElement("span", "chat-live-now", "");
  now.id = "chat-live-now";
  strip.appendChild(newest);
  strip.appendChild(now);
  // The one control of the strip, on the same row as the newest step: on a phone that row
  // is the whole of the closed strip, so the target has to be inside it, not under it.
  const toggle = chatElement("button", "chat-live-toggle", "Show the steps");
  toggle.type = "button";
  toggle.id = "chat-live-toggle";
  toggle.setAttribute("aria-expanded", "false");
  toggle.addEventListener("click", chatLiveToggle);
  strip.appendChild(toggle);
  head.appendChild(strip);
  pane.appendChild(head);
  const lines = chatElement("div", "chat-live-lines");
  lines.id = "chat-live-lines";
  const empty = chatElement("p", "chat-live-empty", "No step has been reported yet.");
  empty.id = "chat-live-empty";
  lines.appendChild(empty);
  // Reading back stops the following; the page's own move is not the reader scrolling.
  lines.addEventListener("scroll", () => {
    if (chatLiveState.pinned && Date.now() < chatLiveState.settleUntil) return;
    chatLiveState.pinned = chatLiveNearEnd(lines);
  });
  // The reader's own wheel, finger or key ends the page's claim on the next scroll event,
  // as in the conversation.
  for (const name of ["wheel", "touchstart", "touchmove", "pointerdown", "keydown"]) {
    lines.addEventListener(name, () => { chatLiveState.settleUntil = 0; }, {passive: true});
  }
  pane.appendChild(lines);
  parent.appendChild(pane);
  chatLiveState.tick = setInterval(chatLiveTick, 1000);
  if (chatLiveState.tick && typeof chatLiveState.tick.unref === "function") {
    chatLiveState.tick.unref();
  }
}

function chatLiveBoot() {
  chatLiveLoadDismissed();
  if (!chatState.view) return;      // opening the Chat tab starts the polling
  chatLiveRead();
  chatLiveSchedule();
}

/* ── what the assistant did during a turn ───────────────────────────────────
   The counts of a turn arrive on the operator's message with every poll (`message.trace`). The
   strip under that message is built from them and from this device's two switches; the
   detail is read from home when a line is opened, and read again when the counts say it
   grew. The strip is an element of the conversation placed straight after its message
   (half a seq later), so the order is the conversation's own and nothing else has to know
   about it. Everything in it is text that the relay masked and the server cut. */

function chatTraceLoadPrefs() {
  if (chatTrace.loaded) return;
  chatTrace.loaded = true;
  const store = chatLiveStore();
  if (!store) return;
  try {
    chatTrace.showTools = store.getItem(CHAT_SHOW_TOOLS_KEY) === "1";
    chatTrace.showReasoning = store.getItem(CHAT_SHOW_REASONING_KEY) === "1";
  } catch (_) { /* a refused store means both switches start off, as they do anyway */ }
}

/**
 * The two switches follow the operator between devices: what Settings holds at home
 * is put in force once it has been read, and this device keeps a copy so the next open does
 * not wait for it. A read that fails changes nothing.
 */
function chatTraceAdoptPrefs(prefs) {
  if (!prefs || typeof prefs !== "object") return;
  const tools = prefs.show_tools === true;
  const reasoning = prefs.show_reasoning === true;
  if (tools === chatTrace.showTools && reasoning === chatTrace.showReasoning) return;
  chatTrace.showTools = tools;
  chatTrace.showReasoning = reasoning;
  chatTraceSavePref(CHAT_SHOW_TOOLS_KEY, tools);
  chatTraceSavePref(CHAT_SHOW_REASONING_KEY, reasoning);
  chatTraceRenderOptions();
  chatTraceSyncAll();
}
if (typeof window !== "undefined") window.chatTraceAdoptPrefs = chatTraceAdoptPrefs;

function chatTraceSavePref(key, on) {
  const store = chatLiveStore();
  if (!store) return;
  try {
    if (on) store.setItem(key, "1");
    else store.removeItem(key);
  } catch (_) { /* a refused store costs the memory of the switch, not the switch */ }
}

/** The two switches above the conversation. Shown only for what the server switched on. */
function chatTraceRenderOptions() {
  const row = document.getElementById("chat-view-options");
  if (!row) return;
  const features = chatState.features || {};
  const tools = document.getElementById("chat-show-tools");
  const reasoning = document.getElementById("chat-show-reasoning");
  if (tools) {
    tools.hidden = !features.trace;
    tools.setAttribute("aria-pressed", chatTrace.showTools ? "true" : "false");
  }
  if (reasoning) {
    reasoning.hidden = !(features.trace && features.reasoning);
    reasoning.setAttribute("aria-pressed", chatTrace.showReasoning ? "true" : "false");
  }
  row.hidden = !features.trace;
}

function chatTraceToggle(which) {
  if (which === "tools") {
    chatTrace.showTools = !chatTrace.showTools;
    chatTraceSavePref(CHAT_SHOW_TOOLS_KEY, chatTrace.showTools);
  } else {
    chatTrace.showReasoning = !chatTrace.showReasoning;
    chatTraceSavePref(CHAT_SHOW_REASONING_KEY, chatTrace.showReasoning);
  }
  if (typeof inboxPrefsSave === "function") {
    inboxPrefsSave(which === "tools" ? {show_tools: chatTrace.showTools}
      : {show_reasoning: chatTrace.showReasoning});
  }
  chatTraceRenderOptions();
  chatTraceSyncAll();
  chatKeepEnd();
}

function chatTraceSyncAll() {
  for (const message of chatState.messages.values()) chatTraceSync(message);
  chatOrder(chatNodes().list);
}

function chatTraceDrop(messageId) {
  const node = chatTrace.nodes.get(messageId);
  if (node) chatDetach(node.parentNode || chatNodes().list, node);
  chatTrace.nodes.delete(messageId);
  chatTrace.open.delete(messageId);
  chatTrace.detail.delete(messageId);
}

function chatTraceOpen(messageId) {
  let held = chatTrace.open.get(messageId);
  if (!held) {
    held = {tools: false, reasoning: false, calls: new Set()};
    chatTrace.open.set(messageId, held);
  }
  return held;
}

/** "3 tool calls · 1 failed", and "so far" while the turn is still going. */
function chatTraceToolsWords(summary) {
  const tools = Number(summary.tools) || 0;
  const failed = Number(summary.failed) || 0;
  const parts = [tools === 1 ? "1 tool call" : tools + " tool calls"];
  if (failed) parts.push(failed + " failed");
  if (!summary.ended) parts.push("so far");
  return parts.join(" · ");
}

/** What is missing from a trace, each as one sentence. Nothing missing is no sentence. */
function chatTraceCaveats(summary, body) {
  const said = [];
  const limits = (body && body.limits) || {};
  const dropped = Number(summary.dropped) || 0;
  if (dropped) {
    said.push(dropped + (dropped === 1 ? " later event was" : " later events were")
      + " not kept: one turn keeps at most " + (Number(limits.events) || 400) + ".");
  }
  if (summary.gap) said.push(("Some events were no longer held by " + assistantName() + " when this was read."));
  if (summary.incomplete) said.push("The turn ended before its last events were read.");
  if (body && body.pruned) {
    said.push("The detail of this turn is no longer kept: only the newest "
      + (Number(limits.turns) || 50) + " turns keep theirs.");
  }
  return said;
}

function chatTraceSeconds(value) {
  const seconds = Number(value);
  if (!Number.isFinite(seconds)) return "";
  if (seconds < 10) return (Math.round(seconds * 10) / 10) + "s";
  return chatElapsedWords(seconds);
}

/** A call's line shows the start of what it was asked to do, cut in words here and ended
    with an ellipsis the reader can see; the whole of it is one press away. */
const CHAT_TRACE_EXCERPT = 72;
function chatTraceExcerpt(text) {
  const first = String(text || "").split("\n")[0].trim();
  if (first.length <= CHAT_TRACE_EXCERPT && first === String(text || "").trim()) return first;
  return first.slice(0, CHAT_TRACE_EXCERPT).replace(/\s+$/, "") + "…";
}

/** How one call ended, in a word the operator can scan a list for. */
function chatTraceCallState(item) {
  if (item.state === "failed") return "failed";
  if (item.state === "running") return "running";
  if (item.state === "unfinished") return "no finish recorded";
  return chatTraceSeconds(item.duration) || "done";
}

function chatTraceCount(number) {
  try { return Number(number).toLocaleString("en-GB"); } catch (_) { return String(number); }
}

/** One call: its line, and under it what it was asked to do when the line is opened. */
function chatTraceCallNode(messageId, item, index) {
  const open = chatTraceOpen(messageId).calls.has(index);
  const wrap = chatElement("li", "chat-trace-call chat-trace-call-" + String(item.state || "ok"));
  const line = chatElement("button", "chat-trace-call-line");
  line.type = "button";
  line.setAttribute("aria-expanded", open ? "true" : "false");
  line.appendChild(chatElement("span", "chat-trace-call-tool", String(item.tool || "tool")));
  line.appendChild(chatElement("span", "chat-trace-call-input",
    item.input ? chatTraceExcerpt(item.input)
      : (item.unpaired ? "(its start was not recorded)" : "")));
  line.appendChild(chatElement("span", "chat-trace-call-state", chatTraceCallState(item)));
  line.addEventListener("click", () => {
    const calls = chatTraceOpen(messageId).calls;
    if (calls.has(index)) calls.delete(index);
    else calls.add(index);
    chatTraceRender(messageId);
  });
  wrap.appendChild(line);
  if (!open) return wrap;
  const detail = chatElement("div", "chat-trace-call-detail");
  detail.appendChild(chatElement("p", "chat-trace-label",
    "Asked to do" + (item.input_cut ? " (shortened)" : "")));
  const input = chatElement("pre", "chat-trace-pre",
    String(item.input || (assistantName() + "'s API published no input for this call.")));
  input.setAttribute("tabindex", "0");
  detail.appendChild(input);
  if (item.result) {
    // What the tool returned. A long result is kept as its first and its last
    // part; the line between them says how much is missing, so nothing reads as complete
    // when it is not.
    const omitted = Number(item.result_omitted) || 0;
    const length = Number(item.result_len) || 0;
    detail.appendChild(chatElement("p", "chat-trace-label", "Result"
      + (length ? " (" + chatTraceCount(length) + " characters"
        + (omitted ? ", the middle left out" : "") + ")"
        : (item.result_cut ? " (shortened)" : ""))));
    const result = chatElement("pre", "chat-trace-pre", String(item.result));
    result.setAttribute("tabindex", "0");
    detail.appendChild(result);
    if (omitted) {
      detail.appendChild(chatElement("p", "chat-trace-gap",
        "\u2026 " + chatTraceCount(omitted) + " characters not kept \u2026"));
      if (item.result_tail) {
        const tail = chatElement("pre", "chat-trace-pre", String(item.result_tail));
        tail.setAttribute("tabindex", "0");
        detail.appendChild(tail);
      }
    }
  } else if (item.state === "ok" || item.state === "failed") {
    detail.appendChild(chatElement("p", "chat-trace-label", "Result"));
    detail.appendChild(chatElement("p", "chat-trace-note",
      "Nothing was kept of what this call returned."));
  }
  wrap.appendChild(detail);
  return wrap;
}

/** A line of the list that is not a call: an addition landing, a helper, the run ending. */
function chatTraceEventWords(item) {
  if (item.type === "steer") return (assistantName() + " took your addition to this turn.");
  if (item.type === "run_break") return "Sent again: a new run of the same message.";
  if (item.type === "run_end") {
    return "The run ended as " + String(item.word || "ended")
      + (item.text ? ": " + String(item.text) : ".");
  }
  if (item.type === "subagent") {
    return (item.phase === "start" ? "Started a helper" : "A helper finished")
      + (item.text ? ": " + String(item.text) : ".");
  }
  return "";
}

/** The opened list of a turn's calls, from the detail last read. */
function chatTraceToolsBody(messageId, summary) {
  const box = chatElement("div", "chat-trace-body");
  const held = chatTrace.detail.get(messageId);
  if (!held || (!held.body && held.loading)) {
    box.appendChild(chatElement("p", "chat-trace-note", "Reading the calls…"));
    return box;
  }
  if (!held.body) {
    box.appendChild(chatElement("p", "chat-trace-note chat-warn",
      "The calls could not be read from home."));
    const again = chatElement("button", "chat-secondary", "Retry");
    again.type = "button";
    again.addEventListener("click", () => chatTraceRead(messageId, true));
    box.appendChild(again);
    return box;
  }
  const list = chatElement("ol", "chat-trace-calls");
  (Array.isArray(held.body.items) ? held.body.items : []).forEach((item, index) => {
    if (!item) return;
    if (item.type === "tool") {
      list.appendChild(chatTraceCallNode(messageId, item, index));
      return;
    }
    const words = chatTraceEventWords(item);
    if (words) list.appendChild(chatElement("li", "chat-trace-event", words));
  });
  if (list.children.length) box.appendChild(list);
  for (const sentence of chatTraceCaveats(summary, held.body)) {
    box.appendChild(chatElement("p", "chat-trace-note chat-warn", sentence));
  }
  box.appendChild(chatElement("p", "chat-trace-note",
    ("Each line is the short preview " + assistantName() + "'s API publishes, with secrets masked. It publishes")
    + " no result text unless one is shown."));
  return box;
}

/** The opened reasoning of a turn: the model's own published words, in order. */
function chatTraceReasoningBody(messageId) {
  const box = chatElement("div", "chat-trace-body");
  const held = chatTrace.detail.get(messageId);
  if (!held || (!held.body && held.loading)) {
    box.appendChild(chatElement("p", "chat-trace-note", "Reading the reasoning…"));
    return box;
  }
  if (!held.body) {
    box.appendChild(chatElement("p", "chat-trace-note chat-warn",
      "The reasoning could not be read from home."));
    return box;
  }
  for (const item of (Array.isArray(held.body.items) ? held.body.items : [])) {
    if (!item || (item.type !== "reasoning" && item.type !== "note")) continue;
    box.appendChild(chatElement("p", "chat-trace-label",
      (item.type === "note" ? "Said while working" : "Reasoning")
      + (item.live ? " (still thinking)" : "")
      + (item.cut ? " (shortened)" : "")));
    box.appendChild(chatElement("p", "chat-trace-reasoning", String(item.text || "")));
    if (item.omitted && item.tail) {
      box.appendChild(chatElement("p", "chat-trace-gap",
        "\u2026 " + chatTraceCount(item.omitted) + " characters not kept \u2026"));
      box.appendChild(chatElement("p", "chat-trace-reasoning", String(item.tail)));
    }
  }
  return box;
}

function chatTraceLine(label, open, onPress) {
  const line = chatElement("button", "chat-trace-line", label);
  line.type = "button";
  line.setAttribute("aria-expanded", open ? "true" : "false");
  line.addEventListener("click", onPress);
  return line;
}

/** Build, rebuild or remove the strip under one owner message. */
function chatTraceRender(messageId) {
  const message = chatState.messages.get(messageId);
  const list = chatNodes().list;
  const features = chatState.features || {};
  const summary = message && message.trace && typeof message.trace === "object"
    ? message.trace : null;
  const mine = message && message.author === "owner" && message.kind !== "steer";
  const wantTools = Boolean(mine && summary && features.trace && chatTrace.showTools
    && ((Number(summary.tools) || 0) > 0 || (Number(summary.dropped) || 0) > 0));
  const thoughts = summary ? (Number(summary.reasoning) || 0) + (Number(summary.notes) || 0) : 0;
  const wantReasoning = Boolean(mine && summary && features.trace && features.reasoning
    && chatTrace.showReasoning && (thoughts > 0 || summary.ended));
  if (!list || (!wantTools && !wantReasoning)) {
    const old = chatTrace.nodes.get(messageId);
    if (old) chatDetach(old.parentNode || list, old);
    chatTrace.nodes.delete(messageId);
    return;
  }
  const open = chatTraceOpen(messageId);
  let node = chatTrace.nodes.get(messageId);
  if (!node) {
    node = chatElement("div", "chat-trace");
    node.setAttribute("data-trace-for", messageId);
    node.setAttribute("role", "group");
    node.setAttribute("aria-label", ("What " + assistantName() + " did for the message above"));
    chatTrace.nodes.set(messageId, node);
    list.appendChild(node);
  }
  // Half a seq after its message: after it, and before whatever came next.
  node.setAttribute("data-seq", String(Number(message.seq) + 0.5));
  while (node.firstChild) node.removeChild(node.firstChild);
  if (wantTools) {
    node.appendChild(chatTraceLine(chatTraceToolsWords(summary), open.tools, () => {
      open.tools = !open.tools;
      if (open.tools) chatTraceRead(messageId, false);
      chatTraceRender(messageId);
    }));
    if (open.tools) node.appendChild(chatTraceToolsBody(messageId, summary));
  }
  if (wantReasoning) {
    if (thoughts > 0) {
      node.appendChild(chatTraceLine("Reasoning · " + thoughts
        + (thoughts === 1 ? " note" : " notes"), open.reasoning, () => {
        open.reasoning = !open.reasoning;
        if (open.reasoning) chatTraceRead(messageId, false);
        chatTraceRender(messageId);
      }));
      if (open.reasoning) node.appendChild(chatTraceReasoningBody(messageId));
    } else {
      node.appendChild(chatElement("p", "chat-trace-note",
        "No reasoning was published for this turn."));
    }
  }
}

/** A message arrived or changed: bring its strip in step, and its opened detail up to date. */
function chatTraceSync(message) {
  if (!message || !message.message_id) return;
  const id = String(message.message_id);
  chatTraceRender(id);
  const open = chatTrace.open.get(id);
  if (chatTrace.nodes.has(id) && open && (open.tools || open.reasoning)) chatTraceRead(id, false);
}

/** Read one turn's detail when it is opened, and again when its counts moved on. */
async function chatTraceRead(messageId, force) {
  const message = chatState.messages.get(messageId);
  const rev = Number(message && message.trace && message.trace.rev) || 0;
  let held = chatTrace.detail.get(messageId);
  if (!held) {
    held = {rev: -1, body: null, loading: false, failed: false};
    chatTrace.detail.set(messageId, held);
  }
  if (held.loading) return;
  if (!force && held.body && held.rev === rev) return;
  if (!force && held.failed && held.rev === rev) return;   // Retry asks again, a poll does not
  held.loading = true;
  const result = await chatRequest("/api/service-jobs/chat/messages/"
    + encodeURIComponent(messageId) + "/trace");
  held.loading = false;
  if (chatTrace.detail.get(messageId) !== held) return;     // dropped while it was read
  if (result.kind === "unauthorised") {
    chatRequireSignIn();
    return;
  }
  held.rev = rev;
  if (result.kind === "ok" && result.body && Array.isArray(result.body.items)) {
    held.body = result.body;
    held.failed = false;
  } else {
    held.failed = true;
  }
  chatTraceRender(messageId);
  chatKeepEnd();
}

/* ── adding to the turn the assistant is working on ─────────────────────────
   Send has one meaning and keeps it: a new message, taken up after this turn. While the assistant is
   working (and this page has a live read, and it is not waiting for an approval), a second
   button offers the other thing: the text goes into the turn it is working on. The answer
   is always a line of the conversation that says what became of it. The text leaves the box
   only when the assistant took it; anything else leaves it there, where Send makes it a message. */

/** The message whose turn can be added to right now, or "" when there is none. */
function chatSteerTarget(state) {
  const features = chatState.features || {};
  const held = state || chatThinkingState();
  if (!features.steer || !held.show || !held.canStop || held.approval) return "";
  return String(held.messageId || "");
}

function chatSteerRender(state) {
  const row = document.getElementById("chat-steer-row");
  const button = document.getElementById("chat-steer");
  if (!row || !button) return;
  const target = chatSteerTarget(state);
  const was = row.hidden;
  row.hidden = !target;
  button.disabled = Boolean(chatState.steering && chatState.steering.busy);
  button.textContent = button.disabled ? "Adding…" : "Add to this turn";
  if (was !== row.hidden) chatKeepEnd();   // the row sits beside the conversation
}

async function chatSteer() {
  const target = chatSteerTarget();
  const area = chatNodes().input;
  const text = area ? String(area.value || "").trim() : "";
  if (!target) {
    chatStatus("There is no turn to add to right now. Send makes this a new message.");
    chatSteerRender();
    return;
  }
  if (!text) {
    chatStatus("Write what to add to this turn first.");
    return;
  }
  if (text.length > CHAT_STEER_MAX) {
    chatStatus("An addition to a turn is at most " + CHAT_STEER_MAX + " characters; this is "
      + text.length + ". Send makes it a new message.");
    return;
  }
  if (chatState.attachments.length) {
    chatStatus("An addition to a turn is text only. Remove the attachment, or use Send.");
    return;
  }
  // The same words for the same message keep their id, so a press whose answer was lost and
  // a second tap are the same addition on the server, never two.
  let held = chatState.steering;
  if (held && held.busy) return;
  if (!held || held.text !== text || held.target !== target) {
    held = {id: chatNewClientId(), text: text, target: target, busy: false};
    chatState.steering = held;
  }
  held.busy = true;
  chatSteerRender();
  const result = await chatRequest("/api/service-jobs/chat/messages/"
    + encodeURIComponent(target) + "/steer", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({client_message_id: held.id, text: text})});
  held.busy = false;
  if (result.kind === "unauthorised") {
    chatSteerRender();
    chatRequireSignIn();
    return;
  }
  if (result.kind === "unreachable") {
    // Not known to be stored: the id is kept, so pressing again cannot make a second one.
    // Retry reads the conversation first: it shows the addition if home did store it, and
    // whether there is still a turn to add to.
    chatSteerRender();
    chatShowUnreachable(chatRefresh);
    return;
  }
  chatState.steering = null;
  chatSteerRender();
  if (result.kind !== "ok" || !result.body || !result.body.message) {
    chatStatus(chatRefusedSentence(result) + " Your text is still in the box.");
    return;
  }
  const stored = result.body.message;
  chatClearUnreachable();
  chatClaimEnd();
  chatApply([stored]);
  chatTrim();
  if (stored.status === "added") {
    if (area && String(area.value || "").trim() === text) {
      area.value = "";
      chatGrow(area);
    }
    chatState.draft = area ? String(area.value || "") : "";
    chatDraftSave(chatState.draft);
    chatStatus(("Added to the turn " + assistantName() + " is working on."));
  } else {
    chatStatus((stored.status_detail || "It was not added.") + " Your text is still in the box.");
  }
  chatSchedule();
}

/** Under an addition the assistant did not take: put its words back in the box, to send or edit. */
function chatSteerBackControl(message) {
  if (!message || message.kind !== "steer") return null;
  if (message.status !== "not_added" && message.status !== "unconfirmed") return null;
  const button = chatElement("button", "chat-retry", "Put it in the box");
  button.type = "button";
  button.addEventListener("click", () => {
    const area = chatNodes().input;
    if (!area) return;
    const have = String(area.value || "");
    const words = String(message.text || "");
    if (have.trim() !== words.trim()) {
      area.value = have.trim() ? have.replace(/\s+$/, "") + "\n\n" + words : words;
    }
    chatState.draft = String(area.value || "");
    chatDraftSave(chatState.draft);
    chatGrow(area);
    if (typeof area.focus === "function") area.focus();
  });
  return button;
}

/* ── sending ────────────────────────────────────────────────────────────────── */

function chatThreadPath() {
  return "/api/service-jobs/chat/threads/" + encodeURIComponent(chatState.threadId);
}

function chatNewClientId() {
  if (typeof crypto !== "undefined" && crypto
      && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const part = () => Math.floor(Math.random() * 0x100000000).toString(16).padStart(8, "0");
  return "c-" + part() + part();
}

/** One pending message per send identity: a second tap and a retry reuse its
    client_message_id only when the text, the reply target and the ordered attachment
    ids are the same selection. A different file is a different message. */
function chatQueue(text, replyTo) {
  const pending = chatState.pending;
  const reply = String(replyTo || "");
  const held = pending && Array.isArray(pending.attachments) ? pending.attachments : [];
  const ready = chatAttachReadyIds();
  // After a reload the tray is empty but the stored pending still carries the uploads it
  // is sent with; no new selection means it is still that same send.
  const attachments = ready.length ? ready : held;
  if (pending && pending.text === text && String(pending.replyTo || "") === reply
      && JSON.stringify(attachments) === JSON.stringify(held)) return pending;
  if (pending) chatDropPending(pending);   // the operator replaced the text
  const fresh = {id: chatNewClientId(), text: text, replyTo: reply, node: null, sent: false,
    attachments: attachments};
  chatState.pending = fresh;
  return fresh;
}

/* ── attachments ───────────────────────────────────────────────────────────
   An image, a text file or any other file can be attached to a message, by the Attach
   button, by pasting from the clipboard or by dropping it on the composer. A file is
   uploaded as soon as it is attached, so Send carries only its id; the tray above the text
   box shows what is attached and what is refused, in words. Images go to the assistant as
   images, a text file as text. */
const CHAT_ATTACH_MAX = 4;
const CHAT_ATTACH_IMAGE_BYTES = 3 * 1024 * 1024;
const CHAT_ATTACH_IMAGE_TYPES = ["image/png", "image/jpeg", "image/webp", "image/gif"];
const CHAT_ATTACH_ONLY_TEXT = "(see the attachment)";

function chatAttachReadyIds() {
  return chatState.attachments.filter((item) => item.status === "ready" && item.id)
    .map((item) => item.id);
}

function chatBytesWords(size) {
  const n = Number(size) || 0;
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return Math.round(n / 1024) + " KB";
  return (Math.round(n / 104857.6) / 10) + " MB";
}

/** A screenshot larger than the limit is redrawn smaller as a JPEG; anything the browser
    cannot redraw is sent as it is and the server says what is wrong with it. */
async function chatAttachShrink(file) {
  if (!file || !CHAT_ATTACH_IMAGE_TYPES.includes(file.type)
      || Number(file.size) <= CHAT_ATTACH_IMAGE_BYTES) return file;
  if (typeof createImageBitmap !== "function" || typeof document.createElement !== "function") {
    return file;
  }
  try {
    const bitmap = await createImageBitmap(file);
    const scale = Math.min(1, 2200 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.85));
    if (!blob || blob.size > CHAT_ATTACH_IMAGE_BYTES) return file;
    blob.name = String(file.name || "image").replace(/\.[A-Za-z0-9]+$/, "") + ".jpg";
    return blob;
  } catch (_) {
    return file;
  }
}

function chatAttachRender() {
  const tray = document.getElementById("chat-attachments");
  if (!tray) return;
  while (tray.firstChild) tray.removeChild(tray.firstChild);
  tray.hidden = chatState.attachments.length === 0;
  for (const item of chatState.attachments) {
    const chip = chatElement("div", "chat-attach-chip chat-attach-" + item.status);
    if (item.preview) {
      const image = document.createElement("img");
      image.className = "chat-attach-thumb";
      image.alt = "";
      image.src = item.preview;
      chip.appendChild(image);
    }
    const words = chatElement("span", "chat-attach-name", item.name);
    chip.appendChild(words);
    chip.appendChild(chatElement("span", "chat-attach-note",
      item.status === "uploading" ? "uploading…"
        : item.status === "failed" ? item.note : chatBytesWords(item.size)));
    const remove = chatElement("button", "inbox-secondary chat-attach-remove", "Remove");
    remove.type = "button";
    remove.setAttribute("aria-label", "Remove " + item.name);
    remove.addEventListener("click", () => chatAttachRemove(item));
    chip.appendChild(remove);
    tray.appendChild(chip);
  }
  chatKeepEnd();        // the tray sits beside the conversation and just changed size
}

function chatAttachRemove(item) {
  chatState.attachments = chatState.attachments.filter((held) => held !== item);
  if (item.preview && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
    try { URL.revokeObjectURL(item.preview); } catch (_) { /* already gone */ }
  }
  chatAttachRender();
}

/** Clear only the uploads one sent message carried; a file picked after Send keeps its
    place in the tray when that older acknowledgment arrives. */
function chatAttachClear(pending) {
  const carried = new Set(
    Array.isArray(pending && pending.attachments) ? pending.attachments : []);
  for (const item of chatState.attachments.slice()) {
    if (!pending || carried.has(item.id)) chatAttachRemove(item);
  }
}

/** Attach what the operator picked, pasted or dropped: each file is uploaded at once. */
async function chatAttach(files) {
  const list = Array.from(files || []).filter(Boolean);
  for (const original of list) {
    if (chatState.attachments.length >= CHAT_ATTACH_MAX) {
      chatStatus("A message carries at most " + CHAT_ATTACH_MAX + " attachments.");
      break;
    }
    const file = await chatAttachShrink(original);
    const name = String(file.name || original.name || "pasted image");
    const item = {name: name, size: Number(file.size) || 0, status: "uploading", id: "",
      note: "", preview: ""};
    if (CHAT_ATTACH_IMAGE_TYPES.includes(file.type) && typeof URL !== "undefined"
        && typeof URL.createObjectURL === "function") {
      try { item.preview = URL.createObjectURL(file); } catch (_) { item.preview = ""; }
    }
    chatState.attachments.push(item);
    chatAttachRender();
    const result = await chatRequest("/api/service-jobs/chat/attachments", {method: "POST",
      headers: {"Content-Type": file.type || "application/octet-stream",
                "X-Attachment-Name": encodeURIComponent(name)}, body: file});
    if (!chatState.attachments.includes(item)) continue;        // removed while it uploaded
    if (result.kind === "unauthorised") {
      chatAttachRemove(item);
      chatRequireSignIn();
      return;
    }
    if (result.kind === "ok" && result.body && result.body.attachment) {
      item.status = "ready";
      item.id = String(result.body.attachment.attachment_id || "");
      item.size = Number(result.body.attachment.size) || item.size;
    } else {
      item.status = "failed";
      item.note = result.kind === "refused" && result.body
        ? String(result.body.detail || result.body.error || "refused")
        : "not uploaded: home did not answer";
    }
    chatAttachRender();
  }
}

/** The files of a paste or a drop: the clipboard's image after a snip is one of them. */
function chatAttachFromTransfer(transfer) {
  if (!transfer) return [];
  const found = [];
  const files = transfer.files ? Array.from(transfer.files) : [];
  for (const file of files) if (file) found.push(file);
  if (!found.length && transfer.items) {
    for (const entry of Array.from(transfer.items)) {
      if (entry && entry.kind === "file" && typeof entry.getAsFile === "function") {
        const file = entry.getAsFile();
        if (file) found.push(file);
      }
    }
  }
  return found;
}

/** What a message carries, under its text: an image as a picture, a file as its name. */
function chatAttachmentsNode(message) {
  const held = Array.isArray(message.attachments) ? message.attachments : [];
  if (!held.length) return null;
  const box = chatElement("div", "chat-attachments");
  for (const item of held) {
    if (!item || !/^att_[0-9a-f]{16}$/.test(String(item.attachment_id || ""))) continue;
    const link = document.createElement("a");
    link.className = "chat-attachment";
    link.href = "/api/service-jobs/chat/attachments/" + item.attachment_id;
    link.target = "_blank";
    link.rel = "noopener";
    if (item.kind === "image") {
      const image = document.createElement("img");
      image.className = "chat-attachment-image";
      image.alt = String(item.name || "attached image");
      image.width = 220;             // the box is fixed, so a picture that arrives late
      image.height = 150;            // moves nothing in the conversation
      image.src = link.href;
      link.appendChild(image);
    } else {
      link.className = "chat-attachment chat-attachment-file";
      link.textContent = String(item.name || "file") + " · " + chatBytesWords(item.size);
    }
    box.appendChild(link);
  }
  return box;
}

function chatRenderPending(pending) {
  const list = chatNodes().list;
  if (!list || pending.node) return;
  const node = chatElement("div", "chat-message chat-mine chat-unsent");
  node.setAttribute("data-message-id", pending.id);
  const meta = chatElement("p", "chat-meta");
  meta.appendChild(chatElement("span", "chat-author", "You"));
  meta.appendChild(chatElement("span", "chat-sep", " · "));
  meta.appendChild(chatElement("span", "chat-time", chatTime(Date.now() / 1000)));
  meta.appendChild(chatElement("span", "chat-sep", " · "));
  meta.appendChild(chatElement("span", "chat-status chat-status-unsent", "unsent"));
  node.appendChild(meta);
  node.appendChild(chatElement("p", "chat-text", pending.text));
  const carried = Array.isArray(pending.attachments) ? pending.attachments.length : 0;
  if (carried) {
    node.appendChild(chatElement("p", "chat-attach-count",
      carried === 1 ? "1 attachment" : carried + " attachments"));
  }
  pending.node = node;
  list.appendChild(node);
  chatOrder(list);
}

function chatDropPending(pending) {
  const list = chatNodes().list;
  if (pending && pending.node && list) chatDetach(list, pending.node);
  if (pending) pending.node = null;
  if (chatState.pending === pending) chatState.pending = null;
}

/** The server answered this id (or the operator replaced it): the stored id and the draft go.
    An acknowledgment for an older send never edits the composer of a newer one. */
function chatPendingClear(pending) {
  const current = chatState.pending === pending;
  chatDropPending(pending);
  chatPendingSave(chatState.pending);   // whatever is still outstanding, or nothing
  if (!current) return;
  const sent = pending ? pending.text : "";
  const area = chatNodes().input;
  if (area && area.value === sent) area.value = "";
  if (chatState.draft === sent) {
    chatState.draft = "";
    chatDraftSave("");
  }
}

/** A valid 200: the message is stored, so the bubble becomes the record and the draft goes. */
function chatConfirmed(pending, message) {
  if (!message || !message.message_id) {
    chatStatus("The server accepted the message but did not send it back.");
    return;
  }
  chatClearUnreachable();
  chatSetEmpty(false);
  chatAttachClear(pending);          // only this message's uploads are stored now
  chatPendingClear(pending);
  chatApply([message]);
  chatTrim();
  chatRenderThinking();
  chatFocus(chatState.deepLink);
  chatSchedule();
}

async function chatSend() {
  const area = chatNodes().input;
  let text = area ? String(area.value || "") : "";
  if (chatState.attachments.some((item) => item.status === "uploading")) {
    chatStatus("An attachment is still uploading. Send when it has finished.");
    return;
  }
  if (chatState.attachments.some((item) => item.status === "failed")) {
    chatStatus("An attachment was not accepted. Remove it, then send.");
    return;
  }
  if (!text.trim() && chatAttachReadyIds().length) text = CHAT_ATTACH_ONLY_TEXT;
  if (!text.trim()) {
    chatStatus(("Write something for " + assistantName() + " first."));
    return;
  }
  if (text.length > 8000) {
    chatStatus("A message is at most 8000 characters; this one is "
      + text.length + ".");
    return;
  }
  const pending = chatQueue(text);
  chatState.draft = text;
  chatDraftSave(text);
  // The id is stored WITH the draft, before the request leaves: an answer that never
  // arrives, or a reload while it is on its way, must not send the same words twice.
  chatPendingSave(pending);
  chatRenderPending(pending);
  chatClaimEnd();                   // sending is asking to see the answer arrive
  chatScrollNewest();
  chatSetEmpty(false);
  await chatSendPending(pending);
}

/** One send under a pending message's own id. A retry reuses it, so nothing doubles. */
async function chatSendPending(pending) {
  if (!pending || !pending.id) return;
  pending.sent = true;              // this page has asked; only a reload asks again by itself
  const result = await chatRequest(chatThreadPath() + "/messages", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(Object.assign(
      {client_message_id: pending.id, text: pending.text,
       reply_to: String(pending.replyTo || "")},
      Array.isArray(pending.attachments) && pending.attachments.length
        ? {attachments: pending.attachments} : {})),
  });
  if (result.kind === "unauthorised") {
    chatRequireSignIn();
    return;
  }
  if (result.kind !== "ok") {
    chatReadFailed(result, () => chatSendPending(pending));
    return;
  }
  chatConfirmed(pending, result.body && result.body.message);
}

/** Reconcile the message this device has sent but not seen confirmed, when the page went
    away.

    The stored id is looked for in the conversation first: if the server already holds it,
    the draft is cleared and nothing is sent. If it does not, the send is tried again under
    the SAME id, so a message the server stored and never told this page about is replayed by
    the server instead of being stored a second time. A deliberate later send of the same
    words is a new Send press, which has a new id, and is allowed. */
async function chatReconcilePending() {
  const pending = chatState.pending;
  if (!pending || !pending.id) return;
  const page = await chatRequest(chatThreadPath() + "/messages?newest=1&limit=" + CHAT_LIMIT);
  if (page.kind === "refused" && page.status === 404) {
    chatState.threadKnown = false;
    chatStatus(chatRefusedSentence(page));
    return;
  }
  if (page.kind !== "ok") {
    chatReadFailed(page, chatReconcilePending);   // the id stays stored, and is tried again
    return;
  }
  const body = page.body || {};
  chatClearUnreachable();
  chatState.windowAtEnd = true;
  chatState.olderMore = body.more === true;
  chatApply(Array.isArray(body.messages) ? body.messages : []);
  chatTrim();
  chatNoteRead(body);
  chatRenderThinking();
  chatSetEmpty(chatState.messages.size === 0 && !chatState.pending);
  chatFocus(chatState.deepLink);
  if (chatState.pending !== pending) return;      // the read found it and cleared it
  await chatSendPending(pending);
}

async function chatRetry(message) {
  if (!message || !message.message_id) return;
  const result = await chatRequest(
    "/api/service-jobs/chat/messages/" + encodeURIComponent(message.message_id) + "/retry",
    {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
  if (result.kind === "unauthorised") {
    chatRequireSignIn();
    return;
  }
  if (result.kind !== "ok") {
    chatReadFailed(result, () => chatRetry(message));
    return;
  }
  chatClearUnreachable();
  if (result.body && result.body.message) {
    chatApply([result.body.message]);
    chatTrim();
  }
  chatStatus(("Sent again. " + assistantName() + " has the retry."));
  chatSchedule();
}

/* The one handler a rendered message needs: the retry control calls back into here. */
const chatHandlers = {retry: chatRetry};

/* ── reading the conversation, and polling ──────────────────────────────────── */

/** What every successful read of the conversation says about this page's own state. */
function chatNoteRead(body) {
  const page = body || {};
  const cursor = Number(page.cursor);
  if (Number.isFinite(cursor) && cursor > chatState.cursor) chatState.cursor = cursor;
  chatState.assistant = typeof page.assistant === "string" ? page.assistant : "unknown";
  if (Object.prototype.hasOwnProperty.call(page, "approval")) {
    const held = page.approval;
    chatState.approval = held && typeof held === "object" && held.request_id ? held : null;
  }
  chatState.checkedAt = Number(page.checked_at) || 0;
  chatState.lastReadAt = Date.now() / 1000;
  if (page.features && typeof page.features === "object") {
    const was = JSON.stringify(chatState.features);
    chatState.features = {trace: page.features.trace === true,
      reasoning: page.features.reasoning === true, steer: page.features.steer === true};
    if (JSON.stringify(chatState.features) !== was) {
      chatTraceRenderOptions();
      chatTraceSyncAll();
    }
  }
  chatStatus(chatAssistantSentence(chatState.assistant, chatState.checkedAt));
}

/** The first read of a conversation is its NEWEST page, not six batches from zero.

    Reading forward from cursor zero walks the whole history and then shows an old message,
    and it leaves an ever-growing DOM behind it. The newest page also carries the thread's
    newest change as its cursor, so the poll after it carries only what arrives from then
    on. */
async function chatReadNewest() {
  const page = await chatRequest(chatThreadPath() + "/messages?newest=1&limit=" + CHAT_LIMIT);
  if (page.kind === "refused" && page.status === 404) {
    chatState.threadKnown = false;
    chatStatus(chatRefusedSentence(page));
    return;
  }
  if (page.kind !== "ok") {
    chatReadFailed(page, chatRefresh);
    return;
  }
  const body = page.body || {};
  chatClearUnreachable();
  chatState.olderMore = body.more === true;
  chatReplaceWindow(Array.isArray(body.messages) ? body.messages : []);
  chatState.windowAtEnd = true;
  chatTrim();
  chatNoteRead(body);
  chatRenderThinking();
  chatSetEmpty(chatState.messages.size === 0 && !chatState.pending);
  chatFocus(chatState.deepLink);
}

/** Older history, read when the reader scrolls to the top. The message under their eye does
    not move: the transcript keeps its place by the height the older page added above it. */
async function chatLoadOlder() {
  if (chatState.loadingOlder || !chatState.olderMore) return;
  const list = chatNodes().list;
  if (!list || chatState.oldestSeq <= 1) {
    chatState.olderMore = false;
    return;
  }
  const before = chatState.oldestSeq;
  const heightBefore = Number(list.scrollHeight);
  const topBefore = Number(list.scrollTop);
  chatState.loadingOlder = true;
  let page;
  try {
    page = await chatRequest(chatThreadPath() + "/messages?before=" + before
      + "&limit=" + CHAT_LIMIT);
  } finally {
    chatState.loadingOlder = false;
  }
  if (page.kind === "unauthorised") {
    chatRequireSignIn();
    return;
  }
  if (page.kind !== "ok" || !page.body) {
    chatReadFailed(page, chatLoadOlder);
    return;
  }
  const body = page.body || {};
  chatClearUnreachable();
  chatState.olderMore = body.more === true;
  const added = chatApply(Array.isArray(body.messages) ? body.messages : [], {quiet: true});
  if (!added) {
    chatState.olderMore = false;        // an empty page is the end of the history
    return;
  }
  const grew = Number(list.scrollHeight) - heightBefore;
  if (Number.isFinite(grew) && Number.isFinite(topBefore) && grew > 0) {
    chatState.settleUntil = Date.now() + 250;   // this move is the page's, not the reader's
    list.scrollTop = topBefore + grew;
  }
  chatTrim();
}

async function chatReadMessages() {
  if (chatState.cursor === 0) {
    await chatReadNewest();          // nothing read yet: open at the newest message
    return;
  }
  let guard = 0;
  while (guard < 6) {
    guard += 1;
    const page = await chatRequest(chatThreadPath() + "/messages?after="
      + chatState.cursor + "&limit=" + CHAT_LIMIT);
    if (page.kind === "refused" && page.status === 404) {
      // The assistant's thread is not there any more: read the list again before saying
      // anything about the conversation.
      chatState.threadKnown = false;
      chatStatus(chatRefusedSentence(page));
      return;
    }
    if (page.kind !== "ok") {
      chatReadFailed(page, chatRefresh);
      return;
    }
    const body = page.body || {};
    chatClearUnreachable();
    chatApply(Array.isArray(body.messages) ? body.messages : []);
    chatTrim();
    chatNoteRead(body);
    chatRenderThinking();
    chatSetEmpty(chatState.messages.size === 0 && !chatState.pending);
    chatFocus(chatState.deepLink);
    if (body.more !== true) return;
  }
}

async function chatRefresh() {
  if (!chatState.threadKnown) {
    if (chatState.messages.size === 0) chatStatus("Reading the conversation…");
    const threads = await chatRequest("/api/service-jobs/chat/threads");
    if (threads.kind !== "ok") {
      chatReadFailed(threads, chatRefresh);
      return;
    }
    chatClearUnreachable();
    const listed = Array.isArray(threads.body && threads.body.threads)
      ? threads.body.threads : [];
    const thread = listed.find((entry) => entry && entry.thread_id === CHAT_MAIN_THREAD)
      || listed.find((entry) => entry && entry.thread_id) || null;
    if (!thread) {
      // A valid 200 with no thread is the first use: the server creates the main one
      // when the first message is posted.
      chatState.threadId = CHAT_MAIN_THREAD;
      chatState.assistant = "unknown";
      chatSetEmpty(chatState.messages.size === 0 && !chatState.pending);
      chatStatus(chatAssistantSentence(chatState.assistant, 0));
      chatSchedule();
      return;
    }
    chatState.threadKnown = true;
    chatState.threadId = String(thread.thread_id);
  }
  const held = chatState.pending;
  if (held && !held.sent) {
    // A pending id that outlived the page: reconcile it before anything new is sent.
    await chatReconcilePending();
  } else {
    await chatReadMessages();
  }
  chatSchedule();
}

function chatPollDelay() {
  for (const message of chatState.messages.values()) {
    if (message.author !== "owner") continue;
    if (message.status === "saved" || message.status === "working") {
      return CHAT_ACTIVE_POLL_MS;
    }
  }
  return CHAT_IDLE_POLL_MS;
}

function chatStopPolling() {
  if (chatState.pollTimer) {
    clearTimeout(chatState.pollTimer);
    chatState.pollTimer = 0;
  }
}

function chatSchedule() {
  chatStopPolling();
  if (!chatState.view) return;
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
  chatState.pollTimer = setTimeout(chatPoll, chatPollDelay());
}

async function chatPoll() {
  chatState.pollTimer = 0;
  if (!chatState.view) return;
  await chatRefresh();
}

/* ── sign-in, shared with the inbox ─────────────────────────────────────────── */

function chatApi() {
  return (typeof window !== "undefined" && window.consoleInbox) || null;
}

/** One sign-in for every tab: the inbox owns the form, and returns here afterwards. */
function chatRequireSignIn() {
  const api = chatApi();
  const sentence = ("Sign in to chat with " + assistantName() + ".");
  if (api && typeof api.requireSignIn === "function") {
    api.requireSignIn(sentence, "chat");
    return;
  }
  chatStatus(sentence);
}

/* ── the tab and the view ───────────────────────────────────────────────────── */

function chatSetView() {
  const api = chatApi();
  if (api && typeof api.setView === "function") {
    api.setView("chat");
    return;
  }
  // The inbox script is not on this page, so the tabs are ours alone: switch them
  // here rather than leave a tab that does nothing.
  const shell = document.getElementById("inbox-shell");
  if (shell) shell.hidden = false;
  for (const button of document.querySelectorAll("[data-inbox-view]")) {
    button.setAttribute("aria-selected",
      button.getAttribute("data-inbox-view") === "chat" ? "true" : "false");
  }
  for (const view of document.querySelectorAll(".inbox-view")) {
    view.hidden = view.id !== "inbox-view-chat";
  }
  chatShow();
}

function chatShow() {
  chatState.view = true;
  chatShell(true);
  chatClaimEnd();                   // opening the tab shows the newest message
  if (!chatState.windowAtEnd) {
    // What is on screen is an older window: open at the newest message again.
    chatState.cursor = 0;
  }
  chatRestoreDraft();
  chatScrollNewest();
  chatRefresh();
  chatSchedule();
  chatLiveRead();          // the pane is read the moment the tab is opened
  chatLiveSchedule();
}

function chatHide() {
  chatState.view = false;
  chatStopPolling();
  chatLiveStopPolling();
  chatShell(false);
}

/* ── the Chat tab is laid out like a chat product: three fixed regions ─────────────
   Header and tabs at the top, the conversation scrolling in the middle, the text box at
   the bottom. The page itself does not scroll while Chat is showing. The height comes
   from the visual viewport where the browser has one, because on an iPhone that is the
   part of the screen the on-screen keyboard leaves free; `100dvh` in the stylesheet is
   the answer everywhere else. */

function chatShell(on) {
  if (typeof document === "undefined" || !document.body || !document.body.classList) return;
  if (on) document.body.classList.add("chat-active");
  else document.body.classList.remove("chat-active");
  chatViewport();
}

function chatViewport() {
  if (typeof document === "undefined" || !document.documentElement
      || !document.documentElement.style
      || typeof document.documentElement.style.setProperty !== "function") return;
  const view = typeof window !== "undefined" ? window.visualViewport : null;
  const visible = view && Number(view.height) > 0 ? Math.round(Number(view.height)) : 0;
  const page = typeof window !== "undefined" ? Math.round(Number(window.innerHeight)) : 0;
  // The stylesheet's `100dvh` is the rule and follows any screen by itself. A pixel height
  // is set only while less than the page is visible (an on-screen keyboard), and it is
  // re-read on every change, so no size from an earlier moment is ever kept.
  if (chatState.view && visible && page && visible < page - 1) {
    document.documentElement.style.setProperty("--chat-height", visible + "px");
    // An iPhone scrolls the page up to make room for the keyboard; the shell is already
    // the size of what is left, so put the page back.
    if (typeof window.scrollTo === "function") window.scrollTo(0, 0);
  } else if (typeof document.documentElement.style.removeProperty === "function") {
    document.documentElement.style.removeProperty("--chat-height");
  }
  if (chatState.view && chatState.pinned) chatScrollNewest();
}

/** The text box grows with what is typed, up to about six lines, then scrolls inside. */
function chatGrow(area) {
  if (!area || !area.style) return;
  area.style.height = "auto";
  const wanted = Number(area.scrollHeight);
  if (Number.isFinite(wanted) && wanted > 0) area.style.height = Math.min(wanted, 168) + "px";
}

function chatRestoreDraft() {
  const area = chatNodes().input;
  // A message id that outlived the page is adopted before anything else happens: the first
  // read reconciles it, so the same words are never sent under a second id.
  const stored = chatPendingStored();
  if (stored && !chatState.pending) chatState.pending = stored;
  const pending = chatState.pending;
  if (!chatState.draft) chatState.draft = chatDraftStored() || (pending ? pending.text : "");
  if (chatState.draft && area && !area.value) area.value = chatState.draft;
}

function chatBuild(tablist, shell) {
  const tab = chatElement("button", "inbox-tab", "Chat");
  tab.type = "button";
  tab.id = "chat-tab";
  tab.setAttribute("role", "tab");
  tab.setAttribute("data-inbox-view", "chat");
  tab.setAttribute("aria-selected", "false");
  tab.addEventListener("click", chatSetView);
  if (tablist.firstChild) tablist.insertBefore(tab, tablist.firstChild);
  else tablist.appendChild(tab);

  const panel = document.createElement("div");
  panel.className = "inbox-view";
  panel.id = "inbox-view-chat";
  panel.hidden = true;
  const card = chatElement("div", "card");
  card.appendChild(chatElement("h2", null, "Chat"));
  // The conversation, and beside it the live view of a session the assistant started. The
  // stylesheet lays them in one column on a narrow screen and in two on a wide one.
  const panes = chatElement("div", "chat-panes");
  const conversation = chatElement("div", "chat-conversation");
  panes.appendChild(conversation);
  card.appendChild(panes);
  const state = chatElement("p", "muted", "Reading the conversation…");
  state.id = "chat-state";
  state.setAttribute("role", "status");
  conversation.appendChild(state);
  // The two trace switches. They ship hidden and stay hidden unless the server
  // says the trace is on, so a server without it shows the header it always showed.
  chatTraceLoadPrefs();
  const options = chatElement("div", "chat-view-options");
  options.id = "chat-view-options";
  options.hidden = true;
  options.setAttribute("role", "group");
  options.setAttribute("aria-label", ("What to show of " + assistantName() + "'s work"));
  for (const [id, label, which] of [["chat-show-tools", "Tool calls", "tools"],
    ["chat-show-reasoning", "Reasoning", "reasoning"]]) {
    const toggle = chatElement("button", "chat-view-toggle", label);
    toggle.type = "button";
    toggle.id = id;
    toggle.hidden = true;
    toggle.setAttribute("aria-pressed", "false");
    toggle.addEventListener("click", () => chatTraceToggle(which));
    options.appendChild(toggle);
  }
  conversation.appendChild(options);
  const unreachable = chatElement("div", "chat-unreachable");
  unreachable.id = "chat-unreachable";
  unreachable.hidden = true;
  conversation.appendChild(unreachable);
  const list = chatElement("div", "chat-messages");
  list.id = "chat-messages";
  list.setAttribute("aria-live", "polite");
  // Standing at the end follows new messages; reading back does not get dragged forward.
  const followScroll = () => {
    // A reader at the end whose box has just changed size (or has just been moved here) is
    // not scrolled away; only their own scrolling releases the end.
    // A browser also sends a scroll event when it lays the transcript out again (a fold, a
    // turn, a keyboard, a font arriving): the text is a different height or its box is, and
    // nobody scrolled. Read as the reader leaving, that would let go of the end. With no hand
    // on the transcript it is the page's to answer: the reader was at the end and is put back
    // there. Read before the look below replaces what the page remembers of the transcript.
    const gone = chatReaderGone(list);
    const reshaped = chatShapeNote(list);
    if (chatState.pinned && !gone && !chatReaderMoving()) {
      if (reshaped) {
        if (!chatNearEnd(list)) chatToEnd(list);
        return;
      }
      if (Date.now() < chatState.settleUntil) return;
    }
    chatState.pinned = chatNearEnd(list);
    if (chatState.pinned) chatState.unseen = 0;
    chatJumpRender();
    // Reaching the top of a window that says there is more behind it asks for it.
    if (!chatState.pinned && chatAtTop(list)) chatLoadOlder();
  };
  list.addEventListener("scroll", followScroll);
  // The reader's hand: a wheel or trackpad, a finger, the keys that move a scroll area, and a
  // press on the scroll bar itself. Passive, so none of them delays the scrolling.
  for (const name of ["wheel", "touchstart", "touchmove", "pointerdown", "keydown"]) {
    list.addEventListener(name, chatReaderInput, {passive: true});
  }
  conversation.appendChild(list);
  // The conversation's box changes size without anything arriving: the on-screen keyboard,
  // the assistant's indicator appearing, the phone turning. A reader at the end stays at the
  // end.
  if (typeof ResizeObserver === "function") {
    new ResizeObserver(() => {
      if (chatState.view && !chatReaderMoving() && chatHoldsEnd(list)) chatToEnd(list);
    }).observe(list);
  }
  // The same, without trusting that callback to run (an installed web app on a phone does
  // not always deliver it): the box's own height is compared twice a second while the tab
  // is showing, and a change re-asserts the end for a reader who is there.
  // The transcript's height is compared too: a phone turning reflows every message to a
  // new width and the list can grow taller without its own box changing size, which is the
  // case ResizeObserver cannot see, and the one that can leave a reader at the end 75 px
  // short of it.
  if (typeof setInterval === "function") {
    let seen = -1;
    let seenFull = -1;
    const watch = setInterval(() => {
      if (!chatState.view) return;
      const now = Number(list.clientHeight);
      const full = Number(list.scrollHeight);
      if (!Number.isFinite(now)) return;
      if (chatReaderMoving()) return;      // their hand is on it: the next look decides
      // The reader left and no scroll event said so: stop holding the end for them.
      if (!chatHoldsEnd(list)) {
        seen = now;
        if (Number.isFinite(full)) seenFull = full;
        return;
      }
      if (now === seen && full === seenFull) return;
      seen = now;
      if (Number.isFinite(full)) seenFull = full;
      chatKeepEnd();
    }, 500);
    if (watch && typeof watch.unref === "function") watch.unref();
  }
  const jump = chatElement("button", "chat-jump", "Jump to latest");
  jump.type = "button";
  jump.id = "chat-jump";
  jump.hidden = true;
  jump.addEventListener("click", () => {
    chatJumpLatest();
  });
  conversation.appendChild(jump);
  if (typeof window !== "undefined" && window.visualViewport
      && typeof window.visualViewport.addEventListener === "function") {
    window.visualViewport.addEventListener("resize", chatViewport);
    window.visualViewport.addEventListener("scroll", chatViewport);
  }
  // A fold opening or closing, a phone turning, a window being dragged: the same re-read.
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("resize", chatViewport);
    window.addEventListener("orientationchange", chatViewport);
  }
  // The assistant's turn in progress: below the conversation, above the composer, and hidden
  // whenever there is nothing honest to say about work happening now.
  const thinking = chatElement("div", "chat-thinking");
  thinking.id = "chat-thinking";
  thinking.setAttribute("role", "status");
  thinking.setAttribute("aria-live", "polite");
  thinking.hidden = true;
  conversation.appendChild(thinking);
  const empty = chatElement("p", "muted chat-empty", CHAT_EMPTY);
  empty.id = "chat-empty";
  empty.hidden = true;
  conversation.appendChild(empty);
  const form = chatElement("form", "chat-composer");
  form.id = "chat-composer";
  const area = document.createElement("textarea");
  area.id = "chat-text";
  area.rows = 1;
  area.setAttribute("maxlength", "8000");
  area.setAttribute("placeholder", ("Write to " + assistantName()));
  area.setAttribute("aria-label", ("Message to " + assistantName()));
  area.addEventListener("input", () => {
    chatState.draft = String(area.value || "");
    chatDraftSave(chatState.draft);
    chatGrow(area);
  });
  // With a keyboard and a mouse, Enter sends and Shift+Enter starts a new line. On a touch
  // screen Enter stays a new line: the on-screen keyboard has no Shift+Enter worth teaching.
  area.addEventListener("keydown", (event) => {
    if (!event || event.key !== "Enter" || event.shiftKey || event.isComposing) return;
    if (typeof window.matchMedia !== "function"
        || !window.matchMedia("(hover: hover) and (pointer: fine)").matches) return;
    if (typeof event.preventDefault === "function") event.preventDefault();
    chatSend();
  });
  // Paste (a snip from the clipboard) and drop attach what they carry; a paste of plain
  // text is left alone and lands in the box as always.
  area.addEventListener("paste", (event) => {
    const files = chatAttachFromTransfer(event && event.clipboardData);
    if (!files.length) return;
    if (typeof event.preventDefault === "function") event.preventDefault();
    chatAttach(files);
  });
  form.addEventListener("dragover", (event) => {
    if (event && typeof event.preventDefault === "function") event.preventDefault();
  });
  form.addEventListener("drop", (event) => {
    const files = chatAttachFromTransfer(event && event.dataTransfer);
    if (!files.length) return;
    if (typeof event.preventDefault === "function") event.preventDefault();
    chatAttach(files);
  });
  const tray = chatElement("div", "chat-attach-tray");
  tray.id = "chat-attachments";
  tray.hidden = true;
  tray.setAttribute("aria-label", "Attached to this message");
  form.appendChild(tray);
  // The other thing the text in the box can do while the assistant works: go into this turn. A row
  // of its own above the box, there only while there is a turn to add to.
  const steerRow = chatElement("div", "chat-steer-row");
  steerRow.id = "chat-steer-row";
  steerRow.hidden = true;
  const steer = chatElement("button", "inbox-secondary chat-steer-button", "Add to this turn");
  steer.type = "button";
  steer.id = "chat-steer";
  steer.title = ("Give " + assistantName() + " the text in the box now, for the turn it is working on");
  steer.addEventListener("click", chatSteer);
  steerRow.appendChild(steer);
  steerRow.appendChild(chatElement("span", "chat-steer-hint",
    (assistantName() + " gets it now. Send waits for this turn to end.")));
  form.appendChild(steerRow);
  const picker = document.createElement("input");
  picker.type = "file";
  picker.id = "chat-attach-input";
  picker.multiple = true;
  picker.hidden = true;
  picker.setAttribute("accept", "image/png,image/jpeg,image/webp,image/gif,text/*,"
    + ".md,.log,.json,.yaml,.yml,.csv,.txt,.toml,.ini,.conf,.diff,.patch,.py,.sh,.js,.css,.html");
  picker.addEventListener("change", () => {
    const files = picker.files ? Array.from(picker.files) : [];
    picker.value = "";
    if (files.length) chatAttach(files);
  });
  form.appendChild(picker);
  const attach = chatElement("button", "inbox-secondary chat-attach-button");
  attach.appendChild(chatElement("span", "chat-attach-word", "Attach"));
  const plus = chatElement("span", "chat-attach-plus", "+");
  plus.setAttribute("aria-hidden", "true");
  attach.appendChild(plus);
  attach.type = "button";
  attach.id = "chat-attach";
  attach.setAttribute("aria-label", "Attach an image or a text file. You can also paste an image.");
  attach.title = "Attach an image or a text file (or paste an image into the box)";
  attach.addEventListener("click", () => { if (typeof picker.click === "function") picker.click(); });
  form.appendChild(attach);
  form.appendChild(area);
  const send = chatElement("button", "inbox-primary", "Send");
  send.type = "submit";
  send.id = "chat-send";
  form.appendChild(send);
  form.addEventListener("submit", (event) => {
    if (event && typeof event.preventDefault === "function") event.preventDefault();
    chatSend();
  });
  // The live view sits between the conversation and the text box, so a narrow screen
  // keeps the text box below it, and a wide one has it as the second column.
  chatLiveBuild(panes);
  panes.appendChild(form);
  panel.appendChild(card);
  shell.appendChild(panel);
}

function chatBoot() {
  const tablist = document.querySelector(".inbox-tabs");
  const shell = document.getElementById("inbox-shell");
  if (!tablist || !shell) return;                       // chat is injected with the inbox shell
  chatBuild(tablist, shell);
  chatLiveBoot();
  const api = chatApi();
  if (api && typeof api.registerView === "function") {
    api.registerView("chat", {show: chatShow, hide: chatHide});
  }
  document.addEventListener("visibilitychange", () => {
    if (!chatState.view) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") {
      chatStopPolling();
      chatLiveStopPolling();
      return;
    }
    chatRefresh();
    chatSchedule();
    chatLiveRead();
    chatLiveSchedule();
  });
  // /?watch=<run_id> is the "View session" link the assistant gives when it starts a
  // session: Chat opens with the live view on that run (a finished run shows its stored
  // steps).
  const watch = chatWatchLinkId();
  if (watch) chatLiveWatch(watch);
  const target = chatDeepLinkId();
  if (!target) {
    // No link named a message: come back to Chat when it is the tab the operator is on.
    if (!watch && api && typeof api.wantsChat === "function" && api.wantsChat()) chatSetView();
    return;
  }
  chatState.deepLink = target;
  chatSetView();                    // opens Chat at that message, and it survives a 401
}

/* The small surface the inbox needs: the Watch press in Running opens Chat on that run. */
if (typeof window !== "undefined") {
  window.consoleChat = {watchRun: chatLiveWatch};
}

if (typeof document !== "undefined" && document.querySelector(".inbox-tabs")) {
  chatBoot();
}
