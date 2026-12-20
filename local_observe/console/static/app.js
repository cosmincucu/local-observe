/* The console's client logic.
 *
 * Registers the service worker, then (on demand) requests a Web Push
 * subscription against the server's VAPID public key and registers it with the
 * console backend. The backend validates the device allowlist and checks that
 * the subscription was bound to that key before storing it.
 *
 * WHAT applicationServerKey HAS to be: the 65-octet uncompressed X9.62 point
 * (0x04 || X || Y) of the VAPID key, base64url on the wire (RFC 8292 §3.2 for
 * the "k" parameter, §4.1 for the subscription body — same bytes, and the Push
 * API feeds exactly this octet string to the subscription request). Handing it
 * the SubjectPublicKeyInfo DER instead makes PushManager reject the subscribe
 * call outright, so nothing on this page can explain the failure except the
 * check below.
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

/* ── continuation from another device ─────────────────────────────────────────
   The evidence review page prints a stable link (#investigation=<cycle id>). A
   signed-in phone that follows it lands here first, and this card names the same
   record and the device it came from without opening a review or submitting a grade.
   Both values are bounded identifiers: anything else is not a continuation, and the
   whole card stays empty. Text arrives through `textContent` only. */
const CONTINUATION_ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
const CONTINUATION_DEVICE = /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$/;

function continuationFrom(locationLike) {
  try {
    const loc = locationLike || (typeof window !== "undefined" ? window.location : null);
    if (!loc) return null;
    const query = new URLSearchParams(loc.search || "");
    const fragment = String(loc.hash || "").replace(/^#/, "");
    const pair = fragment.startsWith("investigation=") ? fragment.slice("investigation=".length) : "";
    const cycle = query.get("investigation") || pair;
    if (!CONTINUATION_ID.test(cycle)) return null;
    const asked = query.get("device") || "";
    const device = CONTINUATION_DEVICE.test(asked) ? asked : "";
    return {cycle, device};
  } catch (_) {
    return null;
  }
}

/* Only an HTTPS origin is a route to evidence; a relative guess or any other scheme stays unset
   and the card shows the identifier without offering navigation. */
function continuationTarget(cycle) {
  const base = consoleSetting("evidence_url", "");
  if (typeof base !== "string" || !base.startsWith("https://") || base.length > 512) return null;
  try {
    const url = new URL(base);
    if (url.protocol !== "https:" || !url.hostname || url.username || url.password || url.search || url.hash) return null;
    url.hash = "investigation=" + encodeURIComponent(cycle);
    return url.toString();
  } catch (_) {
    return null;
  }
}

function renderContinuation(locationLike) {
  const card = document.getElementById("continuation-card");
  if (!card) return null;
  const found = continuationFrom(locationLike);
  if (!found) { card.hidden = true; return null; }
  const title = document.getElementById("continuation-title");
  const detail = document.getElementById("continuation-detail");
  const open = document.getElementById("continuation-open");
  title.textContent = "Continue investigation " + found.cycle;
  detail.textContent = (found.device
    ? "Started on " + found.device + ". "
    : "Opened from a link. ")
    + "Nothing was submitted. Review your draft before sending.";
  const target = continuationTarget(found.cycle);
  if (target) {
    open.textContent = "Open evidence review";
    open.setAttribute("href", target);
    open.hidden = false;
  } else {
    open.removeAttribute("href");
    open.hidden = true;
  }
  const ask = document.getElementById("continuation-ask");
  if (ask) ask.onclick = () => {
    const area = document.getElementById("chat-text");
    if (!area) { ask.textContent = "Chat unavailable"; return; }
    document.getElementById("chat-tab")?.click();
    if (!area.value) {
      area.value = "What evidence would clarify investigation " + found.cycle + "?";
      area.dispatchEvent(new Event("input", {bubbles:true}));
    }
    card.hidden = true;
    area.focus();
  };
  card.hidden = false;
  return found;
}

/* The name this browser registers its push subscription under: the first device name the
   installation allows ("devices" in the page settings). The server refuses any other name.
   Nothing is kept in browser storage for this. */
function pushDeviceName() {
  const allowed = consoleSetting("devices", []);
  const names = Array.isArray(allowed) ? allowed.filter((n) => typeof n === "string" && n) : [];
  return names[0] || "";
}

const state = document.getElementById("push-state");
const devConsole = (msg) => { state.textContent = msg; };

async function urlBase64ToUint8Array(base64String) {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function assertVapidPoint(bytes) {
  // Fail here with a sentence, not inside subscribe() with an InvalidAccessError.
  if (bytes.length !== 65 || bytes[0] !== 0x04) {
    throw new Error(
      `the server advertised ${bytes.length} bytes (first octet 0x${bytes[0]?.toString(16)}), ` +
      "not a 65-byte uncompressed P-256 point — the stored key file holds " +
      "an SPKI DER instead: delete the console's VAPID key file (vapid.json) and restart it (it creates a fresh key)"
    );
  }
  return bytes;
}

async function enablePush() {
  const button = document.getElementById("subscribe");
  button.disabled = true;               // one attempt at a time; every path re-enables
  try {
    if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
      devConsole("Web Push is not supported in this browser.");
      return;
    }
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;

    const keyResp = await fetch("/vapid-public-key");
    const { publicKey } = await keyResp.json();

    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: assertVapidPoint(await urlBase64ToUint8Array(publicKey)),
      });
    }

    const res = await fetch("/subscribe", {
      method: "POST",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device: pushDeviceName(),
        endpoint: sub.endpoint,
        p256dh: btoa(String.fromCharCode(...new Uint8Array(sub.getKey("p256dh"))))
          .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
        auth: btoa(String.fromCharCode(...new Uint8Array(sub.getKey("auth"))))
          .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
        app_server_key: publicKey,
      }),
    });
    // A success from this page means the push rail stored the subscription, not
    // merely that this script asked: the backend stores nothing unless its rail
    // did, and answers 502/503 with a reason when it did not, so the retry below
    // is a real retry. A 2xx with no JSON body stays a success, because that
    // status is the backend's own verdict and it is only ever 2xx when the
    // subscription was accepted.
    let answer = null;
    try { answer = await res.json(); } catch (_) { /* no body to read — trust the status */ }
    if (res.ok && !(answer && answer.ok === false)) {
      devConsole(("Push enabled ✓ (VAPID-bound, E2E-encrypted, accepted by " + assistantName() + ")"));
      return;
    }
    const reason = answer && answer.reason ? " — " + answer.reason : "";
    const retry = answer && answer.retry_allowed
      ? " Nothing was registered. Fix the rail, then tap Enable push again."
      : " Nothing was registered.";
    devConsole("Push NOT enabled" + reason + retry);
  } catch (e) {
    devConsole("Push setup failed: " + e.message);
  } finally {
    button.disabled = false;
  }
}

document.getElementById("subscribe").addEventListener("click", enablePush);

// Approvals use the existing operator login, verified by the service against the
// native identity endpoint. Two request kinds reach this page: a service-job plan
// (durable review at the MCP server) and a legacy approval id (the remediation
// queue) — both decide only behind that login.
//
// A service-job review signs in once. The backend's 200 carries a session cookie
// that the browser — not this script — then holds. So `approvalCredential` is the
// credential the operator just typed, held only for the one request that proves
// it; a review that came back through the gate clears it and every later press
// rides the cookie. The legacy rail has no session: it keeps sending the header
// it always sends.
const page = new URL(window.location.href).searchParams;
const approvalId = /^[a-f0-9]{32}$/.test(page.get('service_job_plan') || '')
  ? page.get('service_job_plan') : '';
const legacyId = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(page.get('legacy_approval') || '')
  ? page.get('legacy_approval') : '';
const approvalMode = approvalId ? 'service-job' : (legacyId ? 'legacy' : '');
let approvalCredential = '';
// True once a review has come back through the backend for THIS request: the
// browser holds a session cookie, and a press can be sent without a credential in
// this script. Cleared on a 401 and on sign-out — the two ways it can stop being true.
let reviewSessionLive = false;
// Set true only by a review that came back for THIS request and said it can be
// decided. The buttons are disabled when it is false, and the press handler
// checks it too: a control the operator cannot see must also be a press the page
// cannot make.
let reviewAllowsDecision = false;
// The proof the server issued for THIS review, kept only in this page's memory.
// It is sent back verbatim with the press, never re-read at decision time: a
// page that fetched the review again when pressed would silently approve whatever
// the queue holds then. Cleared on a press, a failed read and a logout.
let reviewedHash = '';
// Set the moment a legacy press goes on the wire — including when no answer came
// back, which is exactly when it matters. After that the page stops rewriting its
// own report: it has one press per review, and what it said about that press
// (approved, denied, or unknown) is the honest end of its knowledge.
let pressSent = false;
const approvalResult = document.getElementById('approval-result');
const approvalLogin = document.getElementById('approval-login');
const approvalControls = document.getElementById('approval-controls');
const approvalPlan = document.getElementById('approval-plan');
if (approvalMode) {
  // A request is why the person is here: it goes above the notification settings.
  document.getElementById('approval-card').classList.add('approval-first');
  document.getElementById('approvals').textContent = approvalMode === 'legacy'
    ? ('A ' + assistantName() + ' change is waiting for your decision.')
    : 'A service-job change is waiting for your review.';
  // The legacy rail asks for a login every time. A service-job review waits for
  // `startApproval()` below, which shows the form only when the backend says this
  // browser is not signed in.
  if (approvalMode === 'legacy') approvalLogin.hidden = false;
}
// The review says in words what would happen, shows the exact request underneath, and explains why
// a button is off, instead of printing the raw JSON of the stored plan or a bare refusal.
function oneLine(value, limit) {
  // Everything the page prints out of stored data comes through here, and the review
  // is PLAIN TEXT: a stored value containing a newline plus "Why: ..." would otherwise
  // forge one of the labelled lines below, and the operator would read a forged line as
  // the server's own words. So control characters and line breaks collapse to one space
  // for every value, not only for the requester's sentences.
  const raw = typeof value === 'string' ? value : JSON.stringify(value);
  const text = raw.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]+/g, ' ').replace(/\s+/g, ' ').trim();
  return text.length > limit ? text.slice(0, limit - 1) + '\u2026' : text;
}
// The request is read on a phone, so the lines `describeServiceJob` writes are also laid out as rows:
// a small label above its value, the two lines that are only the requester's own words marked as such,
// and the closing "checked by the server" sentence as a note. The plain text stays in #approval-plan
// (it is what a screen reader reads); when rows could be built, the plain block is hidden.
function showPlanRows(text) {
  const rows = document.getElementById('approval-rows');
  if (!rows || typeof document.createElement !== 'function') return false;
  try {
    while (rows.firstChild) rows.removeChild(rows.firstChild);
    const lines = String(text || '').split('\n').filter((line) => line.trim());
    for (const line of lines) {
      const match = /^([^:]{2,60}):\s+([\s\S]*)$/.exec(line);
      const row = document.createElement('div');
      row.className = 'plan-row';
      if (match) {
        const label = document.createElement('div');
        label.className = 'plan-label';
        label.textContent = match[1];
        const value = document.createElement('div');
        value.className = 'plan-value';
        value.textContent = match[2];
        if (/not checked/i.test(match[1])) row.className += ' plan-claim';
        if (/^Checked by the server/i.test(match[1])) row.className += ' plan-note';
        if (/^(Exact request|Body)$/i.test(match[1])) row.className += ' plan-exact';
        row.appendChild(label);
        row.appendChild(value);
      } else {
        row.className += ' plan-note';
        row.textContent = line;
      }
      rows.appendChild(row);
    }
    rows.hidden = lines.length === 0;
    approvalPlan.hidden = lines.length > 0;
    return lines.length > 0;
  } catch (error) {
    rows.hidden = true;
    approvalPlan.hidden = false;
    return false;
  }
}
function describeServiceJob(result) {
  /* A request answers who asked, why, what is true now, what changes after
     approval, and how to reverse it. Three lines are things the server read for
     itself (Now / After approval / Exact request); the reason and "prompted by"
     are the requester's own words and are labelled as unverified, because nothing
     verified them. A plan that predates these fields still reviews: its reason
     reads "not stated" and the read lines are left out rather than invented. */
  const plan = (result && typeof result.plan === 'object' && result.plan) || {};
  const observed = (plan.observed && typeof plan.observed === 'object') ? plan.observed : null;
  const shownValues = (fields) => {
    const keys = Object.keys(fields).sort();
    if (!keys.length) return '(nothing)';
    return keys.map((key) => key + ': ' + (
      fields[key] === true ? 'yes'
        : fields[key] === false ? 'no'
        : fields[key] === null || fields[key] === undefined ? 'not set'
        : typeof fields[key] === 'object' ? oneLine(fields[key], 120)
        : oneLine(String(fields[key]), 120))).join(', ');
  };
  const readAt = (stamp) => {
    if (typeof stamp !== 'string') return '';
    const read = new Date(stamp);
    return isNaN(read.getTime()) ? '' : '   (read by the server at '
      + read.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}) + ')';
  };
  const lines = [];
  // Who is asking: the tool server's own identity is what the store recorded, so the
  // fixed sentence and that recorded value are both shown rather than asserted.
  lines.push(('Who is asking:   ' + assistantName() + ' (the assistant), through the tool server')
    + (result.requester ? '   [recorded by the server as ' + oneLine(String(result.requester), 80) + ']' : ''));
  lines.push(("Why (" + assistantName() + "'s words, not checked):   ")
    + (plan.reason ? oneLine(plan.reason, 600) : 'not stated'));
  if (plan.asked_by) {
    lines.push(("Prompted by (" + assistantName() + "'s words, not checked):   ") + oneLine(plan.asked_by, 300));
  }
  lines.push('What:   ' + oneLine(plan.summary || ((plan.operation || 'change') + ' on ' + (plan.service || 'a service')), 200));
  // The recommendation sentence stored beside the request is shown here, and a
  // request that replaced an earlier one says so and what moved.
  if (result.recommendation) {
    lines.push('Recommended:   ' + oneLine(String(result.recommendation), 300));
  }
  if (result.supersedes) {
    lines.push('Replaces request:   ' + oneLine(String(result.supersedes), 40));
  }
  if (result.change_note) {
    lines.push('What changed since that request:   ' + oneLine(String(result.change_note), 300));
  }
  if (observed && observed.unavailable) {
    lines.push('Now:   the current state could not be read (' + oneLine(String(observed.unavailable), 60)
      + (') — ask ' + assistantName() + ' to read the service again before deciding'));
    lines.push('After approval:   unknown: the state behind this request was never read');
  } else if (observed) {
    lines.push('Now:   ' + (observed.before === null || observed.before === undefined
      ? 'nothing yet — this does not exist until the request runs' : shownValues(observed.before))
      + readAt(observed.read_at));
    lines.push('After approval:   ' + (observed.after === null || observed.after === undefined
      ? (plan.operation === 'delete' ? 'it is gone (history is kept, the job is not)'
        : 'unchanged: this request edits no field')
      : shownValues(observed.after)));
  }
  if (observed && observed.no_change === true) {
    lines.push('Note:   This changes nothing: it is already in that state.');
  }
  if (observed && observed.undo) lines.push('Undo:   ' + oneLine(observed.undo, 200));
  if (result.not_sent_reason) {
    // An approved request that was never sent says why, in plain words.
    const notSent = {
      service_unavailable: 'the app that would carry this change is not configured right now',
      human_approval_not_configured: 'approvals are not configured right now',
      state_unreadable: 'the app the change goes to could not be read',
    }[result.not_sent_reason];
    lines.push('Not sent:   ' + (notSent || oneLine(String(result.not_sent_reason), 80))
      + '. Nothing was sent.');
  }
  lines.push('Exact request:   ' + (plan.method || '?') + ' ' + oneLine(plan.path || '?', 200)
    + (plan.body === undefined || plan.body === null ? '   Body: (none)' : '   Body: ' + oneLine(plan.body, 400)));
  if (plan.service || plan.operation) {
    lines.push('Service: ' + (plan.service || '?') + '   Operation: ' + (plan.operation || '?'));
  }
  lines.push("Checked by the server: Now, After approval and Exact request. Not checked: the reason"
    + (" and 'prompted by', which " + assistantName() + " wrote."));
  // Anything the plan carries that is not shown above is listed by name, so a field this page does
  // not know about is visible as a field rather than silently left out of the review.
  const shown = ['summary', 'service', 'operation', 'method', 'path', 'body', 'reason', 'asked_by', 'observed'];
  const other = Object.keys(plan).filter((key) => !shown.includes(key)).sort();
  if (other.length) lines.push('Also in the stored plan: ' + other.map((key) => key + '=' + oneLine(plan[key], 80)).join('; '));
  return lines.join('\n');
}
function serviceJobState(result) {
  // [can it be decided, what to tell the person]
  // A request waits for the operator like a pull request awaiting review, so the page
  // states no deadline. What keeps a late press safe is the server checking the same
  // request again at the moment of the press and refusing it when the app moved.
  if (result.status === 'pending' && result.delivery !== 'delivered') {
    return [false, 'This request was not delivered properly, so it cannot be decided. Nothing was sent.'];
  }
  if (result.status === 'pending') {
    return [true, 'Waiting for your decision. There is no time limit: check the exact request above,'
      + ' then Approve or Deny. If the app changes first, the server refuses this request instead'
      + ' of sending it.'];
  }
  const by = result.approver ? ' by ' + result.approver : '';
  const said = {
    denied: 'Already denied' + by + '. Nothing was sent.',
    approved: 'Already approved' + by + '. It has not been sent yet.',
    executed: 'Already approved' + by + ' and carried out.',
    failed: 'Already approved' + by + '; the service refused or failed the request.',
    uncertain: 'Already approved' + by + ', but the service call could not be confirmed. Check the service before asking again.',
    withdrawn: 'Withdrawn by whoever asked for it'
      + (result.closure_note ? ': ' + oneLine(result.closure_note, 200) : '')
      + '. Nothing was sent.',
    superseded: 'Closed: the app no longer matches what this request showed'
      + (result.superseded_by ? ', and another request replaced it' : '') + '. Nothing was sent.',
    expired: 'This request was closed when the old time limit ran out. Nothing was sent. Ask for a new one.',
  }[result.status];
  return [false, said || ('This request cannot be decided (state: ' + oneLine(String(result.status), 40) + ').')];
}
function describeDecision(result, decision) {
  if (!result || typeof result !== 'object') return 'No readable answer came back. Sign in again to see the recorded state.';
  if (decision === 'denied') {
    return result.status === 'denied' ? 'Denied. Nothing was sent.' : 'Recorded state: ' + oneLine(String(result.status), 40) + '.';
  }
  if (result.outcome === 'superseded') {
    return 'Nothing was sent: the app changed since this request was shown, so the request no longer'
      + (' matches it. Ask ' + assistantName() + ' for a fresh request; it will show what changed.');
  }
  if (result.outcome === 'dispatch_refused') {
    return 'Your approval is recorded, but nothing was sent: the app could not be read, or the service'
      + ' or approval setup was not available.';
  }
  if (result.outcome === 'dispatch_uncertain') {
    return 'Your approval is recorded, but the service call could not be confirmed. Check the service before asking again.';
  }
  if (result.executed === true || result.status === 'executed') {
    return 'Approved and carried out.' + (result.http_status ? ' The service answered ' + result.http_status + '.' : '');
  }
  if (result.decision_recorded === true) {
    return 'Approved. Result: ' + oneLine(result.outcome || result.status || 'recorded', 80) + '.';
  }
  return 'Recorded state: ' + oneLine(String(result.status || result.outcome || 'unknown'), 80) + '.';
}
async function reviewRequest(path) {
  const response = await fetch(path, {
    method: 'GET', cache: 'no-store',
    headers: {Authorization: approvalCredential},
  });
  const result = await response.json().catch(() => null);
  if (!response.ok || !result) {
    throw new Error((result && result.error) || (assistantName() + ' could not be reached'));
  }
  return result;
}
/** One service-job call. The credential goes only when the operator just typed it;
 *  after that the session cookie (which this script never reads) carries the call. */
function serviceJobHeaders(withCredential) {
  const headers = {'Content-Type': 'application/json'};
  if (withCredential && approvalCredential) headers.Authorization = approvalCredential;
  return headers;
}
/** The session is over — the form is the only way back, and no decision control stays live.
 *
 * Called on a 401 from any service-job call, which is how a revoked or changed
 * password reaches this page: the backend verified the login against the native
 * identity service, so a 401 means it no longer accepts it. Nothing is cached, no
 * control stays armed, and the next press has to be authenticated again.
 */
const SIGN_IN_AGAIN = 'Sign in again to review this request';
function requireSignIn(message) {
  approvalCredential = '';
  reviewSessionLive = false;
  reviewAllowsDecision = false;
  approvalControls.hidden = true;
  approvalLogin.hidden = false;
  approvalPlan.textContent = '';
  showPlanRows('');
  if (message) approvalResult.textContent = message;
}
async function approvalRequest(path, body) {
  const response = await fetch('/api/service-jobs/' + path, {
    method: body ? 'POST' : 'GET', cache: 'no-store', credentials: 'same-origin',
    headers: serviceJobHeaders(true),
    ...(body ? {body: JSON.stringify(body)} : {}),
  });
  const result = await response.json().catch(() => null);
  if (response.status === 401) {
    // No trailing full stop: callers append their own sentence to this one, and a
    // 401 is the one answer the operator can always act on (type the login again).
    requireSignIn(SIGN_IN_AGAIN);
    throw new Error(SIGN_IN_AGAIN);
  }
  if (!response.ok) throw new Error((result && result.error) || 'Approval service unavailable');
  if (!result) throw new Error('No readable answer came back; nothing was decided here');
  return result;
}
/** Render the stored plan for THIS request and arm/disarm the two controls.
 *
 * Shared by a fresh sign-in and by a remembered session, so the safety rule is one
 * rule: controls appear only from a review that came back for this plan id, and
 * `reviewAllowsDecision` only from that review's own state.
 */
async function showServiceReview() {
  const result = await approvalRequest('review/' + approvalId);
  if (result.plan_id !== approvalId) throw new Error('Review did not match this request');
  approvalPlan.textContent = describeServiceJob(result);
  showPlanRows(approvalPlan.textContent);
  approvalControls.hidden = false;
  approvalLogin.hidden = true;
  reviewSessionLive = true;
  const [ready, message] = serviceJobState(result);
  reviewAllowsDecision = ready;
  document.getElementById('service-approve').disabled = !ready;
  document.getElementById('service-deny').disabled = !ready;
  approvalResult.textContent = message;
}
approvalLogin.addEventListener('submit', async (event) => {
  event.preventDefault();
  const username = document.getElementById('approval-username').value;
  const password = document.getElementById('approval-password').value;
  approvalCredential = 'Basic ' + btoa(String.fromCharCode(...new TextEncoder().encode(username + ':' + password)));
  document.getElementById('approval-password').value = '';
  if (approvalMode === 'legacy') {
    await showLegacyReview();
    return;
  }
  try {
    await showServiceReview();
    // The gate verified this login against the native identity service and the
    // backend minted the session on the way through. The typed credential has no
    // further use, so it goes — the presses after this one carry no password.
    approvalCredential = '';
  } catch (error) {
    approvalCredential = '';
    reviewAllowsDecision = false;
    approvalControls.hidden = true;
    approvalResult.textContent = error.message;
  }
});
/** On load: ask the backend whether this browser is already signed in, and skip the
 *  form when it is. A refusal to answer is answered as "not signed in".
 */
async function startApproval() {
  if (approvalMode !== 'service-job') return;
  try {
    const response = await fetch('/api/service-jobs/session', {
      method: 'GET', cache: 'no-store', credentials: 'same-origin',
    });
    const answer = await response.json().catch(() => null);
    if (response.ok && answer && answer.signed_in === true) {
      await showServiceReview();
      return;
    }
  } catch (error) {
    // A failed read is not a signed-out verdict, so the sentence says what happened;
    // the form is shown either way, because it is the only way back in.
    approvalResult.textContent = error.message;
  }
  approvalLogin.hidden = false;
}
// The legacy queue's approval id is a reference, not a description. Signing in
// is what lets the page ask the server for the exact pending operation behind it
// (playbook, action, params, requester, current state, and whether the
// single-use token is still live) — an id-only form would have the operator
// approve something they have not seen. The controls stay hidden until that read
// comes back for THIS id and says it can be decided.
async function showLegacyReview() {
  reviewedHash = '';
  pressSent = false;          // a fresh review re-arms the page
  try {
    const result = await reviewRequest('/api/legacy-review/' + legacyId);
    if (result.request_id !== legacyId) throw new Error('Review did not match this request');
    // The server's proof of the exact operation it pushed, and when it stops being
    // decidable. Anything other than a sha256 hex is treated as no proof at all.
    const proof = typeof result.request_hash === 'string' && /^[0-9a-f]{64}$/.test(result.request_hash)
      ? result.request_hash : '';
    const live = Number.isFinite(result.expires_at) && result.expires_at * 1000 > Date.now();
    approvalPlan.textContent = [
      'Request ' + result.request_id,
      'Playbook ' + result.playbook + ' — ' + result.description,
      'Risk ' + result.risk + ' · allowlisted: ' + result.allowlisted,
      'Action ' + result.action_kind + ': ' + result.action_template,
      'Params ' + JSON.stringify(result.params),
      'Requested by ' + result.requested_by,
      result.incident_id ? 'Incident ' + result.incident_id : '',
      'Filed ' + result.created_at,
      'State now: ' + result.status + (result.approver ? ' by ' + result.approver : ''),
      'Approval token live: ' + result.push_outstanding
        + (result.push_device ? ' (pushed to ' + result.push_device + ')' : ''),
      typeof result.expires_at === 'number'
        ? 'This review stops being usable at ' + new Date(result.expires_at * 1000).toLocaleString()
        : '',
      'Matches the pushed request: ' + result.matches_issued_operation,
      'Gate said: ' + result.policy_reason,
    ].filter(Boolean).join('\n');
    approvalControls.hidden = false;
    document.getElementById('service-approve').textContent = 'Approve this request';
    // `decidable` is the server's own conjunction (still pending AND this rail's
    // token still unconsumed AND unexpired AND still the operation that was
    // pushed). The page adds only its own two facts: a proof in hand, and not yet
    // stale.
    const ready = result.decidable === true && proof !== '' && live;
    reviewedHash = ready ? proof : '';
    reviewAllowsDecision = ready;
    document.getElementById('service-approve').disabled = !ready;
    document.getElementById('service-deny').disabled = !ready;
    approvalResult.textContent = ready
      ? 'Approve or Deny the request shown above; your login is verified again at the moment of the press.'
      : 'This request cannot be approved (state: ' + result.status
        + (proof === '' || !live ? ', no live approval proof' : '') + ').';
  } catch (error) {
    approvalCredential = '';
    reviewAllowsDecision = false;
    reviewedHash = '';
    approvalControls.hidden = true;
    approvalPlan.textContent = '';
  showPlanRows('');
    approvalResult.textContent = error.message + ' Unable to read request status; sign in again.';
  }
}
async function legacyDecision(actionToken, requestHash) {
  const response = await fetch('/api/decision', {
    method: 'POST', cache: 'no-store',
    headers: {Authorization: approvalCredential, 'Content-Type': 'application/json'},
    body: JSON.stringify({action: actionToken, request_hash: requestHash}),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Approval service unavailable');
  return result;
}
async function decideServiceJob(decision) {
  document.getElementById('service-approve').disabled = true;
  document.getElementById('service-deny').disabled = true;
  if (approvalMode === 'legacy' && pressSent) {
    // One press per review, enforced here rather than by a message: the page has
    // already put a decision on the wire for this review and will not overwrite
    // what it reported about that one. Re-read the review to press again.
    return;
  }
  if ((!approvalCredential && !reviewSessionLive) || !reviewAllowsDecision
      || (approvalMode === 'legacy' && !reviewedHash)) {
    // Nothing to authenticate the press — no typed credential and no review that
    // came back through the backend's session — or no review that said this request
    // can be decided: the press is not sent. The page never forwards a decision its
    // own identity and state check has not got behind it.
    approvalResult.textContent = (approvalCredential || reviewSessionLive)
      ? 'Not decidable: nothing was sent. Read the review again.'
      : 'Not signed in: nothing was sent.';
    return;
  }
  const outcome = decision === 'approved' ? 'APPROVE' : 'DENY';
  const proof = reviewedHash;
  reviewAllowsDecision = false;   // one press per review: a retry needs a fresh read
  reviewedHash = '';
  pressSent = true;               // sent is sent, even if the answer never arrives
  try {
    const result = approvalMode === 'legacy'
      ? await legacyDecision(outcome + ':' + legacyId, proof)
      : await approvalRequest('decision', { plan_id: approvalId, decision });
    approvalResult.textContent = approvalMode === 'legacy'
      ? JSON.stringify(result, null, 2)
      : describeDecision(result, decision);
  } catch (error) {
    // A press that got no answer is neither approved nor refused: this page has
    // not seen the outcome, so it must not claim one either way. The review read
    // is the only thing that can say what the server did with it.
    approvalResult.textContent = approvalMode === 'legacy'
      ? error.message + '. The outcome is unknown — the request may or may not have been decided. '
        + 'Read the review again (sign in if asked) to see its state; do not press again.'
      : error.message + '. Review the recorded state before any new request; this decision will not retry.';
  }
}
document.getElementById('service-approve').addEventListener('click', () => decideServiceJob('approved'));
document.getElementById('service-deny').addEventListener('click', () => decideServiceJob('denied'));
/** Sign out: forget the typed credential here AND ask the backend to drop the session
 *  it minted, so "signed out" means the same on the phone and on the server.
 *
 * The page holds nothing that could clear the cookie itself (it is HttpOnly, which is
 * the point), so the logout call is the only way the remembered login goes away
 * before its expiry. A failed call says so: the page is cleared either way, and the
 * session it can no longer use is the backend's to expire.
 */
async function signOut() {
  const wasSignedIn = !!approvalCredential || reviewSessionLive;
  approvalCredential = '';
  reviewSessionLive = false;
  reviewAllowsDecision = false;
  reviewedHash = '';
  pressSent = false;
  approvalPlan.textContent = '';
  showPlanRows('');
  approvalControls.hidden = true;
  if (approvalMode) approvalLogin.hidden = false;
  approvalResult.textContent = 'Signed out.';
  if (approvalMode !== 'service-job' || !wasSignedIn) return;
  try {
    const response = await fetch('/api/service-jobs/logout', {
      method: 'POST', cache: 'no-store', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json'}, body: '{}',
    });
    if (!response.ok) approvalResult.textContent = 'Signed out here; the server did not confirm it.';
  } catch (error) {
    approvalResult.textContent = 'Signed out here; the server could not be reached.';
  }
}
document.getElementById('approval-logout').addEventListener('click', () => signOut());
// The remembered sign-in is asked about before the form is shown, so a phone that is
// already signed in goes straight to the review. Exposed for the browser smoke test,
// which awaits it: on the page it simply runs.
const approvalBootstrap = startApproval();
// Exposed for the browser smoke test, which awaits it. On the page it simply runs once, and a
// link without a valid identifier leaves the card hidden.
const continuationBootstrap = renderContinuation();
