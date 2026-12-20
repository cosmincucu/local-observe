// phone-preview.mjs — render the approval review page as a phone would show it.
//
// The operator reads and decides approvals on an iPhone, so the page is judged at phone size:
// nothing may run off the side, the text must be readable without zooming, and Approve and Deny
// must be big, separate tap targets. This builds one self-contained HTML file per page state from
// the product's index.html and app.js, with the network stubbed, and (with --measure) asks a
// headless Chrome for the numbers.
//
//   node phone-preview.mjs --out <dir>             write preview-<state>.html
//   node phone-preview.mjs --out <dir> --measure   also measure and screenshot;
//                                                  exit 1 if a phone rule is broken
//
// Six states, one per thing the operator's phone can show: the form before sign-in, a decidable
// request, an expired one, one already denied, a plan stored before the reason field existed, and
// the same decidable request reached by the remembered session with no form at all.
//
// Chrome is found from $CHROME or the usual install paths. Without it, --measure says so and exits 2:
// a layout that was not measured is not reported as fine.
import {readFileSync, writeFileSync, mkdirSync, existsSync} from "node:fs";
import {spawnSync} from "node:child_process";
import {dirname, join, resolve} from "node:path";
import {fileURLToPath} from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const STATIC = resolve(HERE, "../../../local_observe/console/static");
const args = process.argv.slice(2);
const outDir = resolve(args[args.indexOf("--out") + 1] || "phone-preview");
const measure = args.includes("--measure");
const PHONES = [[390, 844, "iphone-14"], [375, 667, "iphone-se"], [430, 932, "iphone-pro-max"]];
const MIN_TAP = 44;          // Apple's minimum tap target, CSS px
const MIN_GAP = 12;          // between Approve and Deny, so a thumb cannot hit both
const MIN_TEXT = 15;         // px; smaller than this is squinting on a phone
const MIN_INPUT_FONT = 16;   // below 16px iOS zooms the page when a field is focused

const now = Math.floor(Date.now() / 1000);
const PLAN = {
  service: "privacy-bot", operation: "pause", method: "PATCH",
  path: "/api/sources/example-marketing-data-with-a-deliberately-long-identifier-to-test-wrapping",
  body: {enabled: false},
  summary: "pause source 'Example marketing data' (example-marketing)",
  reason: "The nightly scan of this broker has failed with the same captcha for six days and each failure "
    + "sends you a notification. Pausing it stops the noise until the adapter is fixed.",
  asked_by: "the operator in chat at 14:02: 'stop the credit monitor spamming me'",
  observed: {target: {id: "example-marketing", name: "Example marketing data"},
             before: {enabled: true}, after: {enabled: false}, no_change: false,
             undo: "Resume the source (privacy_bot.resume).", read_at: now - 30},
};
const review = (over) => ({plan_id: "0".repeat(32), plan: PLAN, requester: "agent:service-job-client",
  expires_at: now + 3000, status: "pending", delivery: "delivered", approver: null, ...over});
const STATES = {
  "sign-in": null,
  "ready": review({}),
  "expired": review({expires_at: now - 600}),
  "already-denied": review({status: "denied", approver: "owner-operator"}),
  "old-plan-no-reason": review({plan: {service: "privacy-bot", operation: "pause", method: "PATCH",
    path: "/api/sources/hibp", body: {enabled: false}, summary: "pause source 'Have I Been Pwned' (hibp)"}}),
  // The same review as "ready", reached without ever seeing the form: the page asks
  // `/api/service-jobs/session`, gets `{"signed_in": true}`, and goes straight to the
  // request (the remembered sign-in). It is measured separately because it is the state the
  // operator's phone is in most of the time, and the form disappearing changes what the page
  // has to lay out.
  "signed-in-by-session": review({}),
};
// The states whose stub session route says "this browser is signed in". Every other
// state answers `false`, which is what puts the form on screen for the driver to submit.
const SIGNED_IN_BY_SESSION = new Set(["signed-in-by-session"]);

const html = readFileSync(join(STATIC, "index.html"), "utf8");
const app = readFileSync(join(STATIC, "app.js"), "utf8");

function page(state, payload) {
  const signedIn = SIGNED_IN_BY_SESSION.has(state);
  const prelude = `
    history.replaceState(null, "", location.pathname + "?service_job_plan=${"0".repeat(32)}");
    window.__payload = ${JSON.stringify(payload)};
    window.fetch = async (url) => {
      const u = String(url);
      const json = (status, body) => ({ok: status < 400, status, json: async () => body});
      if (u.includes("/api/service-jobs/session")) return json(200, {signed_in: ${signedIn}});
      if (u.includes("/api/service-jobs/review/")) return json(200, window.__payload);
      return json(404, {error: "not_found"});
    };
    try { Object.defineProperty(navigator, "serviceWorker", {value: undefined, configurable: true}); } catch (e) {}
  `;
  // Signed-in-by-session is driven by the page's own load, not by a form submit: the
  // form is what this state must NOT show, so submitting it would fake the review.
  const drive = (payload === null || signedIn) ? "" : `
    window.addEventListener("load", () => setTimeout(() => {
      const pw = document.getElementById("approval-password");
      if (pw) pw.value = "x";
      const form = document.getElementById("approval-login");
      if (form && !form.hidden) form.dispatchEvent(new Event("submit", {cancelable: true}));
    }, 50));
  `;
  const report = `
    window.addEventListener("load", () => setTimeout(() => {
      const vis = (el) => el && el.offsetParent !== null;
      const rect = (el) => { const r = el.getBoundingClientRect(); return {w: Math.round(r.width), h: Math.round(r.height), top: Math.round(r.top), bottom: Math.round(r.bottom), left: Math.round(r.left), right: Math.round(r.right)}; };
      const px = (el) => parseFloat(getComputedStyle(el).fontSize);
      const ids = ["service-approve", "service-deny", "approval-logout", "approval-username", "approval-password"];
      const out = {state: ${JSON.stringify(state)}, innerWidth: innerWidth, scrollWidth: document.documentElement.scrollWidth, elements: {}};
      for (const id of ids) { const el = document.getElementById(id); if (vis(el)) out.elements[id] = {...rect(el), font: px(el), disabled: !!el.disabled}; }
      const submit = document.querySelector("#approval-login button[type=submit]");
      if (vis(submit)) out.elements["sign-in-button"] = {...rect(submit), font: px(submit)};
      for (const id of ["approval-plan", "approval-result"]) { const el = document.getElementById(id); if (vis(el) && el.textContent.trim()) out.elements[id] = {...rect(el), font: px(el), text: el.textContent.slice(0, 2000)}; }
      const values = [...document.querySelectorAll("#approval-rows .plan-row:not(.plan-note) .plan-value")].filter(vis);
      const labels = [...document.querySelectorAll("#approval-rows .plan-label")].filter(vis);
      if (values.length) out.rows = {count: values.length,
        minValueFont: Math.min(...values.map(px)), minLabelFont: Math.min(...labels.map(px)),
        maxRight: Math.round(Math.max(...values.map((el) => el.getBoundingClientRect().right))),
        claims: document.querySelectorAll("#approval-rows .plan-claim").length};
      const card = document.getElementById("approval-plan").closest(".card");
      out.cardTop = Math.round(card.getBoundingClientRect().top + scrollY);
      out.pageHeight = document.documentElement.scrollHeight;
      // Measured inside a frame of exactly the phone's width (see frame() below): a desktop Chrome
      // window cannot be made 390px wide, so the window size alone does not emulate a phone.
      parent.postMessage("phone-metrics:" + JSON.stringify(out), "*");
    }, 400));
  `;
  return html
    .replace(/<link rel="manifest"[^>]*>/, "").replace(/<link rel="icon"[^>]*>/, "")
    .replace(/<img src="\/icons[^>]*>/, "")
    .replace(/<script src="\/app\.js"><\/script>/,
             `<script>${prelude}</script><script>${app}</script><script>${drive}${report}</script>`);
}

// The outer page: one frame of the phone's exact CSS size holding the preview, and the place the
// frame's measurements land so `--dump-dom` can read them.
function frame(previewName, w, h) {
  return `<!doctype html><meta charset="utf-8"><body style="margin:0;background:#444">
<iframe src="${previewName}" style="width:${w}px;height:${h}px;border:0;display:block"></iframe>
<script>addEventListener("message", (e) => { if (typeof e.data !== "string" || !e.data.startsWith("phone-metrics:")) return;
  const pre = document.createElement("pre"); pre.id = "phone-metrics"; pre.hidden = true; pre.textContent = e.data.slice(14); document.body.appendChild(pre); });</script>`;
}

mkdirSync(outDir, {recursive: true});
const files = {};
for (const [state, payload] of Object.entries(STATES)) {
  const built = page(state, payload);
  if (!built.includes("phone-metrics:")) throw new Error("index.html no longer loads /app.js the way this preview expects");
  files[state] = join(outDir, `preview-${state}.html`);
  writeFileSync(files[state], built);
}
console.log(`wrote ${Object.keys(files).length} preview pages to ${outDir}`);
if (!measure) process.exit(0);

const chrome = [process.env.CHROME, "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find((p) => p && existsSync(p));
if (!chrome) { console.log("NOT MEASURED: no Chrome found (set $CHROME)"); process.exit(2); }

let failures = 0;
const fail = (msg) => { failures++; console.log("  FAIL " + msg); };
for (const [w, h, phone] of PHONES) {
  for (const [state, file] of Object.entries(files)) {
    const outer = join(outDir, `frame-${state}-${w}.html`);
    writeFileSync(outer, frame(`preview-${state}.html`, w, h));
    const url = "file:///" + outer.replace(/\\/g, "/");
    const common = ["--headless=new", "--disable-gpu", "--hide-scrollbars", "--allow-file-access-from-files", "--force-device-scale-factor=1",
                    `--window-size=${Math.max(w, 600)},${h}`, "--virtual-time-budget=4000"];
    const dom = spawnSync(chrome, [...common, "--dump-dom", url], {encoding: "utf8", maxBuffer: 1 << 26});
    const m = /<pre id="phone-metrics"[^>]*>([^<]*)<\/pre>/.exec(dom.stdout || "");
    if (!m) { fail(`${phone} ${state}: the page produced no measurements`); continue; }
    const data = JSON.parse(m[1].replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">"));
    const e = data.elements;
    const label = `${phone} ${w}px ${state}`;
    if (data.scrollWidth > data.innerWidth) fail(`${label}: page is ${data.scrollWidth}px wide on a ${data.innerWidth}px screen (sideways scroll)`);
    for (const id of ["service-approve", "service-deny", "sign-in-button"]) {
      if (e[id] && e[id].h < MIN_TAP) fail(`${label}: ${id} is ${e[id].h}px tall (minimum ${MIN_TAP})`);
      if (e[id] && e[id].w < 120) fail(`${label}: ${id} is only ${e[id].w}px wide`);
    }
    if (e["service-approve"] && e["service-deny"]) {
      const a = e["service-approve"], d = e["service-deny"];
      const gap = Math.max(d.top - a.bottom, a.top - d.bottom, d.left - a.right, a.left - d.right);
      if (gap < MIN_GAP) fail(`${label}: Approve and Deny are ${gap}px apart (minimum ${MIN_GAP})`);
    }
    for (const id of ["approval-username", "approval-password"]) {
      if (e[id] && e[id].font < MIN_INPUT_FONT) fail(`${label}: ${id} text is ${e[id].font}px (iOS zooms below ${MIN_INPUT_FONT})`);
      if (e[id] && e[id].h < MIN_TAP) fail(`${label}: ${id} is ${e[id].h}px tall`);
    }
    for (const id of ["approval-plan", "approval-result"]) {
      if (e[id] && e[id].font < MIN_TEXT) fail(`${label}: ${id} text is ${e[id].font}px (minimum ${MIN_TEXT})`);
      if (e[id] && e[id].right > data.innerWidth) fail(`${label}: ${id} runs off the right edge`);
    }
    if (data.rows) {
      if (data.rows.minValueFont < MIN_TEXT) fail(`${label}: a request value is ${data.rows.minValueFont}px (minimum ${MIN_TEXT})`);
      if (data.rows.minLabelFont < 12) fail(`${label}: a request label is ${data.rows.minLabelFont}px (minimum 12)`);
      if (data.rows.maxRight > data.innerWidth) fail(`${label}: a request value runs off the right edge`);
    } else if (state !== "sign-in" && !e["approval-plan"]) {
      fail(`${label}: the request is not shown, neither as rows nor as text`);
    }
    const decide = e["service-deny"] || e["sign-in-button"];
    console.log(`  ${label}: width ok=${data.scrollWidth <= data.innerWidth}, card starts at ${data.cardTop}px, `
      + `page ${data.pageHeight}px tall` + (decide ? `, last button ends at ${decide.bottom}px` : ""));
    if (phone === "iphone-14") {
      // the screenshot shows the whole page at phone width, so a tall frame, not a tall window crop
      const tall = Math.max(h, Math.min(data.pageHeight, 2400));
      const tallOuter = join(outDir, `frame-${state}-${w}-tall.html`);
      writeFileSync(tallOuter, frame(`preview-${state}.html`, w, tall));
      const shot = join(outDir, `shot-${state}.png`);
      spawnSync(chrome, ["--headless=new", "--disable-gpu", "--hide-scrollbars", "--allow-file-access-from-files", "--force-device-scale-factor=1",
        `--window-size=600,${tall}`, "--virtual-time-budget=4000", `--screenshot=${shot}`,
        "file:///" + tallOuter.replace(/\\/g, "/")], {encoding: "utf8"});
    }
  }
}
console.log(failures ? `phone-preview: ${failures} FAIL` : "phone-preview: PASS");
process.exit(failures ? 1 : 0);
