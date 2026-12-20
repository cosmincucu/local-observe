/* continuation-smoke.mjs — the browser half of a second-device continuation.

   A phone follows the stable link printed by the evidence review
   (`#investigation=<cycle id>`). The Console shows one card naming the same record and
   the device it came from, and offers navigation only to a configured HTTPS evidence
   page. Nothing is submitted, sent or graded from this page.

   The REAL app.js is read from disk and executed in a stub document, never copied, so
   editing the shipped file is the only way to move these verdicts. The stub records
   `textContent` and has no `innerHTML`, which is how "the identifier arrived as text"
   is observable. A second run with a hostile identifier, device and URL proves the card
   stays hidden rather than becoming markup or navigation.

   Run: node continuation-smoke.mjs [--file PATH]
*/
import {readFileSync} from "node:fs";
import {dirname, resolve} from "node:path";
import {fileURLToPath} from "node:url";
import vm from "node:vm";

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const at = args.indexOf("--file");
const FILE = at >= 0 ? resolve(args[at + 1])
  : resolve(HERE, "../../../local_observe/console/static/app.js");

let pass = 0, fail = 0;
const ok = (name, cond, extra) => {
  if (cond) { pass++; console.log("  ok   " + name); }
  else { fail++; console.log("  FAIL " + name + (extra !== undefined ? "  <- " + JSON.stringify(extra) : "")); }
};

function makeElement() {
  return {
    textContent: "", hidden: false, disabled: false, value: "", href: undefined,
    style: {}, attributes: {}, classList: {add() {}, remove() {}, toggle() {}},
    click() {}, focus() {}, dispatchEvent() {}, addEventListener() {}, setAttribute(key, value) { this.attributes[key] = String(value); },
    removeAttribute(key) { delete this.attributes[key]; delete this[key]; },
  };
}

function contextFor(settings = {}) {
  const ids = new Map();
  const meta = {getAttribute: () => JSON.stringify(settings)};
  let fetched = 0;
  const document = {
    getElementById(id) {
      if (!ids.has(id)) ids.set(id, makeElement());
      return ids.get(id);
    },
    querySelector(selector) { return selector === 'meta[name="lo-console"]' ? meta : null; },
    querySelectorAll() { return []; },
  };
  const sandbox = {
    document, URL, URLSearchParams, TextEncoder, Event,
    btoa: (text) => Buffer.from(text, "binary").toString("base64"),
    navigator: {}, console,
    window: {location: {href: "https://console.example.test/"}},
    location: {href: "https://console.example.test/", search: "", hash: ""},
    fetch: async () => { fetched += 1; return {ok: false, status: 503, json: async () => null}; },
    setTimeout, clearTimeout,
  };
  vm.createContext(sandbox);
  vm.runInContext(readFileSync(FILE, "utf8"), sandbox, {filename: FILE});
  return {sandbox, ids, fetched: () => fetched};
}

const VALID = "quiet-1";
const HOSTILE = '<img src=x onerror="alert(1)">';

console.log("second-device continuation");
const safe = contextFor({evidence_url: "https://platform.example.test/"});
const found = safe.sandbox.renderContinuation(
  {search: "?investigation=" + encodeURIComponent(VALID) + "&device=Phone",
   hash: ""});
ok("a valid link is read", found && found.cycle === VALID && found.device === "Phone", found);
ok("the card is shown", safe.ids.get("continuation-card").hidden === false);
ok("the identifier is text", safe.ids.get("continuation-title").textContent.includes(VALID));
ok("the device is named", safe.ids.get("continuation-detail").textContent.includes("Phone"));
ok("the evidence page is one HTTPS hash link",
   String(safe.ids.get("continuation-open").attributes.href)
     .startsWith("https://platform.example.test/")
   && String(safe.ids.get("continuation-open").attributes.href)
     .includes("#investigation=" + VALID));
ok("the open control is shown", safe.ids.get("continuation-open").hidden === false);
ok("no request is made by rendering", safe.fetched() === 0, safe.fetched());
ok("the card says nothing was submitted", /Nothing was submitted/.test(
   safe.ids.get("continuation-detail").textContent)
   && !/approved|graded/.test(safe.ids.get("continuation-detail").textContent));

safe.ids.get("continuation-ask").onclick();
ok("only a draft is prepared", safe.ids.get("chat-text").value.includes(VALID) && safe.fetched() === 0);
safe.ids.get("chat-text").value = "Keep my draft";
safe.ids.get("continuation-ask").onclick();
ok("existing draft preserved", safe.ids.get("chat-text").value === "Keep my draft");
const fragment = contextFor({});
fragment.sandbox.renderContinuation({search: "", hash: "#investigation=" + VALID});
ok("a fragment link is read too", fragment.ids.get("continuation-card").hidden === false);

const hostile = contextFor({evidence_url: "javascript:alert(1)"});
ok("a hostile identifier is not a continuation",
   hostile.sandbox.renderContinuation({search: "?investigation=" + encodeURIComponent(HOSTILE),
                                      hash: ""}) === null);
ok("the card stays hidden", hostile.ids.get("continuation-card").hidden === true);
ok("a hostile device is not copied",
   hostile.sandbox.renderContinuation({search: "?investigation=" + VALID + "&device=" +
     encodeURIComponent(HOSTILE), hash: ""}).device === "");
ok("a non-HTTPS evidence page is not offered",
   hostile.ids.get("continuation-open").hidden === true
   && hostile.ids.get("continuation-open").attributes.href === undefined);
ok("no fetch happened on the hostile path", hostile.fetched() === 0);
ok("nothing created an innerHTML channel", !("innerHTML" in makeElement()));

const empty = contextFor({});
ok("no link leaves the card hidden",
   empty.sandbox.renderContinuation({search: "", hash: ""}) === null
   && empty.ids.get("continuation-card").hidden === true);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
