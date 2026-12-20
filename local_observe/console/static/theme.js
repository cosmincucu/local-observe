/* The console — the appearance in force.
 *
 * Loaded in <head> before anything is drawn, so a page never flashes the wrong colours. What the
 * operator chose in Settings is kept on the server and follows it between devices; this device
 * keeps a copy of the last answer (localStorage "lo-console.theme") only so the first paint does not
 * wait for a request. "system" sets no attribute: theme.css then follows the device's own light
 * or dark and changes with it while the page is open.
 */
"use strict";

const CONSOLE_THEME_KEY = "lo-console.theme";
const CONSOLE_THEME_MODES = ["system", "dark", "light"];
const CONSOLE_THEME_ACCENTS = ["blue", "teal", "violet", "graphite"];

function consoleThemeHeld() {
  try {
    const held = JSON.parse(localStorage.getItem(CONSOLE_THEME_KEY) || "{}");
    return held && typeof held === "object" ? held : {};
  } catch (error) {
    return {};
  }
}

/** Put one appearance in force on this page and remember it on this device. */
function consoleThemeApply(prefs, remember) {
  const mode = CONSOLE_THEME_MODES.includes(prefs && prefs.mode) ? prefs.mode : "system";
  const accent = CONSOLE_THEME_ACCENTS.includes(prefs && prefs.accent) ? prefs.accent : "blue";
  const root = document.documentElement;
  if (mode === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", mode);
  if (accent === "blue") root.removeAttribute("data-accent");
  else root.setAttribute("data-accent", accent);
  // The browser's own bar above the page takes the app's colour, as it always has.
  try {
    const bar = document.querySelector('meta[name="theme-color"]');
    const fill = getComputedStyle(root).getPropertyValue("--accent-fill").trim();
    if (bar && fill) bar.setAttribute("content", fill);
  } catch (error) { /* the bar keeps the colour the page shipped with */ }
  if (remember) {
    try { localStorage.setItem(CONSOLE_THEME_KEY, JSON.stringify({mode, accent})); } catch (error) { /* this device does not keep it */ }
  }
  return {mode, accent};
}

consoleThemeApply(consoleThemeHeld(), false);
if (typeof window !== "undefined") {
  window.consoleThemeApply = consoleThemeApply;
  window.consoleThemeHeld = consoleThemeHeld;
  // "Follow the device": when the device switches, the bar's colour is read again.
  try {
    window.matchMedia("(prefers-color-scheme: light)").addEventListener("change",
      () => consoleThemeApply(consoleThemeHeld(), false));
  } catch (error) { /* an old browser: the colours still follow, the bar does not */ }
}
