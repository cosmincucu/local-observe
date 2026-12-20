/**
 * ask_owner for Pi: the thin native adapter between a Pi session and the console.
 *
 * The model calls ask_owner with one question and a fixed list of answers. The question is
 * opened in the console under this run, the operator answers it in the console whenever it
 * gets to it, and the answer comes back as the tool result. There is no time limit: the tool
 * keeps polling until the operator answers, the request is withdrawn, or Pi aborts the call.
 * "No answer" is returned as such and is never turned into a guess.
 *
 * Nothing here holds a credential. The run token is read by local_observe/console/worker_client.py from
 * the file named in LO_CONSOLE_WORKER_TOKEN_FILE; this extension only starts that client.
 *
 * Environment (all required unless a default is given):
 *   LO_CONSOLE_WORKER_BASE         origin of the console, for example https://console.example
 *   LO_CONSOLE_WORKER_TOKEN_FILE   file holding this job's run token
 *   LO_CONSOLE_WORKER_STATE_FILE   this run's state file (run id and answer cursor), written by
 *                            `worker_client.py register-run`
 *   LO_CONSOLE_WORKER_CLIENT       path to local_observe/console/worker_client.py
 *   LO_CONSOLE_INBOX_PYTHON       python executable (default: python)
 *   LO_CONSOLE_WORKER_POLL_S       seconds between polls (default: 5; at 15 only 31 of 40 simulated
 *                            answers were acknowledged within ten seconds)
 *
 * Load it with `pi --extension local_observe/console/pi_extension/ask-owner.ts`, or copy it into the
 * agent's extensions directory. With the variables unset the tool says the inbox is not
 * configured and returns no answer.
 */
import { spawn } from "node:child_process";
import { Type } from "@earendil-works/pi-ai";
import { defineTool, type ExtensionAPI } from "@earendil-works/pi-coding-agent";

type ClientResult = { code: number; lines: unknown[]; stderr: string };

function client(args: string[], signal?: AbortSignal): Promise<ClientResult> {
  const python = process.env.LO_CONSOLE_INBOX_PYTHON || "python";
  const script = process.env.LO_CONSOLE_WORKER_CLIENT || "";
  const state = process.env.LO_CONSOLE_WORKER_STATE_FILE || "";
  return new Promise((resolve) => {
    const child = spawn(python, ["-X", "utf8", script, "--json", ...args, "--state-file", state], {
      stdio: ["ignore", "pipe", "pipe"],
      signal,
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.on("error", (e) => resolve({ code: 3, lines: [], stderr: String(e) }));
    child.on("close", (code) => {
      const lines: unknown[] = [];
      for (const line of out.split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          lines.push(JSON.parse(line));
        } catch {
          /* a non-JSON line is not an answer */
        }
      }
      resolve({ code: code ?? 3, lines, stderr: err.slice(-400) });
    });
  });
}

function text(message: string, details: Record<string, unknown>) {
  return { content: [{ type: "text" as const, text: message }], details };
}

const askOwner = defineTool({
  name: "ask_owner",
  label: "Ask the operator",
  description:
    "Ask the operator one question with a fixed list of answers, through the console, and wait for the reply. " +
    "Use it only for a decision that is the operator's to make and that you cannot settle from the brief, the " +
    "repository's conventions or its earlier decisions. Say what is blocked and what you recommend. " +
    "If no answer comes back, do not assume one.",
  parameters: Type.Object({
    question: Type.String({ description: "The exact question, in plain words, able to stand alone" }),
    options: Type.Array(Type.String(), { description: "The answers the operator may give", minItems: 2, maxItems: 6 }),
    recommend: Type.Optional(Type.String({ description: "The option you recommend" })),
    reason: Type.Optional(Type.String({ description: "Why you recommend it, one sentence" })),
    blocked: Type.Optional(Type.String({ description: "What cannot carry on until it answers" })),
    blocking: Type.Optional(Type.Boolean({ description: "true if this run cannot do anything else meanwhile" })),
  }),
  async execute(_toolCallId, params, signal, _onUpdate, _ctx) {
    for (const name of ["LO_CONSOLE_WORKER_BASE", "LO_CONSOLE_WORKER_TOKEN_FILE", "LO_CONSOLE_WORKER_STATE_FILE", "LO_CONSOLE_WORKER_CLIENT"]) {
      if (!process.env[name]) {
        return text(`The console is not configured for this session (${name} is unset). No answer was obtained; do not assume one.`, { asked: false });
      }
    }
    if (params.options.some((o) => o.includes(","))) {
      return text("An option contains a comma, which the inbox client cannot carry. Rephrase the options and ask again.", { asked: false });
    }
    const ask = ["ask", "--text", params.question, "--responses", params.options.join(",")];
    if (params.recommend) ask.push("--recommend", params.recommend);
    if (params.reason) ask.push("--recommend-reason", params.reason);
    if (params.blocked) ask.push("--blocked", params.blocked);
    ask.push(params.blocking ? "--blocking" : "--optional");
    const opened = await client(ask, signal);
    const request = (opened.lines[0] as { request?: { request_id?: string } } | undefined)?.request;
    if (opened.code !== 0 || !request?.request_id) {
      return text(`The question could not be opened in the console (client exit ${opened.code}). No answer was obtained; do not assume one.`, { asked: false, stderr: opened.stderr });
    }
    await client(["progress", "--event", "waiting", "--text", `Waiting for the operator: ${params.question}`.slice(0, 300)], signal);

    const poll = String(Math.max(5, Number(process.env.LO_CONSOLE_WORKER_POLL_S || "5")));
    while (!signal?.aborted) {
      // One bounded wait at a time; the loop, not the client, is what has no time limit.
      const waited = await client(["wait", "--follow", "--timeout", "600", "--poll", poll], signal);
      if (waited.code !== 0 && waited.code !== 2) {
        return text(`Waiting for the answer failed (client exit ${waited.code}). The question ${request.request_id} is still open in the console; no answer was obtained.`, { asked: true, request_id: request.request_id, stderr: waited.stderr });
      }
      for (const item of waited.lines as { request_id?: string; response?: string; answer_id?: string }[]) {
        if (item.request_id === request.request_id && typeof item.response === "string") {
          if (!params.options.includes(item.response)) {
            return text(`The inbox returned "${item.response}", which is not one of the options. Treat this as no answer.`, { asked: true, request_id: request.request_id });
          }
          await client(["progress", "--event", "progress", "--text", `Owner answered "${item.response}"; continuing.`], signal);
          return text(`The operator answered: ${item.response}`, { asked: true, request_id: request.request_id, answer_id: item.answer_id, selected: item.response });
        }
      }
    }
    return text(`The call was stopped before the operator answered. The question ${request.request_id} is still open in the console; no answer was obtained.`, { asked: true, request_id: request.request_id });
  },
});

export default function (pi: ExtensionAPI) {
  pi.registerTool(askOwner);
}
