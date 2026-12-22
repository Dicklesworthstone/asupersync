/**
 * The host bridge gives results back, cancels, and stays within its limits, in three
 * real engines (E2E-WEB-03, E2E-WEB-04, E2E-WEB-11, br-asupersync-bi2462.216).
 *
 * A server that counts disconnects decides whether a cancelled request really ended,
 * and the size of the wasm memory decides whether tasks and unread messages pile up.
 *
 * Run: BROWSER_TEST_NODE_MODULES=/path/to/node_modules ASUPERSYNC_REACT_TEST_ROOT=/path/to/project \
 *   node scripts/test_engines_browser_host_bridge.mjs
 * The second path is a project with `react` and `react-dom` installed; without it the suite fails.
 * browser_engine_harness.mjs describes the other variables and what a run does not prove.
 */
import { createServer } from "node:http";
import { acceptWebSocket, listen, pause, runSuite, serveFrameworks, serveText } from "./browser_engine_harness.mjs";

const MIB = 1024 * 1024;
const TASKS = { warmUp: 5_000, counted: 95_000 };
/** WasmBoundaryEventLog::CAPACITY in src/types/wasm_abi.rs. */
const KEPT_EVENTS = 4096;
/** WebSocketInbox::MAX_BYTES in asupersync-browser-core/src/lib.rs. The flood stays below MAX_MESSAGES. */
const INBOX_BYTES = 64 * MIB;
const FLOOD = { messages: 4000, bytes: 64 * 1024 };

serveFrameworks();
serveText("/", "<!doctype html><title>host bridge</title>", "text/html");
serveText("/cells.js", `
import * as sdk from "/sdk/index.js";
import * as core from "/core/index.js";
import { browser_operator_snapshot } from "/core/asupersync.js";
import { createNextBootstrapAdapter } from "/next/index.js";
import { ReactRuntimeProvider, useReactScope } from "/react/index.js";
import { createElement, useEffect, useState } from "/vendor/react.js";
import reactDom from "/vendor/react-dom-client.js";

const unwrap = (outcome) => {
  if (outcome.outcome !== "ok") throw new Error(JSON.stringify(outcome));
  return outcome.value;
};
const snapshot = () => JSON.parse(browser_operator_snapshot());
const runtimeOf = async (options) => unwrap(await sdk.createBrowserRuntime(options));

// The abort signal of each host request, whoever issued it.
const signals = [];
const hostFetch = globalThis.fetch;
globalThis.fetch = (input, init) => {
  signals.push(init?.signal ?? input.signal);
  return hostFetch.call(globalThis, input, init);
};

/** What a cell shows: each phase as JS sees it, and whether the signal fired at once. */
const stage = () => {
  const { cancelled, cleanup_pending } = snapshot().tasks;
  return cancelled > 0 && cleanup_pending > 0 ? "cancelling" : "active";
};
const report = (joined, more) => ({
  outcome: joined.outcome, phase: joined.cancellation?.phase, tasksLeft: snapshot().tasks.total, ...more,
});

export async function join({ url, options }) {
  const scope = unwrap((await runtimeOf(options)).enterScope("join"));
  const handle = unwrap(scope.fetchRequest({ url, method: "GET" }));
  if (typeof handle.join !== "function") return { outcome: "no join()" };
  const joined = await handle.join();
  if (joined.outcome !== "ok") return report(joined);
  const { status, headers, body } = joined.value;
  return report(joined, {
    handle: handle.toJSON().slot, status, type: new Map(headers).get("content-type"),
    text: new TextDecoder().decode(body),
  });
}

/** Each start leaves a request that never ends and returns; its stop ends the owner or the request. */
let stop;
export const start = {
  async sdk({ url, options }) {
    const scope = unwrap((await runtimeOf(options)).enterScope("cancel"));
    const handle = unwrap(scope.fetchRequest({ url, method: "GET" }));
    stop = async () => {
      const before = stage();
      const ended = handle.cancel?.("the user left");
      const during = stage();
      const aborted = signals.at(-1).aborted;
      await ended;
      return report(handle.join ? await handle.join() : { outcome: "no join()" }, {
        handle: handle.toJSON().slot, stages: [before, during], aborted,
      });
    };
  },
  async core({ url, options }) {
    await core.default();
    const runtime = unwrap(core.runtimeCreate(options));
    const scope = unwrap(core.scopeEnter({ parent: runtime }));
    const handle = unwrap(core.fetchRequest({ scope, url, method: "GET" }));
    stop = async () => {
      const cancelled = core.taskCancel({ task: handle, kind: "user" });
      const aborted = signals.at(-1).aborted;
      const again = core.taskCancel({ task: handle, kind: "user" });
      // The handle is released when the host has settled the request, not before. Until then it is
      // "cancelling", which has the same failure code, so only the message tells the two apart.
      let released = again;
      for (let waited = 0; waited < 5000 && !/stale/.test(released.failure?.message); waited += 20) {
        await new Promise((resolve) => setTimeout(resolve, 20));
        released = core.taskCancel({ task: handle, kind: "user" });
      }
      return {
        handle: handle.toJSON().slot, outcome: cancelled.outcome, code: cancelled.failure?.code, aborted,
        again: again.outcome, released: released.failure?.message, closed: core.runtimeClose(runtime).outcome,
      };
    };
  },
  async react({ url, options }) {
    let renders = 0;
    let joined;
    const Child = () => {
      const { scope } = useReactScope({ label: "child" });
      const [, setResult] = useState(null);
      renders += 1;
      useEffect(() => {
        if (!scope) return;
        joined = unwrap(scope.fetchRequest({ url, method: "GET" })).join?.() ?? { outcome: "no join()" };
        void Promise.resolve(joined).then(setResult);
      }, [scope]);
      return null;
    };
    const root = reactDom.createRoot(document.body.appendChild(document.createElement("div")));
    root.render(createElement(ReactRuntimeProvider, { runtimeOptions: options }, createElement(Child)));
    stop = async () => {
      const before = renders;
      root.unmount();
      const result = await joined;
      await new Promise((resolve) => setTimeout(resolve, 200));
      return report(result, { rendersAfterUnmount: renders - before, aborted: signals.at(-1).aborted });
    };
  },
  async next({ url, options }) {
    const adapter = createNextBootstrapAdapter(options);
    const scope = unwrap(await adapter.ensureRuntimeReady());
    const handle = unwrap(scope.fetchRequest({ url, method: "GET" }));
    stop = async () => {
      const closed = await adapter.closeAsync("route change");
      return report(handle.join ? await handle.join() : { outcome: "no join()" }, {
        handle: handle.toJSON().slot, closed: closed.outcome, aborted: signals.at(-1).aborted,
      });
    };
  },
};
export const finish = () => stop();

let tasks;
export async function runTasks(count) {
  if (!tasks) {
    const { memory } = await core.default();
    tasks = { memory, scope: unwrap((await runtimeOf({})).enterScope("tasks")) };
  }
  for (let done = 0; done < count; done += 1) {
    const task = unwrap(tasks.scope.spawnTask({ label: "one of many" }));
    unwrap(task.join({ outcome: "ok", value: undefined }));
  }
  return { wasmBytes: tasks.memory.buffer.byteLength, keptEvents: snapshot().pressure.sample_count };
}

let flood;
export async function openFlood({ url, options }) {
  const { memory } = await core.default();
  const scope = unwrap((await runtimeOf(options)).enterScope("flood"));
  const socket = unwrap(scope.openWebSocket(url));
  flood = { memory, socket: socket.core, before: memory.buffer.byteLength };
}
/** Read what the unread socket kept, until its close or until nothing arrives any more. */
export async function readFlood() {
  const wasmGrown = flood.memory.buffer.byteLength - flood.before;
  let messages = 0;
  let inOrder = true;
  let failure = null;
  let end = null;
  for (let idle = 0; !end && idle < 100;) {
    const read = core.websocketRecv({ socket: flood.socket });
    if (read.outcome === "ok" && read.value === undefined) {
      idle += 1;
      await new Promise((resolve) => setTimeout(resolve, 20));
      continue;
    }
    idle = 0;
    if (read.outcome === "ok") {
      inOrder &&= failure === null && Number(read.value.slice(0, 8)) === messages;
      messages += 1;
    } else if (read.outcome === "err") failure ??= read.failure.message;
    else end = read.outcome;
  }
  return { handle: flood.socket.toJSON().slot, messages, inOrder, failure, end, wasmGrown };
}`);

const until = async (condition, milliseconds) => {
  for (let waited = 0; waited < milliseconds && !condition(); waited += 20) await pause(20);
  return condition();
};

/** Answers /whole in parts, never finishes /endless, never answers /silent, and floods each WebSocket. */
async function bridgeServer() {
  const open = new Set();
  const disconnected = new Set();
  const flood = { sent: 0, closedByClient: false, ended: false };
  const server = createServer(async (request, response) => {
    if (request.url !== "/whole") {
      open.add(request.url);
      response.on("close", () => disconnected.add(request.url));
    }
    if (request.url.startsWith("/silent")) return;
    response.writeHead(request.url === "/whole" ? 404 : 200, {
      "access-control-allow-origin": "*", "content-type": "text/x-parts",
    });
    response.write("first ");
    if (request.url !== "/whole") return;
    await pause(50);
    response.write("second ");
    response.end("last");
  });
  server.on("upgrade", async (request, socket) => {
    socket.on("error", () => {});
    socket.on("close", () => { flood.closed = true; });
    socket.on("data", (data) => {
      if ((data[0] & 0x0f) !== 8) return;
      flood.closedByClient = true;
      socket.end(Buffer.from([0x88, 0x02, 0x03, 0xe8]));
    });
    acceptWebSocket(request, socket);
    const frame = Buffer.alloc(10 + FLOOD.bytes, "x");
    frame.writeUInt8(0x81, 0);
    frame.writeUInt8(127, 1);
    frame.writeBigUInt64BE(BigInt(FLOOD.bytes), 2);
    while (flood.sent < FLOOD.messages && !flood.closedByClient && !flood.closed) {
      const message = Buffer.from(frame);
      message.write(String(flood.sent).padStart(8, "0"), 10);
      flood.sent += 1;
      if (!socket.write(message)) await Promise.race([new Promise((resolve) => { socket.once("drain", resolve); }), pause(1000)]);
    }
    flood.ended = true;
  });
  return { origin: await listen(server), server, open, disconnected, flood };
}

async function runEngine(browser, engine, origin) {
  const bridge = await bridgeServer();
  const options = {
    fetchAuthority: { allowedOrigins: [bridge.origin], allowedMethods: ["GET"] },
    webSocketAuthority: { allowedOrigins: [bridge.origin.replace("http", "ws")], allowInsecure: true },
  };
  /** One page for each cell, so that each has a wasm memory of its own. */
  const cell = async (name, run) => {
    const page = await (await browser.newContext()).newPage();
    await page.goto(origin);
    const call = (path, input) => page.evaluate(async ([steps, argument]) => {
      let target = await import("/cells.js");
      for (const step of steps) target = target[step];
      return target(argument);
    }, [path.split("."), input]);
    try { return { cell: name, ...await run(call, page) }; }
    catch (error) { return { cell: name, passed: false, error: String(error) }; }
  };
  const cancelCell = (route, holds) => cell(`fetchRequest/${route}`, async (call) => {
    // The core fetch ends with the response headers, so only an unanswered one is still running.
    const path = `/${route === "core" ? "silent" : "endless"}/${route}`;
    await call(`start.${route}`, { url: `${bridge.origin}${path}`, options });
    const arrived = await until(() => bridge.open.has(path), 20_000);
    // Long enough for the headers and the first part to arrive.
    await pause(100);
    const before = bridge.disconnected.has(path);
    const observed = await call("finish");
    const disconnected = await until(() => bridge.disconnected.has(path), 5000);
    return { observed, arrived, disconnected, passed: arrived && !before && disconnected && observed.aborted && holds(observed) };
  });
  const cancelledOnce = ({ outcome, phase, tasksLeft }) => outcome === "cancelled" && phase === "completed" && tasksLeft === 0;
  try {
    return await Promise.all([
      cell("fetchRequest/join", async (call) => {
        const observed = await call("join", { url: `${bridge.origin}/whole`, options });
        return {
          observed,
          passed: observed.status === 404 && observed.type === "text/x-parts"
            && observed.text === "first second last" && observed.tasksLeft === 0,
        };
      }),
      cancelCell("sdk", (observed) => cancelledOnce(observed) && observed.stages.join() === "active,cancelling"),
      cancelCell("core", ({ outcome, again, released, closed }) =>
        outcome === "ok" && again === "err" && /stale/.test(released) && closed === "ok"),
      cancelCell("react", (observed) => cancelledOnce(observed) && observed.rendersAfterUnmount === 0),
      cancelCell("next", (observed) => cancelledOnce(observed) && observed.closed === "ok"),
      cell("tasks/100000", async (call, page) => {
        // Only Chromium can collect its garbage on request and then name the heap size.
        const session = engine === "chromium" ? await page.context().newCDPSession(page) : null;
        const measure = async (count) => {
          const measured = await call("runTasks", count);
          if (session) {
            await session.send("HeapProfiler.collectGarbage");
            measured.jsBytes = (await session.send("Runtime.getHeapUsage")).usedSize;
          }
          return measured;
        };
        const first = await measure(TASKS.warmUp);
        const last = await measure(TASKS.counted);
        const grown = { wasm: last.wasmBytes - first.wasmBytes, js: session ? last.jsBytes - first.jsBytes : null };
        return {
          first, last, grown,
          passed: grown.wasm <= MIB && (grown.js ?? 0) <= MIB && last.keptEvents <= KEPT_EVENTS,
        };
      }),
      cell("socket/flood", async (call) => {
        await call("openFlood", { url: `${bridge.origin.replace("http", "ws")}/flood`, options });
        const ended = await until(() => bridge.flood.ended, 60_000);
        const observed = await call("readFlood");
        const closedByClient = await until(() => bridge.flood.closedByClient, 5000);
        // `sent` is only logged: Firefox takes the whole flood off the network before the page runs.
        return {
          observed, ended, sent: bridge.flood.sent, closedByClient,
          passed: ended && closedByClient && observed.messages === INBOX_BYTES / FLOOD.bytes && observed.inOrder
            && /receive buffer limit exceeded/.test(observed.failure) && observed.end === "cancelled"
            && observed.wasmGrown < 2 * INBOX_BYTES + 2 * MIB,
        };
      }),
    ]);
  } finally {
    bridge.server.closeAllConnections();
    bridge.server.close();
  }
}

await runSuite({
  scenario_id: "browser-host-bridge-engines",
  no_claim: ["the JS heap of Firefox and WebKit, which cannot be measured from outside"],
  cellsPerEngine: 7,
}, runEngine);
