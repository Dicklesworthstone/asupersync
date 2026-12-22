/**
 * createBrowserRuntime() without options, in every kind of browser host and in
 * three real engines. Supported hosts run a task, cancel one and close; the
 * others refuse with their documented reason. br-asupersync-bi2462.214.
 *
 * TypeScript is transpiled in memory; browser-core JS/WASM is the checked-in
 * artifact. This does not rebuild Rust or certify a newly built npm package.
 * No lane runs this yet; its name keeps it out of the watchdog's Node-only lane,
 * which has no engines (br-asupersync-bi2462.218 adds one that does).
 *
 * Run: BROWSER_TEST_NODE_MODULES=/path/to/node_modules node scripts/test_engines_browser_default_global.mjs
 * That directory supplies `playwright-core` (with its engines installed) and `typescript`;
 * leave it out if both resolve from here. Nothing is installed.
 * ENGINES=chromium,firefox,webkit selects engines; an engine that cannot start fails.
 * ASUPERSYNC_BROWSER_SDK_REF=<commit SHA> tests the SDK source of that commit (negative control).
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const ref = process.env.ASUPERSYNC_BROWSER_SDK_REF;
assert(!ref || /^[0-9a-f]{40}$/.test(ref), "ASUPERSYNC_BROWSER_SDK_REF must be a full commit SHA");
const modules = process.env.BROWSER_TEST_NODE_MODULES;
const requireTool = createRequire(modules ? `${modules}/package.json` : import.meta.url);
const playwright = requireTool("playwright-core");
const typescript = requireTool("typescript");
const { target, module } = JSON.parse(readFileSync(new URL("../tsconfig.base.json", import.meta.url))).compilerOptions;
const compilerOptions = { target, module };
const engines = (process.env.ENGINES ?? "chromium,firefox,webkit").split(",");

const RUNS = { verdict: "runs", value: 42, cancelled: "cancelled", closed: "ok" };
const EXPECTED = {
  main_thread: { ...RUNS, role: "browser_main_thread" },
  dedicated_worker: { ...RUNS, role: "dedicated_worker" },
  nested_worker: { ...RUNS, role: "dedicated_worker" },
  shared_worker: { verdict: "refused", role: "shared_worker", reason: "shared_worker_not_yet_shipped" },
  service_worker: { verdict: "refused", role: "service_worker", reason: "service_worker_not_yet_shipped" },
};

// Workers know no import map, so the served modules name their neighbours by path.
const routes = new Map();
const hashes = {};
function serve(route, path, type) {
  const bytes = ref
    ? execFileSync("git", ["show", `${ref}:${path}`], { cwd: root, maxBuffer: 8 * 1024 * 1024 })
    : readFileSync(new URL(`../${path}`, import.meta.url));
  hashes[path] = createHash("sha256").update(bytes).digest("hex");
  const body = path.endsWith(".ts")
    ? typescript.transpileModule(bytes.toString(), { compilerOptions }).outputText
      .replaceAll('"@asupersync/browser-core/webtransport-streams"', '"/core/webtransport-streams.js"')
      .replaceAll('"@asupersync/browser-core"', '"/core/index.js"')
    : bytes;
  routes.set(route, { type, body });
}
for (const name of ["index", "fetch", "websocket", "stream-pipe", "byte-pipe"]) {
  serve(`/sdk/${name}.js`, `packages/browser/src/${name}.ts`, "text/javascript");
}
for (const name of ["index.js", "asupersync.js", "webtransport-streams.js"]) {
  serve(`/core/${name}`, `packages/browser-core/${name}`, "text/javascript");
}
serve("/core/asupersync_bg.wasm", "packages/browser-core/asupersync_bg.wasm", "application/wasm");

const script = (route, body) => routes.set(route, { type: "text/javascript", body });
routes.set("/", { type: "text/html", body: "<!doctype html><title>default global object</title>" });
script("/probe.js", `
import * as sdk from "/sdk/index.js";
const unwrap = (outcome) => {
  if (outcome.outcome !== "ok") throw new Error(JSON.stringify(outcome));
  return outcome.value;
};
export async function probe() {
  const ladder = sdk.detectBrowserExecutionLadder();
  const cell = { role: ladder.hostRole, ladder: {
    laneId: ladder.laneId, supported: ladder.supported, reasonCode: ladder.reasonCode } };
  let created;
  try { created = await sdk.createBrowserRuntime(); }
  catch (error) {
    return { ...cell, verdict: "refused", reason: error.diagnostics?.reason ?? String(error) };
  }
  try {
    const runtime = unwrap(created);
    const scope = unwrap(runtime.enterScope("default-global"));
    const value = unwrap(await unwrap(scope.runTask(() => 42)).completed);
    const parked = unwrap(scope.runTask((signal) => new Promise((_, reject) => {
      signal.addEventListener("abort", () => reject(signal.reason), { once: true });
    })));
    unwrap(await parked.cancel());
    const cancelled = (await parked.completed).outcome;
    unwrap(await scope.closeAsync());
    const closed = (await runtime.closeAsync()).outcome;
    return { ...cell, verdict: "runs", value, cancelled, closed };
  } catch (error) { return { ...cell, verdict: "failed", reason: String(error) }; }
}`);
script("/dedicated.js", `
import { probe } from "/probe.js";
postMessage(await probe());`);
script("/nested.js", `
const inner = new Worker("/dedicated.js", { type: "module" });
inner.onmessage = (event) => postMessage(event.data);
inner.onerror = (event) => postMessage({ verdict: "failed", reason: "inner worker: " + event.message });`);
script("/shared.js", `
onconnect = (event) => {
  const port = event.ports[0];
  import("/probe.js").then(({ probe }) => probe())
    .then((cell) => port.postMessage(cell), (error) => port.postMessage({ verdict: "failed", reason: String(error) }));
};`);
script("/service.js", `
import { probe } from "/probe.js";
addEventListener("message", (event) => event.waitUntil(probe().then((cell) => event.ports[0].postMessage(cell))));`);

/** Runs in the page. */
async function runHost(host) {
  const answer = new Promise((resolve, reject) => {
    const failed = (event) => reject(new Error(`${host} did not start: ${event.message ?? event.type}`));
    const worker = (path) => {
      const started = new Worker(path, { type: "module" });
      started.onmessage = (event) => resolve(event.data);
      started.onerror = failed;
    };
    const hosts = {
      main_thread: () => import("/probe.js").then(({ probe }) => probe()).then(resolve, reject),
      dedicated_worker: () => worker("/dedicated.js"),
      nested_worker: () => worker("/nested.js"),
      shared_worker: () => {
        const shared = new SharedWorker("/shared.js", { type: "module" });
        shared.onerror = failed;
        shared.port.onmessage = (event) => resolve(event.data);
      },
      service_worker: async () => {
        await navigator.serviceWorker.register("/service.js", { type: "module" });
        const { active } = await navigator.serviceWorker.ready;
        const channel = new MessageChannel();
        channel.port1.onmessage = (event) => resolve(event.data);
        active.postMessage("probe", [channel.port2]);
      },
    };
    Promise.resolve(hosts[host]()).catch(reject);
  });
  const limit = new Promise((_, reject) => {
    setTimeout(() => reject(new Error(`${host} gave no answer in 15 s`)), 15000);
  });
  try { return await Promise.race([answer, limit]); }
  catch (error) { return { verdict: "failed", reason: String(error) }; }
}

const server = createServer((request, response) => {
  const route = routes.get(new URL(request.url, "http://127.0.0.1").pathname);
  response.writeHead(route ? 200 : 404, {
    "content-type": route?.type ?? "text/plain", "cache-control": "no-store",
  });
  response.end(route?.body ?? "Not found");
});

async function runEngine(engine, origin) {
  const browser = await playwright[engine].launch({ headless: true });
  try {
    const cells = [];
    for (const host of Object.keys(EXPECTED)) {
      const context = await browser.newContext();
      const page = await context.newPage();
      await page.goto(origin);
      const observed = await page.evaluate(runHost, host);
      const expected = EXPECTED[host];
      const passed = Object.entries(expected).every(([key, value]) => observed[key] === value);
      cells.push({ engine, version: browser.version(), host, passed, expected, observed });
      await context.close();
    }
    return cells;
  } finally { await browser.close(); }
}

try {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const origin = `http://127.0.0.1:${server.address().port}/`;
  const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root }).toString().trim();
  console.log(JSON.stringify({
    scenario_id: "browser-default-global-engines", date: new Date().toISOString(), sdk_ref: ref ?? `working tree on ${commit}`,
    no_claim: ["Rust rebuild", "npm package layout"], source_sha256: hashes,
  }));
  const cells = (await Promise.all(engines.map((engine) => runEngine(engine, origin)))).flat();
  for (const cell of cells) console.log(JSON.stringify(cell));
  const failed = cells.filter((cell) => !cell.passed);
  console.log(JSON.stringify({ cells: cells.length, passed: cells.length - failed.length, failed: failed.length }));
  assert.equal(cells.length, engines.length * Object.keys(EXPECTED).length);
  assert.deepEqual(failed.map((cell) => `${cell.engine}/${cell.host}`), []);
} finally { server.close(); }
