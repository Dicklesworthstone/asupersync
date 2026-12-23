/**
 * createBrowserRuntime() without options, in every kind of browser host and in
 * three real engines. Supported hosts run a task, cancel one and close; the
 * others refuse with their documented reason. br-asupersync-bi2462.214.
 *
 * Run: BROWSER_TEST_NODE_MODULES=/path/to/node_modules node scripts/test_engines_browser_default_global.mjs
 * browser_engine_harness.mjs describes the environment variables and what a run does not prove.
 */
import { runSuite, serveText } from "./browser_engine_harness.mjs";

const RUNS = { verdict: "runs", value: 42, cancelled: "cancelled", closed: "ok" };
const EXPECTED = {
  main_thread: { ...RUNS, role: "browser_main_thread" },
  dedicated_worker: { ...RUNS, role: "dedicated_worker" },
  nested_worker: { ...RUNS, role: "dedicated_worker" },
  shared_worker: { verdict: "refused", role: "shared_worker", reason: "shared_worker_not_yet_shipped" },
  service_worker: { verdict: "refused", role: "service_worker", reason: "service_worker_not_yet_shipped" },
};

serveText("/", "<!doctype html><title>default global object</title>", "text/html");
serveText("/probe.js", `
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
serveText("/dedicated.js", `
import { probe } from "/probe.js";
postMessage(await probe());`);
serveText("/nested.js", `
const inner = new Worker("/dedicated.js", { type: "module" });
inner.onmessage = (event) => postMessage(event.data);
inner.onerror = (event) => postMessage({ verdict: "failed", reason: "inner worker: " + event.message });`);
serveText("/shared.js", `
onconnect = (event) => {
  const port = event.ports[0];
  import("/probe.js").then(({ probe }) => probe())
    .then((cell) => port.postMessage(cell), (error) => port.postMessage({ verdict: "failed", reason: String(error) }));
};`);
serveText("/service.js", `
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

/**
 * Runs in the page. Two runtimes start at once; the one that is ready first keeps
 * working after the other start has finished (br-asupersync-bi2462.215).
 */
async function startTwice() {
  const unwrap = (outcome) => {
    if (outcome.outcome !== "ok") throw new Error(JSON.stringify(outcome));
    return outcome.value;
  };
  try {
    const sdk = await import("/sdk/index.js");
    const starts = [sdk.createBrowserRuntime(), sdk.createBrowserRuntime()];
    const scope = unwrap(unwrap(await Promise.race(starts)).enterScope("ready first"));
    await globalThis.releaseSecondDownload();
    const runtimes = (await Promise.all(starts)).map(unwrap);
    const value = unwrap(await unwrap(scope.runTask(() => 42)).completed);
    unwrap(await scope.closeAsync());
    for (const runtime of runtimes) unwrap(await runtime.closeAsync());
    return { verdict: "runs", value };
  } catch (error) { return { verdict: "failed", reason: String(error) }; }
}

await runSuite({
  scenario_id: "browser-default-global-engines", no_claim: [], cellsPerEngine: Object.keys(EXPECTED).length + 1,
}, async (browser, engine, origin) => {
  const cells = [];
  const run = async (cell, expected, observe) => {
    const context = await browser.newContext();
    const page = await context.newPage();
    const observed = await observe(page);
    const passed = Object.entries(expected).every(([key, value]) => observed[key] === value);
    cells.push({ cell, passed, expected, observed });
    await context.close();
  };
  for (const [cell, expected] of Object.entries(EXPECTED)) {
    await run(cell, expected, async (page) => {
      await page.goto(origin);
      return page.evaluate(runHost, cell);
    });
  }
  await run("two_starts_at_once", { verdict: "runs", value: 42, downloads: 1 }, async (page) => {
    let downloads = 0;
    let release;
    const released = new Promise((resolve) => { release = resolve; });
    await page.exposeFunction("releaseSecondDownload", () => release());
    await page.route("**/asupersync_bg.wasm", async (route) => {
      downloads += 1;
      if (downloads > 1) await released;
      await route.continue();
    });
    await page.goto(origin);
    return { ...await page.evaluate(startTwice), downloads };
  });
  return cells;
});
