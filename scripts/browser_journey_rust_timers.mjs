/**
 * E2E-WEB-05: Rust tasks that only sleep or time out, on a runtime that does nothing
 * else, in a page and in a dedicated worker. They wake in the order of their deadlines,
 * under 50 ms late, also after an idle time, and closing the runtime leaves no host
 * timer. br-asupersync-bi2462.217.
 *
 * Run: RUST_CONSUMER_PKG=/path/to/pkg BROWSER_TEST_NODE_MODULES=/path/to/node_modules \
 *        ENGINES=chromium node scripts/browser_journey_rust_timers.mjs
 * The package is tests/fixtures/rust-browser-consumer/crate, built for
 * wasm32-unknown-unknown and passed through `wasm-bindgen --target web` (or built with
 * `wasm-pack build --target web`). The rows measure time: run one engine after the other.
 * browser_engine_harness.mjs describes the other variables and what a run does not prove.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { runSuite, serveText } from "./browser_engine_harness.mjs";

const pkg = process.env.RUST_CONSUMER_PKG;
assert(pkg, "RUST_CONSUMER_PKG must name the built package of the consumer fixture");
const name = "asupersync_rust_browser_consumer_fixture";
const wasm = readFileSync(`${pkg}/${name}_bg.wasm`);
const package_digest = createHash("sha256").update(wasm).digest("hex");
serveText("/rust/consumer.js", readFileSync(`${pkg}/${name}.js`));
serveText(`/rust/${name}_bg.wasm`, wasm, "application/wasm");

serveText("/", "<!doctype html><title>Rust timers</title>", "text/html");
serveText("/journey.js", `
import init, { RustTimers } from "/rust/consumer.js";
export async function journey() {
  await init();
  const set = globalThis.setTimeout, clear = globalThis.clearTimeout;
  const pause = (ms) => new Promise((resolve) => { set(resolve, ms); });
  const live = new Set(), armed_ms = [];
  globalThis.setTimeout = (call, ms, ...rest) => {
    const id = set(() => { live.delete(id); call(...rest); }, ms);
    live.add(id);
    armed_ms.push(ms);
    return id;
  };
  globalThis.clearTimeout = (id) => { live.delete(id); clear(id); };

  const due = {}, order = [], late_ms = {};
  const timers = new RustTimers((task) => {
    order.push(task);
    late_ms[task] = Math.round((performance.now() - due[task]) * 10) / 10;
  });
  const start = (kind, task, ms) => {
    due[task] = performance.now() + ms;
    timers[kind](task, ms);
  };
  const ended = async (count) => {
    for (let waited = 0; order.length < count && waited < 3000; waited += 10) await pause(10);
  };
  start("sleep", "long", 150);
  start("sleep", "short", 40);
  start("time_out", "timeout", 90);
  await ended(3);
  await pause(1500);
  start("time_out", "after idle", 400);
  await ended(4);
  const left_when_idle = live.size;

  start("sleep", "minute", 60000);
  await pause(50);
  const left_when_asleep = live.size;
  let close = "done";
  try { timers.close(); } catch (error) { close = String(error); }
  return {
    order: order.join(", "), late_ms, armed_ms, left_when_idle, left_when_asleep, close, left_when_closed: live.size,
  };
}`);
serveText("/worker.js", `
import { journey } from "/journey.js";
journey().then((seen) => postMessage(seen), (error) => postMessage({ error: String(error) }));`);

const EXPECTED = {
  order: "short, timeout, long, after idle",
  left_when_idle: 0, left_when_asleep: 1, close: "done", left_when_closed: 0,
};
const inPage = () => import("/journey.js").then(({ journey }) => journey()).catch((error) => ({ error: String(error) }));
const inWorker = () => new Promise((resolve) => {
  const worker = new Worker("/worker.js", { type: "module" });
  worker.onmessage = (event) => resolve(event.data);
  worker.onerror = (event) => resolve({ error: event.message ?? event.type });
});

await runSuite({
  scenario_id: "E2E-WEB-05", no_claim: ["background tabs"], cellsPerEngine: 2,
}, async (browser, engine, origin) => {
  const cells = [];
  for (const [host_kind, run] of [["page", inPage], ["dedicated_worker", inWorker]]) {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto(origin);
    const observed = await page.evaluate(run);
    const late = Object.values(observed.late_ms ?? {});
    const passed = Object.entries(EXPECTED).every(([key, value]) => observed[key] === value)
      && late.length === 4 && late.every((ms) => ms > -2 && ms < 50);
    cells.push({ host_kind, passed, package_digest, expected: { ...EXPECTED, late_ms: "above -2 and below 50" }, observed });
    await context.close();
  }
  return cells;
});
