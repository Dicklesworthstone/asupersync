/**
 * Serves the Browser Edition packages to real engines, for scripts/test_engines_*.mjs.
 *
 * TypeScript is transpiled in memory; browser-core JS/WASM is the checked-in
 * artifact. This does not rebuild Rust or certify a newly built npm package.
 * No lane runs these suites yet; their names keep them out of the watchdog's
 * Node-only lane, which has no engines (br-asupersync-bi2462.218 adds one that does).
 *
 * BROWSER_TEST_NODE_MODULES=/path/to/node_modules supplies `playwright-core` (with its
 *   engines installed) and `typescript`; leave it out if both resolve from here. Nothing is installed.
 * ENGINES=chromium,firefox,webkit selects engines; an engine that cannot start fails.
 * ASUPERSYNC_BROWSER_SDK_REF=<commit SHA> tests the packages of that commit (negative control).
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

export const engines = (process.env.ENGINES ?? "chromium,firefox,webkit").split(",");

const routes = new Map();
const hashes = {};

// Workers know no import map, so the served modules name their neighbours by path.
const NEIGHBOURS = {
  "@asupersync/browser-core/webtransport-streams": "/core/webtransport-streams.js",
  "@asupersync/browser-core": "/core/index.js",
  "@asupersync/browser": "/sdk/index.js",
  react: "/vendor/react.js",
};

/** Serve one file of this repository, transpiled if it is TypeScript. */
export function serve(route, path, type = "text/javascript") {
  const bytes = ref
    ? execFileSync("git", ["show", `${ref}:${path}`], { cwd: root, maxBuffer: 8 * 1024 * 1024 })
    : readFileSync(new URL(`../${path}`, import.meta.url));
  hashes[path] = createHash("sha256").update(bytes).digest("hex");
  let body = bytes;
  if (path.endsWith(".ts")) {
    body = typescript.transpileModule(bytes.toString(), { compilerOptions }).outputText;
    for (const [name, served] of Object.entries(NEIGHBOURS)) body = body.replaceAll(`from "${name}"`, `from "${served}"`);
  }
  routes.set(route, { type, body });
}

/** Serve a module or page written by the suite itself. */
export function serveText(route, body, type = "text/javascript") {
  routes.set(route, { type, body });
}

for (const name of ["index", "fetch", "websocket", "stream-pipe", "byte-pipe"]) {
  serve(`/sdk/${name}.js`, `packages/browser/src/${name}.ts`);
}
for (const name of ["index.js", "asupersync.js", "webtransport-streams.js"]) {
  serve(`/core/${name}`, `packages/browser-core/${name}`);
}
serve("/core/asupersync_bg.wasm", "packages/browser-core/asupersync_bg.wasm", "application/wasm");

/** Listen on a free loopback port and return the origin without a trailing slash. */
export async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return `http://127.0.0.1:${server.address().port}`;
}

/**
 * Run `runEngine(browser, engine, origin)` in every engine at once. It returns
 * its cells, `{ passed, ... }`. Prints one JSON line per cell and throws if a
 * cell failed or the number of cells is not `cellsPerEngine`.
 */
export async function runSuite({ scenario_id, no_claim, cellsPerEngine }, runEngine) {
  const server = createServer((request, response) => {
    const route = routes.get(new URL(request.url, "http://127.0.0.1").pathname);
    response.writeHead(route ? 200 : 404, {
      "content-type": route?.type ?? "text/plain", "cache-control": "no-store",
    });
    response.end(route?.body ?? "Not found");
  });
  try {
    const origin = await listen(server);
    const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root }).toString().trim();
    console.log(JSON.stringify({
      scenario_id, date: new Date().toISOString(), sdk_ref: ref ?? `working tree on ${commit}`,
      no_claim: ["Rust rebuild", "npm package layout", ...no_claim], source_sha256: hashes,
    }));
    const cells = (await Promise.all(engines.map(async (engine) => {
      const browser = await playwright[engine].launch({ headless: true });
      try {
        return (await runEngine(browser, engine, origin)).map((cell) => ({ engine, version: browser.version(), ...cell }));
      } finally { await browser.close(); }
    }))).flat();
    for (const cell of cells) console.log(JSON.stringify(cell));
    const failed = cells.filter((cell) => !cell.passed);
    console.log(JSON.stringify({ cells: cells.length, passed: cells.length - failed.length, failed: failed.length }));
    assert.equal(cells.length, engines.length * cellsPerEngine, "every cell ran");
    assert.deepEqual(failed.map((cell) => `${cell.engine}/${cell.cell}`), []);
  } finally { server.close(); }
}
