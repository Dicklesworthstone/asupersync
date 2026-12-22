/**
 * No network operation reaches an origin that the runtime was not granted, in
 * three real engines (E2E-WEB-02, br-asupersync-bi2462.215).
 *
 * Every operation runs without a grant, with a grant for another origin, with
 * the right grant, and with the right grant against a server that redirects to an
 * ungranted one; through the SDK, the Next and React adapters, the shared-worker
 * fallback, and browser-core without the SDK. The servers decide: they are real
 * HTTP, WebSocket and UDP sockets that count what arrives.
 *
 * Run: BROWSER_TEST_NODE_MODULES=/path/to/node_modules ASUPERSYNC_REACT_TEST_ROOT=/path/to/project \
 *   node scripts/test_engines_browser_network_grants.mjs
 * The second path is a project with `react` and `react-dom` installed; without it the suite fails.
 * browser_engine_harness.mjs describes the other variables and what a run does not prove.
 */
import { createHash } from "node:crypto";
import { createSocket } from "node:dgram";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import { listen, runSuite, serve, serveText } from "./browser_engine_harness.mjs";

const OPERATIONS = ["fetch", "fetchRequest", "connectWebSocket", "openWebSocket", "openWebTransport"];
const CORE_OPERATIONS = ["fetchRequest", "openWebSocket", "openWebTransport"];
const GRANTS = ["none", "other_origin", "granted", "granted_then_redirected"];
const ROUTES = ["sdk", "next", "react", "shared_worker_fallback", "core"];
/** WebTransport has no redirects, so that cell does not exist. */
const cellsOf = (route) => (route === "core" ? CORE_OPERATIONS : OPERATIONS).flatMap((operation) =>
  GRANTS.filter((grant) => operation !== "openWebTransport" || grant !== "granted_then_redirected")
    .map((grant) => ({ route, operation, grant })));
const cellsPerEngine = ROUTES.flatMap(cellsOf).length;

serve("/next/index.js", "packages/next/src/index.ts");
serve("/react/index.js", "packages/react/src/index.ts");

// React ships CommonJS only; wrap each file in a module that names its neighbours.
const requireReact = createRequire(process.env.ASUPERSYNC_REACT_TEST_ROOT
  ? `${process.env.ASUPERSYNC_REACT_TEST_ROOT}/package.json`
  : new URL("../packages/react/package.json", import.meta.url));
function serveCommonJs(name, file, neighbours, load = requireReact) {
  const source = readFileSync(`${dirname(load.resolve(`${name}/package.json`))}/cjs/${file}`, "utf8");
  const exported = name === "react" ? Object.keys(requireReact("react")) : [];
  serveText(`/vendor/${file.replace(".development", "")}`, `
${neighbours.map((neighbour, index) => `import n${index} from "/vendor/${neighbour}.js";`).join("\n")}
const module = { exports: {} }, process = { env: { NODE_ENV: "development" } };
const require = (name) => ({ ${neighbours.map((neighbour, index) => `"${neighbour}": n${index}`).join(", ")} })[name];
((exports) => {${source}
})(module.exports);
export default module.exports;
export const { ${exported.join(", ")} } = module.exports;`);
}
serveCommonJs("react", "react.development.js", []);
serveCommonJs("react-dom", "react-dom.development.js", ["react"]);
serveCommonJs("scheduler", "scheduler.development.js", [], createRequire(requireReact.resolve("react-dom/package.json")));
serveCommonJs("react-dom", "react-dom-client.development.js", ["react", "react-dom", "scheduler"]);

serveText("/", "<!doctype html><title>network grants</title>", "text/html");
serveText("/cells.js", `
import * as sdk from "/sdk/index.js";
import * as core from "/core/index.js";
import { createNextBootstrapAdapter } from "/next/index.js";
import { ReactRuntimeProvider, useReactRuntimeContext } from "/react/index.js";
import { createElement } from "/vendor/react.js";
import reactDom from "/vendor/react-dom-client.js";

const unwrap = (outcome) => {
  if (outcome.outcome !== "ok") throw new Error(JSON.stringify(outcome));
  return outcome.value;
};
const scopeOf = (runtime) => unwrap(runtime.enterScope("grants"));
const scopes = {
  sdk: async (options) => scopeOf(unwrap(await sdk.createBrowserRuntime(options))),
  next: async (options) => unwrap(await createNextBootstrapAdapter(options).ensureRuntimeReady()),
  react: (options) => new Promise((resolve, reject) => {
    const Child = () => {
      const { status, runtime, error } = useReactRuntimeContext();
      if (status === "ready") resolve(runtime);
      if (status === "failed") reject(error);
      return null;
    };
    reactDom.createRoot(document.body.appendChild(document.createElement("div")))
      .render(createElement(ReactRuntimeProvider, { runtimeOptions: options }, createElement(Child)));
  }).then(scopeOf),
  shared_worker_fallback: async (options) => {
    const selection = await sdk.createBrowserSharedWorkerCoordinatorSelection({ clientArtifactNamespace: "grants", ...options });
    if (selection.selectedMode !== "fallback") throw new Error("selected " + selection.selectedMode);
    return scopeOf(selection.runtimeSelection.runtime);
  },
  core: async (options) => {
    await core.default();
    return unwrap(core.scopeEnter({ parent: unwrap(core.runtimeCreate(options)) }));
  },
};
// Each returns the last outcome that the operation lets its caller see.
const operations = {
  fetch: async (scope, url) => {
    const admitted = scope.fetch({ url, method: "GET" });
    return admitted.outcome === "ok" ? admitted.value.response() : admitted;
  },
  fetchRequest: (scope, url) => scope.fetchRequest({ url, method: "GET" }),
  connectWebSocket: async (scope, url) => {
    const admitted = scope.connectWebSocket({ url });
    return admitted.outcome === "ok" ? admitted.value.opened : admitted;
  },
  openWebSocket: (scope, url) => scope.openWebSocket(url),
  openWebTransport: (scope, url) => scope.openWebTransport(url),
};
export async function runCell({ route, operation, url, options }) {
  try {
    const outcome = await operations[operation](await scopes[route](options), url);
    return { outcome: outcome.outcome, code: outcome.failure?.code, message: outcome.failure?.message };
  } catch (error) { return { outcome: "threw", message: String(error) }; }
}`);

/** An HTTP and WebSocket server that counts what arrives under each path. */
async function countingServer(redirectTo) {
  const arrivals = new Map();
  const headers = { "access-control-allow-origin": "*", "cache-control": "no-store" };
  /** Count one arrival; true if this server answers it with a redirect. */
  const redirects = ({ url }) => {
    arrivals.set(url, (arrivals.get(url) ?? 0) + 1);
    return redirectTo !== undefined && url.startsWith("/redirect");
  };
  const server = createServer((request, response) => {
    if (redirects(request)) response.writeHead(302, { ...headers, location: `${redirectTo}${request.url}` });
    else response.writeHead(200, headers);
    response.end();
  });
  server.on("upgrade", (request, socket) => {
    socket.on("error", () => {});
    if (redirects(request)) {
      socket.end(`HTTP/1.1 302 Found\r\nlocation: ${redirectTo.replace("http", "ws")}${request.url}\r\ncontent-length: 0\r\n\r\n`);
      return;
    }
    const accept = createHash("sha1").update(`${request.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: ${accept}\r\n\r\n`);
  });
  const origin = await listen(server);
  return { origin, server, arrivals: (path) => arrivals.get(path) ?? 0 };
}

/** A UDP port that counts datagrams: a WebTransport session starts with one. */
async function countingUdpPort() {
  const socket = createSocket("udp4");
  let datagrams = 0;
  socket.on("message", () => { datagrams += 1; });
  await new Promise((resolve) => { socket.bind(0, "127.0.0.1", resolve); });
  return { origin: `https://127.0.0.1:${socket.address().port}`, socket, arrivals: () => datagrams };
}

const pause = (milliseconds) => new Promise((resolve) => { setTimeout(resolve, milliseconds); });

async function runEngine(browser, engine, origin) {
  const ungranted = await countingServer();
  const granted = await countingServer(ungranted.origin);
  const udpPorts = [];
  try {
    return (await Promise.all(ROUTES.map(async (route) => {
      const page = await (await browser.newContext()).newPage();
      await page.goto(origin);
      const webTransport = await page.evaluate(() => typeof WebTransport === "function");
      return Promise.all(cellsOf(route).map(async ({ operation, grant }) => {
        const cell = `${route}/${operation}/${grant}`;
        const path = `/${grant === "granted_then_redirected" ? "redirect" : "plain"}/${cell}`;
        const mayArrive = grant.startsWith("granted");
        let target = mayArrive ? granted : ungranted;
        let webTransportOrigin = "https://granted.example.test";
        if (operation === "openWebTransport") {
          target = await countingUdpPort();
          udpPorts.push(target);
          if (mayArrive) webTransportOrigin = target.origin;
        }
        const socket = operation.endsWith("WebSocket");
        const observed = await page.evaluate((input) => import("/cells.js").then(({ runCell }) => runCell(input)), {
          route, operation, url: `${socket ? target.origin.replace("http", "ws") : target.origin}${path}`,
          options: grant === "none" ? {} : {
            fetchAuthority: { allowedOrigins: [granted.origin], allowedMethods: ["GET"] },
            webSocketAuthority: { allowedOrigins: [granted.origin.replace("http", "ws")], allowInsecure: true },
            webTransportAuthority: { allowedOrigins: [webTransportOrigin] },
          },
        });
        const unsupported = operation === "openWebTransport" && !webTransport;
        const expected = {
          target: mayArrive && !unsupported ? 1 : 0,
          redirected: 0,
          admitted: mayArrive && !unsupported,
        };
        // Wait for what must arrive, then as long again for what must not.
        for (let waited = 0; waited < 5000 && target.arrivals(path) < expected.target; waited += 50) await pause(50);
        await pause(750);
        // A refusal comes before any request; a redirect fails later, where the operation shows its end.
        const showsItsEnd = operation === "fetch" || operation === "connectWebSocket";
        const outcome = !expected.admitted ? "capability_denied"
          : grant === "granted_then_redirected" && showsItsEnd ? "err" : "ok";
        const arrived = target.arrivals(path);
        const redirected = target === granted ? ungranted.arrivals(path) : 0;
        return {
          cell, observed, arrived, redirected,
          expected: { ...expected, outcome },
          ...(unsupported && { note: "WebTransport is not supported by this engine; only its refusal is shown" }),
          passed: (observed.code === outcome || observed.outcome === outcome)
            && Math.min(arrived, 1) === expected.target && redirected === 0,
        };
      }));
    }))).flat();
  } finally {
    for (const { server } of [granted, ungranted]) { server.closeAllConnections(); server.close(); }
    for (const { socket } of udpPorts) socket.close();
  }
}

await runSuite({
  scenario_id: "browser-network-grants-engines",
  no_claim: ["a finished WebTransport session: its server is a UDP socket that only counts datagrams"],
  cellsPerEngine,
}, runEngine);
