import { ServerResponse } from "node:http";

const RECHECK_MS = 2000;
const PING_MS = 30000;
const HANDSHAKE_TIMEOUT_MS = 10000;
const MAX_BUFFERED_BYTES = 1024 * 1024;
const MAX_INPUT_BYTES = 64 * 1024;

let ws = null;
try {
  ws = await import("ws");
} catch (err) {
  // An update can arrive before its new dependency is installed. The browser then polls.
  console.warn("The ws package is missing, so terminals use polling. Run npm install in the ui directory.");
}

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

/**
 * Send WebSocket handshakes through the Express app, so that they pass the same access checks as other requests.
 * A route that accepts one calls acceptTerminalStream. Any other answer goes back as a normal HTTP response.
 */
export function routeUpgrades(server, app) {
  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => socket.destroy());
    const res = new ServerResponse(req);
    res.shouldKeepAlive = false;
    res.assignSocket(socket);
    res.on("finish", () => socket.end());
    req.upgradeHead = head;
    app(req, res);
  });
}

/** Browsers always send Origin with a WebSocket handshake, and pages cannot change it. */
export function isSameOrigin(req) {
  const site = req.headers["sec-fetch-site"];
  if (site !== undefined) return site === "same-origin";
  try {
    return new URL(req.headers.origin).host === req.headers.host;
  } catch {
    return false;
  }
}

function connectUpstream(url, headers, insecureTls) {
  return new Promise((resolve, reject) => {
    const upstream = new ws.WebSocket(url, {
      headers, perMessageDeflate: false, handshakeTimeout: HANDSHAKE_TIMEOUT_MS, rejectUnauthorized: !insecureTls,
    });
    upstream.once("open", () => {
      // Hold the first output until the browser is connected.
      upstream.pause();
      resolve(upstream);
    });
    upstream.once("unexpected-response", (_, response) => {
      let body = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { if (body.length < 4096) body += chunk; });
      response.on("end", () => {
        let detail;
        try {
          detail = JSON.parse(body).detail;
        } catch {
          // Not an answer from the Fortress API.
        }
        reject(httpError(response.statusCode, typeof detail === "string" ? detail : "Terminal stream refused"));
      });
    });
    // Stays registered, because a later error without a listener would end the process. "close" follows it.
    upstream.on("error", (err) => reject(httpError(502, `Terminal stream unavailable: ${err.message}`)));
  });
}

function relay(from, to, check) {
  from.on("message", (data, isBinary) => {
    check?.();
    if (to.readyState !== ws.WebSocket.OPEN) return;
    to.send(data, { binary: isBinary }, () => {
      if (from.isPaused && to.bufferedAmount < MAX_BUFFERED_BYTES) from.resume();
    });
    if (to.bufferedAmount >= MAX_BUFFERED_BYTES) from.pause();
  });
}

function closeWith(socket, code, reason) {
  // Codes such as 1006 describe a lost connection and cannot be sent.
  socket.close(code === 1000 || code >= 4000 ? code : 1011, reason);
}

/** ``isCurrent`` checks the session in memory, ``isAuthorized`` repeats the full check of an HTTP request. */
export async function acceptTerminalStream(req, res, { url, headers, insecureTls, isCurrent, isAuthorized }) {
  if (!req.upgradeHead) throw httpError(426, "This address accepts only WebSocket connections.");
  if (!ws) throw httpError(501, "Terminal streams are not available on this UI server.");
  if (!isSameOrigin(req)) throw httpError(403, "Terminal streams require a same-origin request.");
  const upstream = await connectUpstream(url, headers, insecureTls);

  const { socket } = req;
  let browser = null;
  if (!socket.destroyed) {
    res.detachSocket(socket);
    const server = new ws.WebSocketServer({ noServer: true, perMessageDeflate: false, maxPayload: MAX_INPUT_BYTES });
    server.handleUpgrade(req, socket, req.upgradeHead, (accepted) => { browser = accepted; });
  }
  if (!browser) {
    upstream.terminate();
    return;
  }

  let alive = true;
  let pingedAt = Date.now();
  const deny = () => {
    closeWith(browser, 4401, "The UI session has ended.");
    upstream.close();
  };
  const timer = setInterval(async () => {
    if (Date.now() - pingedAt >= PING_MS) {
      if (!alive) {
        browser.terminate();
        return;
      }
      alive = false;
      pingedAt = Date.now();
      browser.ping();
    }
    if (!(await isAuthorized().catch(() => false))) deny();
  }, RECHECK_MS);
  browser.on("pong", () => { alive = true; });
  browser.on("error", () => browser.terminate());
  relay(browser, upstream, () => {
    if (!isCurrent()) deny();
  });
  relay(upstream, browser);
  browser.on("close", () => {
    clearInterval(timer);
    upstream.close();
  });
  upstream.on("close", (code, reason) => closeWith(browser, code, reason));
  upstream.resume();
}
