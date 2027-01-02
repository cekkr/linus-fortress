import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { request } from "undici";
import { WebSocket, WebSocketServer } from "ws";

const uiDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const SESSION = "s1";
const STREAM = `/api/terminal/sessions/${SESSION}/stream`;

/** A Fortress API with one terminal that echoes its input. ``refuse`` holds the status for new streams. */
async function startApi() {
  const api = { http: [], handshakes: [], messages: [], sockets: new Set(), refuse: 0, pending: "" };
  const wss = new WebSocketServer({ noServer: true });
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    api.http.push(`${req.method} ${req.url}`);
    const send = (payload) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(payload));
    };
    if (req.url === "/status") return send({ status: "ok", containers: [] });
    if (req.url === "/terminal/sessions") return send({ session: { session_id: SESSION, recording_id: null } });
    if (req.url.endsWith("/input")) {
      api.pending += `polled:${Buffer.from(JSON.parse(body).data_b64, "base64")}`;
      return send({ written: 1 });
    }
    if (req.url.endsWith("/output")) {
      const output = Buffer.from(api.pending).toString("base64");
      api.pending = "";
      return send({ output_b64: output, running: true, exit_code: null });
    }
    return send({});
  });
  server.on("upgrade", (req, socket, head) => {
    api.handshakes.push({ url: req.url, headers: req.headers });
    if (api.refuse) {
      const body = JSON.stringify({ detail: "Refused by the API" });
      socket.end(`HTTP/1.1 ${api.refuse} No\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
      return;
    }
    wss.handleUpgrade(req, socket, head, (client) => {
      api.sockets.add(client);
      client.on("close", () => api.sockets.delete(client));
      client.on("message", (data, isBinary) => {
        api.messages.push(isBinary ? data : JSON.parse(data));
        if (isBinary) client.send(data);
      });
      client.send(Buffer.from("ready\r\n"));
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  api.server = server;
  api.url = `http://127.0.0.1:${server.address().port}`;
  return api;
}

async function startUi(t) {
  const api = await startApi();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fortress-ui-stream-"));
  const proc = spawn("node", ["server.js"], {
    cwd: uiDir,
    env: {
      ...process.env, FORTRESS_UI_HOST: "127.0.0.1", FORTRESS_UI_PORT: "0", FORTRESS_API_URL: api.url,
      FORTRESS_UI_ENV_FILE: path.join(tmpDir, "none"), FORTRESS_UI_ADMIN_DB: path.join(tmpDir, "ui_admins.json"),
      FORTRESS_UI_ADMIN_AUDIT_LOG: path.join(tmpDir, "audit.log"),
    },
    stdio: ["ignore", "pipe", "inherit"],
  });
  t.after(() => {
    proc.kill("SIGTERM");
    for (const socket of api.sockets) socket.terminate();
    api.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  let output = "";
  while (!/listening on (\S+)/.test(output)) output += (await once(proc.stdout, "data"))[0];
  const base = output.match(/listening on (\S+)/)[1];

  const cookies = new Map();
  const call = async (method, url, body) => {
    const response = await request(base + url, {
      method, body: body && JSON.stringify(body),
      headers: { "Content-Type": "application/json", Cookie: [...cookies].map((pair) => pair.join("=")).join("; ") },
    });
    for (const cookie of [response.headers["set-cookie"] || []].flat()) {
      const [name, value] = cookie.split(";")[0].split("=");
      cookies.set(name, value);
    }
    await response.body.text();
    return response.statusCode;
  };
  const credentials = { username: "admin", password: "StrongPass1234" };
  assert.equal(await call("POST", "/api/admin/bootstrap", credentials), 200);
  assert.equal(await call("POST", "/api/admin/login", credentials), 200);
  assert.equal(await call("POST", "/api/session", { token: "demo-token" }), 200);
  const cookie = () => [...cookies].map((pair) => pair.join("=")).join("; ");
  const open = (headers = {}) => new WebSocket(base.replace("http", "ws") + STREAM, {
    headers: Object.fromEntries(
      Object.entries({ Origin: base, Cookie: cookie(), ...headers }).filter(([, value]) => value !== undefined),
    ),
  });
  return { api, base, call, cookies, open };
}

/** The status of a refused handshake. */
async function refusal(socket) {
  socket.on("error", () => {});
  const [, response] = await once(socket, "unexpected-response");
  let body = "";
  for await (const chunk of response) body += chunk;
  return [response.statusCode, JSON.parse(body).error];
}

async function until(condition, message = "timed out") {
  for (let tries = 0; tries < 400; tries += 1) {
    if (await condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  assert.fail(message);
}

test("the terminal stream relays both ways and keeps the token on the server", async (t) => {
  const ui = await startUi(t);
  const socket = ui.open();
  const received = [];
  socket.on("message", (data, isBinary) => received.push(isBinary ? data.toString() : JSON.parse(data)));
  await once(socket, "open");
  const [{ url, headers }] = ui.api.handshakes;
  assert.equal(url, `/terminal/sessions/${SESSION}/stream`);
  assert.equal(headers["x-user-token"], "demo-token");
  assert.equal(headers.cookie, undefined);
  assert.equal(headers.origin, undefined);

  socket.send(Buffer.from("ls\r"));
  socket.send(JSON.stringify({ type: "resize", cols: 90, rows: 30 }));
  await until(() => ui.api.messages.length === 2 && received.length === 2);
  assert.deepEqual(received, ["ready\r\n", "ls\r"]);
  assert.deepEqual(ui.api.messages[1], { type: "resize", cols: 90, rows: 30 });

  const [api] = ui.api.sockets;
  // More than the relay buffers, so that it has to pause and resume.
  const blocks = Array.from({ length: 64 }, (_, index) => Buffer.alloc(128 * 1024, index));
  const bulk = [];
  socket.removeAllListeners("message");
  socket.on("message", (data) => bulk.push(data));
  socket.pause();
  for (const block of blocks) api.send(block);
  await new Promise((resolve) => setTimeout(resolve, 200));
  socket.resume();
  await until(() => bulk.length === blocks.length);
  assert.ok(Buffer.concat(bulk).equals(Buffer.concat(blocks)));

  api.close(4404, "Terminal session not found");
  const [code, reason] = await once(socket, "close");
  assert.deepEqual([code, reason.toString()], [4404, "Terminal session not found"]);
});

test("the terminal stream passes the same gates as other UI requests", async (t) => {
  const ui = await startUi(t);
  for (const headers of [
    { Origin: "https://evil.example" }, { Origin: "null" }, { Origin: undefined },
    { "Sec-Fetch-Site": "cross-site" }, { "Sec-Fetch-Site": "same-site" },
  ]) {
    assert.deepEqual(await refusal(ui.open(headers)), [403, "Terminal streams require a same-origin request."]);
  }
  assert.deepEqual(await refusal(ui.open({ Cookie: "" })), [401, "Admin session required."]);
  assert.equal(await ui.call("GET", STREAM), 426);
  assert.equal(ui.api.handshakes.length, 0);
  ui.api.refuse = 403;
  assert.deepEqual(await refusal(ui.open()), [403, "Refused by the API"]);
  ui.api.refuse = 0;

  const socket = ui.open();
  await once(socket, "open");
  assert.equal(await ui.call("POST", "/api/admin/logout"), 200);
  socket.send(Buffer.from("after logout\r"));
  assert.equal((await once(socket, "close"))[0], 4401);
  assert.equal(ui.api.messages.length, 0);
});

test("an open stream ends without input when its UI session ends", async (t) => {
  const ui = await startUi(t);
  const socket = ui.open();
  await once(socket, "open");
  assert.equal(await ui.call("DELETE", "/api/session"), 200);
  assert.equal((await once(socket, "close"))[0], 4401);
  await until(() => ui.api.sockets.size === 0);
});

test("the browser streams a terminal and polls when it cannot", async (t) => {
  let puppeteer;
  try {
    puppeteer = (await import("puppeteer")).default;
  } catch {
    t.skip("Puppeteer not available");
    return;
  }
  const ui = await startUi(t);
  const browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.setViewport({ width: 1440, height: 900 });
  await page.setCookie(...[...ui.cookies].map(([name, value]) => ({ name, value, url: ui.base })));
  await page.goto(ui.base, { waitUntil: "networkidle0" });
  await page.locator('.app-card[data-node-id="terminal"] .card-icon-button').click();
  await page.waitForSelector("#terminal-mount .xterm");
  const connect = () => page.locator('.terminal-actions [data-action-id="terminal-connect"]').click();
  const screen = () => page.evaluate(() => {
    const buffer = terminalRuntime.term.buffer.active;
    return Array.from({ length: buffer.length }, (_, index) => buffer.getLine(index).translateToString(true)).join("\n");
  });
  const shows = (text) => until(async () => (await screen()).includes(text), `missing: ${text}`);
  const polls = () => ui.api.http.filter((line) => line.endsWith("/output")).length;

  await connect();
  await shows("ready");
  const [api] = ui.api.sockets;
  const word = Buffer.from("caf\u00e9\r\n");
  api.send(word.subarray(0, 4));
  api.send(word.subarray(4));
  await shows("caf\u00e9");
  await page.keyboard.type("typed");
  await shows("typed");
  await page.setViewport({ width: 1000, height: 700 });
  await until(() => ui.api.messages.some((message) => message.type === "resize"));
  assert.equal(polls(), 0);
  api.send(JSON.stringify({ type: "exit", exit_code: 3 }));
  await shows("[session exited: 3]");
  assert.match(await page.$eval("[data-terminal-status]", (item) => item.textContent), /exit 3|Disconnected/);

  // Access errors are final.
  await connect();
  await until(() => ui.api.sockets.size === 1);
  [...ui.api.sockets][0].close(4403, "terminal_host permission required");
  await page.waitForFunction(() => document.querySelector("[data-terminal-status]").textContent.includes("terminal_host permission required"));
  assert.equal(polls(), 0);

  // A lost connection is not. Input typed afterwards still arrives.
  await connect();
  await until(() => ui.api.sockets.size === 1);
  [...ui.api.sockets][0].terminate();
  await until(() => polls() > 0);
  await page.keyboard.type("x");
  await shows("polled:x");
  await page.locator('.terminal-actions [data-action-id="terminal-disconnect"]').click();

  // Neither is a proxy that refuses WebSockets.
  ui.api.refuse = 502;
  const before = polls();
  await connect();
  await until(() => polls() > before);
  await page.keyboard.type("y");
  await shows("polled:y");
});
