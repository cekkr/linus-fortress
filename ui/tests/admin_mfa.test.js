import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { once } from "node:events";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startDemoApi } from "../scripts/demo-api.mjs";

const uiDir = fileURLToPath(new URL("../", import.meta.url));
const initialStep = 60_000_000;
const password = "ExampleAdmin123!";

function totp(secret, step) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret].map((char) => alphabet.indexOf(char).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((chunk) => parseInt(chunk, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac.at(-1) & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function setup(t, { enabled = "1", apiUrl = "http://127.0.0.1:1", adminTtl = "43200" } = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "fortress-mfa-"));
  const db = path.join(dir, "admins.json");
  const log = path.join(dir, "audit.jsonl");
  const clock = path.join(dir, "clock");
  const clockModule = path.join(dir, "clock.mjs");
  const setStep = (step) => fs.writeFile(clock, String(step * 30_000));
  await setStep(initialStep);
  await fs.writeFile(
    clockModule,
    `import fs from "node:fs"; Date.now = () => Number(fs.readFileSync(${JSON.stringify(clock)}, "utf8"));`
  );
  let proc;
  let base;
  async function stop() {
    if (proc && proc.exitCode === null && proc.signalCode === null) {
      const exited = once(proc, "exit");
      proc.kill();
      await exited;
    }
  }
  t.after(async () => {
    await stop();
    await fs.rm(dir, { recursive: true, force: true });
  });
  async function start() {
    proc = spawn(process.execPath, ["--import", clockModule, "server.js"], {
      cwd: uiDir,
      env: {
        ...process.env,
        FORTRESS_UI_HOST: "127.0.0.1",
        FORTRESS_UI_PORT: "0",
        FORTRESS_UI_ENV_FILE: path.join(dir, "none"),
        FORTRESS_UI_ADMIN_DB: db,
        FORTRESS_UI_ADMIN_AUDIT_LOG: log,
        FORTRESS_UI_ADMIN_ENABLED: enabled,
        FORTRESS_UI_ADMIN_SESSION_TTL: adminTtl,
        FORTRESS_UI_ADMIN_SESSION_COOKIE: "fortress_admin_session",
        FORTRESS_UI_SESSION_COOKIE: "fortress_session",
        FORTRESS_UI_COOKIE_SECURE: "0",
        FORTRESS_UI_LOCKOUT_THRESHOLD: "3",
        FORTRESS_UI_LOCKOUT_MINUTES: "1",
        FORTRESS_UI_TOTP_WINDOW: "0",
        FORTRESS_API_URL: apiUrl,
        FORTRESS_UI_API_KEY: "",
        FORTRESS_UI_USER_TOKEN: "",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const port = await new Promise((resolve, reject) => {
      proc.once("error", reject);
      proc.once("exit", (code) => reject(new Error(`UI exited before listening (${code})`)));
      let output = "";
      proc.stdout.on("data", (chunk) => {
        output += chunk;
        const bound = output.match(/Lizard UI listening on http:\/\/127\.0\.0\.1:(\d+)/);
        if (bound) {
          resolve(bound[1]);
        }
      });
    });
    base = `http://127.0.0.1:${port}/api/admin`;
  }
  await start();
  async function request(route, { method = "GET", cookie, body, headers: extraHeaders } = {}) {
    const headers = { "Content-Type": "application/json", ...extraHeaders };
    if (cookie) headers.Cookie = cookie;
    const response = await fetch(base + route, { headers, method, body: JSON.stringify(body) });
    return {
      status: response.status,
      body: await response.json(),
      cookie: response.headers.get("set-cookie")?.split(";")[0],
      cache: response.headers.get("cache-control"),
    };
  }
  const post = (route, body, cookie) => request(route, { method: "POST", body, cookie });
  const login = (username, factor = {}) => post("/login", { username, password, ...factor });
  async function addAdmin(username, cookie) {
    const response = await post(cookie ? "/users" : "/bootstrap", { username, password }, cookie);
    assert.equal(response.status, 200);
    const loginResponse = await login(username);
    assert.equal(loginResponse.status, 200);
    return loginResponse.cookie;
  }
  async function enroll(cookie, step) {
    const enrollment = await post("/totp/enroll", {}, cookie);
    assert.equal(enrollment.status, 200);
    assert.equal(enrollment.cache, "no-store");
    const secret = enrollment.body.secret;
    const verified = await post("/totp/verify", { code: totp(secret, step) }, cookie);
    assert.equal(verified.status, 200);
    assert.equal(verified.cache, "no-store");
    assert.equal(verified.body.user.recovery_codes_remaining, 10);
    assert.equal(new Set(verified.body.recovery_codes).size, 10);
    return { secret, codes: verified.body.recovery_codes };
  }
  return {
    db, log, url: new URL(base).origin, setStep, request, post, login, addAdmin, enroll,
    restart: async () => { await stop(); await start(); },
  };
}

test("recovery needs the password and each code can succeed once across concurrent requests and restart", { timeout: 90_000 }, async (t) => {
  const { db, log, post, login, addAdmin, enroll, request, restart } = await setup(t);
  const session = await addAdmin("operator");
  const { codes, secret } = await enroll(session, initialStep);
  const [code, unused] = codes;
  assert.equal((await post("/login", { username: "operator", password: "wrong", recovery_code: code })).status, 403);
  const attempts = await Promise.all([
    login("operator", { recovery_code: code }),
    login("operator", { recovery_code: code.toLowerCase().replaceAll("-", "") }),
  ]);
  assert.deepEqual(attempts.map(({ status }) => status).sort(), [200, 403]);
  assert.equal((await request("/session", { cookie: session })).body.active, false);
  const recovered = attempts.find(({ status }) => status === 200).cookie;
  const listing = await request("/users", { cookie: recovered });
  assert.equal(listing.body.users[0].recovery_codes_remaining, 9);
  assert.equal(listing.body.users[0].totp_enabled, true);
  assert.equal(Object.keys(listing.body.users[0]).some((key) => /secret|hash|password/.test(key)), false);
  const stored = JSON.parse(await fs.readFile(db, "utf8"));
  assert.equal(stored.users.operator.recovery_code_hashes.length, 9);
  assert.ok(stored.users.operator.recovery_code_hashes.every((hash) => /^[\da-f]{64}$/.test(hash)));
  assert.equal((await fs.stat(db)).mode & 0o777, 0o600);
  assert.equal((await fs.stat(log)).mode & 0o777, 0o600);
  const privateValues = [secret, password, ...codes, totp(secret, initialStep)];
  const audit = await fs.readFile(log, "utf8");
  assert.ok(privateValues.every((value) => !audit.includes(value)));
  assert.ok(codes.every((value) => !JSON.stringify(stored).includes(value)));
  assert.match(audit, /"mfa_method":"recovery_code"/);
  await restart();
  assert.equal((await login("operator", { recovery_code: code })).status, 403);
  const secondLogin = await login("operator", { recovery_code: unused });
  assert.equal(secondLogin.status, 200);
  const replacementProof = { password, recovery_code: codes[2] };
  assert.equal((await post("/totp/disable", { recovery_code: codes[2] }, secondLogin.cookie)).status, 403);
  assert.equal((await post("/totp/disable", { password, recovery_code: unused }, secondLogin.cookie)).status, 403);
  const removed = await post("/totp/disable", replacementProof, secondLogin.cookie);
  assert.equal(removed.status, 200);
  assert.equal(removed.body.user.totp_enabled, false);
  assert.equal(removed.body.user.recovery_codes_remaining, 0);
  assert.equal((await login("operator", { recovery_code: codes[3] })).status, 403);
});

test("rotation and peer reset require fresh proof, invalidate old codes and revoke reset sessions", { timeout: 90_000 }, async (t) => {
  const { log, post, login, addAdmin, enroll, request, setStep } = await setup(t);
  const alice = await addAdmin("alice");
  const bob = await addAdmin("bob+ops", alice);
  const reset = "/users/bob%2Bops/mfa-reset";
  const target = await enroll(bob, initialStep);
  assert.equal((await post(reset, {})).status, 401);
  assert.equal((await post(reset, { password }, alice)).status, 403);
  const original = await enroll(alice, initialStep);
  assert.equal((await post("/users/alice/mfa-reset", {}, alice)).status, 403);

  await setStep(initialStep + 1);
  const proof = { password, code: totp(original.secret, initialStep + 1) };
  assert.equal((await post("/totp/recovery-codes", { ...proof, password: "wrong" }, alice)).status, 403);
  const rotation = await post("/totp/recovery-codes", proof, alice);
  assert.equal(rotation.status, 200);
  assert.equal(rotation.body.recovery_codes.length, 10);
  assert.equal((await login("alice", { recovery_code: original.codes[0] })).status, 403);
  assert.equal((await post(reset, proof, alice)).status, 403);

  await setStep(initialStep + 2);
  const newProof = { password, code: totp(original.secret, initialStep + 2) };
  assert.equal((await post(reset, { ...newProof, password: "wrong" }, alice)).status, 403);
  assert.equal((await post(reset, newProof, alice)).status, 429);
  await setStep(initialStep + 4);
  const result = await post(reset, { password, code: totp(original.secret, initialStep + 4) }, alice);
  assert.equal(result.status, 200);
  assert.equal(result.body.user.totp_enabled, false);
  assert.equal(result.body.user.recovery_codes_remaining, 0);
  assert.equal((await request("/users", { cookie: bob })).status, 401);
  assert.equal((await login("bob+ops", { recovery_code: target.codes[0] })).status, 403);
  assert.equal((await login("bob+ops")).status, 200);
  const aliceRecovered = await login("alice", { recovery_code: rotation.body.recovery_codes[0] });
  assert.equal(aliceRecovered.status, 200);
  const disabled = await post("/totp/disable", { code: totp(original.secret, initialStep + 5) }, aliceRecovered.cookie);
  assert.equal(disabled.status, 403);
  await setStep(initialStep + 5);
  assert.equal((await post("/totp/disable", { code: totp(original.secret, initialStep + 5) }, aliceRecovered.cookie)).status, 200);
  assert.equal((await login("alice", { recovery_code: rotation.body.recovery_codes[1] })).status, 403);
  const audit = (await fs.readFile(log, "utf8")).trim().split("\n").map(JSON.parse);
  assert.ok(audit.some((event) => event.action === "mfa_reset" && event.username === "bob+ops" &&
    event.actor === "alice" && event.status === "success"));
});

test("admin mutations guard bootstrap, account ownership and legacy store reads", { timeout: 90_000 }, async (t) => {
  const { db, post, login, request } = await setup(t, { enabled: "0" });
  assert.equal((await post("/users", { username: "guest", password })).status, 401);
  assert.equal((await request("/sessions")).status, 401);
  assert.equal((await request("/sessions/others", { method: "DELETE" })).status, 401);
  assert.equal((await request("/audit")).status, 401);
  const bootstraps = await Promise.all([
    post("/bootstrap", { username: "__proto__", password }),
    post("/bootstrap", { username: "constructor", password }),
  ]);
  assert.deepEqual(bootstraps.map(({ status }) => status).sort(), [200, 409]);
  const username = bootstraps.find(({ status }) => status === 200).body.user.username;
  const current = (await login(username)).cookie;
  const route = `/users/${username}`;
  assert.equal((await request(route, { method: "DELETE", cookie: current })).status, 409);
  assert.equal((await request(route, { method: "PUT", cookie: current, body: { enabled: false } })).status, 409);
  assert.equal((await request("/users", { cookie: `legacy=%XX; ${current}` })).status, 200);
  const dbData = JSON.parse(await fs.readFile(db, "utf8"));
  delete dbData.users[username].totp_last_step;
  await fs.writeFile(db, JSON.stringify(dbData));
  assert.equal((await login(username)).status, 200);
  await fs.writeFile(db, '{"users":[]}');
  assert.equal((await post("/bootstrap", { username: "second", password })).status, 500);
  assert.equal(await fs.readFile(db, "utf8"), '{"users":[]}');
  await fs.writeFile(db, "malformed-secret-fixture");
  const session = await request("/session");
  assert.equal(session.body.active, false);
  assert.match(session.body.error, /Unable to read admin store/);
  assert.ok(!JSON.stringify(session.body).includes("malformed-secret-fixture"));
});

test("admin session inventory and revocation keep delegated sign-ins paired with their own admin session", async (t) => {
  const { server } = await startDemoApi(0);
  t.after(() => server.close());
  const { db, url, addAdmin, login, post, request, setStep } = await setup(t, {
    apiUrl: `http://127.0.0.1:${server.address().port}`,
    adminTtl: "60",
  });
  const token = "user-token:demo-admin-activity";
  async function delegated(cookie, method = "GET") {
    const response = await fetch(url + "/api/session", {
      method,
      headers: { "Content-Type": "application/json", Cookie: cookie || "" },
      body: method === "POST" ? JSON.stringify({ user_token: token }) : undefined,
    });
    return {
      status: response.status,
      body: await response.json(),
      cookie: response.headers.get("set-cookie")?.split(";")[0],
    };
  }
  const bootstrapToken = (await delegated(null, "POST")).cookie;
  const old = await addAdmin("operator");
  assert.equal((await delegated(`${old}; ${bootstrapToken}`)).body.session, false);
  const abandonedToken = (await delegated(old, "POST")).cookie;
  const another = (await login("operator")).cookie;
  const anotherToken = (await delegated(another, "POST")).cookie;
  await setStep(initialStep + 1);
  const self = (await login("operator")).cookie;
  const ownToken = (await delegated(self, "POST")).cookie;
  const peer = await addAdmin("peer", self);
  const peerToken = (await delegated(peer, "POST")).cookie;
  const listing = await request("/sessions", { cookie: self });
  assert.equal(listing.status, 200);
  assert.equal(listing.cache, "no-store");
  assert.deepEqual(listing.body.sessions.map(({ current }) => current), [true, false, false]);
  assert.equal(Date.parse(listing.body.sessions[0].expires_at) - Date.parse(listing.body.sessions[0].created_at), 60_000);
  assert.deepEqual(Object.keys(listing.body.sessions[0]).sort(), ["created_at", "current", "expires_at", "ip", "reference", "user_agent"]);
  const [selfRef, , oldRef] = listing.body.sessions.map(({ reference }) => reference);
  const peerRef = (await request("/sessions", { cookie: peer })).body.sessions[0].reference;
  const revokeOne = (reference) => request(`/sessions/${reference}`, { method: "DELETE", cookie: self });
  assert.equal((await request(`/sessions/${oldRef}`, { method: "DELETE" })).status, 401);
  assert.ok([self, old, another, peer].every((cookie) => !JSON.stringify(listing.body).includes(cookie.split("=")[1])));
  for (const reference of [selfRef, peerRef, old.split("=")[1]]) {
    assert.equal((await revokeOne(reference)).status, 404);
  }
  const authMode = async (cookie) => {
    const response = await fetch(url + "/api/health", { headers: { Cookie: cookie } });
    return (await response.json()).fortress.auth_mode;
  };
  assert.equal(await authMode(`${self}; ${ownToken}`), "session");
  assert.equal(await authMode(ownToken), "none");
  assert.equal((await delegated(`${peer}; ${ownToken}`)).body.session, false);
  const individual = await Promise.all([revokeOne(oldRef), revokeOne(oldRef)]);
  assert.deepEqual(individual.map(({ status }) => status).sort(), [200, 404]);
  assert.deepEqual(individual.find(({ status }) => status === 200).body, { revoked: 1 });
  assert.equal((await delegated(`${old}; ${abandonedToken}`)).status, 401);
  assert.equal((await delegated(`${another}; ${anotherToken}`)).body.session, true);
  const revoke = await request("/sessions/others", { method: "DELETE", cookie: self, body: { username: "peer" } });
  assert.deepEqual(revoke.body, { revoked: 1 });
  assert.equal(revoke.cache, "no-store");
  assert.equal((await delegated(`${another}; ${anotherToken}`)).status, 401);
  assert.equal((await delegated(`${self}; ${ownToken}`)).body.session, true);
  assert.equal((await delegated(`${peer}; ${peerToken}`)).body.session, true);
  assert.deepEqual((await request("/sessions/others", { method: "DELETE", cookie: self })).body, { revoked: 0 });
  assert.equal((await post("/logout", {}, `${peer}; ${peerToken}`)).status, 200);
  const renewedPeer = (await login("peer")).cookie;
  assert.equal((await delegated(`${renewedPeer}; ${peerToken}`)).body.session, false);
  await setStep(initialStep + 3);
  assert.equal((await request("/sessions", { cookie: self })).status, 401);
  const fresh = (await login("operator")).cookie;
  assert.deepEqual((await request("/sessions", { cookie: fresh })).body.sessions.map(({ current }) => current), [true]);
  assert.equal((await delegated(`${fresh}; ${ownToken}`)).body.session, false);
  const audit = (await request("/audit", { cookie: fresh })).body.events;
  assert.ok(audit.some(({ action, username, revoked }) =>
    action === "revoke_other_sessions" && username === "operator" && revoked === 1));
  assert.equal(audit.filter(({ action, status, username, revoked }) =>
    action === "revoke_session" && status === "success" && username === "operator" && revoked === 1).length, 1);
  assert.ok(audit.some(({ action, username }) => action === "logout" && username === "peer"));
  const serialized = JSON.stringify(audit);
  assert.ok([self, ownToken, password, token, selfRef, peerRef, oldRef].every((value) => !serialized.includes(value)));
  await fs.writeFile(db, '{"users":{}}');
  await addAdmin("operator");
  assert.equal((await request("/sessions", { cookie: fresh })).status, 401);
});

test("UI API mutations check browser request metadata and API responses disable caching", async (t) => {
  const { url, request, addAdmin } = await setup(t, { enabled: "0" });
  const bootstrap = { method: "POST", body: { username: "operator", password } };
  const deniedHeaders = [
    { "Sec-Fetch-Site": "same-site" },
    { "Sec-Fetch-Site": "cross-site", "X-Fortress-UI-Request": "1" },
    { "Origin": "null" },
  ];
  for (const headers of deniedHeaders) {
    const result = await request("/bootstrap", { ...bootstrap, headers });
    assert.equal(result.status, 403);
    assert.equal(result.cache, "no-store");
  }
  assert.equal((await request("/session")).body.bootstrap_required, true);
  const cookie = await addAdmin("operator");
  const sameOrigin = await request("/login", { ...bootstrap, headers: { "Sec-Fetch-Site": "same-origin" } });
  assert.equal(sameOrigin.status, 200);
  const fallback = await request("/login", {
    ...bootstrap, headers: { Origin: url, "X-Fortress-UI-Request": "1" },
  });
  assert.equal(fallback.status, 200);
  const deniedLogout = await request("/logout", { method: "POST", cookie, headers: deniedHeaders[0] });
  assert.equal(deniedLogout.status, 403);
  assert.equal((await request("/session", { cookie })).body.active, true);
  const deniedProxy = await fetch(url + "/api/containers/start", { method: "POST", headers: deniedHeaders[1] });
  assert.equal(deniedProxy.status, 403);
  const preflight = await fetch(url + "/api/admin/login", {
    method: "OPTIONS",
    headers: {
      Origin: "https://example.invalid",
      "Access-Control-Request-Method": "POST",
      "Access-Control-Request-Headers": "x-fortress-ui-request",
    },
  });
  assert.equal(preflight.headers.get("access-control-allow-origin"), null);
  const publicHealth = await fetch(url + "/api/health");
  assert.equal(publicHealth.status, 200);
  assert.equal(publicHealth.headers.get("cache-control"), "no-store");
});

test("admin audit history bounds the tail and exposes only projected event fields", async (t) => {
  const { log, addAdmin, request, post } = await setup(t);
  const session = await addAdmin("operator");
  const event = { action: "login", username: "operator", status: "success", timestamp: "2026-01-02T03:04:05Z" };
  const line = (fields) => JSON.stringify({ ...event, ...fields }) + "\n";
  const unknown = "private-unknown-login-fixture";
  await fs.writeFile(log, line({ username: "outside-window" }) + "x".repeat(130 * 1024) + "\n" +
    Array.from({ length: 34 }, (_, index) => line({ actor: `entry-${index}` })).join("") +
    line({ username: unknown, status: "error", password: "private-legacy-field" }) +
    line({ username: { toString: "invalid" }, status: "error" }) + line({ action: "unrecognized" }) +
    line({ timestamp: { toString: "invalid" } }) +
    "malformed\n" + line({ actor: "incomplete" }).trimEnd());
  const response = await request("/audit", { cookie: session });
  assert.equal(response.cache, "no-store");
  assert.equal(response.body.events.length, 30);
  assert.deepEqual(response.body.events.slice(0, 3).map(({ username }) => username), [null, null, "operator"]);
  assert.equal(response.body.events[2].actor, "entry-33");
  const serialized = JSON.stringify(response.body);
  for (const hidden of [unknown, "private-legacy-field", "outside-window", "incomplete", "unrecognized"]) {
    assert.ok(!serialized.includes(hidden));
  }
  await fs.writeFile(log, line({ username: "outside-window" }) + "x".repeat(130 * 1024) + "\n" +
    line({ actor: "inside-window", user_agent: "a".repeat(600) }));
  const tail = (await request("/audit", { cookie: session })).body.events;
  assert.equal(tail.length, 1);
  assert.equal(tail[0].user_agent.length, 300);
  assert.equal((await post("/login", { username: unknown, password })).status, 403);
  assert.ok(!(await fs.readFile(log, "utf8")).includes(unknown));
  await fs.unlink(log);
  assert.deepEqual((await request("/audit", { cookie: session })).body, { events: [] });
});

async function adminBrowser(t) {
  try {
    const { default: puppeteer } = await import("puppeteer");
    const browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    t.after(() => browser.close());
    return browser;
  } catch (error) {
    t.skip(`Chromium unavailable: ${error.message}`);
    return null;
  }
}

async function openAdminSettings(page, url, factor) {
  await page.goto(url);
  await page.waitForSelector("#admin-overlay", { visible: true });
  await page.locator("#admin-username").fill("operator");
  await page.locator("#admin-password").fill(password);
  if (factor) await page.locator("#admin-totp").fill(factor);
  await page.locator('#admin-form button[type="submit"]').click();
  await page.waitForSelector("#auth-overlay", { visible: true });
  await page.locator("#auth-token").fill("user-token:demo-mfa");
  await page.locator('#auth-form button[type="submit"]').click();
  await page.locator('.app-card[data-node-id="settings"] .card-icon-button').click();
}

test("Settings enrollment keeps secrets in the dialog and phone login accepts a recovery code", { timeout: 40_000 }, async (t) => {
  const browser = await adminBrowser(t);
  if (!browser) return;
  const { server } = await startDemoApi(0);
  t.after(() => server.close());
  const { url, addAdmin, login, request } = await setup(t, {
    apiUrl: `http://127.0.0.1:${server.address().port}`,
  });
  await addAdmin("operator");
  const desktop = await browser.newPage();
  await desktop.setViewport({ width: 1440, height: 900 });
  await openAdminSettings(desktop, url);
  await desktop.locator('[data-action-id="admin-security"]').click();
  const enroll = '[data-admin-security-action="enroll"] button';
  await desktop.locator(enroll).click();
  await desktop.waitForSelector("[data-admin-setup-key]", { visible: true });
  const secret = await desktop.$eval("[data-admin-setup-key]", (node) => node.textContent);
  const verify = '[data-admin-security-action="verify"]';
  await desktop.locator(`${verify} input[name="code"]`).fill(totp(secret, initialStep));
  await desktop.locator(`${verify} button`).click();
  await desktop.waitForFunction(() => document.querySelectorAll(".admin-recovery-codes code").length === 10);
  const [recoveryCode, resetCode] = await desktop.$$eval(".admin-recovery-codes code", (nodes) =>
    nodes.slice(0, 2).map((node) => node.textContent));
  assert.equal(await desktop.evaluate((code, secret) => [localStorage, sessionStorage].some((storage) =>
    Object.values(storage).some((value) => value.includes(code) || value.includes(secret))), recoveryCode, secret), false);
  await desktop.keyboard.press("Escape");
  await desktop.waitForFunction(() => !document.querySelector("#admin-security-content").textContent);

  const context = await browser.createBrowserContext();
  const phone = await context.newPage();
  await phone.setViewport({ width: 390, height: 844, isMobile: true, hasTouch: true });
  await openAdminSettings(phone, url, recoveryCode);
  await phone.locator('[data-action-id="admin-security"]').click();
  await phone.waitForFunction(() => document.querySelector("#admin-security-content").textContent.includes("9 recovery codes remaining"));
  const fits = await phone.$eval("#admin-security", (dialog) =>
    dialog.getBoundingClientRect().right <= innerWidth && dialog.clientWidth >= dialog.scrollWidth);
  assert.equal(fits, true);
  assert.equal((await login("operator", { recovery_code: recoveryCode })).status, 403);
  const adminCookie = (await phone.cookies()).find(({ name }) => name === "fortress_admin_session");
  assert.equal((await request("/session", { cookie: `${adminCookie.name}=${adminCookie.value}` })).body.active, true);
  await phone.locator(".admin-lost-authenticator summary").click();
  const recover = '[data-admin-security-action="recover"]';
  await phone.locator(`${recover} input[name="password"]`).fill(password);
  await phone.locator(`${recover} input[name="recovery_code"]`).fill(resetCode);
  await phone.locator(`${recover} button`).click();
  await phone.waitForSelector(enroll, { visible: true });
});

test("Admin activity displays literal audit text and confirms single and bulk revocation on a phone", { timeout: 45_000 }, async (t) => {
  const browser = await adminBrowser(t);
  if (!browser) return;
  const { server } = await startDemoApi(0);
  t.after(() => server.close());
  const { url, log, post, login, request } = await setup(t, { apiUrl: `http://127.0.0.1:${server.address().port}` });
  assert.equal((await post("/bootstrap", { username: "operator", password })).status, 200);
  const another = (await login("operator")).cookie;
  const desktop = await browser.newPage();
  await desktop.setViewport({ width: 1440, height: 900 });
  const context = await browser.createBrowserContext();
  const phone = await context.newPage();
  await phone.setViewport({ width: 390, height: 844, isMobile: true, hasTouch: true });
  await openAdminSettings(desktop, url);
  await openAdminSettings(phone, url);
  await fs.appendFile(log, JSON.stringify({
    action: "login", status: "error", timestamp: "2026-01-02T03:04:05Z",
    username: "operator", user_agent: "<lab-browser>",
  }) + "\n");
  await phone.locator('[data-action-id="admin-activity"]').click();
  await phone.waitForFunction(() => document.querySelector("#admin-activity-content").textContent.includes("<lab-browser>"));
  assert.equal(await phone.$("lab-browser"), null);
  assert.equal(await phone.$eval("#admin-activity", (dialog) =>
    dialog.getBoundingClientRect().right <= innerWidth && dialog.clientWidth >= dialog.scrollWidth), true);
  const single = ".admin-activity-row .admin-session-revoke";
  const confirm = "[data-revoke-admin-sessions]";
  assert.equal(await phone.$eval(single, (details) => details.open), false);
  await phone.locator(`${single} summary`).click();
  const [revocation] = await Promise.all([
    phone.waitForRequest((req) => req.method() === "DELETE" && req.url().startsWith(url + "/api/admin/sessions/")),
    phone.locator(`${single} ${confirm}`).click(),
  ]);
  assert.equal(revocation.headers()["x-fortress-ui-request"], "1");
  await phone.waitForFunction(() => document.querySelector("#admin-activity-message").textContent.includes("1 other session signed out."));
  await phone.waitForFunction(() => document.querySelector("#admin-activity-content").textContent.includes("Session sign-out"));
  assert.equal((await phone.$$(`${single} ${confirm}`)).length, 1);
  assert.equal((await request("/session", { cookie: another })).body.active, true);
  assert.equal(await phone.evaluate(async () => (await fetch("/api/session")).status), 200);
  await desktop.locator('[data-action-id="admin-activity"]').click();
  await desktop.waitForSelector("#admin-overlay", { visible: true });
  assert.equal(await desktop.$eval("#admin-activity-content", (content) => content.textContent), "");
  const bulk = '[aria-labelledby="admin-active-sessions"] > .admin-session-revoke';
  await phone.locator(`${bulk} summary`).click();
  await phone.locator(`${bulk} ${confirm}`).click();
  await phone.waitForFunction(() => document.querySelector("#admin-activity-content").textContent.includes("Other sessions signed out"));
  assert.equal(await phone.$(confirm), null);
  assert.equal((await request("/session", { cookie: another })).body.active, false);
  await phone.locator('#admin-activity button[type="submit"]').click();
  await phone.waitForFunction(() => !document.querySelector("#admin-activity-content").textContent);
});
