import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1");
    server.on("listening", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });
}

function waitForReady(proc) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("UI server did not start")), 10000);
    proc.stdout.on("data", (chunk) => {
      if (chunk.toString().includes("Lizard UI listening")) {
        clearTimeout(timeout);
        resolve();
      }
    });
    proc.on("error", reject);
  });
}

function jsonResponse(res, payload, status = 200) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(payload));
}

function startStubApi(port, options = {}) {
  const {
    tokenExpiry = false, imagePresets = false, catalogRemotes = ["ubuntu"], upgradeHistory = false, packageInventory = false,
    containerRecipes = false, containerNetwork = false, proxyInventory = false, containerAccounts = false, sharedMounts = false,
    terminalRecordings = false,
  } = options;
  const upgrades = [];
  const vmQueries = [];
  const vmOperations = [];
  let vmState = "stopped";
  const vmSnapshotRequests = [];
  const snapshots = [];
  const recipePlans = [];
  const recipeApplies = [];
  const recipeLabelUpdates = [];
  const networkRequests = [];
  const accountRequests = [];
  const mountRequests = [];
  const mounts = new Map();
  let mountReads = 0;
  let proxies = [];
  let proxyReads = 0;
  let failPreflight = false;
  let failFirewallStatus = false;
  let upgradeEntries = [];
  let latestLts = "ubuntu:24.04";
  let catalogError = null;
  let publicIndex = { state: "fresh", age_seconds: 120, product_count: 7, refreshing: false };
  const presets = new Map([["ubuntu:lts", "Rolling Ubuntu"]]);
  const server = createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://127.0.0.1:${port}`);
    const { pathname } = url;
    if (pathname === "/status") {
      const credential = tokenExpiry || upgradeHistory || packageInventory || proxyInventory || containerAccounts || sharedMounts || terminalRecordings
        ? {
          can_read_terminal_recordings: terminalRecordings && req.headers["x-user-token"] === "test-session",
          type: "delegated", expires_at: "2099-01-01T00:00:00Z", can_list_tokens: tokenExpiry,
          can_read_upgrade_history: upgradeHistory && req.headers["x-user-token"] === "test-session",
          can_read_proxy_inventory: proxyInventory && req.headers["x-user-token"] === "test-session",
          can_read_container_accounts: containerAccounts,
          can_manage_container_accounts: containerAccounts && req.headers["x-user-token"] === "test-session",
          can_read_shared_mounts: sharedMounts,
          can_manage_shared_mounts: sharedMounts && req.headers["x-user-token"] === "test-session",
          package_inventory: packageInventory ? "containers" : "none",
        }
        : undefined;
      const names = containerNetwork || sharedMounts ? ["alpha", "db"] :
        packageInventory || containerRecipes || proxyInventory || containerAccounts ? ["alpha"] : [];
      const containers = names.map((name) => ({ name, status: "Running" }));
      if (sharedMounts) containers.push({ name: "lxd-vm", status: "Running", type: "virtual-machine" });
      jsonResponse(res, { status: "ok", containers, credential });
      return;
    }
    if (containerAccounts && pathname === "/containers/alpha/accounts" && req.method === "GET") {
      res.setHeader("X-Fortress-Request-ID", "account-inventory");
      jsonResponse(res, {
        users: [{ name: "alice", uid: 1000, gid: 100 }],
        groups: [{ name: "staff", gid: 100, members: ["alice"] }],
      });
      return;
    }
    if (containerAccounts && ["/container/users/create", "/container/users/password", "/container/users"].includes(pathname)) {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      accountRequests.push({ path: pathname, method: req.method, body: JSON.parse(raw) });
      res.setHeader("X-Fortress-Request-ID", `account-change-${accountRequests.length}`);
      if (pathname.endsWith("/password")) {
        jsonResponse(res, { detail: "Could not set the container user password" }, 500);
      } else {
        jsonResponse(res, { message: "Account change applied" });
      }
      return;
    }
    if (proxyInventory && pathname === "/containers/alpha/proxies" && req.method === "GET") {
      res.setHeader("X-Fortress-Request-ID", `proxy-read-${++proxyReads}`);
      if (req.headers["x-user-token"] !== "test-session") {
        jsonResponse(res, { detail: "Proxy inventory permission required" }, 403);
      } else if (proxies === null) {
        jsonResponse(res, { detail: "Could not read the LXD instance configuration" }, 502);
      } else {
        jsonResponse(res, { devices: proxies });
      }
      return;
    }
    if (sharedMounts && pathname === "/containers/alpha/mounts" && req.method === "GET") {
      res.setHeader("X-Fortress-Request-ID", `mount-read-${++mountReads}`);
      jsonResponse(res, { container: "alpha", mounts: Array.from(mounts.values()) });
      return;
    }
    if (sharedMounts && req.method === "POST" && ["/containers/connect/share", "/containers/connect/share/remove"].includes(pathname)) {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw);
      mountRequests.push({ pathname, body });
      res.setHeader("X-Fortress-Request-ID", `mount-change-${mountRequests.length}`);
      if (pathname.endsWith("/remove")) {
        if (mountRequests.length === 2) {
          jsonResponse(res, { detail: "Could not detach the shared mount" }, 500);
        } else {
          mounts.delete(body.share_name);
          jsonResponse(res, { message: "Share detached" });
        }
      } else {
        const attachments = body.containers.map((container) => ({ container, device_name: `${body.share_name}-${container}` }));
        mounts.set(body.share_name, { share_name: body.share_name, mount_path: body.mount_path, device_name: attachments[0].device_name });
        jsonResponse(res, { message: "Share attached", attachments });
      }
      return;
    }
    if (containerNetwork && req.method === "POST" && [
      "/access/external/open", "/access/external/close",
      "/containers/connect/tcp", "/containers/connect/tcp/remove", "/containers/expose",
    ].includes(pathname)) {
      let body = "";
      for await (const chunk of req) body += chunk;
      const payload = JSON.parse(body);
      const token = req.headers["x-user-token"];
      networkRequests.push({ pathname, payload, token });
      res.setHeader("X-Fortress-Request-ID", `network-${networkRequests.length}`);
      if (token !== "test-session") {
        jsonResponse(res, { detail: "Connectivity permission required" }, 403);
      } else {
        const deviceName = pathname === "/access/external/open" ? "ftp-2121" :
          pathname === "/containers/connect/tcp" ? "link-db-15432" : undefined;
        jsonResponse(res, { message: "Network change applied", device_name: deviceName });
      }
      return;
    }
    if (containerRecipes && pathname === "/recipes") {
      if (url.searchParams.get("container_name") !== "alpha") {
        jsonResponse(res, { detail: "Container scope required" }, 403);
        return;
      }
      jsonResponse(res, {
        can_apply: req.headers["x-user-token"] === "test-session",
        recipes: [
          { name: "bootstrap", description: "Prepare the application runtime", version: "2.0.0", packages_count: 1, required_parameters: ["label"] },
          { name: "base", version: "1.0.0", packages_count: 1 },
        ],
      });
      return;
    }
    if (containerRecipes && pathname === "/recipes/health-history") {
      jsonResponse(res, { entries: [], trend: { runs: 1, failed_runs: 0 }, container_name: "alpha" });
      return;
    }
    if (containerRecipes && ["/recipes/plan", "/recipes/apply"].includes(pathname) && req.method === "POST") {
      let body = "";
      for await (const chunk of req) body += chunk;
      const payload = JSON.parse(body);
      const planning = pathname.endsWith("/plan");
      const attempts = planning ? recipePlans : recipeApplies;
      attempts.push(payload);
      res.setHeader("X-Fortress-Request-ID", `${planning ? "plan" : "apply"}-${attempts.length}`);
      if (payload.container_name !== "alpha" || req.headers["x-user-token"] !== "test-session") {
        jsonResponse(res, { detail: "Container scope required" }, 403);
      } else if (!payload.parameters?.label) {
        jsonResponse(res, { detail: "Missing required parameter 'label'" }, 400);
      } else {
        jsonResponse(res, { recipe: payload.recipe_name, plan: ["base packages=1 commands=0", "bootstrap packages=1 commands=0"], probe: {} });
      }
      return;
    }
    if (containerRecipes && pathname === "/containers/probe") {
      recipeLabelUpdates.push(req.method);
      jsonResponse(res, { detail: "Container management permission required" }, 403);
      return;
    }
    if (pathname === "/packages/installed" && packageInventory) {
      const container = url.searchParams.get("container_name");
      if (container !== "alpha") {
        jsonResponse(res, { detail: "Container scope required" }, 403);
        return;
      }
      const packages = Array.from({ length: 25 }, (_, index) => ({
        name: `tool-${String(index + 1).padStart(2, "0")}`, version: "1.2", architecture: "amd64",
      }));
      packages.push({ name: "work&tool", version: "<version>", architecture: "amd64" });
      const search = url.searchParams.get("search").toLowerCase();
      const offset = Number(url.searchParams.get("offset"));
      const limit = Number(url.searchParams.get("limit"));
      const matching = packages.filter((entry) => entry.name.includes(search));
      jsonResponse(res, { manager: "apt", total: matching.length, packages: matching.slice(offset, offset + limit) });
      return;
    }
    if (pathname === "/api-users" && tokenExpiry && url.searchParams.get("expiry_summary") === "true") {
      jsonResponse(res, { users: [
        { username: "current", expired: false, expires_at: "2099-01-01T00:00:00Z", token_hint: "act1...act2" },
        { username: "retired", expired: true, expires_at: "2020-01-01T00:00:00Z",
          token_id: "ftu_0123456789abcdef0123456789abcdef", token: "private-fixture-token" },
      ] });
      return;
    }
    if (imagePresets && req.method === "POST" && ["/containers/images/popular", "/containers/images/popular/remove"].includes(pathname)) {
      let body = "";
      for await (const chunk of req) body += chunk;
      const { name, label } = JSON.parse(body);
      if (pathname.endsWith("/remove")) presets.delete(name);
      else presets.set(name, label);
      jsonResponse(res, { message: pathname.endsWith("/remove") ? "Image preset removed" : "Image preset saved" });
      return;
    }
    if (pathname === "/containers/images/popular") {
      res.setHeader("X-Fortress-Request-ID", "image-check-123");
      if (catalogError) return jsonResponse(res, { detail: catalogError }, 503);
      if (!publicIndex) return jsonResponse(res, { detail: "Catalog permission denied" }, 403);
      jsonResponse(res, {
        public_index: imagePresets ? publicIndex : undefined,
        images: [{ name: "ubuntu:lts", label: "Ubuntu LTS", resolved_name: "ubuntu:lts", available: true, remote: "ubuntu" }],
        remotes: catalogRemotes,
        latest: { ubuntu_lts: imagePresets ? latestLts : "ubuntu:lts" },
        presets: imagePresets ? [...presets].map(([name, label]) => ({
          name, label, resolved_name: name === "ubuntu:lts" ? latestLts : name,
          remote: name.split(":")[0], available: name.startsWith("ubuntu:"),
        })) : undefined,
        can_manage_presets: imagePresets,
        refreshed_at: "2026-02-11T00:00:00Z",
      });
      return;
    }
    if (pathname === "/monitoring/resources") {
      // Deliberate failure so the Debug panel captures an error payload with a secret-looking key.
      jsonResponse(res, { detail: "monitoring backend unavailable", password: "should-not-leak" }, 503);
      return;
    }
    if (pathname === "/system/upgrade" && req.method === "POST") {
      let body = "";
      for await (const chunk of req) {
        body += chunk;
      }
      upgrades.push(JSON.parse(body));
      if (failPreflight) {
        jsonResponse(res, { detail: "Upgrade preflight unavailable" }, 503);
      } else {
        jsonResponse(res, { migrations: [] });
      }
      return;
    }
    if (terminalRecordings && pathname === "/terminal/recordings") {
      const entry = { container_name: null, os_user: "ops", started_at: "2026-12-30T10:00:00Z" };
      jsonResponse(res, { total: 2, recordings: [
        { ...entry, id: "a".repeat(32), actor: "<b>bob</b>", status: "complete", duration_seconds: 61.2, alerts: ["log_tampering"] },
        { ...entry, id: "b".repeat(32), actor: "eve", status: "interrupted", duration_seconds: null, alerts: [] },
      ] });
      return;
    }
    if (terminalRecordings && pathname === `/terminal/recordings/${"a".repeat(32)}/cast`) {
      res.setHeader("Content-Type", "application/x-asciicast");
      res.end([
        { version: 2, width: 90, height: 20 }, [0.1, "o", "$ echo first\r\nfirst\r\n"], [0.2, "r", "100x22"],
        ...Array.from({ length: 30 }, (_, index) => [60 * (index + 1), "o", `later ${index}\r\n`]),
      ].map((row) => JSON.stringify(row)).join("\n") + "\n");
      return;
    }
    if (pathname === "/system/upgrade/history" && upgradeHistory) {
      if (req.headers["x-user-token"] !== "test-session") {
        jsonResponse(res, { detail: "History permission required" }, 403);
      } else if (upgradeEntries === null) {
        jsonResponse(res, { detail: "System upgrade history is unavailable" }, 503);
      } else {
        jsonResponse(res, { entries: upgradeEntries });
      }
      return;
    }
    if (pathname === "/migrations/status") {
      jsonResponse(res, { stores: [] });
      return;
    }
    if (pathname === "/backup/list") {
      jsonResponse(res, { backups: ["web-01-backup.enc"] });
      return;
    }
    if (pathname === "/firewall/status") {
      res.setHeader("X-Fortress-Request-ID", "fixture-firewall-status");
      if (failFirewallStatus) {
        jsonResponse(res, { detail: "Firewall status unavailable" }, 503);
        return;
      }
      jsonResponse(res, {
        backend: "firewalld", active: true, connlimit: {
          status: "configured", preferred_backend: "iptables",
          backends: [
            { name: "iptables", rules: [
              { kind: "allow", port: 443, source: "203.0.113.0/24", status: "missing" },
              { kind: "connlimit", port: 443, limit: 25, status: "unknown" },
            ] },
            { name: "nftables", rules: [
              { kind: "allow", port: 443, source: "203.0.113.0/24", status: "present", handles: [7, 12] },
              { kind: "connlimit", port: 443, limit: 25, status: "missing", handles: [] },
            ] },
          ],
        },
      });
      return;
    }
    if (pathname === "/firewall/rules" || pathname === "/firewall/rules/diff") {
      jsonResponse(res, { rules: [], added: [], removed: [] });
      return;
    }
    if (pathname === "/vms") {
      const url = new URL(req.url, `http://127.0.0.1:${port}`);
      vmQueries.push(url.searchParams.get("include_validation"));
      jsonResponse(res, { can_manage: req.headers["x-user-token"] === "test-session", vms: [
        { name: "lab-ready", state: vmState, iso_configured: true, provider: "qemu", validation: { valid: true } },
        { name: "lab-old", state: "stopped", provider: "qemu", validation: { valid: false, message: "disk_path must be inside FORTRESS_VM_ROOT" } },
        { name: "lab-live", state: "running", provider: "qemu", live_snapshots: true, snapshots },
      ] });
      return;
    }
    if (pathname.startsWith("/vms/lab-ready/")) {
      const action = pathname.split("/").pop();
      let body = "";
      for await (const chunk of req) body += chunk;
      vmOperations.push([req.method, action, body ? JSON.parse(body) : null]);
      res.setHeader("X-Fortress-Request-ID", `vm-request-${vmOperations.length}`);
      if (req.headers["x-user-token"] !== "test-session" && action !== "status") {
        return jsonResponse(res, { detail: "Forbidden" }, 403);
      }
      if (action === "start") vmState = "running";
      if (action === "stop") vmState = "stopped";
      return jsonResponse(res, { state: vmState, message: `VM ${vmState}`, vm: { disk_path: "/private/disk" } });
    }
    if (pathname.startsWith("/vms/lab-live/snapshots") && ["POST", "DELETE"].includes(req.method)) {
      const url = new URL(req.url, `http://127.0.0.1:${port}`);
      let body = "";
      for await (const chunk of req) {
        body += chunk;
      }
      const payload = body ? JSON.parse(body) : null;
      vmSnapshotRequests.push({ method: req.method, path: pathname, live: url.searchParams.get("live"), payload });
      if (pathname === "/vms/lab-live/snapshots" && req.method === "POST") {
        if (!payload?.name || payload.live !== true) {
          jsonResponse(res, { detail: "Expected a named live snapshot" }, 400);
          return;
        }
        snapshots.push({ name: payload.name, live: true });
      } else if (req.method === "DELETE") {
        snapshots.length = 0;
      }
      jsonResponse(res, { message: "Snapshot request complete" });
      return;
    }
    jsonResponse(res, { error: "not found" }, 404);
  });
  return new Promise((resolve, reject) => {
    server.listen(port, "127.0.0.1", () => resolve({
      server,
      upgrades,
      recipePlans,
      recipeApplies,
      recipeLabelUpdates,
      networkRequests,
      accountRequests,
      mountRequests,
      vmQueries,
      vmOperations,
      vmSnapshotRequests,
      setPreflightFailure: (enabled) => { failPreflight = enabled; },
      setUpgradeEntries: (entries) => { upgradeEntries = entries; },
      setFirewallStatusFailure: () => { failFirewallStatus = true; },
      setProxies: (devices) => { proxies = devices; },
      setCatalogError: (message) => { catalogError = message; },
      setPublicIndex: (index) => { publicIndex = index; },
      setLatestLts: (alias) => { latestLts = alias; },
    }));
    server.on("error", reject);
  });
}

async function launchHarness(options) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fortress-ui-"));
  const apiPort = await getFreePort();
  const uiPort = await getFreePort();
  const api = await startStubApi(apiPort, options);
  const proc = spawn("node", ["server.js"], {
    cwd: path.resolve(path.join(__dirname, "..")),
    env: {
      ...process.env,
      FORTRESS_UI_HOST: "127.0.0.1",
      FORTRESS_UI_PORT: String(uiPort),
      FORTRESS_UI_ADMIN_DB: path.join(tmpDir, "ui_admins.json"),
      FORTRESS_UI_ADMIN_AUDIT_LOG: path.join(tmpDir, "ui_admin_audit.log"),
      FORTRESS_API_URL: `http://127.0.0.1:${apiPort}`,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  await waitForReady(proc);
  return { uiPort, proc, api };
}

async function login(page, token = "test-session") {
  await page.waitForSelector("#auth-overlay", { visible: true });
  await page.type("#auth-token", `user-token:${token}`);
  await page.click('#auth-form button[type="submit"]');
  await page.waitForSelector("#auth-overlay", { hidden: true });
  await page.waitForSelector('.app-card[data-node-id="containers"] .card-summary', { visible: true });
}

async function wizardStep(page) {
  return page.$eval("#wizard .wizard-step.active .wizard-step-index", (el) => Number(el.textContent.trim()));
}

async function loadPuppeteer(t) {
  try {
    return await import("puppeteer");
  } catch (err) {
    t.skip(`puppeteer not available: ${err.message}`);
    return null;
  }
}

test("Settings shows the delegated session expiry and flags expired tokens", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ tokenExpiry: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 390, height: 844 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    await page.locator('.app-card[data-node-id="settings"] .card-icon-button').click();
    const credentials = '[aria-label="API credentials"]';
    await page.waitForSelector(`${credentials} time[datetime="2099-01-01T00:00:00.000Z"]`);
    await page.locator('[data-action-id="settings-token-expiry"]').click();
    await page.waitForSelector(`${credentials} .pill.danger`);
    const rows = await page.$$eval(`${credentials} .event-item`, (items) => items.map((item) => item.textContent));
    assert.match(rows[0], /retired[\s\S]*Expired/);
    assert.match(rows[0], /Token ID ftu_0123456789abcdef0123456789abcdef/);
    assert.match(rows[1], /current[\s\S]*Active/);
    assert.match(rows[1], /act1\.\.\.act2/);
    assert.doesNotMatch(rows.join(""), /private-fixture-token/);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("container Recipes validates and reviews the scoped plan before applying", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ containerRecipes: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 390, height: 844 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    for (const id of ["containers", "container:alpha", "container:alpha:container-recipes"]) {
      await page.locator(`.app-card[data-node-id="${id}"] .card-icon-button`).click();
    }
    await page.waitForSelector('[aria-label="Container recipe activity"]');
    await page.locator('.app-home-shell [data-action-id="recipes-apply"][data-recipe="bootstrap"]').click();
    const next = '#wizard [data-wizard-action="next"]';
    const params = "#wiz-recipe-params";
    const plan = "[data-recipe-plan]";
    assert.deepEqual(await page.$eval("#wiz-recipe-target", (element) => [element.disabled, element.value]), [true, "alpha"]);
    await page.locator(next).click();
    await page.locator(next).click();
    await page.waitForFunction(() => document.querySelector("#wizard .event-item.error")?.textContent.includes("Missing required parameter"));
    assert.equal(await wizardStep(page), 2);
    assert.equal(harness.api.recipeApplies.length, 0);
    await page.locator(params).fill("label=sample-private-value");
    await page.locator(next).click();
    await page.waitForSelector(plan);
    assert.deepEqual(await page.$$eval(`${plan} li`, (rows) => rows.map((row) => row.textContent)), [
      "base packages=1 commands=0", "bootstrap packages=1 commands=0",
    ]);
    assert.equal(await page.$eval("#wizard .catalog-item-code code", (element) => element.textContent), "plan-2");
    assert.doesNotMatch(await page.$eval("#wizard", (element) => element.textContent), /sample-private-value/);
    assert.doesNotMatch(await page.evaluate(() => sessionStorage.getItem("lizard.wizard-progress.v1")), /sample-private-value|plan-2/);
    assert.equal(harness.api.recipeApplies.length, 0);

    await page.reload({ waitUntil: "networkidle0" });
    await page.locator('#fast-actions [data-action-id="wizard-resume"]').click();
    await page.waitForSelector(params, { visible: true });
    assert.equal(await wizardStep(page), 2);
    assert.equal(await page.$eval(params, (element) => element.value), "");
    assert.equal(await page.$(plan), null);
    await page.locator(params).fill("label=second-value");
    await page.locator(next).click();
    await page.waitForSelector(plan);
    await page.locator(next).click();
    await page.waitForFunction(() => document.querySelector('[aria-label="Container recipe activity"]')?.textContent.includes("apply-1"));
    assert.equal(harness.api.recipeApplies.length, 1);
    assert.equal(harness.api.recipeApplies[0].container_name, "alpha");
    assert.equal(harness.api.recipeApplies[0].parameters.label, "second-value");
    assert.equal(harness.api.recipeLabelUpdates.length, 0);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Container Accounts reviews scoped changes and keeps passwords out of saved progress and receipts", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ containerAccounts: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    const base = `http://127.0.0.1:${harness.uiPort}`;
    const open = () => page.evaluate(() => window.selectNode("container:alpha:container-accounts"));
    const action = (id) => page.locator(`[data-action-id="${id}"]`).click();
    const wizardAction = (id) => page.locator(`#wizard [data-wizard-action="${id}"]`).click();
    const type = (name, value) => page.locator(`#wizard [name="${name}"]`).fill(value);
    const password = "fixture-secret : with spaces";
    await page.setViewport({ width: 390, height: 844 });
    await page.goto(base, { waitUntil: "domcontentloaded" });
    await login(page);
    await open();
    await page.waitForSelector("[data-account-group]");
    await page.locator('[aria-label="Container accounts"] details:nth-of-type(2) summary').click();
    assert.match(await page.$eval("[data-account-group]", (row) => row.textContent), /staff.*Supplementary members alice/);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));

    await action("account-user-create");
    await type("name", "alice");
    await type("groups", "staff, support");
    await type("password", password);
    assert.equal(await page.evaluate(() => sessionStorage.getItem("lizard.wizard-progress.v1")), null);
    await wizardAction("next");
    assert.equal(await wizardStep(page), 2);
    assert.equal(harness.api.accountRequests.length, 0);
    assert.ok(await page.evaluate((secret) => !document.querySelector("#wizard").outerHTML.includes(secret), password));
    await wizardAction("next");
    await page.waitForFunction(() => document.querySelector("[data-account-receipt]")?.textContent.includes("account-change-1"));
    assert.deepEqual(harness.api.accountRequests[0], {
      path: "/container/users/create", method: "POST",
      body: { container_name: "alpha", username: "alice", groups: ["staff", "support"], password },
    });

    await action("account-user-delete");
    await type("name", "alice");
    await wizardAction("next");
    assert.match(await page.$eval("#wizard .preview-meta", (body) => body.textContent), /Home directoryKeep/);
    await wizardAction("close");
    assert.equal(harness.api.accountRequests.length, 1);

    await action("account-user-password");
    await type("name", "alice");
    await type("password", password);
    await wizardAction("next");
    await wizardAction("next");
    await page.waitForFunction(() => document.querySelector("#wizard [role=alert]")?.textContent.includes("account-change-2"));
    assert.ok(await page.evaluate((secret) => !JSON.stringify(state.debug.history).includes(secret), password));
    await wizardAction("close");

    await page.evaluate(async () => { await handleLogout(); });
    await page.reload({ waitUntil: "domcontentloaded" });
    await login(page, "account-reader");
    await open();
    await page.waitForSelector("[data-account-user]");
    assert.equal(await page.$('[data-action-id="account-user-create"]'), null);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Network reads configured proxies and recovers after an upstream failure", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ proxyInventory: true });
  let browser;
  try {
    harness.api.setProxies([
      { name: "markup<em>", source: "instance", bind: "host", listen: "tcp:[::1]:8080", connect: "tcp:127.0.0.1:80" },
      { name: "profile-socket", source: "profile", bind: "instance", listen: "unix", connect: "udp:127.0.0.1:53" },
    ]);
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    const section = '[aria-label="Proxy devices"]';
    const refresh = () => page.locator('[data-action-id="network-proxies-refresh"]').click();
    const selectNetwork = () => page.evaluate(() => window.selectNode("container:alpha:container-network"));
    const waitForText = (selector, text) => page.waitForFunction(
      (query, expected) => document.querySelector(query)?.textContent.includes(expected), {}, selector, text
    );
    await page.setViewport({ width: 390, height: 844 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "domcontentloaded" });
    await login(page);
    await selectNetwork();
    await waitForText(section, "proxy-read-1");
    const rows = await page.$$eval("[data-proxy-device]", (nodes) => nodes.map((node) => node.textContent));
    assert.match(rows[0], /markup<em>[\s\S]*Host listener tcp:\[::1\]:8080/);
    assert.match(rows[1], /Inherited from profile[\s\S]*Container listener Unix socket/);
    assert.equal(await page.$("[data-proxy-device] em"), null);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));

    harness.api.setProxies(null);
    await refresh();
    await waitForText(`${section} [role="alert"]`, "Could not read the LXD instance configuration");
    await waitForText(section, "proxy-read-2");
    assert.equal(await page.$("[data-proxy-device]"), null);

    harness.api.setProxies([]);
    await refresh();
    await waitForText(section, "No proxy devices configured.");
    await waitForText(section, "proxy-read-3");

    await page.evaluate(async () => { await handleLogout(); });
    assert.equal(await page.$(section), null);
    await page.reload({ waitUntil: "domcontentloaded" });
    await login(page, "status-only");
    await selectNetwork();
    assert.equal(await page.$(section), null);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Network reviews shared mounts, refreshes inventory, and reports detach failures", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ sharedMounts: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    const base = `http://127.0.0.1:${harness.uiPort}`;
    const section = '[aria-label="Managed shared mounts"]';
    const next = () => page.locator('#wizard [data-wizard-action="next"]').click();
    const selectNetwork = (view) => view.evaluate(() => window.selectNode("container:alpha:container-network"));
    const waitForText = (view, selector, text) => view.waitForFunction(
      (query, expected) => document.querySelector(query)?.textContent.includes(expected), {}, selector, text
    );
    await page.setViewport({ width: 1440, height: 900 });
    await page.goto(base, { waitUntil: "domcontentloaded" });
    await login(page);
    await selectNetwork(page);
    await waitForText(page, section, "No managed shared mounts");
    await page.locator(`${section} [data-action-id="mount-attach"]`).click();
    assert.deepEqual(await page.$$eval("#wiz-net-share_peers option", (options) => options.map(({ value }) => value)), ["db"]);
    await page.locator("#wiz-net-share_name").fill("code");
    await page.locator("#wiz-net-mount_path").fill("/mnt/../etc");
    await next();
    assert.equal(await wizardStep(page), 1);
    await page.locator("#wiz-net-mount_path").fill("/srv/code<em>");
    await page.select("#wiz-net-share_peers", "db");
    await next();
    assert.equal(await wizardStep(page), 2);
    await waitForText(page, "#wizard", "alpha, db");
    assert.equal(harness.api.mountRequests.length, 0);
    assert.equal(await page.evaluate(() => sessionStorage.getItem("lizard.wizard-progress.v1")), null);
    await next();
    await waitForText(page, "[data-network-receipt]", "mount-change-1");
    await waitForText(page, "[data-shared-mount]", "/srv/code<em>");
    assert.equal(await page.$("[data-shared-mount] em"), null);
    await page.locator(`${section} [data-action-id="mount-refresh"]`).click();
    await waitForText(page, section, "mount-read-3");

    const reader = await browser.createBrowserContext();
    const readerPage = await reader.newPage();
    await readerPage.goto(base, { waitUntil: "domcontentloaded" });
    await login(readerPage, "read-only");
    await selectNetwork(readerPage);
    await waitForText(readerPage, "[data-shared-mount]", "code");
    assert.equal(await readerPage.$(`${section} [data-action-id="mount-attach"], ${section} [data-action-id="mount-detach"]`), null);
    await reader.close();

    await page.setViewport({ width: 390, height: 844 });
    await page.locator('[data-shared-mount] [data-action-id="mount-detach"]').click();
    assert.equal(await page.$eval("#wiz-net-share_name", (input) => input.value), "code");
    await next();
    await waitForText(page, "#wizard", "Retained on the host");
    assert.equal(harness.api.mountRequests.length, 1);
    await next();
    await waitForText(page, "#wizard", "mount-change-2");
    assert.equal(await wizardStep(page), 2);
    await next();
    await waitForText(page, "[data-network-receipt]", "mount-change-3");
    await waitForText(page, section, "No managed shared mounts");
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    assert.deepEqual(harness.api.mountRequests, [
      { pathname: "/containers/connect/share", body: { share_name: "code", containers: ["alpha", "db"], mount_path: "/srv/code<em>" } },
      { pathname: "/containers/connect/share/remove", body: { share_name: "code", containers: ["alpha"] } },
      { pathname: "/containers/connect/share/remove", body: { share_name: "code", containers: ["alpha"] } },
    ]);
    await page.evaluate(() => handleLogout());
    assert.equal(await page.$(section), null);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Access Gates and Network review scoped changes and show request IDs", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ containerNetwork: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    const baseUrl = `http://127.0.0.1:${harness.uiPort}`;
    const next = () => page.locator('#wizard [data-wizard-action="next"]').click();
    const action = (id) => page.locator(`.app-home-actions [data-action-id="${id}"]`).click();
    const field = (name) => `#wizard [name="${name}"]`;
    const receipt = async (id, device) => {
      await page.waitForFunction(
        (requestId) => document.querySelector("[data-network-receipt]")?.textContent.includes(requestId),
        {}, `network-${id}`
      );
      if (device) {
        assert.ok((await page.$eval("[data-network-receipt]", (el) => el.textContent)).includes(device));
      }
    };
    await page.setViewport({ width: 1440, height: 900 });
    await page.goto(baseUrl, { waitUntil: "domcontentloaded" });
    await login(page);
    await page.evaluate(() => sessionStorage.setItem("lizard.wizard-progress.v1", JSON.stringify({
      version: 1, mode: "network", step: 1, maxStep: 1, container: "alpha",
      selectedId: "container:alpha:container-network", fields: { container_name: "db", container_port: "8080" },
      savedAt: Date.now(),
    })));
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.locator('#fast-actions [data-action-id="wizard-resume"]').click();
    assert.equal(await wizardStep(page), 1);
    assert.match(await page.$eval("#wizard .wizard-page", (el) => el.textContent), /Container db/);
    assert.equal(await page.$eval(field("container_port"), (el) => el.value), "8080");
    await page.locator('#wizard [data-wizard-action="close"]').click();
    assert.equal(harness.api.networkRequests.length, 0);
    await page.evaluate(() => window.selectNode("container:alpha"));
    await page.locator('#preview [data-action-id="open-ftp"]').click();
    await page.waitForSelector(field("service"), { visible: true });
    assert.equal(await page.$eval(field("service"), (el) => el.value), "ftp");
    assert.equal(harness.api.networkRequests.length, 0);
    await page.locator('#wizard [data-wizard-action="close"]').click();
    await action("access-open");
    await page.select(field("service"), "ftp");
    await page.type(field("host_port"), "2121");
    await next();
    assert.equal(await wizardStep(page), 2);
    assert.equal(harness.api.networkRequests.length, 0);
    await next();
    await receipt(1, "ftp-2121");

    await page.setViewport({ width: 390, height: 844 });
    await action("access-close");
    await page.select(field("service"), "ftp");
    await page.type(field("host_port"), "2121");
    await next();
    await next();
    await receipt(2);

    await page.evaluate(() => window.selectNode("container:alpha:container-network"));
    await action("network-link-create");
    assert.deepEqual(await page.$$eval(`${field("target_container")} option`, (items) => items.map(({ value }) => value)), ["", "db"]);
    await page.select(field("target_container"), "db");
    await page.type(field("container_port"), "5432");
    await page.type(field("host_port"), "65536");
    await next();
    assert.equal(await wizardStep(page), 1);
    assert.equal(harness.api.networkRequests.length, 2);
    await page.locator(field("host_port")).fill("15432");
    await next();
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.locator('#fast-actions [data-action-id="wizard-resume"]').click();
    assert.equal(await wizardStep(page), 1);
    assert.equal(await page.$eval(field("target_container"), (el) => el.value), "db");
    assert.equal(await page.$eval(field("host_port"), (el) => el.value), "15432");
    assert.equal(harness.api.networkRequests.length, 2);
    await next();
    await next();
    await receipt(3, "link-db-15432");
    await action("network-link-remove");
    await page.type(field("device_name"), "link-db-15432");
    await next();
    await next();
    await receipt(4);

    await action("network-expose");
    assert.equal(await page.$(field("container_name")), null);
    assert.equal(await page.$eval(field("open_firewall"), (el) => el.checked), false);
    await page.type(field("container_port"), "8080");
    await next();
    await next();
    await receipt(5);
    assert.deepEqual(harness.api.networkRequests, [
      { pathname: "/access/external/open", token: "test-session", payload: {
        container_name: "alpha", service: "ftp", host_port: 2121, bind_address: "127.0.0.1", connect_port: 21,
      } },
      { pathname: "/access/external/close", token: "test-session", payload: {
        container_name: "alpha", service: "ftp", host_port: 2121,
      } },
      { pathname: "/containers/connect/tcp", token: "test-session", payload: {
        source_container: "alpha", target_container: "db", listen_port: 15432, target_port: 5432,
        bind_address: "127.0.0.1", protocol: "tcp", target_interface: "eth0",
      } },
      { pathname: "/containers/connect/tcp/remove", token: "test-session", payload: {
        container_name: "alpha", device_name: "link-db-15432",
      } },
      { pathname: "/containers/expose", token: "test-session", payload: {
        container_name: "alpha", exposures: [{
          protocol: "tcp", bind_address: "127.0.0.1", host_ports: [8080], container_port: 8080,
          target_interface: "eth0", open_firewall: false,
        }],
      } },
    ]);

    await page.locator("#logout").click();
    await page.waitForSelector("#auth-overlay", { visible: true });
    assert.equal(await page.$("[data-network-receipt]"), null);
    await page.reload({ waitUntil: "domcontentloaded" });
    await login(page, "read-only");
    await page.evaluate(() => window.selectNode("container:alpha:container-access"));
    assert.equal(await page.$("[data-network-receipt]"), null);
    await action("access-open");
    await next();
    await next();
    await page.waitForFunction(() => document.querySelector("#wizard .event-item.error")?.textContent.includes("network-6"));
    assert.equal(await wizardStep(page), 2);
    assert.equal(await page.$eval("#auth-overlay", (el) => el.hidden), true);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("a scoped container Packages app searches and pages installed packages", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ packageInventory: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 390, height: 844 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    for (const id of ["containers", "container:alpha", "container:alpha:container-packages"]) {
      await page.locator(`.app-card[data-node-id="${id}"] .card-icon-button`).click();
    }
    const form = "#package-inventory-form";
    const rows = "[data-package-row]";
    await page.locator(`${form} button`).click();
    await page.waitForSelector(rows);
    assert.equal(await page.$$eval(rows, (items) => items.length), 20);
    assert.match(await page.$eval(rows, (item) => item.textContent), /tool-01[\s\S]*1.2 · amd64/);
    await page.locator('[data-package-pagination] button[data-offset="20"]').click();
    await page.waitForFunction(() => document.querySelector("[data-package-row]")?.textContent.includes("tool-21"));
    assert.equal(await page.$$eval(rows, (items) => items.length), 6);

    await page.locator(`${form} input`).fill("WORK&tool");
    await page.locator(`${form} button`).click();
    await page.waitForFunction(() => document.querySelector("[data-package-row]")?.textContent.includes("work&tool"));
    assert.equal(await page.$$eval(rows, (items) => items.length), 1);
    assert.match(await page.$eval(rows, (item) => item.textContent), /<version> · amd64/);
    assert.equal(await page.$(`${rows} version`), null);
    assert.equal(await page.$eval('[data-package-pagination] [role="status"]', (item) => item.textContent), "1–1 of 1");
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));

    const denial = await page.evaluate(async () => (await fetch("/api/packages/installed")).status);
    assert.equal(denial, 403);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Settings loads upgrade history, refreshes outcomes, and respects delegated credentials", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ upgradeHistory: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 390, height: 844 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    await page.locator('.app-card[data-node-id="settings"] .card-icon-button').click();
    const history = '[aria-label="System upgrade history"]';
    const load = `${history} [data-action-id="settings-upgrade-history"]`;
    await page.locator(load).click();
    await page.waitForSelector(`${history} .app-home-empty`);

    const time = "2026-11-28T10:01:00Z";
    harness.api.setUpgradeEntries([
      { timestamp: time, status: "error", dry_run: false, packages: false, migrations: true, request_id: "failed-run" },
      { timestamp: time, status: "success", dry_run: true, packages: true, migrations: false, request_id: "passed-check" },
    ]);
    await page.locator(load).click();
    await page.waitForSelector(`${history} [data-upgrade-entry] .danger`);
    const rows = await page.$$eval(`${history} [data-upgrade-entry]`, (entries) => entries.map((entry) => entry.textContent));
    assert.match(rows[0], /Execution[\s\S]*Failed[\s\S]*Migrations requested[\s\S]*failed-run/);
    assert.match(rows[1], /Preflight[\s\S]*Succeeded[\s\S]*Packages requested[\s\S]*passed-check/);
    assert.equal(await page.$eval(`${history} time`, (element) => element.dateTime), time);

    harness.api.setUpgradeEntries(null);
    await page.locator(load).click();
    await page.waitForSelector(`${history} [role="alert"]`);
    assert.equal(await page.$eval(`${history} [role="alert"]`, (element) => element.textContent), "System upgrade history is unavailable");

    const limited = await (await browser.createBrowserContext()).newPage();
    await limited.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(limited, "limited-session");
    await limited.locator('.app-card[data-node-id="settings"] .card-icon-button').click();
    await limited.waitForSelector('[aria-label="API credentials"]');
    assert.equal(await limited.$(history), null);
    assert.equal(await limited.evaluate(async () => (await fetch("/api/system/upgrade/history")).status), 403);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Terminal recordings are listed, replayed, and hidden without the permission", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ terminalRecordings: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const open = async (context, token) => {
      const page = await context.newPage();
      await page.setViewport({ width: 1440, height: 900 });
      await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
      await login(page, token);
      await page.locator('.app-card[data-node-id="terminal"] .card-icon-button').click();
      await page.waitForSelector("#terminal-mount .xterm");
      return page;
    };
    const page = await open(browser);
    const section = '[aria-label="Terminal recordings"]';
    await page.locator(`${section} [data-action-id="terminal-recordings"]`).click();
    await page.waitForSelector(`${section} [data-recording-id]`);
    const rows = await page.$$eval(`${section} [data-recording-id]`, (items) => items.map((item) => item.textContent));
    assert.match(rows[0], /<b>bob<\/b> as ops on host[\s\S]*Complete[\s\S]*61\.2 s[\s\S]*log tampering/);
    assert.match(rows[1], /Interrupted/);

    const screenText = () => page.evaluate(() => {
      const buffer = terminalRuntime.term.buffer.active;
      return Array.from({ length: buffer.length }, (_, index) => buffer.getLine(index).translateToString(true)).join("\n");
    });
    const replay = `${section} [data-recording-id^="a"] [data-action-id="terminal-replay"]`;
    await page.locator(replay).click();
    await page.waitForFunction(() => terminalRuntime.term.cols === 100);
    assert.match(await screenText(), /\$ echo first\nfirst/);
    assert.doesNotMatch(await screenText(), /later 29/);
    // Skipping shows the remaining 30 minutes at once.
    await page.locator(`${section} [data-action-id="terminal-replay-skip"]`).click();
    await page.waitForSelector(replay, { timeout: 5000 });
    assert.match(await screenText(), /later 0\n[\s\S]*later 29\n[\s\S]*\[end of recording\]/);

    // Leaving the app stops a replay.
    await page.locator(replay).click();
    await page.waitForSelector(`${section} [data-action-id="terminal-replay-skip"]`);
    await page.evaluate(() => selectNode("settings"));
    await page.waitForFunction(() => terminalRuntime.replay === null);

    const limited = await open(await browser.createBrowserContext(), "limited-session");
    assert.equal(await limited.$(section), null);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Create wizard treats remote names and errors as text and clears images on access loss", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ catalogRemotes: ["<em>remote</em>"] });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1440, height: 900 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    await page.locator('#fast-actions [data-action-id="create-container"]').click();
    const refresh = () => page.locator('#wizard [data-wizard-action="refresh-images"]').click();
    const hint = "#wizard .wizard-hint";
    await page.waitForFunction(s => document.querySelector(s)?.textContent.includes("<em>remote</em>"), {}, hint);
    assert.equal(await page.$("#wiz-image-alias"), null);
    harness.api.setCatalogError("<em>catalog error</em>");
    await refresh();
    await page.waitForFunction(s => document.querySelector(s)?.textContent.includes("<em>catalog error</em>"), {}, hint);
    assert.equal(await page.$(hint + " em"), null);
    harness.api.setCatalogError(null);
    harness.api.setPublicIndex(null);
    await refresh();
    await page.waitForSelector("#wiz-name", { hidden: true });
    assert.equal(await page.$eval("#wizard", el => el.textContent), "");
    assert.deepEqual(await page.evaluate(() => state.images.popular), []);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Public image index shows cached fallback, background recovery and access loss", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ imagePresets: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1440, height: 900 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    await page.locator('.app-card[data-node-id="containers"] .card-icon-button').click();
    const health = "#image-catalog [data-public-index]";
    const refresh = () => page.locator('#image-catalog [data-action-id="image-catalog-refresh"]').click();
    const expectText = (text) => page.waitForFunction(
      (selector, expected) => document.querySelector(selector)?.textContent.includes(expected), {}, health, text
    );
    await expectText("7 cloud images");
    await expectText("image-check-123");
    harness.api.setPublicIndex({ state: "stale", refreshing: true, product_count: 7, age_seconds: 320 });
    await refresh();
    await expectText("Refreshing in the background");
    harness.api.setPublicIndex({ state: "fresh", refreshing: false, product_count: 9, age_seconds: 0 });
    await expectText("9 cloud images");
    harness.api.setPublicIndex({ state: "unavailable", product_count: 0, age_seconds: null, error: "private-upstream" });
    await refresh();
    await expectText("Unavailable");
    assert.doesNotMatch(await page.$eval(health, el => el.textContent), /private-upstream/);
    assert.match(await page.$eval("#image-catalog", el => el.textContent), /Ubuntu LTS/);
    harness.api.setPublicIndex(null);
    await refresh();
    await page.waitForFunction(() => document.querySelector("#image-catalog").textContent.includes("Catalog permission denied"));
    assert.equal(await page.$(health), null);
    assert.doesNotMatch(await page.$eval("#image-catalog", el => el.textContent), /Ubuntu LTS/);
    assert.match(await page.$eval("#image-catalog", el => el.textContent), /image-check-123/);
    assert.deepEqual(await page.evaluate(() => [state.images.presets, state.images.latest, state.images.remotes]), [null, null, []]);
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Settings saves, edits, and removes image presets and refreshes remote availability", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness({ imagePresets: true });
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 390, height: 844 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    await page.locator('.app-card[data-node-id="settings"] .card-icon-button').click();
    const section = '[aria-label="Image presets"]';
    await page.waitForSelector(`${section} [data-public-index]`);
    assert.match(await page.$eval(`${section} [data-public-index]`, el => el.textContent), /Fresh[\s\S]*7 cloud images[\s\S]*2 min/);
    const save = '#image-preset-form button[type="submit"]';
    const alias = "images:almalinux/10/cloud";
    const edit = `[data-action-id="settings-image-edit"][data-image-name="${alias}"]`;
    const remove = `[data-action-id="settings-image-remove"][data-image-name="${alias}"]`;
    await page.locator("#settings-image-alias").fill(alias);
    await page.locator("#settings-image-label").fill("AlmaLinux lab");
    await page.locator(save).click();
    await page.waitForSelector(edit);
    assert.match(await page.$eval(section, (panel) => panel.textContent), /AlmaLinux lab[\s\S]*Unavailable/);
    await page.locator(edit).click();
    assert.equal(await page.$eval("#settings-image-alias", (input) => input.value), alias);
    await page.locator("#settings-image-label").fill("AlmaLinux candidate");
    await page.locator(save).click();
    await page.waitForFunction((selector) => document.querySelector(selector)?.textContent.includes("AlmaLinux candidate"), {}, section);
    harness.api.setLatestLts("ubuntu:26.04");
    await page.locator(`${section} [data-action-id="image-catalog-refresh"]`).click();
    await page.waitForFunction((selector) => document.querySelector(selector)?.textContent.includes("Latest Ubuntu LTS ubuntu:26.04"), {}, section);
    page.once("dialog", (dialog) => dialog.dismiss());
    await page.locator(remove).click();
    await page.waitForSelector(remove, { visible: true });
    page.once("dialog", (dialog) => dialog.accept());
    await page.locator(remove).click();
    await page.waitForSelector(remove, { hidden: true });
  } finally {
    await browser?.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("Firewall displays live connection-limit diagnostics from the session proxy", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1440, height: 930 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "domcontentloaded" });
    await login(page);
    const response = page.waitForResponse((res) => new URL(res.url()).pathname === "/api/firewall/status");
    await page.locator('.app-card[data-node-id="firewall"] .card-icon-button').click();
    assert.equal((await response).headers()["x-fortress-request-id"], "fixture-firewall-status");

    const panel = '#preview [aria-label="Connection limit diagnostics"]';
    await page.waitForSelector(panel, { visible: true });
    const diagnostics = await page.$eval(panel, (el) => el.innerText.replace(/\s+/g, " "));
    assert.match(diagnostics, /Preferred backend iptables/i);
    assert.match(diagnostics, /Allow 203\.0\.113\.0\/24 on 443\/tcp Present Handles 7, 12/i);
    assert.match(diagnostics, /443\/tcp · limit 25 Missing/i);
    assert.match(diagnostics, /443\/tcp · limit 25 Could not inspect/i);
    await page.setViewport({ width: 390, height: 844 });
    assert.equal(await page.$eval(panel, (el) => el.getBoundingClientRect().right <= innerWidth), true);
    harness.api.setFirewallStatusFailure();
    const failure = page.waitForResponse((res) => new URL(res.url()).pathname === "/api/firewall/status");
    await page.locator('#app-grid [data-action-id="firewall-refresh"]').click();
    assert.equal((await failure).status(), 503);
    await page.waitForFunction(() => !document.querySelector("#preview")?.textContent.includes("Loading firewall"));
    assert.equal(await page.$(panel), null);
  } finally {
    if (browser) await browser.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("VM Labs confirms ISO boot and stop, refreshes state and limits viewer controls", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const open = async (token, width) => {
      const context = await browser.createBrowserContext();
      const page = await context.newPage();
      await page.setViewport({ width, height: 900 });
      await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
      await login(page, token);
      await page.locator('.app-card[data-node-id="vms"] .card-icon-button').click();
      await page.waitForSelector('#app-grid [data-action-id="vm-status"]');
      return page;
    };
    const page = await open("test-session", 390);
    const button = (action) => `#app-grid [data-action-id="vm-${action}"][data-vm="lab-ready"]`;
    const receipt = (id) => page.waitForFunction(
      (n) => document.querySelector("#app-grid").textContent.includes(`vm-request-${n}`), {}, id
    );
    assert.equal(await page.$('[data-vm="lab-old"][data-action-id="vm-start"]'), null);
    page.once("dialog", dialog => dialog.dismiss());
    await page.locator(button("start-iso")).click();
    page.once("dialog", dialog => dialog.accept());
    const started = page.waitForResponse(r => r.url().endsWith("/lab-ready/start"));
    await page.locator(button("start-iso")).click();
    assert.deepEqual(await (await started).json(), { message: "VM running" });
    await receipt(1);
    assert.equal(await page.$(button("start")), null);
    await page.locator(button("status")).click();
    await receipt(2);
    assert.match(await page.$eval("#app-grid", el => el.textContent), /Status for lab-ready: running/);
    page.once("dialog", dialog => dialog.dismiss());
    await page.locator(button("stop")).click();
    page.once("dialog", dialog => dialog.accept());
    await page.locator(button("stop")).click();
    await receipt(3);
    await page.locator(button("start")).click();
    await receipt(4);
    assert.deepEqual(harness.api.vmOperations, [
      ["POST", "start", { headless: true, use_iso: true }],
      ["GET", "status", null],
      ["POST", "stop", { force: false }],
      ["POST", "start", { headless: true, use_iso: false }],
    ]);
    await page.evaluate(() => handleLogout());
    assert.deepEqual(await page.evaluate(() => [state.vms.length, state.vmReceipts.size, state.vmCanManage]), [0, 0, false]);
    const reader = await open("read-only", 1400);
    assert.equal(await reader.$$eval('[data-vm]:not([data-action-id="vm-status"])', els => els.length), 0);
    await reader.locator(button("status")).click();
    await reader.waitForFunction(() => document.querySelector("#app-grid").textContent.includes("vm-request-5"));
    const denied = await reader.evaluate(async () => {
      const response = await fetch("/api/vms/lab-ready/start", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ headless: false, iso_path: "/private/other.iso", use_iso: "false" }),
      });
      return [response.status, response.headers.get("x-fortress-request-id")];
    });
    assert.deepEqual(denied, [403, "vm-request-6"]);
    assert.deepEqual(harness.api.vmOperations.at(-1), ["POST", "start", { headless: true, use_iso: false }]);
  } finally {
    if (browser) await browser.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("VM Labs creates, restores, and deletes a live snapshot through the proxy", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1500, height: 980 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    await page.locator('.app-card[data-node-id="vms"] .card-icon-button').click();

    const vmAction = (id, name = "lab-live") => `#preview [data-action-id="${id}"][data-vm="${name}"]`;
    const next = '#wizard [data-wizard-action="next"]';
    await page.locator(vmAction("vm-snapshot", "lab-ready")).click();
    await page.waitForSelector("#wiz-vm-snap-name", { visible: true });
    assert.equal(await page.$("#wiz-vm-snap-live"), null);
    await page.locator('#wizard [data-wizard-action="close"]').click();

    await page.locator(vmAction("vm-snapshot")).click();
    await page.locator("#wiz-vm-snap-name").fill("checkpoint");
    assert.equal(await page.$eval("#wiz-vm-snap-live", (input) => input.checked), false);
    await page.locator("#wiz-vm-snap-live").click();
    await page.locator(next).click();
    assert.match(await page.$eval("#wizard", (el) => el.textContent), /Live snapshot including VM memory/);
    assert.deepEqual(harness.api.vmSnapshotRequests, []);
    await page.locator(next).click();

    const restore = vmAction("vm-restore");
    await page.waitForSelector(restore, { visible: true });
    assert.match(await page.$eval("#preview", (el) => el.textContent), /checkpoint \(live\)/);
    const endpoint = "/vms/lab-live/snapshots";
    assert.deepEqual(harness.api.vmSnapshotRequests, [
      { method: "POST", path: endpoint, live: null, payload: { name: "checkpoint", live: true } },
    ]);

    const dismissRestore = new Promise((resolve) => page.once("dialog", async (dialog) => {
      await dialog.dismiss();
      resolve(dialog.message());
    }));
    await page.locator(restore).click();
    assert.match(await dismissRestore, /rewinds the disk and VM memory/);
    assert.equal(harness.api.vmSnapshotRequests.length, 1);

    page.once("dialog", (dialog) => dialog.accept());
    const restored = page.waitForResponse((response) =>
      new URL(response.url()).pathname === `/api${endpoint}/checkpoint/restore` && response.ok());
    await page.locator(restore).click();
    await restored;
    assert.equal(harness.api.vmSnapshotRequests[1].live, "true");

    const deleteButton = vmAction("vm-snapshot-delete");
    await page.waitForSelector(deleteButton, { visible: true });
    page.once("dialog", (dialog) => dialog.accept());
    const deleted = page.waitForResponse((response) =>
      new URL(response.url()).pathname === `/api${endpoint}/checkpoint` && response.ok());
    await page.locator(deleteButton).click();
    await deleted;
    await page.waitForSelector(deleteButton, { hidden: true });
    assert.equal(harness.api.vmSnapshotRequests[2].method, "DELETE");
    assert.equal(harness.api.vmSnapshotRequests[2].live, "true");
    assert.equal(harness.api.vmSnapshotRequests.length, 3);
  } finally {
    if (browser) await browser.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("wizard arrow keys + swipe navigate steps, never submit, and progress resumes after reload", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) {
    return;
  }
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1500, height: 980 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);

    await page.click('[data-action-id="create-container"]');
    await page.waitForSelector("#wiz-name", { visible: true });

    // ArrowRight with an empty name is blocked by step validation.
    await page.focus("body");
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction(() => (document.querySelector("#wizard .event-item.error") || {}).textContent?.includes("Container name is required"));
    assert.equal(await wizardStep(page), 1);

    // Typing into a field must not navigate on arrow keys.
    await page.type("#wiz-name", "web-01");
    await page.keyboard.press("ArrowRight");
    assert.equal(await wizardStep(page), 1, "arrow keys inside inputs edit text, not steps");

    await page.$eval("#wiz-name", (el) => el.blur());
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction(() => document.querySelector("#wizard .wizard-step.active .wizard-step-index")?.textContent.trim() === "2");
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction(() => document.querySelector("#wizard .wizard-step.active .wizard-step-index")?.textContent.trim() === "3");

    // On the last step ArrowRight must not submit.
    let createCalls = 0;
    page.on("request", (request) => {
      if (request.method() === "POST" && new URL(request.url()).pathname === "/api/containers") {
        createCalls += 1;
      }
    });
    await page.keyboard.press("ArrowRight");
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.equal(createCalls, 0, "keyboard navigation must never submit the wizard");
    assert.equal(await wizardStep(page), 3);

    await page.keyboard.press("ArrowLeft");
    await page.waitForFunction(() => document.querySelector("#wizard .wizard-step.active .wizard-step-index")?.textContent.trim() === "2");

    // Swipe right (finger moves left→right) goes back one step.
    await page.evaluate(() => {
      const viewport = document.querySelector("#wizard .wizard-viewport");
      const rect = viewport.getBoundingClientRect();
      const y = rect.top + rect.height / 2;
      const mk = (x) => new Touch({ identifier: 1, target: viewport, clientX: x, clientY: y });
      viewport.dispatchEvent(new TouchEvent("touchstart", { bubbles: true, touches: [mk(rect.left + 40)], changedTouches: [mk(rect.left + 40)] }));
      viewport.dispatchEvent(new TouchEvent("touchend", { bubbles: true, touches: [], changedTouches: [mk(rect.left + 260)] }));
    });
    await page.waitForFunction(() => document.querySelector("#wizard .wizard-step.active .wizard-step-index")?.textContent.trim() === "1");

    // Swipe left goes forward again.
    await page.evaluate(() => {
      const viewport = document.querySelector("#wizard .wizard-viewport");
      const rect = viewport.getBoundingClientRect();
      const y = rect.top + rect.height / 2;
      const mk = (x) => new Touch({ identifier: 1, target: viewport, clientX: x, clientY: y });
      viewport.dispatchEvent(new TouchEvent("touchstart", { bubbles: true, touches: [mk(rect.left + 300)], changedTouches: [mk(rect.left + 300)] }));
      viewport.dispatchEvent(new TouchEvent("touchend", { bubbles: true, touches: [], changedTouches: [mk(rect.left + 40)] }));
    });
    await page.waitForFunction(() => document.querySelector("#wizard .wizard-step.active .wizard-step-index")?.textContent.trim() === "2");

    const stored = await page.evaluate(() => JSON.parse(window.sessionStorage.getItem("lizard.wizard-progress.v1") || "null"));
    assert.equal(stored.mode, "create-container");
    assert.equal(stored.step, 1);
    assert.equal(stored.fields.name, "web-01");

    // Reload: progress is offered (not auto-applied) and resumes at the saved step with the saved fields.
    await page.reload({ waitUntil: "networkidle0" });
    await page.waitForSelector('#fast-actions [data-action-id="wizard-resume"]', { visible: true });
    const bannerText = await page.$eval("#fast-actions .wizard-resume", (el) => el.textContent.replace(/\s+/g, " "));
    assert.match(bannerText, /Create Container/);
    assert.match(bannerText, /step 2\/3/);
    assert.equal(await page.$eval("#wizard-stage", (el) => el.hidden), true, "wizard must not auto-open after reload");

    await page.click('#fast-actions [data-action-id="wizard-resume"]');
    await page.waitForSelector("#wizard .wizard-step.active", { visible: true });
    assert.equal(await wizardStep(page), 2);
    await page.keyboard.press("ArrowLeft");
    await page.waitForSelector("#wiz-name", { visible: true });
    assert.equal(await page.$eval("#wiz-name", (el) => el.value), "web-01");

    // Closing the wizard clears the saved marker.
    await page.click('#wizard [data-wizard-action="close"]');
    const afterClose = await page.evaluate(() => window.sessionStorage.getItem("lizard.wizard-progress.v1"));
    assert.equal(afterClose, null);
    assert.equal(await page.$("#fast-actions .wizard-resume"), null);
  } finally {
    if (browser) {
      await browser.close();
    }
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("wizard names and notes render as literal text and progress drops passwords", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) {
    return;
  }
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1500, height: 980 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);

    await page.evaluate(() => window.openWizard("host-create"));
    await page.waitForSelector("#wiz-host-name", { visible: true });
    const name = 'Edge "West" & Co.';
    const notes = "Primary <b>edge</b> host";
    await page.type("#wiz-host-name", name);
    await page.type("#wiz-host-notes", notes);
    await page.click('#wizard [data-wizard-action="next"]');
    await page.waitForSelector("#wiz-host-pass", { visible: true });
    await page.click('#wizard [data-wizard-action="back"]');
    await page.waitForSelector("#wiz-host-name", { visible: true });
    assert.equal(await page.$eval("#wiz-host-name", (el) => el.value), name);
    assert.equal(await page.$eval("#wiz-host-notes", (el) => el.value), notes);
    await page.click('#wizard [data-wizard-action="next"]');
    await page.waitForSelector("#wiz-host-pass", { visible: true });
    await page.type("#wiz-host-address", "192.0.2.10");
    await page.type("#wiz-host-pass", "placeholder-secret");
    await page.click('#wizard [data-wizard-action="next"]');
    assert.equal(await wizardStep(page), 3);
    const confirmation = await page.$eval("#wizard .preview-meta", (el) => ({
      text: el.textContent,
      boldNotes: Boolean(el.querySelector("b")),
    }));
    assert.ok(confirmation.text.includes(name));
    assert.ok(confirmation.text.includes(notes));
    assert.equal(confirmation.boldNotes, false);

    const stored = await page.evaluate(() => window.sessionStorage.getItem("lizard.wizard-progress.v1") || "");
    assert.equal(JSON.parse(stored).fields.name, name);
    assert.ok(!stored.includes("placeholder-secret"), "password values must never be persisted");
    assert.ok(!/"password"/.test(stored), "password key must be dropped entirely");

    await page.reload({ waitUntil: "networkidle0" });
    await page.waitForSelector('#fast-actions [data-action-id="wizard-resume-discard"]', { visible: true });
    await page.click('#fast-actions [data-action-id="wizard-resume-discard"]');
    await page.waitForFunction(() => !document.querySelector("#fast-actions .wizard-resume"));
    assert.equal(await page.evaluate(() => window.sessionStorage.getItem("lizard.wizard-progress.v1")), null);

    await page.evaluate(() => window.openWizard("recipe-apply"));
    const next = '#wizard [data-wizard-action="next"]';
    const back = '#wizard [data-wizard-action="back"]';
    await page.click(next);
    await page.waitForSelector("#wiz-recipe-params", { visible: true });
    const parameters = "db_password=placeholder<&";
    await page.type("#wiz-recipe-params", parameters);
    await page.click(next);
    await page.click(back);
    assert.equal(await page.$eval("#wiz-recipe-params", (el) => el.value), parameters);
    const recipeProgress = await page.evaluate(() => JSON.parse(sessionStorage.getItem("lizard.wizard-progress.v1")));
    assert.equal(recipeProgress.fields.parameters, undefined);
  } finally {
    if (browser) {
      await browser.close();
    }
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("resuming an upgrade reruns preflight and requires fresh backup confirmation", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) {
    return;
  }
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1500, height: 980 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);
    await page.evaluate(() => window.openWizard("system-upgrade"));

    const next = '#wizard [data-wizard-action="next"]';
    const resume = '#fast-actions [data-action-id="wizard-resume"]';
    await page.locator("#wiz-upgrade-full").click();
    await page.click(next);
    await page.waitForFunction(() => document.querySelector("#wizard .wizard-step.active .wizard-step-label")?.textContent === "Preflight");
    await page.click(next);
    await page.waitForSelector("#wiz-upgrade-backup-confirm", { visible: true });
    await page.click("#wiz-upgrade-backup-confirm");
    await page.click(next);
    assert.equal(await wizardStep(page), 4);
    const savedProgress = await page.evaluate(() => sessionStorage.getItem("lizard.wizard-progress.v1"));
    assert.equal(JSON.parse(savedProgress).fields.backup_confirmation, undefined);

    await page.reload({ waitUntil: "networkidle0" });
    await page.waitForSelector(resume, { visible: true });
    assert.equal(harness.api.upgrades.length, 1);
    await page.click(resume);
    await page.waitForSelector("#wiz-upgrade-backup-confirm", { visible: true });
    assert.equal(await wizardStep(page), 3);
    assert.equal(await page.$eval("#wiz-upgrade-backup-confirm", (el) => el.checked), false);
    await page.click(next);
    await page.waitForFunction(() => document.querySelector("#wizard .event-item.error")?.textContent.includes("Backup confirmation is required"));
    assert.equal(await wizardStep(page), 3);

    harness.api.setPreflightFailure(true);
    await page.evaluate((progress) => sessionStorage.setItem("lizard.wizard-progress.v1", progress), savedProgress);
    await page.reload({ waitUntil: "networkidle0" });
    await page.waitForSelector(resume, { visible: true });
    await page.click(resume);
    await page.waitForSelector("#wizard .event-item.error", { visible: true });
    assert.equal(await wizardStep(page), 1);
    assert.equal(await page.$eval(next, (el) => el.disabled), false);
    assert.equal(await page.$eval('#wizard [data-step-index="3"]', (el) => el.disabled), true);

    const expected = { dry_run: true, update_packages: true, full_upgrade: true, apply_migrations: true };
    assert.deepEqual(harness.api.upgrades, [expected, expected, expected]);
  } finally {
    if (browser) {
      await browser.close();
    }
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("debug panel copies and exports redacted error payloads", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) {
    return;
  }
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1500, height: 980 });
    await page.evaluateOnNewDocument(() => {
      window.__copied = [];
      window.__downloads = [];
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: { writeText: async (text) => window.__copied.push(text) },
      });
      HTMLAnchorElement.prototype.click = function captureDownload() {
        if (this.download) {
          window.__downloads.push({ name: this.download, href: this.href });
        }
      };
    });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);

    await page.click('#fast-actions [data-action-id="monitoring-refresh"]');
    await page.waitForSelector('#debug-panel [data-debug-action="copy-latest"]', { visible: true });

    await page.click('#debug-panel [data-debug-action="copy-latest"]');
    await page.waitForFunction(() => window.__copied.length === 1);
    const copied = JSON.parse(await page.evaluate(() => window.__copied[0]));
    assert.equal(copied.format, "lizard.debug-export.v1");
    assert.equal(copied.errors.length, 1);
    assert.equal(copied.errors[0].status, 503);
    assert.ok(!JSON.stringify(copied).includes("should-not-leak"), "secret-looking keys are redacted");

    await page.click('#debug-panel [data-debug-action="export"]');
    await page.waitForFunction(() => window.__downloads.length === 1);
    const download = await page.evaluate(async () => {
      const item = window.__downloads[0];
      const text = await (await fetch(item.href)).text();
      return { name: item.name, text };
    });
    assert.match(download.name, /^lizard-debug-.*\.json$/);
    const exported = JSON.parse(download.text);
    assert.ok(exported.errors.length >= 1);
    assert.ok(!download.text.includes("should-not-leak"));

    await page.click('#debug-panel [data-debug-action="clear"]');
    await page.waitForFunction(() => (document.getElementById("debug-panel").textContent || "").includes("No API errors captured"));
  } finally {
    if (browser) {
      await browser.close();
    }
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("fast actions reorder via arrow buttons and drag/drop, persisted in localStorage", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) {
    return;
  }
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1500, height: 980 });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "networkidle0" });
    await login(page);

    const topBarOrder = () =>
      page.$$eval("#fast-actions .fast-actions-row [data-action-id]", (els) => els.map((el) => el.getAttribute("data-action-id")));
    const initial = await topBarOrder();
    assert.equal(initial[0], "refresh");
    assert.equal(initial[1], "create-container");

    await page.click('#fast-actions [data-action-id="open-settings"]');
    await page.waitForSelector("#fast-order-list .fast-order-item", { visible: true });

    await page.click('#fast-order-list [data-fast-id="create-container"][data-direction="up"]');
    await page.waitForFunction(() => document.querySelector("#fast-actions .fast-actions-row [data-action-id]")?.getAttribute("data-action-id") === "create-container");

    // Drag the last item onto the first slot.
    const before = await topBarOrder();
    const lastId = before[before.length - 1];
    await page.evaluate((dragId) => {
      const list = document.getElementById("fast-order-list");
      const source = list.querySelector(`[data-fast-order-id="${dragId}"]`);
      const target = list.querySelector(".fast-order-item");
      const dt = new DataTransfer();
      source.dispatchEvent(new DragEvent("dragstart", { bubbles: true, dataTransfer: dt }));
      target.dispatchEvent(new DragEvent("dragover", { bubbles: true, cancelable: true, dataTransfer: dt }));
      target.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
      source.dispatchEvent(new DragEvent("dragend", { bubbles: true, dataTransfer: dt }));
    }, lastId);
    await page.waitForFunction(
      (id) => document.querySelector("#fast-actions .fast-actions-row [data-action-id]")?.getAttribute("data-action-id") === id,
      {},
      lastId
    );

    const after = await topBarOrder();
    const stored = await page.evaluate(() => JSON.parse(window.localStorage.getItem("lizard.fast-action-profiles.v1")));
    assert.deepEqual(stored, { active: "Default", profiles: [{ name: "Default", actions: after }] });
    assert.equal(after.length, before.length);
  } finally {
    if (browser) {
      await browser.close();
    }
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});

test("named fast-action profiles preserve legacy order and VM Labs shows configuration issues", async (t) => {
  const puppeteer = await loadPuppeteer(t);
  if (!puppeteer) return;
  const harness = await launchHarness();
  let browser;
  try {
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1440, height: 930 });
    await page.evaluateOnNewDocument(() => {
      if (!localStorage.getItem("lizard.fast-actions.v1")) {
        localStorage.setItem("lizard.fast-actions.v1", JSON.stringify(["system-upgrade", "refresh"]));
      }
    });
    await page.goto(`http://127.0.0.1:${harness.uiPort}`, { waitUntil: "domcontentloaded" });
    await login(page);

    const topBarOrder = () =>
      page.$$eval("#fast-actions .fast-actions-row [data-action-id]", (buttons) => buttons.map((button) => button.dataset.actionId));
    const activeProfile = () => page.$eval("#fast-action-profile", (select) => select.value);
    const openSettings = () => page.locator('#fast-actions [data-action-id="open-settings"]').click();
    const saveProfile = () => page.locator('#fast-action-profile-form button[type="submit"]').click();
    assert.deepEqual(await topBarOrder(), ["system-upgrade", "refresh"]);
    await openSettings();
    assert.equal(await activeProfile(), "Default");
    await page.locator("#fast-action-profile-name").fill("Ops <review>");
    await saveProfile();
    assert.equal(await activeProfile(), "Ops <review>");
    await page.locator('[data-setting-fast-action="create-container"]').click();
    await page.locator('#fast-order-list [data-fast-id="create-container"][data-direction="up"]').click();
    const edited = ["system-upgrade", "create-container", "refresh"];
    assert.deepEqual(await topBarOrder(), edited);
    assert.ok((await page.$eval("#app-grid", (el) => el.textContent)).includes("New Container"));

    await page.locator("#fast-action-profile-name").fill("ops <review>");
    await saveProfile();
    await page.waitForSelector("#fast-action-profile-error", { visible: true });
    assert.match(await page.$eval("#fast-action-profile-error", (el) => el.textContent), /already exists/);
    await page.select("#fast-action-profile", "Default");
    assert.deepEqual(await topBarOrder(), ["system-upgrade", "refresh"]);
    await page.select("#fast-action-profile", "Ops <review>");
    assert.deepEqual(await topBarOrder(), edited);
    await page.reload({ waitUntil: "domcontentloaded" });
    await openSettings();
    assert.equal(await activeProfile(), "Ops <review>");
    assert.deepEqual(await topBarOrder(), edited);

    const remove = '[data-action-id="settings-fast-profile-delete"]';
    page.once("dialog", (dialog) => dialog.dismiss());
    await page.locator(remove).click();
    assert.equal(await activeProfile(), "Ops <review>");
    page.once("dialog", (dialog) => dialog.accept());
    await page.locator(remove).click();
    assert.equal(await activeProfile(), "Default");
    assert.deepEqual(await topBarOrder(), ["system-upgrade", "refresh"]);
    assert.deepEqual(await page.$$eval("#fast-action-profile option", (options) => options.map((option) => option.value)), ["Default"]);

    await page.locator('#breadcrumb [data-nav-node-id="home"]').click();
    await page.locator('.app-card[data-node-id="vms"] .card-icon-button').click();
    await page.waitForFunction(() => document.querySelector("#app-grid .app-home-shell")?.textContent.includes("Configuration issue"));
    assert.deepEqual(harness.api.vmQueries, ["true"]);
    const cards = await page.$$eval("#app-grid .app-home-item", (elements) => elements.map((el) => el.textContent));
    assert.match(cards[0], /lab-old/);
    assert.match(cards[0], /disk_path must be inside FORTRESS_VM_ROOT/);
    assert.doesNotMatch(cards.find((text) => text.includes("lab-ready")), /Configuration issue/);
    assert.match(await page.$eval("#preview", (el) => el.textContent), /disk_path must be inside FORTRESS_VM_ROOT/);
  } finally {
    if (browser) await browser.close();
    harness.proc.kill("SIGTERM");
    harness.api.server.close();
  }
});
