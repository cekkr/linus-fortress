import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs/promises";
import { createServer } from "node:http";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const uiDir = fileURLToPath(new URL("../", import.meta.url));
const token = "browser-backup-fixture";
const original = "web01_20261120_091001.tar.gz.enc";
const retired = "retired_20261118_070005.tar.gz.enc";
const queued = "web01_20261120_101500-1234567890abcdef1234567890abcdef.tar.gz.enc";
const binary = Buffer.from([0x00, 0x04, 0x80, 0xff, 0x0a, 0x62]);

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}

function json(res, status, payload) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(payload));
}

function fixtureApi() {
  const state = { seen: [], verifyingAllowed: false, expiry: false, queued: false, restores: [], restored: [], healthMode: "degraded", siteRestoreRequests: [], planStale: false, siteRecovery: null, recoveryRequests: [], recoveryError: false };
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const route = url.pathname;
    state.seen.push({ route, method: req.method, query: url.search, token: req.headers["x-user-token"] });
    if (req.headers["x-user-token"] !== token) {
      return json(res, 401, { detail: "Authentication required" });
    }
    if (state.expiry) return json(res, 401, { detail: "API token expired" });
    if (route === "/status") {
      return json(res, 200, { containers: ["web01", ...state.restored].map((name) => ({ name, status: "Stopped" })) });
    }
    if (route === "/containers/images/popular") return json(res, 200, { images: [] });
    if (route === "/containers/web01/snapshots") return json(res, 200, { snapshots: [] });
    if (route === "/containers/probe") return json(res, 200, { health_checks: [], detected_services: [] });
    if (route === "/sites") {
      return json(res, 200, { sites: [{ id: "demo", primary_domain: "demo.example.com", status: "active", pending_recovery: state.siteRecovery }] });
    }
    if (route === "/sites/demo/recovery" && req.method === "POST") {
      let body = "";
      req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => {
        state.recoveryRequests.push(JSON.parse(body));
        res.setHeader("X-Fortress-Request-ID", "fixture-recovery-receipt");
        if (state.recoveryError) return json(res, 409, { detail: "A command from the unfinished operation is still running in the container" });
        state.siteRecovery = null;
        return json(res, 200, { message: "Previous site restored", restored: ["document_root"], staging_removed: true, staging_path: null, restart: {} });
      });
      return;
    }
    if (route === "/sites/demo") {
      return json(res, 200, { site: { id: "demo", primary_domain: "demo.example.com", container_name: "web01" } });
    }
    if (route === "/sites/demo/backups") return json(res, 200, { backups: [] });
    if (route === "/sites/demo/tls/status") return json(res, 200, { tls_status: { status: "disabled" } });
    if (route === "/sites/demo/rollback/plan" && req.method === "GET") {
      res.setHeader("X-Fortress-Request-ID", "fixture-rollback-plan");
      const backup = url.searchParams.get("backup_id");
      if (backup !== "demo-backup") return json(res, 404, { detail: "Backup not found" });
      const restart = url.searchParams.get("restart_services") === "true";
      return json(res, 200, {
        site_id: "demo", backup_id: backup, container_name: "web01", docroot: "/srv/demo",
        archive_bytes: 4096, includes_database: true, restart_services: restart, revision: `review-${restart}`,
      });
    }
    if (route === "/sites/demo/rollback" && req.method === "POST") {
      let body = "";
      req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => {
        state.siteRestoreRequests.push(JSON.parse(body));
        res.setHeader("X-Fortress-Request-ID", "fixture-rollback-receipt");
        return state.planStale
          ? json(res, 409, { detail: "Rollback plan changed; check the backup again" })
          : json(res, 200, { message: "Rollback complete" });
      });
      return;
    }

    if (route === "/sites/demo/health") {
      res.setHeader("X-Fortress-Request-ID", `fixture-health-${state.healthMode}`);
      if (state.healthMode === "denied") return json(res, 403, { detail: "Permission denied" });
      if (state.healthMode === "empty") return json(res, 200, { status: "ok", checks: [] });
      const degraded = state.healthMode === "degraded";
      return json(res, 200, {
        status: degraded ? "error" : "ok",
        checks: [
          { check: "docroot", status: "ok" },
          { check: "php-fpm", status: degraded ? "error" : "ok", detail: "internal process output" },
        ],
      });
    }

    if (route === "/sites/demo/services/restart" && req.method === "POST") {
      req.resume();
      return json(res, 200, { message: "Some services failed to restart", restarted: ["httpd"], failed: ["php-fpm"] });
    }
    if (route === "/backup/list") {
      const items = [
        { filename: original, container: "web01", size_bytes: binary.length },
        { filename: retired, container: "retired" },
      ];
      if (state.queued) items.push({ filename: queued, container: "web01", size_bytes: 4500 });
      const container = url.searchParams.get("container");
      return json(res, 200, { items: container ? items.filter((item) => item.container === container) : items });
    }
    if (route === "/backup/web01" && req.method === "POST") {
      state.queued = true;
      res.setHeader("X-Fortress-Request-ID", "fixture-export-receipt");
      return json(res, 200, { message: "Backup started in background" });
    }
    if (route === `/backup/download/${original}`) {
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": binary.length });
      res.write(binary.subarray(0, 3));
      return res.end(binary.subarray(3));
    }
    if (route.startsWith("/backup/restore/") && req.method === "POST") {
      const destination = url.searchParams.get("container_name");
      const dryRun = url.searchParams.get("dry_run") === "true";
      state.restores.push({ route, dryRun, destination });
      res.setHeader("X-Fortress-Request-ID", dryRun ? "fixture-verify-receipt" : "fixture-restore-receipt");
      if (dryRun) {
        return state.verifyingAllowed
          ? json(res, 200, { message: "Backup integrity verified" })
          : json(res, 403, { detail: "Permission denied for this API user" });
      }
      if (destination === "web01") return json(res, 409, { detail: { message: "Destination already exists" } });
      state.restored.push(destination);
      return json(res, 200, { message: `Container ${destination} restored successfully` });
    }
    return json(res, 404, { detail: "Not found" });
  });
  return { server, state };
}

async function startUi(t, apiPort, directory) {
  const probe = createServer();
  const port = await listen(probe);
  await new Promise((resolve) => probe.close(resolve));
  const proc = spawn(process.execPath, ["server.js"], {
    cwd: uiDir,
    env: {
      ...process.env,
      FORTRESS_UI_HOST: "127.0.0.1",
      FORTRESS_UI_PORT: String(port),
      FORTRESS_UI_ENV_FILE: path.join(directory, "absent.env"),
      FORTRESS_UI_ADMIN_ENABLED: "1",
      FORTRESS_UI_ADMIN_DB: path.join(directory, "admins.json"),
      FORTRESS_UI_ADMIN_AUDIT_LOG: path.join(directory, "admin-audit.log"),
      FORTRESS_UI_API_KEY: "",
      FORTRESS_UI_USER_TOKEN: "",
      FORTRESS_API_URL: `http://127.0.0.1:${apiPort}`,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  t.after(() => proc.kill("SIGTERM"));
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Lizard UI did not start")), 10000);
    proc.once("error", (err) => { clearTimeout(timer); reject(err); });
    proc.once("exit", (code) => { clearTimeout(timer); reject(new Error(`Lizard UI exited with ${code}`)); });
    proc.stdout.on("data", (chunk) => {
      if (chunk.toString().includes("Lizard UI listening")) {
        clearTimeout(timer);
        resolve();
      }
    });
  });
  return `http://127.0.0.1:${port}`;
}

async function openCard(page, id) {
  const button = `.app-card[data-node-id="${id}"] .card-icon-button`;
  await click(page, button);
}

function click(page, selector) {
  return page.locator(selector).setTimeout(5000).click();
}

async function waitForText(page, selector, text) {
  await page.waitForFunction(
    (selector, text) => document.querySelector(selector)?.textContent.includes(text), { timeout: 5000 }, selector, text
  );
}

async function actionFor(page, actionId, filename) {
  const button = `[data-action-id="${actionId}"][data-filename="${filename}"]`;
  await click(page, button);
}

async function waitForDownload(directory, filename, expectedBytes) {
  const destination = path.join(directory, filename);
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      // Chromium can create the destination before it finishes writing the archive.
      const bytes = await fs.readFile(destination);
      if (bytes.length >= expectedBytes) return bytes;
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
    }
    await delay(50);
  }
  throw new Error(`Chromium did not download ${filename}`);
}

test("live container backups UI verifies, downloads, queues, and restores through the session proxy", { timeout: 45000 }, async (t) => {
  let puppeteer;
  try { puppeteer = await import("puppeteer"); } catch {
    t.skip("Puppeteer not installed");
    return;
  }
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "fortress-ui-backups-"));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const { server, state } = fixtureApi();
  const apiPort = await listen(server);
  t.after(() => server.close());
  const ui = await startUi(t, apiPort, directory);
  const browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const cdp = await page.createCDPSession();
  await cdp.send("Page.setDownloadBehavior", { behavior: "allow", downloadPath: directory });
  await page.setViewport({ width: 1440, height: 950 });
  await page.setRequestInterception(true);
  page.on("request", (req) => (req.url().startsWith(ui) ? req.continue() : req.abort()).catch(() => {}));
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(ui, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#auth-token", { visible: true });
  await page.type("#auth-token", `user-token:${token}`);
  await page.click('#auth-form button[type="submit"]');
  await page.waitForSelector("#auth-overlay", { hidden: true });

  await openCard(page, "containers");
  await openCard(page, "container:web01");
  await openCard(page, "container:web01:container-backups");
  await waitForText(page, ".app-home-backups", original);
  assert.equal(await page.$eval(".app-home-backups", (el, name) => el.textContent.includes(name), retired), false);
  assert.ok(state.seen.some((request) => request.route === "/backup/list" && request.query === "?container=web01" && request.token === token));

  await actionFor(page, "container-backup-verify", original);
  await waitForText(page, "[data-backup-notice]", "Permission denied");
  assert.equal(await page.$eval("#auth-overlay", (overlay) => overlay.hidden), true);
  state.verifyingAllowed = true;
  await actionFor(page, "container-backup-verify", original);
  await waitForText(page, "[data-backup-notice]", "fixture-verify-receipt");
  await waitForText(page, ".app-home-backups .pill.running", "Verified");
  assert.deepEqual(state.restores.slice(-2), [
    { route: `/backup/restore/${original}`, dryRun: true, destination: null },
    { route: `/backup/restore/${original}`, dryRun: true, destination: null },
  ]);

  await click(page, `a[href="/api/backup/download/${original}"]`);
  assert.deepEqual(await waitForDownload(directory, original, binary.length), binary);
  await click(page, '.app-home-backups [data-action-id="backup-container"]');
  await waitForText(page, "[data-backup-notice]", "fixture-export-receipt");
  assert.equal(await page.$eval(".app-home-backups", (el, name) => el.textContent.includes(name), queued), false);
  await click(page, '[data-action-id="container-backups-refresh"]');
  await waitForText(page, ".app-home-backups", queued);

  await click(page, '[data-nav-node-id="backups"]');
  await waitForText(page, ".app-home-backups", retired);
  await page.setViewport({ width: 390, height: 844 });
  await page.waitForFunction(() => document.documentElement.scrollWidth <= 392);
  await actionFor(page, "container-backup-restore", retired);
  const destination = "#wiz-restore-destination";
  await page.waitForSelector(destination, { visible: true });
  assert.equal(await page.$eval(destination, (input) => input.value), "retired");
  const next = '#wizard [data-wizard-action="next"]';
  const back = '#wizard [data-wizard-action="back"]';
  await page.locator(destination).fill("bad_name");
  await click(page, next);
  await waitForText(page, "#wizard .event-item.error", "starting with a letter");
  await page.locator(destination).fill("web01");
  await click(page, next);
  await waitForText(page, "#wizard", "Import the archive as web01?");
  assert.equal(state.restores.filter((request) => !request.dryRun).length, 0);
  await click(page, next);
  await waitForText(page, "#wizard .event-item.error", "Destination already exists");
  await click(page, back);
  await page.locator(destination).fill("retired-drill");
  await click(page, next);
  await waitForText(page, "#wizard", "Import the archive as retired-drill?");
  await click(page, next);
  await page.waitForSelector("#wizard-stage", { hidden: true });
  await waitForText(page, "[data-backup-notice]", "fixture-restore-receipt");
  assert.deepEqual(state.restored, ["retired-drill"]);
  assert.deepEqual(state.restores.filter((request) => !request.dryRun).map((request) => request.destination), ["web01", "retired-drill"]);

  await page.setViewport({ width: 1440, height: 950 });
  await click(page, '#breadcrumb [data-nav-node-id="home"]');
  await openCard(page, "sites");
  const siteServices = '[data-action-id="site-services"][data-site="demo"]';
  await click(page, siteServices);
  await page.waitForSelector("#wiz-site-services-restart", { visible: true });
  await click(page, next);
  await waitForText(page, "#wizard", "Apply service/runtime changes for demo.");
  await click(page, next);
  await waitForText(page, "#wizard .event-item.error", "Could not restart: php-fpm");
  await click(page, '#wizard [data-wizard-action="close"]');
  await click(page, '#breadcrumb [data-nav-node-id="home"]');
  await openCard(page, "backups");
  await waitForText(page, ".app-home-backups", retired);

  state.expiry = true;
  await click(page, '[data-action-id="container-backups-refresh"]');
  await page.waitForSelector("#auth-overlay", { visible: true });
  await waitForText(page, "#auth-overlay", "API token expired");
  assert.deepEqual(errors, []);
});

test("Sites Home shows current health and request receipts at phone width", { timeout: 30000 }, async (t) => {
  let puppeteer;
  try { puppeteer = await import("puppeteer"); } catch {
    t.skip("Puppeteer not installed");
    return;
  }
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "fortress-ui-site-health-"));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const { server, state } = fixtureApi();
  const apiPort = await listen(server);
  t.after(() => server.close());
  const ui = await startUi(t, apiPort, directory);
  const browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.setViewport({ width: 390, height: 844 });
  await page.setRequestInterception(true);
  page.on("request", (req) => (req.url().startsWith(ui) ? req.continue() : req.abort()).catch(() => {}));
  await page.goto(ui, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#auth-token", { visible: true });
  await page.type("#auth-token", `user-token:${token}`);
  await page.click('#auth-form button[type="submit"]');
  await page.waitForSelector("#auth-overlay", { hidden: true });

  await openCard(page, "sites");
  const button = '.app-home-shell [data-action-id="site-health"][data-site="demo"]';
  const receipt = ".app-home-shell [data-site-health]";
  await click(page, button);
  await waitForText(page, receipt, "Site needs attention");
  const degraded = await page.$eval(receipt, (element) => element.textContent);
  assert.match(degraded, /PHP-FPM: Failed/);
  assert.match(degraded, /Document root: OK/);
  assert.match(degraded, /fixture-health-degraded/);
  assert.doesNotMatch(degraded, /internal process output/);

  state.healthMode = "ok";
  await click(page, button);
  await waitForText(page, receipt, "All site checks passed");
  assert.doesNotMatch(await page.$eval(receipt, (element) => element.textContent), /Failed/);
  assert.ok(state.seen.some((request) => request.route === "/sites/demo/health" && request.method === "GET" && request.token === token));

  state.healthMode = "empty";
  await click(page, button);
  await waitForText(page, receipt, "No health results returned");
  state.healthMode = "denied";
  await click(page, button);
  await waitForText(page, receipt, "fixture-health-denied");
  assert.doesNotMatch(await page.$eval(receipt, (element) => element.textContent), /All site checks passed/);

  state.expiry = true;
  await click(page, button);
  await page.waitForSelector("#auth-overlay", { visible: true });
  await page.waitForSelector(receipt, { hidden: true });
});

test("Sites shows an unfinished deploy and resolves it only after confirmation", { timeout: 30000 }, async (t) => {
  let puppeteer;
  try { puppeteer = await import("puppeteer"); } catch {
    t.skip("Puppeteer not installed");
    return;
  }
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "fortress-ui-site-recovery-"));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const { server, state } = fixtureApi();
  state.siteRecovery = { state: "interrupted", action: "<b>deploy</b>", operation_id: "op-1", started_at: "2026-12-20T10:00:00+00:00" };
  const apiPort = await listen(server);
  t.after(() => server.close());
  const ui = await startUi(t, apiPort, directory);
  const browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.setViewport({ width: 390, height: 844 });
  await page.setRequestInterception(true);
  page.on("request", (req) => (req.url().startsWith(ui) ? req.continue() : req.abort()).catch(() => {}));
  const prompts = [];
  let accept = false;
  page.on("dialog", (dialog) => {
    prompts.push(dialog.message());
    return accept ? dialog.accept() : dialog.dismiss();
  });
  await page.goto(ui, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#auth-token", { visible: true });
  await page.type("#auth-token", `user-token:${token}`);
  await page.click('#auth-form button[type="submit"]');
  await page.waitForSelector("#auth-overlay", { hidden: true });
  await openCard(page, "sites");

  const notice = '[data-site-recovery="demo"]';
  const home = ".app-home-shell";
  await waitForText(page, notice, "Recovery needed");
  assert.match(await page.$eval(notice, (element) => element.textContent), /The <b>deploy<\/b> started/);
  assert.equal(await page.$(`${notice} b`), null);
  assert.equal(await page.$(`${home} [data-action-id="site-deploy"]`), null);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));

  await click(page, `${home} [data-action-id="site-recovery-restore"]`);
  await page.waitForFunction(() => !document.querySelector('[data-action-id="site-recovery-restore"]').disabled);
  assert.match(prompts[0], /will be lost/);
  assert.deepEqual(state.recoveryRequests, []);

  accept = true;
  state.recoveryError = true;
  await click(page, `${home} [data-action-id="site-recovery-discard"]`);
  await waitForText(page, "body", "still running in the container (Request ID fixture-recovery-receipt)");
  assert.match(prompts[1], /previous version will be deleted/);
  await waitForText(page, notice, "Recovery needed");

  state.recoveryError = false;
  await click(page, `${home} [data-action-id="site-recovery-restore"]`);
  await waitForText(page, "body", "Previous site restored. Request ID fixture-recovery-receipt");
  await page.waitForSelector(notice, { hidden: true });
  await page.waitForSelector(`${home} [data-action-id="site-deploy"]`);
  assert.deepEqual(state.recoveryRequests, [
    { operation_id: "op-1", action: "discard" },
    { operation_id: "op-1", action: "restore" },
  ]);
});

test("site rollback checks compatibility and requires a fresh review after a stale plan", { timeout: 30000 }, async (t) => {
  let puppeteer;
  try { puppeteer = await import("puppeteer"); } catch {
    t.skip("Puppeteer not installed");
    return;
  }
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "fortress-ui-site-rollback-"));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const { server, state } = fixtureApi();
  const apiPort = await listen(server);
  t.after(() => server.close());
  const ui = await startUi(t, apiPort, directory);
  const browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.setViewport({ width: 390, height: 844 });
  await page.setRequestInterception(true);
  page.on("request", (req) => (req.url().startsWith(ui) ? req.continue() : req.abort()).catch(() => {}));
  await page.goto(ui, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#auth-token", { visible: true });
  await page.type("#auth-token", `user-token:${token}`);
  await page.click('#auth-form button[type="submit"]');
  await page.waitForSelector("#auth-overlay", { hidden: true });
  await openCard(page, "sites");

  await click(page, '[data-action-id="site-rollback"][data-site="demo"]');
  const next = '#wizard [data-wizard-action="next"]';
  const backup = "#wiz-site-backup-id";
  await page.locator(backup).fill("not-our-backup");
  await click(page, next);
  await waitForText(page, "#wizard .event-item.error", "Backup not found");
  assert.deepEqual(state.siteRestoreRequests, []);

  await page.locator(backup).fill("demo-backup");
  await click(page, next);
  await waitForText(page, "#wizard", "fixture-rollback-plan");
  await waitForText(page, "#wizard", "Replace from this backup");
  assert.deepEqual(state.siteRestoreRequests, []);
  state.planStale = true;
  await click(page, next);
  await waitForText(page, "#wizard .event-item.error", "Rollback plan changed");
  await page.waitForSelector(backup, { visible: true });
  assert.equal(state.siteRestoreRequests[0].plan_revision, "review-true");

  state.planStale = false;
  await click(page, "#wiz-site-rollback-restart");
  await click(page, next);
  await waitForText(page, "#wizard", "fixture-rollback-plan");
  assert.equal(state.siteRestoreRequests.length, 1);
  await click(page, next);
  await page.waitForSelector("#wizard-stage", { hidden: true });
  assert.deepEqual(state.siteRestoreRequests[1], {
    backup_id: "demo-backup", restart_services: false, plan_revision: "review-false",
  });
});
