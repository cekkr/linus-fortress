import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { fileURLToPath } from "node:url";
import { readVisualBaselines, writeVisualBaselines } from "./fixtures/visual-baselines.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VISUAL_BASELINE_FILE = path.join(__dirname, "fixtures", "app_home_visual_hashes.json");
const UPDATE_VISUAL_BASELINES = process.env.UPDATE_VISUAL_BASELINES === "1";
const FIXED_VISUAL_CLOCK_ISO = "2026-02-10T05:12:00.000Z";

const TOP_LEVEL_APPS = [
  { id: "containers", title: "Containers Home" },
  { id: "settings", title: "Settings Home" },
  { id: "monitoring", title: "Monitoring Home" },
  { id: "routing", title: "Routing Home" },
  { id: "recipes", title: "Recipes Home" },
  { id: "firewall", title: "Firewall Home" },
  { id: "packages", title: "Host Packages Home" },
  { id: "hosts", title: "Hosts Home" },
  { id: "vms", title: "VM Labs Home" },
  { id: "sites", title: "Sites Home" },
];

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
      const text = chunk.toString();
      if (text.includes("Lizard UI listening")) {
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

function makeStatusPayload() {
  return {
    status: "ok",
    containers: [],
  };
}

function makeStubApi(port, monitoringState) {
  const routes = [
    {
      domain: "app.example.com",
      enabled: true,
      container_name: "lamp-alpha",
      container_port: 80,
      listen_address: "0.0.0.0",
      listen_port: 80,
      tls: { mode: "letsencrypt", listen_port: 443 },
    },
    {
      domain: "*.preview.example.com",
      enabled: false,
      container_name: "worker-beta",
      container_port: 8080,
      listen_address: "0.0.0.0",
      listen_port: 8081,
      tls: { mode: "manual", listen_port: 4443 },
    },
  ];

  const recipes = [
    {
      name: "lamp-stack",
      description: "Install LAMP stack",
      dependencies_count: 4,
      packages_count: 8,
      commands_count: 5,
      parameter_keys: ["php_version", "db_name"],
    },
    {
      name: "baseline-nginx",
      description: "Install nginx baseline",
      dependencies_count: 0,
      packages_count: 2,
      commands_count: 2,
      parameter_keys: [],
    },
  ];

  const monitoring = {
    host: {
      cpu_percent: 37,
      memory_percent: 58,
      disk_percent: 46,
    },
    containers: {
      "lamp-alpha": {
        cpu_percent: 23,
        memory_percent: 45,
        disk_percent: 41,
        process_count: 61,
      },
      "worker-beta": {
        cpu_percent: 5,
        memory_percent: 20,
        disk_percent: 33,
        process_count: 12,
      },
    },
    alerts: {
      host: [],
      containers: {
        "lamp-alpha": [],
        "worker-beta": ["cpu spike"],
      },
    },
    history_samples: [
      { host: { cpu_percent: 32 } },
      { host: { cpu_percent: 35 } },
      { host: { cpu_percent: 37 } },
    ],
  };

  const firewallRules = [
    { action: "allow", port: "22", protocol: "tcp", source: "10.0.0.0/8", interface: "eth0" },
    { action: "deny", port: "23", protocol: "tcp", source: "any", interface: "eth0" },
  ];

  const hosts = [
    { name: "edge-01", ssh_host: "192.0.2.11", ssh_port: 22, installed: true, os_type: "ubuntu" },
    { name: "edge-02", ssh_host: "192.0.2.12", ssh_port: 22, installed: false, os_type: "almalinux" },
  ];

  const vms = [
    { name: "lab-01", status: "running", profile: "ubuntu", memory_mb: 1024, disk_gb: 15, snapshots: ["boot"] },
    { name: "lab-02", iso_configured: true, status: "stopped", profile: "fedora", memory_mb: 2048, disk_gb: 20, snapshots: [] },
  ];

  const sites = [
    { id: "main-site", primary_domain: "app.example.com", container_name: "lamp-alpha", status: "active" },
    { id: "preview-site", primary_domain: "preview.example.com", container_name: "worker-beta", status: "inactive" },
  ];

  const siteDetails = {
    "main-site": {
      id: "main-site",
      primary_domain: "app.example.com",
      domains: ["www.app.example.com"],
      container_name: "lamp-alpha",
      status: "active",
      runtime: { php_version: "8.2" },
      routing: { listen_address: "0.0.0.0", listen_port: 80, container_interface: "eth0", container_port: 80 },
      tls: { mode: "letsencrypt", cert_name: "app.example.com" },
      database: { engine: "mariadb", name: "app", username: "app_user" },
    },
    "preview-site": {
      id: "preview-site",
      primary_domain: "preview.example.com",
      domains: [],
      container_name: "worker-beta",
      status: "inactive",
      runtime: { php_version: "8.1" },
      routing: { listen_address: "0.0.0.0", listen_port: 8081, container_interface: "eth0", container_port: 8080 },
      tls: { mode: "manual", cert_name: "preview.example.com" },
      database: {},
    },
  };

  const siteBackups = {
    "main-site": [
      { backup_id: "bkp-main-1", created_at: "2026-02-10T01:00:00Z", include_database: true },
      { backup_id: "bkp-main-2", created_at: "2026-02-10T02:00:00Z", include_database: false },
    ],
    "preview-site": [{ backup_id: "bkp-prev-1", created_at: "2026-02-10T03:00:00Z", include_database: true }],
  };

  const server = createServer((req, res) => {
    const url = new URL(req.url || "/", `http://127.0.0.1:${port}`);
    const pathname = url.pathname;
    const cleanPath = pathname.length > 1 && pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;

    if (cleanPath === "/status") {
      jsonResponse(res, makeStatusPayload());
      return;
    }
    if (cleanPath === "/containers/images/popular") {
      jsonResponse(res, {
        images: [
          {
            name: "ubuntu:lts",
            label: "Ubuntu LTS",
            resolved_name: "ubuntu:lts",
            available: true,
            remote: "images",
            source: "lxc",
          },
          {
            name: "debian:12",
            label: "Debian 12",
            resolved_name: "debian:12",
            available: true,
            remote: "images",
            source: "lxc",
          },
        ],
        remotes: ["images"],
        latest: { ubuntu_lts: "ubuntu:lts" },
        refreshed_at: "2026-02-10T04:00:00Z",
      });
      return;
    }
    if (cleanPath === "/routing") {
      jsonResponse(res, { routes });
      return;
    }
    if (cleanPath === "/recipes") {
      jsonResponse(res, { recipes });
      return;
    }
    if (cleanPath === "/monitoring/resources") {
      jsonResponse(res, { ...monitoring, ...monitoringState });
      return;
    }
    if (cleanPath === "/firewall/status") {
      jsonResponse(res, { backend: "ufw", active: true });
      return;
    }
    if (cleanPath === "/firewall/rules") {
      jsonResponse(res, { rules: firewallRules });
      return;
    }
    if (cleanPath === "/firewall/rules/diff") {
      jsonResponse(res, { added: firewallRules.slice(0, 1), removed: [] });
      return;
    }
    if (cleanPath === "/hosts") {
      jsonResponse(res, { hosts });
      return;
    }
    if (cleanPath === "/vms") {
      jsonResponse(res, { vms, can_manage: true });
      return;
    }
    if (cleanPath === "/sites") {
      jsonResponse(res, { sites });
      return;
    }
    if (cleanPath.startsWith("/sites/") && cleanPath.endsWith("/backups")) {
      const siteId = decodeURIComponent(cleanPath.split("/")[2] || "");
      jsonResponse(res, { backups: siteBackups[siteId] || [] });
      return;
    }
    if (cleanPath.startsWith("/sites/")) {
      const siteId = decodeURIComponent(cleanPath.split("/")[2] || "");
      jsonResponse(res, { site: siteDetails[siteId] || null }, siteDetails[siteId] ? 200 : 404);
      return;
    }

    jsonResponse(res, { error: "not found" }, 404);
  });

  return new Promise((resolve, reject) => {
    server.listen(port, "127.0.0.1", () => resolve(server));
    server.on("error", reject);
  });
}

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function normalizeExpectedHashes(value) {
  if (Array.isArray(value)) {
    return value.filter((item) => typeof item === "string" && item.trim());
  }
  if (typeof value === "string" && value.trim()) {
    return [value];
  }
  return [];
}

async function installDeterministicVisualEnvironment(page) {
  await page.setExtraHTTPHeaders({ "Accept-Language": "en-US,en;q=0.9" });
  await page.emulateTimezone("UTC");
  await page.evaluateOnNewDocument((fixedIso) => {
    const RealDate = Date;
    const fixedTime = new RealDate(fixedIso).valueOf();
    class FixedDate extends RealDate {
      constructor(...args) {
        if (args.length === 0) {
          super(fixedTime);
          return;
        }
        super(...args);
      }
      static now() {
        return fixedTime;
      }
    }
    FixedDate.parse = RealDate.parse;
    FixedDate.UTC = RealDate.UTC;
    globalThis.Date = FixedDate;
  }, FIXED_VISUAL_CLOCK_ISO);
}

async function openAppHome(page, appId, expectedTitle) {
  const selector = `.app-card[data-node-id="${appId}"] .card-icon-button`;
  await page.waitForFunction(
    (target) => {
      const el = document.querySelector(target);
      return Boolean(el && el.getBoundingClientRect().width > 4 && el.getBoundingClientRect().height > 4);
    },
    {},
    selector
  );
  await page.evaluate((target) => {
    document.querySelector(target)?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
  }, selector);
  await page.waitForSelector("#app-grid .app-home-shell", { visible: true });
  await page.waitForFunction(
    (title) => {
      const el = document.querySelector("#app-grid .app-home-title");
      return el && (el.textContent || "").trim() === title;
    },
    {},
    expectedTitle
  );
}

async function waitForAppHomeSettled(page, timeoutMs = 7000) {
  const deadline = Date.now() + timeoutMs;
  let lastSignature = "";
  let stableIterations = 0;

  while (Date.now() < deadline) {
    const snapshot = await page.$eval("#app-grid .app-home-shell", (el) => {
      const rect = el.getBoundingClientRect();
      const text = (el.textContent || "").replace(/\s+/g, " ").trim();
      return {
        text,
        actionCount: el.querySelectorAll("[data-action-id]").length,
        itemCount: el.querySelectorAll(".app-home-item").length,
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      };
    });
    const signature = JSON.stringify(snapshot);
    if (signature === lastSignature) {
      stableIterations += 1;
    } else {
      stableIterations = 0;
    }
    lastSignature = signature;

    const loading = snapshot.text.toLowerCase().includes("loading...");
    if (!loading && stableIterations >= 3) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 120));
  }

  const finalText = await page.$eval("#app-grid .app-home-shell", (el) => (el.textContent || "").toLowerCase());
  assert.ok(!finalText.includes("loading..."), "app home shell did not settle before screenshot");
}

function hydrationApiRequestsForApp(appId) {
  if (appId === "containers") {
    return [{ path: "/api/containers/images/popular", method: "GET" }];
  }
  if (appId === "monitoring") {
    return [{ path: "/api/monitoring/resources", method: "GET" }];
  }
  if (appId === "routing") {
    return [{ path: "/api/routing", method: "GET" }];
  }
  if (appId === "recipes") {
    return [{ path: "/api/recipes", method: "GET" }];
  }
  if (appId === "firewall") {
    return [
      { path: "/api/firewall/status", method: "GET" },
      { path: "/api/firewall/rules", method: "GET" },
      { path: "/api/firewall/rules/diff", method: "POST" },
    ];
  }
  if (appId === "hosts") {
    return [{ path: "/api/hosts", method: "GET" }];
  }
  if (appId === "vms") {
    return [{ path: "/api/vms", method: "GET", query: "?include_validation=true" }];
  }
  if (appId === "sites") {
    return [
      { path: "/api/sites", method: "GET" },
      { path: "/api/sites/main-site", method: "GET" },
      { path: "/api/sites/main-site/backups", method: "GET" },
      { path: "/api/sites/preview-site", method: "GET" },
      { path: "/api/sites/preview-site/backups", method: "GET" },
    ];
  }
  return [];
}

async function screenshotAppHomeShellOnce(page) {
  for (let attempt = 0; attempt < 4; attempt += 1) {
    await page.waitForFunction(() => {
      const el = document.querySelector("#app-grid .app-home-shell");
      if (!el) {
        return false;
      }
      const rect = el.getBoundingClientRect();
      return rect.width > 4 && rect.height > 4;
    });
    const shell = await page.$("#app-grid .app-home-shell");
    assert.ok(shell, "app home shell missing");
    try {
      return await shell.screenshot({ type: "png" });
    } catch (err) {
      const message = err && err.message ? String(err.message) : "";
      const retryable =
        message.includes("detached") || message.includes("not visible") || message.includes("not an HTMLElement");
      if (!retryable) {
        throw err;
      }
      await new Promise((resolve) => setTimeout(resolve, 90));
    }
  }
  throw new Error("Unable to capture app home shell screenshot after retries");
}

async function screenshotAppHomeShell(page) {
  let previousHash = "";
  for (let attempt = 0; attempt < 6; attempt += 1) {
    await waitForAppHomeSettled(page);
    const png = await screenshotAppHomeShellOnce(page);
    const currentHash = sha256(png);
    if (currentHash === previousHash) {
      return png;
    }
    previousHash = currentHash;
    await new Promise((resolve) => setTimeout(resolve, 120));
  }
  throw new Error("Unable to capture a stable app home screenshot after retries");
}

test("visual regression for all top-level app homes and per-item actions", async (t) => {
  let puppeteer;
  try {
    puppeteer = await import("puppeteer");
  } catch (err) {
    t.skip(`puppeteer not available: ${err.message}`);
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fortress-ui-"));
  const adminDb = path.join(tmpDir, "ui_admins.json");
  const adminLog = path.join(tmpDir, "ui_admin_audit.log");
  const apiPort = await getFreePort();
  const uiPort = await getFreePort();
  const monitoringState = {};
  const apiServer = await makeStubApi(apiPort, monitoringState);

  const env = {
    ...process.env,
    FORTRESS_UI_HOST: "127.0.0.1",
    FORTRESS_UI_PORT: String(uiPort),
    FORTRESS_UI_ADMIN_DB: adminDb,
    FORTRESS_UI_ADMIN_AUDIT_LOG: adminLog,
    FORTRESS_API_URL: `http://127.0.0.1:${apiPort}`,
  };

  const proc = spawn("node", ["server.js"], {
    cwd: path.resolve(path.join(__dirname, "..")),
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let browser;
  try {
    await waitForReady(proc);
    browser = await puppeteer.launch({
      args: [
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-gpu",
        "--force-color-profile=srgb",
        "--lang=en-US",
      ],
    });
    const page = await browser.newPage();
    await installDeterministicVisualEnvironment(page);
    await page.setViewport({ width: 1600, height: 1000 });
    await page.setRequestInterception(true);
    page.on("request", (request) => {
      const url = request.url();
      if (url.includes("fonts.googleapis.com") || url.includes("fonts.gstatic.com")) {
        request.abort();
        return;
      }
      request.continue();
    });
    await page.goto(`http://127.0.0.1:${uiPort}`, { waitUntil: "networkidle0" });
    await page.addStyleTag({
      content: "*,*::before,*::after{animation:none !important;transition:none !important;}",
    });
    await page.addStyleTag({
      content: `
        .backdrop,
        .glow {
          display: none !important;
        }
        .app-home-shell {
          background: linear-gradient(155deg, #f7faee 0%, #edf4dd 100%) !important;
        }
        .app-home-metric,
        .app-home-item,
        .app-home-empty {
          background: rgba(255, 255, 255, 0.95) !important;
        }
      `,
    });

    await page.waitForSelector("#auth-overlay", { visible: true });
    await page.type("#auth-token", "user-token:visual-regression");
    await page.click("#auth-form button[type=\"submit\"]");
    await page.waitForSelector("#auth-overlay", { hidden: true });
    await page.waitForSelector(".app-card[data-node-id=\"containers\"] .card-icon-button", { visible: true });

    const observedHashes = {};
    for (const app of TOP_LEVEL_APPS) {
      const hydrationWaiters = hydrationApiRequestsForApp(app.id).map((requestSpec) =>
        page.waitForResponse(
          (response) => {
            if (response.status() < 200 || response.status() >= 300) {
              return false;
            }
            if (response.request().method() !== (requestSpec.method || "GET")) {
              return false;
            }
            try {
              const url = new URL(response.url());
              return url.pathname === requestSpec.path && (!requestSpec.query || url.search === requestSpec.query);
            } catch {
              return false;
            }
          },
          { timeout: 12000 }
        ).catch((err) => {
          throw new Error(`${app.id} did not receive ${requestSpec.method} ${requestSpec.path}${requestSpec.query || ""}`, { cause: err });
        })
      );

      await Promise.all([openAppHome(page, app.id, app.title), ...hydrationWaiters]);

      if (app.id === "routing") {
        await page.waitForFunction(
          () => document.querySelectorAll("#app-grid .app-home-item [data-action-id=\"route-refresh\"][data-domain]").length > 0
        );
        await page.waitForFunction(
          () => document.querySelectorAll("#app-grid .app-home-item [data-action-id=\"route-delete\"][data-domain]").length > 0
        );
      }
      if (app.id === "sites") {
        await page.waitForFunction(
          () => document.querySelectorAll("#app-grid .app-home-item [data-action-id=\"site-deploy\"][data-site]").length > 0
        );
        await page.waitForFunction(
          () => document.querySelectorAll("#app-grid .app-home-item [data-action-id=\"site-backup\"][data-site]").length > 0
        );
      }
      if (app.id === "vms") {
        await page.waitForFunction(
          () => document.querySelectorAll("#app-grid .app-home-item [data-action-id=\"vm-start\"][data-vm]").length > 0
        );
        await page.waitForFunction(
          () => document.querySelectorAll("#app-grid .app-home-item [data-action-id=\"vm-stop\"][data-vm]").length > 0
        );
        await page.waitForFunction(
          () => document.querySelectorAll("#app-grid .app-home-item [data-action-id=\"vm-snapshot\"][data-vm]").length > 0
        );
      }

      await page.evaluate(async () => {
        if (document.fonts && document.fonts.ready) {
          await document.fonts.ready;
        }
      });
      const png = await screenshotAppHomeShell(page);
      observedHashes[app.id] = sha256(png);

      await page.$eval("#breadcrumb [data-nav-node-id=\"home\"]", (el) => {
        el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
      });
      await page.waitForSelector(".app-card[data-node-id=\"containers\"] .card-icon-button", { visible: true });
    }

    await t.test("platform screenshot hashes", () => {
      if (UPDATE_VISUAL_BASELINES) {
        writeVisualBaselines(VISUAL_BASELINE_FILE, observedHashes);
        return;
      }

      const baselines = readVisualBaselines(VISUAL_BASELINE_FILE);
      for (const app of TOP_LEVEL_APPS) {
        const expectedHashes = normalizeExpectedHashes(baselines[app.id]);
        assert.ok(expectedHashes.length > 0, `Missing visual baseline for ${app.id}. Run with UPDATE_VISUAL_BASELINES=1.`);
        assert.ok(
          expectedHashes.includes(observedHashes[app.id]),
          `Visual regression detected for ${app.id} home. Run with UPDATE_VISUAL_BASELINES=1 if change is expected.`
        );
      }
    });

    await t.test("Monitoring renders live metrics, signals, and scheduled TLS recovery", async () => {
      await page.setViewport({ width: 390, height: 844 });
      const report = '#app-grid [aria-label="Scheduled TLS renewal"]';
      const refresh = '#app-grid [data-action-id="monitoring-refresh"]';
      const runId = "0123456789abcdef0123456789abcdef";
      Object.assign(monitoringState, {
        host: { cpu: { used_percent: 37 }, memory: { used_percent: 58 }, disk: { used_percent: 46 } },
        containers: [
          { name: "worker-beta", cpu: { usage_cores: 1.25 }, memory: { used_percent: null }, disk: { used_percent: 33 }, processes: 12 },
        ],
        alerts: { host: [], containers: { "worker-beta": [{ message: "Disk usage exceeded the threshold." }] } },
        anomalies: { host: [{ message: "Host CPU usage spiked above baseline." }], containers: {} },
        recipe_health_alerts: [{ container_name: "worker-beta", recipe_name: "lamp", failed_runs: 3 }],
        history_samples: [{ host: { cpu: { used_percent: 32 } } }, { host: { cpu: { used_percent: 37 } } }],
      });
      monitoringState.scheduled_tls_renewal = {
        status: "error", timestamp: "2026-02-10T04:00:00Z",
        run_id: runId, failed_steps: ["certbot", "nginx_reload"],
      };
      await openAppHome(page, "monitoring", "Monitoring Home");
      await page.waitForSelector(`${report}[role="alert"]`);
      const text = await page.$eval(report, (el) => el.textContent);
      assert.match(text, /Latest run failed/);
      assert.match(text, /Certbot renewal · nginx reload/);
      assert.match(text, /2026-02-10T04:00:00Z/);
      assert.ok(text.includes(`Run ID ${runId}`));
      assert.ok(await page.$eval(report, (el) => el.scrollWidth <= el.clientWidth + 1), "Run ID fits the card at phone width");
      const metrics = await page.$eval("#app-grid .app-home-shell", (el) => el.textContent);
      assert.match(metrics, /CPU\s*37%/);
      assert.match(metrics, /CPU 1\.25 cores • RAM n\/a • Disk 33%/);
      const signals = await page.$eval('[aria-label="Alerts and anomalies"]', (el) => el.textContent);
      assert.match(signals, /worker-beta[\s\S]*Disk usage exceeded the threshold/);
      assert.match(signals, /Host CPU usage spiked above baseline/);
      assert.match(signals, /lamp had 3 consecutive runs with failed health checks/);
      assert.match(await page.$eval(".sparkline-label", (el) => el.textContent), /Host CPU history \(37\.0%\)/);

      monitoringState.scheduled_tls_renewal = {
        status: "success", timestamp: "2026-02-10T12:00:00Z",
        run_id: "scheduled-run-2", failed_steps: [],
      };
      const backup = '#app-grid [aria-label="Host backup"]';
      assert.equal(await page.$(backup), null);
      monitoringState.scheduled_host_backup = {
        status: "error", overdue: true, max_age_hours: 26, failed_steps: ["restic"], reason: "repository_locked",
        timestamp: "2026-02-10T03:00:00Z", last_success_at: "2026-02-08T03:00:00Z", run_id: runId,
      };
      await page.locator(refresh).click();
      await page.waitForFunction((selector) => document.querySelector(selector)?.textContent.includes("Latest run succeeded"), {}, report);
      assert.equal(await page.$(`${report}[role="alert"]`), null);
      const overdue = await page.$eval(`${backup}[role="alert"]`, (el) => el.textContent);
      assert.match(overdue, /Latest backup failed[\s\S]*No successful backup within 26 hours · Repository is locked/);
      assert.match(overdue, /Last success 2026-02-08T03:00:00Z/);
      assert.ok(await page.$eval(backup, (el) => el.scrollWidth <= el.clientWidth + 1), "Backup report fits at phone width");
      monitoringState.scheduled_host_backup = {
        status: "success", overdue: false, max_age_hours: 26, failed_steps: [], snapshot_id: "4f3c2b1a",
        timestamp: "2026-02-10T13:00:00Z", last_success_at: "2026-02-10T13:00:00Z", run_id: runId,
      };
      await page.locator(refresh).click();
      await page.waitForFunction((selector) => document.querySelector(selector)?.textContent.includes("Snapshot 4f3c2b1a"), {}, backup);
      assert.equal(await page.$(`${backup}[role="alert"]`), null);
      const auditLog = '#app-grid [aria-label="Audit log delivery"]';
      assert.equal(await page.$(auditLog), null);
      monitoringState.audit_export = {
        status: "error", overdue: true, max_age_minutes: 15, unconfirmed: 42, failed_steps: ["journal_storage"],
        checked_at: "2026-02-10T13:01:10Z", delivered_through: "2026-02-10T12:30:10Z",
        register_changed_at: "2026-02-10T12:31:10Z", run_id: runId,
      };
      await page.locator(refresh).click();
      const late = await (await page.waitForSelector(`${auditLog}[role="alert"]`)).evaluate((el) => el.textContent);
      assert.match(late, /not confirmed events for over 15 minutes[\s\S]*The journal is not stored on disk · 42 events not confirmed yet/);
      assert.match(late, /Delivered through 2026-02-10T12:30:10Z[\s\S]*changed or removed on this host, noticed 2026-02-10T12:31:10Z/);
      assert.ok(await page.$eval(auditLog, (el) => el.scrollWidth <= el.clientWidth + 1), "Audit delivery fits at phone width");
      monitoringState.audit_export = {
        status: "success", overdue: false, max_age_minutes: 15, unconfirmed: 0, failed_steps: [],
        checked_at: "2026-02-10T13:02:10Z", delivered_through: "2026-02-10T13:02:10Z", register_changed_at: null, run_id: runId,
      };
      await page.locator(refresh).click();
      await page.waitForFunction((selector) => document.querySelector(selector)?.textContent.includes("Collector is up to date"), {}, auditLog);
      assert.equal(await page.$(`${auditLog}[role="alert"]`), null);
      const delivery = '#app-grid [aria-label="Alert delivery"]';
      assert.equal(await page.$(delivery), null);
      monitoringState.alert_webhook = {
        configured: true, pending: 2, retrying: 1, oldest_pending_at: "2026-02-10T12:58:00Z",
        last_check: { at: "2026-02-10T13:01:30Z", run_id: runId, failed_steps: ["containers"] },
      };
      await page.locator(refresh).click();
      const stuck = await (await page.waitForSelector(`${delivery}[role="alert"]`)).evaluate((el) => el.textContent);
      assert.match(stuck, /Webhook is not accepting alerts[\s\S]*2 waiting, oldest from 2026-02-10T12:58:00Z · Container metrics unavailable/);
      assert.match(stuck, /Resources checked 2026-02-10T13:01:30Z/);
      assert.ok(await page.$eval(delivery, (el) => el.scrollWidth <= el.clientWidth + 1), "Alert delivery fits at phone width");
      monitoringState.alert_webhook = { configured: true, pending: 0, retrying: 0, oldest_pending_at: null, last_check: null };
      await page.locator(refresh).click();
      await page.waitForFunction((selector) => document.querySelector(selector)?.textContent.includes("No alerts waiting"), {}, delivery);
      assert.equal(await page.$(`${delivery}[role="alert"]`), null);
      await page.locator("#logout").click();
      await page.waitForFunction(() => document.querySelector("#logout")?.hidden);
      assert.equal(await page.$(delivery), null);
      assert.equal(await page.$('[aria-label="Alerts and anomalies"]'), null);
      assert.equal(await page.$(report), null);
      assert.equal(await page.$(backup), null);
      assert.equal(await page.$(auditLog), null);
    });
  } finally {
    if (browser) {
      await browser.close();
    }
    proc.kill("SIGTERM");
    apiServer.close();
  }
});
