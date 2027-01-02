import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { createAppRegistry, readAppManifests } from "../app-manifests.js";
import { startDemoApi } from "../scripts/demo-api.mjs";

const uiDir = fileURLToPath(new URL("../", import.meta.url));

async function fixture(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "lizard-manifests-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const apps = path.join(dir, "apps");
  await fs.mkdir(apps);
  async function write(name, manifest) {
    const subdir = path.join(apps, name);
    await fs.mkdir(subdir, { recursive: true });
    await fs.writeFile(path.join(subdir, "app.json"), JSON.stringify(manifest));
  }
  await write("home", { id: "home", title: "Control Deck", root: true });
  return { dir, apps, write };
}

test("the shipped app deck validates as v1", async () => {
  const modules = await readAppManifests(path.join(uiDir, "apps"));
  assert.ok(modules.some(({ id, root }) => id === "home" && root));
  assert.ok(modules.some(({ id, stack, parent }) =>
    id === "container-lamp-apache" && stack === "lamp" && parent === "container-lamp"));
});

test("manifest validation rejects incompatible versions, unknown fields, and broken graphs", async (t) => {
  for (const [label, manifest, error] of [
    ["version", { schema_version: 2 }, /schema_version/],
    ["unknown field", { context: { container: "web" } }, /context/],
    ["unsafe identifier", { id: "reports\n" }, /\/id/],
    ["bad variant", { actions: [{ id: "refresh", label: "Refresh", variant: "other" }] }, /variant/],
    ["duplicate actions", { actions: [{ id: "refresh", label: "A" }, { id: "refresh", label: "B" }] }, /repeats an action ID/],
    ["duplicate module", { id: "home" }, /Duplicate app ID/],
    ["duplicate root", { root: true }, /duplicate root app/],
    ["unknown parent", { parent: "missing" }, /Invalid parent/],
    ["parent cycle", { parent: "reports" }, /parent cycle/],
    ["missing template", { scope: "container" }, /requires a container template/],
  ]) {
    await t.test(label, async (t) => {
      const { apps, write } = await fixture(t);
      await write("reports", { id: "reports", title: "Reports", ...manifest });
      await assert.rejects(readAppManifests(apps), error);
    });
  }
});

test("registry retains a complete valid deck and accepts additions, edits, and removals on later requests", async (t) => {
  const { apps, write } = await fixture(t);
  const warnings = [];
  const load = createAppRegistry(apps, (message) => warnings.push(message));
  await fs.writeFile(path.join(apps, "home", "app.json"), "{bad");
  assert.deepEqual(await load(), { modules: [], status: "unavailable" });
  await write("home", { id: "home", title: "Control Deck", root: true });
  await write("reports", { id: "reports", title: "Reports", schema_version: 1 });
  const first = load();
  assert.equal(first, load());
  const good = await first;
  assert.equal(good.status, "ready");
  assert.deepEqual(good.modules.map(({ title }) => title), ["Control Deck", "Reports"]);
  assert.equal(Object.hasOwn(good.modules[1], "schema_version"), false);
  await write("reports", { id: "reports", title: "Updated" });
  await write("invalid", { id: "reports", title: "Duplicate" });
  assert.deepEqual(await load(), { modules: good.modules, status: "stale" });
  assert.equal((await load()).status, "stale");
  assert.equal(warnings.length, 2);
  await fs.rm(path.join(apps, "invalid"), { recursive: true });
  assert.deepEqual((await load()).modules.map(({ title }) => title), ["Control Deck", "Updated"]);
  await fs.rm(path.join(apps, "reports"), { recursive: true });
  assert.deepEqual((await load()).modules.map(({ title }) => title), ["Control Deck"]);
});

test("Sync Deck reloads edited manifests and renders manifest copy as literal text", { timeout: 45_000 }, async (t) => {
  let browser;
  try {
    const { default: puppeteer } = await import("puppeteer");
    browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
  } catch (error) {
    t.skip(`Chromium unavailable: ${error.message}`);
    return;
  }
  t.after(() => browser.close());
  const { dir, apps, write } = await fixture(t);
  for (const file of ["server.js", "app-manifests.js", "terminal-stream.js", "app-manifest.schema.json", "package.json"]) {
    await fs.copyFile(path.join(uiDir, file), path.join(dir, file));
  }
  for (const folder of ["public", "node_modules"]) {
    await fs.symlink(path.join(uiDir, folder), path.join(dir, folder), "dir");
  }
  const app = {
    id: "reports", title: "Reports <sample-title>", description: "Description <sample-description>",
    badge: "Status <sample-badge>", actions: [{ id: "refresh", label: "Sync <sample-action>" }],
  };
  await write("reports", app);
  const { server } = await startDemoApi(0);
  t.after(() => server.close());
  const proc = spawn(process.execPath, ["server.js"], {
    cwd: dir,
    env: {
      ...process.env,
      FORTRESS_UI_ENV_FILE: path.join(dir, "empty.env"),
      FORTRESS_UI_HOST: "127.0.0.1",
      FORTRESS_UI_PORT: "0",
      FORTRESS_UI_ADMIN_DB: path.join(dir, "admins.json"),
      FORTRESS_UI_ADMIN_ENABLED: "1",
      FORTRESS_UI_API_KEY: "",
      FORTRESS_UI_USER_TOKEN: "",
      FORTRESS_API_URL: `http://127.0.0.1:${server.address().port}`,
    },
    stdio: ["ignore", "pipe", "ignore"],
  });
  t.after(async () => {
    if (proc.exitCode === null && proc.signalCode === null) {
      const exited = once(proc, "exit");
      proc.kill();
      await exited;
    }
  });
  const port = await new Promise((resolve, reject) => {
    proc.once("error", reject);
    proc.once("exit", (code) => reject(new Error(`UI exited before listening (${code})`)));
    let output = "";
    proc.stdout.on("data", (chunk) => {
      output += chunk;
      const bound = output.match(/Lizard UI listening on http:\/\/127\.0\.0\.1:(\d+)/);
      if (bound) resolve(bound[1]);
    });
  });
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${port}`);
  await page.locator("#auth-token").fill("user-token:manifest-demo");
  await page.locator('#auth-form button[type="submit"]').click();
  const card = '.app-card[data-node-id="reports"]';
  await page.waitForSelector(card, { visible: true });
  assert.equal(await page.$eval(`${card} .card-title`, (element) => element.textContent), app.title);
  assert.equal(await page.$("sample-badge"), null);
  await page.locator(`${card} .card-icon-button`).click();
  await page.waitForFunction(() => document.querySelector("#preview").textContent.includes("Sync <sample-action>"));
  assert.equal(await page.$("sample-title, sample-description, sample-action"), null);

  await fs.writeFile(path.join(apps, "reports", "app.json"), "{unfinished");
  const sync = '.mast-actions [data-action-id="refresh"]';
  await page.locator(sync).click();
  await page.waitForFunction(() => document.querySelector("#status-line").textContent.includes("Showing last valid app deck"));
  assert.match(await page.$eval("#preview", (element) => element.textContent), /Reports <sample-title>/);
  await write("reports", { ...app, title: "Updated reports" });
  await page.locator(sync).click();
  await page.waitForFunction(() => document.querySelector("#preview").textContent.includes("Updated reports"));
  assert.doesNotMatch(await page.$eval("#status-line", (element) => element.textContent), /last valid/);
});
