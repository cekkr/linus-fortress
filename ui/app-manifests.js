import { readFileSync } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";

const schema = JSON.parse(readFileSync(new URL("./app-manifest.schema.json", import.meta.url), "utf8"));
const typeChecks = {
  array: Array.isArray,
  boolean: (value) => typeof value === "boolean",
  integer: Number.isInteger,
  object: (value) => value !== null && typeof value === "object" && !Array.isArray(value),
  string: (value) => typeof value === "string",
};

// Evaluate the constraints used by the bundled v1 schema. Manifests may declare
// an editor schema URL, but it never affects validation or triggers a fetch.
function checkField(value, rule, location) {
  if (rule.$ref) rule = schema.definitions.id;
  if (rule.type && !typeChecks[rule.type](value)) {
    throw new Error(`${location} must be of type ${rule.type}`);
  }
  if ((Object.hasOwn(rule, "const") && value !== rule.const) ||
      (rule.enum && !rule.enum.includes(value)) ||
      (rule.pattern && !new RegExp(rule.pattern).test(value))) {
    throw new Error(`${location} has an invalid value`);
  }
  if (rule.type === "object") {
    for (const key of rule.required) {
      if (!Object.hasOwn(value, key)) throw new Error(`${location} is missing ${key}`);
    }
    for (const [key, field] of Object.entries(value)) {
      if (!Object.hasOwn(rule.properties, key)) {
        throw new Error(`${location} has unknown field ${JSON.stringify(key)}`);
      }
      checkField(field, rule.properties[key], `${location}/${key}`);
    }
  } else if (rule.items) {
    value.forEach((item, index) => checkField(item, rule.items, `${location}/${index}`));
  }
}

async function findAppFiles(dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (entry.name.startsWith(".")) continue;
    const filename = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...await findAppFiles(filename));
    } else if (entry.isFile() && entry.name === "app.json") {
      files.push(filename);
    }
  }
  return files;
}

async function readManifest(appsRoot, file) {
  const name = JSON.stringify(path.relative(appsRoot, file));
  const raw = await fs.readFile(file, "utf8");
  let manifest;
  try {
    manifest = JSON.parse(raw);
  } catch {
    throw new Error(`${name} has invalid JSON`);
  }
  checkField(manifest, schema, name);
  // Authoring metadata stays in the manifest file.
  const { $schema, schema_version, ...module } = manifest;
  return module;
}

function validateDeck(modules) {
  const byId = new Map();
  let root = null;
  let template = null;
  for (const module of modules) {
    const { id, scope, stack, service, install_badge: installBadge, actions = [] } = module;
    if (byId.has(id)) throw new Error(`Duplicate app ID ${id}`);
    byId.set(id, module);
    if (new Set(actions.map((action) => action.id)).size !== actions.length) {
      throw new Error(`App ${id} repeats an action ID`);
    }
    if (module.root) {
      if (root || scope || module.parent || module.template) {
        throw new Error(`Invalid or duplicate root app ${id}`);
      }
      root = module;
    }
    if (module.template) {
      if (template || scope) throw new Error(`Invalid or duplicate container template ${id}`);
      template = module;
    }
    if ((!scope && (stack || service || installBadge)) || (installBadge && !service) ||
        (module.type && module.type !== (scope ? "container-app" : "app"))) {
      throw new Error(`Invalid app scope for ${id}`);
    }
  }

  const rootId = root?.id || "home";
  if (!root && byId.has(rootId)) throw new Error("App home must be marked as the root");
  const parents = new Map();
  for (const module of modules) {
    if (module.root) continue;
    const { id, parent, scope } = module;
    if (scope && !template) throw new Error(`App ${id} requires a container template`);
    const parentId = parent || (module.template ? "containers" : scope ? null : rootId);
    if (!parentId) continue;
    const target = byId.get(parentId);
    if (target?.template || (target && target.scope !== scope) ||
        (!target && (scope || parentId !== rootId)) ||
        (target?.stack && target.stack !== module.stack)) {
      throw new Error(`Invalid parent ${parentId} for app ${id}`);
    }
    parents.set(id, parentId);
  }
  for (const id of parents.keys()) {
    const seen = new Set([id]);
    for (let parent = parents.get(id); parent; parent = parents.get(parent)) {
      if (seen.has(parent)) throw new Error(`App parent cycle at ${parent}`);
      seen.add(parent);
    }
  }
}

export async function readAppManifests(appsRoot) {
  const files = (await findAppFiles(appsRoot)).sort();
  const modules = await Promise.all(files.map((file) => readManifest(appsRoot, file)));
  validateDeck(modules);
  return modules;
}

export function createAppRegistry(appsRoot, warn = console.warn) {
  let lastGood;
  let lastError;
  let pending;
  async function reload() {
    try {
      lastGood = await readAppManifests(appsRoot);
      lastError = null;
      return { modules: lastGood, status: "ready" };
    } catch (error) {
      if (lastError !== error.message) {
        warn(`Unable to load Lizard app manifests: ${error.message}`);
        lastError = error.message;
      }
      return { modules: lastGood || [], status: lastGood ? "stale" : "unavailable" };
    }
  }
  // Concurrent graph requests share a read. A later request always checks the files again.
  return () => {
    pending ??= reload().finally(() => { pending = null; });
    return pending;
  };
}
