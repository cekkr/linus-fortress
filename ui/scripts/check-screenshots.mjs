#!/usr/bin/env node
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import puppeteer from "puppeteer";

const BASELINES = fileURLToPath(new URL("../../docs/screenshots/", import.meta.url));
const MAX_CHANGED_PERCENT = 8;

// Measure changes after shrinking the screenshot so small font rasterization
// and WebP encoding differences have little influence on the result.
export function changedPercent(before, after) {
  const pixelCount = before.length / 4;
  let changed = 0;
  for (let offset = 0; offset < before.length; offset += 4) {
    const colorDelta = Math.abs(before[offset] - after[offset])
      + Math.abs(before[offset + 1] - after[offset + 1])
      + Math.abs(before[offset + 2] - after[offset + 2]);
    if (colorDelta / 3 >= 20) changed += 1;
  }
  return (changed / pixelCount) * 100;
}

async function screenshotNames(directory) {
  const files = await readdir(directory, { withFileTypes: true });
  return new Set(files.filter((file) => file.isFile() && file.name.endsWith(".webp")).map((file) => file.name));
}

async function compareScreenshots(page, baseline, capture) {
  const images = await Promise.all([readFile(baseline, "base64"), readFile(capture, "base64")]);
  const [before, after] = await page.evaluate(async (images) => {
    return Promise.all(images.map(async (encoded) => {
      const image = new Image();
      image.src = `data:image/webp;base64,${encoded}`;
      await image.decode();
      const canvas = document.createElement("canvas");
      canvas.width = 96;
      canvas.height = Math.max(1, Math.round(image.naturalHeight * canvas.width / image.naturalWidth));
      const context = canvas.getContext("2d");
      context.imageSmoothingQuality = "high";
      context.drawImage(image, 0, 0, canvas.width, canvas.height);
      return {
        width: image.naturalWidth,
        height: image.naturalHeight,
        pixels: Array.from(context.getImageData(0, 0, canvas.width, canvas.height).data),
      };
    }));
  }, images);
  if (before.width !== after.width || before.height !== after.height) {
    throw new Error(`expected ${before.width}×${before.height}, captured ${after.width}×${after.height}`);
  }
  return changedPercent(before.pixels, after.pixels);
}

async function main(args) {
  if (args.length !== 1) throw new Error("Usage: npm run screenshots:check -- <capture-directory>");
  const captures = path.resolve(args[0]);
  if (captures === path.resolve(BASELINES)) throw new Error("Capture into a separate directory before comparing.");
  const [expected, actual] = await Promise.all([screenshotNames(BASELINES), screenshotNames(captures)]);
  if (!expected.size || !actual.size) throw new Error("Both directories must contain WebP screenshots.");

  let failures = 0;
  const browser = await puppeteer.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox", "--force-color-profile=srgb"] });
  try {
    const page = await browser.newPage();
    for (const name of [...new Set([...expected, ...actual])].sort()) {
      try {
        if (!expected.has(name)) throw new Error("missing committed screenshot");
        if (!actual.has(name)) throw new Error("missing fresh capture");
        const change = await compareScreenshots(page, path.join(BASELINES, name), path.join(captures, name));
        const message = `${change.toFixed(2)}% of sampled pixels changed (limit ${MAX_CHANGED_PERCENT}%)`;
        if (change > MAX_CHANGED_PERCENT) throw new Error(message);
        console.log(`${name}: ${message}`);
      } catch (error) {
        failures += 1;
        console.error(`${name}: ${error.message}`);
      }
    }
  } finally {
    await browser.close();
  }
  if (failures) {
    throw new Error(`${failures} screenshot check(s) failed. Review the fresh captures and regenerate intentional changes.`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
