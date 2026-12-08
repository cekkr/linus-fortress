import assert from "node:assert/strict";
import { test } from "node:test";
import { changedPercent } from "../scripts/check-screenshots.mjs";

test("screenshot comparison ignores small color shifts and counts larger changed areas", () => {
  const before = [40, 40, 40, 255, 40, 40, 40, 255];
  assert.equal(changedPercent(before, before), 0);
  assert.equal(changedPercent(before, [44, 44, 44, 255, 59, 59, 59, 255]), 0);
  assert.equal(changedPercent(before, [20, 20, 20, 255, 40, 40, 40, 255]), 50);
  assert.equal(changedPercent(before, [240, 240, 240, 255, 0, 0, 0, 255]), 100);
});
