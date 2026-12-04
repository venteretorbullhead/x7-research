#!/usr/bin/env node
/**
 * strings — pull the ASCII runs out of a binary and bucket the ones that name a
 * file, a library or a module.
 *
 * Used after pyi-scan when a bundle's table of contents is marshalled rather
 * than flat: the names are still in the image in plain text, they just are not
 * in a list. Bucketing separates "this is a Python runtime" from "this is a
 * stealer" without pretending to a verdict.
 *
 *   node strings.mjs <path> [--min 6] [--grep regex]
 */

import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
const path = args[0];
if (!path) {
  console.error("usage: node strings.mjs <path> [--min N] [--grep regex]");
  process.exit(1);
}
const minAt = args.indexOf("--min");
const min = minAt !== -1 ? Number(args[minAt + 1]) : 6;
const grepAt = args.indexOf("--grep");
const grep = grepAt !== -1 ? new RegExp(args[grepAt + 1], "i") : null;

const buf = readFileSync(path);
const text = buf.toString("latin1");
const runs = text.match(new RegExp(`[\\x20-\\x7e]{${min},}`, "g")) ?? [];

const sets = {
  python: new Set(),
  native: new Set(),
  paths: new Set(),
  urls: new Set(),
  other: new Set(),
};
for (const run of runs) {
  if (/\.pyd\b|\.pyz\b|pyimod|python3\d*\.dll/i.test(run)) sets.python.add(run);
  else if (/\.dll$|\.exe$|\.sys$/i.test(run)) sets.native.add(run);
  else if (/^[A-Za-z]:\\|^\\\\|^%[A-Z]+%/i.test(run)) sets.paths.add(run);
  else if (/^https?:\/\//i.test(run)) sets.urls.add(run);
  else if (grep && grep.test(run)) sets.other.add(run);
}

console.log(`file: ${path}  size: ${buf.length}  runs>=${min}: ${runs.length}`);
for (const [key, set] of Object.entries(sets)) {
  if (!set.size) continue;
  console.log(`\n${key} (${set.size}):`);
  for (const value of [...set].slice(0, 120)) console.log(`  ${value}`);
}
if (grep) {
  console.log(`\nmatching /${grep.source}/ (up to 200):`);
  let shown = 0;
  for (const run of runs) {
    if (!grep.test(run)) continue;
    console.log(`  ${run}`);
    if (++shown >= 200) break;
  }
}
