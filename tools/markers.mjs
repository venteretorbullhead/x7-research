#!/usr/bin/env node
/**
 * markers — count the format signatures that identify a packer or a runtime
 * inside a binary, and report where each one sits.
 *
 * A native PE that carries a 56 MB overlay and the strings of a Python struct
 * module is not the same artefact as the one the vendor publishes. This tool
 * exists to make that difference a fact with an offset attached to it, not an
 * impression.
 *
 *   node markers.mjs <pe path> [<marker> ...]
 */

import { readFileSync } from "node:fs";

const MARKERS = [
  "MEI",              // PyInstaller onefile cookie
  "PYZ-00.pyz",       // PyInstaller archive
  "_MEIPASS",
  "pyi-",
  "PyInstaller",
  "pyinstaller",
  "libpython",
  "python3",
  "python3.dll",
  "py_compile",
  "Nuitka",
  "node.exe",
  "app.asar",
  "electron",
  "Electron",
  "v8_context_snapshot",
  "Solara",
  "solara",
  "getsolara",
  "Hyperion",
  "Byfron",
  "RobloxPlayer",
  "luau",
  "lua_State",
  "getgenv",
  "MZ",               // a second PE header inside the file
  "PK\x03\x04",
  "7z\xbc\xaf\x27\x1c",
  "Rar!",
  "\x1f\x8b",
  "x86-64-v3",
];

const path = process.argv[2];
if (!path) {
  console.error("usage: node markers.mjs <path> [marker ...]");
  process.exit(1);
}
const extra = process.argv.slice(3);
const markers = extra.length ? extra : MARKERS;

const buf = readFileSync(path);
console.log(`file:  ${buf.length} bytes`);

for (const marker of markers) {
  const needle = Buffer.from(marker, "latin1");
  const hits = [];
  let at = buf.indexOf(needle);
  while (at !== -1) {
    hits.push(at);
    if (hits.length >= 8) break;
    at = buf.indexOf(needle, at + 1);
  }
  if (!hits.length) continue;
  const label = marker.replace(/[^\x20-\x7e]/g, (c) => "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"));
  console.log(`${label.padEnd(18)} x${hits.length}${hits.length >= 8 ? "+" : ""}  at ${hits.map((h) => "0x" + h.toString(16)).join(", ")}`);
}

// A trailing archive usually ends with its own structure. Report the last 64
// bytes so a reader can identify the format without loading the file.
console.log(`tail:  ${buf.subarray(-64).toString("latin1").replace(/[^\x20-\x7e]/g, ".")}`);
