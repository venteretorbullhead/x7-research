#!/usr/bin/env node
/**
 * pyi-toc — read a PyInstaller one-file archive without running it.
 *
 * The bootloader stores a cookie near the end of the file pointing at a table
 * of contents. Reading that table answers the only question that matters about
 * a repackaged executable: what Python modules were bundled, and therefore what
 * the program is allowed to do.
 *
 *   node pyi-toc.mjs <pe path>
 *
 * Nothing is extracted to disk and nothing is executed.
 */

import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";

const COOKIE = Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]);
const COOKIE_SIZE = 24 + 64; // magic, 4x uint32, pylibname[64]

const path = process.argv[2];
if (!path) {
  console.error("usage: node pyi-toc.mjs <pe path>");
  process.exit(1);
}
const buf = readFileSync(path);

// The cookie is at the very end of a one-file build. Scan backwards so a stray
// magic inside embedded data cannot win.
let cookieAt = -1;
for (let at = buf.length - COOKIE_SIZE; at >= 0; at--) {
  if (buf.compare(COOKIE, 0, COOKIE.length, at, at + COOKIE.length) === 0) {
    cookieAt = at;
    break;
  }
}
if (cookieAt === -1) {
  console.error("no PyInstaller cookie found");
  process.exit(2);
}

const packageLength = buf.readUInt32BE(cookieAt + 8);
const tocOffset = buf.readUInt32BE(cookieAt + 12);
const tocLength = buf.readUInt32BE(cookieAt + 16);
const pythonVersion = buf.readUInt32BE(cookieAt + 20);
const pythonLibrary = buf.toString("latin1", cookieAt + 24, cookieAt + 88).replace(/\0.*$/s, "");

console.log(`cookie:      0x${cookieAt.toString(16)}`);
console.log(`package:     ${packageLength} bytes`);
console.log(`toc field:   ${tocOffset} (0x${tocOffset.toString(16)}) length ${tocLength}`);
console.log(`pylib:       ${pythonLibrary}`);

/// The archive start moves between PyInstaller generations: some builds store
/// the TOC offset relative to the package start, others relative to the file.
/// Pick whichever candidate actually yields a walkable entry chain.
function walkToc(tocStart, tocLength) {
  if (tocStart < 0 || tocStart + tocLength > buf.length) return null;
  const entries = [];
  let at = tocStart;
  const end = tocStart + tocLength;
  while (at + 4 <= end) {
    const entryLength = buf.readUInt32BE(at);
    if (entryLength < 18 || at + 4 + entryLength > buf.length) break;
    const dataOffset = buf.readUInt32BE(at + 4);
    const compressedLength = buf.readUInt32BE(at + 8);
    const uncompressedLength = buf.readUInt32BE(at + 12);
    const compressionFlag = buf[at + 16];
    const typeCode = String.fromCharCode(buf[at + 17]);
    let nameEnd = at + 18;
    while (nameEnd < at + 4 + entryLength && buf[nameEnd] !== 0) nameEnd++;
    const name = buf.toString("latin1", at + 18, nameEnd);
    entries.push({ name, typeCode, compressionFlag, compressedLength, uncompressedLength, dataOffset });
    at += 4 + entryLength;
  }
  return entries.length ? entries : null;
}

const candidates = [
  { label: "file-relative", start: tocOffset, packageStart: cookieAt - packageLength },
  { label: "package+cookie8", start: cookieAt + 8 - packageLength + tocOffset, packageStart: cookieAt + 8 - packageLength },
  { label: "package-tail", start: cookieAt - packageLength + tocOffset, packageStart: cookieAt - packageLength },
  { label: "pre-magic", start: cookieAt - packageLength + COOKIE.length + tocOffset, packageStart: cookieAt - packageLength + COOKIE.length },
];

let entries = null;
let packageStart = 0;
for (const candidate of candidates) {
  const walked = walkToc(candidate.start, tocLength);
  if (walked) {
    entries = walked;
    packageStart = candidate.packageStart;
    console.log(`toc base:    ${candidate.label} -> 0x${candidate.start.toString(16)}`);
    break;
  }
}
if (!entries) {
  console.error("no walkable TOC found");
  process.exit(3);
}

console.log(`entries:     ${entries.length}`);

const kind = { s: "script", m: "module", b: "binary", z: "pyz", x: "data", d: "dep", a: "asset" };
const buckets = new Map();
for (const entry of entries) {
  const key = kind[entry.typeCode] ?? entry.typeCode;
  if (!buckets.has(key)) buckets.set(key, []);
  buckets.get(key).push(entry);
}
for (const [key, list] of [...buckets].sort((a, b) => b[1].length - a[1].length)) {
  console.log(`\n${key} (${list.length}):`);
  for (const entry of list.slice(0, 60)) {
    console.log(`  ${entry.name}  (${entry.uncompressedLength} -> ${entry.compressedLength})`);
  }
  if (list.length > 60) console.log(`  ... ${list.length - 60} more`);
}

// Inflate the PYZ table of contents: the module names inside the bundled
// standard library payload are the clearest statement of capability.
const pyz = entries.find((e) => e.typeCode === "z");
if (pyz) {
  try {
    const start = packageStart + pyz.dataOffset;
    const slice = buf.subarray(start, start + pyz.compressedLength);
    const raw = pyz.compressionFlag ? inflateSync(slice, { maxOutputLength: 256 * 1024 * 1024 }) : slice;
    const marker = Buffer.from("PYZ\0", "latin1");
    const pyzAt = raw.indexOf(marker);
    console.log(`\npyz inflated: ${raw.length} bytes, PYZ magic at ${pyzAt}`);
    if (pyzAt >= 0) {
      const tocOffsetPyz = raw.readUInt32BE(pyzAt + 8);
      const tocLengthPyz = raw.readUInt32BE(pyzAt + 12);
      const names = [];
      let cursor = pyzAt + tocOffsetPyz;
      const limit = cursor + tocLengthPyz;
      while (cursor < limit - 1) {
        const nameLength = raw[cursor];
        const name = raw.toString("latin1", cursor + 1, cursor + 1 + nameLength);
        names.push(name);
        cursor += nameLength + 1 + 12;
      }
      console.log(`pyz modules: ${names.length}`);
      const priority = names.filter((n) =>
        /socket|ssl|http|urllib|requests|subprocess|ctypes|winreg|shutil|zipfile|crypto|hashlib|base64|sqlite|json|threading|tempfile|os$|sys$|platform|uuid|locale/i.test(n)
      );
      console.log(`notable: ${priority.join(", ")}`);
      console.log(`all: ${names.join(", ")}`);
    }
  } catch (error) {
    console.log(`pyz inflate failed: ${String(error.message).slice(0, 160)}`);
  }
}
