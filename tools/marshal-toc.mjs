#!/usr/bin/env node
/**
 * marshal-toc — read a PyInstaller PYZ table of contents.
 *
 * The PYZ directory is a Python marshal blob, not a flat record list, which is
 * why a structural scan sees the runtime and stops. Marshal is small enough to
 * read directly: a one-byte type tag, then the value.
 *
 *   node marshal-toc.mjs <pe path> [--dump]
 *
 * With --dump, every module in the table is inflated and fingerprinted, so the
 * modules that are not part of the standard library stand out by name and by
 * size. Nothing is executed.
 */

import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";

const args = process.argv.slice(2);
const path = args[0];
const dump = args.includes("--dump");
if (!path) {
  console.error("usage: node marshal-toc.mjs <pe path> [--dump]");
  process.exit(1);
}
const buf = readFileSync(path);

// --- locate the PYZ magic -------------------------------------------------
const PYZ = Buffer.from("PYZ\0", "latin1");
let pyzAt = -1;
const candidates = [];
for (let at = 0; at + 16 < buf.length; at++) {
  if (buf[at] !== PYZ[0] || buf.compare(PYZ, 0, 4, at, at + 4) !== 0) continue;
  const tocOffset = buf.readUInt32BE(at + 8);
  const tocLength = buf.readUInt32BE(at + 12);
  candidates.push({ at, tocOffset, tocLength });
  if (tocOffset > 0 && tocOffset < buf.length && tocLength > 0 && tocLength < 4_000_000) {
    if (pyzAt === -1 || tocLength > buf.readUInt32BE(pyzAt + 12)) pyzAt = at;
    if (candidates.length > 20) break;
  }
}
if (pyzAt === -1) {
  if (candidates.length && args.includes("--at")) {
    pyzAt = candidates[0].at;
  } else {
    console.error(`no PYZ header found; candidates: ${JSON.stringify(candidates.slice(0, 5))}`);
    process.exit(2);
  }
}
const tocOffset = buf.readUInt32BE(pyzAt + 8);
const tocLength = buf.readUInt32BE(pyzAt + 12);
const pycMagic = buf.readUInt32LE(pyzAt + 4);
const atAt = args.indexOf("--at");
const tocStart = atAt !== -1 ? Number(args[atAt + 1]) : pyzAt + tocOffset;
console.log(`pyz:        0x${pyzAt.toString(16)}`);
console.log(`pyc magic:  0x${pycMagic.toString(16)} (Python 3.${pycMagic & 0xff})`);
console.log(`toc:        0x${tocStart.toString(16)}${tocLength ? ` declared length ${tocLength}` : ""}`);

/// The declared TOC length is not reliable across generations, so parse from the
/// start offset and stop when the marshal stream stops making sense.
const tocEnd = Math.min(buf.length, tocStart + (tocLength || 4_000_000));

// --- a minimal marshal reader --------------------------------------------
const MARSHAL_VERSION = 4;

class Reader {
  constructor(data, start, end) {
    this.data = data;
    this.at = start;
    this.end = end;
    this.refs = [];
  }
  byte() {
    if (this.at >= this.end) throw new Error("eof");
    return this.data[this.at++];
  }
  int32() {
    if (this.at + 4 > this.end) throw new Error("eof int32");
    const value = this.data.readInt32LE(this.at);
    this.at += 4;
    return value;
  }
  uint32() {
    if (this.at + 4 > this.end) throw new Error("eof uint32");
    const value = this.data.readUInt32LE(this.at);
    this.at += 4;
    return value;
  }
  int64() {
    if (this.at + 8 > this.end) throw new Error("eof int64");
    const value = Number(this.data.readBigInt64LE(this.at));
    this.at += 8;
    return value;
  }
  ascii(length) {
    if (this.at + length > this.end) throw new Error("eof ascii");
    const value = this.data.toString("latin1", this.at, this.at + length);
    this.at += length;
    return value;
  }
  ref(index) {
    return this.refs[index] ?? null;
  }
}

function readObject(reader, depth = 0) {
  if (depth > 40) throw new Error("too deep");
  const raw = reader.byte();
  // 3.12+ sets 0x80 on any tag whose result is entered into the ref table.
  const flagged = (raw & 0x80) !== 0;
  const tag = raw & 0x7f;
  const ch = String.fromCharCode(tag);
  const value = readTagged(reader, ch, depth, tag);
  if (flagged) reader.refs.push(value);
  return value;
}

function readTagged(reader, ch, depth, tag) {
  switch (ch) {
    case "0":
      return null;
    case "N":
      return null;
    case "F":
      return false;
    case "T":
      return true;
    case "S":
      return "StopIteration";
    case ".":
      return "Ellipsis";
    case "i":
      return reader.int32();
    case "I":
      return reader.int64();
    case "g": {
      if (reader.at + 8 > reader.end) throw new Error("eof double");
      const value = reader.data.readDoubleLE(reader.at);
      reader.at += 8;
      return value;
    }
    case "f": {
      const length = reader.byte();
      return reader.ascii(length);
    }
    case "x":
    case "y": {
      // float / binary complex: fixed layouts, rarely in a TOC.
      const bytes = ch === "x" ? 4 : 8;
      reader.at += bytes;
      return null;
    }
    case "l": {
      const digits = reader.int32();
      reader.at += Math.abs(digits) * 2;
      return 0n;
    }
    case "z":
    case "a":
    case "A": {
      const length = reader.byte();
      const value = reader.ascii(length);
      return value;
    }
    case "u":
    case "Z": {
      const length = ch === "u" ? reader.int32() : reader.byte();
      const value = reader.ascii(length);
      return value;
    }
    case "r": {
      const index = reader.uint32();
      return reader.ref(index);
    }
    case "(": {
      const count = reader.int32();
      const items = [];
      for (let i = 0; i < count; i++) items.push(readObject(reader, depth + 1));
      return items;
    }
    case ")": {
      const count = reader.byte();
      const items = [];
      for (let i = 0; i < count; i++) items.push(readObject(reader, depth + 1));
      return items;
    }
    case "[": {
      const count = reader.int32();
      const items = [];
      for (let i = 0; i < count; i++) items.push(readObject(reader, depth + 1));
      return items;
    }
    case "{": {
      const items = {};
      for (;;) {
        const key = readObject(reader, depth + 1);
        if (String.fromCharCode(reader.data[reader.at]) === "0") {
          reader.at += 1;
          break;
        }
        const value = readObject(reader, depth + 1);
        items[String(key)] = value;
      }
      return items;
    }
    case "<": {
      const count = reader.int32();
      const items = [];
      for (let i = 0; i < count; i++) items.push(readObject(reader, depth + 1));
      return items;
    }
    case "c": {
      // Code object. Layout depends on the Python version; skip its payload by
      // reading the fields we need to advance, and return a marker.
      reader.at += 4; // argcount
      reader.at += 4; // posonly
      reader.at += 4; // kwonly
      reader.at += 4; // stacksize
      reader.at += 4; // flags
      const code = readObject(reader, depth + 1); // co_code (bytes)
      const consts = readObject(reader, depth + 1);
      const names = readObject(reader, depth + 1);
      readObject(reader, depth + 1); // localsplusnames
      readObject(reader, depth + 1); // localspluskinds
      const filename = readObject(reader, depth + 1);
      const name = readObject(reader, depth + 1);
      readObject(reader, depth + 1); // qualname
      reader.at += 4; // firstlineno
      readObject(reader, depth + 1); // linetable
      readObject(reader, depth + 1); // exceptiontable
      return { __code__: true, name, filename, names, consts, code };
    }
    case "s": {
      const length = reader.int32();
      if (reader.at + length > reader.end) throw new Error("eof bytes");
      const value = reader.data.subarray(reader.at, reader.at + length);
      reader.at += length;
      return value;
    }
    default:
      throw new Error(`unknown marshal tag 0x${tag.toString(16)} at ${reader.at - 1}`);
  }
}

const reader = new Reader(buf, tocStart, tocEnd);
let toc;
try {
  toc = readObject(reader);
} catch (error) {
  console.error(`parse stopped at 0x${reader.at.toString(16)} (${error.message})`);
  const around = buf.subarray(Math.max(0, reader.at - 16), reader.at + 24);
  console.error(`bytes: ${around.toString("hex").replace(/(..)/g, "$1 ")}`);
  console.error(`ascii: ${around.toString("latin1").replace(/[^\x20-\x7e]/g, ".")}`);
  process.exit(4);
}

const entries = [];
if (Array.isArray(toc)) {
  for (const item of toc) {
    if (!Array.isArray(item) || item.length < 2) continue;
    const [name, meta] = item;
    if (Array.isArray(meta)) {
      entries.push({ name: String(name), typecode: meta[0], offset: meta[1], length: meta[2] });
    }
  }
} else if (toc && typeof toc === "object") {
  for (const [name, meta] of Object.entries(toc)) {
    if (Array.isArray(meta)) {
      entries.push({ name, typecode: meta[0], offset: meta[1], length: meta[2] });
    }
  }
}

console.log(`modules:    ${entries.length}`);
const names = entries.map((e) => e.name).sort();
console.log(`names: ${names.join(", ")}`);

if (dump) {
  console.log("\n--- per module ---");
  for (const entry of entries) {
    try {
      const start = pyzAt + entry.offset;
      const slice = buf.subarray(start, start + entry.length);
      const raw = inflateSync(slice, { maxOutputLength: 64 * 1024 * 1024 });
      const text = raw.toString("latin1");
      const urls = [...new Set(text.match(/https?:\/\/[^\s"'<>]{6,90}/g) ?? [])].slice(0, 5);
      console.log(`${entry.name.padEnd(40)} ${raw.length} bytes${urls.length ? "  " + urls.join(" | ") : ""}`);
    } catch (error) {
      console.log(`${entry.name.padEnd(40)} inflate failed: ${String(error.message).slice(0, 80)}`);
    }
  }
}
