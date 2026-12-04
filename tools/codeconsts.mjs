#!/usr/bin/env node
/**
 * codeconsts — read a marshalled Python code object and report its constants.
 *
 * A dropper's key material, IV and payload are constants of the entry code
 * object. Reading them needs a marshal parser, not a string scan: the parser
 * knows which bytes are a string, which are a bytes buffer, and which are
 * padding in between.
 *
 *   node codeconsts.mjs <marshal file> [--save <index> <outfile>]
 */

import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";

const args = process.argv.slice(2);
const path = args[0];
if (!path) {
  console.error("usage: node codeconsts.mjs <marshal file> [--save <index> <outfile>]");
  process.exit(1);
}
const buf = readFileSync(path);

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
  i32() {
    if (this.at + 4 > this.end) throw new Error("eof i32");
    const v = this.data.readInt32LE(this.at);
    this.at += 4;
    return v;
  }
  u32() {
    if (this.at + 4 > this.end) throw new Error("eof u32");
    const v = this.data.readUInt32LE(this.at);
    this.at += 4;
    return v;
  }
  i64() {
    if (this.at + 8 > this.end) throw new Error("eof i64");
    const v = Number(this.data.readBigInt64LE(this.at));
    this.at += 8;
    return v;
  }
  ascii(n) {
    if (this.at + n > this.end) throw new Error("eof ascii");
    const v = this.data.toString("latin1", this.at, this.at + n);
    this.at += n;
    return v;
  }
}

function readObject(r, depth = 0) {
  if (depth > 60) throw new Error("too deep");
  const raw = r.byte();
  const flagged = (raw & 0x80) !== 0;
  const tag = raw & 0x7f;
  const ch = String.fromCharCode(tag);
  const value = readTag(r, ch, depth, tag);
  if (flagged) r.refs.push(value);
  return value;
}

function readTag(r, ch, depth, tag) {
  switch (ch) {
    case "0":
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
      return r.i32();
    case "I":
      return r.i64();
    case "g":
      r.at += 8;
      return 0;
    case "f": {
      const n = r.byte();
      return Number(r.ascii(n));
    }
    case "x":
      r.at += 4;
      return 0;
    case "y":
      r.at += 8;
      return 0;
    case "l": {
      const digits = r.i32();
      r.at += Math.abs(digits) * 2;
      return 0n;
    }
    case "z":
    case "a":
    case "A": {
      const n = r.byte();
      return r.ascii(n);
    }
    case "u":
    case "Z": {
      const n = ch === "u" ? r.i32() : r.byte();
      return r.ascii(n);
    }
    case "r":
      return r.refs[r.u32()] ?? null;
    case ")": {
      const n = r.byte();
      const items = [];
      for (let i = 0; i < n; i++) items.push(readObject(r, depth + 1));
      return items;
    }
    case "(":
    case "[": {
      const n = r.i32();
      const items = [];
      for (let i = 0; i < n; i++) items.push(readObject(r, depth + 1));
      return items;
    }
    case "{": {
      const items = {};
      for (;;) {
        if (String.fromCharCode(r.data[r.at]) === "0") {
          r.at += 1;
          break;
        }
        const key = readObject(r, depth + 1);
        const value = readObject(r, depth + 1);
        items[String(key)] = value;
      }
      return items;
    }
    case "<": {
      const n = r.i32();
      const items = [];
      for (let i = 0; i < n; i++) items.push(readObject(r, depth + 1));
      return items;
    }
    case "c": {
      const code = {
        __code__: true,
        argcount: r.i32(),
        posonly: r.i32(),
        kwonly: r.i32(),
        stacksize: r.i32(),
        flags: r.i32(),
      };
      code.co_code = readObject(r, depth + 1);
      code.co_consts = readObject(r, depth + 1);
      code.co_names = readObject(r, depth + 1);
      readObject(r, depth + 1);
      readObject(r, depth + 1);
      code.co_filename = readObject(r, depth + 1);
      code.co_name = readObject(r, depth + 1);
      readObject(r, depth + 1);
      code.firstlineno = r.i32();
      readObject(r, depth + 1);
      readObject(r, depth + 1);
      return code;
    }
    case "s": {
      const n = r.i32();
      if (r.at + n > r.end) throw new Error("eof bytes");
      const v = r.data.subarray(r.at, r.at + n);
      r.at += n;
      return v;
    }
    default:
      throw new Error(`unknown tag 0x${tag.toString(16)} at ${r.at - 1}`);
  }
}

const reader = new Reader(buf, 0, buf.length);
const code = readObject(reader);
console.log(`filename: ${code.co_filename}`);
console.log(`name:     ${code.co_name}`);
console.log(`names:    ${JSON.stringify(code.co_names)}`);
console.log(`code:     ${code.co_code?.length ?? 0} bytes`);
console.log(`consts:   ${code.co_consts?.length ?? 0}`);

const saveAt = args.indexOf("--save");
const saveIndex = saveAt !== -1 ? Number(args[saveAt + 1]) : -1;
const savePath = saveAt !== -1 ? args[saveAt + 2] : null;

for (let i = 0; i < (code.co_consts?.length ?? 0); i++) {
  const value = code.co_consts[i];
  if (Buffer.isBuffer(value)) {
    console.log(`[${i}] bytes  ${value.length}  sha256 ${createHash("sha256").update(value).digest("hex")}`);
    console.log(`      head ${value.subarray(0, 24).toString("hex")}`);
    if (i === saveIndex && savePath) {
      writeFileSync(savePath, value);
      console.log(`      written ${savePath}`);
    }
  } else if (typeof value === "string") {
    const shown = value.length > 120 ? `${value.slice(0, 60)}…${value.slice(-20)}` : value;
    console.log(`[${i}] str    ${value.length}  ${JSON.stringify(shown)}`);
  } else if (value && value.__code__) {
    console.log(`[${i}] code   ${value.co_name}  names ${JSON.stringify(value.co_names)}`);
  } else {
    console.log(`[${i}] ${typeof value}  ${String(value).slice(0, 100)}`);
  }
}
