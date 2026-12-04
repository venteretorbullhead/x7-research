#!/usr/bin/env node
/**
 * scam-infra â€” passive infrastructure mapping.
 *
 * Feed it one domain. It collects only what the site already serves to anyone
 * with a browser: the page, its favicon, its certificate history, its stated
 * contact addresses and any crypto wallets printed on it. Nothing is probed,
 * nothing is authenticated, nothing is exploited.
 *
 * Output: a JSON report plus a readable summary. The report is the evidence
 * pack that goes to a host, a registrar, a payment processor or a CERT.
 *
 *   node index.mjs <domain> [<domain> ...] --out <dir>
 */

import { createHash } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const outAt = args.indexOf("--out");
const outDir = outAt !== -1 ? args[outAt + 1] : "reports";
const domains = args.filter((a, i) => a !== "--out" && i !== outAt + 1 && !a.startsWith("--"));

if (domains.length === 0) {
  console.error("usage: node index.mjs <domain> [domain...] --out <dir>");
  process.exit(1);
}

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

const WALLET_PATTERNS = [
  { chain: "BTC", re: /\b(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g },
  { chain: "ETH", re: /\b(0x[a-fA-F0-9]{40})\b/g },
  { chain: "TRX", re: /\b(T[1-9A-HJ-NP-Za-km-z]{33})\b/g },
  { chain: "LTC", re: /\b(L[a-km-zA-HJ-NP-Z1-9]{26,33})\b/g },
];

/// Solana is deliberately excluded from the fast pass: a 44 character base58
/// string is also what half the minified JavaScript on the internet looks like,
/// so it only counts when the page itself mentions Solana.
function collectSolana(text) {
  if (!/solana|\bSOL\b/i.test(text)) return [];
  const found = new Map();
  for (const match of text.matchAll(/\b([1-9A-HJ-NP-Za-km-z]{43,44})\b/g)) {
    found.set(match[0], { chain: "SOL", wallet: match[0] });
  }
  return [...found.values()].slice(0, 5);
}

async function get(url, { timeout = 12000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(url, {
      headers: { "user-agent": UA, accept: "*/*" },
      signal: controller.signal,
      redirect: "follow",
    });
    return response;
  } finally {
    clearTimeout(timer);
  }
}

function faviconHash(bytes) {
  // Shodan-style murmur-free hash: a plain sha256 of the icon bytes. Identical
  // templates ship identical icons, which is the cheapest sibling-domain link
  // there is.
  return createHash("sha256").update(bytes).digest("hex").slice(0, 32);
}

function collectWallets(text) {
  const found = new Map();
  for (const { chain, re } of WALLET_PATTERNS) {
    for (const match of text.matchAll(re)) {
      const value = match[0];
      found.set(`${chain}:${value}`, { chain, wallet: value });
    }
  }
  return [...found.values()];
}

function collectEmails(text) {
  const found = new Set();
  for (const match of text.matchAll(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi)) {
    const address = match[0].toLowerCase();
    if (/(example|sentry|wixpress|\.png|\.jpg|\.webp)/.test(address)) continue;
    found.add(address);
  }
  return [...found].slice(0, 20);
}

function collectIds(html) {
  const ids = {};
  const ga = html.match(/G-[A-Z0-9]{8,12}/);
  if (ga) ids.analytics = ga[0];
  const ua = html.match(/UA-\d{4,10}-\d{1,4}/);
  if (ua) ids.analyticsLegacy = ua[0];
  const adsense = html.match(/ca-pub-\d{16}/);
  if (adsense) ids.adsense = adsense[0];
  const fb = html.match(/fbq\('init',\s*'(\d{10,20})'\)/);
  if (fb) ids.metaPixel = fb[1];
  return ids;
}

async function certificateNames(domain) {
  // crt.sh publishes every certificate ever issued for a name. Passive, public,
  // no login. A template farm usually shows a burst of names on the same day.
  try {
    const response = await get(`https://crt.sh/?q=%25.${domain}&output=json`, { timeout: 15000 });
    if (!response.ok) return [];
    const rows = await response.json();
    const names = new Set();
    for (const row of rows) {
      for (const name of String(row.name_value ?? "").split("\n")) {
        const clean = name.trim().toLowerCase();
        if (clean && !clean.startsWith("*")) names.add(clean);
      }
    }
    return [...names].slice(0, 100);
  } catch {
    return [];
  }
}

async function mapDomain(domain) {
  const target = domain.replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  const result = {
    domain: target,
    checkedAt: new Date().toISOString(),
    reachable: false,
    title: null,
    server: null,
    faviconHash: null,
    wallets: [],
    emails: [],
    ids: {},
    certificateNames: [],
  };

  try {
    const response = await get(`https://${target}`);
    result.reachable = response.ok;
    result.server = response.headers.get("server") ?? null;
    const html = await response.text();
    result.title = (html.match(/<title[^>]*>([^<]{1,120})/i)?.[1] ?? "").trim() || null;
    result.wallets = [...collectWallets(html), ...collectSolana(html)];
    result.emails = collectEmails(html);
    result.ids = collectIds(html);

    const icon =
      html.match(/<link[^>]+rel=["'](?:shortcut )?icon["'][^>]+href=["']([^"']+)["']/i)?.[1] ??
      "/favicon.ico";
    const iconUrl = icon.startsWith("http") ? icon : `https://${target}${icon.startsWith("/") ? "" : "/"}${icon}`;
    const iconResponse = await get(iconUrl).catch(() => null);
    if (iconResponse?.ok) {
      const bytes = new Uint8Array(await iconResponse.arrayBuffer());
      if (bytes.length > 0 && bytes.length < 512_000) result.faviconHash = faviconHash(bytes);
    }
  } catch {
    result.reachable = false;
  }

  result.certificateNames = await certificateNames(target);
  return result;
}

function summarise(report) {
  const lines = [];
  lines.push(`# ${report.domain}`);
  lines.push(`reachable: ${report.reachable}   server: ${report.server ?? "?"}   title: ${report.title ?? "?"}`);
  lines.push(`favicon: ${report.faviconHash ?? "n/a"}`);
  if (report.wallets.length) {
    lines.push("wallets:");
    for (const wallet of report.wallets) lines.push(`  ${wallet.chain}  ${wallet.wallet}`);
  }
  if (report.emails.length) lines.push(`contact: ${report.emails.join(", ")}`);
  if (Object.keys(report.ids).length) lines.push(`ids: ${JSON.stringify(report.ids)}`);
  lines.push(`certificates: ${report.certificateNames.length} distinct names`);
  for (const name of report.certificateNames.slice(0, 12)) lines.push(`  ${name}`);
  return lines.join("\n");
}

mkdirSync(outDir, { recursive: true });

const reports = [];
for (const domain of domains) {
  process.stderr.write(`mapping ${domain}\n`);
  const report = await mapDomain(domain);
  reports.push(report);
  const file = join(outDir, `${report.domain.replace(/[^a-z0-9.-]/gi, "_")}.json`);
  writeFileSync(file, JSON.stringify(report, null, 2));
  console.log(summarise(report));
  console.log(`\nwritten: ${file}\n`);
}

// Cross-domain links: the first thing an investigator looks for and the last
// thing anyone automates.
const byIcon = new Map();
const byWallet = new Map();
for (const report of reports) {
  if (report.faviconHash) {
    byIcon.set(report.faviconHash, [...(byIcon.get(report.faviconHash) ?? []), report.domain]);
  }
  for (const wallet of report.wallets) {
    byWallet.set(wallet.wallet, [...(byWallet.get(wallet.wallet) ?? []), report.domain]);
  }
}

const shared = {
  sameFavicon: [...byIcon.entries()].filter(([, list]) => list.length > 1),
  sameWallet: [...byWallet.entries()].filter(([, list]) => list.length > 1),
};
if (shared.sameFavicon.length || shared.sameWallet.length) {
  console.log("shared infrastructure:");
  for (const [hash, list] of shared.sameFavicon) console.log(`  icon ${hash}: ${list.join(", ")}`);
  for (const [wallet, list] of shared.sameWallet) console.log(`  wallet ${wallet}: ${list.join(", ")}`);
}

writeFileSync(join(outDir, "_shared.json"), JSON.stringify(shared, null, 2));
