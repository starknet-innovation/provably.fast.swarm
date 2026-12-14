#!/usr/bin/env node
// The front door's guard (after a teammate's seo-check): every page in the sitemap is
// published, has its own title and description, a canonical equal to its sitemap address, one h1
// and the share tags; and no public page or llms file uses an em dash, promises a payout, or names
// a challenge that is not announced yet. No network.
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PUBLIC_FILES } from "./deploy-manifest.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (file) => readFileSync(join(root, file), "utf8");
const problems = [];
const check = (ok, message) => { if (!ok) problems.push(message); };
// Hosts that exist but are not announced: no public page or llms file may name them. Remove a host
// from this list on the day its challenge is announced (for quantum, with points.js QUANTUM_PUBLIC).
const UNANNOUNCED = [];
const PAYOUT = /\b(payouts?|get paid|gift cards?|cash prizes?|earn money|paid in (?:usd|usdc|eth|strk))\b/i;
const EM_DASH = /—/;

const fileOf = (url) => {
  const path = new URL(url).pathname;
  if (path === "/") return "index.html";
  return path.endsWith("/") ? `${path.slice(1)}index.html` : `${path.slice(1)}.html`;
};
// What a reader sees: the page without its scripts, styles, comments and tags. A report's list of
// sources quotes each source's own title as its author wrote it, so it is left out.
const visible = (html) => html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<!--[\s\S]*?-->|<svg[\s\S]*?<\/svg>|<ol class="rc-sources">[\s\S]*?<\/ol>/g, " ").replace(/<[^>]+>/g, " ");
const meta = (html, attr, name) => (html.match(new RegExp(`<meta ${attr}="${name}" content="([^"]*)"`)) || [])[1];

const urls = [...read("sitemap.xml").matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
check(urls.length > 0, "sitemap.xml lists no pages");
const titles = new Map(), descriptions = new Map();
for (const url of urls) {
  const file = fileOf(url);
  if (!existsSync(join(root, file))) { problems.push(`${url}: no file ${file}`); continue; }
  check(PUBLIC_FILES.includes(file), `${url}: ${file} is not published (deploy-manifest.mjs)`);
  const html = read(file);
  const title = (html.match(/<title>([^<]+)<\/title>/) || [])[1];
  const description = meta(html, "name", "description");
  check(Boolean(title), `${url}: no title`);
  check(Boolean(description), `${url}: no meta description`);
  if (title) { check(!titles.has(title), `${url}: same title as ${titles.get(title)}`); titles.set(title, url); }
  if (description) {
    check(!descriptions.has(description), `${url}: same description as ${descriptions.get(description)}`); descriptions.set(description, url);
    check(description.length >= 50 && description.length <= 200, `${url}: description is ${description.length} characters (50 to 200)`);
  }
  const canonical = (html.match(/<link rel="canonical" href="([^"]+)"/) || [])[1];
  check(canonical === url, `${url}: canonical is ${canonical || "missing"}`);
  check((html.match(/<h1[\s>]/g) || []).length === 1, `${url}: needs exactly one h1`);
  for (const tag of ["og:title", "og:description", "og:image"]) check(Boolean(meta(html, "property", tag)), `${url}: no ${tag}`);
  check(meta(html, "name", "twitter:card") === "summary_large_image", `${url}: no twitter:card summary_large_image`);
  check(!/<meta name="robots" content="[^"]*noindex/.test(html), `${url}: noindex in the sitemap`);
}
// The words every reader and agent gets: the sitemap's pages and the llms files.
const texts = [...urls.map((url) => [url, existsSync(join(root, fileOf(url))) ? visible(read(fileOf(url))) : ""]), ["llms.txt", read("llms.txt")], ["llms-full.txt", read("llms-full.txt")]];
for (const [where, text] of texts) {
  check(!EM_DASH.test(text), `${where}: an em dash`);
  check(!PAYOUT.test(text), `${where}: promises a payout ("${(text.match(PAYOUT) || [])[0]}")`);
  for (const host of UNANNOUNCED) check(!host.test(text), `${where}: names an unannounced challenge (${(text.match(host) || [])[0]})`);
}
if (problems.length) { console.error(problems.map((p) => `- ${p}`).join("\n")); process.exit(1); }
console.log(`front door: ok (${urls.length} pages, ${texts.length} texts)`);
