#!/usr/bin/env node

// stwo.provably.fast's share image: og-card.html rendered at Open Graph proportions into
// assets/og.png, bound to its source by digest (assets/og.provenance.json) so the build refuses an
// image that no longer matches the card.

import { access, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CARD = resolve(ROOT, "og-card.html");
const IMAGE = resolve(ROOT, "assets/og.png");
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");

async function findChrome() {
  const candidates = [
    process.env.CHROME_BIN,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      await access(candidate);
      return candidate;
    } catch (_error) {
      // Try the next explicit browser location.
    }
  }
  throw new Error("Chrome or Chromium was not found; set CHROME_BIN to an absolute executable path");
}

function render(binary) {
  return new Promise((resolveRun, reject) => {
    const child = spawn(binary, ["--headless=new", "--hide-scrollbars", "--disable-gpu", "--force-device-scale-factor=1",
      "--window-size=1200,630", "--allow-file-access-from-files", `--screenshot=${IMAGE}`, pathToFileURL(CARD).href],
    { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.once("error", reject);
    child.once("exit", (code) => (code === 0 ? resolveRun() : reject(new Error(`Chrome failed with status ${code}: ${stderr.trim()}`))));
  });
}

await render(await findChrome());
const provenance = { card_sha256: digest(await readFile(CARD)), image_sha256: digest(await readFile(IMAGE)) };
await writeFile(resolve(ROOT, "assets/og.provenance.json"), `${JSON.stringify(provenance)}\n`);
process.stdout.write(`share image written to ${IMAGE} (1200x630)\n`);
