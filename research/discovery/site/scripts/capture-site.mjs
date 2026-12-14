#!/usr/bin/env node

import { access, readFile, stat } from "node:fs/promises";
import { createServer } from "node:http";
import { dirname, extname, resolve, sep } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const mimeTypes = Object.freeze({
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
});

// The wide hero capture. The share image is og-card.html (npm run og, scripts/render-og.mjs).
const frames = Object.freeze({
  page: { capture: "1", width: 2400, height: 1350, defaultOutput: "capture.png" },
});

function parseArguments(argv) {
  const options = { output: null, frame: "page" };
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (flag === "--output" && value) options.output = resolve(value);
    else if (flag === "--frame" && Object.hasOwn(frames, value)) options.frame = value;
    else throw new Error("usage: capture-site.mjs [--frame page] [--output PATH]");
  }
  if (!options.output) options.output = resolve(ROOT, frames[options.frame].defaultOutput);
  return options;
}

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

function serve() {
  return new Promise((resolveServer, reject) => {
    const server = createServer(async (request, response) => {
      try {
        const pathname = new URL(request.url || "/", "http://127.0.0.1").pathname;
        const relative = pathname === "/" ? "app.html" : decodeURIComponent(pathname.slice(1));
        const target = resolve(ROOT, relative);
        if (target !== ROOT && !target.startsWith(`${ROOT}${sep}`)) throw new Error("path escapes site root");
        const metadata = await stat(target);
        if (!metadata.isFile()) throw new Error("not a file");
        response.writeHead(200, {
          "Cache-Control": "no-store",
          "Content-Type": mimeTypes[extname(target)] || "application/octet-stream",
          "X-Content-Type-Options": "nosniff",
        });
        response.end(await readFile(target));
      } catch (_error) {
        response.writeHead(404, { "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8" });
        response.end("not found\n");
      }
    });
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolveServer(server));
  });
}

function runChrome(binary, url, output, frame) {
  return new Promise((resolveRun, reject) => {
    const child = spawn(binary, [
      "--headless=new",
      "--hide-scrollbars",
      "--disable-gpu",
      "--force-device-scale-factor=1",
      `--screenshot=${output}`,
      `--window-size=${frame.width},${frame.height}`,
      "--virtual-time-budget=5000",
      url,
    ], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.once("error", reject);
    child.once("exit", (code) => {
      if (code === 0) resolveRun();
      else reject(new Error(`Chrome capture failed with status ${code}: ${stderr.trim()}`));
    });
  });
}

const options = parseArguments(process.argv.slice(2));
const chrome = await findChrome();
const server = await serve();
try {
  const address = server.address();
  const frame = frames[options.frame];
  await runChrome(chrome, `http://127.0.0.1:${address.port}/?capture=${frame.capture}`, options.output, frame);
  process.stdout.write(`capture written to ${options.output} (${frame.width}x${frame.height})\n`);
} finally {
  await new Promise((resolveClose) => server.close(resolveClose));
}
