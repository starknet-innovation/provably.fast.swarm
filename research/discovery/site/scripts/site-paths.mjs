import { posix } from "node:path";

// Resolve browser references against their containing file, keeping paths inside
// the published root. Directory links name the index Cloudflare Pages serves.
export function localSitePath(raw, from = "index.html") {
  const value = raw.trim();
  if (!value || /^(#|[a-z][a-z0-9+.-]*:|\/\/)/i.test(value)) return null;
  const pathname = decodeURIComponent(value.split(/[?#]/)[0]);
  // A query changes the current document's URL, not its directory index.
  if (!pathname) return from;
  const parts = pathname.startsWith("/") ? [] : posix.dirname(from).split("/").filter((part) => part !== ".");
  for (const part of pathname.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (!parts.length) throw new Error(`reference escapes site root: ${raw}`);
      parts.pop();
    } else parts.push(part);
  }
  const path = parts.join("/");
  return !path || pathname.endsWith("/") || !posix.extname(path) ? posix.join(path, "index.html") : path;
}
