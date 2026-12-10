import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
const { values } = parseArgs({ options: {
  "account-id": { type: "string" }, "database-id": { type: "string" },
  "github-client-id": { type: "string" },
  replace: { type: "boolean", default: false },
} });
if (!/^[a-f0-9]{32}$/.test(values["account-id"] || "") ||
    !/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(values["database-id"] || "") ||
    values["database-id"] === "00000000-0000-0000-0000-000000000000" ||
    !/^[A-Za-z0-9._-]{8,100}$/.test(values["github-client-id"] || "")) {
  throw new Error("Provide nonsecret --account-id, --database-id and --github-client-id. Never supply secrets as arguments.");
}
const config = JSON.parse(await readFile(new URL("../wrangler.jsonc", import.meta.url), "utf8"));
config.account_id = values["account-id"];
config.vars = { AUTH_ENV: "production", AUTH_ORIGIN: "https://provably.fast", GITHUB_CLIENT_ID: values["github-client-id"] };
config.routes = [
  { pattern: "provably.fast/api/auth/*", zone_name: "provably.fast" },
  { pattern: "provably.fast/api/participation/*", zone_name: "provably.fast" },
  { pattern: "provably.fast/api/evaluator/*", zone_name: "provably.fast" },
];
config.d1_databases[0].database_name = "provably-fast-auth";
config.d1_databases[0].database_id = values["database-id"];
const target = new URL("../wrangler.production.json", import.meta.url);
const contents = JSON.stringify(config, null, 2) + "\n";
if (values.replace) {
  const temporary = new URL(`../wrangler.production.${process.pid}.tmp`, import.meta.url);
  try {
    await writeFile(temporary, contents, { flag: "wx" });
    await rename(temporary, target);
  } finally {
    await rm(temporary, { force: true });
  }
} else {
  await writeFile(target, contents, { flag: "wx" });
}
console.log(`${values.replace ? "Replaced" : "Created"} production configuration. No deployment was run.`);
