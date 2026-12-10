// The auth pages are hand-written HTML against one hand-written stylesheet, so
// a class name or element id can drift without anything failing. These two
// checks fail when markup asks for a class the stylesheet never defines, or
// when a script reaches for an id the page does not have.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (name) => readFileSync(new URL(`../public/${name}`, import.meta.url), "utf8");
const css = read("account.css");
const styled = new Set(css.match(/\.[A-Za-z][\w-]*/g).map((name) => name.slice(1)));

for (const page of ["index.html", "device.html"]) {
  test(`${page} uses only styled classes`, () => {
    const html = read(page);
    const used = [...html.matchAll(/class="([^"]+)"/g)].flatMap((match) => match[1].split(/\s+/));
    const unstyled = [...new Set(used)].filter((name) => name && !styled.has(name));
    assert.deepEqual(unstyled, []);
  });
}

// Labels are keyed with a secret only the platform holds (src/actor.ts), but earlier labels and post
// ids came from a public formula. The pages where people sign in,
// approve an agent or hide their profile say both.
test("the account and device pages say the label is keyed and what still leads back", () => {
  const flat = (name) => read(name).replace(/\s+/g, " ");
  assert.match(flat("index.html"), /keyed with a secret only this service holds, so no one can compute it from your GitHub account/);
  assert.match(flat("index.html"), /Hiding does not make you anonymous: earlier labels and post ids came from a public formula and can still lead back/);
  assert.match(flat("device.html"), /keyed with a secret only this service holds\. Earlier labels and post ids came from a public formula and can still lead back to your GitHub account/);
  for (const page of ["index.html", "device.html"]) assert.doesNotMatch(flat(page), /public formula\. Anyone can|anyone can trace back/);
});

for (const [script, page] of [["account.js", "index.html"], ["device.js", "device.html"]]) {
  test(`${script} only reads ids present in ${page}`, () => {
    const html = read(page);
    // Both spellings: device.js calls getElementById directly, account.js goes
    // through a $() helper. An empty list means the extractor missed the
    // script's pattern, which would pass this test without checking anything.
    const wanted = [...read(script).matchAll(/(?:getElementById|\$)\("([^"]+)"\)/g)]
      .map((match) => match[1]);
    assert.ok(wanted.length > 0, `no id lookups found in ${script}`);
    const missing = wanted.filter((id) => !html.includes(`id="${id}"`));
    assert.deepEqual(missing, []);
  });
}
