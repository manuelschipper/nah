import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { runInNewContext } from "node:vm";

const homepage = new URL("../", import.meta.url);
const fragment = readFileSync(new URL("fragment.html", homepage), "utf8");
const start = fragment.indexOf("var ENGINE = null;");
const end = fragment.indexOf("\nfunction escapeText(", start);
assert(start !== -1 && end !== -1, "could not find the page's WASM loader");
const loader = fragment.slice(start, end);

// Run the actual page loader, substituting a local response and non-visual DOM
// stubs. The WASI imports, instantiation and decision ABI are the page's own.
function loadEngine(path) {
  return new Promise((resolve, reject) => {
    const context = {
      WebAssembly, TextEncoder, TextDecoder, crypto: webcrypto,
      // Compare decisions without differences caused by wall-clock deadlines.
      performance: { now: () => 0 },
      window: {},
      input: { addEventListener() {} },
      document: {
        getElementById(id) {
          return id === "try" ? {
            style: { set display(_) { reject(new Error(`Page loader failed: ${path}`)); } },
          } : null;
        },
      },
      SAMPLES: [],
      render(command) {
        context.ENGINE(command);
        resolve(context.ENGINE);
      },
      fetch(url) {
        assert.equal(url, "nah.wasm");
        return Promise.resolve(new Response(readFileSync(path), {
          headers: { "Content-Type": "application/wasm" },
        }));
      },
    };
    runInNewContext(loader, context);
  });
}

const before = await loadEngine(new URL("wasm/target/wasm32-wasip1/release/nah_home_wasm.wasm", homepage));
const after = await loadEngine(new URL("dist/nah.wasm", homepage));
const corpus = new URL("../corpus/", homepage);
let compared = 0;
for (const file of readdirSync(corpus).filter(name => name.endsWith(".jsonl")).sort()) {
  const rows = readFileSync(new URL(file, corpus), "utf8").trim().split("\n")
    .map(line => JSON.parse(line))
    .filter(row => typeof row.command === "string");
  // A deterministic, evenly spaced sample from each command corpus file.
  const count = Math.min(30, rows.length);
  for (let i = 0; i < count; i++) {
    const row = rows[Math.floor(i * rows.length / count)];
    try {
      const original = before(row.command);
      const optimized = after(row.command);
      assert.equal(typeof original.verdict, "string", "original returned no decision");
      assert(JSON.stringify(original) === JSON.stringify(optimized), "decision differs");
    } catch (error) {
      throw new Error(`WASM comparison failed for ${file}:${row.id}`, { cause: error });
    }
    compared++;
  }
}
assert(compared > 0, "no corpus commands compared");
console.log(`Identical decisions on ${compared} corpus commands`);
