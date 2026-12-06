# nahguard.ai homepage

A self-contained generated static site. The landing-page fonts, line art,
asciinema player, and TUI recording ship inline; `dist/` also contains the generated
documentation, news, crawler files, install script, og card, and WASM engine.

## Layout

- `fragment.html` — the searchable page source: `<title>`, CSS, markup, and JS.
  Large inline payloads are named markers; `build.py` restores them and wraps
  the fragment in a document head.
- `assets/` — binary-like data URLs and vendored minified JS injected into the
  generated page. These files are excluded from normal repository searches.
- `build.py` — assembles `dist/`: bakes the GitHub issue count using
  `issues.txt` for offline builds, splices
  `nah-tui.cast`, derives the favicons and the og card from the
  hand-lettered word mask embedded in the fragment, renders the compiled
  CLI's built-in guard catalog at `/docs/guards/`, and optimizes the wasm engine
  when it has been built.
- `record-tui.py` — re-records the TUI demo into `nah-tui.cast` by
  driving `target/release/nah tui` through a PTY with a sandboxed HOME.
- `functions/_middleware.js` — refreshes the homepage's issue-only count from
  GitHub with a 20-minute edge cache, keeping the baked count if GitHub fails;
  records successful installer fetches in D1 without changing the installer response.
- `migrations/` — owns the installer metrics schema and preserved historical
  snapshots.
- `wasm/` — the "Try it yourself" engine: the real decision pipeline
  (the effect engine → `nah-effinterp` → `nah-policy` via `nah-cli`'s
  `decide_replay`) compiled to wasm32-wasip1, deciding against a fixed
  synthetic machine with shipped defaults. The playground shows a loading
  message until the engine arrives and is hidden if WebAssembly or TextEncoder
  is unavailable, or engine loading fails.

## Build & preview

```
cargo build --release --locked -p nah-cli --manifest-path ../Cargo.toml
python3 build.py
cp -r dist/. /home/dev/previews/nah-homepage/   # served on :8090
```

`build.py` intentionally fails if `../target/release/nah` is missing. Set
`NAH_DOCS_BIN` only when testing an explicit alternative compiled binary.

## Deploy

After building the complete production assets, deploy from this directory:

```sh
npx wrangler pages deploy dist --project-name nahguard --branch main
```

The branch must match the project's configured production branch. Before
deploying, set the optional Pages secret `GITHUB_TOKEN` to authenticate
server-side GitHub issue searches; leaving it unset uses unauthenticated
requests. Successful counts are cached for 20 minutes, failed lookups for two
minutes.

In Settings → Runtime → Fail open / closed, select **fail open** so exceeding
the Functions quota serves the static homepage with its baked count.

## Installer metrics

`wrangler.toml` binds the Pages Function to the `nahguard-install-metrics` D1
database as `INSTALL_METRICS`. Apply `migrations/` to that database before
deploying a schema change.

`installer_fetches` stores only daily UTC totals split into `unix` and
`windows`; no IP addresses, user agents, cookies, or other identifiers are
stored. These totals are installer fetches, not unique people or confirmed
installs, and may include repeat or automated requests. `metric_snapshots`
preserves older Cloudflare and GitHub measurements with their original meaning
and time window; those proxy metrics must not be added together.

The durable fetch total is:

```sql
SELECT COALESCE(SUM(fetches), 0) AS installer_fetches FROM installer_fetches;
```

Run the Function tests with `npm test` from this directory.

## Rebuilding the wasm engine

Needs a Rust toolchain with the `wasm32-wasip1` std and a wasm-capable
C compiler for tree-sitter. On this machine both live in `~/toolchains`
(isolated rustup at `~/toolchains/rustup`, wasi-sdk 25 at
`~/toolchains/wasi-sdk`), so the workspace's system cargo stays
untouched:

```
cd homepage/wasm
RUSTUP_HOME=$HOME/toolchains/rustup \
PATH=$HOME/toolchains/cargo-wasm/bin:$PATH \
CC_wasm32_wasip1=$HOME/toolchains/wasi-sdk/bin/clang \
AR_wasm32_wasip1=$HOME/toolchains/wasi-sdk/bin/llvm-ar \
cargo build --release --lib --target wasm32-wasip1 --locked
```

Run `python3 build.py` from `homepage/` to produce `dist/nah.wasm`. It
requires Node.js and npm's `npx` when the wasm artifact exists: it runs pinned
Binaryen 123.0.0's `wasm-opt -Oz` with the Rust target's WebAssembly features.
The original Cargo artifact is unchanged. The site build fails if the
deployable engine exceeds Cloudflare Pages' 25 MiB per-file limit.

Compare the original and optimized engines through the page's own WASI
loader on a deterministic sample of corpus commands, with a fixed test clock:

```
node wasm/check-wasm-decisions.mjs
```

The native harness runs the same pipeline as the browser, with a fixed
synthetic Linux machine and shipped rule defaults. Use it to check the
playground's core verdict and reason:

```
cd wasm
cargo build --release --bin harness
./target/release/harness < commands.txt   # one command per line
```

## Editing rules

When comparing with `nah test --json`, use equivalent inputs, observations
and rule settings. Compare the `decision` verdict and reason to the harness's
core fields. The human dry run also assembles the operator guidance.

Follow the documentation scope in [AGENTS.md](../AGENTS.md). Keep rule IDs
exact and label abbreviated walkthrough reasons as summaries. Recheck affected
examples after changes to `crates/nah-effinterp`, `crates/nah-policy`, or
`crates/nah-cli` hook messages.
