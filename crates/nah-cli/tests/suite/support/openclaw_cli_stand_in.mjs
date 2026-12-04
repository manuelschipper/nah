#!/usr/bin/env node
// Stand-in for OpenClaw's CLI in nah's OpenClaw tests. It keeps the state
// nah's installer reads and writes through OpenClaw, under $HOME/.openclaw:
// openclaw.json (plain JSON), the plugin install record OpenClaw keeps in its
// state database, and the running Gateway's plugin state when a test writes
// one, or the trust OpenClaw gives the plugin when a test overrides it.
// Every call's arguments are appended to stand-in-calls.
import fs from "node:fs";
import path from "node:path";

const state = path.join(process.env.HOME, ".openclaw");
const configPath = path.join(state, "openclaw.json");
const installTarget = path.join(state, "extensions", "nah");
const recordPath = path.join(state, "stand-in-install-record.json");
const gatewayPath = path.join(state, "stand-in-gateway.json");
const trustPath = path.join(state, "stand-in-trust.json");
const args = process.argv.slice(2);
fs.mkdirSync(state, { recursive: true });
fs.appendFileSync(path.join(state, "stand-in-calls"), `${args.join(" ")}\n`);

const readJson = (file, fallback) =>
  fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : fallback;
const config = readJson(configPath, {});
const record = readJson(recordPath, undefined);
const saveConfig = () => fs.writeFileSync(configPath, JSON.stringify(config));
const fail = (message) => {
  process.stderr.write(`${message}\n`);
  process.exit(1);
};
const plugins = () => (config.plugins ??= {});
const withoutNah = (list) => (list ?? []).filter((id) => id.trim().toLowerCase() !== "nah");
const names = (list) => (list ?? []).some((id) => id.trim().toLowerCase() === "nah");
const segments = (dotted) => dotted.split(".");

const command = args.slice(0, 2).join(" ");
if (command === "plugins install" && args[2] === "--link") {
  const dir = args[3];
  // OpenClaw validates the default directory-install target even for a
  // dry-run link, and --force with --link still selects install mode.
  if (fs.existsSync(installTarget)) fail(`plugin already exists: ${installTarget} (delete it first)`);
  if (fs.existsSync(path.join(state, "stand-in-refuse-link"))) fail("stand-in refused link");
  fs.writeFileSync(recordPath, JSON.stringify({ source: "path", sourcePath: dir, installPath: dir }));
  const p = plugins();
  p.load = { ...p.load, paths: [...(p.load?.paths ?? []).filter((entry) => entry !== dir), dir] };
  if ((p.allow ?? []).length > 0 && !names(p.allow)) p.allow = [...p.allow, "nah"];
  if (p.deny) p.deny = withoutNah(p.deny);
  // Install keeps an authored `enabled: false`.
  if (p.entries?.nah?.enabled !== false) p.entries = { ...p.entries, nah: { ...p.entries?.nah, enabled: true } };
  saveConfig();
} else if (command === "plugins enable" && args[2] === "nah") {
  if (fs.existsSync(path.join(state, "stand-in-refuse-enable"))) fail("stand-in refused enable");
  const p = plugins();
  p.entries = { ...p.entries, nah: { ...p.entries?.nah, enabled: true } };
  saveConfig();
} else if (command === "plugins uninstall" && args[2] === "nah") {
  if (!record) fail("Plugin not installed: nah");
  fs.rmSync(recordPath);
  const p = plugins();
  if (p.load?.paths) p.load.paths = p.load.paths.filter((entry) => entry !== record.installPath);
  if (p.allow) p.allow = withoutNah(p.allow);
  if (p.deny) p.deny = withoutNah(p.deny);
  p.entries = { ...p.entries, nah: { enabled: false } };
  saveConfig();
} else if (command === "config get" && args[2] === "plugins") {
  if (config.plugins === undefined) {
    process.stdout.write(
      JSON.stringify({ ok: false, error: { type: "cli_error", message: "Config path is valid but unset: plugins." } }),
    );
    process.exit(1);
  }
  process.stdout.write(JSON.stringify(config.plugins));
} else if (command === "config set" && args[4] === "--strict-json") {
  const keys = segments(args[2]);
  let target = config;
  for (const key of keys.slice(0, -1)) target = target[key] ??= {};
  target[keys.at(-1)] = JSON.parse(args[3]);
  saveConfig();
} else if (command === "config unset") {
  const keys = segments(args[2]);
  let target = config;
  for (const key of keys.slice(0, -1)) target = target?.[key];
  if (target) delete target[keys.at(-1)];
  saveConfig();
} else if (command === "plugins inspect" && args[2] === "nah") {
  // Gateway startup's rule for a plugin OpenClaw does not bundle.
  const p = config.plugins ?? {};
  const entry = p.entries?.nah;
  const enabled =
    p.enabled !== false &&
    !names(p.deny) &&
    entry?.enabled !== false &&
    ((p.allow ?? []).length === 0 || names(p.allow));
  process.stdout.write(
    JSON.stringify({
      plugin: {
        id: "nah",
        rootDir: record?.installPath ?? installTarget,
        origin: record ? "config" : "global",
        trust: readJson(trustPath, { reason: record ? "origin-path" : "record-missing" }),
        enabled,
        explicitlyEnabled: enabled && (entry?.enabled === true || names(p.allow)),
        status: enabled ? "loaded" : "disabled",
      },
      typedHooks: [
        { name: "after_tool_call", priority: 0 },
        { name: "before_tool_call", priority: -1000 },
      ],
      install: record,
      inspectionScope: "cli",
      gatewayRuntime: readJson(gatewayPath, null),
    }),
  );
} else {
  fail(`stand-in openclaw: unexpected call: ${args.join(" ")}`);
}
