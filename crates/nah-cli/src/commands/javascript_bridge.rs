//! Shared subprocess bridges for JavaScript runtime plugins: the decision
//! before a call and the report after it.

use crate::records::UNRECORDED_DELEGATE_DIAGNOSTIC;
use crate::runtime::FailurePolicy;

/// The executable named in Nah's generated plugin source. Call only after
/// checking that the file belongs to Nah, not on arbitrary JavaScript.
pub(super) fn javascript_hook_program(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok()?.lines().find_map(|line| {
        let literal = line
            .strip_prefix("const nahExecutable = ")?
            .strip_suffix(';')?;
        serde_json::from_str::<String>(literal).ok()
    })
}

/// Expects a JSON-encoded executable; installers own encoding and runtime event handlers.
pub(super) fn javascript_decision_bridge(
    executable: &str,
    runtime: &str,
    policy: FailurePolicy,
) -> String {
    let failure_arg = if policy == FailurePolicy::Block {
        r#", "--fail-closed""#
    } else {
        ""
    };
    let diagnostic =
        serde_json::to_string(UNRECORDED_DELEGATE_DIAGNOSTIC).expect("a string serializes");
    format!(
        r#"const nahExecutable = {executable};
const maxOutputBytes = 65536;
const unrecordedDelegateDiagnostic = {diagnostic};

function reportUnrecordedDelegate() {{
  process.stderr.write(unrecordedDelegateDiagnostic + "\n");
}}

function decide(input, signal) {{
  return new Promise((resolve, reject) => {{
    const child = spawn(nahExecutable, ["hook", "{runtime}", "run"{failure_arg}], {{
      stdio: ["pipe", "pipe", "pipe"],
    }});
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timer;
    const cleanup = () => {{
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    }};
    const fail = (error) => {{
      if (settled) return;
      settled = true;
      cleanup();
      child.kill();
      reject(error);
    }};
    const append = (current, chunk) => {{
      const next = current + chunk.toString();
      if (Buffer.byteLength(next) > maxOutputBytes) {{
        fail(new Error("nah output limit exceeded"));
      }}
      return next;
    }};
    const abort = () => fail(new Error("nah decision cancelled"));
    timer = setTimeout(() => fail(new Error("nah decision timed out")), 5000);
    child.on("error", fail);
    child.stdin.on("error", fail);
    if (signal?.aborted) return abort();
    signal?.addEventListener("abort", abort, {{ once: true }});
    child.stdout.on("data", (chunk) => {{ stdout = append(stdout, chunk); }});
    child.stderr.on("data", (chunk) => {{ stderr = append(stderr, chunk); }});
    child.on("close", (code) => {{
      if (settled) return;
      settled = true;
      cleanup();
      if (code !== 0) return reject(new Error("nah decision failed"));
      try {{
        const result = JSON.parse(stdout);
        if (typeof result.block !== "boolean") throw new Error("invalid nah decision");
        if (typeof result.evaluation_failed !== "boolean") throw new Error("invalid nah failure state");
        if (result.block && typeof result.reason !== "string") throw new Error("invalid nah reason");
        // Relay the fixed diagnostic without exposing arbitrary child stderr.
        if (!result.block && stderr.split(/\r?\n/).includes(unrecordedDelegateDiagnostic)) {{
          reportUnrecordedDelegate();
        }}
        resolve(result);
      }} catch (error) {{
        reject(error);
      }}
    }});
    child.stdin.end(JSON.stringify(input));
  }});
}}
"#
    )
}

/// The JavaScript `report(input)` of a plugin that reports finished calls to
/// `nah hook <runtime> run`, which answers nothing. It resolves once Nah has
/// recorded the call, or after ten seconds, and never rejects: a call whose
/// end goes unreported keeps counting as run. Expects a JSON-encoded
/// executable, as `javascript_decision_bridge` does.
pub(super) fn javascript_report_bridge(executable: &str, runtime: &str) -> String {
    format!(
        r#"function report(input) {{
  return new Promise((resolve) => {{
    let child;
    try {{
      child = spawn({executable}, ["hook", "{runtime}", "run"], {{
        stdio: ["pipe", "ignore", "ignore"],
      }});
    }} catch {{
      return resolve();
    }}
    const timer = setTimeout(() => {{ child.kill(); resolve(); }}, 10000);
    const done = () => {{ clearTimeout(timer); resolve(); }};
    child.on("error", done);
    child.on("close", done);
    child.stdin.on("error", () => {{}});
    child.stdin.end(JSON.stringify(input));
  }});
}}
"#
    )
}
