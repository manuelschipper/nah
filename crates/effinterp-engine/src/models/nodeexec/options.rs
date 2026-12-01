//! Node option spellings, parser arity, NODE_OPTIONS eligibility and plan roles.
//!
//! Sources are doc/api/cli.md, src/node_options.{cc,h}, src/node_options-inl.h,
//! and deps/v8/src/flags/{flag-definitions.h,flags.cc} at v22.21.1, v22.23.5,
//! v24.11.1 and v24.22.3. Availability is the union within each major. The
//! invocation has no Node version fact, so it accepts either major's spellings.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    Bool,
    Flag,
    Value,
    OptionalValue,
    V8Flag,
    V8Value,
    Inspect,
    Print,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Impact {
    Silent,
    Read,
    Output,
    Plan,
    Boundary,
}

const NONE: u8 = 0;
const V22: u8 = 1;
const V24: u8 = 2;
const BOTH: u8 = V22 | V24;

#[derive(Clone, Copy)]
pub(super) struct Spec<'a> {
    pub(super) name: &'a str,
    pub(super) form: Form,
    pub(super) impact: Impact,
    argv: u8,
    env: u8,
}

impl Spec<'_> {
    pub(super) fn available(self, in_env: bool) -> bool {
        let supported = if in_env { self.env } else { self.argv };
        supported & BOTH != 0
    }
}

pub(super) fn spec(name: &str) -> Option<Spec<'_>> {
    use Form::*;
    use Impact::*;

    let (name, form, argv, env, impact) = match name {
        "--conditions" | "-C" => ("--conditions", Value, BOTH, BOTH, Boundary),
        "--debug" => (name, Bool, BOTH, NONE, Boundary),
        "--debug-brk" => (name, Bool, BOTH, NONE, Boundary),
        "--experimental-default-type" => (name, Value, V22, V22, Boundary),
        "--experimental-detect-module" => (name, Bool, BOTH, BOTH, Boundary),
        "--experimental-inspector-network-resource" => (name, Bool, BOTH, NONE, Boundary),
        "--experimental-network-inspection" => (name, Bool, BOTH, NONE, Boundary),
        "--es-module-specifier-resolution" | "--experimental-specifier-resolution" => (
            "--experimental-specifier-resolution",
            Flag,
            BOTH,
            BOTH,
            Silent,
        ),
        "--experimental-transform-types" => (name, Bool, BOTH, BOTH, Boundary),
        "--experimental-worker-inspection" => (name, Bool, BOTH, NONE, Boundary),
        "--global-search-paths" => (name, Bool, BOTH, BOTH, Boundary),
        "--input-type" => (name, Value, BOTH, BOTH, Boundary),
        "--inspect-publish-uid" => (name, Value, BOTH, BOTH, Boundary),
        "--node-snapshot" => (name, Bool, BOTH, BOTH, Boundary),
        "--preserve-symlinks" => (name, Bool, BOTH, BOTH, Boundary),
        "--preserve-symlinks-main" => (name, Bool, BOTH, BOTH, Boundary),
        "--require-module" => (name, Bool, V24, V24, Boundary),
        "--experimental-require-module" => ("--require-module", Bool, BOTH, BOTH, Boundary),
        "--strip-types" => (name, Bool, V24, V24, Boundary),
        "--experimental-strip-types" => ("--strip-types", Bool, BOTH, BOTH, Boundary),
        "--cpu-prof" => (name, Bool, BOTH, BOTH, Output),
        "--cpu-prof-dir" => (name, Value, BOTH, BOTH, Output),
        "--cpu-prof-name" => (name, Value, BOTH, BOTH, Output),
        "--diagnostic-dir" => (name, Value, BOTH, BOTH, Output),
        "--heap-prof" => (name, Bool, BOTH, BOTH, Output),
        "--heap-prof-dir" => (name, Value, BOTH, BOTH, Output),
        "--heap-prof-name" => (name, Value, BOTH, BOTH, Output),
        "--heap-snapshot-on-oom" => (name, V8Flag, BOTH, NONE, Output),
        "--heapsnapshot-near-heap-limit" => (name, Value, BOTH, BOTH, Output),
        "--heapsnapshot-signal" => (name, Value, BOTH, BOTH, Output),
        "--localstorage-file" => (name, Value, BOTH, BOTH, Output),
        "--perf-basic-prof" => (name, V8Flag, BOTH, BOTH, Output),
        "--perf-basic-prof-only-functions" => (name, V8Flag, BOTH, BOTH, Output),
        "--perf-prof" => (name, V8Flag, BOTH, BOTH, Output),
        "--perf-prof-unwinding-info" => (name, V8Flag, BOTH, BOTH, Output),
        "--prof" => (name, V8Flag, BOTH, NONE, Output),
        "--redirect-warnings" => (name, Value, BOTH, BOTH, Output),
        "--report-dir" | "--report-directory" => ("--report-dir", Value, BOTH, BOTH, Output),
        "--report-filename" => (name, Value, BOTH, BOTH, Output),
        "--report-on-fatalerror" => (name, Bool, BOTH, BOTH, Output),
        "--report-on-signal" => (name, Bool, BOTH, BOTH, Output),
        "--report-uncaught-exception" => (name, Bool, BOTH, BOTH, Output),
        "--test-reporter-destination" => (name, Value, BOTH, BOTH, Output),
        "--test-rerun-failures" => (name, Value, V24, V24, Output),
        "--tls-keylog" => (name, Value, BOTH, BOTH, Output),
        "--trace-event-categories" => (name, Value, BOTH, BOTH, Output),
        "--trace-event-file-pattern" => (name, Value, BOTH, BOTH, Output),
        "--trace-events-enabled" => (name, Flag, BOTH, BOTH, Output),
        "--build-snapshot" => (name, Bool, BOTH, NONE, Plan),
        "--build-snapshot-config" => (name, Value, BOTH, NONE, Plan),
        "--check" | "-c" => ("--check", Bool, BOTH, NONE, Plan),
        "--completion-bash" => (name, Bool, BOTH, NONE, Plan),
        "--entry-url" => (name, Bool, BOTH, BOTH, Plan),
        "--env-file" => (name, Value, BOTH, NONE, Plan),
        "--env-file-if-exists" => (name, Value, BOTH, NONE, Plan),
        "--eval" | "-e" => ("--eval", Value, BOTH, NONE, Plan),
        "--experimental-config-file" => (name, Value, BOTH, NONE, Plan),
        "--experimental-default-config-file" => (name, Bool, BOTH, NONE, Plan),
        "--experimental-loader" | "--loader" => ("--experimental-loader", Value, BOTH, BOTH, Plan),
        "--experimental-sea-config" => (name, Value, BOTH, NONE, Plan),
        "--experimental-test-coverage" => (name, Bool, BOTH, NONE, Plan),
        "--help" | "-h" => ("--help", Bool, BOTH, NONE, Plan),
        "--import" => (name, Value, BOTH, BOTH, Plan),
        "--inspect" => (name, Inspect, BOTH, BOTH, Plan),
        "--inspect-brk" => (name, Inspect, BOTH, BOTH, Plan),
        "--inspect-brk-node" => (name, Inspect, BOTH, NONE, Plan),
        "--debug-port" | "--inspect-port" => ("--inspect-port", Value, BOTH, BOTH, Plan),
        "--inspect-wait" => (name, Inspect, BOTH, BOTH, Plan),
        "--interactive" | "-i" => ("--interactive", Bool, BOTH, NONE, Plan),
        "--print" | "-p" => ("--print", Print, BOTH, NONE, Plan),
        "--prof-process" => (name, Bool, BOTH, NONE, Plan),
        "--require" | "-r" => ("--require", Value, BOTH, BOTH, Plan),
        // Current Node 24 lists scripts when the value is empty. Older
        // releases reject that form before launching a program.
        "--run" => (name, OptionalValue, BOTH, NONE, Plan),
        "--snapshot-blob" => (name, Value, BOTH, BOTH, Plan),
        "--test" => (name, Bool, BOTH, NONE, Plan),
        "--test-global-setup" => (name, Value, V24, V24, Plan),
        "--test-reporter" => (name, Value, BOTH, BOTH, Plan),
        "--test-update-snapshots" => (name, Bool, BOTH, NONE, Plan),
        "--use-env-proxy" => (name, Bool, BOTH, BOTH, Plan),
        "--v8-options" => (name, Bool, BOTH, NONE, Plan),
        "--version" | "-v" => ("--version", Bool, BOTH, NONE, Plan),
        "--watch" => (name, Bool, BOTH, BOTH, Plan),
        "--watch-path" => (name, Value, BOTH, BOTH, Plan),
        "-pe" => (name, Value, BOTH, NONE, Plan),
        "--experimental-package-map" => (name, Value, V24, V24, Read),
        "--icu-data-dir" => (name, Value, BOTH, BOTH, Read),
        "--openssl-config" => (name, Value, BOTH, BOTH, Read),
        "--experimental-async-context-frame" | "--trace-atomics-wait" => {
            (name, Bool, V22, V22, Silent)
        }
        "--experimental-storage-inspection" => (name, Bool, V24, NONE, Silent),
        "--allow-inspector"
        | "--allow-openssl-store"
        | "--async-context-frame"
        | "--enable-fips-indicator-events"
        | "--experimental-import-text"
        | "--experimental-quic"
        | "--experimental-stream-iter"
        | "--permission-audit"
        | "--test-randomize" => (name, Bool, V24, V24, Silent),
        "--experimental-test-module-mocks" | "--test-force-exit" => {
            (name, Bool, BOTH, NONE, Silent)
        }
        "--addons"
        | "--allow-addons"
        | "--allow-child-process"
        | "--allow-wasi"
        | "--allow-worker"
        | "--deprecation"
        | "--disable-sigusr1"
        | "--disable-wasm-trap-handler"
        | "--enable-fips"
        | "--enable-source-maps"
        | "--experimental-addon-modules"
        | "--experimental-eventsource"
        | "--experimental-fetch"
        | "--experimental-global-customevent"
        | "--experimental-global-navigator"
        | "--experimental-global-webcrypto"
        | "--experimental-import-meta-resolve"
        | "--experimental-print-required-tla"
        | "--experimental-repl-await"
        | "--experimental-shadow-realm"
        | "--experimental-sqlite"
        | "--experimental-vm-modules"
        | "--experimental-websocket"
        | "--experimental-webstorage"
        | "--extra-info-on-fatal-exception"
        | "--force-async-hooks-checks"
        | "--force-context-aware"
        | "--force-fips"
        | "--force-node-api-uncaught-exceptions-policy"
        | "--frozen-intrinsics"
        | "--insecure-http-parser"
        | "--network-family-autoselection"
        | "--openssl-legacy-provider"
        | "--openssl-shared-config"
        | "--pending-deprecation"
        | "--permission"
        | "--report-compact"
        | "--report-exclude-env"
        | "--report-exclude-network"
        | "--test-only"
        | "--throw-deprecation"
        | "--tls-max-v1.2"
        | "--tls-max-v1.3"
        | "--tls-min-v1.0"
        | "--tls-min-v1.1"
        | "--tls-min-v1.2"
        | "--tls-min-v1.3"
        | "--trace-deprecation"
        | "--trace-env"
        | "--trace-env-js-stack"
        | "--trace-env-native-stack"
        | "--trace-exit"
        | "--trace-sigint"
        | "--trace-sync-io"
        | "--trace-tls"
        | "--trace-uncaught"
        | "--trace-warnings"
        | "--track-heap-objects"
        | "--use-bundled-ca"
        | "--use-openssl-ca"
        | "--use-system-ca"
        | "--warnings"
        | "--watch-preserve-output"
        | "--zero-fill-buffers" => (name, Bool, BOTH, BOTH, Silent),
        "--experimental-abortcontroller"
        | "--experimental-json-modules"
        | "--experimental-modules"
        | "--experimental-top-level-await"
        | "--experimental-wasi-unstable-preview1"
        | "--http-parser"
        | "--napi-modules"
        | "--node-memory-debug" => (name, Flag, BOTH, BOTH, Silent),
        "--huge-max-old-generation-size" => (name, V8Flag, V22, V22, Silent),
        "--harmony" | "--harmony-shadow-realm" => (name, V8Flag, BOTH, NONE, Silent),
        "--abort-on-uncaught-exception"
        | "--disallow-code-generation-from-strings"
        | "--enable-etw-stack-walking"
        | "--expose-gc"
        | "--interpreted-frames-native-stack"
        | "--jitless" => (name, V8Flag, BOTH, BOTH, Silent),
        "--max-heap-size" => (name, V8Value, V24, V24, Silent),
        "--max-old-space-size" | "--max-semi-space-size" => (name, V8Value, BOTH, BOTH, Silent),
        "--experimental-test-tag-filter" => (name, Value, V24, NONE, Silent),
        "--test-isolation" | "--test-random-seed" => (name, Value, V24, V24, Silent),
        "--test-concurrency" | "--test-timeout" => (name, Value, BOTH, NONE, Silent),
        "--allow-fs-read"
        | "--allow-fs-write"
        | "--cpu-prof-interval"
        | "--disable-proto"
        | "--disable-warning"
        | "--dns-result-order"
        | "--heap-prof-interval"
        | "--max-http-header-size"
        | "--max-old-space-size-percentage"
        | "--network-family-autoselection-attempt-timeout"
        | "--report-signal"
        | "--secure-heap"
        | "--secure-heap-min"
        | "--stack-trace-limit"
        | "--test-coverage-branches"
        | "--test-coverage-exclude"
        | "--test-coverage-functions"
        | "--test-coverage-include"
        | "--test-coverage-lines"
        | "--test-name-pattern"
        | "--test-shard"
        | "--test-skip-pattern"
        | "--title"
        | "--tls-cipher-list"
        | "--trace-require-module"
        | "--unhandled-rejections"
        | "--use-largepages"
        | "--v8-pool-size"
        | "--watch-kill-signal" => (name, Value, BOTH, BOTH, Silent),
        "--enable-network-family-autoselection" => {
            ("--network-family-autoselection", Bool, BOTH, BOTH, Silent)
        }
        "--experimental-permission" => ("--permission", Bool, V22, V22, Silent),
        "--security-revert" | "--security-reverts" => {
            ("--security-revert", Value, BOTH, NONE, Silent)
        }
        "--experimental-test-isolation" => ("--test-isolation", Value, BOTH, V24, Silent),
        _ => return None,
    };
    Some(Spec {
        name,
        form,
        argv,
        env,
        impact,
    })
}
