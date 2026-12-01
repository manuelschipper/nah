use std::collections::BTreeSet;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ExecutionEdgeKind, ExecutionPhase, PathPlatform, ProvenanceRef, ResourceExpr, ResourceIdentity,
    Subject,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::strip_literal_prefix;
use crate::models::common::{
    arg_effect, code_execution, file_code_execution, operand_effect, program_input_attrs,
};
use crate::models::registry::launcher::LauncherArgument;
use crate::nest::{SourceResolution, Transition};
use crate::value::{unresolved_resource, url_endpoint_resource};
use crate::word::{Word, WordPart};
use crate::{SourcePurpose, SourceRefusal, UnavailableReason};

use super::super::{node_script, node_script_with_argv};
use super::{Impact, OptionUse, Parsed, select_module};

pub(super) fn startup_files(builder: &mut PlanBuilder, ctx: &InvocationCtx, model: ProvenanceRef) {
    // Dotenv stops at a literal --, but scans past the first operand. The
    // config reader searches the entire original argv and selects its first
    // explicit config, or node.config.json when the default flag is present.
    let mut dotenv = true;
    let mut older_config = None;
    let mut default_config = None;
    let mut current_config = None;
    for (index, word) in ctx.argv.iter().enumerate().skip(1) {
        if word.as_literal() == Some("--") {
            dotenv = false;
            continue;
        }
        let prefix = word.literal_prefix();
        let (name, eq) = prefix
            .split_once('=')
            .map_or((prefix, false), |(name, _)| (name, true));
        let value = || {
            if eq {
                Some(LauncherArgument {
                    index: index as u32,
                    word: strip_literal_prefix(word, name.len() + 1),
                })
            } else if word.as_literal().is_some() {
                ctx.argv.get(index + 1).map(|word| LauncherArgument {
                    index: (index + 1) as u32,
                    word: word.clone(),
                })
            } else {
                None
            }
        };
        match name {
            "--env-file" | "--env-file-if-exists" if dotenv => {
                if let Some(path) = value() {
                    path_effect(builder, ctx, model, &path, "filesystem.read");
                    gap(
                        builder,
                        model,
                        name,
                        "environment file may supply startup options",
                        &["environment", "process"],
                    );
                }
            }
            "--experimental-config-file" => {
                if older_config.is_none() {
                    older_config = value();
                }
                current_config = if eq {
                    value()
                } else {
                    Some(default_config_argument(index))
                };
            }
            "--experimental-default-config-file" => {
                let arg = default_config_argument(index);
                default_config = Some(arg.clone());
                if !eq {
                    current_config = Some(arg);
                }
            }
            _ => {}
        }
    }
    let older_config = older_config.or(default_config);
    let differs =
        older_config.as_ref().map(|arg| &arg.word) != current_config.as_ref().map(|arg| &arg.word);
    for config in older_config
        .iter()
        .chain(current_config.iter().filter(|_| differs))
    {
        path_effect(builder, ctx, model, config, "filesystem.read");
    }
    if older_config.is_some() || current_config.is_some() {
        gap(
            builder,
            model,
            "--experimental-config-file",
            "configuration may supply startup options",
            &["environment", "process"],
        );
    }
}

fn default_config_argument(index: usize) -> LauncherArgument {
    LauncherArgument {
        index: index as u32,
        word: Word::literal("node.config.json"),
    }
}

pub(super) fn snapshot_or_sea(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    parsed: &Parsed,
) -> bool {
    if let Some(config) = parsed.value("--experimental-sea-config") {
        if let Some(document) = config_document(builder, ctx, model, config) {
            if let Some(main) = document["main"].as_str() {
                let main = LauncherArgument {
                    index: config.index,
                    word: Word::literal(main),
                };
                if document["useSnapshot"].as_bool() == Some(true) {
                    node_script_with_argv(
                        builder,
                        ctx,
                        model,
                        main.index as usize,
                        &main.word,
                        std::iter::once((main.index as usize, &main.word)),
                    );
                } else {
                    path_effect(builder, ctx, model, &main, "filesystem.read");
                }
            }
            if let Some(output) = document["output"].as_str() {
                path_effect(
                    builder,
                    ctx,
                    model,
                    &LauncherArgument {
                        index: config.index,
                        word: Word::literal(output),
                    },
                    "filesystem.write",
                );
            }
            if let Some(assets) = document["assets"].as_object() {
                for path in assets.values().filter_map(serde_json::Value::as_str) {
                    path_effect(
                        builder,
                        ctx,
                        model,
                        &LauncherArgument {
                            index: config.index,
                            word: Word::literal(path),
                        },
                        "filesystem.read",
                    );
                }
            }
        } else {
            gap(
                builder,
                model,
                "--experimental-sea-config",
                "SEA entry, assets and output depend on the configuration contents",
                &["filesystem", "process"],
            );
        }
        return true;
    }

    let blob = parsed.value("--snapshot-blob");
    if parsed.enabled_by("--build-snapshot", &["--build-snapshot-config"]) {
        if let Some(config) = parsed.value("--build-snapshot-config") {
            if let Some(document) = config_document(builder, ctx, model, config)
                && let Some(script) = document["builder"].as_str()
            {
                let script = Word::literal(script);
                node_script_with_argv(
                    builder,
                    ctx,
                    model,
                    config.index as usize,
                    &script,
                    std::iter::once((config.index as usize, &script))
                        .chain(ctx.argv.iter().enumerate().skip(parsed.operand)),
                );
            } else {
                gap(
                    builder,
                    model,
                    "--build-snapshot-config",
                    "builder script depends on the configuration contents",
                    &["filesystem", "process"],
                );
            }
        } else if let Some(script) = ctx.argv.get(parsed.operand) {
            node_script(builder, ctx, model, parsed.operand, script);
        } else {
            builder.argument_rejection(model, "--build-snapshot requires a builder script");
            return true;
        }
        let default = LauncherArgument {
            index: 0,
            word: Word::literal("snapshot.blob"),
        };
        path_effect(
            builder,
            ctx,
            model,
            blob.unwrap_or(&default),
            "filesystem.write",
        );
        return true;
    }
    if let Some(blob) = blob {
        path_effect(builder, ctx, model, blob, "filesystem.read");
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model,
            Some(blob.index),
            "file",
            Default::default(),
        );
        gap(
            builder,
            model,
            "--snapshot-blob",
            "a deserialized main may run in place of the script",
            &["process"],
        );
    }
    false
}

fn config_document(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    input: &LauncherArgument,
) -> Option<serde_json::Value> {
    path_effect(builder, ctx, model, input, "filesystem.read");
    let path = ctx.script_operand_path(&input.word)?;
    match ctx.resolve_source_operand(builder, &path, SourcePurpose::InvocationInput) {
        SourceResolution::Source { source, .. } => serde_json::from_str(&source).ok(),
        _ => None,
    }
}

pub(super) fn runtime(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    parsed: &Parsed,
) {
    let mut handled = BTreeSet::new();
    for entry in parsed.options.iter().rev() {
        match entry.impact {
            Impact::Read if handled.insert(&entry.name) => {
                if let Some(path) = &entry.value {
                    path_effect(builder, ctx, model, path, "filesystem.read");
                }
            }
            Impact::Boundary if handled.insert(&entry.name) => {
                if entry.name == "--input-type"
                    && entry.value.as_ref().and_then(|arg| arg.word.as_literal())
                        == Some("commonjs")
                {
                    // The JavaScript effect model already handles CommonJS inputs.
                    continue;
                }
                gap(
                    builder,
                    model,
                    &entry.spelling,
                    "its runtime behavior is not modeled",
                    &["filesystem", "process"],
                );
            }
            _ => {}
        }
    }
    // Node opens the diagnostic directory spelling itself for warning output,
    // before consulting --redirect-warnings (lib/internal/process/warning.js).
    if parsed.last("--warnings").is_none_or(|arg| arg.enabled)
        && let Some(path) = parsed
            .value("--diagnostic-dir")
            .or_else(|| parsed.value("--redirect-warnings"))
    {
        path_effect(builder, ctx, model, path, "filesystem.write");
    }
    if let Some(path) = parsed.value("--localstorage-file")
        && parsed
            .last("--experimental-webstorage")
            .is_none_or(|arg| arg.enabled)
    {
        path_effect(builder, ctx, model, path, "filesystem.read");
        path_effect(builder, ctx, model, path, "filesystem.write");
    }
    if let Some(path) = parsed.value("--tls-keylog") {
        path_effect(builder, ctx, model, path, "filesystem.write");
    }

    for (enable, directory, filename, default) in [
        (
            "--cpu-prof",
            "--cpu-prof-dir",
            "--cpu-prof-name",
            "CPU.*.cpuprofile",
        ),
        (
            "--heap-prof",
            "--heap-prof-dir",
            "--heap-prof-name",
            "Heap.*.heapprofile",
        ),
    ] {
        if parsed.enabled(enable) {
            let name = parsed.value(filename);
            // Node expands this placeholder in CPU profile names. Heap
            // profile names and the target directory keep their literal bytes.
            let template = name.filter(|_| enable == "--cpu-prof").and_then(|arg| {
                let name = arg.word.as_literal()?;
                name.contains("${pid}").then(|| LauncherArgument {
                    index: arg.index,
                    word: Word::new(vec![WordPart::Glob(
                        crate::paths::escape_fs_glob_path(name).replace("${pid}", "*"),
                    )]),
                })
            });
            output(
                builder,
                ctx,
                model,
                parsed
                    .value(directory)
                    .or_else(|| parsed.value("--diagnostic-dir")),
                template.as_ref().or(name),
                default,
            );
        }
    }
    if parsed
        .value("--heapsnapshot-near-heap-limit")
        .is_some_and(|value| value.word.as_literal() != Some("0"))
        || parsed.value("--heapsnapshot-signal").is_some()
    {
        output(
            builder,
            ctx,
            model,
            parsed.value("--diagnostic-dir"),
            None,
            "Heap.*.heapsnapshot",
        );
    }
    if parsed.enabled("--heap-snapshot-on-oom") {
        output(builder, ctx, model, None, None, "v8-heap-*.heapsnapshot");
    }
    let report_directory = parsed.value("--report-dir");
    let report_filename = parsed.value("--report-filename");
    if (report_directory.is_some()
        || report_filename.is_some()
        || [
            "--report-on-fatalerror",
            "--report-on-signal",
            "--report-uncaught-exception",
        ]
        .into_iter()
        .any(|name| parsed.enabled(name)))
        && !report_filename
            .is_some_and(|arg| matches!(arg.word.as_literal(), Some("stdout" | "stderr")))
    {
        output(
            builder,
            ctx,
            model,
            report_directory,
            report_filename,
            "report.*.json",
        );
    }

    let trace = parsed.options.iter().rev().find(|item| {
        matches!(
            item.name.as_str(),
            "--trace-event-categories" | "--trace-events-enabled"
        )
    });
    if trace.is_some_and(|item| {
        item.value
            .as_ref()
            .is_none_or(|arg| arg.word.as_literal() != Some(""))
    }) {
        let pattern = parsed.value("--trace-event-file-pattern");
        if let Some(arg) = pattern {
            if let Some(path) = arg.word.as_literal() {
                let word = if path.contains("${pid}") || path.contains("${rotation}") {
                    let pattern = crate::paths::escape_fs_glob_path(path)
                        .replace("${pid}", "*")
                        .replace("${rotation}", "*");
                    Word::new(vec![WordPart::Glob(pattern)])
                } else {
                    Word::literal(path)
                };
                path_effect(
                    builder,
                    ctx,
                    model,
                    &LauncherArgument {
                        index: arg.index,
                        word,
                    },
                    "filesystem.write",
                );
            } else {
                path_effect(builder, ctx, model, arg, "filesystem.write");
                gap(
                    builder,
                    model,
                    "--trace-event-file-pattern",
                    "the generated trace filename is unresolved",
                    &["filesystem"],
                );
            }
        } else {
            output(builder, ctx, model, None, None, "node_trace.*.log");
        }
    }
    for (name, pattern) in [
        ("--prof", "isolate-*-v8.log"),
        ("--perf-basic-prof", "/tmp/perf-*.map"),
        ("--perf-basic-prof-only-functions", "/tmp/perf-*.map"),
        ("--perf-prof", "jit-*.dump"),
    ] {
        if parsed.enabled(name) {
            output(builder, ctx, model, None, None, pattern);
        }
    }
    if parsed.enabled("--perf-prof-unwinding-info") {
        gap(
            builder,
            model,
            "--perf-prof-unwinding-info",
            "V8 may emit platform-specific profiling records",
            &["filesystem"],
        );
    }

    if parsed.enabled_by("--watch", &["--watch-path"]) {
        for path in parsed
            .options
            .iter()
            .filter(|entry| entry.name == "--watch-path")
            .filter_map(|entry| entry.value.as_ref())
        {
            path_effect(builder, ctx, model, path, "filesystem.read");
        }

        if parsed.operand == ctx.argv.len() && !parsed.enabled("--test") {
            builder.argument_rejection(model, "--watch requires a script");
        } else {
            gap(
                builder,
                model,
                if parsed.value("--watch-path").is_some() {
                    "--watch-path"
                } else {
                    "--watch"
                },
                "files changed later can restart Node",
                &["filesystem", "process"],
            );
        }
    }
    if let Some(ResourceExpr::Literal { value }) = ctx.environment_value("NODE_V8_COVERAGE")
        && !value.is_empty()
    {
        let directory = LauncherArgument {
            index: 0,
            word: Word::literal(value),
        };
        output(
            builder,
            ctx,
            model,
            Some(&directory),
            None,
            "coverage-*.json",
        );
    }
    network(builder, ctx, model, parsed);
}

pub(super) fn conditional_test_options(
    builder: &mut PlanBuilder,
    model: ProvenanceRef,
    parsed: &Parsed,
) {
    for option in [
        "--test-global-setup",
        "--test-reporter",
        "--test-reporter-destination",
        "--test-rerun-failures",
        "--test-update-snapshots",
        "--experimental-test-coverage",
    ] {
        if parsed.enabled(option) {
            gap(
                builder,
                model,
                option,
                "takes effect if program code starts the node:test harness",
                &["filesystem", "process"],
            );
        }
    }
}

fn test_options(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    parsed: &Parsed,
) {
    for entry in &parsed.options {
        let Some(value) = &entry.value else { continue };
        match entry.name.as_str() {
            "--test-reporter-destination"
                if !matches!(value.word.as_literal(), Some("stdout" | "stderr")) =>
            {
                path_effect(builder, ctx, model, value, "filesystem.write");
            }
            "--test-reporter"
                if !matches!(
                    value.word.as_literal(),
                    Some("dot" | "junit" | "lcov" | "spec" | "tap" | "v8-serializer")
                ) =>
            {
                select_module(builder, ctx, model, entry, value, ExecutionPhase::Preload);
            }
            _ => {}
        }
    }
    if let Some(path) = parsed.value("--test-rerun-failures") {
        path_effect(builder, ctx, model, path, "filesystem.read");
        path_effect(builder, ctx, model, path, "filesystem.write");
    }
    if let Some(setup) = parsed.last("--test-global-setup")
        && let Some(value) = &setup.value
    {
        select_module(builder, ctx, model, setup, value, ExecutionPhase::Preload);
    }
    if parsed.enabled("--test-update-snapshots") {
        gap(
            builder,
            model,
            "--test-update-snapshots",
            "snapshot files are selected by the tests",
            &["filesystem"],
        );
    }
    if parsed.enabled("--experimental-test-coverage") {
        gap(
            builder,
            model,
            "--experimental-test-coverage",
            "the test runner collects coverage in its temporary directory",
            &["filesystem"],
        );
    }
}

pub(super) fn tests(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    parsed: &Parsed,
) {
    test_options(builder, ctx, model, parsed);
    let isolated = parsed
        .value("--test-isolation")
        .is_none_or(|arg| arg.word.as_literal() != Some("none"));
    if parsed.operand == ctx.argv.len() {
        // Node's default test globs from internal/test_runner/utils.js.
        let mut extensions = vec!["js", "mjs", "cjs"];
        if parsed.last("--strip-types").is_none_or(|arg| arg.enabled) {
            extensions.extend(["ts", "mts", "cts"]);
        }
        let patterns = extensions
            .into_iter()
            .flat_map(|extension| {
                ["**/test", "**/test/**/*", "**/test-*", "**/*[._-]test"]
                    .map(|name| Word::new(vec![WordPart::Glob(format!("{name}.{extension}"))]))
            })
            .collect();
        test_selection(
            builder,
            ctx,
            model,
            parsed.last("--test").unwrap().index,
            &Word::new(vec![WordPart::Union(patterns)]),
        );
    }
    for (index, script) in ctx.argv.iter().enumerate().skip(parsed.operand) {
        if let Some(pattern) = script
            .as_literal()
            .filter(|word| word.contains(['*', '?', '[', '{']))
        {
            let word = if pattern.contains('{') {
                // The engine's filesystem glob grammar does not expand braces.
                Word::new(vec![WordPart::Unknown])
            } else {
                Word::new(vec![WordPart::Glob(pattern.into())])
            };
            test_selection(builder, ctx, model, index as u32, &word);
        } else {
            // Process isolation launches each test with only its own file in
            // argv. In-process tests share the test runner's original operands.
            let explicit_file = isolated.then_some((index, script));
            let tail = if isolated {
                ctx.argv.len()
            } else {
                parsed.operand
            };
            node_script_with_argv(
                builder,
                ctx,
                model,
                index,
                script,
                explicit_file
                    .into_iter()
                    .chain(ctx.argv.iter().enumerate().skip(tail)),
            );
        }
    }
}

fn test_selection(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    index: u32,
    selection: &Word,
) {
    let read = operand_effect(
        builder,
        ctx,
        model,
        index,
        selection,
        "filesystem.read",
        program_input_attrs(),
    );
    file_code_execution(builder, ctx, model, read);
    gap(
        builder,
        model,
        "--test",
        "matching test filenames and their execution are unresolved",
        &["filesystem", "process"],
    );
}

pub(super) fn package_task(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    run: &OptionUse,
) {
    let name = run.value.as_ref().map(|arg| arg.word.as_literal());
    let listing = matches!(name, None | Some(Some("")));
    let Some((origin, manifest)) = package_task_manifest(builder, ctx, model, run.index, listing)
    else {
        return;
    };
    if listing {
        return;
    }
    let Some(Some(name)) = name else {
        gap(
            builder,
            model,
            "--run",
            "script name is unresolved",
            &["process"],
        );
        return;
    };
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&manifest) else {
        return;
    };
    let Some(source) = manifest["scripts"]
        .get(name)
        .and_then(serde_json::Value::as_str)
    else {
        return;
    };
    let tail = ctx
        .argv
        .iter()
        .position(|word| word.as_literal() == Some("--"))
        .map_or(&[][..], |separator| &ctx.argv[separator + 1..]);
    let windows = ctx.nest.path_platform == PathPlatform::Windows;
    let mut source = source.to_owned();
    for arg in tail {
        let Some(arg) = arg
            .as_literal()
            .filter(|arg| !windows && !arg.contains('\''))
        else {
            gap(
                builder,
                model,
                "--run",
                "shell-escaped script arguments are unresolved",
                &["filesystem", "network", "process"],
            );
            return;
        };
        source.push(' ');
        source.push_str(&crate::operand::quote_shell_operand(arg));
    }
    let cwd = crate::paths::parent_dir(&origin);
    let cwd_resource = crate::paths::resolve_fs_word_with_cwd_on_platform(
        &Word::literal(&cwd),
        None,
        ctx.nest.path_platform,
    );
    let argv = if windows {
        match ctx.environment_value("COMSPEC") {
            Some(ResourceExpr::Literal { value })
                if value.to_ascii_lowercase().ends_with("cmd.exe") =>
            {
                vec![
                    value,
                    "/d".into(),
                    "/s".into(),
                    "/c".into(),
                    format!("\"{source}\""),
                ]
            }
            _ => {
                gap(
                    builder,
                    model,
                    "--run",
                    "Windows script shell is unresolved",
                    &["filesystem", "network", "process"],
                );
                return;
            }
        }
    } else {
        vec!["/bin/sh".into(), "-c".into(), source]
    };
    gap(
        builder,
        model,
        "--run",
        "ancestor node_modules/.bin entries in the script search path are unresolved",
        &["process"],
    );
    let argument = crate::models::common::arg_node(builder, ctx, run.index);
    let literal = |value: &str| {
        Some(ResourceExpr::Literal {
            value: value.into(),
        })
    };
    let environment = [
        ("NODE_RUN_SCRIPT_NAME".into(), literal(name)),
        ("NODE_RUN_PACKAGE_JSON_PATH".into(), literal(&origin)),
    ]
    .into();
    let absolute_cwd = effinterp_proto::is_absolute_path(&cwd, ctx.nest.path_platform);
    ctx.nest.nest(
        builder,
        Transition::file(Subject::Exec {
            argv,
            cwd: absolute_cwd.then(|| cwd.clone()),
            context: Default::default(),
        })
        .origin(origin)
        .kind(ExecutionEdgeKind::PackageScript)
        .source_cwd(Some(&cwd))
        .runtime_cwd(Some(&cwd))
        .cwd(cwd_resource, None)
        .environment(environment, Default::default(), Default::default()),
        &[model, argument],
        ctx.depth,
    );
}

fn package_task_manifest(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    index: u32,
    listing: bool,
) -> Option<(String, String)> {
    let mut operand = "package.json".to_string();
    loop {
        let location = crate::paths::join_source_path(ctx.runtime_cwd, &operand);
        let parent_operand = format!("../{operand}");
        if let Some((_, path)) = &location {
            if path.starts_with("../") {
                break;
            }
            // The native search stops before the filesystem root. At the
            // root, normalizing another ../ leaves the candidate unchanged.
            if crate::paths::is_absolute(path)
                && crate::paths::join_file(ctx.runtime_cwd, &parent_operand).as_ref() == Some(path)
            {
                return None;
            }
        }
        operand_effect(
            builder,
            ctx,
            model,
            index,
            &Word::literal(&operand),
            "filesystem.read",
            program_input_attrs(),
        );
        let Some((namespace, path)) = location else {
            break;
        };
        match ctx.nest.resolve_data_file(builder, &path, namespace) {
            SourceResolution::Source { source, .. } if source.is_empty() => {}
            SourceResolution::Source { origin, source } => return Some((origin, source)),
            SourceResolution::UnsupportedEncoding => return None,
            SourceResolution::Refused(SourceRefusal::Unavailable(
                UnavailableReason::Missing | UnavailableReason::NotAFile,
            )) => {}
            _ => break,
        }
        operand = parent_operand;
    }
    gap(
        builder,
        model,
        "--run",
        "nearest package.json is unresolved",
        if listing {
            &["filesystem"]
        } else {
            &["filesystem", "process"]
        },
    );
    None
}

pub(super) fn process_profile(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    parsed: &Parsed,
) {
    if ctx.argv.len() > parsed.operand {
        let index = ctx.argv.len() - 1;
        operand_effect(
            builder,
            ctx,
            model,
            index as u32,
            &ctx.argv[index],
            "filesystem.read",
            Default::default(),
        );
    }
}

fn network(builder: &mut PlanBuilder, ctx: &InvocationCtx, model: ProvenanceRef, parsed: &Parsed) {
    let inspector = parsed
        .options
        .iter()
        .rev()
        .find(|item| match item.name.as_str() {
            "--inspect" => true,
            "--inspect-brk" | "--inspect-brk-node" | "--inspect-wait" => item.enabled,
            _ => false,
        })
        .filter(|item| item.enabled);
    if let Some(inspector) = inspector {
        let mut endpoint = ResourceIdentity::NetworkEndpoint {
            host: "127.0.0.1".into(),
            scheme: Some("ws".into()),
            port: Some(9229),
            path: None,
        };
        let mut unresolved = false;
        for arg in parsed
            .options
            .iter()
            .filter(|item| {
                matches!(
                    item.name.as_str(),
                    "--inspect-port"
                        | "--inspect"
                        | "--inspect-brk"
                        | "--inspect-brk-node"
                        | "--inspect-wait"
                )
            })
            .filter_map(|item| item.value.as_ref())
        {
            if let Some(value) = arg.word.as_literal() {
                if let Some(identity) = inspector_address(&endpoint, value) {
                    endpoint = identity;
                } else {
                    unresolved = true;
                }
            } else {
                unresolved = true;
            }
        }
        let endpoint = if unresolved {
            unresolved_resource("network")
        } else {
            ResourceExpr::Concrete { identity: endpoint }
        };
        arg_effect(
            builder,
            ctx,
            model,
            if inspector.in_env { 0 } else { inspector.index },
            "network.listen",
            endpoint,
            Default::default(),
        );
    }
    let proxy = parsed.last("--use-env-proxy").map(|arg| arg.enabled).unwrap_or_else(|| {
        matches!(ctx.environment_value("NODE_USE_ENV_PROXY"), Some(ResourceExpr::Literal { value }) if value == "1")
    });
    if proxy {
        for (lower, upper) in [("http_proxy", "HTTP_PROXY"), ("https_proxy", "HTTPS_PROXY")] {
            let value = ctx
                .environment_value(lower)
                .filter(
                    |value| !matches!(value, ResourceExpr::Literal { value } if value.is_empty()),
                )
                .or_else(|| ctx.environment_value(upper));
            if let Some(value) = value {
                let endpoint = match value {
                    ResourceExpr::Literal { value } if value.is_empty() => continue,
                    ResourceExpr::Literal { value } => url_endpoint_resource(&value),
                    _ => unresolved_resource("network"),
                };
                arg_effect(
                    builder,
                    ctx,
                    model,
                    0,
                    "network.connect",
                    endpoint,
                    Default::default(),
                );
            }
        }
    }
}

fn inspector_address(prior: &ResourceIdentity, value: &str) -> Option<ResourceIdentity> {
    let ResourceIdentity::NetworkEndpoint { host, .. } = prior else {
        return None;
    };
    let (name, port) = if value.bytes().all(|byte| byte.is_ascii_digit()) {
        (host.as_str(), value.parse::<u16>().ok()?)
    } else if value.starts_with('[') && value.ends_with(']') {
        (value.trim_matches(['[', ']']), 9229)
    } else if let Some((name, port)) = value.rsplit_once(':') {
        let name = if name.is_empty() { host } else { name };
        (name.trim_matches(['[', ']']), port.parse().ok()?)
    } else {
        (value, 9229)
    };
    Some(ResourceIdentity::NetworkEndpoint {
        host: name.into(),
        scheme: Some("ws".into()),
        port: Some(port),
        path: None,
    })
}

fn output(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    directory: Option<&LauncherArgument>,
    file: Option<&LauncherArgument>,
    pattern: &str,
) {
    let index = file.or(directory).map_or(0, |arg| arg.index);
    let mut word = file.map_or_else(
        || Word::new(vec![WordPart::Glob(pattern.into())]),
        |file| file.word.clone(),
    );
    if let Some(dir) = directory {
        let prefix = dir.word.as_literal().map(|path| path.trim_end_matches('/'));
        word = match (prefix, word.parts.as_slice()) {
            (Some(dir), [WordPart::Glob(pattern)]) => Word::new(vec![WordPart::Glob(format!(
                "{}/{pattern}",
                crate::paths::escape_fs_glob_path(dir)
            ))]),
            (Some(dir), [WordPart::Literal(name)]) => Word::literal(format!("{dir}/{name}")),
            _ => Word::new(vec![WordPart::Unknown]),
        };
    }
    path_effect(
        builder,
        ctx,
        model,
        &LauncherArgument { index, word },
        "filesystem.write",
    );
}

fn path_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    path: &LauncherArgument,
    operation: &str,
) {
    operand_effect(
        builder,
        ctx,
        model,
        path.index.min((ctx.argv.len() - 1) as u32),
        &path.word,
        operation,
        Default::default(),
    );
}

pub(super) fn gap(
    builder: &mut PlanBuilder,
    model: ProvenanceRef,
    option: &str,
    detail: &str,
    domains: &[&str],
) {
    builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::MODEL_COVERAGE,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: domains.iter().map(|domain| Domain::new(*domain)).collect(),
            provenance: vec![model],
            limit: None,
            detail: Some(format!("node {option}: {detail}")),
        },
        CoverageLevel::Partial,
    );
}
