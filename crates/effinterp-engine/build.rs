// Build scripts run on the host at build time: the workspace's pure-crate
// lint rules describe runtime crates, not the generator that feeds them.
#![allow(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::{Path, PathBuf};

use effinterp_model_schema::{
    BehaviorDeclaration, COMPILER_SCHEMA_V2, CallableTargetDeclaration, CommandDeclaration,
    Declaration, DeclarationDocument, LifecycleDeclaration, LifecycleLanguage, ProgramCapability,
    ProgramModel, ProgramRoleDeclaration, ProgramRoleKind, SubcommandDeclaration,
    declaration_digest, validate_bundled_document,
};

#[path = "build/option_catalogues.rs"]
mod option_catalogues;

// Homebrew formula binaries intersected with the command catalog. Existing
// owners for gawk, gmake and gtar take precedence over the base name.
const HOMEBREW_GNU_NAMES: &[(&str, &str)] = &[
    // coreutils
    ("gb2sum", "b2sum"),
    ("gbase32", "base32"),
    ("gbase64", "base64"),
    ("gbasename", "basename"),
    ("gcat", "cat"),
    ("gchgrp", "chgrp"),
    ("gchmod", "chmod"),
    ("gchown", "chown"),
    ("gchroot", "chroot"),
    ("gcksum", "cksum"),
    ("gcomm", "comm"),
    ("gcp", "cp"),
    ("gcut", "cut"),
    ("gdate", "date"),
    ("gdd", "dd"),
    ("gdf", "df"),
    ("gdirname", "dirname"),
    ("gdu", "du"),
    ("genv", "env"),
    ("gexpand", "expand"),
    ("gfalse", "false"),
    ("gfmt", "fmt"),
    ("gfold", "fold"),
    ("ghead", "head"),
    ("gid", "id"),
    ("ginstall", "install"),
    ("glink", "link"),
    ("gln", "ln"),
    ("gls", "ls"),
    ("gmd5sum", "md5sum"),
    ("gmkdir", "mkdir"),
    ("gmkfifo", "mkfifo"),
    ("gmknod", "mknod"),
    ("gmktemp", "mktemp"),
    ("gmv", "mv"),
    ("gnice", "nice"),
    ("gnl", "nl"),
    ("gnohup", "nohup"),
    ("gnproc", "nproc"),
    ("god", "od"),
    ("gpaste", "paste"),
    ("gprintenv", "printenv"),
    ("gprintf", "printf"),
    ("greadlink", "readlink"),
    ("grealpath", "realpath"),
    ("grm", "rm"),
    ("grmdir", "rmdir"),
    ("gseq", "seq"),
    ("gsha1sum", "sha1sum"),
    ("gsha256sum", "sha256sum"),
    ("gsha512sum", "sha512sum"),
    ("gshred", "shred"),
    ("gshuf", "shuf"),
    ("gsleep", "sleep"),
    ("gsort", "sort"),
    ("gstat", "stat"),
    ("gstdbuf", "stdbuf"),
    ("gtac", "tac"),
    ("gtail", "tail"),
    ("gtee", "tee"),
    ("gtimeout", "timeout"),
    ("gtouch", "touch"),
    ("gtr", "tr"),
    ("gtrue", "true"),
    ("gtruncate", "truncate"),
    ("guname", "uname"),
    ("guniq", "uniq"),
    ("gunlink", "unlink"),
    ("gwc", "wc"),
    ("gwhoami", "whoami"),
    // findutils, GNU sed, grep, GNU which, GNU time, patch, awk, make and tar
    ("gfind", "find"),
    ("gxargs", "xargs"),
    ("gsed", "sed"),
    ("ggrep", "grep"),
    ("gegrep", "egrep"),
    ("gfgrep", "fgrep"),
    ("gwhich", "which"),
    ("gtime", "time"),
    ("gpatch", "patch"),
    ("gawk", "awk"),
    ("gmake", "make"),
    ("gtar", "tar"),
    // ed, binutils and inetutils
    ("ged", "ed"),
    ("gobjcopy", "objcopy"),
    ("gstrings", "strings"),
    ("gstrip", "strip"),
    ("gftp", "ftp"),
    ("ghostname", "hostname"),
    ("gtelnet", "telnet"),
];

fn collect_models(directory: &Path, directories: &mut Vec<PathBuf>, models: &mut Vec<PathBuf>) {
    directories.push(directory.to_path_buf());
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            collect_models(&path, directories, models);
        } else if file_type.is_file()
            && path.extension().and_then(|extension| extension.to_str()) == Some("json")
        {
            models.push(path);
        } else {
            panic!(
                "promoted model path is not a JSON document: {}",
                path.display()
            );
        }
    }
}

fn write_program_roles(out_dir: &Path, roles: Vec<ProgramRoleDeclaration>) -> blake3::Hash {
    let mut rows = BTreeMap::new();
    for row in &roles {
        assert!(
            !row.program.is_empty() && !row.source.is_empty(),
            "program roles require a program and a source: {row:?}"
        );
        assert!(
            row.capabilities
                .iter()
                .all(|capability| capability.applies_to(row.role))
                && row.mode.is_none_or(|mode| mode.role() == row.role)
                && (row.role != ProgramRoleKind::Interpreter || row.mode.is_some())
                && row
                    .command_model
                    .is_none_or(|model| model.role() == row.role)
                && (row.cache_arguments.is_empty() || row.role == ProgramRoleKind::FolderPrinter),
            "program role fields do not apply to this role: {row:?}"
        );
        assert!(
            rows.insert((&row.program, row.role), row).is_none(),
            "duplicate program role: {row:?}"
        );
    }
    let mut generated = String::from(
        "pub fn program_role(program: &str, role: ProgramRoleKind) -> Option<&'static ProgramRole> {\nmatch (program, role) {\n",
    );
    for ((program, role), row) in &rows {
        let compile_forms = |forms: &[Vec<String>]| {
            forms
                .iter()
                .map(|form| format!("&{form:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let arguments = compile_forms(&row.arguments);
        let cache_arguments = compile_forms(&row.cache_arguments);
        let mode = row.mode.map_or_else(
            || "None".into(),
            |mode| format!("Some(ProgramMode::{mode:?})"),
        );
        let command_model = row.command_model.map_or_else(
            || "None".into(),
            |model| format!("Some(ProgramModel::{model:?})"),
        );
        let capabilities = row
            .capabilities
            .iter()
            .map(|capability| format!("ProgramCapability::{capability:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            generated,
            "({program:?}, ProgramRoleKind::{role:?}) => Some(&ProgramRole {{ mode: {mode}, command_model: {command_model}, arguments: &[{arguments}], capabilities: &[{capabilities}], cache_arguments: &[{cache_arguments}], package_ecosystem: {:?}, runs_project_code: {} }}),",
            row.package_ecosystem, row.runs_project_code
        )
        .unwrap();
    }
    generated.push_str("_ => None,\n}\n}\n");
    generated.push_str(
        "pub(crate) fn case_folded_program_name(lowercase: &str) -> Option<&'static str> {\nmatch lowercase {\n",
    );
    let mut folded_names = BTreeMap::new();
    for ((program, _), row) in &rows {
        if row.capabilities.contains(&ProgramCapability::CaseFolded) {
            let lowercase = program.to_ascii_lowercase();
            if let Some(previous) = folded_names.insert(lowercase, program) {
                assert_eq!(previous, program, "conflicting case-folded program names");
            }
        }
    }
    for (lowercase, program) in folded_names {
        writeln!(generated, "{lowercase:?} => Some({program:?}),").unwrap();
    }
    generated.push_str("_ => None,\n}\n}\n");
    std::fs::write(out_dir.join("program_roles.rs"), generated).unwrap();
    let rows = rows.values().collect::<Vec<_>>();
    blake3::hash(&serde_json::to_vec(&rows).unwrap())
}

fn subcommand_behaviors(subcommands: &[SubcommandDeclaration]) -> Vec<&BehaviorDeclaration> {
    subcommands
        .iter()
        .flat_map(|subcommand| {
            std::iter::once(&subcommand.behavior)
                .chain(subcommand_behaviors(&subcommand.subcommands))
        })
        .collect()
}

fn behavior_domains(behavior: &BehaviorDeclaration) -> BTreeSet<&str> {
    let mut domains = behavior
        .effects
        .iter()
        .flat_map(|rule| &rule.emit)
        .filter_map(|effect| effect.operation.split('.').next())
        .chain(
            behavior
                .boundaries
                .iter()
                .flat_map(|boundary| boundary.domains.iter().map(String::as_str)),
        )
        .chain(
            behavior
                .unsupported
                .iter()
                .flat_map(|unsupported| unsupported.domains.iter().map(String::as_str)),
        )
        .collect::<BTreeSet<_>>();
    if !behavior.invocations.is_empty() || !behavior.nested_source.is_empty() {
        domains.insert("process");
    }
    if !behavior.nested_source.is_empty() {
        domains.insert("filesystem");
    }
    domains
}

fn command_model(command: &CommandDeclaration, digest: &str) -> String {
    effinterp_model_schema::command_option_scopes(command).expect("valid command option scopes");
    let behaviors = std::iter::once(&command.behavior)
        .chain(subcommand_behaviors(&command.subcommands))
        .chain(command.modes.iter().map(|mode| &mode.behavior))
        .collect::<Vec<_>>();
    let domains = behaviors
        .iter()
        .flat_map(|behavior| behavior_domains(behavior))
        .chain(command.launcher.iter().flat_map(|_| {
            [
                "artifact",
                "filesystem",
                "process",
                "environment",
                "network",
                "database",
                "container",
                "git",
                "cloud",
                "messaging",
                "system",
                "credential",
            ]
        }))
        .collect::<BTreeSet<_>>();
    let flags = behaviors
        .iter()
        .flat_map(|behavior| &behavior.flags)
        .flat_map(|flag| &flag.names)
        .collect::<Vec<_>>();
    let case_insensitive_flags = flags.iter().any(|name| {
        name.len() > 2
            && !name.starts_with("--")
            && name.as_bytes().get(1).is_some_and(u8::is_ascii_uppercase)
    });
    let strict_flags = !flags.is_empty()
        || behaviors
            .iter()
            .any(|behavior| behavior.unsupported.is_some() || !behavior.positionals.is_empty());
    // Embed the expanded declaration contiguously so loading the executable needs
    // no pointer fixups for its fields. The command decodes it on first use.
    let declaration = serde_json::to_string(command).unwrap();
    let domains = domains.into_iter().collect::<Vec<_>>();
    format!(
        r#"{{
        static DECLARATION: LazyLock<ScopedCommandDeclaration> = LazyLock::new(|| {{
            ScopedCommandDeclaration::new(serde_json::from_str({declaration:?}).expect("generated declaration"))
        }});
        DeclarativeCommandModel {{
            id: {:?}, command_names: &{:?}, domains: &{domains:?},
            parsed_cache: Default::default(),
            digest: {digest:?}, declaration: CommandData::Builtin(&DECLARATION),
            case_insensitive_flags: {case_insensitive_flags}, strict_flags: {strict_flags},
        }}
    }}"#,
        command.id, command.commands
    )
}

fn lifecycle(declaration: &LifecycleDeclaration) -> String {
    let lang = match declaration.lang {
        None => "None".into(),
        Some(LifecycleLanguage::Js) => "Some(Lang::Js(SourceDialect::Js))".into(),
        Some(LifecycleLanguage::Ts) => "Some(Lang::Js(SourceDialect::Ts))".into(),
        Some(lang) => format!("Some(Lang::{lang:?})"),
    };
    let sigs = declaration.signatures.iter().map(|sig| {
        let (method, receiver_type, import_path) = match &sig.target {
            CallableTargetDeclaration::Method { name, receiver_type } => (name.as_deref(), receiver_type.as_deref(), None),
            CallableTargetDeclaration::Function { name, import_path } => (Some(name.as_str()), None, import_path.as_deref()),
            CallableTargetDeclaration::Constructor { receiver_type } => (None, Some(receiver_type.as_str()), None),
        };
        format!("LifecycleSig {{ method: {method:?}, receiver_type: {receiver_type:?}, import_path: {import_path:?}, role: effinterp_model_schema::SigRole::{:?}, max_args: {:?}, component: {:?}, evidence: effinterp_model_schema::SigEvidence::{:?}, fields: &{:?}, params: &{:?}, hooks: &{:?}, derive_result: {:?}, result_type: {:?}, field_tags: &{:?} }}",
            sig.role, sig.max_args, sig.component, sig.evidence, sig.fields, sig.params, sig.hooks, sig.derive_result, sig.result_type, sig.field_tags)
    }).collect::<Vec<_>>().join(",");
    format!(
        "FrameworkLifecycle {{ id: {:?}, lang: {lang}, sigs: &[{sigs}] }}",
        declaration.id
    )
}

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=src/models/git/git_option_catalogue.jsonl");
    option_catalogues::generate_git(
        &out_dir,
        include_str!("src/models/git/git_option_catalogue.jsonl"),
    );
    println!("cargo:rerun-if-changed=src/models/pyexec/python_option_catalogue.jsonl");
    option_catalogues::generate_python(
        &out_dir,
        include_str!("src/models/pyexec/python_option_catalogue.jsonl"),
    );
    println!(
        "cargo:rerun-if-changed=src/models/subprocess/shell_invocation/bash_option_catalogue.jsonl"
    );
    option_catalogues::generate_bash(
        &out_dir,
        include_str!("src/models/subprocess/shell_invocation/bash_option_catalogue.jsonl"),
    );
    println!("cargo:rerun-if-changed=src/models/find/find_option_catalogue.jsonl");
    option_catalogues::generate_find(
        &out_dir,
        include_str!("src/models/find/find_option_catalogue.jsonl"),
    );
    println!("cargo:rerun-if-changed=src/models/cmdexec/findstr_option_catalogue.jsonl");
    option_catalogues::generate_findstr(
        &out_dir,
        include_str!("src/models/cmdexec/findstr_option_catalogue.jsonl"),
    );
    println!("cargo:rerun-if-changed=src/models/artifact/gh_options_sources.json");
    println!("cargo:rerun-if-changed=src/models/artifact/gh_options.jsonl");
    option_catalogues::generate_gh_options(
        &out_dir,
        include_str!("src/models/artifact/gh_options_sources.json"),
        include_str!("src/models/artifact/gh_options.jsonl"),
    );
    println!("cargo:rerun-if-changed=src/models/pkgmgr/package_manager_option_catalogue.jsonl");
    option_catalogues::generate_package_manager_options(
        &out_dir,
        include_str!("src/models/pkgmgr/package_manager_option_catalogue.jsonl"),
    );
    let crate_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let model_root = crate_dir.join("models/v1");
    let role_root = crate_dir.join("models/program-roles");
    let mut directories = Vec::new();
    let mut models = Vec::new();
    let mut role_files = Vec::new();
    collect_models(&model_root, &mut directories, &mut models);
    collect_models(&role_root, &mut directories, &mut role_files);
    directories.sort();
    models.sort();
    role_files.sort();
    for path in directories.iter().chain(&models).chain(&role_files) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let mut roles = Vec::new();
    for path in role_files {
        let source = std::fs::read_to_string(&path).unwrap();
        let rows: Vec<ProgramRoleDeclaration> = serde_json::from_str(&source)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        roles.extend(rows);
    }

    let mut generated = String::from("const PROMOTED_MODEL_SOURCES: &[&str] = &[\n");
    let mut declarations = BTreeMap::new();
    let mut identities = Vec::new();
    for path in models {
        let source = std::fs::read_to_string(&path).unwrap();
        let document: DeclarationDocument = serde_json::from_str(&source)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        validate_bundled_document(&source, &document)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        writeln!(generated, "include_str!({:?}),", path.to_str().unwrap()).unwrap();
        identities.push(document.identity.clone());
        for mut declaration in document.entries {
            // Hash the original declaration, before expanding its fragments.
            let digest = declaration_digest(&document.identity, &declaration);
            if let Declaration::Command(command) = &mut declaration {
                for role in &command.program_roles {
                    assert!(
                        command.commands.contains(&role.program),
                        "{} declares a role for an unowned program: {}",
                        command.id,
                        role.program
                    );
                    roles.push(role.clone());
                }
                let mut expanded = BehaviorDeclaration::default();
                for fragment in &command.fragments {
                    expanded.extend(document.fragments.get(fragment).expect("known fragment"));
                }
                expanded.extend(&command.behavior);
                command.behavior = expanded;
                if command.id == "coreutils/rm@v1" {
                    println!(
                        "cargo:rerun-if-changed=src/models/registry/model/rm_option_dialects.jsonl"
                    );
                    option_catalogues::generate_rm(
                        &out_dir,
                        command,
                        include_str!("src/models/registry/model/rm_option_dialects.jsonl"),
                    );
                }
                if command.id == "coreutils/cat@v1" {
                    println!(
                        "cargo:rerun-if-changed=src/models/registry/model/cat_option_dialects.jsonl"
                    );
                    option_catalogues::generate_cat(
                        &out_dir,
                        command,
                        include_str!("src/models/registry/model/cat_option_dialects.jsonl"),
                    );
                }
            }
            assert!(
                declarations
                    .insert(declaration.id().to_string(), (declaration, digest))
                    .is_none(),
                "duplicate declaration ID"
            );
        }
    }
    generated.push_str("];\n");
    identities.sort();
    let mut commands = Vec::new();
    let mut lifecycles = Vec::new();
    let mut apis = Vec::new();
    let mut mcp_tools = Vec::new();
    let mut hasher = blake3::Hasher::new();
    hasher.update(COMPILER_SCHEMA_V2.as_bytes());
    hasher.update(b"\0");
    for (id, (declaration, digest)) in &declarations {
        hasher.update(id.as_bytes());
        hasher.update(b"\0");
        hasher.update(digest.as_bytes());
        hasher.update(b"\0");
        match declaration {
            Declaration::Command(command) => {
                commands.push(command_model(command, digest));
            }
            Declaration::Lifecycle(value) => lifecycles.push(lifecycle(value)),
            Declaration::McpTool(tool) => {
                let declaration = serde_json::to_string(tool).unwrap();
                mcp_tools.push(format!(
                    "CompiledMcpTool {{ declaration: serde_json::from_str({declaration:?}).expect(\"generated MCP tool\"), model: {:?}.into() }}",
                    format!("{id}#blake3:{digest}")
                ));
            }
            Declaration::LibraryApi(api) => {
                for symbol in &api.symbols {
                    let target = match &symbol.target {
                        CallableTargetDeclaration::Method {
                            name,
                            receiver_type,
                        } => [receiver_type.as_deref(), name.as_deref()]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join("."),
                        CallableTargetDeclaration::Function { name, import_path } => import_path
                            .as_ref()
                            .map(|path| format!("{path}.{name}"))
                            .unwrap_or_else(|| name.clone()),
                        CallableTargetDeclaration::Constructor { receiver_type } => {
                            receiver_type.clone()
                        }
                    };
                    let targets = std::iter::once(&target)
                        .chain(&symbol.aliases)
                        .collect::<Vec<_>>();
                    apis.push(format!("CompiledLibraryApi {{ lang: LifecycleLanguage::{:?}, targets: {targets:?}.map(|value: &str| value.to_owned()).to_vec(), operation: {:?}.into(), model: {:?}.into() }}", api.lang, symbol.operation, format!("{}#blake3:{digest}", api.id)));
                }
            }
        }
    }
    let programs_for = |model| {
        roles
            .iter()
            .filter(|row| row.command_model == Some(model))
            .map(|row| row.program.as_str())
            .collect::<Vec<_>>()
    };
    let package_model_programs = programs_for(ProgramModel::PackageManager);
    let shell_model_programs = programs_for(ProgramModel::ShellInvocation);
    for (constant, programs) in [
        ("PACKAGE_MODEL_PROGRAMS", &package_model_programs),
        ("SHELL_MODEL_PROGRAMS", &shell_model_programs),
    ] {
        writeln!(
            generated,
            "pub(crate) const {constant}: &[&str] = &{programs:?};"
        )
        .unwrap();
    }
    let registry_digest = format!("blake3:{}", hasher.finalize().to_hex());
    let program_roles_digest = write_program_roles(&out_dir, roles);
    writeln!(
        generated,
        "pub(super) const BUILTIN_REGISTRY_DIGEST: &str = {registry_digest:?};"
    )
    .unwrap();
    writeln!(
        generated,
        "pub(super) const PROGRAM_ROLES_DIGEST: &[u8; 32] = &{:?};",
        program_roles_digest.as_bytes()
    )
    .unwrap();
    generated.push_str(
        "pub(crate) fn homebrew_gnu_name(command: &str) -> Option<&'static str> {\nmatch command {\n",
    );
    for (alias, base) in HOMEBREW_GNU_NAMES {
        writeln!(generated, "{alias:?} => Some({base:?}),").unwrap();
    }
    generated.push_str("_ => None,\n}\n}\n");
    generated.push_str("#[cfg(test)]\npub(super) const HOMEBREW_GNU_NAMES: &[(&str, &str)] = &[\n");
    for (alias, base) in HOMEBREW_GNU_NAMES {
        writeln!(generated, "({alias:?}, {base:?}),").unwrap();
    }
    generated.push_str("];\n");
    writeln!(
        generated,
        "fn generated_lifecycles() -> Vec<FrameworkLifecycle> {{ vec![{}] }}",
        lifecycles.join(",")
    )
    .unwrap();
    writeln!(
        generated,
        "fn generated_command_models() -> Vec<DeclarativeCommandModel> {{ vec![{}] }}",
        commands.join(",")
    )
    .unwrap();
    writeln!(
        generated,
        "fn generated_library_apis() -> Vec<CompiledLibraryApi> {{ vec![{}] }}",
        apis.join(",")
    )
    .unwrap();
    writeln!(
        generated,
        "fn generated_mcp_tools() -> Vec<CompiledMcpTool> {{ vec![{}] }}",
        mcp_tools.join(",")
    )
    .unwrap();
    writeln!(
        generated,
        "fn generated_document_identities() -> Vec<String> {{ {identities:?}.map(|value: &str| value.to_owned()).to_vec() }}"
    )
    .unwrap();
    generated.push_str("#[cfg(test)]\nfn generated_registry() -> CompiledRegistry {\n");
    let metadata = declarations
        .iter()
        .map(|(id, (_, digest))| format!("({id:?}.into(), {digest:?}.into())"))
        .collect::<Vec<_>>()
        .join(",");
    writeln!(generated, "CompiledRegistry {{ command_models: generated_command_models(), library_apis: generated_library_apis(), mcp_tools: generated_mcp_tools(), lifecycles: generated_lifecycles(), declaration_digests: BTreeMap::from([{metadata}]), document_identities: generated_document_identities(), model_set_digest: BUILTIN_REGISTRY_DIGEST.into() }}\n}}").unwrap();
    std::fs::write(out_dir.join("promoted_models.rs"), generated).unwrap();
}
