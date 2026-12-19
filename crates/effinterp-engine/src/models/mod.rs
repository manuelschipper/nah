mod agent_settings;
mod archive;
pub use archive::ArchiveReadSelection;
pub(crate) use archive::{extraction_scope, note_extracted_entries};
pub use find::FindPrintedPaths;
mod args;
mod artifact;
mod backup;
mod build;
pub(crate) mod cache_query;
mod cat_options {
    include!(concat!(env!("OUT_DIR"), "/cat_options.rs"));
}
mod ci;
pub(crate) mod clipboard;
mod cloud;
mod cmdexec;
pub(crate) mod common;
mod container;
pub(crate) mod coreutils;
mod credential;
mod datastore;
mod db;
mod expect;
mod find;
pub(crate) mod framework;
mod fsutils;
pub(crate) use fsutils::tee_single_file_output;
mod gh_auth;
mod gh_refs;
mod git;
pub use git::{git_boundary_options, git_config_settings};
mod infrastructure;
mod invocation_ctx;
mod kubernetes;
mod lifecycle;
pub(crate) mod literal_substitution;
mod messaging;
mod net;
pub(crate) mod nodeexec;
mod osascript;
mod phpexec;
pub(crate) mod pkgmgr;
mod platform;
mod program_names;
pub(crate) mod pyexec;
mod pytest;
mod registry;
mod release;
mod remote;
mod resource_scope_options;
mod rexec;
mod rm_options {
    include!(concat!(env!("OUT_DIR"), "/rm_options.rs"));
}
mod rubyexec;
mod slurm;
mod sourceexec;
mod storage;
mod stream_decode;
pub(crate) use stream_decode::only_unpacks_files_on_disk;
mod subprocess;
pub(crate) mod system;
pub(crate) mod sysutils;
mod transfer;
mod wrappers;
pub use wrappers::{SystemdTimerService, systemd_private_tmp_value, systemd_timer_service};

use std::collections::BTreeMap;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, ProvenanceKind, ProvenanceRef,
    SourceDialect, Subject,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder, exact_call_ranges};
use crate::nest::{Charge, degrade_nested};
use crate::word::Word;
use effinterp_model_schema::LifecycleLanguage;

pub(crate) use args::assignment;
pub use ci::GITHUB_ACTIONS_DRIVER;
pub(crate) use find::{
    archive_find_executable, find_listing_program, listed_names_survive_splitting,
};
pub use fsutils::sed_substitution;
pub use invocation_ctx::{InvocationCtx, ModelBindingEnd, ModelCausalBinding, StdinValue};
pub(crate) use invocation_ctx::{
    PrintedPathConsumer, PrintedPathDelimiter, PrintedPaths, StdinFile, StdinFileRead,
    apply_in_process_command, source_parent, source_refusal_detail, unknown_program_file,
};
pub use lifecycle::{FrameworkLifecycle, LIFECYCLE_CATALOG, LifecycleSig};
pub(crate) use net::{
    CurlFlowInfo, CurlFlowOutput, CurlTrace, CurlTraceOutput, SentArguments, WgetOptionOrder,
    authentication_header_kind, certifiable_https_url, curl_flow_info, http_client_sent_arguments,
    wget_flow_info,
};
use program_names::GNU_INSTALL_LONG_OPTIONS;
pub(crate) use program_names::{
    exe_stem, folded_program, gnu_install_long_option, invoked_utility, platform_file_program,
    platform_program_name, program_name, selected_command_name, utility_base, utility_dialect,
    utility_name, versioned_python_program, windows_batch_stem, windows_binary_stem,
    windows_executable_stem,
};
pub(crate) use registry::CompiledRegistry;
pub use registry::{
    RegistryError, compile_registry, compile_registry_with_builtin, executable_permission_mode,
};
pub(crate) use subprocess::environment_disclosure::{
    environment_disclosure, environment_listing_disclosure,
};
pub(crate) use subprocess::shell_invocation::BashOptions;
pub use subprocess::sudo_target_path::SUDO_TARGET_PATH_BOUNDARY_DETAIL;
pub(crate) use subprocess::xargs::{XargsConsumer, xargs_printed_path_consumer};

/// What a program's stdout is known to hold: the shape a capture of it
/// takes (`CommandModel::printed_shape`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrintedShape {
    /// A bounded stream of literal lines, including their newlines.
    LiteralLines(String),
    /// One path segment, less the newline a capture drops: never empty, no
    /// `/`, whitespace or pattern character (`*?[]\`), and not starting with
    /// `.`, so it is never `.` or `..` and stays one word unquoted. A capture
    /// of it reaches the plan as
    /// [`ResourceExpr::printed_segment`](effinterp_proto::ResourceExpr::printed_segment).
    Segment,
    /// One segment, or nothing when the program fails.
    SegmentOrNothing,
    /// Entry names of a folder, or a file's own name, one per line, as `ls`
    /// prints them: each holds no `/` and is never `.` or `..`, but may hold
    /// blanks or pattern characters and, when `hidden`, start with `.`. A
    /// capture of it reaches the plan as
    /// [`ResourceExpr::printed_entry_names`](effinterp_proto::ResourceExpr::printed_entry_names).
    EntryNames { hidden: bool },
}

/// A deterministic description of an opaque command's effect behavior.
/// Models add effects, boundaries, and coverage through the builder; they
/// must declare coverage for every domain they emit effects in and must
/// degrade coverage for behavior they do not model.
pub trait CommandModel: Send + Sync {
    /// Stable content id, e.g. "coreutils/rm@v1".
    fn id(&self) -> &'static str;
    /// Executable basenames this model owns.
    fn command_names(&self) -> &'static [&'static str];
    /// Domains whose effects this model may emit, including nested commands.
    fn domains(&self) -> &'static [&'static str];
    /// Content digest for a compiled declaration-backed model.
    fn declaration_digest(&self) -> Option<&str> {
        None
    }
    /// Whether argv selects a declared top-level subcommand after option scanning.
    fn matches_subcommand(&self, _argv: &[Word], _name: &str) -> bool {
        false
    }
    /// Whether this model covers the supplied invocation of an owned command.
    fn accepts_argv(&self, _argv: &[Word]) -> bool {
        true
    }
    /// Whether argv names a real process rather than an analysis-only driver.
    fn records_process(&self) -> bool {
        true
    }
    /// Whether the process may print values from its inherited environment.
    /// Unknown behavior stays possible; only a model that establishes the
    /// absence of that output opts out.
    fn may_print_environment(&self) -> bool {
        true
    }
    /// Whether this invocation needs an established program identity rather
    /// than conservative basename matching. An absence of environment output
    /// is such a claim; a stored-program runner can require the same proof.
    fn requires_established_identity(&self, _ctx: &InvocationCtx) -> bool {
        !self.may_print_environment()
    }
    /// Whether an unanswered PATH entry ahead of the program the search found
    /// stays a possible launch of this model: the search then ends
    /// unresolved and the model runs by name, instead of only the program
    /// found later. Either way the name raises the model's dangers; a PATH
    /// search that ends unresolved always runs the model by name, its
    /// identity unestablished, so no excuse clears its effects.
    fn keeps_unanswered_path_candidate(&self, _ctx: &InvocationCtx) -> bool {
        false
    }
    /// Keep the ordinary conservative bare-name effects even when a PATH
    /// search leaves the executable's identity unresolved.
    fn keeps_catalog_effects_under_unresolved_identity(&self) -> bool {
        false
    }
    /// Bindings whose source resource is also the captured stdout value.
    fn stdout_value_bindings(&self, _argv: &[Word]) -> Vec<ModelCausalBinding> {
        Vec::new()
    }
    /// What a capture of this invocation can hold, as exact lines or a
    /// shape such as one path segment for `uname -m`.
    fn printed_shape(&self, _argv: &[Word]) -> Option<PrintedShape> {
        None
    }

    fn causal_bindings(&self, _argv: &[Word]) -> Vec<ModelCausalBinding> {
        Vec::new()
    }
    /// Argv operands that name a descriptor the caller already opened,
    /// each paired with the ordinary `/dev/fd/N` name for it. Only a model
    /// whose own grammar spells a descriptor its own way declares one; an
    /// operand already written as a descriptor path names one by itself.
    /// One operand may carry several ends and so appear more than once.
    fn descriptor_operands(&self, _argv: &[Word]) -> Vec<(u32, Word)> {
        Vec::new()
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef);
}

/// The command models and library APIs an engine analyzes with: the builtin
/// models plus any promoted documents, identified by one model set id.
pub struct Catalog {
    by_command: std::collections::BTreeMap<String, usize>,
    builtin: bool,
    model_set_id: std::sync::OnceLock<String>,
    models: Vec<Box<dyn CommandModel>>,
    library_apis: Vec<registry::CompiledLibraryApi>,
    mcp_tools: Vec<registry::CompiledMcpTool>,
    registry_digest: String,
    document_identities: Vec<String>,
}

impl Catalog {
    pub(crate) fn shared_builtin() -> std::sync::Arc<Self> {
        static CATALOG: std::sync::LazyLock<std::sync::Arc<Catalog>> =
            std::sync::LazyLock::new(|| std::sync::Arc::new(Catalog::builtin()));
        std::sync::Arc::clone(&CATALOG)
    }

    pub fn builtin() -> Self {
        Self::from_registry_inner(
            registry::builtin_command_models(),
            Vec::new(),
            Vec::new(),
            registry::BUILTIN_REGISTRY_DIGEST.to_string(),
            Vec::new(),
            true,
        )
        .expect("bundled promoted models must compile")
    }

    pub fn from_registry(registry: CompiledRegistry) -> Result<Self, RegistryError> {
        let registry_digest = registry.model_set_digest().to_string();
        let document_identities = registry.document_identities().to_vec();
        let library_apis = registry.library_apis().to_vec();
        let mcp_tools = registry.mcp_tools().to_vec();
        Self::from_registry_inner(
            registry.into_command_models(),
            library_apis,
            mcp_tools,
            registry_digest,
            document_identities,
            false,
        )
    }

    fn from_registry_inner(
        command_models: Vec<Box<dyn CommandModel>>,
        library_apis: Vec<registry::CompiledLibraryApi>,
        mcp_tools: Vec<registry::CompiledMcpTool>,
        registry_digest: String,
        document_identities: Vec<String>,
        builtin: bool,
    ) -> Result<Self, RegistryError> {
        let mut models: Vec<Box<dyn CommandModel>> = command_models
            .into_iter()
            .map(|model| {
                if matches!(
                    model.id(),
                    "p18b/agents/claude@v1" | "selfprot/agents/opencode@v1"
                ) {
                    agent_settings::with_settings(model)
                } else if model.id() == "p18b/devtools/gh@v1" {
                    artifact::with_github_releases(model)
                } else if model.id() == "p18b/devtools/read-operands/xxd@v1" {
                    coreutils::with_xxd_decode(model)
                } else if model.id() == "p18b/package-build-vcs/uv@v1" {
                    pkgmgr::with_uv_requested_packages(artifact::with_package_publication(model))
                } else if matches!(
                    model.id(),
                    "p18b/package-build-vcs/gem@v1"
                        | "p18b/package-build-vcs/poetry@v1"
                        | "p18b/package-build-vcs/dotnet@v1"
                        | "p18b/package-build-vcs/nuget@v1"
                ) {
                    artifact::with_package_publication(model)
                } else if model.id() == "p18b/package-build-vcs/deno@v1" {
                    nodeexec::with_deno_run(model)
                } else if model.id() == "p18b/devtools/pytest@v2" {
                    pytest::with_collection(model)
                } else if model.id() == "p18b/containers/nerdctl@v1" {
                    container::with_nerdctl_runtime_effects(model)
                } else if model.id() == "infrastructure/terragrunt@v1" {
                    infrastructure::with_terraform_forward(model)
                } else if model.id() == "kubernetes/kubectl@v1" {
                    kubernetes::with_resource_api(model)
                } else if model.id() == "coreutils/chmod@v1" {
                    sysutils::with_macos_chmod_acl(model)
                } else if matches!(
                    model.id(),
                    "p18b/cloud/wrangler@v1"
                        | "p18b/cloud/supabase@v1"
                        | "p18b/cloud/turso@v1"
                        | "p18b/database/prisma@v1"
                ) {
                    platform::with_platform_deletes(model)
                } else if matches!(
                    model.id(),
                    "p18b/transfer-archive-process/zstd@v1"
                        | "p18b/transfer-archive-process/xz@v1"
                        | "p18b/transfer-archive-process/unxz@v1"
                        | "p18b/transfer-archive-process/bzip2@v1"
                        | "p18b/transfer-archive-process/bunzip2@v1"
                        | "p18b/transfer-archive-process/pigz@v1"
                        | "p18b/transfer-archive-process/lz4@v1"
                        | "p18b/transfer-archive-process/7z@v1"
                        | "p18b/transfer-archive-process/7za@v1"
                ) {
                    stream_decode::with_stream_decode(model)
                } else if model.id() == "p18b/transfer-archive-process/cpio@v1" {
                    archive::with_cpio_extract(model)
                } else if model.id() == "p18b/transfer-archive-process/rclone@v1" {
                    cloud::with_rclone_storage(model)
                } else if model.id() == "p18b/transfer-archive-process/http@v1" {
                    net::with_httpie_request_item_files(model)
                } else if model.id() == "p18b/transfer-archive-process/axel@v1" {
                    net::with_axel_downloads(model)
                } else if model.id() == "p18b/transfer-archive-process/sftp@v1" {
                    net::with_sftp_transfers(model)
                } else if model.id() == "p18b/transfer-archive-process/launchctl@v1" {
                    system::with_launchd_programs(model)
                } else {
                    model
                }
            })
            .collect();
        models.extend(coreutils::coreutils_models());
        models.extend(fsutils::fsutils_models());
        models.extend(archive::archive_models());
        models.push(Box::new(stream_decode::StreamDecoders));
        models.extend(net::network_models());
        models.extend(git::git_models());
        models.extend(build::build_models());
        models.extend(ci::ci_models());
        models.extend(subprocess::subprocess_models());
        models.extend(wrappers::wrapper_models());
        models.extend(container::container_models());
        models.extend(cloud::cloud_models());
        models.extend(platform::platform_models());
        models.extend(infrastructure::infrastructure_models());
        models.extend(credential::credential_models());
        models.extend(messaging::messaging_models());
        models.extend(db::db_models());
        models.extend(datastore::datastore_models());
        models.push(Box::new(crate::lang::perl::Perl));
        models.push(Box::new(osascript::Osascript));
        models.push(Box::new(clipboard::Clipboard));
        models.extend(storage::storage_models());
        models.extend(backup::backup_models());
        models.extend(system::system_models());
        models.extend(remote::remote_models());
        models.extend(cmdexec::cmdexec_models());
        models.extend(sourceexec::sourceexec_models());
        models.extend(sysutils::sysutils_models());
        models.extend(transfer::transfer_models());
        models.extend(pkgmgr::pkgmgr_models());
        models.extend(artifact::literal_package_publication_models());
        models.extend(release::release_models());
        // Command lookup is keyed by the names each model declares, so the
        // order models are registered in never decides which model a command
        // reaches, and two models claiming one name fail here, also for the
        // builtin catalog.
        let mut by_command = std::collections::BTreeMap::new();
        for (index, model) in models.iter().enumerate() {
            if model.domains().is_empty() {
                return Err(RegistryError::InvalidDeclaration {
                    id: model.id().to_string(),
                    detail: "model declares no effect domains".into(),
                });
            }
            for command in model.command_names() {
                if let Some(first) = by_command.insert((*command).to_string(), index) {
                    return Err(RegistryError::CommandOwnership {
                        command: (*command).to_string(),
                        first: models[first].id().to_string(),
                        second: model.id().to_string(),
                    });
                }
            }
        }
        Ok(Self {
            by_command,
            builtin,
            model_set_id: std::sync::OnceLock::new(),
            models,
            library_apis,
            mcp_tools,
            registry_digest,
            document_identities,
        })
    }

    /// Content identities of the promoted model documents compiled into this catalog.
    pub fn document_identities(&self) -> &[String] {
        if self.builtin {
            registry::builtin_document_identities()
        } else {
            &self.document_identities
        }
    }

    /// The MCP tool declaration for this tool of this server, if any. A tool
    /// name is never enough: the server identity must match a declaration.
    pub(crate) fn find_mcp_tool(
        &self,
        transport: &effinterp_proto::McpTransport,
        tool: &str,
    ) -> Option<&registry::CompiledMcpTool> {
        let tools = if self.builtin {
            registry::builtin_mcp_tools()
        } else {
            &self.mcp_tools
        };
        tools
            .iter()
            .find(|compiled| compiled.serves(transport, tool))
    }

    fn library_apis(&self) -> &[registry::CompiledLibraryApi] {
        if self.builtin {
            registry::builtin_library_apis()
        } else {
            &self.library_apis
        }
    }

    pub(crate) fn apply_library_apis(
        &self,
        builder: &mut PlanBuilder,
        subject: &Subject,
        first_effect: usize,
    ) {
        let (lang, source) = match subject {
            Subject::Source {
                language,
                dialect,
                source,
                ..
            } => {
                let lang = match language.as_str() {
                    "python" => LifecycleLanguage::Python,
                    "js" => match dialect {
                        Some(SourceDialect::Ts) => LifecycleLanguage::Ts,
                        Some(SourceDialect::Js) => LifecycleLanguage::Js,
                        Some(SourceDialect::Ipython) => {
                            unreachable!("validated JavaScript dialect")
                        }
                        None => unreachable!("validated JS source dialect"),
                    },
                    "go" => LifecycleLanguage::Go,
                    "ruby" => LifecycleLanguage::Ruby,
                    "rust" => LifecycleLanguage::Rust,
                    "java" => LifecycleLanguage::Java,
                    "php" => LifecycleLanguage::Php,
                    _ => return,
                };
                (lang, source)
            }
            _ => return,
        };
        for api in self.library_apis().iter().filter(|api| api.lang == lang) {
            let slash_comments = !matches!(
                api.lang,
                LifecycleLanguage::Python | LifecycleLanguage::Ruby
            );
            let hash_comments = matches!(
                api.lang,
                LifecycleLanguage::Python | LifecycleLanguage::Ruby | LifecycleLanguage::Php
            );
            builder.apply_library_api(
                first_effect,
                source,
                &api.targets,
                &api.operation,
                &api.model,
                slash_comments,
                hash_comments,
                api.lang == LifecycleLanguage::Rust,
            );
        }
    }

    /// Index exact library-call spans once per source, including the parser's
    /// parenthesis-only span form, so summary attribution does not rescan a file
    /// for each effect in each fixpoint round.
    pub(crate) fn python_library_api_spans(
        &self,
        source: &str,
    ) -> BTreeMap<(String, usize, usize), Vec<String>> {
        let mut spans: BTreeMap<_, Vec<String>> = BTreeMap::new();
        for api in self
            .library_apis()
            .iter()
            .filter(|api| api.lang == LifecycleLanguage::Python)
        {
            for call in exact_call_ranges(source, &api.targets, false, true, false) {
                for (start, end) in [(call.start, call.end), (call.open, call.end - 1)] {
                    spans
                        .entry((api.operation.clone(), start, end))
                        .or_default()
                        .push(api.model.clone());
                }
            }
        }
        spans
    }

    /// Catalog owners, including declaration-backed and Rust command models.
    pub fn models(&self) -> impl Iterator<Item = &dyn CommandModel> {
        self.models.iter().map(|model| model.as_ref())
    }

    pub fn find(&self, command_name: &str) -> Option<&dyn CommandModel> {
        let find = |name: &str| self.by_command.get(name).copied();
        if let Some(index) = find(command_name) {
            return Some(self.models[index].as_ref());
        }
        if let Some(index) = registry::homebrew_gnu_name(command_name).and_then(find) {
            return Some(self.models[index].as_ref());
        }
        let folded = folded_program(command_name);
        let command_name = folded.as_deref().unwrap_or(command_name);
        if let Some(index) = find(command_name) {
            return Some(self.models[index].as_ref());
        }
        let name = if let Some(name) = versioned_python_program(command_name) {
            name
        } else if crate::lang::perl::versioned_interpreter(command_name) {
            "perl"
        } else if command_name == "opencode2" {
            "opencode"
        } else {
            return None;
        };
        find(name).map(|index| self.models[index].as_ref())
    }

    fn apply_delegated_model(
        &self,
        builder: &mut PlanBuilder,
        parent: &InvocationCtx,
        argv: &[Word],
        argv_provenance: Option<&[Vec<ProvenanceRef>]>,
        provenance: &[ProvenanceRef],
    ) {
        let Some(command) = argv.first().and_then(Word::as_literal) else {
            return;
        };
        let model = self.find(command).filter(|model| model.accepts_argv(argv));
        if let Some(model) = model
            && parent.model_stack.contains(&model.id())
        {
            model_delegation_boundary(
                builder,
                provenance,
                BoundaryReason::EXECUTION_CYCLE,
                None,
                Some(format!(
                    "command model delegation re-entered active model {:?}",
                    model.id()
                )),
            );
            return;
        }
        if parent.depth + 1 >= parent.nest.limits.max_execution_depth {
            builder.note_executed_input_limit();
            builder.note_execution_saturated();
            parent.nest.budget.note_depth_saturated();
            model_delegation_boundary(
                builder,
                provenance,
                BoundaryReason::EXECUTION_LIMIT,
                Some("max_execution_depth"),
                None,
            );
            return;
        }
        let charge = parent.nest.budget.try_charge();
        let refused = match charge {
            Charge::Ok => None,
            Charge::Saturated => {
                parent.nest.budget.note_nodes_saturated();
                Some((BoundaryReason::EXECUTION_LIMIT, "max_execution_nodes"))
            }
            Charge::Starved => {
                parent.nest.budget.note_window_starved();
                Some((BoundaryReason::BRANCH_STARVED, "max_execution_nodes"))
            }
            Charge::StepsSaturated => {
                builder.note_saturated_at("max_analysis_steps", None);
                Some((BoundaryReason::EXECUTION_LIMIT, "max_analysis_steps"))
            }
        };
        if let Some((reason, limit)) = refused {
            model_delegation_boundary(builder, provenance, reason, Some(limit), None);
            return;
        }

        let mut ctx = InvocationCtx {
            argv,
            stdin: parent.stdin,
            argv_provenance,
            cwd: parent.cwd,
            cwd_resource: parent.cwd_resource.clone(),
            runtime_cwd: parent.runtime_cwd,
            scope: parent.scope,
            cwd_node: parent.cwd_node,
            nest: parent.nest,
            depth: parent.depth + 1,
            model_stack: parent.model_stack.clone(),
        };
        let arg0 = builder.node(
            ProvenanceKind::Argument { index: 0 },
            &ctx.arg_antecedents(0),
        );
        match model {
            Some(model) => {
                ctx.model_stack.push(model.id());
                let model_node = model_application_node(builder, model, &[arg0]);
                model.apply(builder, &ctx, model_node);
            }
            None => {
                crate::exec::unmodeled(builder, arg0, &format!("no model for command {command:?}"))
            }
        }
    }

    /// Content-derived identity of the builtin model set. Deterministically
    /// hashes the catalog's contents — the protocol version, the source-language
    /// frontend ids, and every registered model's id and owned command names in
    /// a stable sorted order — so that adding, removing, renaming, or versioning
    /// a model (its id carries a `@vN` suffix) changes the identity even if no
    /// one bumps a hand-maintained version string. Stable across runs.
    pub fn model_set_id(&self) -> String {
        self.model_set_id
            .get_or_init(|| self.compute_model_set_id())
            .clone()
    }

    fn compute_model_set_id(&self) -> String {
        // Source-language frontends the engine dispatches to (see `lang::analyze`
        // and `module_summaries`). A frontend's id changes the model-set identity.
        const FRONTEND_IDS: &[&str] = &["go", "java", "js", "php", "python", "ruby", "rust", "ts"];

        let mut entries: Vec<(&str, &[&str], Option<&str>)> = self
            .models
            .iter()
            .map(|m| (m.id(), m.command_names(), m.declaration_digest()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));

        let mut h = blake3::Hasher::new();
        h.update(b"ei-model-set\0v1\0");
        h.update(effinterp_proto::SCHEMA_V2.as_bytes());
        h.update(b"\0registry\0");
        h.update(self.registry_digest.as_bytes());
        h.update(b"\0program-roles\0");
        h.update(registry::PROGRAM_ROLES_DIGEST);
        h.update(b"\0frontends\0");
        for id in FRONTEND_IDS {
            h.update(id.as_bytes());
            h.update(b"\0");
        }
        h.update(b"models\0");
        for (id, names, digest) in &entries {
            h.update(id.as_bytes());
            h.update(b"\x1f");
            for name in *names {
                h.update(name.as_bytes());
                h.update(b"\x1e");
            }
            if let Some(digest) = digest {
                h.update(b"\x1d");
                h.update(digest.as_bytes());
            }
            h.update(b"\0");
        }
        format!("builtin:blake3:{}", h.finalize().to_hex())
    }
}

pub(crate) fn model_application_node(
    builder: &mut PlanBuilder,
    model: &dyn CommandModel,
    provenance: &[ProvenanceRef],
) -> ProvenanceRef {
    builder.node(
        ProvenanceKind::ModelApplication {
            model: match model.declaration_digest() {
                Some(digest) => format!("{}#blake3:{digest}", model.id()),
                None => model.id().to_string(),
            },
        },
        provenance,
    )
}

fn model_delegation_boundary(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    reason: BoundaryReason,
    limit: Option<&str>,
    detail: Option<String>,
) {
    degrade_nested(builder);
    let boundary = builder.boundary(Boundary {
        reason,
        class: BoundaryClass::Limit,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: KNOWN_DOMAINS
            .iter()
            .map(|domain| effinterp_proto::Domain::new(*domain))
            .collect(),
        provenance: provenance.to_vec(),
        limit: limit.map(str::to_string),
        detail,
    });
    builder.attach_boundary_to_uncertain_execution(boundary);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DelegationCycle;

    impl CommandModel for DelegationCycle {
        fn domains(&self) -> &'static [&'static str] {
            &["process"]
        }

        fn id(&self) -> &'static str {
            "test/delegation-cycle@v0"
        }

        fn command_names(&self) -> &'static [&'static str] {
            &["delegation-cycle"]
        }

        fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
            ctx.delegate_command_model(
                builder,
                &[Word::literal("delegation-cycle")],
                None,
                &[model_node],
            );
        }
    }

    #[test]
    fn same_execution_model_delegation_reports_cycles() {
        let catalog = Catalog {
            models: vec![Box::new(DelegationCycle)],
            by_command: [("delegation-cycle".into(), 0)].into(),
            builtin: false,
            model_set_id: std::sync::OnceLock::new(),
            library_apis: Vec::new(),
            mcp_tools: Vec::new(),
            registry_digest: String::new(),
            document_identities: Vec::new(),
        };
        let plan = crate::Engine::with_catalog(catalog)
            .analyze(&Subject::Exec {
                argv: vec!["delegation-cycle".to_string()],
                cwd: None,
                context: Default::default(),
            })
            .unwrap();
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason == BoundaryReason::EXECUTION_CYCLE)
        );
        assert_eq!(plan.execution_graph.nodes.len(), 1);
    }

    #[test]
    fn homebrew_gnu_names_reach_a_builtin_model() {
        let catalog = Catalog::builtin();
        for (alias, base) in registry::HOMEBREW_GNU_NAMES {
            assert!(
                catalog.by_command.contains_key(*base),
                "no model for {alias} ({base})"
            );
        }
    }

    #[test]
    fn model_set_id_is_content_derived_and_stable() {
        let catalog = Catalog::builtin();
        let a = catalog.model_set_id();
        let b = Catalog::builtin().model_set_id();
        // Deterministic: constructing the catalog twice yields the same id.
        assert_eq!(a, b);
        // A content hash, not the previous hand-maintained version literal.
        let hex = a
            .strip_prefix("builtin:blake3:")
            .expect("model-set id is a blake3 hash");
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!a.contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn model_set_id_changes_when_a_model_is_removed() {
        let full = Catalog::builtin().model_set_id();
        let mut trimmed = Catalog::builtin();
        trimmed.models.pop();
        trimmed.model_set_id.take();
        assert_ne!(full, trimmed.model_set_id());
    }
}
