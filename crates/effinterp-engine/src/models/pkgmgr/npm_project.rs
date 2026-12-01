use std::collections::BTreeSet;

use effinterp_proto::{
    ObservationOutcome, ObservationQuery, PathKind, ProvenanceKind, ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::artifact::{
    NpmOptions, NpmSetting, npm_environment_setting, observe_package_data_file,
};
use crate::models::common::{arg_effect, program_input_attrs};
use crate::paths::{join_source_path, parent_dir};
use crate::value::unresolved_resource;
use crate::word::Word;

/// npm's CLI prefix overrides local package discovery. A symbolic prefix
/// leaves the project unknown. The environment prefix sets the global prefix.
pub(in crate::models) fn npm_local_prefix(options: &NpmOptions) -> Option<&str> {
    options.value("prefix").map_or(Some("."), |value| {
        value
            .as_literal()
            .filter(|path| {
                !path.contains("${") && !path.starts_with("~/") && !path.starts_with("~\\")
            })
            .map(|path| if path.is_empty() { "." } else { path })
    })
}

pub(in crate::models) enum NpmDirectory {
    Invocation,
    Selected(String),
    Unresolved,
}

impl NpmDirectory {
    pub(in crate::models) fn from_operand(
        ctx: &InvocationCtx<'_>,
        directory: Option<&str>,
    ) -> Self {
        match directory {
            Some(".") => Self::Invocation,
            Some(path) => join_source_path(ctx.runtime_cwd, path)
                .map_or(Self::Unresolved, |(_, path)| Self::Selected(path)),
            None => Self::Unresolved,
        }
    }

    pub(in crate::models) fn context<'a>(&'a self, ctx: &InvocationCtx<'a>) -> InvocationCtx<'a> {
        let (cwd, cwd_resource, runtime_cwd, cwd_node) = match self {
            Self::Invocation => (
                ctx.cwd,
                ctx.cwd_resource.clone(),
                ctx.runtime_cwd,
                ctx.cwd_node,
            ),
            Self::Selected(path) => {
                let platform = ctx.nest.path_platform;
                let cwd =
                    effinterp_proto::is_absolute_path(path, platform).then_some(path.as_str());
                let resource = crate::paths::resolve_fs_word_with_cwd_on_platform(
                    &Word::literal(path),
                    None,
                    platform,
                );
                (cwd, Some(resource), Some(path.as_str()), None)
            }
            Self::Unresolved => (None, Some(unresolved_resource("filesystem")), None, None),
        };
        InvocationCtx {
            argv: ctx.argv,
            stdin: ctx.stdin,
            argv_provenance: ctx.argv_provenance,
            cwd,
            cwd_resource,
            runtime_cwd,
            scope: ctx.scope,
            cwd_node,
            nest: ctx.nest,
            depth: ctx.depth,
            model_stack: ctx.model_stack.clone(),
        }
    }
}

/// With no bump operand, npm reads workspace versions and the root version.
pub(super) fn npm_version_listing(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
    sub_index: usize,
    options: &NpmOptions,
) {
    options.report_unresolved(builder, node);
    let global = options.global()
        || (options.setting("global") == NpmSetting::Unset
            && npm_environment_setting(ctx, "global") == NpmSetting::Proven);
    if global && options.selects_workspaces() {
        return;
    }
    let root = if global && !options.names("prefix") {
        NpmDirectory::Unresolved
    } else {
        NpmDirectory::from_operand(ctx, npm_local_prefix(options))
    };
    let mut projects = if options.selects_workspaces() {
        npm_projects(builder, ctx, node, sub_index, options)
    } else {
        Vec::new()
    };
    projects.push(root);
    for project in projects {
        let project_ctx = project.context(ctx);
        arg_effect(
            builder,
            &project_ctx,
            node,
            sub_index as u32,
            "filesystem.read",
            project_ctx.resolve_fs_word(&Word::literal("package.json")),
            program_input_attrs(),
        );
    }
}

/// Local project directories npm will visit, including unresolved selection
/// alongside any workspaces we can bind.
pub(in crate::models) fn npm_projects(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
    sub_index: usize,
    options: &NpmOptions,
) -> Vec<NpmDirectory> {
    let root = NpmDirectory::from_operand(ctx, npm_local_prefix(options));
    if !options.selects_workspaces() {
        return vec![root];
    }
    // npm rejects workspace selection in global mode or with --no-workspaces.
    if options.rejects_workspaces() {
        return Vec::new();
    }
    if ctx.nest.source_resolution_disabled.get() {
        return vec![NpmDirectory::Unresolved];
    }
    let root_ctx = root.context(ctx);
    let Some(root) = root_ctx.runtime_cwd else {
        return vec![NpmDirectory::Unresolved];
    };
    let Some(manifest) = workspace_manifest(builder, &root_ctx, node, sub_index) else {
        return vec![NpmDirectory::Unresolved];
    };
    let declarations = manifest
        .get("workspaces")
        .map(|workspaces| workspaces.get("packages").unwrap_or(workspaces).as_array());
    let mut projects = Vec::new();
    if options.setting("include-workspace-root") == NpmSetting::Proven {
        projects.push(root.to_string());
    }
    let patterns = match declarations {
        None if projects.is_empty() => return vec![NpmDirectory::Unresolved],
        None => return projects.into_iter().map(NpmDirectory::Selected).collect(),
        Some(None) => return vec![NpmDirectory::Unresolved],
        Some(Some(patterns)) => patterns,
    };
    let filters = options.workspace_filters();
    if filters.iter().any(|word| {
        word.as_literal()
            .is_none_or(|text| text.contains(['*', '?', '[', '{', '\\']))
    }) || (filters.is_empty() && options.names("workspace"))
    {
        return vec![NpmDirectory::Unresolved];
    }
    let filter_cwd = ctx
        .runtime_cwd
        .filter(|cwd| {
            *cwd == root
                || cwd
                    .strip_prefix(root.trim_end_matches('/'))
                    .is_some_and(|tail| tail.starts_with('/'))
        })
        .unwrap_or(root);
    let mut incomplete = false;
    let mut candidates = Vec::new();
    for pattern in patterns {
        let Some(pattern) = pattern.as_str() else {
            return vec![NpmDirectory::Unresolved];
        };
        let pattern = pattern.trim_end_matches('/');
        // An exclusion may remove a workspace selected by an earlier declaration.
        if pattern.starts_with('!') {
            return vec![NpmDirectory::Unresolved];
        }
        if pattern.is_empty()
            || pattern.starts_with('/')
            || pattern
                .split('/')
                .any(|part| matches!(part, ".." | "node_modules"))
            || pattern.contains(['?', '[', '{', '\\', '(', ')'])
        {
            incomplete = true;
            continue;
        }
        let Some((_, path)) = join_source_path(Some(root), pattern) else {
            incomplete = true;
            continue;
        };
        if !path.contains('*') {
            candidates.push(path);
        } else if let Some(children) = workspace_glob(builder, node, &path) {
            candidates.extend(children);
        } else {
            incomplete = true;
        }
    }
    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut selected = Vec::new();
    for path in candidates {
        if !seen.insert(path.clone()) {
            continue;
        }
        let directory = NpmDirectory::Selected(path.clone());
        let project = directory.context(ctx);
        let Some(manifest) = workspace_manifest(builder, &project, node, sub_index) else {
            incomplete = true;
            continue;
        };
        let name = manifest
            .get("name")
            .and_then(|value| value.as_str())
            .filter(|name| !name.is_empty())
            .map_or_else(|| workspace_folder_name(&path), str::to_owned);
        if !names.insert(name.clone()) {
            return vec![NpmDirectory::Unresolved];
        }
        selected.push((name, path));
    }
    if filters.is_empty() {
        projects.extend(selected.into_iter().map(|(_, path)| path));
    } else {
        for filter in filters.iter().filter_map(Word::as_literal) {
            let path_filter = join_source_path(Some(root), filter).map(|(_, path)| path);
            let exact = join_source_path(Some(filter_cwd), filter).map(|(_, path)| path);
            for (name, path) in &selected {
                if (filter == name
                    || exact.as_ref() == Some(path)
                    || path_filter.as_deref() == Some(parent_dir(path).as_str()))
                    && !projects.contains(path)
                {
                    projects.push(path.clone());
                }
            }
        }
    }
    let mut directories = projects
        .into_iter()
        .map(NpmDirectory::Selected)
        .collect::<Vec<_>>();
    if incomplete || directories.is_empty() {
        directories.push(NpmDirectory::Unresolved);
    }
    directories
}

// npm keeps the immediate @scope directory in the inferred name.
fn workspace_folder_name(path: &str) -> String {
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or_default();
    match parts.next().filter(|parent| parent.starts_with('@')) {
        Some(scope) => format!("{scope}/{name}"),
        None => name.to_owned(),
    }
}

fn workspace_manifest(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
    index: usize,
) -> Option<serde_json::Value> {
    let path = "package.json";
    arg_effect(
        builder,
        ctx,
        node,
        index as u32,
        "filesystem.read",
        ctx.resolve_fs_word(&Word::literal(path)),
        program_input_attrs(),
    );
    let (_, source) = observe_package_data_file(builder, ctx, path)?;
    let manifest: serde_json::Value = serde_json::from_slice(&source).ok()?;
    manifest.is_object().then_some(manifest)
}

/// The common `packages/*` declaration needs a complete directory listing.
/// Complex minimatch patterns remain unresolved.
fn workspace_glob(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    path: &str,
) -> Option<Vec<String>> {
    let parent = path.strip_suffix("/*")?;
    if parent.contains('*') || parent.is_empty() {
        return None;
    }
    let query = ObservationQuery::Listing {
        path: parent.to_owned(),
        depth: Some(1),
    };
    if !effinterp_proto::valid_observation_query(&query) {
        return None;
    }
    let budget = builder.budget();
    let outcome = budget.observe_listing(parent, Some(1), budget.unmodeled_steps());
    builder.node(
        ProvenanceKind::HostObservation {
            query,
            outcome: outcome.clone(),
        },
        &[node],
    );
    let ObservationOutcome::Listing(listing) = outcome else {
        return None;
    };
    Some(
        listing
            .entries
            .into_iter()
            .filter(|entry| {
                matches!(entry.kind, PathKind::Directory | PathKind::Symlink)
                    && !entry.path.starts_with('.')
                    && entry.path != "node_modules"
            })
            .map(|entry| format!("{parent}/{}", entry.path))
            .collect(),
    )
}
