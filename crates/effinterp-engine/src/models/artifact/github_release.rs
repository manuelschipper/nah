use effinterp_proto::{
    ArtifactEcosystem, ArtifactReference, AttrValue, BoundaryReason, CoverageLevel, Domain,
    ProvenanceKind, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use super::artifact_effects::{
    artifact_boundary, artifact_environment_boundary, artifact_resource, emit_artifact_mutation,
    literal_artifact_field, unresolved_artifact,
};
use super::artifact_options::ArtifactOptions;
use super::github_gist::{gist_add_reads_stdin, gist_create_reads_stdin, github_gist_add_file};
use super::github_release_download::{github_release_download_assets, release_download_refusal};
use super::github_release_options::GhArguments;
use super::github_release_paths::issue_artifact_destination;
use crate::builder::PlanBuilder;
use crate::models::common::{
    Attrs, arg_effect, boundary, program_input_attrs, reviewed_source_node, unnamed_download_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{
    CommandModel, InvocationCtx, ModelBindingEnd, ModelCausalBinding, gh_auth, gh_refs,
    model_application_node,
};
use crate::nest::word_resource;
use crate::resource_transfer::TransferBinding;
use crate::word::Word;

struct GithubRelease {
    owner: Box<dyn CommandModel>,
}

/// Extend the declarative gh model while leaving release deletion syntax to that model.
pub(in crate::models) fn with_github_releases(
    owner: Box<dyn CommandModel>,
) -> Box<dyn CommandModel> {
    Box::new(GithubRelease { owner })
}

impl CommandModel for GithubRelease {
    fn domains(&self) -> &'static [&'static str] {
        &[
            "artifact",
            "credential",
            "environment",
            "filesystem",
            "git",
            "network",
            "process",
        ]
    }

    fn id(&self) -> &'static str {
        "p18b/devtools/gh@v2"
    }
    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let Some(arguments) = GhArguments::parse(argv) else {
            return self.owner.causal_bindings(argv);
        };
        if arguments.informational {
            return Vec::new();
        }
        let projected: Vec<_> = arguments
            .projected(argv)
            .into_iter()
            .map(|(_, word)| word)
            .collect();
        let mut bindings = self.owner.causal_bindings(&projected);
        bindings.extend(gh_auth::bindings(&arguments, argv));
        let notes_stdin = arguments.path.starts_with("release ")
            && arguments
                .last("--notes-file")
                .and_then(|flag| flag.value.as_ref())
                .and_then(Word::as_literal)
                == Some("-");
        if notes_stdin {
            bindings.push(ModelCausalBinding {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: ModelBindingEnd::Port(effinterp_proto::Port::Stdin),
                to: ModelBindingEnd::Effect {
                    operation: "network.upload".into(),
                    selection: effinterp_model_schema::EffectSelection::All,
                },
            });
        }
        // The gh document binds stdin to a gist conservatively; a literal
        // `gh gist create` whose files are missing or `-` uploads stdin itself.
        if gist_create_reads_stdin(&arguments, argv) || gist_add_reads_stdin(&arguments, argv) {
            bindings.push(ModelCausalBinding {
                assurance: effinterp_proto::CausalAssurance::Exact,
                from: ModelBindingEnd::Port(effinterp_proto::Port::Stdin),
                to: ModelBindingEnd::Effect {
                    operation: "network.upload".into(),
                    selection: effinterp_model_schema::EffectSelection::All,
                },
            });
        }
        if arguments.path == "release create" {
            bindings.push(ModelCausalBinding {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: ModelBindingEnd::Effect {
                    operation: "filesystem.read".into(),
                    selection: effinterp_model_schema::EffectSelection::All,
                },
                to: ModelBindingEnd::Effect {
                    operation: "network.upload".into(),
                    selection: effinterp_model_schema::EffectSelection::All,
                },
            });
        }
        bindings
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        let Some(args) = GhArguments::parse(ctx.argv) else {
            let owner = model_application_node(builder, self.owner.as_ref(), &[node]);
            self.owner.apply(builder, ctx, owner);
            return;
        };
        unrecognized_arguments_boundary(
            builder,
            node,
            &[
                "artifact",
                "credential",
                "filesystem",
                "git",
                "network",
                "process",
            ],
            &args.rejected,
        );
        if args.informational {
            return;
        }
        args.describe_options(builder, ctx, node);
        if args.path.is_empty() || args.missing_value {
            return;
        }
        if args.path == "issue artifact download" {
            issue_artifact_destination(builder, ctx, node, &args);
        }
        if gh_auth::apply(builder, ctx, node, &args) {
            if args.path == "auth token" && !args.enabled("--no-refresh") {
                artifact_environment_boundary(
                    builder,
                    node,
                    &["network", "process"],
                    BoundaryReason::ENVIRONMENT_CONFIGURATION,
                    "gh auth token uses the configured credential store and may refresh the token",
                );
            }
            return;
        }
        if args.path == "release create" {
            self.create_release(builder, ctx, node, &args);
            return;
        }
        if args.path == "extension exec" {
            boundary(
                builder,
                node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                effinterp_proto::BoundaryClass::Unmodeled,
                &["process"],
                "gh extension exec forwards its arguments to the installed extension",
            );
            return;
        }
        if !args.declared {
            boundary(
                builder,
                node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                effinterp_proto::BoundaryClass::Unmodeled,
                &["network", "process"],
                &format!("gh {} has no request model", args.path),
            );
            return;
        }
        if args.path == "release download"
            && let Some(reason) = release_download_refusal(&args)
        {
            boundary(
                builder,
                node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                effinterp_proto::BoundaryClass::Unmodeled,
                &["filesystem", "network"],
                reason,
            );
            return;
        }
        let gist_input = github_gist_add_file(builder, ctx, node, &args);
        let start = builder.effects_len();
        let projection = args.projected(ctx.argv);
        let provenance: Vec<_> = projection
            .iter()
            .map(|(index, _)| ctx.argv_provenance_at(builder, *index))
            .collect();
        let (positions, argv): (Vec<_>, Vec<_>) = projection.into_iter().unzip();
        let projected_ctx = InvocationCtx {
            argv: &argv,
            argv_provenance: Some(&provenance),
            cwd_resource: ctx.cwd_resource.clone(),
            model_stack: ctx.model_stack.clone(),
            ..*ctx
        };
        let outer = ctx.scope.map(|scope| {
            let positions = positions
                .into_iter()
                .map(|index| {
                    builder
                        .argument_positions
                        .as_ref()
                        .filter(|(owner, _)| *owner == scope)
                        .and_then(|(_, written)| written.get(index).copied())
                        .unwrap_or(index as u32)
                })
                .collect::<Vec<_>>();
            builder.argument_positions.replace((scope, positions))
        });
        let owner_node = model_application_node(builder, self.owner.as_ref(), &[node]);
        self.owner.apply(builder, &projected_ctx, owner_node);
        if let Some(outer) = outer {
            builder.argument_positions = outer;
        }
        if args.path == "release delete" {
            self.release_deletion(builder, ctx, owner_node, start, &args);
        }
        if args.path == "release download" {
            github_release_download_assets(builder, ctx, node, start, &args);
        }
        if args.path == "run download" {
            // Artifact contents have remote-selected paths, including nested
            // entries under each artifact's directory.
            let attrs = unnamed_download_attrs(
                builder,
                ctx,
                args.last("--dir").and_then(|flag| flag.value.as_ref()),
                true,
            )
            .into_iter()
            .collect::<Vec<_>>();
            for index in start..builder.effects_len() {
                if builder.effect_operation(index) == Some("filesystem.write") {
                    builder.extend_effect_evidence(index, attrs.clone());
                }
            }
        }
        if let Some(read) = gist_input
            && let Some(upload) = (start..builder.effects_len())
                .find(|&index| builder.effect_operation(index) == Some("network.upload"))
        {
            builder.transfer_binding(TransferBinding::new(read, upload as u32));
        }
        if args.path == "api"
            && let [route] = args.operands.as_slice()
            && (start..builder.effects_len()).any(|index| {
                matches!(
                    builder.effect_operation(index),
                    Some("network.upload" | "network.delete_request")
                )
            })
        {
            gh_refs::api_ref_request(
                builder,
                ctx,
                node,
                *route,
                args.flags
                    .iter()
                    .filter_map(|flag| flag.value.as_ref().map(|value| (flag.name, value))),
            );
        }
    }
}

impl GithubRelease {
    fn release_deletion(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        owner_node: ProvenanceRef,
        start: usize,
        args: &GhArguments<'_>,
    ) {
        // The declarative leaf owns deletion syntax and controls. Preserve the
        // artifact effect only when that leaf accepted a release deletion.
        let accepted = (start..builder.effects_len()).find(|&index| {
            builder.effect_string_attribute(index, "hosted_object_kind") == Some("release")
        });
        let Some(effect) = accepted else {
            return;
        };
        let tag = builder
            .effect_string_attribute(effect, "hosted_target")
            .unwrap()
            .to_string();
        let repo = builder.effect_string_attribute(effect, "hosted_repository");
        let (endpoint, name) = match repo
            .map(|repo| repo.split('/').collect::<Vec<_>>())
            .as_deref()
        {
            Some([host, owner, repo]) => (
                literal_artifact_field(host),
                literal_artifact_field(&format!("{owner}/{repo}")),
            ),
            Some([owner, repo]) => (
                unresolved_artifact(),
                literal_artifact_field(&format!("{owner}/{repo}")),
            ),
            _ => (unresolved_artifact(), unresolved_artifact()),
        };
        builder.declare_coverage(Domain::new("artifact"), CoverageLevel::Full);
        if endpoint == unresolved_artifact() {
            artifact_boundary(
                builder,
                owner_node,
                &["artifact"],
                BoundaryReason::MODEL_COVERAGE,
                "GitHub release endpoint requires repository or host context",
            );
        }
        let Some(&index) = args.operands.first() else {
            return;
        };
        arg_effect(
            builder,
            ctx,
            owner_node,
            index as u32,
            "artifact.delete",
            artifact_resource(
                ArtifactEcosystem::GithubRelease,
                endpoint,
                name,
                ArtifactReference::Tag {
                    value: literal_artifact_field(&tag),
                },
            ),
            Attrs::new(),
        );
    }

    fn create_release(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        node: ProvenanceRef,
        args: &GhArguments<'_>,
    ) {
        let node = reviewed_source_node(
            builder,
            ctx,
            node,
            "gh/release@2026-09-09:https://cli.github.com/manual/gh_release_create;https://cli.github.com/manual/gh_release_delete",
        );
        let mut parsed = ArtifactOptions {
            operands: args.operands.clone(),
            ..ArtifactOptions::default()
        };
        for flag in &args.flags {
            let value = flag.value.clone().unwrap_or_else(|| Word::literal("true"));
            parsed.values.insert(flag.name.into(), value);
        }
        if !args.invalid.is_empty() {
            artifact_boundary(
                builder,
                node,
                &["artifact", "network", "git", "filesystem"],
                BoundaryReason::MODEL_COVERAGE,
                "invalid gh release option value",
            );
            return;
        }
        for variable in ["GH_TOKEN", "GITHUB_TOKEN", "GH_HOST", "GH_CONFIG_DIR"] {
            arg_effect(
                builder,
                ctx,
                node,
                0,
                "environment.read",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable {
                        name: variable.into(),
                    },
                },
                Attrs::new(),
            );
        }
        let config_paths = [
            ("GH_CONFIG_DIR", "/hosts.yml"),
            ("XDG_CONFIG_HOME", "/gh/hosts.yml"),
            ("HOME", "/.config/gh/hosts.yml"),
        ]
        .into_iter()
        .map(|(variable, suffix)| {
            ctx.resolve_fs_word(&Word::new(vec![
                crate::word::WordPart::Env(variable.into()),
                crate::word::WordPart::Literal(suffix.into()),
            ]))
        })
        .collect();
        arg_effect(
            builder,
            ctx,
            node,
            0,
            "filesystem.read",
            ResourceExpr::Union {
                alternatives: config_paths,
            },
            Attrs::new(),
        );
        artifact_environment_boundary(
            builder,
            node,
            &["environment"],
            BoundaryReason::ENVIRONMENT_CONFIGURATION,
            "GitHub CLI configuration may read additional environment inputs",
        );
        let mut endpoint = unresolved_artifact();
        let mut name = unresolved_artifact();
        if let Some(repo) = parsed.text("--repo") {
            let pieces: Vec<_> = repo.split('/').collect();
            if pieces.iter().all(|s| !s.is_empty()) {
                match pieces.as_slice() {
                    [owner, repo] => {
                        endpoint = literal_artifact_field("github.com");
                        name = literal_artifact_field(&format!("{owner}/{repo}"));
                    }
                    [host, owner, repo] => {
                        endpoint = literal_artifact_field(host);
                        name = literal_artifact_field(&format!("{owner}/{repo}"));
                    }
                    _ => {}
                }
            }
        }
        if endpoint == unresolved_artifact() {
            artifact_boundary(
                builder,
                node,
                &["artifact", "network"],
                BoundaryReason::MODEL_COVERAGE,
                "GitHub repository evidence is missing or symbolic",
            );
        }
        let index = parsed.operands.first().copied().unwrap_or(0);
        let tag = parsed
            .operands
            .first()
            .map(|index| word_resource(&ctx.argv[*index]))
            .unwrap_or_else(unresolved_artifact);
        if parsed.operands.is_empty() || ctx.argv[index].as_literal().is_none_or(str::is_empty) {
            artifact_boundary(
                builder,
                node,
                &["artifact"],
                BoundaryReason::MODEL_COVERAGE,
                "GitHub release tag is interactive or symbolic",
            );
        }
        for &index in parsed.operands.iter().skip(1) {
            let Some(path) = ctx.argv[index].as_literal() else {
                artifact_boundary(
                    builder,
                    node,
                    &["filesystem", "network"],
                    BoundaryReason::MODEL_COVERAGE,
                    "symbolic GitHub release asset inventory",
                );
                continue;
            };
            let path = path.split('#').next().unwrap();
            arg_effect(
                builder,
                ctx,
                node,
                index as u32,
                "filesystem.read",
                ctx.resolve_fs_word(&Word::literal(path)),
                program_input_attrs(),
            );
        }
        if let Some(flag) = args.last("--notes-file")
            && let Some(notes) = flag
                .value
                .as_ref()
                .filter(|value| value.as_literal() != Some(""))
        {
            if notes.as_literal() == Some("-") {
                if let Some(stdin) = ctx.stdin {
                    let _ = builder.node(
                        ProvenanceKind::ModelApplication {
                            model: "gh/release-notes-stdin@v1".into(),
                        },
                        &stdin.provenance,
                    );
                }
            } else {
                arg_effect(
                    builder,
                    ctx,
                    node,
                    flag.value_index as u32,
                    "filesystem.read",
                    ctx.resolve_fs_word(notes),
                    program_input_attrs(),
                );
            }
        }
        if !parsed.boolean("--verify-tag") {
            artifact_boundary(
                builder,
                node,
                &["git"],
                BoundaryReason::MODEL_COVERAGE,
                "gh may create a remote Git tag; GitRepository cannot locate remote refs",
            );
        }
        let attrs = parsed
            .values
            .iter()
            .filter_map(|(key, value)| {
                value.as_literal().map(|v| {
                    (
                        key.trim_start_matches('-').into(),
                        AttrValue::String(v.into()),
                    )
                })
            })
            .collect();
        emit_artifact_mutation(
            builder,
            ctx,
            node,
            None,
            index,
            if parsed.boolean("--draft") {
                "artifact.create"
            } else {
                "artifact.publish"
            },
            artifact_resource(
                ArtifactEcosystem::GithubRelease,
                endpoint,
                name,
                ArtifactReference::Tag {
                    value: if tag == literal_artifact_field("") {
                        unresolved_artifact()
                    } else {
                        tag
                    },
                },
            ),
            attrs,
            None,
        );
    }
}
