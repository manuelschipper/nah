//! PHP includes resolved through supplied sources with once and cycle semantics.

use std::collections::HashMap;

use effinterp_proto::{
    BoundaryClass, BoundaryReason, ExecutionAssurance, ExecutionContent, ExecutionInputReason,
    ExecutionSelection, ResourceExpr, ResourceIdentity, Subject,
};
use tree_sitter::Node;

use crate::nest::{SourceCandidate, SourceResolution, Transition};
use crate::paths::{join_file, parent_dir};
use crate::{SourcePurpose, SourceRefusal};

use super::super::analyze_file;
use super::super::syntax::{arg_nodes, child_kind, literal_string, text};
use super::PhpWalker;
use super::resource_recovery::resource_fs_path;

/// The include-graph cwd anchored to the source root, so `__DIR__` composes
/// with `..` correctly whether the analysis root was handed an absolute or a
/// repo-relative directory.
fn anchored(cwd: &str) -> String {
    if cwd.starts_with('/') {
        cwd.to_string()
    } else {
        format!("/{cwd}")
    }
}

impl<'a, 'b> PhpWalker<'a, 'b> {
    /// Execute a `require`/`include` (`once` for the `_once` forms): evaluate
    /// the path statically, apply once/cycle semantics, and analyze the
    /// included file as a budget-bounded nested invocation so its effects
    /// chain back through the include site. A dynamic or unresolvable path is
    /// a typed boundary, never silence.
    pub(super) fn follow_php_include(
        &mut self,
        n: Node<'a>,
        once: bool,
        env: &HashMap<String, ResourceExpr>,
    ) {
        let mut c = n.walk();
        let expr = n.named_children(&mut c).next();
        // A URL target is fetched and its body run as PHP when
        // `allow_url_include` is on, which a `-d` option or an unobserved
        // php.ini can set; the fetched source is not analyzed.
        if let Some(target) = expr
            && literal_string(target, self.src).is_some_and(|url| {
                ["http://", "https://", "ftp://"].iter().any(|scheme| {
                    url.get(..scheme.len())
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
                })
            })
        {
            let request = self.net_slot(Some(target), env, n);
            let execution = self.emit(
                self.interpreter_effect("process.code_execution", ("source", "argument")),
                n,
            );
            self.record_transfer(request, execution);
            self.opaque_with_detail(
                BoundaryReason::UNRESOLVED_INCLUDE,
                BoundaryClass::Unresolved,
                n,
                Some("remote included source is not analyzed".to_string()),
            );
            return;
        }
        let Some(spec) = expr.and_then(|e| self.resolve_php_source_path(e, env)) else {
            self.opaque(
                BoundaryReason::DYNAMIC_INCLUDE,
                BoundaryClass::Unresolved,
                n,
            );
            return;
        };
        let Some(path) = self.php_include_path(&spec, once) else {
            self.opaque(
                BoundaryReason::UNRESOLVED_INCLUDE,
                BoundaryClass::Unresolved,
                n,
            );
            return;
        };
        // PHP tracks every included file; a `_once` form skips a file any
        // earlier include already loaded.
        if once && self.inc.included.contains(&path) {
            return;
        }
        if self.inc.stack.iter().any(|p| p == &path) {
            self.opaque(BoundaryReason::INCLUDE_CYCLE, BoundaryClass::Limit, n);
            return;
        }
        let (origin, source) = match self.nest.resolve_source_file(
            self.builder,
            &path,
            SourcePurpose::DependencySource,
            "php",
        ) {
            SourceResolution::Source { origin, source } => (origin, source),
            SourceResolution::Refused(SourceRefusal::Limit { limit }) => {
                self.builder.note_saturated(limit);
                return;
            }
            SourceResolution::Refused(SourceRefusal::Unavailable(reason)) => {
                self.opaque_with_detail(
                    BoundaryReason::UNRESOLVED_INCLUDE,
                    BoundaryClass::Unresolved,
                    n,
                    Some(format!("included source unavailable: {}", reason.as_str())),
                );
                return;
            }
            SourceResolution::UnsupportedEncoding => {
                self.opaque_with_detail(
                    BoundaryReason::UNRESOLVED_INCLUDE,
                    BoundaryClass::Unresolved,
                    n,
                    Some("included source is not valid UTF-8".to_string()),
                );
                return;
            }
            SourceResolution::AlreadySelected => return,
            SourceResolution::Unavailable => {
                self.opaque(
                    BoundaryReason::UNRESOLVED_INCLUDE,
                    BoundaryClass::Unresolved,
                    n,
                );
                return;
            }
        };
        // Invocation analysis composes calls into included functions itself;
        // repository indexing links them in its composer.
        if self.builder.current_execution_is_launched_source() {
            self.nest.dependency_calls.record_followed(
                crate::dependency_calls::DependencyRequestKey {
                    source_cwd: self.nest.current_source_cwd(),
                    language: "php",
                    specifier: path.clone(),
                },
                crate::dependency_calls::FollowedDependency {
                    launch: self.builder.current_dependency_launch(),
                    path: origin.clone(),
                    source: source.clone(),
                    digest: effinterp_proto::content_digest(source.as_bytes()),
                    lang: crate::Lang::Php,
                },
            );
        }
        let dir = parent_dir(&path);
        let site = self.span(n);
        let cwd_resource = self.builder.current_execution_cwd();
        let Some(frame) = self.nest.begin(
            self.builder,
            Transition::file(Subject::Source {
                dialect: None,
                language: "php".to_string(),
                source: source.clone(),
                cwd: self.runtime_cwd.map(str::to_string),
                context: Default::default(),
            })
            .origin(origin)
            .cwd(cwd_resource, self.cwd_node),
            &[site],
            self.depth,
        ) else {
            return;
        };
        let node = frame.scope;
        self.inc.included.insert(path.clone());
        self.inc.stack.push(path);
        analyze_file(
            self.builder,
            self.nest,
            &source,
            Some(&dir),
            self.runtime_cwd,
            self.cwd_node,
            Some(node),
            self.depth + 1,
            self.inc,
            false,
        );
        self.inc.stack.pop();
        frame.end(self.builder);
    }

    /// Retain the new include path only when a reached builtin sets its
    /// literal value unconditionally within this PHP launch. Restores,
    /// dynamic arguments and conditional mutations leave the path unknown.
    pub(super) fn update_php_include_path(&mut self, builtin: &str, args: &[Node<'a>]) {
        let value = match builtin {
            "set_include_path" => args.first().copied(),
            "restore_include_path" => None,
            "ini_set" | "ini_alter" | "ini_restore" => {
                let key = args.first().and_then(|arg| literal_string(*arg, self.src));
                if key
                    .as_deref()
                    .is_some_and(|key| !key.eq_ignore_ascii_case("include_path"))
                {
                    return;
                }
                if builtin != "ini_restore" && key.is_some() {
                    args.get(1).copied()
                } else {
                    None
                }
            }
            _ => return,
        };
        let paths = value
            .filter(|_| {
                self.builder
                    .condition_since(self.inc.launch_condition_depth)
                    .is_none()
            })
            .and_then(|arg| literal_string(arg, self.src))
            .and_then(|value| {
                crate::lang::php::php_include_path_entries(&value, self.builder.path_platform())
            });
        self.nest.php_include_paths.replace(paths);
    }

    /// Explicit paths ignore include_path. For configured searches, a missing
    /// path permits the next entry, but an unknown earlier entry does not.
    fn php_include_path(&mut self, specifier: &str, once: bool) -> Option<String> {
        if specifier.starts_with("./")
            || specifier.starts_with("../")
            || effinterp_proto::is_absolute_path(specifier, self.builder.path_platform())
        {
            return join_file(self.runtime_cwd, specifier).map(|path| anchored(&path));
        }
        let include_paths = self.nest.php_include_paths.borrow();
        let Some(include_paths) = include_paths.as_ref() else {
            drop(include_paths);
            // An unknown include_path can still reach a named write in
            // either fallback directory. Keep that possible code input
            // without asserting that it wins the search.
            if self.record_possible_php_includes(specifier, once) {
                return None;
            }
            // Otherwise retain the caller-local observed traversal.
            return join_file(self.source_cwd, specifier)
                .map(|path| anchored(&path))
                .filter(|path| {
                    matches!(
                        self.builder.written_source(path, |resource, path| {
                            self.nest.source_mutation_may_alias(resource, path)
                        }),
                        crate::builder::WrittenSource::Host
                    )
                });
        };
        if !self.builder.is_host_realm() {
            return None;
        }
        let roots = include_paths
            .iter()
            .map(|entry| join_file(self.runtime_cwd, entry))
            .chain(
                [self.source_cwd, self.runtime_cwd]
                    .into_iter()
                    .map(|root| root.map(str::to_string)),
            );
        let mut seen = std::collections::HashSet::new();
        for root in roots {
            let (namespace, path) = crate::paths::join_source_path(Some(&root?), specifier)?;
            let path = anchored(&path);
            if !seen.insert(path.clone()) {
                continue;
            }
            match self.nest.resolve_source_candidate(
                self.builder,
                &path,
                namespace,
                SourcePurpose::DependencySource,
            ) {
                SourceCandidate::Source(_) | SourceCandidate::Written { .. } => return Some(path),
                SourceCandidate::Refused(SourceRefusal::Unavailable(
                    crate::UnavailableReason::Missing | crate::UnavailableReason::NotAFile,
                )) => continue,
                SourceCandidate::Refused(SourceRefusal::Unavailable(
                    crate::UnavailableReason::Stale,
                )) if self.nest.has_named_source_write(self.builder, &path) => return Some(path),
                _ => return None,
            }
        }
        None
    }

    /// Retain stale, definitely named writes as possible PHP code inputs
    /// when the include_path before the two runtime fallback roots is unknown.
    fn record_possible_php_includes(&mut self, specifier: &str, once: bool) -> bool {
        let mut paths = Vec::new();
        for base in [self.source_cwd, self.runtime_cwd] {
            if let Some(path) = join_file(base, specifier).map(|path| anchored(&path))
                && !paths.contains(&path)
            {
                paths.push(path);
            }
        }
        let mut candidates = vec![crate::value::unresolved_resource("filesystem")];
        candidates.extend(
            paths
                .iter()
                .map(|path| crate::value::fs_path_resource(path)),
        );
        let mut recorded = false;
        for path in paths {
            if (once && self.inc.included.contains(&path))
                || !self.nest.has_named_source_write(self.builder, &path)
            {
                continue;
            }
            let mut input = self.nest.source_input(
                self.builder,
                specifier,
                SourcePurpose::DependencySource,
                ExecutionContent::Unobserved {
                    reason: ExecutionInputReason::Stale,
                },
                "php",
            );
            input.assurance = ExecutionAssurance::Alternatives;
            input.selected = Some(crate::value::fs_path_resource(&path));
            input.selection = ExecutionSelection::Search {
                candidates: candidates.clone(),
                selected: None,
            };
            let selection = self.builder.next_execution();
            self.nest.record_input_boundary(self.builder, &path, input);
            let selection = self.builder.execution_at(selection).map(|_| selection);
            self.builder
                .module_input_effects(&path, Some("php"), selection);
            recorded = true;
        }
        recorded
    }

    /// Statically evaluate an include-path expression: string literals, `.`
    /// concatenation, `__DIR__`, `dirname(...)`, `define()`d constants, and
    /// variables bound to concrete paths. None means the path is dynamic.
    /// `__DIR__` evaluates anchored (leading slash) so `..` composes against
    /// it even when the analysis root's cwd is repo-relative.
    pub(super) fn resolve_php_source_path(
        &self,
        n: Node<'a>,
        env: &HashMap<String, ResourceExpr>,
    ) -> Option<String> {
        match n.kind() {
            "string" | "encapsed_string" => literal_string(n, self.src),
            "parenthesized_expression" => self.resolve_php_source_path(n.named_child(0)?, env),
            "name" => match text(n, self.src) {
                "__DIR__" => self.source_cwd.map(anchored),
                other => self.inc.consts.get(other).cloned(),
            },
            "variable_name" => {
                let name = child_kind(n, "name").map(|x| text(x, self.src))?;
                match self.locals.get(name).or_else(|| env.get(name)) {
                    Some(ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    }) => Some(path.clone()),
                    _ => None,
                }
            }
            "member_access_expression" => resource_fs_path(&self.this_property_value(n)?),
            "class_constant_access_expression" => resource_fs_path(&self.class_constant_value(n)?),
            "scoped_property_access_expression" => {
                resource_fs_path(&self.static_property_value(n)?)
            }
            "binary_expression" => {
                let mut path = String::new();
                let mut stack = vec![n];
                while let Some(part) = stack.pop() {
                    if part.kind() == "binary_expression" {
                        if part
                            .child_by_field_name("operator")
                            .map(|operator| text(operator, self.src))
                            != Some(".")
                        {
                            return None;
                        }
                        let mut cursor = part.walk();
                        let children: Vec<Node> = part.named_children(&mut cursor).collect();
                        stack.extend(children.into_iter().rev());
                    } else {
                        path.push_str(&self.resolve_php_source_path(part, env)?);
                    }
                }
                Some(path)
            }
            "function_call_expression" => {
                if child_kind(n, "name").map(|x| text(x, self.src)) != Some("dirname") {
                    return None;
                }
                let [arg] = arg_nodes(n)[..] else { return None };
                if arg.kind() == "name" && text(arg, self.src) == "__FILE__" {
                    // dirname(__FILE__) is the including file's directory.
                    return self.source_cwd.map(anchored);
                }
                Some(parent_dir(&self.resolve_php_source_path(arg, env)?))
            }
            _ => None,
        }
    }
}
