//! Filesystem effects and constructed paths of pathlib receivers.

use effinterp_proto::{PathPlatform, ResourceExpr, ResourceIdentity, normalize_resource};
use rustpython_parser::ast::{self, Expr};
use rustpython_parser::text_size::TextRange;

use super::PythonWalker;
use super::filesystem_calls::chmod_grants;
use crate::python::call_resolution::{self, keyword_bool, python_call_argument};
use crate::python::file_handles::default_utf8_encoding;
use crate::python::resolve::str_literal;
use crate::{ObjectIdentity, SemanticValue, SemanticValueKind, TypeRef};

/// Lower a constructed pathlib object from its recorded constructor arguments.
pub(in crate::python) fn pathlib_object_resource(value: &SemanticValue) -> Option<ResourceExpr> {
    if !matches!(
        &value.evidence.ty,
        Some(TypeRef::External { path })
            if matches!(
                path.as_str(),
                "pathlib.Path"
                    | "pathlib.PurePath"
                    | "pathlib.PosixPath"
                    | "pathlib.PurePosixPath"
            )
    ) {
        return None;
    }
    let ObjectIdentity::Class { constructor, .. } = &value.as_object()?.identity else {
        return None;
    };
    let mut parts = Vec::new();
    for (index, argument) in constructor.iter().enumerate() {
        let resource = if index > 0
            && let SemanticValueKind::Path {
                source: Some(source),
                ..
            } = &argument.value.kind
        {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath {
                    path: source.clone(),
                },
            }
        } else {
            pathlib_object_resource(&argument.value)
                .unwrap_or_else(|| argument.value.lower_resource())
        };
        parts.push(resource);
    }
    match parts.len() {
        0 => None,
        1 => parts.pop(),
        _ => Some(normalize_resource(
            ResourceExpr::Join { parts },
            PathPlatform::Posix,
        )),
    }
}

/// The patterns that select under the shared matcher what a pathlib glob of
/// `glob` below `path` selects. A pathlib wildcard also matches a leading `.`,
/// which the shared segment wildcards match only where it is spelled, so each
/// component a wildcard starts is also spelled as the hidden names it can take:
/// `*.txt` as `.*.txt` and `.txt` beside itself, and `line_*.png` alone. A
/// whole `**` component takes hidden descendants in both. Past the spelling
/// budget, directory components with hidden spellings are read as `**` from
/// the left until it fits, which keeps the literal components and the final
/// one. A glob not known to
/// match case-sensitively is first spelled case-insensitively
/// (`case_insensitive_glob`). One the shared syntax cannot read keeps a
/// conservative bound.
pub(super) fn pathlib_glob_patterns(
    path: &str,
    glob: &str,
    recursive: bool,
    case_sensitive: bool,
) -> Vec<String> {
    let root = crate::paths::escape_fs_glob_path(path.trim_end_matches('/'));
    let folded;
    let glob = if case_sensitive {
        glob
    } else {
        match case_insensitive_glob(glob) {
            Some(spelled) => {
                folded = spelled;
                &folded
            }
            None => return vec![format!("{root}/**")],
        }
    };
    if effinterp_proto::validate_glob(glob).is_err() {
        if !recursive && let Some((prefix, _)) = effinterp_proto::glob_parent_prefix(glob) {
            let prefix = crate::paths::normalize_path(&format!("{path}/{prefix}"));
            return vec![format!(
                "{}/**",
                crate::paths::escape_fs_glob_path(prefix.trim_end_matches('/'))
            )];
        }
        // Recursive searches traverse ** before the operand's parent segments;
        // keep that unsupported traversal visible to resource validation.
        return vec![if recursive {
            format!("{root}/**/{glob}")
        } else {
            format!("{root}/{glob}")
        }];
    }
    let glob = if recursive {
        format!("**/{glob}")
    } else {
        glob.to_owned()
    };
    let mut components = glob.split('/').map(hidden_spellings).collect::<Vec<_>>();
    // From the left, until the spellings fit, a directory component with
    // hidden spellings is read as `**`.
    let last = components.len() - 1;
    for index in 0..last {
        if spelled_count(&components) <= MAX_PATHLIB_GLOB_PATTERNS {
            break;
        }
        if components[index].len() > 1 {
            components[index] = vec!["**".to_owned()];
        }
    }
    if spelled_count(&components) > MAX_PATHLIB_GLOB_PATTERNS {
        return vec![format!("{root}/**")];
    }
    components.dedup_by(|next, previous| *next == ["**"] && *previous == ["**"]);
    let mut patterns = vec![root];
    for spellings in &components {
        patterns = patterns
            .iter()
            .flat_map(|prefix| {
                spellings
                    .iter()
                    .map(move |spelling| format!("{prefix}/{spelling}"))
            })
            .collect();
    }
    patterns
}

/// `glob` spelled for the shared matcher's case-sensitive syntax as pathlib
/// matches it with `case_sensitive=False`, through `re.IGNORECASE`: each
/// letter as a class of the spellings that fold to it, including the four
/// non-ASCII letters that fold to ASCII ones, a class with the folded
/// spellings of its letters (`folded_class`), and any other non-ASCII
/// character as `?`. None for a class that does not close in its component.
fn case_insensitive_glob(glob: &str) -> Option<String> {
    let mut spelled = String::new();
    let mut rest = glob;
    while let Some(c) = rest.chars().next() {
        if c == '[' {
            let body = &rest[1..];
            let start = usize::from(body.starts_with('!'));
            let first = start + usize::from(body[start..].starts_with(']'));
            let end = first + body[first..].find(']')?;
            if body[..end].contains('/') {
                return None;
            }
            match folded_class(&body[..end]) {
                Some(class) => spelled.push_str(&class),
                None => spelled.push('?'),
            }
            rest = &body[end + 1..];
            continue;
        }
        match c.to_ascii_lowercase() {
            'i' => spelled.push_str("[iI\u{130}\u{131}]"),
            's' => spelled.push_str("[sS\u{17f}]"),
            'k' => spelled.push_str("[kK\u{212a}]"),
            lower if lower.is_ascii_lowercase() => {
                spelled.push('[');
                spelled.push(lower);
                spelled.push(lower.to_ascii_uppercase());
                spelled.push(']');
            }
            _ if !c.is_ascii() => spelled.push('?'),
            _ => spelled.push(c),
        }
        rest = &rest[c.len_utf8()..];
    }
    Some(spelled)
}

/// A pathlib class body (between `[` and `]`) as the shared matcher's class
/// of the same names under `re.IGNORECASE`: each letter member, and each
/// range of letters, joined by its other case and the non-ASCII letters that
/// fold to it. None, read as `?`, for a member the shared syntax reads
/// differently (`^`, `[`, `\`), a non-ASCII member, or a range that mixes
/// letters with other characters.
fn folded_class(body: &str) -> Option<String> {
    let (negated, members) = match body.strip_prefix('!') {
        Some(members) => (true, members),
        None => (false, body),
    };
    if members.contains(['^', '[', '\\']) || !members.is_ascii() {
        return None;
    }
    let chars = members.chars().collect::<Vec<_>>();
    let mut folded = String::from(if negated { "[!" } else { "[" });
    let fold_extra = |c: char, out: &mut String| match c {
        'i' => out.push_str("\u{130}\u{131}"),
        's' => out.push('\u{17f}'),
        'k' => out.push('\u{212a}'),
        _ => {}
    };
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        if index + 2 < chars.len() && chars[index + 1] == '-' {
            let (low, high) = (c, chars[index + 2]);
            let letters = (low..=high).filter(char::is_ascii_alphabetic).count();
            if letters == 0 {
                folded.extend([low, '-', high]);
            } else if (low.is_ascii_lowercase() && high.is_ascii_lowercase())
                || (low.is_ascii_uppercase() && high.is_ascii_uppercase())
            {
                let (lower, upper) = (low.to_ascii_lowercase(), high.to_ascii_lowercase());
                folded.extend([lower, '-', upper]);
                folded.extend([lower.to_ascii_uppercase(), '-', upper.to_ascii_uppercase()]);
                for letter in lower..=upper {
                    fold_extra(letter, &mut folded);
                }
            } else {
                return None;
            }
            index += 3;
            continue;
        }
        if c.is_ascii_alphabetic() {
            folded.push(c.to_ascii_lowercase());
            folded.push(c.to_ascii_uppercase());
            fold_extra(c.to_ascii_lowercase(), &mut folded);
        } else {
            folded.push(c);
        }
        index += 1;
    }
    folded.push(']');
    Some(folded)
}

/// Whether a pathlib glob call keeps POSIX case-sensitive matching: it
/// passes no `case_sensitive`, or `True` or `None`, and no `**` mapping that
/// could carry one.
fn matches_case_sensitively(call: &ast::ExprCall) -> bool {
    call.keywords
        .iter()
        .all(|keyword| match keyword.arg.as_deref() {
            None => false,
            Some("case_sensitive") => matches!(
                &keyword.value,
                Expr::Constant(constant)
                    if matches!(constant.value, ast::Constant::Bool(true) | ast::Constant::None)
            ),
            Some(_) => true,
        })
}

/// How many patterns the spellings of each component make together.
fn spelled_count(components: &[Vec<String>]) -> usize {
    components
        .iter()
        .try_fold(1usize, |count, spellings| {
            count.checked_mul(spellings.len())
        })
        .unwrap_or(usize::MAX)
}

/// The most patterns one pathlib glob is spelled as.
const MAX_PATHLIB_GLOB_PATTERNS: usize = 8;

/// `component` and, where a wildcard starts it, the shared-matcher spellings
/// of the names with a leading `.` it matches under pathlib: a `*` takes the
/// `.` and more, or nothing before a part that takes the `.` itself; a `?`, or
/// a class that can match `.`, takes the `.`. Pathlib reads a class as
/// `fnmatch` does: only `!` negates, and `^`, `[` and `\` are members, so
/// a class holding those is assumed to take the `.`.
fn hidden_spellings(component: &str) -> Vec<String> {
    let mut spellings = vec![component.to_owned()];
    if component == "**" {
        return spellings;
    }
    let mut rest = component;
    while let Some(after) = rest.strip_prefix('*') {
        spellings.push(format!(".{rest}"));
        rest = after;
    }
    if rest.len() < component.len() && rest.starts_with('.') {
        spellings.push(rest.to_owned());
    } else if let Some(after) = rest.strip_prefix('?') {
        spellings.push(format!(".{after}"));
    } else if let Some(body) = rest.strip_prefix('[') {
        let negated = body.starts_with(['!', '^']);
        let start = usize::from(negated);
        // A `]` first in the class is one of its members.
        let first = start + usize::from(body[start..].starts_with(']'));
        match body[first..].find(']') {
            Some(end) => {
                let class = &body[..first + end];
                // fnmatch reads a leading `^`, and a `!` after it, as members,
                // which the shared matcher reads as negation. Neither is a `.`,
                // so the class takes the `.` only if the rest of it does.
                let tested = match class.strip_prefix('^') {
                    Some(rest) => rest.trim_start_matches(['^', '!']),
                    None => class,
                };
                let read_alike = !tested.starts_with('^') && !tested.contains(['[', '\\']);
                if !read_alike
                    || !tested.is_empty()
                        && effinterp_proto::glob_match_hidden(&format!("[{tested}]"), ".")
                            .unwrap_or(true)
                {
                    spellings.push(format!(".{}", &body[first + end + 1..]));
                }
            }
            None => spellings.push(".*".to_owned()),
        }
    }
    spellings.dedup();
    spellings
}

impl PythonWalker<'_, '_> {
    /// Pathlib dispatch uses the known receiver path or a symbolic typed parameter.
    pub(super) fn model_pathlib_method(&mut self, call: &ast::ExprCall, span: TextRange) -> bool {
        if let Expr::Attribute(attr) = call.func.as_ref()
            && self.is_path_method_receiver(attr.attr.as_str(), &attr.value)
        {
            let resource = self.resolve_fs(&attr.value);
            self.path_resource_method(attr.attr.as_str(), call, resource, span);
            return true;
        }
        if let Some((method, resource)) = self.typed_path_call(call) {
            self.path_resource_method(&method, call, resource, span);
            return true;
        }
        false
    }

    fn path_resource_method(
        &mut self,
        method: &str,
        call: &ast::ExprCall,
        resource: ResourceExpr,
        span: TextRange,
    ) {
        let node = self.span_node(span);
        if method == "read_text" && !self.safe_codec(call) {
            self.emit_unresolved_call(
                "pathlib.Path.read_text codec",
                effinterp_proto::BoundaryReason::EXTERNAL_UNMODELED,
                effinterp_proto::BoundaryClass::Unmodeled,
                crate::external::ALL_DOMAINS,
                span,
                call_resolution::python_callee_reference("pathlib.Path.read_text"),
            );
        }
        if matches!(resource, ResourceExpr::Unresolved { .. }) {
            self.opaque_boundary("filesystem argument is not statically bounded", node);
        }
        // Every arm reports the slot it emitted; only the transfer arm pairs
        // them, so the rest are discarded here.
        let _emitted = match method {
            "read_text" | "read_bytes" => {
                let read = self.emit("filesystem.read", resource, &[], node);
                self.set_effect_string_attribute(read, "access_purpose", "program_input");
                read
            }
            "write_text" | "write_bytes" => {
                let data = python_call_argument(call, 0, "data");
                let encoding = python_call_argument(call, 1, "encoding");
                let plain_text = method == "write_text"
                    && call.args.len() + call.keywords.len() == 1 + usize::from(encoding.is_some())
                    && super::python_call_signature_matches(call, 0, 2, &["data", "encoding"])
                    && default_utf8_encoding(encoding);
                let content = data.and_then(str_literal);
                // Path.write_text opens the file after evaluating its arguments.
                let edit = if plain_text
                    && content.is_none()
                    && self.capture.is_none()
                    && let Some(data) = data
                    && let Some(destination) = self.concrete_text_path(resource.clone())
                {
                    self.text_edit_fragment(
                        data,
                        &destination,
                        self.builder.source_write_count(),
                        true,
                    )
                } else {
                    None
                };
                let write = self.emit("filesystem.write", resource, &[("truncate", true)], node);
                self.set_effect_string_attribute(write, "disclosure", "contents");
                if let Some(data) = data {
                    match content {
                        Some(content) if plain_text => {
                            if self.capture.is_some() {
                                self.set_effect_string_attribute(
                                    write,
                                    "written_content",
                                    &content,
                                );
                            } else if let Some(write) = write {
                                self.predict_text_file_write(write, data, &content, false);
                            }
                        }
                        Some(content) => {
                            self.set_effect_string_attribute(write, "written_content", &content)
                        }
                        // `write_text` rejects bytes.
                        None if method == "write_bytes" => {
                            self.mark_embedded_archive(write, data, true)
                        }
                        None => {
                            if let (Some(write), Some((fragment, spelled))) = (write, edit) {
                                self.note_text_edit(write, data, &fragment, spelled);
                            }
                        }
                    }
                }
                write
            }
            "touch" => self.emit("filesystem.write", resource, &[], node),
            // `Path(p).open(mode)` — the mode is this call's first argument.
            "open" => {
                self.open_by_mode(call, 0, resource, node);
                None
            }
            "unlink" | "rmdir" => self.emit("filesystem.delete", resource, &[], node),
            "mkdir" => self.emit(
                "filesystem.create",
                resource,
                &[("parents", keyword_bool(call, "parents").unwrap_or(false))],
                node,
            ),
            // A proven rename moves the source entry: the source entry is
            // deleted and the destination entry written, with no source
            // content read to invent. `filesystem.move` stays as the semantic
            // layer over that pair and does not pair a second time.
            "rename" | "replace" => {
                self.emit(
                    "filesystem.move",
                    resource.clone(),
                    &[("recursive", true)],
                    node,
                );
                let source = self.emit("filesystem.delete", resource, &[], node);
                let destination = python_call_argument(call, 0, "target").and_then(|target| {
                    let target = self.resolve_fs(target);
                    self.emit("filesystem.write", target, &[], node)
                });
                self.set_effect_string_attribute(destination, "disclosure", "contents");
                self.record_exact_transfer(source, destination);
                destination
            }
            "exists" | "is_file" | "is_dir" | "stat" => {
                self.emit("filesystem.read", resource, &[("metadata", true)], node)
            }
            // The same permission change `os.chmod` states.
            "chmod" => {
                let grants = chmod_grants(python_call_argument(call, 0, "mode"));
                let effect = self.emit("filesystem.metadata", resource, &grants, node);
                self.set_effect_action(effect, "chmod");
                effect
            }
            // `link.symlink_to(target)` and `link.hardlink_to(target)` create
            // the receiver as a new entry, mirroring `os.symlink(target, link)`
            // and `os.link(target, link)`: a hard link also reads the target's
            // inode metadata and pairs it with the new name.
            "symlink_to" => self.emit("filesystem.create", resource, &[("symlink", true)], node),
            "hardlink_to" => {
                let destination =
                    self.emit("filesystem.create", resource, &[("symlink", false)], node);
                if let Some(target) = python_call_argument(call, 0, "target") {
                    let target = self.resolve_fs(target);
                    if matches!(
                        target,
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { .. }
                        }
                    ) {
                        let source =
                            self.emit("filesystem.read", target, &[("metadata", true)], node);
                        self.record_exact_transfer(source, destination);
                    }
                }
                destination
            }
            "iterdir" => {
                let read = self.emit("filesystem.read", resource, &[], node);
                self.set_effect_string_attribute(read, "access_purpose", "program_input");
                read
            }
            "glob" | "rglob" => {
                let glob = python_call_argument(call, 0, "pattern").and_then(str_literal);
                let patterns = match (&resource, glob) {
                    (
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        },
                        Some(glob),
                    ) => pathlib_glob_patterns(
                        path,
                        &glob,
                        method == "rglob",
                        matches_case_sensitively(call),
                    )
                    .into_iter()
                    .map(|glob| ResourceExpr::Pattern {
                        pattern: effinterp_proto::ResourcePattern::FsPath {
                            glob,
                            narrowing: Default::default(),
                        },
                    })
                    .collect(),
                    _ => vec![resource],
                };
                // One read for each spelling the glob's matches need.
                let mut read = None;
                for pattern in patterns {
                    read = self.emit("filesystem.read", pattern, &[], node);
                    self.set_effect_string_attribute(read, "access_purpose", "program_input");
                }
                read
            }
            _ => None,
        };
    }

    pub(in crate::python) fn typed_path_call(
        &self,
        call: &ast::ExprCall,
    ) -> Option<(String, ResourceExpr)> {
        let Expr::Attribute(method) = call.func.as_ref() else {
            return None;
        };
        let resource = match method.value.as_ref() {
            Expr::Name(name) if self.current_path_params.contains(name.id.as_str()) => {
                ResourceExpr::Parameter {
                    name: name.id.to_string(),
                }
            }
            Expr::Attribute(attr) if matches!(attr.value.as_ref(), Expr::Name(name) if name.id.as_str() == "self") => {
                self.is_current_path_attr(attr.attr.as_str())
                    .then(|| ResourceExpr::Parameter {
                        name: format!("self.{}", attr.attr),
                    })?
            }
            _ => return None,
        };
        Some((method.attr.to_string(), resource))
    }
}
