#![allow(clippy::disallowed_methods)]

//! Check workspace `src/`, `models/` and `tests/fixtures/` JSON, JSONL and TOML
//! files, except Cargo manifests. Shipped files need a production Rust include
//! or direct file read with a static path, or the model build script's JSON
//! tree loader. Fixture files can also be named by a Rust string path in a test
//! or by the existing suites that read fixtures by directory or case name.
//! Test-only modules reached through Rust module declarations count only for fixtures.
//! Paths are resolved against the reader, crate or workspace as appropriate.
//! Comments, docs and same-name files elsewhere do not establish a reader.
//! Extend the check for a new computed path, generator or directory convention.

use super::tool_knowledge::{
    check_exceptions, crate_roots, impl_item_attrs, item_attrs, parse_rust, rust_tree,
    source_paths, test_only, test_path, trait_item_attrs,
};
use gates::{files_matching, workspace_root};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprCall, ExprForLoop, ExprLit, ExprMethodCall, ImplItem, Item, Lit, LitStr,
    Macro, Token, TraitItem,
};

fn data_file(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name != "Cargo.toml")
        && matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("json" | "jsonl" | "toml")
        )
}

fn normalized(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            _ => result.push(part),
        }
    }
    result
}

fn string(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(value),
            ..
        }) => Some(value.value()),
        _ => None,
    }
}

fn macro_name(node: &Macro) -> &syn::Ident {
    &node.path.segments.last().unwrap().ident
}

fn static_text(expr: &Expr, krate: &Path) -> Option<String> {
    if let Expr::Macro(node) = expr {
        return match macro_name(&node.mac).to_string().as_str() {
            "env" if node.mac.parse_body::<LitStr>().ok()?.value() == "CARGO_MANIFEST_DIR" => {
                Some(krate.to_str()?.to_owned())
            }
            "concat" => {
                let parts = node
                    .mac
                    .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
                    .ok()?;
                parts.iter().map(|part| static_text(part, krate)).collect()
            }
            _ => None,
        };
    }
    string(expr)
}

fn static_path(expr: &Expr, krate: &Path) -> Option<PathBuf> {
    match expr {
        Expr::Reference(node) => static_path(&node.expr, krate),
        Expr::Call(node)
            if call_ends_with(node, ["Path", "new"])
                || call_ends_with(node, ["PathBuf", "from"]) =>
        {
            static_path(node.args.first()?, krate)
        }
        Expr::MethodCall(node) if node.method == "join" && node.args.len() == 1 => {
            Some(static_path(&node.receiver, krate)?.join(static_text(node.args.first()?, krate)?))
        }
        _ => static_text(expr, krate).map(PathBuf::from),
    }
}

fn call_name(call: &ExprCall) -> Option<String> {
    let Expr::Path(path) = call.func.as_ref() else {
        return None;
    };
    Some(path.path.segments.last()?.ident.to_string())
}

fn call_ends_with(call: &ExprCall, [owner, name]: [&str; 2]) -> bool {
    let Expr::Path(path) = call.func.as_ref() else {
        return false;
    };
    path.path
        .segments
        .iter()
        .rev()
        .take(2)
        .map(|part| &part.ident)
        .eq([name, owner])
}

fn file_read(call: &ExprCall) -> bool {
    call_ends_with(call, ["fs", "read_to_string"])
        || call_ends_with(call, ["fs", "read"])
        || call_ends_with(call, ["File", "open"])
}

const MODEL_TREES: &[(&str, &str, &str)] = &[
    ("models/v1", "model_root", "models"),
    ("models/program-roles", "role_root", "role_files"),
];

struct ModelBuildReader<'a> {
    tree: &'a str,
    root_binding: &'a str,
    files_binding: &'a str,
    selects_tree: bool,
    collects_models: bool,
    in_file_loop: bool,
    reads_models: bool,
}

impl<'ast> Visit<'ast> for ModelBuildReader<'_> {
    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        self.selects_tree |= call.method == "join"
            && call.args.first().and_then(string).as_deref() == Some(self.tree);
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Some(Expr::Reference(arg)) = call.args.first()
            && let Expr::Path(path) = arg.expr.as_ref()
        {
            self.collects_models |= path.path.is_ident(self.root_binding)
                && call_name(call).as_deref() == Some("collect_models")
                && matches!(call.args.get(2), Some(Expr::Reference(files))
                    if matches!(files.expr.as_ref(), Expr::Path(path)
                        if path.path.is_ident(self.files_binding)));
            self.reads_models |= self.in_file_loop && path.path.is_ident("path") && file_read(call);
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_for_loop(&mut self, loop_expr: &'ast syn::ExprForLoop) {
        let outer_loop = self.in_file_loop;
        self.in_file_loop |= matches!(loop_expr.expr.as_ref(), Expr::Path(path)
            if path.path.is_ident(self.files_binding));
        visit::visit_expr_for_loop(self, loop_expr);
        self.in_file_loop = outer_loop;
    }
}

fn model_tree_loaded(
    file: &syn::File,
    tree: &str,
    root_binding: &str,
    files_binding: &str,
) -> bool {
    // collect_models recursively selects JSON files, which main reads before
    // emitting the registry. Match the executable reader, not a folder mention.
    file.items.iter().any(|item| {
        let Item::Fn(main) = item else {
            return false;
        };
        if main.sig.ident != "main" || test_only(&main.attrs) {
            return false;
        }
        let mut reader = ModelBuildReader {
            tree,
            root_binding,
            files_binding,
            selects_tree: false,
            collects_models: false,
            in_file_loop: false,
            reads_models: false,
        };
        reader.visit_block(&main.block);
        reader.selects_tree && reader.collects_models && reader.reads_models
    })
}

#[derive(Default)]
struct Readers {
    shipped: BTreeSet<PathBuf>,
    fixtures: BTreeSet<PathBuf>,
}

struct References<'a> {
    workspace: &'a Path,
    krate: &'a Path,
    file: &'a Path,
    production: bool,
    readers: &'a mut Readers,
}

impl References<'_> {
    fn record_read(&mut self, path: PathBuf) {
        if data_file(&path) {
            let path = normalized(&path);
            if self.production {
                self.readers.shipped.insert(path.clone());
            }
            self.readers.fixtures.insert(path);
        }
    }

    fn with_item(&mut self, attrs: &[Attribute], visit: impl FnOnce(&mut Self)) {
        let production = self.production;
        self.production &= !test_only(attrs);
        visit(self);
        self.production = production;
    }

    fn fixture_path(&self, name: impl AsRef<Path>) -> PathBuf {
        self.krate.join("tests/fixtures").join(name)
    }

    fn fixture_dir(&mut self, dir: &Path, include: fn(&Path) -> bool) {
        if dir.is_dir() {
            self.readers
                .fixtures
                .extend(files_matching(dir, include).unwrap());
        }
    }
}

impl<'ast> Visit<'ast> for References<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        self.with_item(item_attrs(node), |this| visit::visit_item(this, node));
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        self.with_item(impl_item_attrs(node), |this| {
            visit::visit_impl_item(this, node)
        });
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        self.with_item(trait_item_attrs(node), |this| {
            visit::visit_trait_item(this, node)
        });
    }

    fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
        if let Lit::Str(literal) = &node.lit {
            let value = literal.value();
            let path = Path::new(&value);
            if data_file(path) {
                for base in [self.workspace, self.krate, self.file.parent().unwrap()] {
                    self.readers.fixtures.insert(normalized(&base.join(path)));
                }
            }
        }
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let name = macro_name(node);
        if name == "include_str" || name == "include_bytes" {
            if let Ok(expr) = node.parse_body::<Expr>()
                && let Some(path) = static_text(&expr, self.krate)
            {
                self.record_read(self.file.parent().unwrap().join(path));
            }
        } else if name != "macro_rules"
            && let Ok(args) = node.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
        {
            if name == "format"
                && self
                    .file
                    .ends_with("effinterp-engine/tests/suite/models_catalog.rs")
                && let Some(template) = args.first().and_then(string)
                && let Some(file) = template.strip_prefix("{PROMOTION_EVIDENCE_DIR}/")
            {
                self.readers
                    .fixtures
                    .insert(self.fixture_path(Path::new("promotion_evidence").join(file)));
            }
            for expr in &args {
                self.visit_expr(expr);
            }
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        match call_name(node).as_deref() {
            Some("read_to_string" | "read" | "open") if file_read(node) => {
                if let Some(path) = node
                    .args
                    .first()
                    .and_then(|expr| static_path(expr, self.krate))
                {
                    self.record_read(self.krate.join(path));
                }
            }
            Some("index" | "fixture")
                if self.file.ends_with("effinterp-repo/tests/suite/repo.rs") =>
            {
                if let Some(name) = node.args.first().and_then(string) {
                    self.readers
                        .fixtures
                        .insert(self.fixture_path(Path::new(&name).join("package.json")));
                }
            }
            Some("assert_fixture" | "annotations" | "load")
                if self
                    .file
                    .ends_with("nah-effinterp/tests/suite/annotate_fixtures.rs") =>
            {
                if let Some(name) = node.args.first().and_then(string) {
                    self.readers
                        .fixtures
                        .insert(self.fixture_path(format!("{name}.json")));
                }
            }
            Some("load_summary") if self.file.ends_with("nah-corpus/tests/suite/harness.rs") => {
                if let Some(Expr::Reference(arg)) = node.args.first()
                    && let Expr::MethodCall(join) = arg.expr.as_ref()
                    && join.method == "join"
                    && let Some(name) = join.args.first().and_then(string)
                {
                    self.fixture_dir(&self.fixture_path(name), |path| {
                        path.extension().is_some_and(|ext| ext == "jsonl")
                    });
                }
            }
            _ => {}
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        // The redaction suite reads every .json directly inside the named dirs.
        if self
            .file
            .ends_with("effinterp-engine/tests/suite/redacted.rs")
            && let Expr::Array(names) = node.expr.as_ref()
        {
            for name in names.elems.iter().filter_map(string) {
                let dir = self.fixture_path(name);
                if dir.is_dir() {
                    self.readers.fixtures.extend(
                        fs::read_dir(dir)
                            .unwrap()
                            .map(|entry| entry.unwrap().path())
                            .filter(|path| path.extension().is_some_and(|ext| ext == "json")),
                    );
                }
            }
        }
        visit::visit_expr_for_loop(self, node);
    }
}

fn collect_readers(root: &Path) -> Readers {
    let mut readers = Readers::default();
    for krate in crate_roots() {
        let tests = krate.join("tests");
        for path in source_paths(krate).chain(
            rust_tree(&tests)
                .into_iter()
                .filter(|file| !file.starts_with(tests.join("fixtures"))),
        ) {
            let source = fs::read_to_string(&path).unwrap();
            let model_build = path.ends_with("effinterp-engine/build.rs");
            if !model_build
                && ![".json", ".toml", "fixture", "include_", "concat!"]
                    .iter()
                    .any(|needle| source.contains(needle))
            {
                continue;
            }
            let parsed = parse_rust(&path, &source);
            let production = !test_path(root, &path) && !test_only(&parsed.attrs);
            if model_build && production {
                for &(tree, root_binding, files_binding) in MODEL_TREES {
                    if model_tree_loaded(&parsed, tree, root_binding, files_binding) {
                        readers.shipped.extend(
                            files_matching(&krate.join(tree), |path| {
                                path.extension().is_some_and(|ext| ext == "json")
                            })
                            .unwrap(),
                        );
                    }
                }
            }
            References {
                workspace: root,
                krate,
                file: &path,
                production,
                readers: &mut readers,
            }
            .visit_file(&parsed);
        }
    }
    readers
}

#[test]
fn shipped_data_has_reader() {
    let root = workspace_root();
    let readers = collect_readers(&root);
    let mut unread = BTreeSet::new();
    for krate in crate_roots() {
        for (folder, read) in [
            ("src", &readers.shipped),
            ("models", &readers.shipped),
            ("tests/fixtures", &readers.fixtures),
        ] {
            let dir = krate.join(folder);
            if dir.is_dir() {
                for path in files_matching(&dir, data_file).unwrap() {
                    if !read.contains(&path) {
                        unread.insert(path.strip_prefix(&root).unwrap().display().to_string());
                    }
                }
            }
        }
    }
    check_exceptions(
        unread,
        include_str!("../../ratchets/shipped_data.txt"),
        "tools/gates/ratchets/shipped_data.txt",
        "Load this file from production code or name it in a test if it is a fixture, or remove it.",
    );
}
