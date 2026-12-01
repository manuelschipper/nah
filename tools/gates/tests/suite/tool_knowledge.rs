#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use gates::{rust_files, workspace_crate_roots, workspace_packages, workspace_test_binaries};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::{Attribute, Expr, ImplItem, Item, Lit, Meta, Token, TraitItem};

pub fn crate_roots() -> &'static [PathBuf] {
    static ROOTS: OnceLock<Vec<PathBuf>> = OnceLock::new();
    ROOTS.get_or_init(workspace_crate_roots)
}

pub fn rust_tree(dir: &Path) -> Vec<PathBuf> {
    if dir.exists() {
        rust_files(dir).unwrap()
    } else {
        Vec::new()
    }
}

pub fn source_paths(krate: &Path) -> impl Iterator<Item = PathBuf> {
    rust_tree(&krate.join("src"))
        .into_iter()
        .chain(std::iter::once(krate.join("build.rs")).filter(|path| path.is_file()))
}

#[derive(Default)]
struct ModulePaths {
    production: BTreeSet<PathBuf>,
    tests: BTreeSet<PathBuf>,
}

pub fn test_path(root: &Path, path: &Path) -> bool {
    static MODULES: OnceLock<ModulePaths> = OnceLock::new();
    let modules = MODULES.get_or_init(|| module_paths(root));
    // A file shared by production and tests still contains production code.
    if modules.production.contains(path) {
        return false;
    }
    let relative = path.strip_prefix(root).unwrap();
    modules.tests.contains(path)
        || relative.ends_with("tests.rs")
        || relative
            .components()
            .any(|part| part.as_os_str() == "tests")
}

fn module_paths(root: &Path) -> ModulePaths {
    let mut modules = ModulePaths::default();
    let mut pending: Vec<_> = workspace_packages()
        .into_iter()
        .flat_map(|package| {
            package
                .source_paths
                .into_iter()
                .chain(package.build_scripts)
        })
        .map(|path| (path, true, false))
        .chain(
            workspace_test_binaries()
                .into_iter()
                .map(|path| (root.join(path), true, true)),
        )
        .collect();
    let mut visited = BTreeSet::new();
    while let Some((path, owns_directory, test)) = pending.pop() {
        let Ok(path) = path.canonicalize() else {
            continue;
        };
        if !path.starts_with(root) || !visited.insert((path.clone(), owns_directory, test)) {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        // Only a mod token followed by a name can declare an outlined module.
        let has_modules = source.match_indices("mod").any(|(start, _)| {
            source[start + 3..].starts_with(|c: char| c.is_whitespace() || c == '/')
        });
        let parsed = has_modules.then(|| parse_rust(&path, &source));
        let test = test || parsed.as_ref().is_some_and(|file| test_only(&file.attrs));
        if let Some(parsed) = parsed {
            let dir = path.parent().unwrap();
            // A flat name.rs module looks for its children in name/.
            let module_dir = if owns_directory {
                dir.to_path_buf()
            } else {
                dir.join(path.file_stem().unwrap())
            };
            outlined_modules(&parsed.items, &module_dir, dir, test, &mut pending);
        }
        if test {
            modules.tests.insert(path);
        } else {
            modules.production.insert(path);
        }
    }
    modules
}

fn outlined_modules(
    items: &[Item],
    module_dir: &Path,
    path_dir: &Path,
    test: bool,
    pending: &mut Vec<(PathBuf, bool, bool)>,
) {
    for item in items {
        let Item::Mod(module) = item else {
            continue;
        };
        let test = test || test_only(&module.attrs);
        let name = module.ident.unraw().to_string();
        let explicit_path = module.attrs.iter().find_map(|attr| {
            if let Meta::NameValue(meta) = &attr.meta
                && meta.path.is_ident("path")
                && let Expr::Lit(expr) = &meta.value
                && let Lit::Str(path) = &expr.lit
            {
                Some(path_dir.join(path.value()))
            } else {
                None
            }
        });
        if let Some((_, items)) = &module.content {
            let dir = explicit_path.unwrap_or_else(|| module_dir.join(&name));
            outlined_modules(items, &dir, &dir, test, pending);
        } else if let Some(path) = explicit_path {
            pending.push((path, true, test));
        } else {
            let flat = module_dir.join(format!("{name}.rs"));
            if flat.is_file() {
                pending.push((flat, false, test));
            } else {
                pending.push((module_dir.join(name).join("mod.rs"), true, test));
            }
        }
    }
}

pub fn parse_rust(path: &Path, source: &str) -> syn::File {
    syn::parse_file(source).unwrap_or_else(|error| {
        panic!(
            "Fix Rust syntax in {} before running the tool knowledge gates ({error}).",
            path.display()
        )
    })
}

fn requires_test(meta: &Meta) -> bool {
    if meta.path().is_ident("test") {
        return true;
    }
    let Meta::List(list) = meta else {
        return false;
    };
    let Ok(parts) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        return false;
    };
    if list.path.is_ident("all") {
        parts.iter().any(requires_test)
    } else {
        list.path.is_ident("any") && !parts.is_empty() && parts.iter().all(requires_test)
    }
}

pub fn test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || attr.path().is_ident("cfg")
                && attr
                    .parse_args::<Meta>()
                    .is_ok_and(|cfg| requires_test(&cfg))
    })
}

pub fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(node) => &node.attrs,
        Item::Enum(node) => &node.attrs,
        Item::ExternCrate(node) => &node.attrs,
        Item::Fn(node) => &node.attrs,
        Item::ForeignMod(node) => &node.attrs,
        Item::Impl(node) => &node.attrs,
        Item::Macro(node) => &node.attrs,
        Item::Mod(node) => &node.attrs,
        Item::Static(node) => &node.attrs,
        Item::Struct(node) => &node.attrs,
        Item::Trait(node) => &node.attrs,
        Item::TraitAlias(node) => &node.attrs,
        Item::Type(node) => &node.attrs,
        Item::Union(node) => &node.attrs,
        Item::Use(node) => &node.attrs,
        _ => &[],
    }
}

pub fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(node) => &node.attrs,
        ImplItem::Fn(node) => &node.attrs,
        ImplItem::Macro(node) => &node.attrs,
        ImplItem::Type(node) => &node.attrs,
        _ => &[],
    }
}

pub fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(node) => &node.attrs,
        TraitItem::Fn(node) => &node.attrs,
        TraitItem::Macro(node) => &node.attrs,
        TraitItem::Type(node) => &node.attrs,
        _ => &[],
    }
}

pub fn ratchet_rows(data: &str) -> impl Iterator<Item = &str> {
    data.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

pub fn check_exceptions(actual: BTreeSet<String>, ratchet: &str, ratchet_name: &str, fix: &str) {
    let expected: BTreeSet<_> = ratchet_rows(ratchet).map(str::to_owned).collect();
    assert_eq!(
        expected.len(),
        ratchet_rows(ratchet).count(),
        "Remove duplicate entries from {ratchet_name}."
    );
    let failures: Vec<_> = actual
        .difference(&expected)
        .map(|entry| format!("{entry}: {fix}"))
        .chain(
            expected
                .difference(&actual)
                .map(|entry| format!("{entry}: Remove this stale exception from {ratchet_name}.")),
        )
        .collect();
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
