#![allow(clippy::disallowed_methods)]

//! Count string or-patterns with at least four literal branches and arrays of
//! at least six string literals, including slices and `vec!` lists. Scan
//! production Rust plus patterns in `matches!` and expression arguments in
//! macros. Computed strings, macro expansions and other macro grammars are
//! outside the tripwire.

use super::tool_knowledge::{
    crate_roots, impl_item_attrs, item_attrs, parse_rust, ratchet_rows, source_paths, test_only,
    test_path, trait_item_attrs,
};
use gates::workspace_root;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use syn::parse::ParseStream;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Expr, ExprArray, ImplItem, Item, Lit, Macro, Pat, PatOr, Token, TraitItem};

const RATCHET: &str = "tools/gates/ratchets/name_lists.txt";
const REWRITE: &str =
    "cargo test -p gates --locked --test suite name_lists_ratchet::rewrite -- --ignored --exact";

#[derive(Default, PartialEq, Eq)]
struct NameLists {
    alternations: usize,
    arrays: usize,
}

fn string_list(items: &Punctuated<Expr, Token![,]>) -> bool {
    items.len() >= 6
        && items
            .iter()
            .all(|expr| matches!(expr, Expr::Lit(value) if matches!(value.lit, Lit::Str(_))))
}

fn could_contain_name_lists(source: &str) -> bool {
    // This only skips files that lack enough possible separators between
    // literals. The AST still decides whether they are strings and lists.
    let mut pipes = 0;
    let mut commas = 0;
    for (quote, _) in source.match_indices('"') {
        let after = source[quote + 1..].trim_start_matches('#').trim_start();
        match after.as_bytes().first() {
            Some(b'|') => pipes += 1,
            Some(b',') => {
                let next = after[1..].trim_start();
                let next = next.strip_prefix('r').unwrap_or(next);
                if next.starts_with(['"', '#', '/']) {
                    commas += 1;
                }
            }
            // Trivia before a separator can hide it from this prefilter.
            Some(b'/') => {
                pipes += 1;
                commas += 1;
            }
            _ => {}
        }
        if pipes >= 3 || commas >= 5 {
            return true;
        }
    }
    false
}

impl<'ast> Visit<'ast> for NameLists {
    fn visit_item(&mut self, node: &'ast Item) {
        if !test_only(item_attrs(node)) {
            visit::visit_item(self, node);
        }
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if !test_only(impl_item_attrs(node)) {
            visit::visit_impl_item(self, node);
        }
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if !test_only(trait_item_attrs(node)) {
            visit::visit_trait_item(self, node);
        }
    }

    fn visit_pat_or(&mut self, node: &'ast PatOr) {
        if node
            .cases
            .iter()
            .filter(|pat| matches!(pat, Pat::Lit(value) if matches!(value.lit, Lit::Str(_))))
            .count()
            >= 4
        {
            self.alternations += 1;
        }
        visit::visit_pat_or(self, node);
    }

    fn visit_expr_array(&mut self, node: &'ast ExprArray) {
        if string_list(&node.elems) {
            self.arrays += 1;
        }
        visit::visit_expr_array(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let name = &node.path.segments.last().unwrap().ident;
        if name == "macro_rules" || !could_contain_name_lists(&node.tokens.to_string()) {
            return;
        }
        if name == "matches" || name == "assert_matches" {
            let args = node.parse_body_with(|input: ParseStream<'_>| {
                let value = input.parse::<Expr>()?;
                input.parse::<Token![,]>()?;
                let pattern = Pat::parse_multi_with_leading_vert(input)?;
                let guard = if input.peek(Token![if]) {
                    input.parse::<Token![if]>()?;
                    Some(input.parse::<Expr>()?)
                } else {
                    None
                };
                if !input.is_empty() {
                    input.parse::<Token![,]>()?;
                }
                let message = Punctuated::<Expr, Token![,]>::parse_terminated(input)?;
                Ok((value, pattern, guard, message))
            });
            if let Ok((value, pattern, guard, message)) = args {
                self.visit_expr(&value);
                self.visit_pat(&pattern);
                for expr in guard.iter().chain(message.iter()) {
                    self.visit_expr(expr);
                }
            }
        } else if let Ok(args) =
            node.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
        {
            if name == "vec" && string_list(&args) {
                self.arrays += 1;
            }
            for expr in &args {
                self.visit_expr(expr);
            }
        }
    }
}

fn current_counts() -> BTreeMap<String, NameLists> {
    let root = workspace_root();
    let mut counts = BTreeMap::new();
    for path in crate_roots().iter().flat_map(|krate| source_paths(krate)) {
        let relative = path.strip_prefix(&root).unwrap();
        if test_path(&root, &path) {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        if !could_contain_name_lists(&text) {
            continue;
        }
        let file = parse_rust(&path, &text);
        if test_only(&file.attrs) {
            continue;
        }
        let mut names = NameLists::default();
        names.visit_file(&file);
        if names != NameLists::default() {
            counts.insert(relative.to_str().unwrap().to_owned(), names);
        }
    }
    counts
}

fn recorded_counts(data: &str) -> BTreeMap<&str, NameLists> {
    let mut counts = BTreeMap::new();
    for line in ratchet_rows(data) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [path, alternations, arrays] = fields.as_slice() else {
            panic!("Regenerate {RATCHET} with `{REWRITE}` to fix the invalid row {line:?}.");
        };
        let (Ok(alternations), Ok(arrays)) = (alternations.parse(), arrays.parse()) else {
            panic!("Regenerate {RATCHET} with `{REWRITE}` to fix the invalid count in {line:?}.");
        };
        let names = NameLists {
            alternations,
            arrays,
        };
        assert!(
            names != NameLists::default() && counts.insert(*path, names).is_none(),
            "Regenerate {RATCHET} with `{REWRITE}` to remove the empty or duplicate row for {path}."
        );
    }
    counts
}

#[test]
fn changing_a_slice_to_vec_preserves_the_count() {
    for expression in [
        r#"&["a", "b", "c", "d", "e", "f"]"#,
        r#"vec!["a", "b", "c", "d", "e", "f"]"#,
    ] {
        assert!(could_contain_name_lists(expression));
        let mut names = NameLists::default();
        names.visit_expr(&syn::parse_str(expression).unwrap());
        assert_eq!(names.arrays, 1);
    }
}

#[test]
fn name_lists_ratchet() {
    let old = recorded_counts(include_str!("../../ratchets/name_lists.txt"));
    let new = current_counts();
    let paths: BTreeSet<_> = old
        .keys()
        .copied()
        .chain(new.keys().map(String::as_str))
        .collect();
    let zero = NameLists::default();
    let mut changes = String::new();
    for path in paths {
        let before = old.get(path).unwrap_or(&zero);
        let after = new.get(path).unwrap_or(&zero);
        if before != after {
            writeln!(
                changes,
                "{path}: alternations {} -> {}, arrays {} -> {}",
                before.alternations, after.alternations, before.arrays, after.arrays
            )
            .unwrap();
        }
    }
    assert!(
        changes.is_empty(),
        "Remove new literal lists or update {RATCHET} with `{REWRITE}` and explain any increase in the commit message.\n{changes}"
    );
}

#[test]
#[ignore = "rewrites the checked-in name list counts"]
fn rewrite() {
    let mut data = String::from(
        "# Move tool names and spellings into their shared registries, option tables or declarative models to lower these counts.\n# Path, string alternations, string arrays and vec! lists\n",
    );
    for (path, counts) in current_counts() {
        writeln!(data, "{path} {} {}", counts.alternations, counts.arrays).unwrap();
    }
    fs::write(workspace_root().join(RATCHET), data).unwrap();
}
