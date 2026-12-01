#![allow(clippy::disallowed_methods)]

//! Tripwire for new option grammar in non-test Rust, using type names and shapes.
//! It flags arity-named enums, enums with familiar arity or attachment variants,
//! and option, flag or argument spec structs (by name or value-taking fields).
//! It cannot infer grammar encoded in functions, types with unrelated names and
//! shapes, or macro expansions.

use super::tool_knowledge::{
    check_exceptions, crate_roots, impl_item_attrs, item_attrs, parse_rust, source_paths,
    test_only, test_path, trait_item_attrs,
};
use gates::workspace_root;
use std::collections::BTreeSet;
use std::fs;
use syn::visit::{self, Visit};
use syn::{Ident, ImplItem, Item, ItemEnum, ItemFn, ItemMod, ItemStruct, TraitItem, Type};

const ARITY_REQUIRED: &[&str] = &[
    "Required",
    "RequiredArg",
    "RequiredArgument",
    "RequiredValue",
    "Value",
    "TakesValue",
];
const ARITY_OPTIONAL: &[&str] = &[
    "Optional",
    "OptionalArg",
    "OptionalArgument",
    "OptionalValue",
    "OptionalString",
    "OptionalNumber",
];
const ARITY_NONE: &[&str] = &["Flag", "Switch", "None", "NoValue", "NoArg", "NoArgument"];

fn could_define_grammar(source: &str) -> bool {
    source.contains("struct")
        && ["Flag", "Opt", "Arg"]
            .iter()
            .any(|stem| source.contains(stem))
        || source.contains("enum")
            && (source.contains("Arity")
                || source.contains("Attached")
                || source.contains("Nothing") && source.contains("One") && source.contains("Many")
                || ARITY_REQUIRED.iter().any(|name| source.contains(name))
                    && ARITY_OPTIONAL
                        .iter()
                        .chain(ARITY_NONE)
                        .any(|name| source.contains(name)))
}

#[derive(Default)]
struct OptionGrammar {
    scope: Vec<String>,
    types: Vec<String>,
}

impl OptionGrammar {
    fn record(&mut self, name: &Ident) {
        self.types.push(
            self.scope
                .iter()
                .cloned()
                .chain(std::iter::once(name.to_string()))
                .collect::<Vec<_>>()
                .join("::"),
        );
    }
}

impl<'ast> Visit<'ast> for OptionGrammar {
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

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.scope.push(node.ident.to_string());
        visit::visit_item_mod(self, node);
        self.scope.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.scope.push(node.sig.ident.to_string());
        visit::visit_item_fn(self, node);
        self.scope.pop();
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        let has_variant = |names: &[&str]| {
            node.variants
                .iter()
                .any(|variant| names.iter().any(|name| variant.ident == *name))
        };
        let attachment = has_variant(&["Separate", "Detached"]) && has_variant(&["Attached"]);
        if node.ident.to_string().contains("Arity")
            || has_variant(ARITY_REQUIRED)
                && (has_variant(ARITY_OPTIONAL) || has_variant(ARITY_NONE))
            || has_variant(&["Nothing"]) && has_variant(&["One"]) && has_variant(&["Many"])
            || attachment
        {
            self.record(&node.ident);
        }
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        let name = node.ident.to_string();
        let option = name.contains("Flag")
            || name.contains("Option")
            || name.ends_with("Opt")
            || name
                .strip_prefix("Opt")
                .is_some_and(|suffix| suffix.starts_with(|c: char| c.is_ascii_uppercase()));
        let spec = [
            "Spec",
            "Specification",
            "Definition",
            "Def",
            "Rule",
            "Row",
            "Grammar",
            "OptionDeclaration",
            "FlagDeclaration",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix));
        // A value index records what the parser observed for one occurrence.
        let governs_value = !node.fields.iter().any(|field| {
            field
                .ident
                .as_ref()
                .is_some_and(|name| name == "value_index")
        }) && node.fields.iter().any(|field| {
            let Some(name) = &field.ident else {
                return false;
            };
            matches!(
                name.to_string().as_str(),
                "arity"
                    | "value_arity"
                    | "has_arg"
                    | "takes_argument"
                    | "requires_argument"
                    | "optional_argument"
                    | "takes_value"
                    | "requires_value"
                    | "optional_value"
                    | "value_flags"
                    | "attachment"
            ) || name == "value" && matches!(&field.ty, Type::Path(ty) if ty.path.is_ident("bool"))
        });
        if option && (spec || governs_value) || name.contains("Arg") && spec && governs_value {
            self.record(&node.ident);
        }
    }
}

#[test]
fn getopt_arity_and_option_specs_are_grammar() {
    let source = r"
        enum ArgKind { NoArgument, RequiredArgument, OptionalArgument }
        enum Takes { Nothing, One, Many }
        struct Opt { value: bool }
        struct OptSpec { has_arg: bool }
        struct LongOpt { takes_argument: bool }
        struct ArgSpec { arity: ArgKind }
    ";
    assert!(could_define_grammar(source));
    let mut grammar = OptionGrammar::default();
    grammar.visit_file(&syn::parse_file(source).unwrap());
    assert_eq!(
        grammar.types,
        ["ArgKind", "Takes", "Opt", "OptSpec", "LongOpt", "ArgSpec"]
    );
}

#[test]
fn one_option_grammar() {
    let root = workspace_root();
    let mut violations = BTreeSet::new();
    for path in crate_roots().iter().flat_map(|krate| source_paths(krate)) {
        if test_path(&root, &path) {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        if !could_define_grammar(&source) {
            continue;
        }
        let file = parse_rust(&path, &source);
        if test_only(&file.attrs) {
            continue;
        }
        let mut grammar = OptionGrammar::default();
        grammar.visit_file(&file);
        let relative = path.strip_prefix(&root).unwrap().display();
        for name in grammar.types {
            assert!(
                violations.insert(format!("{relative}::{name}")),
                "Give both option grammar types named {relative}::{name} distinct paths for review."
            );
        }
    }
    check_exceptions(
        violations,
        include_str!("../../ratchets/one_option_grammar.txt"),
        "tools/gates/ratchets/one_option_grammar.txt",
        "Extend the existing option grammar as directed by AGENTS.md under One home for each kind of tool knowledge.",
    );
}
