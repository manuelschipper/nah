#![allow(clippy::disallowed_methods)]

//! Check that a Git catalogue class still agrees with the option's model
//! reader. A dropped selector should not leave an option marked as modeled,
//! and a new model reader should not leave its option marked as silent.
//! The catalogue records known missing reads as unmodeled without adding a
//! parser boundary.
//!
//! The audit follows named readers in the Rust source. Its scope map records
//! shared call paths and the visitor resolves the command branches inside them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use gates::workspace_root;
use serde_json::Value;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Pat, Token};

use super::tool_knowledge::{parse_rust, rust_tree};

const GIT_MODELS: &str = "crates/effinterp-engine/src/models/git";

#[test]
fn git_option_classes_agree_with_scoped_reads() {
    let root = workspace_root();
    let model_dir = root.join(GIT_MODELS);
    let catalogue = fs::read_to_string(model_dir.join("git_option_catalogue.jsonl")).unwrap();
    let rows: Vec<Value> = catalogue
        .lines()
        .map(|row| serde_json::from_str(row).unwrap())
        .collect();

    let mut functions = BTreeMap::new();
    for path in rust_tree(&model_dir)
        .into_iter()
        .chain([model_dir.with_extension("rs")])
    {
        for item in parse_rust(&path, &fs::read_to_string(&path).unwrap()).items {
            match item {
                Item::Fn(function) => {
                    functions.insert(function.sig.ident.to_string(), function.block);
                }
                Item::Impl(item) => {
                    if let syn::Type::Path(owner) = *item.self_ty {
                        let name = &owner.path.segments.last().unwrap().ident;
                        for method in item.items {
                            if let syn::ImplItem::Fn(method) = method {
                                functions.insert(
                                    format!("{name}::{}", method.sig.ident),
                                    Box::new(method.block),
                                );
                            }
                        }
                    }
                }
                Item::Const(item) => {
                    functions.insert(
                        item.ident.to_string(),
                        Box::new(syn::parse_quote!({ #item })),
                    );
                }
                _ => {}
            }
        }
    }
    let help: BTreeSet<_> = ["immediate_help", "parse"]
        .into_iter()
        .flat_map(|reader| GitOptionReads::in_body("", reader, &functions[reader]))
        .filter(|flag| matches!(flag.as_str(), "--help" | "--help-all" | "-h"))
        .collect();
    let config_negates =
        GitOptionReads::in_body("config", "config_option_on", &functions["config_option_on"])
            .contains("--no-");
    let mut reads_by_scope = BTreeMap::new();
    let mut mismatches = Vec::new();
    for row in &rows {
        let Some(class @ ("effect" | "silent" | "unmodeled")) = row["effect"].as_str() else {
            continue;
        };
        let scope = row["scope"].as_str().unwrap();
        let spelling = row["spelling"].as_str().unwrap();
        let reads = reads_by_scope.entry(scope).or_insert_with(|| {
            let command = scope.split(' ').next().unwrap();
            let mut reads = help.clone();
            for reader in git_option_readers(scope)
                .split_whitespace()
                .chain(["dispatch"])
            {
                let (reader, command) = reader.split_once('/').unwrap_or((reader, command));
                reads.extend(GitOptionReads::in_body(command, reader, &functions[reader]));
            }
            if command == "config" && config_negates {
                let negations: Vec<_> = reads
                    .iter()
                    .filter_map(|name| name.strip_prefix("--"))
                    .map(|name| format!("--no-{name}"))
                    .collect();
                reads.extend(negations);
            }
            reads
        });

        // Only resolve a synthetic inverse if its primary registration lists
        // the spelling the model actually receives.
        let double_negative = spelling
            .strip_prefix("--no-no-")
            .filter(|_| scope != "stash show")
            .and_then(|name| {
                let primary_name = format!("--no-{name}");
                rows.iter()
                    .find(|option| option["scope"] == scope && option["spelling"] == primary_name)?
                    ["parser"]["negative"]
                    .as_str()
            });
        let is_read =
            reads.contains(spelling) || double_negative.is_some_and(|name| reads.contains(name));
        if is_read != (class == "effect") {
            mismatches.push(format!(
                "git {scope} {spelling}: {class}, model read = {is_read}"
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "Git option class drift:\n{}",
        mismatches.join("\n")
    );
}

// Shared code is routed by Git command or action. Keep this map at the
// function level so the spelling sets come from the real readers.
fn git_option_readers(scope: &str) -> &'static str {
    match scope {
        "global" => {
            "global_query Git::apply invocation_globals SubCtx::worktree_transition SubCtx::discard_attributes"
        }
        "add" => "git_add add_stages_contents content_selection editor_request",
        "apply" => "apply application_root",
        "branch" => "is_read_form branch_or_tag editor_request",
        "tag" => "is_read_form branch_or_tag tag_message tag_opens_editor",
        "checkout" => {
            "checkout checkout_stage checkout_targets branch_creation_flags branch_change pathspec_file_operands checkout_in_patch_mode"
        }
        "restore" => {
            "checkout checkout_stage restore_source restore_destinations pathspec_file_operands"
        }
        "switch" => "checkout checkout_targets branch_creation_flags branch_change",
        "clean" => "clean",
        "clone" => "clone_request clone_destination clone_worktree",
        "commit" => {
            "SubCtx::pre_commit_hook commit_is_dry_run commit_message content_selection commit_opens_editor"
        }
        s if s == "config" || s.starts_with("config ") => {
            "config_file CONFIG_LOCATIONS record_config_write config_read_form printed_configuration"
        }
        "fetch" => "fetch_or_pull fetch_worktree_option",
        "pull" => "pull_mode editor_request",
        "filter-branch" => "history_rewrite FILTER_BRANCH_CODE_FLAGS",
        "filter-repo" => "history_rewrite filter_repo_file_inputs filter_repo_preview",
        "rebase" => "history_rewrite rebase_exec_commands rebase_edits_todo editor_request",
        "gc" => "gc",
        "merge" => "merge_message editor_request",
        "cherry-pick" | "revert" => "editor_request",
        "mv" => "git_mv",
        "prune" => "prune",
        "push" => "push PushArgs::scan",
        "reflog delete" | "reflog drop" | "reflog expire" => "reflog",
        "remote" => "printed_configuration",
        "remote add" | "remote prune" => "remote",
        "reset" => "reset",
        "rm" => "git_rm",
        "stash push" | "stash save" => "content_selection/stash-capture",
        "stash show" => "stash_show_selection stash_output diff_format is_patch_option",
        "submodule add" => "clone_destination",
        "submodule deinit" => "submodule_deinit",
        "symbolic-ref" => "symbolic_ref",
        "update-ref" => "update_ref update_ref_stdin",
        "worktree prune" | "worktree remove" => "worktree",
        _ => "",
    }
}

struct GitOptionReads<'a> {
    command: &'a str,
    reader: &'a str,
    spellings: BTreeSet<String>,
}

impl GitOptionReads<'_> {
    fn in_body(command: &str, reader: &str, body: &syn::Block) -> BTreeSet<String> {
        let mut reads = GitOptionReads {
            command,
            reader,
            spellings: BTreeSet::new(),
        };
        reads.visit_block(body);
        reads.spellings
    }

    fn record(&mut self, name: String) {
        if name.starts_with('-') && name.len() >= 2 && name != "--" {
            self.spellings.insert(name);
        }
    }
}

impl<'ast> Visit<'ast> for GitOptionReads<'_> {
    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        self.record(literal.value());
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node.path.is_ident("matches")
            && let Ok((expr, pat, guard)) =
                node.parse_body_with(|input: syn::parse::ParseStream<'_>| {
                    let expr = input.parse::<Expr>()?;
                    input.parse::<Token![,]>()?;
                    let pat = Pat::parse_multi_with_leading_vert(input)?;
                    let guard = if input.peek(Token![if]) {
                        input.parse::<Token![if]>()?;
                        Some(input.parse::<Expr>()?)
                    } else {
                        None
                    };
                    let _ = input.parse::<Option<Token![,]>>()?;
                    Ok((expr, pat, guard))
                })
        {
            self.visit_expr(&expr);
            self.visit_pat(&pat);
            if let Some(guard) = guard {
                self.visit_expr(&guard);
            }
        }
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        for statement in &node.stmts {
            self.visit_stmt(statement);
            if let syn::Stmt::Expr(Expr::If(branch), _) = statement
                && command_condition(&branch.cond, self.command) == Some(true)
                && matches!(
                    branch.then_branch.stmts.last(),
                    Some(syn::Stmt::Expr(Expr::Return(_), _))
                )
            {
                break;
            }
        }
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        // Switch supplies no stage. The checkout/restore eligibility check
        // short-circuits before looking at any of its option names.
        if self.reader == "checkout"
            && self.command == "switch"
            && matches!(&local.pat, Pat::Ident(pat) if pat.ident == "stage_options_known")
        {
            return;
        }
        visit::visit_local(self, local);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        // Rejected option spellings alone supply no modeled selector.
        if matches!(node.op, syn::BinOp::BitOrAssign(_))
            && matches!(&*node.left, Expr::Path(path) if path.path.is_ident("rejected"))
        {
            return;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        // An accepted no-op still belongs to the grammar.
        if matches!(&*arm.body, Expr::Block(block) if block.block.stmts.is_empty()) {
            return;
        }
        visit::visit_arm(self, arm);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        if self.reader == "clone_destination"
            && let Expr::Array(flags) = &*node.expr
            && Self::in_body(self.command, self.reader, &node.body).contains("--no-")
        {
            for flag in &flags.elems {
                if let Expr::Lit(flag) = flag
                    && let syn::Lit::Str(flag) = &flag.lit
                    && let Some(name) = flag.value().strip_prefix("--")
                {
                    self.record(format!("--no-{name}"));
                }
            }
        }
        visit::visit_expr_for_loop(self, node);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        // PushArgs::has reads the named short and computes the opposite long.
        if self.reader == "push"
            && call.method == "has"
            && matches!(&*call.receiver, Expr::Path(path) if path.path.is_ident("args"))
            && let Some(Expr::Lit(name)) = call.args.first()
            && let syn::Lit::Str(name) = &name.lit
        {
            let name = name.value();
            if let Some(positive) = name.strip_prefix("--no-") {
                self.record(format!("--{positive}"));
            } else if let Some(long) = name.strip_prefix("--") {
                self.record(format!("--no-{long}"));
            }
            if let Some(Expr::Call(short)) = call.args.get(1)
                && let Some(Expr::Lit(short)) = short.args.first()
                && let syn::Lit::Char(short) = &short.lit
            {
                self.record(format!("-{}", short.value()));
            }
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if matches!(&*node.expr, Expr::Path(path) if path.path.is_ident("sub")) {
            for arm in &node.arms {
                if command_pattern(&arm.pat, self.command) {
                    self.visit_arm(arm);
                    if arm.guard.is_none() {
                        break;
                    }
                }
            }
        } else {
            if self.reader == "diff_format"
                && matches!(&*node.expr, Expr::Path(path) if path.path.is_ident("letter"))
            {
                for arm in &node.arms {
                    if matches!(&*arm.body, Expr::Assign(_))
                        && let Pat::Lit(pattern) = &arm.pat
                        && let syn::Lit::Char(letter) = &pattern.lit
                    {
                        self.record(format!("-{}", letter.value()));
                    }
                }
            }
            visit::visit_expr_match(self, node);
        }
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        match command_condition(&node.cond, self.command) {
            Some(true) => self.visit_block(&node.then_branch),
            Some(false) => {
                if let Some((_, alternate)) = &node.else_branch {
                    self.visit_expr(alternate);
                }
            }
            None => visit::visit_expr_if(self, node),
        }
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        if !node.path.is_ident("FlagSpec") {
            visit::visit_expr_struct(self, node);
        }
    }
}

fn command_pattern(pattern: &Pat, command: &str) -> bool {
    match pattern {
        Pat::Lit(pattern) => matches!(&pattern.lit, syn::Lit::Str(lit) if lit.value() == command),
        Pat::Or(pattern) => pattern
            .cases
            .iter()
            .any(|pat| command_pattern(pat, command)),
        _ => true,
    }
}

fn command_condition(condition: &Expr, command: &str) -> Option<bool> {
    let Expr::Binary(test) = condition else {
        return None;
    };
    let result = matches!(&*test.left, Expr::Path(path) if path.path.is_ident("sub"))
        .then(|| {
            let Expr::Lit(right) = &*test.right else {
                return None;
            };
            let syn::Lit::Str(right) = &right.lit else {
                return None;
            };
            Some(right.value() == command)
        })
        .flatten()?;
    match test.op {
        syn::BinOp::Eq(_) => Some(result),
        syn::BinOp::Ne(_) => Some(!result),
        _ => None,
    }
}
