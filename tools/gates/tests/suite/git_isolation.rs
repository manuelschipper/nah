#![allow(clippy::disallowed_methods)]

use gates::{rust_files, workspace_root};
use syn::visit::{self, Visit};
use syn::{Expr, ExprCall, Lit};

#[derive(Default)]
struct DirectGit(bool);

impl<'ast> Visit<'ast> for DirectGit {
    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Expr::Path(function) = call.func.as_ref()
            && function
                .path
                .segments
                .iter()
                .rev()
                .take(2)
                .map(|part| &part.ident)
                .eq(["new", "Command"])
            && let Some(Expr::Lit(program)) = call.args.first()
            && let Lit::Str(program) = &program.lit
            && matches!(
                program.value().rsplit(['/', '\\']).next(),
                Some("git" | "git.exe")
            )
        {
            self.0 = true;
        }
        visit::visit_expr_call(self, call);
    }
}

#[test]
fn test_sources_use_their_isolated_git_helper() {
    let launch = syn::parse_quote!(std::process::Command::new("git"));
    let mut direct = DirectGit::default();
    direct.visit_expr_call(&launch);
    assert!(direct.0, "a bare Git subprocess must fail this gate");

    let root = workspace_root();
    let offenders = ["crates", "tools/gates"]
        .into_iter()
        .flat_map(|base| rust_files(&root.join(base)).unwrap())
        .filter_map(|path| {
            let relative = path.strip_prefix(&root).unwrap();
            let test_source = relative
                .components()
                .any(|part| part.as_os_str() == "tests")
                || relative
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name == "tests.rs" || name.ends_with("_tests.rs"));
            if !test_source || relative.ends_with("nah-observe/src/tests/support.rs") {
                return None;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            // Parse Rust so commands quoted in analyzer fixtures are not calls.
            let tree = syn::parse_file(&source)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let mut direct = DirectGit::default();
            direct.visit_file(&tree);
            direct.0.then(|| relative.to_path_buf())
        })
        .collect::<Vec<_>>();
    assert!(
        offenders.is_empty(),
        "Use the crate's isolated Git test helper in {offenders:#?}"
    );
}
