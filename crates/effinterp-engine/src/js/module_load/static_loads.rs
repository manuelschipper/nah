//! Declaration specifiers for static imports, re-exports and TypeScript import-equals.

use oxc_ast::ast::{ImportDeclaration, Statement};
use oxc_span::Span;

/// The module a static `import` declaration names, including an
/// `import type`. The effect walk follows every declaration, since
/// TypeScript can preserve a load even when it erases every specifier in it;
/// a reader that wants only runtime loads checks `import_kind` itself, as
/// `runtime_imports` does.
pub(in crate::js) fn static_import<'a>(import: &'a ImportDeclaration<'a>) -> &'a str {
    import.source.value.as_str()
}

/// The module an `export { ... } from` re-export loads; `None` for an
/// `export` of local names, which loads nothing.
pub(in crate::js) fn static_export_named<'a>(
    export: &'a oxc_ast::ast::ExportNamedDeclaration<'a>,
) -> Option<&'a str> {
    export.source.as_ref().map(|source| source.value.as_str())
}

/// The module an `export * from` re-export loads.
pub(in crate::js) fn static_export_all<'a>(
    export: &'a oxc_ast::ast::ExportAllDeclaration<'a>,
) -> &'a str {
    export.source.value.as_str()
}

/// A static module load statement (`import`, or `export ... from`) and the
/// module it names. These load before any statement of the program
/// runs, so the control graph places them at its entry.
pub(in crate::js) fn static_load<'a>(statement: &'a Statement<'a>) -> Option<(Span, &'a str)> {
    match statement {
        Statement::ImportDeclaration(import) => Some((import.span, static_import(import))),
        Statement::ExportAllDeclaration(export) => Some((export.span, static_export_all(export))),
        Statement::ExportNamedDeclaration(export) => {
            static_export_named(export).map(|module| (export.span, module))
        }
        _ => None,
    }
}

/// An import-equals declaration names a module when it uses `require`.
pub(in crate::js) fn import_equals_specifier<'a>(
    decl: &'a oxc_ast::ast::TSImportEqualsDeclaration<'a>,
) -> Option<&'a str> {
    match &decl.module_reference {
        oxc_ast::ast::TSModuleReference::ExternalModuleReference(external) => {
            Some(external.expression.value.as_str())
        }
        _ => None,
    }
}
