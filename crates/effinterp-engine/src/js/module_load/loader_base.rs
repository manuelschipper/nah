//! Resolution bases for `createRequire` and their effect on relative loader specifiers.

use oxc_ast::ast::{CallExpression, Expression};

use super::JsLoaderBindings;
use crate::js::call_arguments::logical_call_argument;
use crate::js::expression_values::{cooked_template_string, sequence_callee_value};

/// Where a `createRequire` loader resolves a relative specifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum JsLoaderBase {
    /// `import.meta.url` and `__filename`: the file that contains the call.
    Enclosing,
    /// Directory of the filename passed to `createRequire`.
    Dir(String),
    /// The filename is not a path this owner can name. A relative load is a gap.
    Unknown,
}

/// Use the enclosing module, an absolute filename or a supported file URL as the loader base.
pub(super) fn create_require_base(
    call: &CallExpression<'_>,
    bindings: &JsLoaderBindings,
) -> JsLoaderBase {
    let Some((Some(argument), _)) = logical_call_argument(&call.arguments, 0) else {
        return JsLoaderBase::Unknown;
    };
    if enclosing_module_filename(argument, bindings) {
        return JsLoaderBase::Enclosing;
    }
    // A require.resolve result is a lookup request until the module is read.
    // Its spelling alone does not establish the new loader's directory.
    let Some(specifier) = literal_specifier_text(argument) else {
        return JsLoaderBase::Unknown;
    };
    if let Some(path) = file_url_path(&specifier) {
        return JsLoaderBase::Dir(crate::paths::parent_dir(&path));
    }
    if specifier.starts_with('/') {
        return JsLoaderBase::Dir(crate::paths::parent_dir(&specifier));
    }
    // A relative string is not a filename `createRequire` accepts.
    JsLoaderBase::Unknown
}

fn enclosing_module_filename(expr: &Expression<'_>, bindings: &JsLoaderBindings) -> bool {
    match sequence_callee_value(expr) {
        // `import.meta.url` is the enclosing module. `import.meta` itself is
        // the meta object, which `createRequire` does not accept as a filename.
        Expression::StaticMemberExpression(member) => {
            member.property.name == "url" && is_import_meta(&member.object)
        }
        Expression::Identifier(id) => {
            id.name == "__filename" && bindings.filenames.contains(&id.span.start)
        }
        _ => false,
    }
}

fn is_import_meta(expr: &Expression<'_>) -> bool {
    let Expression::MetaProperty(meta) = sequence_callee_value(expr) else {
        return false;
    };
    meta.meta.name == "import" && meta.property.name == "meta"
}

pub(crate) fn file_url_path(specifier: &str) -> Option<String> {
    let rest = specifier.strip_prefix("file://")?;
    // A query or fragment is not a path this owner can separate from the file.
    if rest.contains('?') || rest.contains('#') {
        return None;
    }
    let path = rest.strip_prefix("localhost").unwrap_or(rest);
    if !path.starts_with('/') {
        return None;
    }
    // Node's fileURLToPath percent-decodes the path and rejects an encoded
    // slash or backslash. Keeping the escapes would follow a different file.
    decode_file_url_path(path)
}

pub(crate) fn decode_file_url_path(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            decoded.push(bytes[index]);
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len() {
            return None;
        }
        let hex = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let high = hex(bytes[index + 1])?;
        let low = hex(bytes[index + 2])?;
        let byte = high * 16 + low;
        if byte == b'/' || byte == b'\\' {
            return None;
        }
        decoded.push(byte);
        index += 3;
    }
    String::from_utf8(decoded).ok()
}

/// Only explicit dot-relative specifiers are joined to a loader base.
pub(super) fn is_relative_specifier(specifier: &str) -> bool {
    specifier.starts_with("./") || specifier.starts_with("../")
}

fn is_absolute_specifier(specifier: &str) -> bool {
    specifier.starts_with('/')
}

/// With an unknown loader base, only an absolute specifier survives.
pub(super) fn specifier_at_loader_base(
    base: Option<&JsLoaderBase>,
    specifier: Option<String>,
) -> Option<String> {
    let specifier = specifier?;
    match base {
        None | Some(JsLoaderBase::Enclosing) => Some(specifier),
        Some(JsLoaderBase::Dir(dir)) if is_relative_specifier(&specifier) => {
            Some(crate::paths::join_cwd(dir, &specifier))
        }
        Some(JsLoaderBase::Dir(_)) => Some(specifier),
        Some(JsLoaderBase::Unknown) if is_absolute_specifier(&specifier) => Some(specifier),
        Some(JsLoaderBase::Unknown) => None,
    }
}

/// Read a string or cooked template whose spelling needs no evaluation.
pub(super) fn literal_specifier_text(expr: &Expression<'_>) -> Option<String> {
    match sequence_callee_value(expr) {
        Expression::StringLiteral(literal) => Some(literal.value.to_string()),
        Expression::TemplateLiteral(template) if template.expressions.is_empty() => {
            cooked_template_string(template)
        }
        _ => None,
    }
}
