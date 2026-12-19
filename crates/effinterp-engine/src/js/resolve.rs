//! Resolution entry points shared by the JavaScript walk and repository summaries.

use effinterp_proto::ResourceExpr;

mod api_module_bindings;
mod argument_resources;
mod callee_resolution;
mod dynamic_imports;
mod local_references;
mod process_inputs;
mod return_inference;

pub(super) use api_module_bindings::{
    canonical_js_module, dynamic_import_module, is_get_builtin_module, js_initializer_module,
    require_callee, require_module, resolve_js_api_module,
};
pub(super) use argument_resources::{
    collect_js_path_constants, js_fs_resource, js_process_resource, js_url_resource,
};
pub(super) use callee_resolution::{
    JsModuleCall, is_js_function_constructor, js_dynamic_exec_kind, resolve_js_api_callee,
    resolve_js_imported_callee,
};
pub(super) use dynamic_imports::{JsDynamicImportCallback, JsDynamicImportFacts};
pub(super) use local_references::{JsLocalReference, bind_js_local_references};
pub(super) use process_inputs::{
    JsLiteralEnvironment, JsLiteralEnvironmentRead, JsLiteralEnvironmentScope, JsProcessAliases,
    is_process_env, is_process_object, js_environment_value, literal_environment_read,
    process_argv_index, process_env_name,
};
pub(super) use return_inference::{collect_js_return_expressions, infer_js_return_resource};

const MAX_DYNAMIC_IMPORT_TARGETS: usize = 64;

/// Resource expressions for one JavaScript scope, including caller arguments
/// substituted for function parameters at their use sites.
pub(super) type JsResourceBindings = im::HashMap<String, ResourceExpr>;
