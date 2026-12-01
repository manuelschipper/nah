use effinterp_proto::{
    ExecutionInputRole, ExecutionPhase, ExecutionSelector, ProvenanceRef, ResourceExpr,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{RuntimeSourceLanguage, runtime_selected_source};
use crate::nest::SourceResolution;

/// Follows Composer plugins only when the root manifest explicitly allows
/// them and the selected vendor directory's installed metadata names them.
pub(crate) fn composer_plugin_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) {
    let SourceResolution::Source {
        source: root_manifest,
        ..
    } = ctx.resolve_source_operand(builder, "composer.json", SourcePurpose::InvocationInput)
    else {
        return;
    };
    let Ok(root) = serde_json::from_str::<serde_json::Value>(&root_manifest) else {
        return;
    };
    let Some(allowed) = root
        .pointer("/config/allow-plugins")
        .and_then(|allowed| allowed.as_object())
    else {
        return;
    };
    // Composer 2 loads the installed package list, not path-repository offers.
    let vendor_dir = ctx.environment_value("COMPOSER_VENDOR_DIR");
    let vendor_dir = match &vendor_dir {
        Some(ResourceExpr::Literal { value }) => value.as_str(),
        Some(_) => return,
        None => root
            .pointer("/config/vendor-dir")
            .and_then(|value| value.as_str())
            .unwrap_or("vendor"),
    };
    let installed_path = format!("{vendor_dir}/composer/installed.json");
    let SourceResolution::Source {
        source: installed, ..
    } = ctx.resolve_source_operand(builder, &installed_path, SourcePurpose::InvocationInput)
    else {
        return;
    };
    let Ok(installed) = serde_json::from_str::<serde_json::Value>(&installed) else {
        return;
    };
    let Some(packages) = installed.get("packages").and_then(|value| value.as_array()) else {
        return;
    };
    for plugin in packages {
        let Some(install_path) = plugin.get("install-path").and_then(|value| value.as_str()) else {
            continue;
        };
        let directory = crate::paths::join_cwd(&format!("{vendor_dir}/composer"), install_path);
        let Some(package) = plugin.get("name").and_then(|value| value.as_str()) else {
            continue;
        };
        if allowed.get(package).and_then(|value| value.as_bool()) != Some(true)
            || plugin.get("type").and_then(|value| value.as_str()) != Some("composer-plugin")
        {
            continue;
        }
        let Some(class) = plugin
            .pointer("/extra/class")
            .and_then(|value| value.as_str())
        else {
            continue;
        };
        let Some(prefixes) = plugin
            .pointer("/autoload/psr-4")
            .and_then(|value| value.as_object())
        else {
            continue;
        };
        let Some((prefix, source_dir)) = prefixes
            .iter()
            .find_map(|(prefix, directory)| class.strip_prefix(prefix).zip(directory.as_str()))
        else {
            continue;
        };
        let path = format!(
            "{}/{}/{}.php",
            directory.trim_end_matches('/'),
            source_dir.trim_matches('/'),
            prefix.replace('\\', "/")
        );
        runtime_selected_source(
            builder,
            ctx,
            model_node,
            &path,
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::Plugin,
            ExecutionSelector::Convention {
                name: "composer-installed-allow-plugins@2".to_string(),
            },
            RuntimeSourceLanguage::Source("php"),
        );
    }
}
