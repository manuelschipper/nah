//! The commands this write plants in a configuration, using the same source
//! observation as the editor when the engine knows the resulting file.

use std::collections::BTreeSet;

use effinterp_engine::{
    SourceNamespace, SourcePurpose, SourceRequest, SourceResponse, git_config_settings,
};
use nah_proto::ctx::Ctx;
use nah_proto::effinterp_proto::{AttrValue, Effect};
use nah_proto::labels::autorun::{AutorunCommand, autorun_config};
use nah_proto::labels::git_config::{git_setting_runs_command, is_user_git_config_path};
use nah_proto::labels::lexical_path::PathIdentity;

use crate::source_observation::{CopiedSourceObservations, SourceProvider};

pub(super) fn autorun_commands(
    names: &[String],
    path: &str,
    ctx: &Ctx,
    identity: PathIdentity,
    effect: &Effect,
    copied_sources: &mut CopiedSourceObservations<'_>,
) -> BTreeSet<AutorunCommand> {
    let mut formats = Vec::new();
    for name in names {
        if let Some(format) = autorun_config(name, ctx.home(), identity)
            && !formats.contains(&format)
        {
            formats.push(format);
        }
    }
    if formats.is_empty() {
        return BTreeSet::new();
    }
    let copied;
    let (content, original) = match effect.attributes.get("resulting_content") {
        Some(AttrValue::String(result)) => (
            result.as_str(),
            original_content(path, copied_sources.sources),
        ),
        _ => match effect.attributes.get("written_content") {
            Some(AttrValue::String(written)) => (written.as_str(), None),
            _ => {
                copied = copied_sources.copied_content(effect);
                let Some(content) = copied.as_deref() else {
                    return BTreeSet::new();
                };
                (content, None)
            }
        },
    };
    let mut commands = BTreeSet::new();
    for format in formats {
        let commands_in = |text: &str| {
            format.commands(text, ctx.platform(), |yaml| {
                serde_yaml_ng::from_str(yaml).ok()
            })
        };
        let old: BTreeSet<_> = original
            .as_deref()
            .into_iter()
            .flat_map(commands_in)
            .collect();
        commands.extend(
            commands_in(content)
                .into_iter()
                .filter(|command| !old.contains(command)),
        );
    }
    commands
}

pub(super) fn writes_git_command(
    names: &[String],
    path: &str,
    ctx: &Ctx,
    identity: PathIdentity,
    effect: &Effect,
    sources: &dyn SourceProvider,
) -> bool {
    if !names
        .iter()
        .any(|name| is_user_git_config_path(name, ctx.home(), identity))
    {
        return false;
    }
    let runs_command = |(key, value): &(String, String)| git_setting_runs_command(key, value);
    if let Some(AttrValue::String(after)) = effect.attributes.get("resulting_content") {
        let before = original_content(path, sources)
            .as_deref()
            .and_then(git_config_settings)
            .unwrap_or_default()
            .into_iter()
            .collect::<BTreeSet<_>>();
        return git_config_settings(after).is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| runs_command(entry) && !before.contains(entry))
        });
    }
    let Some(AttrValue::String(written)) = effect.attributes.get("written_content") else {
        return false;
    };
    if effect.attributes.get("append") == Some(&AttrValue::Bool(true))
        && let Some(mut original) = original_content(path, sources)
    {
        let before = git_config_settings(&original).unwrap_or_default();
        original.push_str(written);
        return git_config_settings(&original).is_some_and(|entries| {
            // An append may inherit the file's last section or extend its
            // last value. Only the settings affected by this write count.
            let unchanged = entries
                .iter()
                .zip(&before)
                .take_while(|(a, b)| a == b)
                .count();
            entries[unchanged..].iter().any(runs_command)
        });
    }
    git_config_settings(written).is_some_and(|entries| entries.iter().any(runs_command))
}

fn original_content(path: &str, sources: &dyn SourceProvider) -> Option<String> {
    match sources.resolve(SourceRequest {
        path,
        namespace: SourceNamespace::Host,
        purpose: SourcePurpose::InvocationInput,
        requester_language: None,
    }) {
        SourceResponse::Source(bytes) => String::from_utf8(bytes).ok(),
        SourceResponse::Refused(_) => None,
    }
}
