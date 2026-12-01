use super::{SEMVER_MAX_COMPONENT, SEMVER_MAX_LENGTH};
use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::nest::SourceResolution;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum YarnGeneration {
    Classic,
    Berry,
}

/// The Yarn generation the project's `package.json` pins in `packageManager`,
/// a Corepack spec `yarn@<version>[+<algorithm>.<hex>]`. Corepack runs the
/// pinned release, but a yarn run directly may be either generation: Berry
/// does not enforce the pin, and both generations hand off to an rc file's
/// `yarnPath`. The pin therefore only adds its generation's reading: a
/// Classic pin the project script `dlx`, a Berry pin the named package
/// binary. An invalid pin, or none, establishes neither.
pub(super) fn yarn_generation(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
) -> Option<YarnGeneration> {
    let SourceResolution::Source {
        source: manifest, ..
    } = ctx.resolve_source_operand(builder, "package.json", SourcePurpose::InvocationInput)
    else {
        return None;
    };
    let manifest = serde_json::from_str::<serde_json::Value>(&manifest).ok()?;
    let pin = manifest
        .get("packageManager")?
        .as_str()?
        .strip_prefix("yarn@")?;
    let major = corepack_pin_major(pin)?;
    Some(if major < 2 {
        YarnGeneration::Classic
    } else {
        YarnGeneration::Berry
    })
}

/// The major version of a Corepack pin's exact semver version, with an
/// optional prerelease and an optional `+<algorithm>.<hex>` hash. Corepack
/// rejects anything else, including what node-semver refuses: a pin longer
/// than 256 characters or a core number above MAX_SAFE_INTEGER.
fn corepack_pin_major(pin: &str) -> Option<u64> {
    if pin.len() > SEMVER_MAX_LENGTH {
        return None;
    }
    let (version, hash) = pin
        .split_once('+')
        .map_or((pin, None), |(v, h)| (v, Some(h)));
    if let Some(hash) = hash {
        let (algorithm, hex) = hash.split_once('.')?;
        if algorithm.is_empty()
            || !algorithm.bytes().all(|byte| byte.is_ascii_alphanumeric())
            || hex.is_empty()
            || !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
    }
    let digits = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    let numeric = |part: &str| {
        digits(part)
            .then(|| part.parse::<u64>().ok())
            .flatten()
            .filter(|value| *value <= SEMVER_MAX_COMPONENT)
    };
    let (core, prerelease) = version
        .split_once('-')
        .map_or((version, None), |(c, p)| (c, Some(p)));
    if let Some(prerelease) = prerelease
        && !prerelease.split('.').all(|identifier| {
            !identifier.is_empty()
                && identifier
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && (!identifier.bytes().all(|byte| byte.is_ascii_digit()) || digits(identifier))
        })
    {
        return None;
    }
    let parts = core.split('.').collect::<Vec<_>>();
    let [major, minor, patch] = parts.as_slice() else {
        return None;
    };
    numeric(minor)?;
    numeric(patch)?;
    numeric(major)
}
