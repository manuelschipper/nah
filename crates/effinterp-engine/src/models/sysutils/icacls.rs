use effinterp_proto::{AttrValue, BoundaryClass, BoundaryReason, ProvenanceRef};

use super::exact_metadata_effect;
use crate::builder::PlanBuilder;
use crate::models::common::{
    Attrs, boundary, fs_full_no_spawn, operand_effect, program_output_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// Windows `icacls FILE [switches]`: `/grant`, `/deny`, `/remove`, `/reset`
/// and `/inheritance` edit the file's ACL, `/setowner` its owner, and `/T`
/// extends either to everything beneath it. With neither, icacls only
/// displays (`/verify`, `/findsid` check) the ACLs, or `/save`s them to a
/// file. Wildcard targets are resolved at run time.
pub(super) struct Icacls;

impl CommandModel for Icacls {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "windows/icacls@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["icacls", "icacls.exe"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let Some(target) = ctx
            .argv
            .get(1)
            .filter(|word| word.as_literal().is_none_or(|text| !text.starts_with('/')))
        else {
            boundary(
                builder,
                model_node,
                BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "icacls names no file",
            );
            return;
        };
        let switch = |word: &Word| word.as_literal().is_some_and(|text| text.starts_with('/'));
        let (mut recursive, mut acl, mut owner, mut unproven) = (false, false, false, false);
        let mut public_grant = PublicGrant::default();
        let mut saved = None;
        let mut unknown = Vec::new();
        let mut index = 2;
        while let Some(word) = ctx.argv.get(index) {
            let text = word.as_literal().unwrap_or("<dynamic>");
            let name = text.to_ascii_lowercase();
            index += 1;
            if !switch(word) {
                unknown.push((index as u32 - 1, text.to_string()));
                continue;
            }
            // The words up to the next switch are this switch's values.
            let end = ctx.argv[index..]
                .iter()
                .position(switch)
                .map_or(ctx.argv.len(), |offset| index + offset);
            let values = &ctx.argv[index..end];
            match name.as_str() {
                "/t" => recursive = true,
                // Continue past errors, act on a link itself, stay quiet.
                "/c" | "/l" | "/q" | "/verify" => {}
                "/grant" | "/grant:r" | "/deny" | "/remove" | "/remove:g" | "/remove:d"
                    if !values.is_empty() =>
                {
                    acl = true;
                    if name.starts_with("/grant") {
                        for value in values {
                            match value.as_literal().and_then(icacls_public_grant) {
                                Some(grant) => {
                                    public_grant.read |= grant.read;
                                    public_grant.write |= grant.write;
                                }
                                None => unproven = true,
                            }
                        }
                    }
                    index = end;
                }
                "/reset" | "/inheritance:e" | "/inheritance:d" | "/inheritance:r" => acl = true,
                "/setowner" if !values.is_empty() => {
                    owner = true;
                    index += 1;
                }
                "/findsid" if !values.is_empty() => index += 1,
                "/save" if !values.is_empty() => {
                    saved = Some(index as u32);
                    index += 1;
                }
                _ => unknown.push((index as u32 - 1, text.to_string())),
            }
        }
        let text = target.as_literal().unwrap_or_default();
        if text.contains(['*', '?']) {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "icacls matches its wildcard against the directory at run time",
            );
        }
        let mut attributes = Attrs::new();
        if recursive {
            attributes.insert("recursive".into(), AttrValue::Bool(true));
        }
        // An unrecognized switch may still edit the ACL, so the edit stays.
        let changes = [(acl || !unknown.is_empty(), "chmod"), (owner, "chown")];
        if changes.iter().any(|(changed, _)| *changed) {
            for (_, action) in changes.into_iter().filter(|change| change.0) {
                let mut attributes = attributes.clone();
                attributes.insert("action".into(), AttrValue::String(action.into()));
                let proven_read_grant = action == "chmod" && public_grant.read;
                if proven_read_grant {
                    attributes.insert("world_read".into(), AttrValue::Bool(true));
                }
                if action == "chmod" && public_grant.write {
                    attributes.insert("world_write".into(), AttrValue::Bool(true));
                }
                // An unread trustee leaves an argument boundary but does not
                // take away a content-read grant the call explicitly requests.
                if unknown.is_empty() && (!unproven || proven_read_grant) {
                    exact_metadata_effect(builder, ctx, model_node, 1, target, attributes);
                } else {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        1,
                        target,
                        "filesystem.metadata",
                        attributes,
                    );
                }
            }
        } else {
            attributes.insert("metadata".into(), AttrValue::Bool(true));
            operand_effect(
                builder,
                ctx,
                model_node,
                1,
                target,
                "filesystem.read",
                attributes,
            );
        }
        if let Some(index) = saved {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                &ctx.argv[index as usize],
                "filesystem.write",
                program_output_attrs(),
            );
        }
        if unproven {
            boundary(
                builder,
                model_node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "icacls grant entry is not understood",
            );
        }
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &unknown);
    }
}

#[derive(Default)]
struct PublicGrant {
    read: bool,
    write: bool,
}

/// The contents an icacls `/grant` entry makes public on the file itself.
/// The permission is a run of parenthesized groups of inheritance flags or
/// rights, with an optional bare sequence of simple rights like `RW`.
/// An `IO` entry applies only through inheritance. Invalid entries return
/// `None`. Write also includes authority to change the ACL or owner.
fn icacls_public_grant(entry: &str) -> Option<PublicGrant> {
    const INHERITANCE: [&str; 5] = ["OI", "CI", "IO", "NP", "I"];
    const NEITHER: PublicGrant = PublicGrant {
        read: false,
        write: false,
    };
    const READ: PublicGrant = PublicGrant {
        read: true,
        write: false,
    };
    const WRITE: PublicGrant = PublicGrant {
        read: false,
        write: true,
    };
    const READ_WRITE: PublicGrant = PublicGrant {
        read: true,
        write: true,
    };
    const RIGHTS: [(&str, PublicGrant); 27] = [
        ("N", NEITHER),
        ("F", READ_WRITE),
        ("M", READ_WRITE),
        ("RX", READ),
        ("R", READ),
        ("W", WRITE),
        ("D", NEITHER),
        ("DE", NEITHER),
        ("RC", NEITHER),
        ("WDAC", WRITE),
        ("WO", WRITE),
        ("S", NEITHER),
        ("AS", NEITHER),
        ("MA", WRITE),
        ("GR", READ),
        ("GW", WRITE),
        ("GE", NEITHER),
        ("GA", READ_WRITE),
        ("RD", READ),
        ("WD", WRITE),
        ("AD", WRITE),
        ("REA", NEITHER),
        ("WEA", NEITHER),
        ("X", NEITHER),
        ("DC", WRITE),
        ("RA", NEITHER),
        ("WA", NEITHER),
    ];
    let (sid, mut permission) = entry.rsplit_once(':')?;
    let mut tokens = Vec::new();
    while !permission.is_empty() {
        let group = match permission.strip_prefix('(') {
            Some(rest) => {
                let (group, rest) = rest.split_once(')')?;
                permission = rest;
                group
            }
            None => {
                tokens.extend(icacls_simple_rights(std::mem::take(&mut permission))?);
                continue;
            }
        };
        tokens.extend(group.split(',').map(str::to_ascii_uppercase));
    }
    if tokens.is_empty() {
        return None;
    }
    let mut grant = PublicGrant::default();
    for token in &tokens {
        if !INHERITANCE.contains(&token.as_str()) {
            let (_, access) = RIGHTS.iter().find(|(right, _)| *right == token)?;
            grant.read |= access.read;
            grant.write |= access.write;
        }
    }
    if trustee_holds_every_account(sid) && !tokens.iter().any(|token| token == "IO") {
        Some(grant)
    } else {
        Some(PublicGrant::default())
    }
}

/// Whether an icacls trustee holds every account on a Windows host, the
/// counterpart of Unix "other". `Everyone` (`*S-1-1-0`) holds every security
/// principal, anonymous logons aside. `Users` (`BUILTIN\Users`,
/// `*S-1-5-32-545`) holds every local account a Windows installation creates,
/// because it contains `Authenticated Users`, and `Authenticated Users`
/// (`NT AUTHORITY\Authenticated Users`, `*S-1-5-11`) holds every account that
/// signs in. A grant to `Administrators`, `SYSTEM` or the current user
/// reaches only accounts that already hold or own the file, so it is not one.
fn trustee_holds_every_account(trustee: &str) -> bool {
    matches!(
        trustee.to_ascii_lowercase().as_str(),
        "everyone"
            | "*s-1-1-0"
            | "users"
            | "builtin\\users"
            | "*s-1-5-32-545"
            | "authenticated users"
            | "nt authority\\authenticated users"
            | "*s-1-5-11"
    )
}

/// A bare icacls permission as its simple rights (`N`, `F`, `M`, `RX`, `R`,
/// `W`, `D`), read left to right; `None` when it holds anything else.
fn icacls_simple_rights(sequence: &str) -> Option<Vec<String>> {
    let mut rights = Vec::new();
    let mut rest = sequence.to_ascii_uppercase();
    while !rest.is_empty() {
        let length = if rest.starts_with("RX") {
            2
        } else if rest.starts_with(['N', 'F', 'M', 'R', 'W', 'D']) {
            1
        } else {
            return None;
        };
        rights.push(rest[..length].to_string());
        rest.drain(..length);
    }
    Some(rights)
}
