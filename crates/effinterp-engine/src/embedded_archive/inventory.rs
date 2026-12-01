use std::borrow::Cow;
use std::io::Read;

use effinterp_proto::{Plan, Subject};
use flate2::bufread::GzDecoder;

use crate::{AnalysisLimits, Engine};

pub struct ArchiveInventory<'a> {
    pub format: &'static str,
    pub members: Vec<ArchiveMember<'a>>,
    pub complete: bool,
}

pub struct ArchiveMember<'a> {
    pub name: Option<String>,
    pub regular: bool,
    pub bytes: Option<Cow<'a, [u8]>>,
}

/// Inspect retained request bytes without extracting them or reading any paths.
pub fn read_archive_inventory(bytes: &[u8]) -> Option<ArchiveInventory<'_>> {
    let limits = AnalysisLimits::default();
    if bytes.len() as u64 > limits.max_source_bytes {
        return None;
    }
    let archive = match inspectable_format(bytes)? {
        "tar" => Some(tar_inventory(bytes, &limits)),
        "gzip" => Some(gzip_inventory(bytes, &limits)),
        _ => None,
    }?;
    (archive.complete || !archive.members.is_empty()).then_some(archive)
}

pub(super) fn inspectable_format(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x1f, 0x8b, 0x08]) {
        Some("gzip")
    } else {
        super::tar_header(bytes).then_some("tar")
    }
}

fn tar_inventory<'a>(mut bytes: &'a [u8], limits: &AnalysisLimits) -> ArchiveInventory<'a> {
    let mut archive = ArchiveInventory {
        format: "tar",
        members: Vec::new(),
        complete: false,
    };
    while let Some(header) = bytes.get(..512) {
        if bytes.len() >= 1024 && bytes.iter().all(|&byte| byte == 0) {
            archive.complete = true;
            break;
        }
        if archive.members.len() as u64 >= limits.max_value_cardinality
            || !super::tar_header(header)
        {
            break;
        }
        let kind = header[156];
        // Name overrides, sparse records and volume continuations need a
        // different traversal than the ordinary ustar entries below.
        if !matches!(kind, 0 | b'0'..=b'7') {
            break;
        }
        let Some(size) = tar_size(&header[124..136]) else {
            break;
        };
        if matches!(kind, b'1'..=b'6') && size != 0 {
            break;
        }
        let name = tar_text(&header[..100]).and_then(|name| {
            if header[257..263] == *b"ustar\0" {
                let prefix = tar_text(&header[345..500])?;
                if !prefix.is_empty() {
                    return Some(format!("{prefix}/{name}"));
                }
            }
            (!name.is_empty()).then(|| name.to_owned())
        });
        let body = bytes.get(512..).and_then(|rest| rest.get(..size));
        let regular = matches!(kind, 0 | b'0' | b'7');
        archive.members.push(ArchiveMember {
            name,
            regular,
            bytes: body.filter(|_| regular).map(Cow::Borrowed),
        });
        let Some(next) = size
            .div_ceil(512)
            .checked_add(1)
            .and_then(|blocks| blocks.checked_mul(512))
            .and_then(|offset| bytes.get(offset..))
        else {
            break;
        };
        bytes = next;
    }
    archive
}

fn tar_text(field: &[u8]) -> Option<&str> {
    std::str::from_utf8(field.split(|&byte| byte == 0).next()?).ok()
}

fn tar_size(field: &[u8]) -> Option<usize> {
    let text = tar_text(field)?.trim();
    usize::from_str_radix(text, 8).ok()
}

fn gzip_inventory(mut bytes: &[u8], limits: &AnalysisLimits) -> ArchiveInventory<'static> {
    let mut archive = ArchiveInventory {
        format: "gzip",
        members: Vec::new(),
        complete: false,
    };
    let mut remaining = limits.max_source_bytes;
    while !bytes.is_empty() {
        if !archive.members.is_empty() && bytes.iter().all(|&byte| byte == 0) {
            archive.complete = true;
            return archive;
        }
        if !bytes.starts_with(&[0x1f, 0x8b, 0x08])
            || archive.members.len() as u64 >= limits.max_value_cardinality
        {
            return archive;
        }
        let mut decoder = GzDecoder::new(bytes);
        let Some(header) = decoder.header() else {
            return archive;
        };
        let name = header
            .filename()
            .and_then(|name| std::str::from_utf8(name).ok())
            .map(str::to_owned);
        let mut output = Vec::new();
        let read = decoder
            .by_ref()
            .take(remaining + 1)
            .read_to_end(&mut output);
        let rest = decoder.into_inner();
        let decoded = read.is_ok() && output.len() as u64 <= remaining && rest.len() < bytes.len();
        if decoded {
            remaining -= output.len() as u64;
        }
        archive.members.push(ArchiveMember {
            name,
            regular: true,
            bytes: decoded.then_some(Cow::Owned(output)),
        });
        if !decoded {
            return archive;
        }
        bytes = rest;
    }
    archive.complete = true;
    archive
}

/// Analyze a payload in an independent plan. Its effects describe a possible
/// program in the archive and cannot become effects of writing the archive.
pub fn archive_member_plan(name: &str, bytes: &[u8], cwd: Option<&str>) -> Option<Plan> {
    let mut limits = AnalysisLimits::default();
    if bytes.len() as u64 > limits.max_source_bytes {
        return None;
    }
    let member_name = name;
    let mut name = name;
    let mut decoded = Cow::Borrowed(bytes);
    while decoded.starts_with(&[0x1f, 0x8b, 0x08]) {
        limits.max_execution_depth = limits.max_execution_depth.checked_sub(1)?;
        let archive = gzip_inventory(&decoded, &limits);
        if !archive.complete {
            return None;
        }
        let mut bytes = Vec::new();
        for member in archive.members {
            bytes.extend_from_slice(&member.bytes?);
        }
        decoded = Cow::Owned(bytes);
        name = name.strip_suffix(".gz").unwrap_or(name);
    }
    let source = std::str::from_utf8(&decoded).ok()?;
    if source.contains('\0') {
        return None;
    }
    let subject = if source.starts_with("#!") {
        crate::exec::shebang_subject(source, cwd)?.0
    } else {
        match name.rsplit_once('.')?.1 {
            "sh" | "bash" | "zsh" => crate::exec::executable_subject(source, cwd, true)?.0,
            extension => Subject::Source {
                language: match extension {
                    "py" => "python",
                    "rb" => "ruby",
                    "js" | "mjs" | "cjs" => "js",
                    _ => return None,
                }
                .into(),
                dialect: None,
                source: source.to_owned(),
                cwd: cwd.map(str::to_owned),
                context: Default::default(),
            },
        }
    };
    // The subject's cwd is descriptive. No resolver is attached to this
    // independent read, so it cannot fetch host-side dependencies.
    let engine = Engine::with_limits(limits.to_map()).ok()?;
    engine
        .analyze_file_cwds_with_stats(&subject, cwd, cwd, Some(member_name))
        .ok()
        .map(|(plan, _)| plan)
}
