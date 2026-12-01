use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use effinterp_engine::{Lang, module_summaries};
use effinterp_proto::{SourceDialect, content_digest};

use super::go_build::go_source_selected;
use super::go_modules::go_package_name;
use super::summary_scopes::module_summary_scope;
use super::{ModuleFile, ModuleRegistry, PythonSource};
use crate::index::{CrawlLimits, IndexBudget, SkipCategory, SkippedPath};
use crate::snapshot::InputRecord;
use crate::{CRAWL_SKIP_DIRS, walked_repo_path};

/// Infer module source language from the path extension alone.
pub(super) fn module_source_language(path: &Path) -> Option<Lang> {
    match path.extension()?.to_str()? {
        "py" => Some(Lang::Python),
        "js" | "mjs" | "cjs" | "jsx" => Some(Lang::Js(SourceDialect::Js)),
        "ts" | "tsx" => Some(Lang::Js(SourceDialect::Ts)),
        "go" => Some(Lang::Go),
        "rb" => Some(Lang::Ruby),
        "rs" => Some(Lang::Rust),
        "java" => Some(Lang::Java),
        "php" => Some(Lang::Php),
        _ => None,
    }
}

/// An extensionless Ruby executable (a gem's `exe/`/`bin/` script): identified
/// by its shebang, so the entrypoint file itself is a registry module and
/// cross-file composition can start from it.
pub(super) fn ruby_shebang(content: &str) -> bool {
    content.starts_with("#!")
        && content
            .lines()
            .next()
            .is_some_and(|line| line.contains("ruby"))
}

pub(super) fn php_shebang(content: &str) -> bool {
    content.starts_with("#!")
        && content
            .lines()
            .next()
            .is_some_and(|line| line.split_whitespace().any(|word| word.ends_with("php")))
}

/// Record admitted source digests before Go build selection and Python extraction.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_module_sources(
    root: &Path,
    dir: &Path,
    depth: u32,
    limits: &CrawlLimits,
    seen: &mut u64,
    reg: &mut ModuleRegistry,
    skips: &mut Vec<SkippedPath>,
    manifest: &mut Vec<InputRecord>,
    eager_python: bool,
    budget: &mut IndexBudget,
    admitted: Option<&BTreeSet<String>>,
) {
    if depth > limits.max_depth {
        return;
    }
    let mut entries: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(Result::ok).collect(),
        Err(_) => return,
    };
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        if crate::canonical_repo_path(root, &path).is_none() {
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            let name = entry.file_name().to_string_lossy().to_string();
            if CRAWL_SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            scan_module_sources(
                root,
                &path,
                depth + 1,
                limits,
                seen,
                reg,
                skips,
                manifest,
                eager_python,
                budget,
                admitted,
            );
        } else if ft.is_file() {
            // Extensionless Ruby and PHP executables are sniffed by shebang
            // after reading. Other files without a recognized extension are
            // not source modules.
            let ext_lang = module_source_language(&path);
            if ext_lang.is_none() && path.extension().is_some() {
                continue;
            }
            if *seen >= limits.max_files {
                return;
            }
            *seen += 1;
            let relpath = walked_repo_path(root, &path);
            if admitted.is_some_and(|admitted| !admitted.contains(&relpath)) {
                continue;
            }
            if let Ok(m) = std::fs::metadata(&path)
                && m.len() > limits.max_file_bytes
            {
                if ext_lang.is_some() && skips.len() < limits.max_skips {
                    skips.push(SkippedPath {
                        path: relpath,
                        category: SkipCategory::Limit,
                        reason: format!("file exceeds max_file_bytes ({} bytes)", m.len()),
                    });
                }
                continue;
            }
            if let Err(limit) = budget.charge(0, 0) {
                if skips.len() < limits.max_skips {
                    skips.push(SkippedPath {
                        path: relpath,
                        category: SkipCategory::Limit,
                        reason: limit.into(),
                    });
                }
                continue;
            }
            let content = match std::fs::read_to_string(&path) {
                Ok(c) => c,
                Err(e) => {
                    if ext_lang.is_some() && skips.len() < limits.max_skips {
                        skips.push(SkippedPath {
                            path: relpath,
                            category: SkipCategory::Failure,
                            reason: format!("unreadable or non-utf8: {e}"),
                        });
                    }
                    continue;
                }
            };
            let Some(lang) = ext_lang.or_else(|| {
                ruby_shebang(&content)
                    .then_some(Lang::Ruby)
                    .or_else(|| php_shebang(&content).then_some(Lang::Php))
            }) else {
                continue;
            };
            let digest = content_digest(content.as_bytes());
            manifest.push(InputRecord {
                path: relpath.clone(),
                digest: digest.clone(),
            });
            if lang == Lang::Go && !go_source_selected(&relpath, &content) {
                continue;
            }
            if let Err(limit) = budget.charge(
                u64::from(eager_python || lang != Lang::Python),
                content.len() as u64,
            ) {
                if skips.len() < limits.max_skips {
                    skips.push(SkippedPath {
                        path: relpath,
                        category: SkipCategory::Limit,
                        reason: limit.into(),
                    });
                }
                continue;
            }
            let file_dir = path
                .parent()
                .map(|p| walked_repo_path(root, p))
                .unwrap_or_default();
            if lang == Lang::Python {
                reg.python_sources.insert(
                    relpath.clone(),
                    PythonSource {
                        dir: file_dir.clone(),
                        digest: digest.clone(),
                        content: Some(Arc::from(content.as_str())),
                    },
                );
                if !eager_python {
                    continue;
                }
            }
            let scope =
                module_summary_scope(lang, &relpath, &file_dir, &reg.go_modules, &reg.rust_crates);
            let summary = module_summaries(
                &content,
                lang,
                &relpath,
                scope,
                &effinterp_engine::SummaryBudget::for_lang(&reg.engine_limits, lang),
            );
            if let Err(limit) = budget.charge(0, summary.retained_bytes()) {
                if skips.len() < limits.max_skips {
                    skips.push(SkippedPath {
                        path: relpath,
                        category: SkipCategory::Limit,
                        reason: limit.into(),
                    });
                }
                continue;
            }
            if lang == Lang::Go
                && let Some(package) = go_package_name(&content)
            {
                reg.go_packages.insert(relpath.clone(), package);
            }
            reg.insert(ModuleFile {
                path: relpath,
                dir: file_dir,
                lang,
                summary,
                digest,
            });
        }
    }
}
