use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Git for repository fixtures, with local configuration and Git's defaults.
pub fn git_command() -> Command {
    std::thread_local! {
        static CONFIG_HOME: tempfile::TempDir = tempfile::tempdir().expect("test Git config home");
    }
    let mut command = Command::new("git");
    command
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_SYSTEM");
    CONFIG_HOME.with(|home| {
        command.env("XDG_CONFIG_HOME", home.path());
    });
    command
}

/// Fetch one pinned commit into the cache, or reuse an identical clean checkout.
/// Existing mismatched or dirty content is refused, never reset or removed.
pub fn ensure_checkout(name: &str, url: &str, sha: &str, cache: &Path) -> Result<PathBuf, String> {
    let dir = cache.join(name.replace('/', "__"));
    if dir.join(".git").is_dir() {
        let head = git_command()
            .arg("-C")
            .arg(&dir)
            .args(["rev-parse", "HEAD"])
            .output();
        if let Ok(out) = head
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).trim() == sha
        {
            // The pinned SHA names only committed content; anything else in
            // the checkout would be analyzed under a false identity. Refuse
            // rather than discard someone's edits.
            let status = git_command()
                .arg("-C")
                .arg(&dir)
                .args([
                    "status",
                    "--porcelain",
                    "--untracked-files=all",
                    "--ignored",
                ])
                .output()
                .map_err(|e| format!("spawn git status: {e}"))?;
            let dirty = String::from_utf8_lossy(&status.stdout);
            if !status.status.success() || !dirty.trim().is_empty() {
                return Err(format!(
                    "checkout {} is not the pinned commit alone; remove it or clean it: {}",
                    dir.display(),
                    dirty.lines().take(3).collect::<Vec<_>>().join(" | ")
                ));
            }
            return Ok(dir);
        }
        return Err(format!(
            "checkout {} does not match pinned SHA {sha}; move it aside or use a different cache directory",
            dir.display()
        ));
    }
    if dir.exists() {
        return Err(format!(
            "checkout {} exists without a Git repository",
            dir.display()
        ));
    }
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    run_git(&dir, &["init", "-q"])?;
    run_git(&dir, &["remote", "add", "origin", url])?;
    run_git(&dir, &["fetch", "--depth", "1", "-q", "origin", sha])?;
    run_git(&dir, &["checkout", "-q", "FETCH_HEAD"])?;
    Ok(dir)
}

fn run_git(dir: &Path, args: &[&str]) -> Result<(), String> {
    let out = git_command()
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("spawn git {args:?}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}
