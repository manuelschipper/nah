//! Runs `corpus/hook/` rows: each builds its repository in a fresh folder,
//! sends its command to the runtime's real hook, a `nah` process under a
//! scratch HOME, and holds the reply to the row's expectation. A process of
//! its own isolates HOME, the observed environment and the hook deadline.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use nah_corpus_schema::{
    ConflictFixture, FixtureFile, HookCall, HookCase, HookExpectation, HookRuntime,
    RepositoryFixture, WorkSetting, read_hook_rows,
};
use serde_json::{Value, json};

/// Decodes every hook row of the corpus in `dir`; any malformed row,
/// duplicate id or rule that is not shipped fails the load with every error.
pub fn load_hook_cases(dir: &Path) -> Result<Vec<HookCase>, Vec<String>> {
    let rows = read_hook_rows(dir).map_err(|error| {
        vec![format!(
            "cannot read hook rows in {}: {error}",
            dir.display()
        )]
    })?;
    let shipped = nah_policy::ShippedGuards::new();
    // `self` is structural, so its rules are no shipped guard's.
    let self_rules = nah_proto::labels::SelfRule::ALL.map(nah_proto::labels::SelfRule::id);
    let mut ids = BTreeSet::new();
    let mut cases = Vec::new();
    let mut errors = Vec::new();
    for row in rows {
        let location = format!("{}:{}", row.file.display(), row.line);
        match row.case {
            Ok(case)
                if rule(&case.expected).is_some_and(|rule| {
                    !shipped.rule_ids().contains(&rule) && !self_rules.contains(&rule)
                }) =>
            {
                errors.push(format!("{location}: expectation must name a shipped rule"));
            }
            Ok(case) if ids.insert(case.id.clone()) => cases.push(case),
            Ok(case) => errors.push(format!("{location}: duplicate case id `{}`", case.id)),
            Err(error) => errors.push(format!("{location}: {error}")),
        }
    }
    if errors.is_empty() {
        Ok(cases)
    } else {
        Err(errors)
    }
}

fn rule(expected: &HookExpectation) -> Option<&str> {
    match expected {
        HookExpectation::Block { rule, .. } => Some(rule),
        HookExpectation::Delegate => None,
    }
}

/// What one runtime's hook answered a row, read from its reply and from the
/// audit record of the decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookAnswer {
    /// What a block told the agent.
    pub denial: Option<String>,
    /// Whether the audit record holds an evaluated decision. A hook that
    /// could not evaluate the call also lets it go on, with nothing in its
    /// reply to tell it apart (Hermes answers `{}`).
    pub evaluated: bool,
}

/// Runs `case` through `nah`, an executable that is Nah's CLI: in its own
/// runtime, held to what the row expects, then in each of `others`, whatever
/// it expects. Returns what each answered, in that order.
/// The command belongs to the fixture and is never executed. Each runtime
/// gets a fresh home at the same path.
pub fn run_hook_case(
    case: &HookCase,
    nah: &Path,
    others: &[HookRuntime],
) -> Result<Vec<HookAnswer>, String> {
    // A folder no Git repository holds is a project only outside temporary
    // space, where a delete is taken for scratch work, so such a row's
    // folder lies under the home folder of the user running the corpus.
    let temp = match std::env::var_os("HOME") {
        Some(home) if case.repository.folder => tempfile::tempdir_in(home),
        _ => tempfile::tempdir(),
    }
    .map_err(|error| format!("no scratch folder: {error}"))?;
    let root = std::fs::canonicalize(temp.path()).map_err(|error| error.to_string())?;
    let repo = root.join("repo");
    build_repository(&repo, &root.join("home"), &case.repository)?;
    let mut answers = Vec::new();
    for (position, runtime) in std::iter::once(&case.runtime).chain(others).enumerate() {
        if position > 0 {
            std::fs::rename(root.join("home"), root.join(format!("home-{position}")))
                .map_err(|error| error.to_string())?;
        }
        answers.push(
            ask(case, nah, &root, *runtime, position == 0)
                .map_err(|error| format!("in {}: {error}", runtime.as_str()))?,
        );
    }
    Ok(answers)
}

/// Sends `case` to `runtime`'s hook in the repository built under `root`,
/// with its `home` folder as HOME, and returns what it answered; with
/// `expected`, it holds the answer to what the row expects.
fn ask(
    case: &HookCase,
    nah: &Path,
    root: &Path,
    runtime: HookRuntime,
    expected: bool,
) -> Result<HookAnswer, String> {
    let home = root.join("home");
    let repo = root.join("repo");
    std::fs::create_dir_all(home.join(".nah")).map_err(|error| error.to_string())?;
    // Hermes's adapter protects its own home, so an evaluation without one
    // fails; give it the standard one.
    if runtime == HookRuntime::Hermes {
        std::fs::create_dir_all(home.join(".hermes")).map_err(|error| error.to_string())?;
    }
    if case.work == WorkSetting::AllOn {
        std::fs::write(
            home.join(".nah/built-ins.json"),
            "{\"v\":4,\"rules\":{\"work/branch-delete\":\"on\",\"work/files-delete\":\"on\",\"work/history-rewrite\":\"on\",\"work/stash-drop\":\"on\",\"work/uncommitted-edits-overwrite\":\"on\",\"work/untracked-paths-clean\":\"on\",\"work/worktree-remove\":\"on\"}}\n",
        )
        .map_err(|error| error.to_string())?;
    }
    // Each runtime sends its pre-call event in its own shape, a command as a
    // call of its own shell tool; the OpenCode, OpenClaw and Pi plugins send
    // the call alone.
    let (tool, input) = match &case.call {
        HookCall::Command(command) => {
            let shell = match runtime {
                HookRuntime::Hermes => "terminal",
                HookRuntime::Claude | HookRuntime::Codex => "Bash",
                HookRuntime::Grok => "run_terminal_command",
                HookRuntime::Opencode => "shell",
                HookRuntime::Openclaw => "exec",
                HookRuntime::Pi => "bash",
            };
            (shell, json!({"command": command}))
        }
        HookCall::Tool { tool, input } => (tool.as_str(), input.clone()),
    };
    let event = match runtime {
        HookRuntime::Hermes => json!({
            "hook_event_name": "pre_tool_call", "tool_name": tool,
            "tool_input": input, "cwd": repo, "session_id": "corpus",
        }),
        HookRuntime::Claude | HookRuntime::Codex => json!({
            "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": input, "cwd": repo, "session_id": "corpus",
        }),
        HookRuntime::Grok => json!({
            "hookEventName": "pre_tool_use", "hook_event_name": "PreToolUse",
            "sessionId": "corpus", "cwd": repo, "workspaceRoot": repo,
            "toolName": tool, "toolInput": input,
            "toolUseId": case.id, "toolInputTruncated": false,
        }),
        HookRuntime::Opencode | HookRuntime::Openclaw | HookRuntime::Pi => json!({
            "tool_name": tool, "tool_input": input, "cwd": repo, "session_id": "corpus",
        }),
    };
    // The hook runs in the scratch folder, where a relative path in `env`
    // lands.
    let mut hook = isolated(nah, &home);
    hook.args(["hook", runtime.as_str(), "run"])
        .env("NAH_TEST_LOADED_HOST", "1")
        .envs(&case.env)
        .current_dir(root);
    // Grok's hook blocks with exit status 2; every other hook succeeds.
    let output = output_of(hook, &event.to_string())?;
    let grok_block = runtime == HookRuntime::Grok && output.status.code() == Some(2);
    if !(output.status.success() || grok_block) {
        return Err(format!("the hook failed: {output:?}"));
    }
    let reply: Value = if output.stdout.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("the hook printed no JSON ({error}): {output:?}"))?
    };
    // Hermes blocks with `{"decision":"block","reason":...}`, the plugins
    // with `{"block":true,"reason":...}`; Claude Code, Codex and Grok answer
    // in a `PreToolUse` reply.
    let decision = &reply["hookSpecificOutput"];
    let (blocked, reason) = match runtime {
        HookRuntime::Hermes => (reply["decision"] == "block", &reply["reason"]),
        HookRuntime::Opencode | HookRuntime::Openclaw | HookRuntime::Pi => {
            (reply["block"] == true, &reply["reason"])
        }
        HookRuntime::Claude | HookRuntime::Codex | HookRuntime::Grok => (
            decision["permissionDecision"] == "deny",
            &decision["permissionDecisionReason"],
        ),
    };
    let denial = blocked.then(|| reason.as_str().unwrap_or(""));
    // A delegate counts only when an evaluated decision reached the log.
    let mut log = isolated(nah, &home);
    log.args(["log", "--json", "-n", "1"]).current_dir(&repo);
    let record = answer(log, "")?;
    let answered = HookAnswer {
        denial: denial.map(str::to_owned),
        evaluated: record["status"] == "decision"
            && record["failures"]
                .as_array()
                .is_none_or(|failures| failures.is_empty()),
    };
    if !expected {
        return Ok(answered);
    }
    match &case.expected {
        HookExpectation::Delegate => {
            if let Some(reason) = denial {
                return Err(format!("expected a delegate, got a block: {reason}"));
            }
            if !answered.evaluated {
                return Err(format!("expected an evaluated delegate, got {record}"));
            }
        }
        HookExpectation::Block { rule, reason } => {
            let Some(denied) = denial else {
                return Err(format!("expected a block under {rule}, got {reply}"));
            };
            if !denied.contains(rule.as_str()) || !denied.contains(reason.as_str()) {
                return Err(format!(
                    "expected a block under {rule} saying `{reason}`, got: {denied}"
                ));
            }
        }
    }
    Ok(answered)
}

/// `program` run with `home` as HOME, bash as the shell Claude Code's hook
/// reads its commands in (a row's `env` may name another), and none of git's
/// or Nah's own variables from the environment the corpus runs in.
/// The hook discovers configuration under the fixture home. Giving the hook
/// a Git configuration override would change how it judges history rewrites.
pub(crate) fn isolated(program: &Path, home: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("SHELL", "/bin/bash")
        .env_remove("CLAUDE_CODE_SHELL")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("HERMES_HOME");
    for (name, _) in std::env::vars_os() {
        if name
            .to_str()
            .is_some_and(|name| name.starts_with("GIT_") || name.starts_with("NAH_"))
        {
            command.env_remove(name);
        }
    }
    command.env("GIT_CONFIG_NOSYSTEM", "1");
    command
}

pub(crate) fn git_command(home: &Path) -> Command {
    let mut command = isolated(Path::new("git"), home);
    command.env(
        "GIT_CONFIG_GLOBAL",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
    );
    command
}

/// What `command` printed on `input`, read as JSON; `Null` for nothing.
fn answer(command: Command, input: &str) -> Result<Value, String> {
    let output = output_of(command, input)?;
    if !output.status.success() {
        return Err(format!("the command failed: {output:?}"));
    }
    if output.stdout.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("the command printed no JSON ({error}): {output:?}"))
}

/// How `command` ended on `input`.
pub(crate) fn output_of(mut command: Command, input: &str) -> Result<std::process::Output, String> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot start {command:?}: {error}"))?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(input.as_bytes())
        .map_err(|error| error.to_string())?;
    child.wait_with_output().map_err(|error| error.to_string())
}

pub(crate) fn build_repository(
    repo: &Path,
    home: &Path,
    fixture: &RepositoryFixture,
) -> Result<(), String> {
    let git_output = |directory: &Path, args: &[&str]| {
        git_command(home)
            .arg("-C")
            .arg(directory)
            .args([
                "-c",
                "user.name=nah corpus",
                "-c",
                "user.email=nah@example.invalid",
                "-c",
                "init.defaultBranch=main",
                // Since Git 2.47 a commit leaves maintenance running in the
                // background, which removes `.git/objects/maintenance.lock`
                // under whatever reads the finished repository.
                "-c",
                "maintenance.auto=false",
            ])
            .args(args)
            .output()
            .map_err(|error| format!("cannot run git: {error}"))
    };
    let git = |directory: &Path, args: &[&str]| {
        let output = git_output(directory, args)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("git {args:?} failed: {output:?}"))
        }
    };
    let write = |path: &str, file: &FixtureFile| {
        let path = repo.join(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let bytes = match file {
            FixtureFile::Text(text) => text.as_bytes().to_vec(),
            FixtureFile::Filler(filler) if filler.noise => {
                let mut state = 0x9e37_79b9_7f4a_7c15_u64;
                (0..filler.bytes)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        state as u8
                    })
                    .collect()
            }
            FixtureFile::Filler(filler) => vec![b'x'; filler.bytes as usize],
        };
        std::fs::write(&path, bytes).map_err(|error| format!("{}: {error}", path.display()))
    };
    let commit = |files: &BTreeMap<String, FixtureFile>| {
        for (path, file) in files {
            write(path, file)?;
        }
        git(repo, &["add", "-A"])?;
        git(repo, &["commit", "-q", "--allow-empty", "-m", "fixture"])
    };
    std::fs::create_dir_all(repo).map_err(|error| error.to_string())?;
    if !fixture.folder {
        git(repo, &["init", "-q"])?;
        for (name, value) in &fixture.config {
            git(repo, &["config", name, value])?;
        }
        commit(&fixture.committed)?;
        for files in &fixture.commits {
            commit(files)?;
        }
        for entry in &fixture.stash {
            for (path, file) in &entry.files {
                write(path, file)?;
            }
            git(repo, &["stash", "push", "-q", "-u", "-m", &entry.message])?;
        }
        for branch in &fixture.branches {
            git(
                repo,
                &[
                    "branch",
                    &branch.name,
                    branch.at.as_deref().unwrap_or("HEAD"),
                ],
            )?;
            if !branch.commits.is_empty() {
                git(repo, &["checkout", "-q", &branch.name])?;
                for files in &branch.commits {
                    commit(files)?;
                }
                git(repo, &["checkout", "-q", "main"])?;
            }
        }
        for made in &fixture.refs {
            git(
                repo,
                &[
                    "checkout",
                    "-q",
                    "--detach",
                    made.at.as_deref().unwrap_or("HEAD"),
                ],
            )?;
            for files in &made.commits {
                commit(files)?;
            }
            match (&made.message, made.name.strip_prefix("refs/tags/")) {
                (Some(message), Some(tag)) => git(repo, &["tag", "-a", "-m", message, tag])?,
                (Some(_), None) => return Err(format!("{} is no tag to annotate", made.name)),
                (None, _) => git(repo, &["update-ref", &made.name, "HEAD"])?,
            }
            git(repo, &["checkout", "-q", "main"])?;
        }
        if let Some(conflict) = &fixture.conflict {
            let (operation, target) = match conflict {
                ConflictFixture::Merge(target) => ("merge", target),
                ConflictFixture::CherryPick(target) => ("cherry-pick", target),
            };
            let output = git_output(repo, &[operation, "--", target])?;
            let unmerged = git_output(repo, &["ls-files", "-u"])?;
            if output.status.code() != Some(1)
                || !unmerged.status.success()
                || unmerged.stdout.is_empty()
            {
                return Err(format!(
                    "git {operation} {target} did not leave a conflict: {output:?}"
                ));
            }
        }
        if let Some(target) = &fixture.merge_head {
            let output = git_output(
                repo,
                &["rev-parse", "--verify", &format!("{target}^{{commit}}")],
            )?;
            if !output.status.success() {
                return Err(format!("git rev-parse {target} failed: {output:?}"));
            }
            // MERGE_HEAD is a pseudoref that Git writes directly, not via update-ref.
            write(
                ".git/MERGE_HEAD",
                &FixtureFile::Text(
                    String::from_utf8(output.stdout).map_err(|error| error.to_string())?,
                ),
            )?;
        }
    }
    for (path, file) in &fixture.worktree {
        write(path, file)?;
    }
    // Hook rows run on Unix hosts only.
    #[cfg(unix)]
    for (path, target) in &fixture.links {
        std::os::unix::fs::symlink(target, repo.join(path))
            .map_err(|error| format!("{path}: {error}"))?;
    }
    #[cfg(not(unix))]
    if let Some((path, target)) = fixture.links.iter().next() {
        return Err(format!("{path}: no link to {target} outside Unix"));
    }
    #[cfg(unix)]
    for path in &fixture.executable {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(repo.join(path), std::fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("{path}: {error}"))?;
    }
    for path in &fixture.staged {
        git(repo, &["add", "--", path])?;
    }
    for path in &fixture.repositories {
        let nested = repo.join(path);
        std::fs::create_dir_all(&nested).map_err(|error| error.to_string())?;
        git(&nested, &["init", "-q"])?;
    }
    for args in &fixture.git {
        git(repo, &args.iter().map(String::as_str).collect::<Vec<_>>())?;
    }
    Ok(())
}
