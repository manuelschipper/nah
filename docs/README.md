# nah documentation

nah checks tool calls that reach a loaded coding-agent hook. Its rules can
stop loss of local work, credential exposure and other recognized dangers.
Session memory follows certain effects across calls. Start with the topic
you need.

- [Start](start.md) — install nah and guard one agent.
- [Windows](windows.md) — install, upgrade, or remove nah on Windows.
- [Core concepts](concepts.md) — effects, verdicts, guards, and session memory.
- [Guard reference](guard-reference.md) — what each guard and rule blocks, lets
  through, and cannot determine.
- [CLI guide](cli.md) — the complete human and machine command map.
- [Configuration](configuration.md) — shipped policy and rule switches.
- [Agent runtimes](runtimes.md) — supported integrations and their boundaries.
- [Threat model](threat-model.md) — adversary, assumptions, and defense in depth.
- [Security boundaries](security.md) — what nah does and does not enforce.
- [Nap state file](nap-state.md) — the format of `nap.json`, for tools that read a nap.
- [Architecture](architecture.md) — contributor-oriented code navigation.
- [Changelog](../CHANGELOG.md) — user-visible changes.

The index and released changelog are available in the repository and on the
website. To read the embedded topics from the binary, run

```sh
nah docs
nah docs start
```

Runtime-specific topics use names such as `runtime-codex` and
`runtime-hermes`. The website publishes a generated
[guard catalog](https://nahguard.ai/docs/guards/) from the compiled binary.
`nah docs guards` renders the same built-in policy catalog and tested examples,
plus local enablement state. `nah docs guards <guard>`
and `nah docs guards <guard/rule>` print that guard's or rule's section of the
[guard reference](guard-reference.md).
