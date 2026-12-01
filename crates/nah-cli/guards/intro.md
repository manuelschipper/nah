# Guard reference

Nah has nine guards, each named for what it protects, and each guard is made
of rules. Nah analyzes shell commands, scripts, and native tool calls that
reach a loaded hook before execution. When Nah blocks, the message gives a
reason and the next step. A **delegate** returns control to the runtime.
Nah's only verdicts are block and delegate.

Ordinary uncertainty leaves partial coverage. Understood effects can still
match a rule. Self-protection, some analysis refusals such as excessive nesting,
and failed analyses with evidence of an enabled rule can block without a rule
match. Fail-closed hooks also block other explicit failures and refusals.
Use `nah why <id>` to inspect a recorded decision. Filesystem rules trust a program run by a
`/`-spelled path only from a standard executable directory;
`/usr/local` and Homebrew directories are not
trusted when the path or PATH entry reaches them through `..`. A lookalike
such as `/tmp/chmod` delegates with a
`model-identity-unestablished` gap. Windows drive-qualified paths stay trusted.
Each rule's section names the limits that matter most for it.

Each rule is on or off, with a default. Rules on by default protect against
broad loss of working state, destroyed recovery paths, or raw credential
exposure. Rules off by default cover operations that are dangerous in some
settings and routine in others. A human turns one rule on or off with
`nah rule on|off <guard/rule>`, every rule of a guard with
`nah guard on|off <guard>`, every rule on with `nah guards strict`, or every
rule back to its default with `nah guards reset`, or does any of these in
`nah tui`. Turning a rule off removes only that rule, and another rule may
still block the same call. `self` has no permanent switch.

When a rule blocks, its message names a safer next step. A mistake rule
gives one the agent can take itself; an injection rule, which guards what a
hijacked agent is sent to do, tells the agent to stop, to say the request
may have come from content it read, and to tell the operator where it came
from. When an injection rule or a `self` rule is among those that block a
call, the message gives that step, whichever rule leads it.

Each rule's section says which nah 1.x guards it replaces. nah 2.0 imports a
1.x configuration once, as `nah docs configuration` describes; after that,
only the 2.0 names are accepted.

`nah guards` shows live state. `nah docs guards` lists every rule with selected
single-call examples for the host. `nah docs guards <guard>` prints one guard
with its rule summaries. `nah docs guards <guard/rule>` gives the full limits
and examples, including replay inputs where available. An example outside one
rule can still match another enabled rule. Inspect commands with
`nah test '<command>'` without running them.
