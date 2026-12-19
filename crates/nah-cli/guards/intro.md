# Guard reference

nah has nine guards, each named for what it protects, and each guard is made
of rules. nah analyzes shell commands, scripts, and native tool calls that
reach a loaded hook before execution. When nah blocks, the message gives a
reason and the next step. A **delegate** returns control to the runtime.
nah's only verdicts are block and delegate.

Ordinary uncertainty leaves partial coverage. Understood effects can still
match a rule. Self-protection and the failure policy can block without a rule
match: `nah docs configuration` lists the unfinished evaluations that block
under either policy, and fail-closed hooks block the rest.
Use `nah why <id>` to inspect a recorded decision. A program run by a
`/`-spelled path is judged as the tool its name says wherever the path
points, so a lookalike such as `/tmp/chmod` still meets the rules its effects
match, with a `model-identity-unestablished` gap. Rules excuse an effect,
such as a delete of a missing tree, a reset of a clean Git tree or a token
sent to its own provider, only for a program from a standard executable
directory, and a lookalike's write or delete never undoes an earlier danger;
`/usr/local` and Homebrew directories are not
trusted when the path or PATH entry reaches them through `..`. Windows
drive-qualified paths stay trusted.
Each rule's section names the limits that matter most for it.

Each rule is on or off, with a default. Rules on by default protect against
broad loss of working state, destroyed recovery paths, or raw credential
exposure. Rules off by default cover operations that are dangerous in some
settings and routine in others. A human turns one rule on or off with
`nah rule on|off <guard/rule>`, every rule of a guard with
`nah guard on|off <guard>`, an additive intent preset with
`nah guards preset <name>`, every rule on with `nah guards strict`, or every
rule back to its default with `nah guards reset`, or does any of these in
`nah tui`. Presets add up and never turn a rule off; nothing in a repository
ever applies or suggests one. Turning a rule off removes only that rule, and
another rule may still block the same call. `self` has no permanent switch.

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
