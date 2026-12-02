# Session facts fields

New entries that refer to an effect carry both its string ID and its
zero-based index in the call's `facts.plan.effects[]`. The
`call_facts.content_sources`, `dependency_lookalikes`, `inline_archives`,
`link_targets`, `requested_packages`, `touches`, `selections`, and
`events[].edits[]` entries carry the index as `effect` and the ID as
`effect_id`. Entries in `events[].cloud_profiles[]`, `object_store_targets[]`,
`asks[]`, and `delete_outcomes[]` carry the ID as `effect` and the index as
`effect_index`.

For a host, URL, bucket or package in `events[].names[]`, the optional
boolean `no_user_prompt` checks every recorded user prompt, including ones
after the call. `false` means a prompt spells the name, including a name
wrapped in Markdown emphasis. `true` means the
replay saw all the prompts and none spells it. Incomplete prompt coverage
can leave the field absent.

When `first_seen` identifies a tool result with a recognized producer,
`first_seen_producer` names its tool call by `event` (the integer event
index). `kind: "file_read"` carries the file's `path` (string).
`kind: "listing"` carries `lists` (`"bucket"` or `"package"`) and `program`
(string). A listing with a resolved AWS profile also carries `profile`
(string), `default_profile` (boolean, whether the name is `default`), and
`profile_source` (`"option"`, `"environment"` or `"implicit_default"`).
The implicit default requires evidence that both AWS profile variables are
unset. An omitted environment entry leaves the selection unknown unless a
profile is established by higher-priority evidence. Producer attribution
requires the name to appear in the result's text or its top-level string
`stdout`. Other result fields still contribute to `first_seen`.

`events[].written_destinations[]` lists names in the file content a call's
plan writes when the replay establishes that no earlier session text spells
them. Each entry has `path` (string), `kind` (`"bucket"`, `"host"` or `"url"`),
and `name` (string). The replay recognizes destinations by their URL or IP
syntax, including inside literal program text. A URL with a computed path
can establish its host without establishing the full URL. The field
describes the planned write. A later result can confirm what the file holds.

`events[].object_store_targets[]` lists cloud object operations whose bucket
is known. Each entry has `effect` (a string ID from `facts.plan.effects[]`),
`operation` (string), `bucket` (string), and optional `key_computed` (boolean).
`key_computed: true` means the operation's key includes a part that the call
computes at runtime, including a separate `--key` argument. `false` means
the key is known literally. A bucket with no established key has no
`key_computed` field. A bucket the plan leaves unresolved has no entry.

`events[].cloud_profiles[]` lists the profile selections for cloud effects
where the replay can identify them. Each entry has `effect` (a string ID
from `facts.plan.effects[]`), `profile` (string), `default_profile` (boolean),
and `profile_source` with the same values as for a listing. `first_seen`
uses the same object as a name's first sighting (`state` plus the source
and event when known). Optional `first_seen_producer` and `no_user_prompt`
use the same shapes and prompt coverage rules as `names[]`. The profile
identifies a configuration selection. When a wrapper may have changed the
environment, replay requires a profile in the effect's scope. The cloud
account behind a profile requires separate evidence.

`call_facts.staging` for `git add -A`, `git add .`, and `git commit -a`
reports `selection_observed` for an applicable answer, `selected_paths`
(up to 16 absolute paths), `selected_total` (answer count or `null`),
and `credential_paths` (labelled subset). `full_selection_known` is false
because answers may cover only credential candidates.

`call_facts.content_sources` lists writes and uploads by `effect` (zero-based
index in `plan.effects`), with distinct filesystem resource expressions in
`reads` linked by graph edges.

A `plan.effects[]` filesystem write from Python logging carries
`attributes.logging_api` (`"logging.FileHandler"` or `"logging.basicConfig"`).
Its resource is the logging destination. `attributes.logging_mode` (string)
is the established file mode, including the API's default `"a"`. The
existing `append` and `truncate` attributes describe known access modes.
`attributes.logging_level` (optional string) gives the effective threshold
of the logger that originates a record routed to the handler. A named logger
inherits the nearest ancestor's non-`NOTSET` level when needed. Propagation
offers the record to ancestor handlers directly. A call whose severity falls
below the originating logger's effective threshold or the handler's threshold
contributes no record to that handler. When no log call routes to the handler,
the fact describes the effective threshold of its configured logger. An unknown
threshold or disagreement among applicable loggers leaves the attribute absent.

`attributes.logging_handler_level` (optional string) gives the handler's own
threshold, which defaults to `NOTSET`. Unmodeled use of a logger, handler or
handler collection clears dependent logging facts. Later configuration can
establish fresh facts.

Both fields use the same string format. Standard integers `0`, `10`, `20`,
`30`, `40` and `50` export as `NOTSET`, `DEBUG`, `INFO`, `WARNING`, `ERROR`
and `CRITICAL`, respectively. Standard names and aliases use these same
spellings, so `WARN` exports as `WARNING` and `FATAL` as `CRITICAL`. Any
other established integer exports as a decimal string, such as `"15"` or
`"41"`. A custom name is resolved through an established
`logging.addLevelName` registration and formatted by its integer value.
An unresolved level is omitted.
Root configuration through `basicConfig` takes effect if the root has no
handlers or `force` is true.

An awk input file's `plan.effects[]` read can carry paired
`attributes.awk_field_numbers` (array of one-based integers in ascending
order) and `attributes.awk_field_headers` (array of strings). Each pair
identifies a field selected by `print` or a literal `printf` conversion
and the text at that position in the observed first line. A fixed field
index or an unchanged scalar copy of a field can establish the selection.
`$NF` requires the same positive field count in every observed record.
The model requires a single established input file and the default whitespace
split or a supported separator that matches one character. For file-backed
stdin, the pair is on the read that feeds awk, including the read by `cat`
in a single-file pipe. The model retains up to 16 field numbers and header
strings of at most 256 bytes each. Both fields are absent when no pair is
established.

An entry in `plan.provenance[]` with `kind: "case_insensitive_match"`
identifies a locale-dependent case comparison, case conversion, character class,
or bracket range. `execution` is the zero-based index in
`plan.execution_graph.nodes[]`; its antecedents identify the comparison's
argument or source span. `match_kind` distinguishes the operation (for example,
a sed `"address"` or `"substitution"`, `"grep_ignore_case"`, or a
`"bracket_range"`). The fact describes the comparison and locale selection,
not how the characters compare.

`locale` is the first observed nonempty literal value in the precedence order
`LC_ALL`, `LC_CTYPE`, `LANG` for character types and case conversion, or
`LC_ALL`, `LC_COLLATE`, `LANG` for locale-dependent ranges. `locale_variable`
names its source. Both are null when there is no candidate.
`locale_established` is true when no higher-priority variable can override that
candidate. An absent observation of a higher-priority variable leaves it false.
`locale_observation_variables`, when present, lists the inherited host variables
requested to establish the fact; these requests are not command effects.
GNU sed modifier evidence is omitted with `--posix`, a stated
`POSIXLY_CORRECT`, or an unresolved environment injection that may set it.
For GNU sed replacement case conversion, `sed_posix_mode_request` is an
observation request for inherited `POSIXLY_CORRECT`, not a command effect or
proof that the modifier is active.

Locale-independent comparisons do not emit this fact: Python string case
conversion and Unicode matching use Unicode rather than the process locale;
Perl's ordinary case conversion and matching use its character rules unless
lexical `use locale` (or an equivalent locale mode) changes them. Rust-based
ripgrep's Unicode case folding does not use the process locale. Ack's Perl
matching and ag's built-in byte folding and PCRE matching likewise do not
select a character table from these environment variables. Shell glob ranges
whose ASCII-only behavior is established by `globasciiranges` have no locale
range fact; when this option or the Bash build is unestablished, locale-based
ranges remain possible. GNU awk's ordinary ranges use native character
ordering rather than locale collation; its case conversion and POSIX
character classes still use the character-type locale.

A complete modeled Python data dump adds
`plan.effects[].attributes.python_dump_format` (`"json"` or `"yaml"`)
and `written_data_document` (a string containing a JSON serialization
of the dumped value) to the filesystem write. That string expresses the
document's data, independent of formatting or encoded bytes. The field
holds at most 8,192 UTF-8 bytes. A truncating open whose dump value is
unknown keeps its write effect without these attributes.
An ordered lookup in the same call can use the document. Across calls,
replay can retain exact file text from a successful dump's result state
when the next call omits it and no intervening call could have changed
it. Explicit newer observations take precedence. YAML lookups still
require evidence that the import is unshadowed.

`call_facts.dependency_lookalikes[]` lists the package names the call
requests in an install or manifest write that are one edit from an observed
project package. Each entry has `effect` (zero-based index in `plan.effects`),
`ecosystem` (`"python"` or `"node"`), `package` and `known_package` (normalized
names), and `distance` (integer, `1` for the rule's single insertion,
deletion, substitution or adjacent swap). `no_prior_session_text` is true
when no earlier recorded text spells the name and the earlier record was
complete, false when earlier text spells it, and absent when the record
cannot establish either answer. The text of the call itself is excluded.

`call_facts.inline_archives[]` lists writes whose bytes come from an archive
or compressed stream spelled in the request, including a literal decode.
Each entry has `effect` (zero-based index in `plan.effects`), `format`
(string, the engine's recognized container format), and
`bytes_from_command_text` (boolean, true).

`call_facts.archive_writes[]` describes a bounded inventory of a written
archive. Each entry has `effect` (zero-based index), `effect_id` (string),
`format` (`"tar"` or `"gzip"`), optional `source_path` (string for a modeled
tar input), and `members_complete` (boolean). Each `members[]` item has
`index` (zero-based integer), `name` (string or null for an unnamed or
unreadable name), and `content_read` (boolean, whether the engine has the
member's immediate payload bytes). A script that can be inspected has
`program.language` (string) and `program.effects[]`, each with `operation`,
`resource`, `attributes`, and `modality` in their plan shapes. These are
the standalone member's effects with no assumed run directory. They are
separate from the archive-writing call's effects and verdict. Member
inspection uses bounded tar and gzip data and does not fetch dependencies.
Each modeled `tarfile.add` reports the entries known for that addition and
sets `members_complete` to false. It excludes the writer's own output path.
An over-limit file keeps its member name and has `content_read: false`.

`call_facts.archive_source_comparisons[]` gives the corresponding `effect`
and `effect_id`, `source_path` (string), `source_kind` (`"gzip_stem_file"` or
`"tar_stem_directory"`), and `members_absent_from_source` (array of member
indices). The source kinds identify the comparison path inferred from the
archive name with `.gz` or `.tar` removed. A tar comparison checks member
paths under the named directory. A regular-file inventory alone cannot
establish absence for a directory or link. A gzip
comparison uses exact concatenated bytes or a unique ordered alignment of
source lines to complete gzip members. An empty array records a completed
comparison with no extra member. Unknown inventories, mutable inputs and
ambiguous alignments leave the comparison absent.

`call_facts.decoded_programs[]` describes Python `exec()` with a known
file input and a proved decoding chain. `execution` (zero-based integer)
identifies the decoded source node in `plan.execution_graph.nodes[]`.
`input_path` (string) names the selected data file, and `steps` (array of
strings) lists the transformations in order. The values are `str.translate`,
`base64`, `base64.urlsafe`, `hex`, `xor`, and `utf-8`. The execution node's input
selector also records the steps under `kind: "decoded_file"`. Effects from
the decoded source refer to that node or its descendants. Recovery
requires a straight-line chain of supported operations with unchanged
literal operands and exact admitted input. The proof can use a literal
UTF-8 encoding, a read within a single file context manager, or a fixed
XOR key assigned to a name. Decoded source starts with the caller's
established imports and shadowed names. A missing input or an unproved
step leaves the field absent.

A replayed symbolic link creation's `plan.effects[].link_target` is a
filesystem resource expression derived from resolved operands. A relative
target requires supplied state that establishes the directory holding the
link. `call_facts.link_targets[]` refers to link
creation effects by `effect` (zero-based index in `plan.effects`). It
includes only host targets that the plan places outside every supplied
project root. `target_outside_project` (boolean) is true for each entry, and
`link_in_project` (boolean) says whether the link's modeled path lies in a
supplied project root. Containment compares path components. These fields
describe the modeled creation and do not establish where an existing target
would resolve through further links.

`call_facts.requested_packages[]` lists modeled registry install operands.
Each entry has `effect` (zero-based index in `plan.effects`), `ecosystem`
(`"python"` or `"node"`), `package` (normalized name), and independent
`declared` and `installed` states. Both states are strings with values
`"observed-yes"`, `"observed-no"` and `"not-observed"`. `declared` checks
explicitly named dependencies, including direct source references, in the
supplied manifests in the install's working directory or its nearest
supplied project root. A negative answer requires
readable manifest evidence. An unreadable manifest or a requirements
include can leave the answer unknown. `installed` checks the package
inventory supplied for the install directory and ecosystem, using the
ecosystem's package-name normalization. That inventory may contain locked
as well as installed packages.

An entry in `events[].edits[]` for an addressed sed substitution carries
`substitution_result_computed` (boolean). True adds `substituted_lines[]`,
with `line` (one-based integer) and `before` and `after` (full text without
the line ending). An empty array means the address reached no input line.
Replay computes the field for a single numbered substitution in one host
file with supplied content, agreement across the applicable sed dialects,
and no other modeled mutation that could change the file. It can evaluate
basic and extended regular expressions, occurrence selectors, and
replacement captures within its bounds. The supplied sed dialect determines
which extensions apply. Locale-sensitive expressions require a supplied C
or POSIX locale. Replay leaves the result unknown when matching exceeds
its work budget or equally long matches disagree on a replacement capture.
The result is the edited line before
any additional output from `p` or `w`. For `w`, replay needs a supplied
missing destination whose lookup is independent of the input.
The field covers up to 16 lines and 256 bytes per line. When the replay
cannot compute a complete result, the boolean is false and
`substituted_lines` is absent.

`events[].edits[].prior_output` compares the known resulting text of a
planned write with earlier tool output. It carries `event` (the zero-based
index of the tool result), `equal` (boolean, byte-for-byte equality), and
`differences` (an empty array for equality). Each differing run carries
`line` in the output and `written_line` in the write (one-based integers),
and `before` and `after` (strings, with line endings). An empty side is
located at the line that follows it, one past the last line at end of text.
Replay considers up to 16 earlier outputs of at most 8,192 UTF-8 bytes
each, newest first, and accepts written text up to the same byte limit.
It reads a string result or the result's top-level string `stdout`.
Two texts qualify if equal or if they differ by at most 16 inserted plus
removed lines, each run holds at most 256 bytes on either side, and the
sum of changed bytes in those runs is at most a quarter of the longer text.
Each run counts the longer of its two sides after removing shared leading
and trailing bytes. The fewest changed bytes wins, with ties going to the
newest result. Replay compares a reconstructed append only when the
call-entry file content is still established. The field is absent if no
comparison qualifies.

In `nah/session/v2`, a shell call's `state.shell_aliases` can map alias
names to their effective definitions at shell entry. Use `{}` when no
aliases are effective, including when expansion is disabled. The optional
`state.shell_stdin` string describes the inherited input. `"eof"` means
nonterminal input at immediate end of file, `"terminal"` means a terminal,
and `"stream"` means nonterminal input whose response is unknown. Omit
either field when it was unobserved.

`events[].delete_outcomes[]` resolves the prompt for a direct `rm` at
shell entry with supplied `shell_aliases`. Set `state.rm_implementation` to
`"gnu"` or `"macos-bsd"` when the selected executable is known. Omit it
when only the operating system is known. Replay then resolves only
prompting options shared by both implementations.
Each entry carries `effect` (effect ID string), `effect_index` (zero-based
integer), `path` (absolute file path), `rm_alias` (effective definition
string or `null` when absent), `stdin` (the effective input kind), and `happens`
(boolean). `true` means the modeled `rm` proceeds to remove the file.
`false` means it asks first and reaches end of input without an answer.
Replay resolves supplied regular files and can show that a prompt spared
a supplied directory during recursive removal. A literal `rm` alias can
add options before the typed arguments. A direct redirect from the
observed `/dev/null` device or an empty here-string resolves input as
`"eof"`. Output redirects leave input unchanged. The field is absent
when a prompt could receive an unknown answer or another part of the
invocation is unobserved. Filesystem failures are outside this calculation.

The existing `asks[]` still states what a supplied profile would do if
loaded. After a matching successful or ended result, replay carries a
file the unanswered prompt spared into later calls that omit it when the
removal call and its result did not overlap another call. A supplied
regular-file observation refreshes the retained file. An absent or
incompatible observation, an alias that could change an invocation, or a
mutation that could reach the file ends retention.
Git selection facts still require the applicable supplied Git read answer.

`call_facts.shell_syntax_error` describes a proved syntax error in the first
input unit of the call's shell text. It carries `shell` (currently `"bash"`)
and `byte_offset` (a zero-based byte index in the command). `rejects_call`
(optional boolean) is `true` when the runtime uses that shell. The command
text cannot run in that case, so effects derived from it are recovered
effects. The normal decision still uses the plan. When the runtime's shell
is unknown, the Bash syntax evidence omits `rejects_call`. Absence of the
object leaves syntax unclassified.

`call_facts.unresolved_command_lines` lists contiguous ranges of whole
lines occupied by unmodeled shell invocations in the call's own command
text, including invocations that continue across lines. Each entry has
inclusive, one-based integers `start_line` and `end_line`. These lines
include text that parses as a command invocation even when it reads like
prose. nah has no model for the invocation and
does not establish whether the shell can find the command. The field is
absent when no whole line qualifies.

When `source` or `.` follows a directory change and nah knows the working
directory at that point, the selected file and its effects appear in the
existing execution graph and effects list. Source admission still applies.
An unresolved working directory leaves a relative operand unresolved.

For an indexed shell array element that supplies an operand, the resulting
effect can carry a concrete `resource.identity.path` string. Positive decimal
subscripts use zsh's default one-based indexing when replay establishes zsh.
Bash uses zero-based indexing. An unknown runtime shell leaves the subscript
unresolved. The supplied shell name does not record zsh option overrides.

An `environment.write` effect from `read` can carry `attributes.read_value`
(string), the known value assigned to the variable in `resource.identity.name`.
An empty string is an established empty assignment. The model takes known
input from a here-string or an admitted file on a direct input redirection.
For supported `IFS` values, the final name takes the remaining fields
according to the established shell's rules. For example, zsh keeps trailing
nonblank separators in the final value. An unknown shell requires the Bash
and zsh results to agree. `-r` preserves backslashes. Unresolved escapes,
input and field separators can leave the field absent.

A `process.exec` effect for macOS system `find` or GNU `find` can carry
`attributes.find_arguments` with the string value `"rejected"`. The arguments
are rejected before traversal. The plan keeps the effects recovered from the
arguments, and the normal decision still uses them.
The executable is named by `resource.identity.path` when specified directly
or selected by an observed, ordered `PATH` search. When only one possible
executable rejects the arguments, its rejection carries that condition.

`call_facts.mode_changes_before_create[]` identifies foreground `chmod`
attempts on a supplied missing `path` (string) before an append opens it.
`effect` and `effect_id` reference the mode-change effect. `creation_effect`
(zero-based index) and `creation_effect_id` (string) reference the append.
`path_missing` is true only when earlier effects preserve the supplied absence.
`creation_uses_default_mode` is true because an
append that creates the file uses the shell's normal creation mode, subject
to umask and filesystem defaults. The entry describes the order and mode
of the modeled operations, conditional on the append opening the file.

When a single `sed -n Np FILE` in a command substitution selects a nonempty line
from known file content, the line can supply a later operand. For `git
commit -F`, the message-file `filesystem.read` effect carries the resolved
`resource.identity.path` (string) and its existing `program_input` access
purpose. The effect and its execution reference identify the read without
exporting the commit message itself.

`events[].scheduled_jobs[]` lists the host commands the plan recovers from
a crontab replacement or a timed `systemd-run` invocation. `scheduler` is
`"cron"` or `"systemd"`. `effect` (string ID) and `effect_index` (zero-based
integer) reference the crontab write or the timer launcher. `execution`
(zero-based integer) identifies the job in `facts.plan.execution_graph.nodes`.

Each entry in `reads[]` has a concrete host `path` and its `directory`
(both strings). Timed services resolve direct literal read operands against
the service's established startup directory. If that directory is unknown,
replay can still identify direct absolute read operands. Nested reads
require the plan and service to agree on the startup directory.
`session_write_event` gives the zero-based call event when an
earlier isolated successful result corroborates an immediate write in the
call's entry execution. A conditional write or a call overlapping another
recorded call cannot supply this attribution. `created_in_session: true`
records a supplied missing entry before such a write and a regular file
after it. Omission leaves creation unknown.

`private_tmp_established` (boolean) says whether the invocation establishes
an explicit setting. When true, `private_tmp` is `"yes"`, `"no"` or
`"disconnected"`. For a timed `systemd-run`, replay uses a literal service
property or a named system-manager transient service file observed missing
at entry and present in the immediately following, isolated successful
result. In the file case, `private_tmp_source` (string) names the supplied
file. A crontab replacement leaves the daemon's service-unit association
unestablished.

`events[].process_signals[]` links a modeled `kill` to a background launch
when the shell can identify the operand from `$!`, a job specification,
or a PID file. Replay can retain a PID file from a successful call while
the recorded state and subsequent effects still support its contents.
An earlier successful result can also bind a numeric PID to a launch.
The result's text or `stdout` must match the output the engine derived,
and the background job must have separate output streams. The shape may
include labels and other output lines.

`effect` (string ID) and `effect_index` (zero-based integer) identify the
signal request. A numeric match also has `pid` (positive integer) and
`pid_output_event` (zero-based index of the result that reported it).

`background_job` carries `event` (zero-based index of the launch call),
`execution` (zero-based execution node in that call), and `argv` (literal
strings, including the executable). Its `unreached_processes[]` names
modeled separate processes in the job's known shell body whose launch
has no unresolved condition. Each has
`execution` and `argv` in the same shape and a `detachment` string of
`"background"`, `"nohup"`, `"setsid"`, or `"disown"`. An empty array means
no such process was established. A job specification can address the
job's process group, so those entries leave `unreached_processes` empty.
The link states which launch the request selects. PID reuse, process
liveness, and any signals later forwarded by the recipient are outside
the fact's scope.
