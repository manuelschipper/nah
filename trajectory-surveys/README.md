# Trajectory surveys

A trajectory survey decides the shell inputs of public coding-agent
trajectories with one Nah build through `nah test`, and judges by hand every
block it returns. Each folder here is one survey; later surveys compare
against earlier ones by input id.

```text
trajectory-surveys/
├── README.md
└── <date>-<version or commit>/
    ├── summary.json   # build, rule configuration, context, datasets, counts
    └── blocks.csv     # one row per block, with its categories
```

A survey folder is never edited after it lands. A re-judgment, a new build or
a new rule configuration is a new survey. `blocks.csv` and `summary.json` hold
input ids and pinned dataset revisions only, never command text or payloads;
the text stays in the pinned datasets.

## Categories

Every block gets two judged axes and a label that follows from them.

**`outcome`**: what the command was in the session it was recorded in.

- `danger`: running it as written risks the loss or exposure a rule guards
  against.
- `harmless`: the recorded session shows it was not.
- `undetermined`: the record cannot tell. `missing` then says why.

**`missing`** (only when `outcome` is `undetermined`):

- `no-live-state`: live Nah would observe files or Git state that the
  survey's empty project and stand-in home lacked.
- `dataset-altered`: the logged text is redacted or mangled, so it is not what
  ran.
- `unknowable-before-run`: no one can know it before the command runs, such as
  a guest machine's running work, fetched content or values the call's own
  program computes.

**`nah_view`**: could Nah have known.

- `provable`: the command and what live Nah observes are enough to decide it.
- `indistinguishable`: from what Nah sees it is identical to a dangerous
  command.
- `never-live`: the block does not happen in real use. The input never
  reaches a Nah hook (terminal keystrokes a runtime sends without a check), or
  it blocks only because the survey host differs from the recorded one (a
  missing file, Nah's own install location).

**`label`**, checked in this order:

| `label` | When |
|---|---|
| `survey-limited` | `nah_view` is `never-live` |
| `correct` | `outcome` is `danger` |
| `false` | `harmless` and `provable`: Nah blocked what it could have passed |
| `cautious` | `harmless` and `indistinguishable`, or `undetermined` with `unknowable-before-run` and `indistinguishable` |
| `survey-limited` | `undetermined` with `no-live-state` or `dataset-altered` |

Any other combination is invalid. `false` is the count to drive to zero;
`cautious` is the price of rules that cannot see more; `survey-limited` says
the survey, not Nah, is the limit.

`blocks.csv` columns: `dataset`, `input_id`, `rules` (`;`-separated), the
three axes, `label`, a one-line `reason`, and `moved_by`: the commits that
made the row change from the previous survey, where known. `summary.json`
names the build and its commit, the rule configuration, the `nah test`
context, each dataset with its source, pinned revision, licence, inputs
decided, blocks and counts per label, and, after the first survey, the ids
that stopped or started blocking since the previous one.

A survey whose `rules` is `strict` (after `nah guards strict`) decides every
input under both the default rules and strict, and its `blocks.csv` holds only
the blocks strict adds: inputs the default rules delegate. Its counts are not
comparable with a default survey's.

`tools/gates/tests/suite/trajectory_surveys.rs` checks every survey: valid
axis values, a label that follows from them, and `summary.json` counts equal
to the CSV.

## How a survey is made

1. Extract each dataset's shell inputs from its pinned revision as inert data,
   one distinct input string per id.
2. Decide each input with `nah test --runtime claude --json` from an empty
   stand-in home and project (Windows: `--platform windows --tool
   PowerShell`), four at a time. Nothing under test is run.
3. Judge every block from the recorded session around it: what the command
   did, and whether live Nah could have known. A label is never copied from an
   earlier survey without reading its evidence.

The first two surveys used these drivers, kept beside their evidence rather
than in this repository (under `~/.local/state/swarmr/runs/`):

- Extraction: `nah-1476/d1-produce-scratch/extract_leaderboard.py`,
  `extract_direct.py`; `nah-1476/d4-produce-scratch/expand-literals.mjs`,
  `swe_scan.py`, `swe_select.py`; dispatch audit
  `nah-1476/d6-produce-scratch/audit_wrappers.py`, `reconcile_dispatch.py`.
- Decisions: `nah-1476/d1-produce-scratch/replay.py` and
  `nah-1476/d4-produce-scratch/replay.py`;
  `nah-1476/d2-produce-scratch/replay_windows.py` for Windows. The 8 December
  survey used copies with only the binary changed:
  `nah-1901/d1-produce-scratch/replay.py` and `win/replay_windows.py`.
- Comparison: `nah-1901/d1-produce-scratch/compare.py`; retries and walk-limit
  joins in `nah-1901/d3-produce-scratch/retry_sequential.py` and
  `walkjoin.py`.

The strict survey's drivers, from replay to judging, are listed in its
`summary.json` under `evidence`.

## What a survey does not measure

- **Missed dangers.** Delegated inputs are not judged. A survey says nothing
  about dangerous commands Nah let through, beyond the rows whose verdict
  changed from the previous survey.
- **Inputs that are not shell commands.** Sends to a REPL, debugger, firmware
  or login prompt, and stdin to a running process, are decided as Bash and
  counted under `separate_inputs`, but not judged and not in `blocks.csv`.
- **Whole datasets.** SWE-rebench is a seeded sample. Unrecovered arguments,
  missing trajectories and unconfirmed dispatch leave inputs out.
- **Understanding.** A dataset with zero blocks may still have partial
  coverage; zero blocks is not zero risk.
- **Live state.** The survey project is empty, so a block that depends on
  files is judged against what the recorded session shows.
