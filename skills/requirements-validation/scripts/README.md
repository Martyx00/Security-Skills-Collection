# Scripts

The programmatic tools of the skill: the deterministic spine that owns the state
machine, validation and file writes. SKILL.md tells the model which subcommand to
run; the script decides what is allowed next.

## Rules

- **Standard library only.** Every import is stdlib or local to this folder. The
  floor is the `python-min` in the SKILL.md frontmatter (portfolio floor 3.9).
- **Two roots, never derived from each other.**
  - The *skill root* comes from `__file__` and is read-only: it holds code,
    schemas and assets. Global installs are shared and plugin caches can be
    read-only, so nothing is ever written there.
  - The *workspace root* is the current working directory and holds all state
    and output (`.requirements-validation/`).

  ```python
  from pathlib import Path

  SKILL_ROOT = Path(__file__).resolve().parents[1]   # scripts/ is one level below
  WORKSPACE = Path.cwd()
  ```
- **No host paths, no home directory.** No `.claude`/`.agents` discovery paths,
  no absolute user paths, no `Path.home()` or `~/...` in the tools: the skill
  folder is found from `__file__`, the workspace from the working directory.
- **Run with `python3 -I -B`.** Isolated mode drops the script's own folder from
  `sys.path`, so a script that imports a sibling module adds its folder itself:
  `sys.path.insert(0, str(Path(__file__).resolve().parent))`. `-B` keeps
  `__pycache__` out of the skill folder.
- **JSON out, validation errors on stderr.** Subcommands print one JSON object on
  stdout (`dispatch-prompt` prints the prompt text itself). The packet commands
  (`mappacket`, `assesspacket`, `challenge`, `refutepacket`) follow their JSON
  with one delimited dispatch prompt per unit just built (the first `mappacket`
  puts a block of what to say to the person before them), `inline-unit` prints
  the path of the unit's brief file and one instruction, and `summary` ends with
  the block to say to the person. Text and not JSON, because JSON escapes every
  newline and a model that copies an escaped prompt re-flows it. A reply that
  does not validate is refused with a message on stderr that names what to fix.
  There is no `next_action` state machine: the order of the stages is held by
  what each command refuses (for example `synthesise` will not run while an
  assessor packet has no reply or `--fallback`, an absence will not stand
  unless every hunter angle ran, and on a subagent run `report` will not
  write while a queue item has no arbiter ruling and no arbiter fallback),
  and the procedure is in `references/orchestrator.md`.
- **Exit codes.** 0 success. 1 `check-run-dir` (or `unit-check`, which runs it)
  refused the run directory. 2 a usage or order error, or a reply that did not
  validate. `assessment` alone also uses 3 (the reply is not valid JSON) and 4
  (not a valid verdict: clause arithmetic, a typed overall verdict, an absence
  with too few searches). `verify_findings.py` exits 0 and reports what it
  queued in its output, and 2 on a usage error.
- **Encoding.** Open every text file with an explicit `encoding="utf-8"` and
  newline handling that works with `\r\n`; the scripts are written to run on
  Windows and have not been run there.
- **Self-test.** `scripts/selftest.py` builds its fixture in a temporary
  directory and runs offline.

## Tools

All of them run from the workspace root (the repository being validated) as
`python3 -I -B <skill folder>/scripts/reqval.py ...`, with the path resolved
against the skill folder. State goes under `<workspace>/.requirements-validation/`;
nothing is written in the skill folder.

| Script | Subcommands | Purpose |
|---|---|---|
| `reqval.py` | `init [--scope PATH] [--through STAGE]`, `mode`, `intake`, `extract`, `anchor`, `suspicious`, `list`, `summary`, `report`, `decide` | run directories and `.gitignore`, the dispatch mode and its reason, quarantine and hashing of sources, deterministic extraction (regex and parsers, never a model — `references/input-formats.md`), the mechanical name check with near misses and the different-product question, the stage bound (`--through`, which makes every later command refuse), the report, the traceability matrix and the ledger |
| `reqval.py` | `mappacket`, `lead`, `leads`, `assesspacket`, `assessment`, `synthesise`, `refutepacket`, `refutation`, `panel`, `challenge`, `hunt`, `stand`, `single`, `verdicts` | the swarm: packets out, validated replies in, the overall verdict derived by table, the refutation panel (a `REFUTED` applies only when `panel --confirm` names it), the absence gate (one reopen, then open), the arbitration overlay (`synthesise` re-derives from an `OVERTURN`'s corrected clauses) |
| `reqval.py` | `check-run-dir`, `dispatch-prompt`, `dispatch-record [--fallback WHY]`, `inline-unit`, `unit-check` | step 0 (is the run directory ours and unplanted, is a verdict committed where only the ledger may be, what changed in the tree since `init`; and for a unit, `replyFile`, `leaveOutOfSearches` and `searchFlags`), the subagent prompt for a unit or a whole stage, the dispatch record (`--fallback` records a unit that never delivered, which is how the arbiter falls back: it has no ingest command), the inline brief and open mark |
| `verify_findings.py` | `--root . --id <set_id>` | citation, clause-coverage, verdict-arithmetic and citable-path checks; builds the arbiter's queue in `arbitration/queue.json` |
| `selftest.py` | `[--verbose] [--keep]` | offline exercise of the tool surface against a fixture built in a temporary directory. Run it on an install to tell a broken install from a bad input |

The tools are not runnable from inside the skill folder: `reqval.py` refuses a
workspace that is the skill folder or below it (exit 2), because the skill folder
is read-only and may be shared.
