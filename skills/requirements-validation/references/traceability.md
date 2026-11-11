# Outputs: the report, the matrix and the run folder

All under `.requirements-validation/` in the workspace. `reqval.py report`
writes the mechanical half of `REPORT.md` and the whole of
`traceability.csv`; the coordinator fills the two `<!-- AGENT: ... -->`
slots of `REPORT.md` (the scope note and the reading of the open
requirements) and nothing else in it. Nothing checks that: `report` rewrites
both files from the run's own records every time it runs, so a hand edit to
the mechanical half survives only until the next `report` and is invisible
until then (`limitations.md`). On a subagent run `report` refuses while the
mechanical check left a queue item without an arbiter's ruling.

## REPORT.md

In order:

1. **Identity**: the set id, the sources with SHA-256, the product (origin,
   branch, commit, dirty or clean at `init` and at `report`), the skill
   version, the dispatch mode and the limitations pointer (absolute path).
2. **Counts**: requirements by overall verdict, by code verdict, by
   documentation verdict; clauses by verdict; units recorded, fallen back and
   inline; the stage bound when the run had one (`--through`); the single
   requirement when the run was single mode; requirements never assessed
   (named, never just counted). A requirement with no synthesis row at all —
   narrowed out, or left alone by single mode — counts as `NOT_ASSESSED`,
   never as a blank row.
3. **The matrix**: one row per requirement — id, short title, code verdict,
   documentation verdict, overall verdict, challenged or unchallenged, the
   ledger decision when there is one.
4. **Per requirement**: verdicts, the interpretation when there is one, the
   clauses with their citations or search records (a clause an arbiter
   corrected shows both verdicts and the queue reference), the documentation
   citations and searches, declared substitutions, every refuter and hunter
   reply by angle with its outcome and citation, the panel's outcome, units
   that fell back, the arbiter's ruling when there was one, and
   `missing_information`. A requirement that was never assessed says so and
   why, instead of printing empty verdicts.
5. **Coverage and honesty**: what the searches left out (contract section
   10), the in-tree source when there was one, suspicious lines, the
   mechanical check's queue and whether an arbiter ruled on it, the units
   that fell back, the units that ran inline, and the sentence that no
   requirement outside the set was looked for.

## traceability.csv

One row per **clause** (a single-obligation requirement has one row), UTF-8,
header row, columns:

`requirement_id,clause,source_file,source_line,title,code_verdict,doc_verdict,overall_verdict,challenged,evidence_paths,ledger_decision,missing_information`

`evidence_paths` is `;`-joined `path:line` of the clause's citations (code
then documents). `challenged` is `refuted` (refuters ran), `hunted` (hunters
ran), `unchallenged-inline`, `unchallenged-single`, or `no` — which means the
verdict needed no challenge (`PARTIAL`, `CODE_ONLY`, `DOC_ONLY`,
`UNVERIFIABLE`, never assessed), not that one was skipped. `code_verdict` is
the clause's, after any arbiter correction; `doc_verdict` and
`overall_verdict` are the requirement's. The CSV is the artefact an auditor
or a tracker imports; `REPORT.md` is the one a person reads. Both are written
from the same records in the same command, so they cannot disagree.

## The run folder

| Path | What it is | Written by |
|---|---|---|
| `manifest.json` | the run: set, sources, product, mode, dispatch records | `reqval.py` only |
| `sets/<set_id>/source/` | the quarantined requirements, verbatim | `intake` |
| `sets/<set_id>/requirements.json` | what `extract` found, with flags and locators | `extract` |
| `sets/<set_id>/anchors.json` | the mechanical name check | `anchor` |
| `sets/<set_id>/packets/` | one packet per unit | the `*packet` commands |
| `sets/<set_id>/replies/` | role replies as written, then `*.recorded.json` / `*.rejected.json` | the roles, renamed by ingest |
| `sets/<set_id>/assessments/<id>.json` | the assessor's verdicts per requirement | `assessment` |
| `sets/<set_id>/synthesis.json` | the derived overall verdicts, the panel outcome and the arbitration overlay | `synthesise`, `panel`, `stand` |
| `arbitration/queue.json` | what the mechanical check could not settle, for the arbiter (one set's queue at a time) | `verify_findings.py` |
| `arbitration/ARB-<set_id>.json` | the arbiter's rulings | the arbiter role |
| `dispatch/<unit>.brief.md` | an inline unit's brief: its role file, packet and reply path | `inline-unit` |
| `REPORT.md`, `traceability.csv` | the deliverables | `report` (+ the two AGENT slots) |
| `ledger/decisions.json` | the person's decisions, with their words | `decide`. **Meant to be committed**; the one folder the `.gitignore` lets through |

A repeat run on the same workspace starts a new set; the old set's files are
kept, and `summary` names both. The ledger is read at `report`: a decided
requirement prints its decision beside its (unchanged) verdict — a waiver
never turns into a `SATISFIED`.
