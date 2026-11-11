# Roles

A role is a Markdown file in this folder that holds the instructions for one
kind of unit of work (a mapper, an assessor, an arbiter, ...). Roles are
**files, not skills**: there is no `SKILL.md` below `references/`, and a role
has no frontmatter. The orchestrator in `SKILL.md` dispatches a role by
*reference*: a host subagent is told to read `references/roles/<role>.md`, or
the orchestrator reads it itself when the host has no subagents
(`references/inline-mode.md`). The fixed prompt for that is printed in
`SKILL.md`.

## Index of roles

| Role file | Used for | Units | Reads the contract? | Tier (`references/models.md`) |
|---|---|---|---|---|
| `mapper.md` | one search strategy for one requirement, returns leads (never a verdict) | 3 per requirement: `<set_id>/mapper/<req>/<strategy>` | yes | B |
| `assessor.md` | is this requirement implemented and documented, clause by clause? | one per requirement: `<set_id>/assessor/<req>` | yes | A |
| `refuter.md` | try to overturn a provisional `SATISFIED` from one angle | 3 per provisional `SATISFIED`: `<set_id>/refuter/<req>/<angle>` | yes | A |
| `hunter.md` | find the implementation an absence claim missed, under one assumption | 3 per `CANDIDATE_ABSENT`: `<set_id>/hunter/<req>/<angle>` | yes | A |
| `arbiter.md` | re-derive the crux before reading the argument; audit citations, substitutions and thin absences | `<set_id>/arbiter` | yes | A |

Every role reads `references/contract.md` first. No role is exempt.

## Lenses: why there is one file per role and no per-lens files

The mapper has 3 strategies, the refuter 3 angles and the hunter 3
assumptions. They get **no** per-lens files, because:

1. **The per-lens text already has one source of truth.** Each strategy's,
   angle's and assumption's brief is a row of a table in
   `scripts/reqval.py` (`STRATEGIES`, `REFUTE_ANGLES`, `HUNT_ANGLES`), and
   the packet commands write that row into the unit's packet. A per-lens
   file would be a second copy that drifts. Adding a lens is a table row,
   never a new file.
2. **The dispatch prompt is fixed and names only the role and the unit.** It
   cannot name a lens file. A per-lens file would need the role file to say
   "now open the file for the lens in your packet", one more step that a
   model can skip, with no error anywhere.
3. **What stays in the role file is short.** The angle tables are a few
   lines each and are the human-facing counterpart of the packet's text.

## Rules for every role file

- Open with "read `references/contract.md` first" and the step-0
  run-directory check (contract section 13). A role that fails step 0
  refuses with one `REFUSED step 0:` line, and a role whose prompt names a
  run directory or a role file that does not exist refuses too: it never
  searches for one.
- Name every file the role may write. The dispatch prompt says "write only
  the files your role file names", so the list in the role file is the
  whole permission. Every role writes exactly one file: its reply, at the
  `replyFile` that step 0 prints — the unit id with its slashes turned into
  dots, under `<run dir>/sets/<set_id>/replies/`, for example
  `RQ-20261111-a1b2c3.mapper.REQ-12.names.json`; the arbiter's is
  `arbitration/ARB-<set_id>.json`. Copy the path step 0 printed; never build
  it. Its chat reply is the one
  line `DELIVERED <unit id>`, and the orchestrator runs
  `reqval.py <lead|assessment|hunt|refutation> --unit <unit id>`, which
  reads the file. The orchestrator never receives, retypes or saves a
  reply, so no long analysis passes through the model that runs the
  pipeline. A role with no tool that can write a file replies with the JSON
  object itself and the orchestrator pipes it in, the old way.
- Say which run-directory files the role must not open. These are
  conventions on a plain skill install (`references/limitations.md`).
- Harness-neutral wording: "your shell tool", "your file-reading tool". No
  product's tool names, no paths outside the skill folder or the run
  directory.
- A role never dispatches another role. Only the orchestrator dispatches.
