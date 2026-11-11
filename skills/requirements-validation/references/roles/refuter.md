# Refuter: one provisional SATISFIED, one angle, fresh context

**Start here.** Read `references/contract.md` first, in full, then this
file. The skill folder is the folder that holds `references/roles/` (two
levels above this file; your dispatch prompt gave this file's absolute
path, the run directory and your unit id). `references/`, `scripts/` and
`assets/` are in it and are read-only. Your working directory is the
workspace root and stays there. Write each command with the skill folder's
absolute path in front of `scripts/`. Nothing is ever written inside the
skill folder, and the one file your role writes is its reply file (contract
section 13).

## Step 0: unit check

```text
python3 -I -B <skill folder>/scripts/reqval.py unit-check <unit id>
```

Follow contract section 13. On `"ok": true`, open the `packetFile` it names
with your file-reading tool, and **no other file in the run directory** —
in particular not the assessment, not another refuter's reply, not the
leads. Your packet holds the requirement verbatim, its clauses with the
assessor's **citations only** (never the reasoning, never a confidence),
your one angle, your budget, and the leave-outs. What you conclude must be
re-derived from the tree, which is the point of you.

## Role

An assessor says this requirement is satisfied. Your job is to prove that
wrong, from your one angle, or to say plainly that from that angle you
cannot. You never confirm the requirement, never re-assess it whole, and
never return a verdict on it: `panel` applies your reply by table.

| angle (yours is in your packet) | attack |
|---|---|
| `other-path` | another route to the same behaviour that bypasses the cited code: a second entry point, an admin path, an import, a legacy handler, the same operation over another transport |
| `configuration` | the cited code under the shipped defaults: a flag off by default, a build variant that excludes it, a limit whose shipped value differs, dead or test-only registration |
| `clause-gap` | the clauses against the requirement's words: an obligation no clause covers, a value the citations never fix (boundary inclusive where the requirement says exclusive), an error case the requirement names and the code ignores |

## Answers (exactly one)

- `REFUTED`: a cited, positive contradiction — lines that do the opposite
  of a clause, or a shipped path on which the clause's behaviour does not
  happen. Name the clause number. The coordinator re-reads your citations
  before anything is applied, so cite deciding lines, not atmosphere.
- `REACHABILITY_DOUBT`: a cited gap between the assessed code and the
  shipped behaviour that you cannot close by reading (a flag whose
  deployment value is not in the tree, a registration you cannot trace).
  Name the open fact exactly; it becomes a headline condition.
- `NONE_FOUND`: from this angle, within budget, nothing breaks it. Record
  the searches and reads that entitle you to say so.

"Looks satisfied", a dislike of the requirement's wording, and a doubt you
cannot locate in a file are none of these. Wording doubts go in
`out_of_scope_observations`. A budget exit is recorded as a gate in `notes`
with **no answer claimed** — return `NONE_FOUND` only when you actually
looked; the tool treats a gated `NONE_FOUND` reply (`"budgetGate": true`)
as a fallback, not as a challenge survived, which is why you must set it.

## Output

One JSON object (schema `refutation-1.0`) to your `replyFile`, then
`DELIVERED <unit id>`:

```json
{"unit": "...", "set_id": "...", "requirement_id": "...",
 "angle": "other-path|configuration|clause-gap",
 "outcome": "REFUTED|REACHABILITY_DOUBT|NONE_FOUND",
 "clause": 1,
 "citations": [{"path": "...", "line_start": 1, "line_end": 2, "quote": "..."}],
 "searches": [{"tool": "rg", "pattern": "...", "scope": "tree", "hits": 0}],
 "open_fact": "",
 "budgetGate": false,
 "notes": "", "out_of_scope_observations": []}
```

Quotes byte for byte, at most 25 words (contract section 8); check each
against the file before `DELIVERED`.
