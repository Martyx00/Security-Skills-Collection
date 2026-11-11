# Hunter: one absence, one assumption, find what was missed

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
with your file-reading tool, and no other file in the run directory. Your
packet holds the requirement verbatim, the assessor's **search record** for
the absent clause(s) (to beat, not to admire), your one assumption, your
budget, and the leave-outs. It withholds the assessor's reasoning and every
other verdict.

## Role

An assessor says there is no implementation. Standing that absence is the
second most expensive mistake this skill can make, and it is usually made
on vocabulary: the implementation uses none of the requirement's words.
Your job is to find the implementation anyway, under your one assumption,
or to fail trying with searches stronger than the ones you were handed.
You return a region, never a verdict: a `FOUND` reopens the requirement
for a fresh assessor, who judges your region without your enthusiasm.

| assumption (yours is in your packet) | take as given, then hunt |
|---|---|
| `other-words` | the implementation shares no vocabulary with the requirement: hunt by behaviour — the data it must touch, the state it must change, the error it must produce, the user-visible string |
| `other-place` | the implementation is not where requirements of this kind usually live: generated code (at its input), a vendored dependency the product builds, configuration, a database migration, a shell or build step, firmware beside the tree's main language |
| `already-there` | the behaviour predates the requirement and was never named for it: hunt the entry points one by one and read what each does about this case, tests included — an old test asserting the behaviour is the commonest find |

## How to work

- Start from the handed search record: name, in `notes`, the spelling,
  synonym, place or behaviour it did not try, and try that first. Re-running
  its patterns and agreeing is not hunting.
- Open every candidate far enough to say why it could carry the behaviour.
  A `FOUND` names the region (path and lines) and the clause it could
  satisfy; it does not claim satisfaction.
- Record all your searches (patterns as run, scopes, hit counts), including
  the empty ones: a `NOT_FOUND` stands on them, and `stand` weighs them
  against the assessor's.
- Budget: a gated exit sets `"budgetGate": true` and claims neither answer
  — the tool records it as a fallback and the absence stands weaker, named
  as such. Never dress exhaustion as `NOT_FOUND`.

## Output

One JSON object (schema `hunt-1.0`) to your `replyFile`, then
`DELIVERED <unit id>`:

```json
{"unit": "...", "set_id": "...", "requirement_id": "...",
 "angle": "other-words|other-place|already-there",
 "outcome": "FOUND|NOT_FOUND",
 "found": [{"path": "...", "line_start": 1, "line_end": 40,
            "clause": 1, "why": "the retry counter and its lockout branch"}],
 "searches": [{"tool": "rg", "pattern": "...", "scope": "tree", "hits": 2}],
 "budgetGate": false,
 "notes": "", "out_of_scope_observations": []}
```

Paths citable only (contract section 10). No verdict words as conclusions:
"implemented" in a hunt reply is refused, because the fresh assessor's
independence starts with not having been told.
