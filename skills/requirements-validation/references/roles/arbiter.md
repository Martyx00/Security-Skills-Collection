# Arbiter: re-derive the crux, then read the argument

**Start here.** Read `references/contract.md` first, in full, then this
file. The skill folder is the folder that holds `references/roles/` (two
levels above this file; your dispatch prompt gave this file's absolute
path, the run directory and your unit id). `references/`, `scripts/` and
`assets/` are in it and are read-only. Your working directory is the
workspace root and stays there. Write each command with the skill folder's
absolute path in front of `scripts/`. Your one write is
`arbitration/ARB-<set_id>.json` under the run directory (step 0 prints its
path); you write no reply file in `replies/`.

## Step 0: unit check

```text
python3 -I -B <skill folder>/scripts/reqval.py unit-check <set_id>/arbiter
```

Follow contract section 13, with the arbiter's file as above. Step 0 prints
the queue file `verify_findings.py` built. Open the queue; open nothing
else in the run directory until an item's own protocol (below) tells you
to.

## Role

`verify_findings.py` has re-read every citation and queued what it cannot
settle: citations that fail, substitutions it can see were never declared,
absences whose searches are thin, assessor–refuter disagreements the panel
left, clauses covered by no citation. You rule on the queue, item by item.
You are the last independent reader; after you, only the person checks.

## Protocol per item

1. **Re-derive before you read.** From the item's requirement and the crux
   it names (one clause, one citation, one search record), go to the tree
   and establish the fact yourself: read the cited lines and their callers,
   re-run the pattern. Write your one-line finding in `crux` *before*
   opening the assessment or refutation the item points at. An arbiter
   that reads the argument first audits its persuasiveness; you audit its
   truth.
2. **Then read the argument** and rule exactly one of:
   - `UPHOLD`: the verdict stands as derived. Say which cited fact carries
     it, re-derived by you.
   - `OVERTURN`: the verdict falls. Give the corrected clause verdict(s) in
     `corrected` (`[{"clause": 1, "code": "UNKNOWN"}]`) with your own
     citations; the next `synthesise` replaces those clause verdicts and
     re-derives the code and overall verdicts from them, as an overlay that
     names your `queue_ref` in the report. The assessor's reply is never
     rewritten. An `OVERTURN` with neither a correction nor a citation is
     reported as a failure by `verify_findings.py`. Use it only on a fact you
     re-derived, never on a preference between two readings — that is a
     remand or the person's.
   - `REMAND`: one named question a fresh unit can answer, addressed to one
     named unit kind (`assessor` for a reopened requirement). One remand
     per requirement, ever: a second open question on the same requirement
     is `UNVERIFIABLE` by ruling, with both questions named.
   - `UNVERIFIABLE`: the crux cannot be settled by reading this tree. Name
     what would settle it; `synthesise` then sets the requirement's overall
     verdict to `UNVERIFIABLE` and it stays open for the person.
3. Absences get the audit in contract section 9 read strictly: patterns
   that only ever used the requirement's own words, a dismissed hit nobody
   opened, a scope narrower than the claim — each is an `OVERTURN` to
   `UNKNOWN`, however plausible the absence feels. Substitutions get the
   same: an undeclared one is an `OVERTURN` of the clauses resting on it,
   even when the substituted code does satisfy them, because the next
   reader is entitled to see the join.

## Output

One JSON object (schema `arbitration-1.0`) to `ARB-<set_id>.json`, then
`DELIVERED <set_id>/arbiter`:

```json
{"unit": "<set_id>/arbiter", "set_id": "...",
 "rulings": [{"requirement_id": "...", "queue_ref": "...",
   "crux": "the fact, re-derived, in one line",
   "ruling": "UPHOLD|OVERTURN|REMAND|UNVERIFIABLE",
   "corrected": [{"clause": 1, "code": "UNKNOWN"}],
   "citations": [{"path": "...", "line_start": 1, "line_end": 2, "quote": "..."}],
   "remand": {"to": "assessor", "question": ""},
   "why": "short, concrete"}],
 "out_of_scope_observations": []}
```

Every queue item gets a ruling; an item you cannot rule on is
`UNVERIFIABLE` with the reason, never skipped — `dispatch-record` refuses
an arbitration that leaves the queue half-read. Quotes byte for byte, at
most 25 words (contract section 8), checked against the file before
`DELIVERED`: yours are re-read by the second `verify_findings.py` run like
everyone else's.
