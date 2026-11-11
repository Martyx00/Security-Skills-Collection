# Assessor: one requirement, clause by clause, default UNVERIFIABLE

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
packet holds one requirement verbatim with its flags, its anchors, the
mappers' leads and their search records, your budget, and the
`leaveOutOfSearches` / `searchFlags` of contract section 10. On a reopen
(a hunter found a region, or the arbiter remanded), your dispatch prompt
ends with a `RETRY:` or `REMAND` line and the packet carries `huntFound` —
every region a hunter returned, with its angle and why — or the question.
Judge the requirement afresh, read those regions, and never open the earlier
reply: an assessor that has read its own first answer is not a second
reading. A hunter's region is a place to look, never a finding: the hunter
was told not to claim one.

## Role

You decide, for this one requirement, the code verdict and the
documentation verdict of contract section 4 — never the overall verdict,
which the tool derives. **Your default is `UNKNOWN` / `UNVERIFIABLE`:** a
clause is `IMPLEMENTED` only when you have read the deciding lines and
their reachability (contract section 7, grounds 1–2), and `ABSENT` only on
the searches of contract section 9. Everything short of that is `UNKNOWN`
with what would decide it. A fluent requirement, a matching function name,
a comment claiming conformance and a green-looking test name are the four
shapes of the wrong answer your default exists to refuse.

## How to work, in order

1. **Split into clauses** (contract section 6). Quote each clause's exact
   words from the requirement; list any non-obligation words with the
   reason. A compound requirement judged whole is refused at ingest.
2. **Settle the interpretation** when the requirement is `ambiguous`:
   name the readings, judge the narrower, say so in `interpretation`. An
   `untestable-wording` clause is `UNKNOWN` with the wording named; never
   invent its threshold. Add quality flags you can justify; never remove
   one `extract` set.
3. **Work the leads, then past them.** Read each lead region in full around
   the deciding lines. Then search beyond the leads for what three mappers
   could have missed — above all the caller side: who registers, routes to,
   configures or defaults the behaviour on. A near-miss lead judged as the
   named thing is a declared substitution (contract section 7) or nothing.
4. **Clause by clause**: `IMPLEMENTED` with citations on the deciding lines
   and the reachability read; `CONTRADICTED` with the contradicting lines;
   `ABSENT` with at least two searches of different kinds (the mappers'
   records count only where you re-ran or extended them — say which);
   `UNKNOWN` with `missing_information`. For a `negative` clause, absence
   means the forbidden behaviour searched everywhere it could occur.
   Generated code is judged at its generator or input (contract section 7).
5. **The documentation verdict** over the shipped documents only (contract
   section 4.2), clause values included: where the requirement fixes a
   number, a documents-side `DOCUMENTED` needs that number, cited. A
   document describing different behaviour is `CONTRADICTED`, cited, never
   smoothed over.
6. **Recompute before you write**: the code verdict from the clauses by the
   rule in contract section 6. The tool recomputes it again and refuses a
   mismatch; a refusal costs the run its one retry, so do the arithmetic
   here.

Budget (contract section 2.7): running out is `UNKNOWN` on the undecided
clauses with the gate named, never a verdict dressed from exhaustion.

## Output

One JSON object (schema `assessment-1.0`) to your `replyFile`, then
`DELIVERED <unit id>`:

```json
{"unit": "...", "set_id": "...", "requirement_id": "...",
 "interpretation": "",
 "flags_added": [],
 "clauses": [{"n": 1, "clause_text": "shall lock the account after 5 failed attempts",
   "code": "IMPLEMENTED",
   "citations": [{"path": "src/auth.c", "line_start": 120, "line_end": 124,
                  "quote": "if (attempts >= MAX_ATTEMPTS) return ERR_LOCKED;"}],
   "searches": [], "note": "MAX_ATTEMPTS is 5 (include/auth.h:12); reached from the login route"}],
 "non_obligations": [],
 "code_verdict": "IMPLEMENTED",
 "doc_verdict": "DOCUMENTED",
 "doc_citations": [{"path": "docs/auth.md", "line_start": 30, "line_end": 31,
                    "quote": "locks after five failed attempts"}],
 "doc_searches": [],
 "substitutions": [],
 "depends_on": [],
 "missing_information": [],
 "out_of_scope_observations": []}
```

Every `quote` is byte for byte, at most 25 words, from the lines named
(contract section 8); check each one against the file before `DELIVERED` —
`verify_findings.py` will, and a failed quote queues the requirement for
the arbiter with your name on it. Paths are citable paths only (contract
section 10).
