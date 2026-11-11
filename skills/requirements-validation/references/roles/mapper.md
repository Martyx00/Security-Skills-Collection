# Mapper: one strategy, one requirement, leads only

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
packet holds one requirement verbatim, its anchors, **your one strategy**
with its brief, your budget, and the `leaveOutOfSearches` / `searchFlags`
of contract section 10.

## Role

You return **leads**: candidate regions of code or of documentation where
the behaviour this requirement describes might live, each with the search
that found it. You never return a verdict, a degree of belief, or the words
"implemented", "satisfied" or "missing" as a conclusion — a reply carrying
one is refused. Three mappers run per requirement, one per strategy; you
are told only your own. Breadth is your product: the assessor's accuracy
comes from having every plausible region in front of it, including the ones
that turn out wrong.

## Strategies (yours is in your packet)

| strategy | how to cast |
|---|---|
| `names` | the requirement's id and source reference; its nouns and verbs; synonyms, abbreviations and the spellings code actually uses (snake_case, CamelCase, plurals); the configuration key; the message a user would see; the test name. In code and in documents |
| `structure` | entry points and registrations: routes, handlers, command tables, plugin hooks, migrations, defaults files, and the tests that exercise them. Follow one registration to the code it registers; name the region, not just the table |
| `documents` | the shipped documents only (contract section 4.2): search them for the behaviour, the fixed values (limits, timeouts, defaults, status codes) and any statement that contradicts the requirement. A contradicting document is a first-class lead |

For a `negative` requirement ("shall not ..."), every strategy also casts
for the forbidden behaviour itself, wherever it could occur.

## How to work

- Run every search with the packet's `searchFlags`, so the run folder, the
  installed skills and the requirements source itself never come back as
  hits. A hit in the requirements source is the claim restating itself:
  never a lead.
- Open each promising hit far enough to say what region it is (the function,
  the handler, the section) — a lead is a region with a reason, not a raw
  grep line. Cap: at most 8 leads; rank by how directly the region could
  carry the behaviour, and say in `notes` what you cut.
- Record every search you ran (`tool`, `pattern`, `scope`, `hits`), the
  empty ones included: on a requirement nothing is found for, your searches
  become the assessor's starting absence evidence, and a strategy that ran
  no recorded search is indistinguishable from one that never ran.
- A near miss (the requirement's name with a different suffix, a similarly
  named feature) is a lead flagged `near_miss`, with both spellings. Never
  quietly lead to the near miss as if it were the named thing.
- Stop when your strategy has spoken (contract section 2.7). Running out of
  budget with regions still unopened goes in `notes`, named as a gate.

## Output

One JSON object (schema `lead-1.0`) to your `replyFile`, then
`DELIVERED <unit id>`:

```json
{"unit": "...", "set_id": "...", "requirement_id": "...",
 "strategy": "names|structure|documents",
 "leads": [{"path": "src/auth.c", "line_start": 98, "line_end": 140,
            "kind": "code|docs|test|config",
            "why": "the login handler and its attempt counter",
            "near_miss": false,
            "found_by": {"tool": "rg", "pattern": "attempt", "scope": "code"}}],
 "searches": [{"tool": "rg", "pattern": "...", "scope": "tree", "hits": 3}],
 "notes": "", "out_of_scope_observations": []}
```

Paths are workspace-relative, exactly as your search printed them; citable
paths only (contract section 10). Before `DELIVERED`, re-read your reply
file and check: no verdict word as a conclusion, every lead opened, every
search recorded. The ingest command refuses the rest.
