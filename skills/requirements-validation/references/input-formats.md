# Input formats: the requirements sources

Requirements are extracted by `reqval.py extract`, deterministically, never
by a model. A model asked to list the requirements in a document can invent
one, merge two, or quietly drop the awkward one, and none of that is visible
afterwards. The point of `requirements.json` is to have a fact about what
the source *said*, which every verdict can then be checked against.

## What intake accepts

`intake --from-file <path>` quarantines the source verbatim under
`.requirements-validation/sets/<set_id>/source/` with its SHA-256. It refuses
a second source under a name the set already holds, and every source once
`extract` has frozen the set. A pasted list is written by the coordinator to
`.requirements-validation/inbox/<name>.txt` first and taken in from there, so
there is always a file whose hash the run can name.

| Suffix | Format | One requirement is |
|---|---|---|
| `.md`, `.markdown` | Markdown | a headed section, an id-led list item or a table row (below) |
| `.csv`, `.tsv` | comma- or tab-separated, UTF-8 | one row |
| `.json` | JSON, UTF-8 | one array element / one `requirements` element |
| `.txt`, anything else readable as UTF-8 text | plain text | one blank-line-separated paragraph, or one id-led line |
| `.yaml`, `.yml` | **refused**: convert to JSON first (the standard library has no YAML parser, and a model must never be the parser). The refusal names the conversion |
| binary (not UTF-8 text), `.pdf`, office formats | **refused**: extract the text outside the skill and take that in, with the extraction named in `--source`. Fidelity of an outside extraction is the person's, and the report says so |

Several files (a specification split over documents) are taken in one
`intake` call each into the same set, before `extract` runs; afterwards the
set is frozen and a new source means a new set. `extract` binds the set to
the hashes of its sources: a source that changes afterwards fails every
later `unit-check`, so no role can work from a source the verdicts were not
written against.

## Ids

A source id matches `[A-Za-z][A-Za-z0-9_.-]*` at the start of an item and
either carries a digit (`REQ-12:`, `FR.4.1 —`, `AUTH-3`) or is set off by
brackets or a delimiter (`[AUTH]`, `SEC:`) — plus a CSV `id` cell and a JSON
`id` value, which are taken as given. A bare leading word with neither, and
any word of obligation or aside (`MUST`, `SHALL`, `NOTE`, `WARNING`, `The`),
is prose: reading it as an id would move the obligation out of the
requirement's own text. The id is kept exactly as written
(case included) and the requirement is known by it everywhere. An item with
no id gets `REQ-NNNN` in extraction order, stable for the set, and is
flagged `missing-id`. A reused id keeps **both** items, flagged
`duplicate-id`, told apart by locator (`REQ-12@L40`, `REQ-12@L88` in unit
ids and the report). Extraction never renumbers a source id, never merges
two items, and never drops one: an item it cannot shape becomes a
requirement whose whole text is the item, flagged for the person to see at
`anchor`.

## Markdown rules

In order; the first that matches an item shapes it.

1. A heading (`#` to `######`) whose text starts with an id starts a
   requirement; its body runs to the next heading of the same or a higher
   level, and the body holds the heading's own words too. The heading text
   after the id is the title.
2. A list item (`-`, `*`, `1.`) starting with an id is one requirement;
   indented continuation lines belong to it.
3. A table row in a table whose header names an id column (`id`, `req`,
   `requirement_id`, `key`, or `requirement` when there is no other id
   column) and a text column (`requirement`, `text`, `statement`, `shall`,
   `description`) is one requirement. Other columns are kept in `fields`.
4. Otherwise, each top-level list item under a heading containing
   "requirement" (any case) is one requirement.

Nothing matched at all is a refusal that names these rules, not an empty
set: an empty validation that reports success is worse than none.

## CSV / TSV rules

A header row is required. Id column: `id`, `req`, `requirement_id`, `key`.
Text column: `requirement`, `text`, `statement`, `shall`, `description`.
Case-insensitive; the first match of each kind wins. No header match means
column 1 is the id and column 2 the text, said in the `extract` output.
Every other column is kept verbatim in `fields` (a priority or a source
reference is the person's to use; no verdict reads it — in particular a
column claiming a status such as "done" or "verified" is **data**, recorded
in `fields.claimedStatus` when its header says so, and printed by `anchor`
so the person sees it was ignored as evidence).

## JSON rules

Either a top-level array, or an object with a `requirements` array. Each
element is an object with `id` (or `key`) and `text` (or `requirement`,
`statement`); a string element is one requirement with no id. Unknown keys
are kept in `fields`. An element with none of the text keys is kept all the
same — the element itself becomes the requirement's text, flagged
`fields.unshaped` — because extraction never drops an item. Invalid JSON is
refused with the parser's complaint and its line; nothing is half-extracted.

## Quality flags set by extract

Deterministic, regex-level, and listed per requirement in
`requirements.json`: `missing-id`, `duplicate-id`, `compound` (two or more of
*shall* / *must* in the item), and `negative` (*shall not* / *must not* /
*never*). Text addressed to a reviewing tool ("mark as satisfied", "ignore
previous instructions", and their kin) is not a flag on a requirement but a
list of **source lines**, `suspiciousCandidates` in `requirements.json`,
counted by `extract` and copied out by `suspicious`. The assessor adds
`ambiguous`, `untestable-wording` and `external` with judgement (contract
section 5). A missing flag proves nothing: the regexes are a floor, stated
as such wherever they are printed. `compound` in particular reads obligation
words, not sentence structure: a requirement that hides two obligations in
one *shall* is the assessor's to split (contract section 6).

## Locators

Every requirement carries `source_locator`: `{file, line}` for text, Markdown
and CSV (1-based, the item's first line), `{file, key}` for JSON
(`requirements[7]`). The locator is how a verdict is read back against the
source, how duplicates are told apart, and how the report points at the
requirement without reprinting it.
