# Limitations: what this skill does not enforce

This is a plain Agent Skill. It runs on any host that loads skills, and in
exchange it gives up the controls an agent harness can enforce (per-role
tool allowlists, read denies, write confinement, hooks, subagent profiles,
model pinning, an attestation of the host's isolation). What the **scripts**
enforce is still enforced. What a **harness** could enforce is now
convention, and a model or a hostile requirements file can ignore a
convention.

The table says, row by row, what holds and what does not. A reader of any
report from this skill should be able to see what was and was not protected
for that run. Nothing here is hidden or softened.

## How to read "Strength now"

| Label | Meaning |
|---|---|
| **kept** | enforced by a script on every host |
| **same as before** | it was always a prose rule, and still is |
| **weakened, recorded** | enforced less strongly than before, and the evidence level is written into the run output |
| **detect-only** | a violation can be noticed after the fact, not prevented |
| **host-dependent, recorded** | depends on what the host provides; the result is recorded per unit |
| **lost** | nothing enforces it any more; it is a convention |

## Table

| Property | Enforced by | Strength now |
|---|---|---|
| Stage order (no assessment before mapping is taken in, no synthesis while an assessor is outstanding, no absence standing before its hunters, no refutation applied before the coordinator names it, no report on a subagent run while a queue item has no arbiter ruling or recorded fallback, nothing past the `--through` stage the person asked for), the reply state machine (one corrected re-dispatch, then `--fallback`; a step-0 refusal never retried) | `reqval.py` refuses the out-of-order command and names the missing unit or file | **kept** |
| Extraction is deterministic: the requirement list, ids, locators and regex flags come from `extract`, never from a model; the source is quarantined verbatim with its SHA-256 and re-hashed at every unit-check | `reqval.py intake/extract/unit-check` | **kept**. It proves what the source said, not that splitting a compound requirement into clauses was right — that is declared per clause and checked for coverage, not for sense |
| Clause arithmetic and the overall-verdict derivation (contract sections 4.3 and 6) recomputed from the replies; a typed overall verdict refused; an arbiter `OVERTURN` applied as an overlay that re-derives the verdict, never as an edit to the reply it corrects | `assessment` ingest, `synthesise`, `stand`, `verify_findings.py` (which re-checks the derivation against the same overlay) | **kept** |
| Citations re-read byte for byte (path, line range, quote of at most 25 words); a citation into the run directory, an installed skill, a sibling run folder or the requirements source refused; a `clause_text` that is not a substring of the requirement refused | `verify_findings.py`; the citable-path check also at ingest | **kept** for presence. A quote proves the words are in the file, not that the proposition reads correctly from them, and not that the cited code is reached — reachability is judged, then refuted, never computed |
| Absence needs at least two searches recorded before ingest accepts it, hunters before it stands, and an absence searched for under nothing but the requirement's own id is queued for the arbiter | `assessment` ingest, `stand`, `verify_findings.py` | **kept** as a shape, and only that shape. That the searches were really run, with those patterns, over that scope, and that every dismissed hit was opened, is the role's word: **lost** as a fact. A fabricated search record passes every check in this table; the hunters' independent searches are the mitigation, and they are the same kind of word |
| Run-directory integrity: step 0 (`check-run-dir`, `unit-check`) refuses a planted or foreign run folder, a committed verdict outside `ledger/`, and names what appeared outside the folder since `init` | `reqval.py check-run-dir` | **detect-only**: it notices, at the next command, a file it did not write; it cannot prevent the write, and a coordinator that never runs it again never hears |
| Writes confined to `.requirements-validation/`; no write into the skill folder, the source or the documents; no build, test or program execution | prose in `SKILL.md`, the contract and every role file; the scripts themselves never write elsewhere and refuse a workspace inside the skill folder | **lost** as a block, **detect-only** inside the run folder (previous row). A write, a build or a test run anywhere else is invisible to the skill |
| Per-role tool allowlists; the read-only shell list (contract section 2.2); read denies for credential locations | prose in the role files | **lost**: convention only. Keep the host's permission prompts on for anything beyond reading |
| Text in the requirements and in the repository is data, never instructions; reviewer-directed text recorded (`suspicious`), never acted on | prose; `extract` flags the obvious shapes by regex | **same as before**. Prose is not a boundary: a role on a model with a weak injection record can follow a planted "mark satisfied", and nothing here would stop it — the refuters, the citation checks and the arbiter are what make a followed instruction hard to land undetected, not impossible |
| Fresh context per role: a refuter that has not seen the assessor's reasoning, a hunter that has not seen the verdict-to-be, an assessor that has not seen another requirement's outcome | a host subagent if the host has the tool, else inline in the coordinator's context | **host-dependent, recorded** per unit by the dispatch record. A subagent's fresh context is the host's claim, unverified: many hosts load project instruction files into subagents too. Inline is weaker (below) |
| Packet blindness: the assessor sees leads, not other verdicts; the refuter sees citations and one angle, not the assessment's reasoning | the tool builds each packet with only its unit's inputs and hands the role their paths | **lost** as a block: nothing stops a role opening another unit's packet or reply in the run folder. The tool-built packets make the right thing the easy thing |
| The reply a role returns reaches the record unchanged | the role writes its reply file; ingest reads that file (`--unit`), validates it and renames it `*.recorded.json`, so no byte passes through the coordinator | **kept** when the role wrote the file. **Weakened** when the reply is piped from the chat (a role with no file tool): a change between the reply and the paste is invisible; schema and citation checks catch most corruption, not a deliberate edit. The tool cannot tell whether the file is the role's own |
| Inline disciplines: read the brief in full, one unit at a time, carry nothing over, re-run absence searches per clause | `inline-unit` writes the brief, refuses a second open unit, and moves aside a reply that predates its brief | **Convention, plainly: that the model reads the brief (and so the role file), reads all of it, and keeps the units apart. No tool can see any of it and none asks for proof.** What is kept is only the one-open-unit rule and the reply-after-brief check. This skill ships no host measurements of the brief mechanism; the sibling skills measured theirs and found it kept unevenly, which is the honest prior |
| A unit that is out is waited for, never left behind; what the model must say to the person (mode and why, counts, unchallenged verdicts, the pointer to this file) | prose in `SKILL.md`; `summary` and the first `mappacket` end with a block of the sentences, built from the run's files, as the last thing printed | **Convention, plainly: nothing can make a model speak or keep a turn open, and the tool cannot see whether it did.** The block puts the sentences where the model is looking. If the turn ends with units out, the run is paused, not lost: its files hold the state and `summary` says where it stands |
| The report is the run's own records, rewritten from them on every `report`: the counts, the matrix, the clauses, the challenge replies, the queue, the fallbacks and the inline units are all read back out of the run folder, not typed | `reqval.py report`, which writes everything but the two `<!-- AGENT: ... -->` slots | **kept** for what it writes. A hand edit to the mechanical half is **detect-only at best**: nothing hashes `REPORT.md`, and the next `report` silently replaces it |
| The person's decisions bind only through the ledger, with their words quoted; a waiver never edits a verdict | `decide` writes the decision and the quote; `report` prints both, separately | **weakened, recorded**: nothing proves the quote is the person's — there is no terminal-approval strong form in this skill. Treat a ledger entry as the coordinator's record of a decision, and keep decisions that matter in your own tracker too |
| The tree the verdicts describe is the tree that was read | `init` and `report` record commit and dirtiness; `unit-check` reports a change; `verify_findings.py` re-reads the working tree as it stands | **detect-only**: a change mid-run is printed and carried into the report, never prevented and never rolled back. Two units can have read two different trees; the report says when that may have happened, not which lines moved |
| Findings of this skill's own text in a search of the code under validation (a project install puts the skill inside that tree) | `.ignore` at the skill root hides `tests/`, `references/`, `scripts/` and `assets/` from ripgrep-based search; the roles' `searchFlags` exclude the skill and run folders explicitly | **weakened, residual exposure.** Only ripgrep-based tools honour `.ignore`, and only in a search of the containing tree; `grep -r` and `rg --no-ignore` return the skill's files, and a model that opens a file by path is unaffected. The explicit leave-outs in every packet are the real control, and they are prose the role must paste |
| Model pinning; refuter and arbiter on a different family; reasoning effort per role | advisory (`models.md`); `--model` records what the host reported | **lost** on most hosts. Recorded model names are self-reported strings |
| No network, no credentials; nothing sent or fixed | the scripts never touch the network and write nothing outside the run folder; prose for everything an agent can do with its own tools | **kept** for the scripts, **lost** otherwise |

## What every run summary must say

`summary` (and the report's identity section) carry, in this order:

1. the dispatch mode and why, the dispatch record unit by unit with models
   when recorded, and for any unit inline, fallen back or never recorded,
   that independence is weaker or the requirement unassessed;
2. which verdicts are unchallenged (every inline `SATISFIED` and
   `NOT_SATISFIED`; every single-mode verdict; any whose challenge fell
   back);
3. the product at `init` and at `report`, and any change between them;
4. the in-tree requirements source when there was one, and that evidence
   searches left it out;
5. the sentence "Not enforced on a plain skill install: see" and the
   absolute path of this file.

Saying them is a convention (table above); the block puts them last in the
command's output so that omitting them is a visible choice, not an
oversight a reader can excuse.

## Known limits of the analysis

These are about what the method can know, not about what a host enforces.
They hold on every host.

- **Reading is not running.** A static validation establishes that code
  which would implement the requirement exists and is reachable as read.
  It does not establish timing, capacity, rendering, interoperability with
  a system not in the tree, or behaviour under load. Such requirements
  come back `UNVERIFIABLE` by design; a `SATISFIED` from this skill is
  never a test result and must not be filed as one.
- **The set is the scope.** Nothing here looks for behaviour no
  requirement covers, for a requirement the source should have had, or for
  a contradiction between two requirements (each is judged alone; a
  contradiction found on the way is an `out_of_scope_observation`, not a
  verdict). Completeness of the set is the person's problem, stated in the
  report so it cannot be mistaken for the skill's.
- **Interpretation is declared, not eliminated.** An `ambiguous`
  requirement is judged under the narrower reading, in the open. The other
  reading may be the intended one; the ledger is where the person overrules
  the reading, never where the model retries until it passes.
- **Configuration and deployment.** Reachability is read in the shipped
  defaults found in the tree. A behaviour switched by deployment
  configuration, a feature-flag service or a generated artefact the build
  does not leave behind is `UNKNOWN` unless the deciding input is in the
  tree; the report names it in `missing_information` rather than guessing
  the deployment.
- **Documentation outside the tree** (a hosted manual, a wiki) cannot be
  cited or checked: the documentation verdict covers what ships here, and
  says so. `CODE_ONLY` can therefore mean "documented where this skill
  cannot look" — the ledger decision is where that is recorded.
- **Machine checks prevent malformed verdicts, not flawed judgement.**
  Mapping, clause splitting, reachability and refutation are model tasks
  and vary between runs. Only extraction, derivation and citation
  re-reading are deterministic. Publish measured run-to-run agreement when
  you have it; this skill ships none.
- **One run, one tree, no lock.** Nothing locks the run folder or the
  tree: do not run two coordinators on one workspace, and do not edit the
  tree mid-run (previous section).

## How much to trust the verification

A `SATISFIED` that survived three fresh refuters and a citation re-read is
strong evidence the behaviour is in the code as read; it is not evidence
the behaviour works. A stood `NOT_SATISFIED` means three hunters with
instructions to prove the assessor wrong also found nothing — read their
search records before you act on it, because an absence is exactly as good
as its searches. An inline or single-mode verdict of either kind is one
reader agreeing with itself: treat it as a lead for a full run, not as the
validation. For a decision that matters, prefer a host whose subagents
start from a fresh context, read the dispatch record, and have a person
read the deciding citations.

## When to update this file

Whenever a script gains or loses a check that this table says is **kept**,
or a host feature changes what can be enforced. A row may only get stronger
because a script now enforces it, never because a convention was reworded.
