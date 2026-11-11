# Tuning: the dials

Every dial is a fact printed by the tool, not a knob the coordinator turns
quietly. Where a dial has a flag it is the person's to set, in their words;
the run records it and the report repeats it.

## Cost shape

Units ≈ 4 per requirement (3 mappers + 1 assessor), plus 3 per provisional
`SATISFIED` (refuters) and 3 per absence (hunters), plus at most one
arbiter. A 50-requirement set is therefore 200 units before challenge —
publish that number before phase 2 (the first `mappacket` prints it) and
let the person narrow, in this order of honesty:

1. **Narrow the set**: `--only <ids>` on the packet commands, or a smaller
   source. Unassessed requirements are named in the report as not assessed,
   never omitted and never counted as met.
2. **Single mode** for the few requirements that decide the question at
   hand; unchallenged, and said so.
3. **Inventory mode** (`init --through anchor`) when the question is really
   "what did we promise", not "did we keep it". Any `--through <stage>` works
   the same way: the stages after it refuse, and the report and the summary
   say the run was bounded.

What is never a dial: skipping the challenge because the assessors agreed,
shrinking the absence searches, or running inline to save calls. Each
removes exactly the check that catches the expensive error.

## Batches and parallelism

- Dispatch a stage as one batch, at most **8 units out at once**: more
  concurrent readers of one tree gain nothing but collisions in the
  coordinator's context when the replies land.
- Mapper strategies are independent by construction; assessors are
  independent per requirement. Nothing is gained by ordering them, and an
  order you impose from earlier verdicts leaks exactly what the packets
  withhold.

## Budgets (per unit, in the packet)

| Role | reads | searches | notes |
|---|---|---|---|
| `mapper` | 40 | 25 | breadth: stop when the strategy has spoken |
| `assessor` | 60 | 25 | depth on the deciding paths; a budget exit is `UNVERIFIABLE` |
| `refuter` | 30 | 15 | one angle; a budget exit is `NONE_FOUND` never issued — record the gate and the unit falls back |
| `hunter` | 40 | 25 | must out-search the assessor it challenges |
| `arbiter` | 80 | 20 | per queue, not per item |

The deep profile (the person asks for "deep" or "thorough"): mappers at
tier A and double reads. There is no shallow profile: the floor above is
already the minimum an absence or a `SATISFIED` can stand on.

## Rounds and caps

- One mapper round. A requirement with no leads is assessed on the search
  records; more mapping of the same strategies finds the same nothing.
- One reopen per requirement (a hunter's `FOUND`, an arbiter's remand).
  After that the requirement is `UNVERIFIABLE` with the history named —
  open, never forced.
- One corrected re-dispatch per rejected reply; one re-dispatch per
  `NOT WRITTEN`. Then `--fallback`. The caps are the tool's, not advice.

## Scope of the tree

Validation is against the whole workspace tree with the contract's
leave-outs. Scoping to a subtree ("only `src/`") is the person's decision,
recorded at `init` (`--scope <path>`), printed in every packet, and
repeated in the report's scope note: an implementation outside the scope
then correctly reads as absent **in scope**, and the report says which. A
scope nobody chose narrows nothing.
