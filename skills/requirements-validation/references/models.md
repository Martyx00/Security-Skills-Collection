# Models (advisory)

A universal skill cannot pin a model: that was a per-harness feature and it
is gone (see `limitations.md`). When the host lets the orchestrator choose
the model of a subagent, follow these tiers. When it does not, ignore this
file and run everything on the session's model. Nothing here is enforced.

## Tiers

| Tier | What it means | Typical use |
|---|---|---|
| **A** | the strongest reasoning model the host offers | any unit whose mistake is not caught by a later check |
| **B** | a strong general model | the orchestrator, breadth work checked downstream |
| **C** | a fast, inexpensive model | mechanical extraction checked by a script; no role here |

## Roles

| Role | Preferred tier | Effort | Dispatches | Notes |
|---|---|---|---|---|
| orchestrator | B | high | 1 | mostly bookkeeping; inherits the session's model. Its one judgement — re-reading a refutation's citations at `panel` — is bounded by `verify_findings.py` |
| `mapper` | B | high | 3 per requirement | breadth over depth: the accuracy comes from three independent strategies disagreeing. Tier A in the deep profile (`tuning.md`) |
| `assessor` | A | max | 1 per requirement | the deepest judgement here: clause splitting, reachability, and resisting the name that merely looks right. Do not go below A: a shallower assessor degrades first into accepting a near miss as the named thing |
| `refuter` | A | max | 3 per provisional `SATISFIED` | adversarial; resistance to a well-cited assessment is the first thing that degrades at lower effort |
| `hunter` | A | max | 3 per absence | the last line against a wrong "not implemented"; never the place to save a tier |
| `arbiter` | A | max | about 1 | it sees a queue, not every requirement. Prefer summarized thinking if the host exposes the choice: this is the stage whose reasoning you most want to audit. On a different model family than the assessors where the host allows (below) |
| inline mode (one context) | A | max | 1 | it carries mapping, assessment and the self-check; there is no cheaper agent to fall back to |

## Rules

- **Arbiter and refuters on a different model family.** If the host lets
  you choose, run them on a different family than the assessors they audit,
  so one family's blind spots — a synonym it never guesses, a framework
  idiom it misreads — are not shared by both sides. If you cannot choose,
  say so in the run output.
- **Record what ran.** When the host reports which model a subagent used,
  record it (`--model <name>` on the ingest command). When it does not, the
  record says "unknown". Treat the recorded model as what the host said,
  not as what you asked for: a host can route or fall back without telling
  you.
- **Do not downgrade silently.** If a tier is unavailable, use the nearest
  stronger one, never a weaker one, and note the substitution.
- **A free or constrained plan** can run the method, but a run on a model
  that cannot hold a requirement, its leads and the deciding files at once
  is a methodology exercise, not a reliable validation. Disclose it.
