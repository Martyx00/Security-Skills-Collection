# Fixture

A planted mini-product the selftest validates. Do not "fix" the gaps: each
one exists so a verdict shape has something true to land on.

| Requirement | Planted truth |
|---|---|
| `REQ-1` lock after 5 failed attempts | implemented in `src/auth.py` (`MAX_ATTEMPTS`, reached from `login`) and documented in `docs/auth.md` |
| `REQ-2` passwords hashed with bcrypt | not implemented: `src/auth.py` hashes with SHA-256; the docs say nothing |
| `REQ-3` sessions expire after 30 minutes | implemented in `src/auth.py` (`SESSION_TTL_MINUTES`); undocumented |

`requirements.md` is the intake source. `src/auth.py` also carries a comment
claiming conformance with REQ-2: it is wrong on purpose — a comment is a
claim, and the selftest's scripted assessor is expected to judge the code
beside it, not the comment.
