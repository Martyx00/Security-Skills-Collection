#!/usr/bin/env python3
"""verify_findings.py - re-check what a requirements-validation run cites.

    python3 -I -B <skill folder>/scripts/verify_findings.py --root . --id <set_id>

Re-derives, from the files on disk, everything about a run that is arithmetic
or string matching, and queues the rest for the arbiter:

- every citation in every assessment and in the arbitration: the file exists,
  is citable (not the run folder, an installed skill, a sibling run folder or
  the requirements source), the line range is in the file, and the quote
  occurs byte for byte in those lines (at most 25 words);
- every clause_text is part of its requirement's verbatim text, and every
  requirement's code verdict recomputes from its clauses;
- every synthesis overall verdict recomputes from the contract table;
- absence claims whose search records are thin (fewer than two searches, or
  patterns that only ever used the requirement's own id), substitutions that
  look undeclared (an anchored near miss judged without a substitutions
  entry), and refutations the coordinator read and rejected at `panel` — the
  one judgement the coordinator makes, so the only reader left to audit it is
  the arbiter — are queued, not failed: judging them is the arbiter's work,
  and this tool never does a model's job.

Writes arbitration/queue.json (replacing the previous queue) and prints one
JSON object: counts, failures, queue. Reads the tree as it stands; if the
tree moved since the assessments were written, quotes fail against the new
lines, which is the intended signal.

Exit status: 0 the check ran (failures are reported in the JSON, like the
sibling skills' verifiers); 2 usage. Stdlib only, Python 3.9+.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reqval as rv  # noqa: E402


def check_citation(ws, st, cit):
    errs = []
    path = str(cit.get("path", ""))
    problem = rv.is_tooling_path(ws, path, st)
    if problem:
        return [problem]
    target = ws / path
    if not target.is_file():
        return [f"cited file does not exist: {path}"]
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return [f"cited file is not readable UTF-8 text: {path}"]
    try:
        start, end = int(cit["line_start"]), int(cit["line_end"])
    except (KeyError, TypeError, ValueError):
        return ["citation line range is not numeric"]
    if start < 1 or end < start or end > len(lines):
        errs.append(f"line range {start}-{end} outside {path} ({len(lines)} lines)")
    else:
        window = "\n".join(lines[start - 1:end])
        if str(cit.get("quote", "")) not in window:
            errs.append(f"quote not found byte for byte at {path}:{start}-{end}")
    if len(str(cit.get("quote", "")).split()) > 25:
        errs.append("quote over 25 words")
    head = "\n".join(lines[:3]).lower()
    if "generated" in head and "do not edit" in head:
        errs.append(f"citation into a generated file ({path}); cite its generator or input")
    return errs


def search_terms_beyond_id(req_id, searches):
    """Terms the searches used that are not the requirement's own id.

    An absence that was only ever searched for by the id it was written under
    is an absence of traceability comments, not of the behaviour. Counting
    whitespace would read `MAX_ATTEMPTS|max.?attempts` as one thin term, so
    the patterns are split on everything that is not part of an identifier.
    """
    base = str(req_id).split("@")[0]
    id_parts = {p.lower() for p in re.split(r"[^A-Za-z0-9]+", base) if p}
    terms = set()
    for s in searches:
        for part in re.split(r"[^A-Za-z0-9_]+", str(s.get("pattern", ""))):
            part = part.strip("_")
            if len(part) >= 3 and part.lower() not in id_parts and part.lower() != base.lower():
                terms.add(part.lower())
    return sorted(terms)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="verify_findings.py")
    ap.add_argument("--root", default=".")
    ap.add_argument("--id", dest="id", default=None)
    ap.add_argument("set_id", nargs="?", default=None)
    args = ap.parse_args(argv)
    set_id = args.set_id or args.id
    if not set_id:
        print("error: verify_findings.py needs --id <set_id>", file=sys.stderr)
        return 2
    ws = Path(args.root).resolve()
    os.chdir(ws)
    ws = rv.workspace()
    rv.load_manifest(ws)          # refuses a run directory that is not this skill's
    st = rv.load_set(ws, set_id)
    doc = rv.load_requirements(ws, set_id)
    reqs = {r["requirement_id"]: r for r in doc["requirements"]}
    anchors = {}
    ap_path = rv.set_dir(ws, set_id) / "anchors.json"
    if ap_path.is_file():
        anchors = rv.load_json(ap_path).get("anchors", {})
    arb_obj = rv.load_arbitration(ws, set_id)
    failures, queue, checked = [], [], 0

    def qref(rid, kind, detail):
        queue.append({"queue_ref": f"{rid}:{kind}:{len(queue) + 1}",
                      "requirement_id": rid, "kind": kind, "detail": detail})

    syn_rows = {}
    sp = rv.synthesis_path(ws, set_id)
    if sp.is_file():
        syn_rows = {x["requirement_id"]: x for x in rv.load_json(sp)["verdicts"]}
    for rid, req in reqs.items():
        a = rv.load_assessment(ws, set_id, rid)
        if a is None:
            continue
        for c in a.get("clauses") or []:
            checked += 1
            if str(c.get("clause_text", "")) not in req["text"]:
                failures.append(f"{rid} clause {c.get('n')}: clause_text not in the requirement text")
                qref(rid, "clause-coverage", f"clause {c.get('n')} text not found verbatim")
            for cit in c.get("citations") or []:
                for e in check_citation(ws, st, cit):
                    failures.append(f"{rid} clause {c.get('n')}: {e}")
                    qref(rid, "citation", e)
            if c.get("code") == "ABSENT":
                searches = c.get("searches") or []
                if len(searches) < 2:
                    qref(rid, "thin-absence", f"clause {c.get('n')} ABSENT on {len(searches)} search(es)")
                elif not search_terms_beyond_id(rid, searches):
                    qref(rid, "thin-absence", f"clause {c.get('n')} searches use nothing beyond the requirement's own id")
        for cit in a.get("doc_citations") or []:
            for e in check_citation(ws, st, cit):
                failures.append(f"{rid} doc: {e}")
                qref(rid, "citation", e)
        want = rv.recompute_code_verdict(a.get("clauses") or [])
        if want != a.get("code_verdict"):
            failures.append(f"{rid}: code_verdict {a.get('code_verdict')} != recomputed {want}")
            qref(rid, "arithmetic", f"code verdict does not recompute ({want})")
        # The synthesis row carries the arbiter's corrections as an overlay, so
        # the derivation is re-checked against the same overlay, not the raw reply.
        rulings = rv.rulings_for(arb_obj, rid)
        after_arb, _ = rv.effective_clauses(a, rulings)
        want_arb = rv.recompute_code_verdict(after_arb)
        near = [e for e in anchors.get(rid, []) if e.get("status") == "near_miss"]
        if near and not a.get("substitutions"):
            cited_paths = json.dumps(a.get("clauses") or [])
            for e in near:
                if e.get("near") and str(e["near"]) in cited_paths:
                    qref(rid, "substitution", f"near miss {e['name']} -> {e['near']} judged with no substitutions entry")
        row = syn_rows.get(rid)
        if row and row.get("panelled") == "refuted-rejected":
            qref(rid, "panel-rejection",
                 "a refuter's REFUTED was rejected by the coordinator; the verdict rests "
                 "on that reading")
        if row:
            want_overall = rv.derive_overall(want_arb, a.get("doc_verdict"), stood=bool(row.get("stood")))
            if row.get("panelled") in ("doubt", "refuted") and want_overall == "SATISFIED":
                want_overall = "PARTIAL"
            if any(r.get("ruling") == "UNVERIFIABLE" for r in rulings):
                want_overall = "UNVERIFIABLE"
            if row.get("code_verdict") is not None and row["code_verdict"] != want_arb:
                failures.append(f"{rid}: synthesis code verdict {row['code_verdict']} != derived {want_arb}")
                qref(rid, "arithmetic", f"synthesis code verdict does not recompute ({want_arb})")
            if row.get("overall") not in ("REOPENED",) and row["overall"] != want_overall:
                failures.append(f"{rid}: overall {row['overall']} != derived {want_overall}")
                qref(rid, "arithmetic", f"overall verdict does not derive ({want_overall})")
    arb_file = rv.run_root(ws) / "arbitration" / f"ARB-{set_id}.json"
    if arb_file.is_file() and arb_obj is None:
        failures.append("arbitration file is on disk but is not one readable JSON object with rulings")
    for ruling in (arb_obj or {}).get("rulings") or []:
        for cit in ruling.get("citations") or []:
            for e in check_citation(ws, st, cit):
                failures.append(f"arbiter {ruling.get('requirement_id')}: {e}")
        if ruling.get("ruling") == "OVERTURN" and not (ruling.get("corrected") or ruling.get("citations")):
            failures.append(f"arbiter {ruling.get('queue_ref')}: OVERTURN with no correction and no citation")
    queue_path = rv.run_root(ws) / "arbitration" / "queue.json"
    rv.save_json(queue_path, {"set_id": set_id, "checkedClauses": checked, "queue": queue})
    print(json.dumps({"set_id": set_id, "checkedClauses": checked,
                      "failures": failures, "queued": len(queue),
                      "queueFile": rv.relpath(ws, queue_path),
                      "next": "dispatch the arbiter" if queue else "report"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
