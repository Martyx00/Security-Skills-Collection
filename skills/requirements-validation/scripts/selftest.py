#!/usr/bin/env python3
"""selftest.py - offline exercise of the requirements-validation tools.

    python3 -I -B <skill folder>/scripts/selftest.py [--verbose] [--keep]

Builds the planted fixture (tests/fixture/) in temporary directories and runs
the deterministic half of the pipeline with scripted role replies:

- a full run over all three requirements: mappers, assessors, synthesis, a
  refutation panel that needs a confirmation, a hunted absence, the
  mechanical check, an arbiter that overturns a thin absence, the report and
  the traceability matrix;
- single mode, and the report's honesty about what single mode left alone;
- inline mode, its one-open-unit rule and its refusal to run a refuter;
- the refusals that carry the method: a YAML source, an assessor reply that
  types its own overall verdict, a quote that must re-read byte for byte, a
  mixed dispatch mode, a stage bound, and an arbitration that leaves a queue
  item unruled;
- the extraction rules a verdict is read back against: ids, duplicates,
  titles, and the obligation words that are not ids.

No network, no writes outside the temporary directories.
Exit 0: every check passed. Exit 1: a check failed (named on stderr).
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parents[1]
REQVAL = SKILL_ROOT / "scripts" / "reqval.py"
VERIFY = SKILL_ROOT / "scripts" / "verify_findings.py"
FIXTURE = SKILL_ROOT / "tests" / "fixture"

FAILS = []
VERBOSE = False


def check(name, cond, detail=""):
    if cond:
        if VERBOSE:
            print(f"ok: {name}")
    else:
        FAILS.append(name)
        print(f"FAIL: {name} {detail}", file=sys.stderr)


def run(ws, *args, expect=0, script=REQVAL):
    r = subprocess.run([sys.executable, "-I", "-B", str(script), *args],
                       cwd=str(ws), capture_output=True, text=True)
    if VERBOSE:
        print(f"$ {' '.join(args)}\n{r.stdout[:1200]}{r.stderr[:400]}")
    check(f"{' '.join(args[:2])} exits {expect}", r.returncode == expect,
          f"(got {r.returncode}: {r.stderr.strip()[:200]})")
    return r


def first_json(text):
    start = text.find("{")
    obj, _ = json.JSONDecoder().raw_decode(text[start:])
    return obj


def find_line(path, needle):
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if needle in line:
            return n, line.strip()
    raise AssertionError(f"{needle!r} not in {path}")


def write_reply(ws, unit, obj):
    r = run(ws, "unit-check", unit)
    info = first_json(r.stdout)
    target = ws / info["replyFile"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(obj), encoding="utf-8")
    return info


def fixture_workspace(tmp, name):
    ws = tmp / name
    shutil.copytree(FIXTURE, ws, ignore=shutil.ignore_patterns("README.md"))
    subprocess.run(["git", "init", "-q"], cwd=str(ws), capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=str(ws), capture_output=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "fixture"],
                   cwd=str(ws), capture_output=True)
    return ws


def requirements(ws, set_id):
    doc = json.loads((ws / ".requirements-validation" / "sets" / set_id / "requirements.json")
                     .read_text(encoding="utf-8"))
    return {r["requirement_id"]: r for r in doc["requirements"]}


def synthesis(ws, set_id):
    p = ws / ".requirements-validation" / "sets" / set_id / "synthesis.json"
    return {x["requirement_id"]: x for x in json.loads(p.read_text(encoding="utf-8"))["verdicts"]}


def mapper_reply(set_id, rid, strategy):
    code = strategy != "documents"
    return {"unit": f"{set_id}/mapper/{rid}/{strategy}", "set_id": set_id, "requirement_id": rid,
            "strategy": strategy,
            "leads": [{"path": "src/auth.py" if code else "docs/auth.md", "line_start": 1,
                       "line_end": 4, "kind": "code" if code else "docs",
                       "why": "selftest lead", "near_miss": False}],
            "searches": [{"tool": "rg", "pattern": "MAX_ATTEMPTS", "scope": "tree", "hits": 2}],
            "notes": "", "out_of_scope_observations": []}


def assessment_reply(ws, set_id, rid, req, shape):
    """shape: implemented+documented, absent, or implemented+undocumented."""
    code_line, code_quote = find_line(ws / "src" / "auth.py", 'attempts"] >= MAX_ATTEMPTS')
    ttl_line, ttl_quote = find_line(ws / "src" / "auth.py", "SESSION_TTL_MINUTES = 30")
    doc_line, doc_quote = find_line(ws / "docs" / "auth.md", "locks after five")
    clause = {"n": 1, "clause_text": req["text"], "searches": [], "citations": [], "note": "selftest"}
    body = {"doc_citations": [], "doc_searches": []}
    if shape == "satisfied":
        clause.update(code="IMPLEMENTED", citations=[
            {"path": "src/auth.py", "line_start": code_line, "line_end": code_line, "quote": code_quote}])
        body.update(code_verdict="IMPLEMENTED", doc_verdict="DOCUMENTED", doc_citations=[
            {"path": "docs/auth.md", "line_start": doc_line, "line_end": doc_line, "quote": doc_quote}])
    elif shape == "absent":
        # searched only under the requirement's own id: thin on purpose, so the
        # mechanical check queues it and the arbiter has something to rule on.
        clause.update(code="ABSENT", searches=[
            {"tool": "rg", "pattern": "REQ-2", "scope": "tree", "hits": 1},
            {"tool": "rg", "pattern": "REQ.2", "scope": "docs", "hits": 0}])
        body.update(code_verdict="ABSENT", doc_verdict="ABSENT", doc_searches=[
            {"tool": "rg", "pattern": "REQ-2", "scope": "docs", "hits": 0},
            {"tool": "rg", "pattern": "REQ.2", "scope": "docs", "hits": 0}])
    else:
        clause.update(code="IMPLEMENTED", citations=[
            {"path": "src/auth.py", "line_start": ttl_line, "line_end": ttl_line, "quote": ttl_quote}])
        body.update(code_verdict="IMPLEMENTED", doc_verdict="ABSENT", doc_searches=[
            {"tool": "rg", "pattern": "session", "scope": "docs", "hits": 0},
            {"tool": "rg", "pattern": "expire|30 minutes", "scope": "docs", "hits": 0}])
    return {"unit": f"{set_id}/assessor/{rid}", "set_id": set_id, "requirement_id": rid,
            "interpretation": "", "flags_added": [], "clauses": [clause], "non_obligations": [],
            "substitutions": [], "depends_on": [], "missing_information": [],
            "out_of_scope_observations": [], **body}


def full_run(tmp):
    """The whole pipeline, three requirements, both challenge directions."""
    ws = fixture_workspace(tmp, "full")
    run(ws, "check-run-dir")
    run(ws, "init")
    run(ws, "mode", "subagent", "--because", "selftest scripted subagents")
    r = run(ws, "intake", "--from-file", "requirements.md", "--source", "selftest fixture")
    set_id = first_json(r.stdout)["set_id"]
    check("in-tree source flagged", first_json(r.stdout).get("sourceInTree") == "requirements.md")
    r = run(ws, "extract", set_id)
    counts = first_json(r.stdout)["counts"]
    check("extract counts 3", counts["requirements"] == 3 and counts["withSourceId"] == 3,
          str(counts))
    r = run(ws, "anchor", set_id)
    anchored = first_json(r.stdout)
    check("prose that names no code raises no different-product alarm",
          anchored["namesChecked"] == 0 and anchored["differentProductShape"] is False, str(anchored))
    reqs = requirements(ws, set_id)

    run(ws, "mappacket", set_id)
    for rid in reqs:
        for strategy in ("names", "structure", "documents"):
            unit = f"{set_id}/mapper/{rid}/{strategy}"
            write_reply(ws, unit, mapper_reply(set_id, rid, strategy))
            run(ws, "lead", "--unit", unit, "--dispatch", "subagent")
    # a mode declared once is not mixed, recorded units or not
    run(ws, "leads", set_id)
    run(ws, "assesspacket", set_id)
    shapes = {"REQ-1": "satisfied", "REQ-2": "absent", "REQ-3": "code-only"}
    for rid, shape in shapes.items():
        unit = f"{set_id}/assessor/{rid}"
        obj = assessment_reply(ws, set_id, rid, reqs[rid], shape)
        if rid == "REQ-1":
            write_reply(ws, unit, {**obj, "overall_verdict": "SATISFIED"})
            run(ws, "assessment", "--unit", unit, "--dispatch", "subagent", expect=4)
            rejected = (ws / ".requirements-validation" / "sets" / set_id / "replies")
            check("a refused reply is kept as .rejected.json",
                  any(p.name.endswith(".rejected.json") for p in rejected.iterdir()))
            write_reply(ws, unit, obj)
            run(ws, "assessment", "--unit", unit, "--dispatch", "inline", expect=2)
        write_reply(ws, unit, obj)
        run(ws, "assessment", "--unit", unit, "--dispatch", "subagent")

    r = run(ws, "synthesise", set_id)
    routing = first_json(r.stdout)
    check("SATISFIED routes to the refuters", routing["toRefuters"] == ["REQ-1"], str(routing))
    check("an absence routes to the hunters", routing["toHunters"] == ["REQ-2"], str(routing))
    check("CODE_ONLY is open already", routing["openAlready"] == ["REQ-3"], str(routing))

    r = run(ws, "refutepacket", set_id)
    code_line, code_quote = find_line(ws / "src" / "auth.py", 'attempts"] >= MAX_ATTEMPTS')
    for unit in first_json(r.stdout)["units"]:
        angle = unit.rsplit("/", 1)[1]
        refuted = angle == "configuration"
        write_reply(ws, unit, {
            "unit": unit, "set_id": set_id, "requirement_id": "REQ-1", "angle": angle,
            "outcome": "REFUTED" if refuted else "NONE_FOUND", "clause": 1,
            "citations": [{"path": "src/auth.py", "line_start": code_line,
                           "line_end": code_line, "quote": code_quote}] if refuted else [],
            "searches": [{"tool": "rg", "pattern": "login", "scope": "tree", "hits": 1}],
            "open_fact": "", "budgetGate": False, "notes": "", "out_of_scope_observations": []})
        run(ws, "refutation", "--unit", unit, "--dispatch", "subagent")
    run(ws, "panel", set_id, expect=2)                       # a REFUTED is never applied unread
    run(ws, "panel", set_id, "--confirm", "REQ-1")
    rows = synthesis(ws, set_id)
    check("a confirmed refutation caps the verdict at PARTIAL",
          rows["REQ-1"]["overall"] == "PARTIAL" and rows["REQ-1"]["panelled"] == "refuted",
          str(rows["REQ-1"]))

    r = run(ws, "challenge", set_id)
    for unit in first_json(r.stdout)["units"]:
        angle = unit.rsplit("/", 1)[1]
        write_reply(ws, unit, {
            "unit": unit, "set_id": set_id, "requirement_id": "REQ-2", "angle": angle,
            "outcome": "NOT_FOUND", "found": [],
            "searches": [{"tool": "rg", "pattern": "bcrypt|argon2|scrypt", "scope": "tree", "hits": 0}],
            "budgetGate": False, "notes": "", "out_of_scope_observations": []})
        run(ws, "hunt", "--unit", unit, "--dispatch", "subagent")
    r = run(ws, "stand", set_id)
    check("a hunted absence stands", first_json(r.stdout)["stood"] == ["REQ-2"], r.stdout[:200])
    check("a stood absence is NOT_SATISFIED", synthesis(ws, set_id)["REQ-2"]["overall"] == "NOT_SATISFIED")

    r = run(ws, "--root", ".", "--id", set_id, script=VERIFY)
    verified = first_json(r.stdout)
    check("verify re-reads every citation", verified["failures"] == [], str(verified["failures"][:2]))
    check("a thin absence is queued, not failed", verified["queued"] == 1, str(verified))
    queue = json.loads((ws / ".requirements-validation" / "arbitration" / "queue.json")
                       .read_text(encoding="utf-8"))["queue"]
    check("the queue names the thin absence", queue[0]["kind"] == "thin-absence", str(queue))
    run(ws, "report", set_id, expect=2)           # the queue is the stage before the report
    # the arbiter rules, and an arbitration that leaves an item unruled is refused
    arb_path = ws / ".requirements-validation" / "arbitration" / f"ARB-{set_id}.json"
    arb_path.write_text(json.dumps({"unit": f"{set_id}/arbiter", "set_id": set_id, "rulings": []}),
                        encoding="utf-8")
    run(ws, "dispatch-record", f"{set_id}/arbiter", "subagent", expect=2)
    hash_line, hash_quote = find_line(ws / "src" / "auth.py", "hashlib.sha256")
    arb_path.write_text(json.dumps({
        "unit": f"{set_id}/arbiter", "set_id": set_id,
        "rulings": [{"requirement_id": "REQ-2", "queue_ref": queue[0]["queue_ref"],
                     "crux": "the only searches were the requirement's own id",
                     "ruling": "OVERTURN", "corrected": [{"clause": 1, "code": "UNKNOWN"}],
                     "citations": [{"path": "src/auth.py", "line_start": hash_line,
                                    "line_end": hash_line, "quote": hash_quote}],
                     "why": "an absence searched only under its own id is not an absence"}],
        "out_of_scope_observations": []}), encoding="utf-8")
    run(ws, "dispatch-record", f"{set_id}/arbiter", "subagent")
    run(ws, "synthesise", set_id)
    rows = synthesis(ws, set_id)
    check("an OVERTURN changes the derived verdict",
          rows["REQ-2"]["code_verdict"] == "UNKNOWN" and rows["REQ-2"]["overall"] == "UNVERIFIABLE",
          str(rows["REQ-2"]))
    r = run(ws, "--root", ".", "--id", set_id, script=VERIFY)
    check("verify agrees with the arbitrated synthesis", first_json(r.stdout)["failures"] == [],
          str(first_json(r.stdout)["failures"][:2]))

    r = run(ws, "report", set_id)
    report = (ws / ".requirements-validation" / "REPORT.md").read_text(encoding="utf-8")
    csv_text = (ws / ".requirements-validation" / "traceability.csv").read_text(encoding="utf-8")
    check("the report names the refutation", "Refuter (configuration): REFUTED" in report, report[:0])
    check("the report names the hunts", "Hunter (other-words): NOT_FOUND" in report)
    check("the report names the arbiter's ruling", "Arbiter " in report and "OVERTURN" in report)
    check("the report names the queue", "Mechanical check queue" in report)
    check("the report never prints None as a verdict", "| None |" not in report)
    check("the matrix carries every requirement",
          all(f"| {rid} |" in report for rid in ("REQ-1", "REQ-2", "REQ-3")))
    check("the matrix verdicts match the csv",
          "REQ-1,1," in csv_text and ",PARTIAL," in csv_text and ",UNVERIFIABLE," in csv_text)
    run(ws, "check-run-dir")
    r = run(ws, "summary")
    check("summary carries limitations pointer", "Not enforced on a plain skill install" in r.stdout)
    check("summary carries the queue state", "Mechanical check queue:" in r.stdout)
    run(ws, "decide", set_id, "REQ-2", "needs-change", "--quote", "fix the hashing before release")
    run(ws, "decide", set_id, "REQ-2", "waive", "--quote", "short", expect=2)
    check("ledger written", (ws / ".requirements-validation" / "ledger" / "decisions.json").is_file())
    r = run(ws, "report", set_id)
    check("the ledger decision reaches the report",
          "needs-change" in (ws / ".requirements-validation" / "REPORT.md").read_text(encoding="utf-8"))


def single_and_bound(tmp):
    """Single mode, the honesty of its report, and the --through bound."""
    ws = fixture_workspace(tmp, "single")
    run(ws, "init")
    run(ws, "mode", "subagent", "--because", "selftest")
    r = run(ws, "intake", "--from-file", "requirements.md", "--source", "selftest")
    set_id = first_json(r.stdout)["set_id"]
    (ws / "extra.yaml").write_text("- id: X-1\n  text: shall\n", encoding="utf-8")
    run(ws, "intake", "--from-file", "extra.yaml", expect=2)
    run(ws, "extract", set_id)
    run(ws, "anchor", set_id)
    reqs = requirements(ws, set_id)
    run(ws, "single", set_id, "--only", "REQ-1")
    run(ws, "single", set_id, "--only", "REQ-1,REQ-2", expect=2)
    for strategy in ("names", "structure", "documents"):
        unit = f"{set_id}/mapper/REQ-1/{strategy}"
        write_reply(ws, unit, mapper_reply(set_id, "REQ-1", strategy))
        run(ws, "lead", "--unit", unit, "--dispatch", "subagent")
    run(ws, "leads", set_id, "--only", "REQ-1")
    run(ws, "assesspacket", set_id, "--only", "REQ-1")
    unit = f"{set_id}/assessor/REQ-1"
    good = assessment_reply(ws, set_id, "REQ-1", reqs["REQ-1"], "satisfied")
    bad_quote = json.loads(json.dumps(good))
    bad_quote["clauses"][0]["citations"][0]["quote"] = "if (attempts >= MAX_ATTEMPTS) return LOCKED;"
    write_reply(ws, unit, bad_quote)
    run(ws, "assessment", "--unit", unit, "--dispatch", "subagent")
    r = run(ws, "--root", ".", "--id", set_id, script=VERIFY)
    check("a retyped quote fails the re-read", first_json(r.stdout)["failures"] != [])
    write_reply(ws, unit, good)
    run(ws, "assessment", "--unit", unit, "--dispatch", "subagent")
    r = run(ws, "--root", ".", "--id", set_id, script=VERIFY)
    check("a corrected reply empties the queue",
          first_json(r.stdout)["failures"] == [] and first_json(r.stdout)["queued"] == 0,
          r.stdout[:200])
    r = run(ws, "verdicts", set_id)
    check("single verdict SATISFIED", first_json(r.stdout)["overall"] == "SATISFIED")
    check("single verdict says it was unchallenged",
          "never challenged" in r.stdout)
    run(ws, "synthesise", set_id)
    run(ws, "report", set_id)
    report = (ws / ".requirements-validation" / "REPORT.md").read_text(encoding="utf-8")
    check("a single-mode report says what it left alone", "Single mode: only REQ-1" in report)
    check("what was never assessed is named, not blank",
          "Not assessed (named, never cleared): REQ-2, REQ-3" in report, report[report.find("Not assessed"):][:90])

    bound = fixture_workspace(tmp, "bound")
    run(bound, "init", "--through", "anchor")
    r = run(bound, "intake", "--from-file", "requirements.md", "--source", "selftest")
    bound_set = first_json(r.stdout)["set_id"]
    run(bound, "extract", bound_set)
    run(bound, "anchor", bound_set)
    run(bound, "mappacket", bound_set, expect=2)      # inventory mode ends at anchor
    run(bound, "init", "--through", "report")
    run(bound, "mappacket", bound_set)                # a later init extends the same run


def inline_mode(tmp):
    """Inline mode: one open unit, no refuters, and a report that says so."""
    ws = fixture_workspace(tmp, "inline")
    run(ws, "init")
    run(ws, "mode", "inline", "--because", "no subagent tool on this host")
    r = run(ws, "intake", "--from-file", "requirements.md", "--source", "selftest")
    set_id = first_json(r.stdout)["set_id"]
    run(ws, "extract", set_id)
    run(ws, "anchor", set_id)
    reqs = requirements(ws, set_id)
    run(ws, "single", set_id, "--only", "REQ-1")
    run(ws, "inline-unit", f"{set_id}/refuter/REQ-1/other-path", expect=2)
    for strategy in ("names", "structure", "documents"):
        unit = f"{set_id}/mapper/REQ-1/{strategy}"
        r = run(ws, "inline-unit", unit)
        brief = ws / r.stdout.splitlines()[0]
        check(f"the {strategy} brief holds the role file",
              brief.is_file() and "# Mapper" in brief.read_text(encoding="utf-8"))
        if strategy == "names":
            run(ws, "inline-unit", f"{set_id}/mapper/REQ-1/structure", expect=2)
        write_reply(ws, unit, mapper_reply(set_id, "REQ-1", strategy))
        run(ws, "lead", "--unit", unit, "--dispatch", "subagent", expect=2)
        run(ws, "lead", "--unit", unit, "--dispatch", "inline")
    run(ws, "leads", set_id, "--only", "REQ-1")
    run(ws, "assesspacket", set_id, "--only", "REQ-1")
    unit = f"{set_id}/assessor/REQ-1"
    run(ws, "assessment", "--unit", unit, "--dispatch", "inline", expect=2)   # not begun
    run(ws, "inline-unit", unit)
    write_reply(ws, unit, assessment_reply(ws, set_id, "REQ-1", reqs["REQ-1"], "satisfied"))
    run(ws, "assessment", "--unit", unit, "--dispatch", "inline")
    run(ws, "synthesise", set_id)
    run(ws, "refutepacket", set_id, expect=2)
    run(ws, "challenge", set_id, expect=2)
    run(ws, "report", set_id)
    report = (ws / ".requirements-validation" / "REPORT.md").read_text(encoding="utf-8")
    check("an inline report says the verdicts are unchallenged", "Inline run:" in report)
    check("an inline matrix marks the verdict unchallenged-inline", "unchallenged-inline" in report)


def anchoring(tmp):
    """The mechanical name check: present, near miss, absent."""
    ws = fixture_workspace(tmp, "anchors")
    source = tmp / "named.md"
    source.write_text(
        "# Requirements\n\n"
        "- AN-1: `MAX_ATTEMPTS` in `src/auth.py` shall be 5.\n"
        "- AN-2: `SESSION_TTL_MINS` shall be 30.\n"
        "- AN-4: `MAX_ATTEMPT` shall be 5.\n"
        "- AN-3: `NO_SUCH_SYMBOL_HERE` shall be set.\n",
        encoding="utf-8")
    run(ws, "init")
    r = run(ws, "intake", "--from-file", str(source), "--source", "selftest")
    set_id = first_json(r.stdout)["set_id"]
    run(ws, "extract", set_id)
    r = run(ws, "anchor", set_id)
    out = first_json(r.stdout)
    anchors = json.loads((ws / ".requirements-validation" / "sets" / set_id / "anchors.json")
                         .read_text(encoding="utf-8"))["anchors"]
    status = {rid: {e["name"]: e["status"] for e in entries} for rid, entries in anchors.items()}
    check("a named symbol in the tree is present",
          status["AN-1"].get("MAX_ATTEMPTS") == "present", str(status.get("AN-1")))
    check("a named file in the tree is present",
          status["AN-1"].get("src/auth.py") == "present", str(status.get("AN-1")))
    check("a misspelled symbol is a near miss",
          status["AN-2"].get("SESSION_TTL_MINS") == "near_miss", str(status.get("AN-2")))
    check("a name found only inside a longer identifier is a near miss, not present",
          status["AN-4"].get("MAX_ATTEMPT") == "near_miss", str(status.get("AN-4")))
    check("a symbol nothing resembles is absent",
          status["AN-3"].get("NO_SUCH_SYMBOL_HERE") == "absent", str(status.get("AN-3")))
    check("anchor reports its near misses by name",
          {x["name"]: x["near"] for x in out["nearMisses"]}.get("MAX_ATTEMPT") == "MAX_ATTEMPTS",
          str(out["nearMisses"]))


def extraction(tmp):
    """The extraction rules every verdict is read back against."""
    ws = tmp / "extract"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "x.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=str(ws), capture_output=True)
    source = tmp / "mixed.md"
    source.write_text(
        "# Requirements\n\n"
        "- REQ-7: The system shall lock accounts.\n"
        "- REQ-7: The system shall unlock them.\n"
        "- MUST support TLS 1.3 on every listener.\n"
        "- The system shall not log passwords.\n\n"
        "## FR-2 Session handling\n\n"
        "The product shall expire sessions and must renew them.\n",
        encoding="utf-8")
    run(ws, "init")
    r = run(ws, "intake", "--from-file", str(source), "--source", "selftest")
    set_id = first_json(r.stdout)["set_id"]
    r = run(ws, "extract", set_id)
    counts = first_json(r.stdout)["counts"]
    rows = requirements(ws, set_id)
    check("extraction keeps both halves of a duplicate id",
          "REQ-7@L3" in rows and "REQ-7@L4" in rows, str(sorted(rows)))
    check("duplicates are flagged", counts["duplicateId"] == 2, str(counts))
    must = [r for r in rows.values() if r["text"].startswith("MUST support")]
    check("an obligation word is not an id",
          len(must) == 1 and must[0]["source_id"] is None, str([r["text"][:40] for r in rows.values()]))
    check("a requirement with no id still gets one", counts["missingId"] == 2, str(counts))
    check("a negative requirement is flagged", counts["negative"] == 1, str(counts))
    check("a heading's own words are its title",
          rows.get("FR-2", {}).get("title") == "Session handling", str(rows.get("FR-2", {}).get("title")))
    check("a compound requirement is flagged",
          "compound" in rows.get("FR-2", {}).get("flags", []), str(rows.get("FR-2", {}).get("flags")))

    jws = tmp / "extract-json"
    jws.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(jws), capture_output=True)
    jsrc = tmp / "reqs.json"
    jsrc.write_text(json.dumps({"requirements": [
        {"id": "J-1", "text": "shall rotate keys yearly", "owner": "sec"},
        "a bare string requirement",
        {"id": "J-3", "note": "no text key at all"}]}), encoding="utf-8")
    run(jws, "init")
    r = run(jws, "intake", "--from-file", str(jsrc), "--source", "selftest")
    jset = first_json(r.stdout)["set_id"]
    r = run(jws, "extract", jset)
    check("no JSON element is dropped", first_json(r.stdout)["counts"]["requirements"] == 3,
          str(first_json(r.stdout)["counts"]))


def main():
    global VERBOSE
    ap = argparse.ArgumentParser(prog="selftest.py")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    VERBOSE = args.verbose
    tmp = Path(tempfile.mkdtemp(prefix="reqval-selftest-"))
    try:
        full_run(tmp)
        single_and_bound(tmp)
        inline_mode(tmp)
        anchoring(tmp)
        extraction(tmp)
    finally:
        if args.keep:
            print(f"kept: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    if FAILS:
        print(f"selftest: {len(FAILS)} check(s) failed", file=sys.stderr)
        return 1
    print("selftest: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
