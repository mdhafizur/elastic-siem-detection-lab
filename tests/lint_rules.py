#!/usr/bin/env python3
"""Offline quality gate for detection-rules/*.json (detection-as-code lint).

Checks every rule has the fields a reviewer should never have to chase, a valid
severity/score, a real MITRE ATT&CK mapping, and that rule_ids/names are unique.
Exit non-zero on any problem so CI fails the build. Standard library only.

Usage: python3 tests/lint_rules.py [detection-rules-dir]
"""
import json
import os
import re
import sys

SEVERITIES = {"low", "medium", "high", "critical"}
TYPES = {"query", "threshold", "eql", "threat_match", "new_terms", "machine_learning"}
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_RE = re.compile(r"^TA\d{4}$")


def lint_rule(rule):
    errs = []

    def require(key):
        if key not in rule or rule[key] in (None, "", []):
            errs.append(f"missing/empty '{key}'")

    for key in ("rule_id", "name", "description", "severity", "risk_score", "type", "enabled"):
        require(key)

    if rule.get("severity") not in SEVERITIES:
        errs.append(f"severity '{rule.get('severity')}' not in {sorted(SEVERITIES)}")

    score = rule.get("risk_score")
    if not isinstance(score, int) or not 0 <= score <= 100:
        errs.append(f"risk_score must be an int 0-100, got {score!r}")

    rtype = rule.get("type")
    if rtype not in TYPES:
        errs.append(f"type '{rtype}' not supported")
    if rtype in ("query", "threshold"):
        if not rule.get("query"):
            errs.append("query/threshold rule needs 'query'")
        if not rule.get("language"):
            errs.append("missing 'language'")
        if not rule.get("index"):
            errs.append("missing 'index'")
    if rtype == "threshold":
        th = rule.get("threshold", {})
        if not th.get("field"):
            errs.append("threshold rule needs threshold.field")
        if not isinstance(th.get("value"), int):
            errs.append("threshold.value must be an int")

    threat = rule.get("threat", [])
    if not threat:
        errs.append("no MITRE ATT&CK threat mapping")
    for i, entry in enumerate(threat):
        if entry.get("framework") != "MITRE ATT&CK":
            errs.append(f"threat[{i}].framework must be 'MITRE ATT&CK'")
        if not TACTIC_RE.match(entry.get("tactic", {}).get("id", "")):
            errs.append(f"threat[{i}] bad/missing tactic id")
        techniques = entry.get("technique", [])
        if not techniques:
            errs.append(f"threat[{i}] has no technique")
        for j, tech in enumerate(techniques):
            if not TECH_RE.match(tech.get("id", "")):
                errs.append(f"threat[{i}].technique[{j}] bad id {tech.get('id')!r}")

    return errs


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    rules_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "detection-rules")
    files = sorted(f for f in os.listdir(rules_dir) if f.endswith(".json"))
    if not files:
        print(f"no rule files found in {rules_dir}")
        sys.exit(1)

    ids, names, total = {}, {}, 0
    for fn in files:
        path = os.path.join(rules_dir, fn)
        try:
            rule = json.load(open(path))
            errs = lint_rule(rule)
            rid, nm = rule.get("rule_id"), rule.get("name")
            if rid in ids:
                errs.append(f"duplicate rule_id (also {ids[rid]})")
            else:
                ids[rid] = fn
            if nm in names:
                errs.append(f"duplicate name (also {names[nm]})")
            else:
                names[nm] = fn
        except Exception as e:  # noqa: BLE001 - report parse errors as lint failures
            errs = [f"invalid JSON: {e}"]
        print(f"[{'OK  ' if not errs else 'FAIL'}] {fn}")
        for e in errs:
            print(f"         - {e}")
        total += len(errs)

    print(f"\n{len(files)} rule(s) checked, {total} problem(s)")
    sys.exit(1 if total else 0)


if __name__ == "__main__":
    main()
