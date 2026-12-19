#!/usr/bin/env python3
"""Execute every ```esql block in hunting/esql-queries.md against the live stack.

A hunt query that references a renamed or removed field fails here instead of
silently returning nothing in production — a regression test for the hunting
library (and doubles as a query runner). Standard library only.

Usage: python3 tests/validate_esql.py
Env: ES_URL, ES_USER, ES_PASS
"""
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request

ES = os.environ.get("ES_URL", "http://localhost:9200")
USER = os.environ.get("ES_USER", "elastic")
PW = os.environ.get("ES_PASS", "labpass123")
_auth = base64.b64encode(f"{USER}:{PW}".encode()).decode()
DOC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hunting", "esql-queries.md")


def run_query(q):
    body = json.dumps({"query": q}).encode()
    req = urllib.request.Request(
        f"{ES}/_query?format=json", data=body,
        headers={"Authorization": f"Basic {_auth}", "Content-Type": "application/json"},
        method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return len(json.load(r).get("values", []))


def main():
    text = open(DOC).read()
    blocks = re.findall(r"```esql\n(.*?)```", text, re.S)
    if not blocks:
        print(f"no ```esql blocks found in {DOC}")
        sys.exit(1)

    fails = 0
    for i, block in enumerate(blocks, 1):
        q = block.strip()
        label = q.splitlines()[0][:48]
        try:
            n = run_query(q)
            print(f"[PASS] query {i}: {n:3} row(s)  | {label} ...")
        except urllib.error.HTTPError as e:
            reason = json.loads(e.read().decode()).get("error", {}).get("reason", "?")
            print(f"[FAIL] query {i}: {reason}  | {label} ...")
            fails += 1
        except Exception as e:  # noqa: BLE001
            print(f"[FAIL] query {i}: {e}  | {label} ...")
            fails += 1

    print(f"\n{len(blocks)} hunt query(ies), {fails} failure(s)")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
