#!/usr/bin/env python3
"""Integration smoke test: every ENABLED rule must have produced >=1 alert on
the live stack. Catches a rule that imports cleanly but never fires (wrong
field name, wrong index, typo'd query). Run ./attack.sh first. Stdlib only.

Usage: python3 tests/smoke_detections.py
Env: ES_URL, KB_URL, ES_USER, ES_PASS
"""
import base64
import json
import os
import sys
import urllib.request

ES = os.environ.get("ES_URL", "http://localhost:9200")
KB = os.environ.get("KB_URL", "http://localhost:5601")
USER = os.environ.get("ES_USER", "elastic")
PW = os.environ.get("ES_PASS", "labpass123")
_auth = base64.b64encode(f"{USER}:{PW}".encode()).decode()


def call(url, method="GET", body=None, xsrf=False):
    headers = {"Authorization": f"Basic {_auth}"}
    if xsrf:
        headers["kbn-xsrf"] = "true"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)


def main():
    rules = call(f"{KB}/api/detection_engine/rules/_find?per_page=100", xsrf=True)["data"]
    enabled = [r for r in rules if r.get("enabled")]
    if not enabled:
        print("no enabled rules found — import them first")
        sys.exit(1)

    agg = call(
        f"{ES}/.alerts-security.alerts-default/_search?ignore_unavailable=true",
        method="POST",
        body={"size": 0, "aggs": {"by_rule": {"terms": {"field": "kibana.alert.rule.name", "size": 100}}}},
    )
    counts = {b["key"]: b["doc_count"] for b in agg.get("aggregations", {}).get("by_rule", {}).get("buckets", [])}

    fails = 0
    for r in enabled:
        n = counts.get(r["name"], 0)
        ok = n > 0
        print(f"[{'PASS' if ok else 'FAIL'}] {r['name']}: {n} alert(s)")
        if not ok:
            fails += 1

    print(f"\n{len(enabled)} enabled rule(s), {fails} without alerts")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
