#!/usr/bin/env python3
"""Minimal SOAR responder: poll Elasticsearch for open detection alerts and
contain the attacker by writing their source IP to a shared blocklist the app
enforces. Every action is logged back into the pipeline as an ECS event, so the
automated response is itself auditable in the SIEM.

Guardrails (the important part): an allowlist that is NEVER blocked, idempotency
(an IP is blocked once), and a dry-run mode. Standard library only."""

import base64
import ipaddress
import json
import os
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone

ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "labpass123")
ALERTS_INDEX = os.environ.get("ALERTS_INDEX", ".alerts-security.alerts-default")
BLOCKLIST_FILE = os.environ.get("BLOCKLIST_FILE", "/blocklist/blocklist.txt")
AUDIT_LOG = os.environ.get("AUDIT_LOG", "/logs/responder.ndjson")
POLL_SECONDS = int(os.environ.get("POLL_SECONDS", "10"))
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"
# IPs/CIDRs that must never be blocked (monitoring, internal infra, loopback).
ALLOWLIST = [n.strip() for n in os.environ.get("ALLOWLIST", "127.0.0.1,::1").split(",") if n.strip()]

_auth = base64.b64encode(f"{ES_USER}:{ES_PASS}".encode()).decode()
_handled_alerts = set()


def _allowlisted(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # unparseable -> refuse to act, fail safe
    for entry in ALLOWLIST:
        try:
            if "/" in entry and addr in ipaddress.ip_network(entry, strict=False):
                return True
            if "/" not in entry and addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def _es_post(path, body):
    req = urllib.request.Request(
        f"{ES_URL}{path}", data=json.dumps(body).encode(),
        headers={"Authorization": f"Basic {_auth}", "Content-Type": "application/json"},
        method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)


def _current_blocklist():
    try:
        with open(BLOCKLIST_FILE) as f:
            return {ln.strip() for ln in f if ln.strip()}
    except FileNotFoundError:
        return set()


def _block(ip):
    os.makedirs(os.path.dirname(BLOCKLIST_FILE), exist_ok=True)
    with open(BLOCKLIST_FILE, "a") as f:
        f.write(ip + "\n")


def _audit(ip, rule, alert_id, outcome, note):
    entry = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "ecs": {"version": "8.11.0"},
        "service": {"name": "soar-responder", "type": "security"},
        "event": {"kind": "event", "category": ["intrusion_detection"], "type": ["info"],
                  "action": "response-action", "outcome": outcome},
        "source": {"ip": ip},
        "labels": {"action_taken": "block-source-ip", "blocked_ip": ip,
                   "triggering_rule": rule or "unknown", "alert_id": alert_id,
                   "dry_run": str(DRY_RUN).lower()},
        "message": note,
    }
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"[responder] {note}", flush=True)


def poll_once():
    body = {"size": 200, "query": {"bool": {"filter": [{"exists": {"field": "source.ip"}}]}}}
    try:
        res = _es_post(f"/{ALERTS_INDEX}/_search?ignore_unavailable=true", body)
    except urllib.error.URLError as e:
        print(f"[responder] ES not ready: {e}", flush=True)
        return
    hits = res.get("hits", {}).get("hits", [])
    blocked = _current_blocklist()
    for h in hits:
        aid = h.get("_id")
        if aid in _handled_alerts:
            continue
        _handled_alerts.add(aid)
        src = h["_source"].get("source", {})
        ip = src.get("ip") if isinstance(src, dict) else None
        rule = h["_source"].get("kibana.alert.rule.name")
        if not ip:
            continue
        if _allowlisted(ip):
            _audit(ip, rule, aid, "unknown", f"SKIPPED allowlisted IP {ip} (rule: {rule})")
            continue
        if ip in blocked:
            continue
        if DRY_RUN:
            _audit(ip, rule, aid, "unknown", f"DRY-RUN would block {ip} (rule: {rule})")
            continue
        _block(ip)
        blocked.add(ip)
        _audit(ip, rule, aid, "success", f"CONTAINED {ip} via blocklist (rule: {rule})")


def main():
    print(f"[responder] watching {ALERTS_INDEX} every {POLL_SECONDS}s | "
          f"dry_run={DRY_RUN} | allowlist={ALLOWLIST}", flush=True)
    while True:
        try:
            poll_once()
        except Exception as e:  # never let the loop die
            print(f"[responder] error: {e}", flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
