# Elastic SIEM Detection Lab — Prototype Pollution

A self-contained lab that stands up the **Elastic Stack** as a SIEM, ingests
application logs, and **detects a live web attack** end-to-end: from the raw
event to a MITRE ATT&CK–mapped alert in Kibana, plus an ES|QL threat-hunting
library.

> Built as a detection-engineering portfolio piece. Everything runs locally in
> Docker. The target application is deliberately vulnerable — **lab use only**.

---

## What this demonstrates

| Capability | Where to look |
|---|---|
| Design & stand up an Elastic Stack (Elasticsearch + Kibana, security enabled) | [`docker-compose.yml`](./docker-compose.yml) |
| Connect an event source and normalise logs to **ECS** | [`app/server.js`](./app/server.js), [`filebeat/filebeat.yml`](./filebeat/filebeat.yml) |
| Author **detection rules as code**, mapped to **MITRE ATT&CK** | [`detection-rules/`](./detection-rules/) |
| Detection-in-depth (catch the *attempt* and the *impact*) | the two rules below |
| **ES\|QL** threat hunting | [`hunting/esql-queries.md`](./hunting/esql-queries.md) |
| Validate detections against real attack traffic | [`attack.sh`](./attack.sh) + evidence below |
| **Automated response (SOAR)**: contain the attacker, audit the action | [`responder/responder.py`](./responder/responder.py) |
| **Detection-as-code CI**: lint rules + validate they fire | [`tests/`](./tests/), [`.github/workflows/`](./.github/workflows/) |
| **Kibana dashboard (as code)**: SOC overview of attacks, alerts, responses | [`dashboard/build_dashboard.py`](./dashboard/build_dashboard.py) |
| **Remediation + regression proof**: fix the app, watch impact-detections go quiet | `HARDENED` toggle in [`app/server.js`](./app/server.js) |

---

## Architecture

```
  attacker (attack.sh)                      analyst (Kibana :5601)
          │                                          ▲
          ▼                                          │ alerts, hunts
  ┌─────────────────┐   ECS JSON   ┌──────────┐      │
  │  vuln-profile    │──── logs ───▶│ Filebeat │──────┼──────────────┐
  │  app  (:3000)    │   (file)     └──────────┘      │              │
  └─────────────────┘                                 │              ▼
       ▲   │ reads blocklist                  ┌──────────────┐  ┌──────────┐
       │   └── 403 blocked                    │   Kibana     │  │ Elastic- │
       │                                      │  Security    │◀─│ search   │
  ┌─────────────────┐   writes blocklist      │  (detections)│  │ (:9200)  │
  │  responder      │◀───── reads alerts ──────────────────────────┘
  │  (SOAR loop)    │─────► audits its own action ─► Filebeat ─► Elasticsearch
  └─────────────────┘
       detect → decide → contain → audit, with no human in the loop
```

---

## Quick start

Fastest path — the Makefile wraps every step (`make help` lists them all):

```bash
cd elastic-siem-detection-lab
cp .env.example .env   # lab config (throwaway credentials)
make deploy      # stack + rules + dashboard (first run pulls ~2 GB)
make attack      # fire the attack
make status      # containers, alert counts, blocklist at a glance
# then open http://localhost:5601  (elastic / labpass123) → Security → Alerts
```

Or the same thing step by step:

```bash
docker compose up -d --build         # 1. stack (ES + Kibana + app + Filebeat + responder)
./detection-rules/import-rules.sh    # 2. load detection rules
python3 dashboard/build_dashboard.py # 3. build the SOC dashboard
./attack.sh                          # 4. attack; watch alerts in Kibana (Last 1 hour)
```

Reset the app's in-memory pollution between runs: `docker compose restart app`.
Tear everything down: `docker compose down -v`.

---

## The vulnerabilities (event source)

The monitored app models two vulnerability classes:

1. **Prototype pollution** — it deep-merges an untrusted JSON body into a server
   object without filtering the `__proto__` key, poisoning `Object.prototype`
   for the **entire process**. A later `/admin` check reads `isAdmin` off a
   fresh object and is now `true` for everyone.
2. **Native JSON-parser memory corruption (simulated)** — `/import` models
   [CVE-2026-143945](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability):
   an oversized/crafted JSON body "crashes" the parser and the process exits, so
   Docker respawns it — an observable **crash loop**. This is SIMULATED
   telemetry: the payload is benign bytes and no memory is actually corrupted.
   The point is to detect what exploitation *looks like*, not to run an exploit.

Every request is logged as one **ECS** JSON line (including the **raw request
body**), which is what makes precise detection possible downstream.

---

## Detection use cases

Two rules, deliberately targeting different points on the attack chain —
**detection-in-depth**: if an obfuscated payload slips past the attempt rule,
the impact rule still fires on the consequence.

| # | Rule | Signal | Severity | MITRE |
|---|------|--------|----------|-------|
| 1 | Prototype Pollution Attempt | `__proto__`/`constructor`/`prototype` in request body | High (73) | **TA0001 / T1190** Exploit Public-Facing Application |
| 2 | Admin Access Unexpectedly Granted | `admin_access_granted = true` (never legitimate here) | Critical (90) | **TA0004 / T1068** Exploitation for Privilege Escalation |
| 3 | Oversized/Anomalous JSON Body | large/crafted body on `/import` (models CVE-2026-143945) | High (74) | **TA0001 / T1190** Exploit Public-Facing Application |
| 4 | Crash / Restart Loop (threshold) | ≥3 `service-start` events in the window | Critical (88) | **TA0040 / T1499** Endpoint Denial of Service |

Rules 1 & 3 catch *attempts*; rules 2 & 4 catch *impact*. Rule 4 is a
**threshold** rule — it alerts on a crash loop it detects purely from restart
telemetry, without ever seeing the malicious payload. That is how you detect
memory corruption whose root cause is invisible in logs.

Source of truth: [`detection-rules/*.json`](./detection-rules/). They are shipped
to Kibana with [`import-rules.sh`](./detection-rules/import-rules.sh), so the
detection logic is version-controlled and reproducible.

---

## Validation evidence

Running `./attack.sh` produced the following alerts (via the detection engine):

```
● Prototype Pollution Attempt in HTTP Request Body
    severity : high (risk 73)
    MITRE    : Initial Access / T1190 Exploit Public-Facing Application
    src.ip   : 192.168.65.1   url: /profile
    payload  : {"name":"mallory","__proto__":{"isAdmin":true}}

● Privilege Escalation - Admin Access Unexpectedly Granted
    severity : critical (risk 90)
    MITRE    : Privilege Escalation / T1068 Exploitation for Privilege Escalation
    src.ip   : 192.168.65.1   url: /admin
```

ES|QL hunt over the same data (`hunting/esql-queries.md`, query 4):

```
    attacks    |     total     |   url.path    |  attack_pct
---------------+---------------+---------------+--------------
2              |6              |/profile       |33.3
0              |5              |/admin         |0.0
```

---

## MITRE ATT&CK coverage

| Tactic | Technique | Detection |
|---|---|---|
| Initial Access (TA0001) | T1190 Exploit Public-Facing Application | Rules 1 & 3 |
| Privilege Escalation (TA0004) | T1068 Exploitation for Privilege Escalation | Rule 2 |
| Impact (TA0040) | T1499 Endpoint Denial of Service | Rule 4 |

---

## Automated response (SOAR)

Detection is only half the job; [`responder/responder.py`](./responder/responder.py)
closes the loop. It polls Elasticsearch for open alerts, extracts the attacker's
`source.ip`, and **contains** it by writing to a shared blocklist the app
enforces (returning `403` to that IP). Every action is logged back into the
pipeline as a `response-action` event, so the automation audits itself.

Demonstrated loop (`CONTAINED 192.168.65.1` in ~10s of starting the responder):

```
BEFORE  POST /profile  -> {"ok":true, ...}
            │  (oversized-JSON alert fires -> responder reads it -> writes blocklist)
            ▼
AFTER   POST /profile  -> {"error":"blocked","detail":"source IP contained by automated response"}
```

**The guardrails are the point** — automated response that blocks your own
monitoring is a self-inflicted outage:

- **Allowlist** (`ALLOWLIST` env): IPs/CIDRs that are never blocked (loopback,
  infra). In production this would include your monitoring and office ranges.
- **Idempotency**: an IP is blocked once; repeated alerts don't thrash.
- **Dry-run** (`DRY_RUN=true`): log the *intended* action without taking it —
  how you'd safely roll out new automation.

**Containment choice is a risk tradeoff**, not a default: blocking by source IP
is deliberately simple here. In the real world it is weak against shared
NAT/proxy IPs (collateral damage) and trivial IP rotation. Stronger options —
session/token revocation, account disable, WAF rule, host isolation — carry
their own blast radius. On this lab's free **Basic** license, native Elastic
rule actions/connectors (Gold+) and Elastic Defend host isolation
(Platinum/Enterprise) are unavailable, which is why response runs as an external
service — a deliberate, documented design decision.

---

## Dashboard (SOC overview)

[`dashboard/build_dashboard.py`](./dashboard/build_dashboard.py) builds the
dashboard **as code** — it ensures the data views exist, constructs the saved
objects, and imports them, so the dashboard is version-controlled and
reproducible rather than hand-clicked. Run it, then open:

```
http://localhost:5601/app/dashboards#/view/lab-siem-soc-overview
```

Panels: total events · prototype-pollution attempts · automated containments ·
events over time by action · alerts by rule · alerts by severity · top source
IPs · traffic by endpoint & outcome. It tells the whole story on one screen:
what was attacked, what fired, and what the automation did about it.

---

## Testing & CI (detection-as-code)

Rules live in version control, so they are tested like code:

```bash
make test                          # offline: rule lint (no stack needed)
make test-integration              # live: hunt-query validation + rule-fired smoke

# or directly:
python3 tests/lint_rules.py        # offline quality gate
python3 tests/validate_esql.py     # every ES|QL hunt query must execute (field-rename guard)
python3 tests/smoke_detections.py  # every enabled rule must have fired (run attack.sh first)
```

- **`tests/lint_rules.py`** — fails the build if a rule is missing required
  fields, has an invalid severity/score, lacks a MITRE ATT&CK mapping, or reuses
  a `rule_id`/name. Catches review-worthy mistakes before they merge.
- **`tests/smoke_detections.py`** — asserts every enabled rule has produced at
  least one alert on the live stack, catching a rule that imports cleanly but
  never fires (wrong field, wrong index, typo'd query).
- **`tests/validate_esql.py`** — extracts and executes every ES|QL query in the
  hunting library; a query that references a renamed/removed field fails here
  instead of silently returning nothing in production.
- **[`.github/workflows/detections-ci.yml`](./.github/workflows/detections-ci.yml)**
  runs the linter on every push/PR; an integration job (off by default) can
  stand up the whole stack and run the smoke test nightly.

---

## Remediation (closing the loop)

The app ships with a `HARDENED` toggle that applies the real fixes:

- **Prototype pollution** — the merge skips `__proto__`/`constructor`/`prototype`.
- **Parser crash** — oversized bodies are rejected with `413` instead of crashing.

```bash
docker compose stop responder                       # so the re-attack isn't just blocked
HARDENED=true docker compose up -d --build app       # deploy the fixed app
./attack.sh                                          # same attack, now harmless
```

Re-running the identical attack against the hardened app:

| | Vulnerable | Hardened |
|---|---|---|
| Pollution payload → `/admin` | `GRANTED` | `DENIED` |
| Oversized `/import` | process crashes & restarts | `413`, `RestartCount` stays 0 |
| **Attempt** rules (T1190 ×2) | fire | **still fire** — you are still being targeted |
| **Impact** rules (T1068, T1499) | fire | **go silent** — the attacks no longer succeed |

That gap — attempts continue, impact stops — is how a SOC confirms a fix landed
in production, and why you keep attempt-detections running after patching.
Return to the vulnerable app for more practice with
`docker compose up -d --build app` (and `docker compose start responder`).

---

## Tuning, limitations & production hardening

Calling these out *is* the consulting deliverable — a detection without a known
failure mode is a liability.

- **False positives (Rule 1):** matching `*constructor*`/`*prototype*` will flag
  legitimate bodies that contain those words (e.g. a docs or code-sharing app).
  Tune toward `*__proto__*` plus structural checks where that risk exists.
- **Rule lookback:** rules use `interval: 1m`, `from: now-5m`. A freshly enabled
  rule only sees events from roughly enable-time forward — fire the attack
  *after* importing, which `attack.sh` + the quick-start order already do.
- **In-memory persistence:** prototype pollution lasts for the life of the Node
  process, so the impact rule keeps firing until `docker compose restart app`.
  Real-world lesson: the "all clear" isn't the last alert — it's the remediation.
- **Security posture of the lab:** TLS is disabled and credentials are
  hardcoded in [`.env`](./.env) for simplicity. A production design would enable
  HTTP/transport TLS with managed certificates, use a least-privilege Filebeat
  writer account (not `elastic`), and store secrets in a vault.
- **Remediating the app itself:** the one-line fix is to skip dangerous keys in
  the merge (`__proto__`, `constructor`, `prototype`), or hold untrusted data in
  `Object.create(null)` / a `Map`. Detection complements the fix; it never
  replaces it.

---

## Repository layout

```
elastic-siem-detection-lab/
├── Makefile                    # one-command lifecycle — `make help`
├── docker-compose.yml          # ES + Kibana + setup + app + Filebeat + responder
├── .env                        # lab config & credentials (DO NOT reuse)
├── setup/setup.sh              # one-shot: sets the kibana_system password
├── app/                        # deliberately vulnerable ECS-logging app
│   ├── server.js
│   ├── package.json
│   └── Dockerfile
├── filebeat/filebeat.yml       # tails app + responder logs → Elasticsearch
├── responder/responder.py      # SOAR loop: poll alerts → contain IP → audit
├── detection-rules/            # rules as code (+ importer)
│   ├── 001-prototype-pollution-attempt.json
│   ├── 002-admin-access-granted.json
│   ├── 003-oversized-json-parse-exploit.json
│   ├── 004-app-crash-restart-loop.json
│   └── import-rules.sh
├── hunting/esql-queries.md     # ES|QL threat-hunting library
├── dashboard/build_dashboard.py # dashboard-as-code (imports saved objects)
├── tests/                      # detection-as-code tests
│   ├── lint_rules.py           # offline rule quality gate
│   ├── smoke_detections.py     # assert every enabled rule fired
│   └── validate_esql.py        # execute every hunt query (regression test)
├── .github/workflows/          # CI: lint on push/PR (+ optional integration)
├── attack.sh                   # benign traffic + the attack, for validation
└── README.md
```

---

## Disclaimer

Contains a deliberately vulnerable application. Run it only on your own machine,
never expose it to a network, and never run the attack against systems you do
not own. For learning and portfolio use.
