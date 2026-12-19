# Threat-hunting query library (ES|QL)

ES|QL is Elastic's piped query language: data flows left-to-right through
`|` stages. Run these in Kibana → **Discover** (switch the language to ES|QL via
the "Try ES|QL" button) or against the API:

```bash
curl -s -u elastic:labpass123 "http://localhost:9200/_query?format=txt" \
  -H 'content-type: application/json' \
  -d '{"query":"FROM filebeat-* | STATS n = COUNT(*)"}'
```

Detection rules are automated tripwires; **hunting is the analyst going looking**.
The two complement each other — a hunt often becomes tomorrow's detection rule.

---

### 1. Rank source IPs by prototype-pollution attempts
Who is throwing pollution payloads, and how often?
```esql
FROM filebeat-*
| WHERE http.request.body.content LIKE "*__proto__*"
| STATS attempts = COUNT(*) BY source.ip
| SORT attempts DESC
```

### 2. Traffic shape per endpoint — benign vs. suspicious
A profile of normal behaviour; outliers are where you hunt next.
```esql
FROM filebeat-*
| STATS events = COUNT(*) BY url.path, event.action, event.outcome
| SORT events DESC
```

### 3. Successful privilege escalations (the impact)
Every time admin was granted — in this app that should be zero.
```esql
FROM filebeat-*
| WHERE event.action == "admin-access" AND labels.admin_access_granted == "true"
| STATS escalations = COUNT(*) BY source.ip
| SORT escalations DESC
```

### 4. Attack-to-total ratio per endpoint
An enrichment pattern: tag each event, then aggregate. A high ratio on an
endpoint that should never see pollution is a strong signal.
```esql
FROM filebeat-*
| EVAL is_attack = CASE(http.request.body.content LIKE "*__proto__*", 1, 0)
| STATS attacks = SUM(is_attack), total = COUNT(*) BY url.path
| EVAL attack_pct = ROUND(100.0 * attacks / total, 1)
| SORT attack_pct DESC
```

### 5. Recent event timeline
The raw sequence an analyst reads during triage.
```esql
FROM filebeat-*
| KEEP @timestamp, source.ip, url.path, event.action, event.outcome
| SORT @timestamp DESC
| LIMIT 15
```
