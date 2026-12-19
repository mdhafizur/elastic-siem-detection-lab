#!/usr/bin/env python3
"""Dashboard-as-code: build the SOC overview dashboard as Kibana saved objects
and import them via the API, so the dashboard is version-controlled and
reproducible like the detection rules. Standard library only.

It ensures the two data views exist (filebeat-* and the alerts index), builds
six panels, assembles an NDJSON import, and loads it. Idempotent (overwrite).

Usage: python3 dashboard/build_dashboard.py
Env: KB_URL, ES_USER, ES_PASS
"""
import base64
import json
import os
import sys
import urllib.request
import urllib.error

KB = os.environ.get("KB_URL", "http://localhost:5601")
USER = os.environ.get("ES_USER", "elastic")
PW = os.environ.get("ES_PASS", "labpass123")
STACK = os.environ.get("STACK_VERSION", "8.15.3")
DASH_ID = "lab-siem-soc-overview"
_auth = base64.b64encode(f"{USER}:{PW}".encode()).decode()


def api(path, method="GET", body=None, raw=None, ctype=None):
    headers = {"Authorization": f"Basic {_auth}", "kbn-xsrf": "true"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    elif raw is not None:
        data = raw
        headers["Content-Type"] = ctype
    req = urllib.request.Request(f"{KB}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def ensure_data_view(title, allow_hidden=False):
    existing = api("/api/data_views")["data_view"]
    for v in existing:
        if v["title"] == title:
            return v["id"]
    dv = {"title": title, "timeFieldName": "@timestamp"}
    if allow_hidden:
        dv["allowHidden"] = True
    return api("/api/data_views/data_view", "POST", {"data_view": dv})["data_view"]["id"]


# --- aggregation + visState builders ---------------------------------------
def count_metric(mid="1"):
    return {"id": mid, "enabled": True, "type": "count", "schema": "metric", "params": {}}


def terms_agg(field, schema, size=10, mid="2", order_by="1"):
    return {"id": mid, "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "orderBy": order_by, "order": "desc", "size": size,
                       "otherBucket": False, "missingBucket": False}}


def date_hist(mid="2"):
    return {"id": mid, "enabled": True, "type": "date_histogram", "schema": "segment",
            "params": {"field": "@timestamp", "useNormalizedEsInterval": True, "interval": "auto",
                       "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}


def viz(vid, title, vtype, aggs, dv_id, query="", params=None):
    vis_state = {"title": title, "type": vtype, "aggs": aggs, "params": params or {}}
    search_source = {"query": {"query": query, "language": "kuery"}, "filter": [],
                     "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    return {
        "id": vid, "type": "visualization",
        "attributes": {
            "title": title, "description": "",
            "visState": json.dumps(vis_state), "uiStateJSON": "{}", "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source)},
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": dv_id}],
    }


METRIC_PARAMS = {"addTooltip": True, "addLegend": False, "type": "metric",
                 "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                            "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 10000}],
                            "labels": {"show": True}, "invertColors": False,
                            "style": {"bgColor": False, "labelColor": False, "subText": "", "fontSize": 48}}}

PIE_PARAMS = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
              "isDonut": True, "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}

TABLE_PARAMS = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
                "showTotal": False, "totalFunc": "sum", "percentageCol": ""}


def bar_params(stacked=True):
    return {"type": "histogram", "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                              "scale": {"type": "linear"}, "labels": {"show": True, "filter": True, "truncate": 100},
                              "title": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
                           "show": True, "scale": {"type": "linear", "mode": "normal"},
                           "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                           "title": {"text": "Count"}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked" if stacked else "normal",
                              "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1",
                              "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
            "addTooltip": True, "addLegend": True, "legendPosition": "right",
            "times": [], "addTimeMarker": False, "labels": {},
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}


def main():
    fb = ensure_data_view("filebeat-*")
    al = ensure_data_view(".alerts-security.alerts-default", allow_hidden=True)
    print(f"data views: filebeat-*={fb}  alerts={al}")

    objs = []
    # Metric tiles (scoped by per-viz query)
    objs.append(viz("lab-viz-m-events", "Total events", "metric", [count_metric()], fb, params=METRIC_PARAMS))
    objs.append(viz("lab-viz-m-pollution", "Prototype-pollution attempts", "metric", [count_metric()], fb,
                    query="http.request.body.content : *__proto__*", params=METRIC_PARAMS))
    objs.append(viz("lab-viz-m-contain", "Automated containments", "metric", [count_metric()], fb,
                    query='event.action : "response-action"', params=METRIC_PARAMS))
    # Time series: events by action
    objs.append(viz("lab-viz-timeline", "Events over time by action", "histogram",
                    [count_metric(), date_hist("2"), terms_agg("event.action", "group", 8, "3")], fb,
                    params=bar_params(stacked=True)))
    # Alerts by rule (alerts index)
    objs.append(viz("lab-viz-alerts-rule", "Alerts by rule", "pie",
                    [count_metric(), terms_agg("kibana.alert.rule.name", "segment", 10, "2")], al,
                    params=PIE_PARAMS))
    # Alerts by severity
    objs.append(viz("lab-viz-alerts-sev", "Alerts by severity", "pie",
                    [count_metric(), terms_agg("kibana.alert.severity", "segment", 5, "2")], al,
                    params=PIE_PARAMS))
    # Top source IPs
    objs.append(viz("lab-viz-src-ip", "Top source IPs", "histogram",
                    [count_metric(), terms_agg("source.ip", "segment", 10, "2")], fb,
                    params=bar_params(stacked=False)))
    # Traffic by endpoint & outcome (table)
    objs.append(viz("lab-viz-endpoint", "Traffic by endpoint & outcome", "table",
                    [count_metric(), terms_agg("url.path", "bucket", 10, "2"),
                     terms_agg("event.outcome", "bucket", 5, "3")], fb, params=TABLE_PARAMS))

    # --- dashboard layout (48-col grid) ---
    layout = [
        ("lab-viz-m-events", 0, 0, 16, 8), ("lab-viz-m-pollution", 16, 0, 16, 8),
        ("lab-viz-m-contain", 32, 0, 16, 8),
        ("lab-viz-timeline", 0, 8, 48, 15),
        ("lab-viz-alerts-rule", 0, 23, 24, 15), ("lab-viz-alerts-sev", 24, 23, 24, 15),
        ("lab-viz-src-ip", 0, 38, 24, 15), ("lab-viz-endpoint", 24, 38, 24, 15),
    ]
    panels, refs = [], []
    for n, (vid, x, y, w, h) in enumerate(layout, 1):
        pi = f"p{n}"
        panels.append({"version": STACK, "type": "visualization",
                       "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pi},
                       "panelIndex": pi, "embeddableConfig": {}, "panelRefName": f"panel_{pi}"})
        refs.append({"name": f"panel_{pi}", "type": "visualization", "id": vid})

    dashboard = {
        "id": DASH_ID, "type": "dashboard",
        "attributes": {
            "title": "SIEM Detection Lab — SOC Overview",
            "description": "Attacks, detections, and automated responses for the prototype-pollution / parser lab.",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
        },
        "references": refs,
    }
    objs.append(dashboard)

    # write NDJSON next to this script, then import it
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "siem-dashboard.ndjson")
    with open(out, "w") as f:
        for o in objs:
            f.write(json.dumps(o) + "\n")
    print(f"wrote {len(objs)} saved objects -> {out}")

    boundary = "----labdash"
    body = b""
    with open(out, "rb") as f:
        payload = f.read()
    body += f"--{boundary}\r\n".encode()
    body += b'Content-Disposition: form-data; name="file"; filename="siem-dashboard.ndjson"\r\n'
    body += b"Content-Type: application/ndjson\r\n\r\n"
    body += payload + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    res = api("/api/saved_objects/_import?overwrite=true", "POST", raw=body,
              ctype=f"multipart/form-data; boundary={boundary}")
    print("import:", json.dumps({"success": res.get("success"), "count": res.get("successCount"),
                                 "errors": res.get("errors", [])}, indent=2))
    print(f"\nOpen: {KB}/app/dashboards#/view/{DASH_ID}")
    sys.exit(0 if res.get("success") else 1)


if __name__ == "__main__":
    main()
