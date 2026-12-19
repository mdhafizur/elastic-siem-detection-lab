#!/usr/bin/env bash
# One-shot bootstrap: wait for Elasticsearch, then set the kibana_system
# password so Kibana can authenticate. Runs once and exits.
set -eu

ES="http://elasticsearch:9200"

echo "[setup] waiting for Elasticsearch to answer..."
until curl -s -u "elastic:${ELASTIC_PASSWORD}" "$ES/_cluster/health" | grep -q '"status"'; do
    sleep 3
done
echo "[setup] Elasticsearch is up."

echo "[setup] setting the kibana_system password..."
# A success response from this API is an empty JSON object: {}
until curl -s -u "elastic:${ELASTIC_PASSWORD}" -X POST \
    "$ES/_security/user/kibana_system/_password" \
    -H 'Content-Type: application/json' \
    -d "{\"password\":\"${KIBANA_PASSWORD}\"}" | grep -q '{}'; do
    sleep 3
done
echo "[setup] kibana_system password set. Done."
