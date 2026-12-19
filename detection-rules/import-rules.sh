#!/usr/bin/env bash
# Import every *.json rule in this directory into Kibana's detection engine.
# "Detection as code": the JSON files are the source of truth; this ships them.
set -euo pipefail
cd "$(dirname "$0")"

KB="${KIBANA_URL:-http://localhost:5601}"
AUTH="${ES_AUTH:-elastic:labpass123}"

ndjson="$(mktemp)"
trap 'rm -f "$ndjson"' EXIT

# Kibana's import endpoint wants NDJSON: one compact rule object per line.
python3 - ./*.json > "$ndjson" <<'PY'
import json, sys
for path in sys.argv[1:]:
    with open(path) as fh:
        json.dump(json.load(fh), sys.stdout)
        sys.stdout.write("\n")
PY

echo "Importing $(wc -l < "$ndjson" | tr -d ' ') rule(s) into $KB ..."
curl -s -u "$AUTH" -X POST "$KB/api/detection_engine/rules/_import?overwrite=true" \
    -H 'kbn-xsrf: true' \
    -F "file=@${ndjson};type=application/ndjson;filename=rules.ndjson" \
    | python3 -m json.tool
