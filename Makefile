# Makefile for the Elastic SIEM Detection Lab. Run `make` to see targets.
# Credentials mirror .env (lab-only).

COMPOSE := docker compose
ES      := http://localhost:9200
KB      := http://localhost:5601
AUTH    := elastic:labpass123

.DEFAULT_GOAL := help
.PHONY: help up wait deploy rules dashboard attack hunt harden vuln status \
        lint validate-esql smoke test test-integration logs reset down clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

up: ## Start the whole stack (build + run, detached)
	$(COMPOSE) up -d --build

wait: ## Block until Kibana is available
	@echo "waiting for Kibana to become available..."
	@for i in $$(seq 1 60); do \
		curl -s $(KB)/api/status | grep -q '"level":"available"' && { echo "Kibana ready"; exit 0; }; \
		sleep 5; \
	done; echo "timed out waiting for Kibana"; exit 1

deploy: up wait rules dashboard ## Full bring-up: stack + rules + dashboard
	@echo "Deployed. Kibana: $(KB)  (elastic / labpass123)"

rules: ## Import detection rules (idempotent)
	./detection-rules/import-rules.sh

dashboard: ## Build & import the SOC dashboard (idempotent)
	python3 dashboard/build_dashboard.py

attack: ## Run the attack simulation
	./attack.sh

hunt: ## Run the ES|QL hunting queries and show row counts
	python3 tests/validate_esql.py

harden: ## Deploy the REMEDIATED app (pauses the responder)
	-$(COMPOSE) stop responder
	HARDENED=true $(COMPOSE) up -d --build app

vuln: ## Deploy the VULNERABLE app (resumes the responder)
	HARDENED=false $(COMPOSE) up -d --build app
	-$(COMPOSE) start responder

status: ## Show containers, alert counts, and the blocklist
	@$(COMPOSE) ps
	@echo "--- alerts by rule ---"
	@curl -s -u $(AUTH) "$(ES)/.alerts-security.alerts-default/_search?ignore_unavailable=true" \
		-H 'content-type: application/json' \
		-d '{"size":0,"aggs":{"r":{"terms":{"field":"kibana.alert.rule.name","size":20}}}}' \
		| python3 -c "import sys,json; a=json.load(sys.stdin).get('aggregations',{}).get('r',{}).get('buckets',[]); print('\n'.join('  %3d  %s'%(b['doc_count'],b['key']) for b in a) or '  (none)')"
	@echo "--- blocklist ---"
	@docker exec soar-responder cat /blocklist/blocklist.txt 2>/dev/null || echo "  (responder stopped or blocklist empty)"

lint: ## Lint detection rules (offline, no stack needed)
	python3 tests/lint_rules.py

validate-esql: ## Execute every ES|QL hunt query against the stack
	python3 tests/validate_esql.py

smoke: ## Assert every enabled rule has produced an alert
	python3 tests/smoke_detections.py

test: lint ## Offline tests (rule lint) — safe without a running stack

test-integration: validate-esql smoke ## Live tests (run `make deploy attack` first, then wait ~2m)

logs: ## Tail stack logs
	$(COMPOSE) logs -f --tail=50

reset: ## Clear the blocklist + redeploy vulnerable (best-effort)
	-docker exec soar-responder sh -c ': > /blocklist/blocklist.txt'
	HARDENED=false $(COMPOSE) up -d --build app
	@echo "app vulnerable, blocklist cleared. For a guaranteed clean slate: make clean && make deploy"

down: ## Stop and remove containers (keep data)
	$(COMPOSE) down

clean: ## Remove containers AND volumes (full wipe)
	$(COMPOSE) down -v
