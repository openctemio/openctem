# OpenCTEM monorepo — thin root targets that delegate to server/ (make) and web/ (npm).
# Component-specific targets stay in server/Makefile and web/package.json.

.PHONY: help setup hooks precheck generate node-modules generate-api generate-web generate-docker dev-api dev-web build test lint check api-types budgets-update allinone api-% web-%

help: ## Show this help
	@grep -hE '^[a-zA-Z_%-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-14s %s\n",$$1,$$2}'

setup: hooks ## Install dependencies for both components, then generate the contract files
	cd server && GOWORK=off go mod download
	cd web && npm ci
	$(MAKE) generate

hooks: ## Use the repository's git hooks (.githooks) and merge drivers (.gitattributes)
	git config core.hooksPath .githooks
	git config merge.i18n-json.name "i18n catalogs, merged key by key"
	git config merge.i18n-json.driver "node web/scripts/i18n-json.mjs merge %O %A %B %P"

precheck: ## Sync with the PR base branch, then run the lint and static checks CI gates on (the pre-push hook verifies)
	@bash scripts/precheck.sh

# The contract files are generated, never committed (pull requests cannot
# conflict on them): the OpenAPI spec, the route manifest and the web route
# permission map come from the Go source, the web API types from the spec.
# CI and the image builds run `make generate` first; run it locally after
# pulling or after changing a handler, a route or its gate.
generate: node-modules generate-api generate-web ## Generate every contract file (needs Go and Node)

# Asked first: the Go part takes minutes, and generate-web needs the packages.
node-modules:
	@test -d web/node_modules || { echo "web/node_modules is missing: run npm ci in web/ first" >&2; exit 1; }

generate-api: ## Generate the spec, route manifest and route permission map (needs Go)
	@command -v go >/dev/null || { echo "make generate-api needs Go (or run: make generate-docker)" >&2; exit 1; }
	$(MAKE) -C server contract

generate-web: node-modules ## Generate the web API types from the spec (needs Node and web/node_modules)
	@command -v node >/dev/null || { echo "make generate-web needs Node (or run: make generate-docker)" >&2; exit 1; }
	cd web && npm run generate:api-types

generate-docker: ## Generate every contract file in containers (needs only Docker)
	bash scripts/generate-in-docker.sh

dev-api: ## Run the API with hot reload (air)
	$(MAKE) -C server run

dev-web: ## Run the web console (next dev)
	cd web && npm run dev

build: generate ## Build both components
	cd server && GOWORK=off go build ./...
	cd web && npm run build

test: generate ## Unit tests for both components
	cd server && GOWORK=off go test ./...
	cd web && npm test -- --run

lint: generate ## Lint both components (api: what CI gates on)
	$(MAKE) -C server lint-ci
	cd web && npm run lint && npm run type-check

api-types: generate-web ## Regenerate the web wire types from the generated spec

check: generate ## The contract checks CI runs on every PR
	bash server/scripts/check-openapi.sh
	cd web && npm run type-check

budgets-update: ## Rewrite the ingest SQL statement budget (needs TEST_DATABASE_URL, a migrated *_test database)
	$(MAKE) -C server budgets-update

api-%: ## Run any server/Makefile target, e.g. make api-swagger
	$(MAKE) -C server $*

web-%: ## Run any web npm script, e.g. make web-format
	cd web && npm run $*

allinone: generate ## Build openctem-server, openctem-web and the all-in-one image locally (:local)
	docker build -t openctem-server:local --target production server
	docker build -t openctem-web:local web
	docker buildx build --load -t openctem:local --build-context gateway=server/deploy/gateway \
	  --build-arg API_IMAGE=openctem-server:local --build-arg WEB_IMAGE=openctem-web:local deploy/allinone
