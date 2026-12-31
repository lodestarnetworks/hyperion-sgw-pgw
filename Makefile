GO ?= go
BIN_DIR ?= bin
VERSION ?= dev
ROLES := sgw-c sgw-u pgw-c pgw-u

.PHONY: build config-check test vet
build:
	mkdir -p "$(BIN_DIR)"
	CGO_ENABLED=0 $(GO) build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o "$(BIN_DIR)/" $(addprefix ./cmd/,$(ROLES)) ./cmd/pgwu-wal-rollback ./cmd/hyperion-gateway-ui ./cmd/hyperion-gateway

config-check: build
	@set -e; for dir in configs/single-host configs/gateway-lab; do \
		for role in $(ROLES); do "$(BIN_DIR)/$$role" --config "$$dir/$$role.yaml" --check-config; done; \
	done

test:
	$(GO) test -mod=readonly ./...

vet:
	$(GO) vet -mod=readonly ./...
