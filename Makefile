GOLANGCI_LINT ?= golangci-lint
.PHONY: fmt fmt-check vet lint build test test-race test-cover verify
fmt:
	gofmt -w cmd internal scripts tests
fmt-check:
	go run ./scripts/checkfmt
vet:
	go vet ./...
lint:
	$(GOLANGCI_LINT) run ./...
build:
	go build ./...
test:
	go test -count=1 ./...
test-race:
	go test -race -count=1 ./...
test-cover:
	go test -count=1 -cover ./internal/...
verify: fmt-check vet lint build test test-race test-cover
	go mod verify

.PHONY: test-integration
test-integration:
	go test -race -count=1 -tags integration ./internal/registry

.PHONY: test-cluster
test-cluster:
	go test -race -count=1 -v ./internal/gossip ./internal/discovery ./internal/peer

.PHONY: test-e2e
test-e2e:
	go build -o .work/hello ./tests/e2e/hello
	OSISERV_HELLO="$(CURDIR)/.work/hello" OSISERV_ENGINE=docker go test -count=1 -tags=e2e -v ./tests/e2e
	OSISERV_HELLO="$(CURDIR)/.work/hello" OSISERV_ENGINE=podman go test -count=1 -tags=e2e -v ./tests/e2e
