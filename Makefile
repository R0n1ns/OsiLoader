GOLANGCI_LINT ?= golangci-lint
.PHONY: fmt fmt-check vet lint build test test-race test-cover verify
fmt:
	gofmt -w cmd internal scripts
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
