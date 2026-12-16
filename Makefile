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
ifeq ($(CLUSTER),1)
	python3 scripts/check_cluster.py --engines
else
	go build -o .work/hello ./tests/e2e/hello
	OSISERV_HELLO="$(CURDIR)/.work/hello" OSISERV_ENGINE=docker go test -count=1 -tags=e2e -v ./tests/e2e
	OSISERV_HELLO="$(CURDIR)/.work/hello" OSISERV_ENGINE=podman go test -count=1 -tags=e2e -v ./tests/e2e

endif

.PHONY: image cluster-up cluster-check cluster-down cluster-persisted
image:
	mkdir -p .work/image/data
	touch .work/image/data/.keep
ifeq ($(PREBUILT),1)
	test -x .work/image/osiserv && test -x .work/hello
else
	GOOS=linux CGO_ENABLED=0 go build -trimpath -o .work/image/osiserv ./cmd/osiserv
	GOOS=linux CGO_ENABLED=0 go build -trimpath -o .work/hello ./tests/e2e/hello
endif
	docker build -t osiserv:lab .
cluster-up: image
	python3 scripts/cluster.py up
cluster-check:
	python3 scripts/check_cluster.py
cluster-persisted:
	python3 scripts/check_cluster.py --persisted
cluster-down:
	python3 scripts/cluster.py down

.PHONY: bench
BENCH_OUT ?= results/matrix
bench: image
	GOOS=linux CGO_ENABLED=0 go build -trimpath -o .work/bench ./cmd/bench
	python3 scripts/matrix.py --out "$(BENCH_OUT)" $(BENCH_ARGS)
