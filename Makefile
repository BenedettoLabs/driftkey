VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X github.com/BenedettoLabs/driftkey/internal/cli.version=$(VERSION) -X github.com/BenedettoLabs/driftkey/internal/cli.commit=$(COMMIT)

.PHONY: build test vet check
build:
	go build -ldflags "$(LDFLAGS)" -o bin/driftkey ./cmd/driftkey

test:
	go test -race ./...

vet:
	go vet ./...
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

check: vet test
