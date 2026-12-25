VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X github.com/BenedettoLabs/driftkey/internal/cli.version=$(VERSION) -X github.com/BenedettoLabs/driftkey/internal/cli.commit=$(COMMIT)

.PHONY: build test vet js check dist

# dist builds the downloads of a release into dist/.
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
dist:
	for p in $(PLATFORMS); do \
	  name=driftkey_$(VERSION)_$${p%/*}_$${p#*/}; mkdir -p dist/$$name && \
	  CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$name/driftkey ./cmd/driftkey && \
	  cp LICENSE README.md dist/$$name/ && tar -czf dist/$$name.tar.gz -C dist $$name || exit 1; \
	done
	cd dist && shasum -a 256 driftkey_$(VERSION)_*.tar.gz > checksums.txt

build:
	go build -ldflags "$(LDFLAGS)" -o bin/driftkey ./cmd/driftkey

test:
	go test -race ./...

vet:
	go vet ./...
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

# js looks for syntax errors in the dashboard's scripts, which would leave it blank.
JSC := /System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc
js:
	@for f in internal/ui/static/*.js; do \
	  if command -v node >/dev/null; then node --check $$f || exit 1; \
	  elif [ -x $(JSC) ]; then $(JSC) -e "checkSyntax('$$f')" || exit 1; \
	  else echo "no node or jsc: $$f not checked"; fi; done

check: vet js test
