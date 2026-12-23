# make            the binary in bin/
# make verify     everything CI's first job checks: formatting, vet, the Go tests with the race
#                 detector, the page's tests, every release target, the samples, the demo build
# make test       the tests alone: Go with the race detector, then the page's
# make lab        the engine against the real kernel: every scenario, each in a private network namespace
# make demo       the demo page in pages/, with the engine compiled to WebAssembly
# make pages      the same, plus the picture for its link card: what goes live
# make release    static binaries for Linux and macOS in dist/, with their checksums
# make shots      the README's pictures: straight captures of the running demo
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/gallowforge/seaward/internal/snapshot.Version=$(VERSION:v%=%)
TARGETS := linux/amd64 linux/arm64 darwin/arm64 darwin/amd64
export CGO_ENABLED = 0

.PHONY: all build verify fmt test cross samples script lab demo pages release shots

all: build

build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o bin/seaward ./cmd/seaward

# One command for what CI's first job checks. The kernel lab and the two whole machines are jobs
# of their own in .github/workflows/ci.yml: they need root on a machine that may be changed.
verify: fmt test cross samples script pages
	@echo 'verify: every check passed'

# gofmt is asked on a line of its own, so that gofmt failing (a file it cannot parse) fails the
# target too, and is not taken for "nothing to format".
fmt:
	@unformatted=$$(gofmt -l .) || exit 1; \
	test -z "$$unformatted" || { echo 'gofmt would change:'; echo "$$unformatted"; exit 1; }

web/node_modules: web/package-lock.json
	cd web && npm ci --no-audit --no-fund
	@touch web/node_modules

test: web/node_modules
	go vet ./...
	CGO_ENABLED=1 go test -race -count=1 ./...    # the race detector needs cgo; builds stay static
	cd web && npm run typecheck && npm test

# Every release target compiles; nothing is kept.
cross:
	set -e; for t in $(TARGETS); do \
		GOOS=$${t%/*} GOARCH=$${t#*/} go build -trimpath -o /dev/null ./cmd/seaward; \
	done

# Every sample reads the way its story says: the shop is exposed (status 3), the same server
# fixed is clean (0), the one read without root is incomplete (4), the gateway is clean (0).
samples: build
	bin/seaward scan -f samples/shop-1.snapshot >/dev/null
	bin/seaward why 5432 -f samples/shop-1.snapshot >/dev/null
	bin/seaward scan -f samples/shop-1.snapshot --check >/dev/null; test $$? -eq 3
	bin/seaward scan -f samples/shop-1-fixed.snapshot --check >/dev/null
	bin/seaward scan -f samples/shop-1-no-root.snapshot --check >/dev/null; test $$? -eq 4
	bin/seaward scan -f samples/edge-1.snapshot --check >/dev/null

# The collector script is plain sh. It is checked here, not run: running it reads the machine,
# which CI does on a runner.
script: build
	bin/seaward snapshot --script | sh -n

# Builds real rulesets in throwaway network namespaces, sends real packets through them and
# compares what the kernel did with what the engine says. Nothing outside the namespaces is touched.
lab:
	go test -tags kernel ./internal/lab/ -run Kernel -count=1 -v

# The page with the engine compiled for the browser. wasm_exec.js is Go's loader and has to come
# from the Go that built the engine. `demo` is the page without its link card's picture, which is
# one of the README's pictures and is itself taken from the running demo.
demo: web/node_modules
	cd web && npm run build
	GOOS=js GOARCH=wasm go build -trimpath -ldflags '$(LDFLAGS)' -o pages/seaward.wasm ./cmd/seaward-wasm
	cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" pages/wasm_exec.js

pages: demo
	cp docs/readme/social.png pages/social.png

release:
	mkdir -p dist
	set -e; for t in $(TARGETS); do \
		GOOS=$${t%/*} GOARCH=$${t#*/} go build -trimpath -ldflags '$(LDFLAGS)' -o dist/seaward-$${t%/*}-$${t#*/} ./cmd/seaward; \
	done
	cd dist && sha256sum seaward-* > SHA256SUMS

# The README's pictures and the plate for the link card, taken from the demo that was just built.
# Needs a Chromium that Playwright can launch.
shots: build demo
	cd docs/readme/src && npm ci --no-audit --no-fund && node shots.mjs
