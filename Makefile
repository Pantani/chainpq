# chainpq — development quality gates.
# Thresholds mirror scripts/gates.sh: cyclo <=6, cognit <=8,
# coverage >=90% per package. Run `make gates` for the full suite.

GO ?= go
COV_MIN ?= 90.0
GATES := scripts/gates.sh

.PHONY: all fmt vet lint cyclo cognit test test-race cover vuln gates gates-all tools

all: fmt vet lint cyclo cognit test

# fmt rewrites sources in place, then fails if anything is still unformatted
fmt:
	gofmt -w .
	@out=$$(gofmt -l . || true); \
	if [ -n "$$out" ]; then echo "unformatted:"; echo "$$out"; exit 1; else echo "fmt OK"; fi

vet:
	$(GO) vet ./...

lint:
	golangci-lint run ./...

# cyclo flags any function with cyclomatic complexity > 6 (tests excluded).
cyclo:
	@out=$$(gocyclo -over 6 . | grep -v '_test\.go' || true); \
	if [ -n "$$out" ]; then echo "$$out"; exit 1; else echo "cyclo OK (<=6)"; fi

# cognit flags any function with cognitive complexity > 8 (tests excluded).
cognit:
	@out=$$(gocognit -over 8 . | grep -v '_test\.go' || true); \
	if [ -n "$$out" ]; then echo "$$out"; exit 1; else echo "cognit OK (<=8)"; fi

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

# cover fails (exit 1) if any library package reports < COV_MIN% statement
# coverage. Packages with no statements or no test files print no coverage line
# and are skipped; examples/* and cmd/* main packages are 0% by design
# (examples are exercised through the e2e layer, cmd/* are thin shims over
# internal library packages that are themselves tested at >= COV_MIN%) and are
# excluded explicitly.
cover:
	$(GO) test -coverprofile=cover.out -covermode=atomic ./...
	@$(GO) test -cover ./... | awk -v m=$(COV_MIN) ' \
		/\/examples\// { next } \
		/\/cmd\// { next } \
		/coverage: [0-9]/ { \
			pct = substr($$0, index($$0, "coverage: ") + 10) + 0; \
			if (pct < m + 0) { print "LOW COVERAGE: " $$0; bad=1 } \
		} \
		END { if (bad) exit 1; else print "coverage OK (>=" m "%)" }'

vuln:
	govulncheck ./...

gates:
	bash $(GATES) $(COV_MIN)

# gates-all runs the same suite from the root and from every adapter submodule,
# mirroring what CI does (each adapter has its own go.mod, so `./...` from the
# root never walks into them). Each step must pass or the target fails fast.
gates-all:
	@set -e; \
	echo "==== ROOT ===="; \
	bash $(GATES) $(COV_MIN); \
	for mod in adapters/*/go.mod; do \
		dir=$$(dirname "$$mod"); \
		echo "==== $$dir ===="; \
		(cd "$$dir" && bash "$(CURDIR)/$(GATES)" $(COV_MIN)); \
	done

# tools installs the complexity and vulnerability binaries into $(go env GOPATH)/bin.
# golangci-lint is installed separately (brew install golangci-lint on macOS).
tools:
	$(GO) install github.com/fzipp/gocyclo/cmd/gocyclo@latest
	$(GO) install github.com/uudashr/gocognit/cmd/gocognit@latest
	$(GO) install golang.org/x/vuln/cmd/govulncheck@latest
