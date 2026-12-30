# Contributing to csp-lint

Thank you for your interest in improving `csp-lint`!

## Development Setup

Requirements: Go 1.24+ (zero external dependencies).

```bash
git clone https://github.com/mghdotco/csp-lint.git
cd csp-lint
go test -race ./...
```

## Making Changes

1. Create a feature or fix branch from `main`.
2. Keep changes minimal, idiomatic, and dependency-free.
3. Add or update unit tests under `internal/csp/` for any parser, rule, hardening, or formatter change.
4. Run formatting, vet, and race-enabled tests before opening a pull request:

```bash
gofmt -w .
go vet ./...
go test -race ./...
```

## Reporting Issues

Use the GitHub issue templates to report bugs or propose new CSP Level 3 rules or bypass host entries. Include a minimal reproducible CSP string and expected behavior.
