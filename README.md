# csp-lint

[![CI](https://github.com/mghdotco/csp-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/mghdotco/csp-lint/actions/workflows/ci.yml)
[![Go 1.24](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](#development)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Go CLI and library to parse, lint, grade, detect bypasses, compute SHA-256/384/512 hashes, and harden **Content-Security-Policy (CSP Level 3)** headers.

## Features

- **Spec-aware CSP Level 3 parser** — Strips optional `Content-Security-Policy:` / `Content-Security-Policy-Report-Only:` prefixes, tracks duplicate directives ignored by browsers, and handles `default-src` fallback rules accurately.
- **Bypass & weakness checks** — Flags bare `'unsafe-inline'`, `'unsafe-eval'`, wildcard `*`, broad schemes (`data:`, `blob:`, `http:`, `https:`, `filesystem:`), weak nonces (`< 16` chars), malformed base64 hashes, missing `object-src`/`base-uri`/`frame-ancestors`, deprecated `report-uri`, and known public CDN/JSONP bypass hosts when `'strict-dynamic'` is absent.
- **`<meta http-equiv>` mode (`--meta`)** — Flags directives ignored in `<meta>` tags (`frame-ancestors`, `report-uri`, `sandbox`) while avoiding false missing `frame-ancestors` warnings.
- **Hash generator (`hash`)** — Computes single-quoted `'sha256-...'`, `'sha384-...'`, and `'sha512-...'` CSP source tokens from files or stdin.
- **Baseline hardener (`harden`)** — Removes dangerous script expressions and emits tightened policies ready for raw headers, Nginx, Apache/`.htaccess`, or Cloudflare/Netlify `_headers`.
- **CI-friendly outputs** — Supports `text`, `json`, and `github` workflow annotations with `--strict` and `--fail-below <score>` exit gates.

## Installation

Build from source (requires Go 1.24+):

```bash
go install github.com/mghdotco/csp-lint/cmd/csp-lint@latest
```

Or clone and build locally:

```bash
git clone https://github.com/mghdotco/csp-lint.git
cd csp-lint
go build -o bin/csp-lint ./cmd/csp-lint
```

## Quick Start

### Lint a CSP policy

```bash
# Strict policy check (exits 1 on warnings too)
csp-lint --strict examples/strict.csp

# Read from stdin and emit JSON
cat examples/weak.csp | csp-lint --format json -

# Emit GitHub Actions annotations and enforce a minimum score
csp-lint --format github --fail-below 85 examples/weak.csp

# Validate a policy delivered via <meta http-equiv="Content-Security-Policy">
csp-lint --meta examples/weak.csp
```

### Compute CSP script/style hashes

```bash
printf "console.log('hello');" | csp-lint hash -
csp-lint hash --algo sha384 inline.js
```

### Generate a hardened baseline config

```bash
# Tighten an existing policy for Nginx
csp-lint harden --target nginx examples/weak.csp

# Apache / .htaccess
csp-lint harden --target apache examples/weak.csp

# Cloudflare Pages / Netlify _headers
csp-lint harden --target headers examples/weak.csp

# Emit a standalone recommended baseline (no input file)
csp-lint harden
```

## CLI Reference

| Command / Flag | Description |
| --- | --- |
| `csp-lint [lint] [options] <file \| ->` | Parse, analyze, score (`0–100`, `A+`–`F`), and validate a CSP header |
| `--format <text\|json\|github>` | Output format (default: `text`) |
| `--meta` | Flag directives ignored inside `<meta http-equiv>` tags |
| `--strict` | Exit `1` on warnings as well as errors |
| `--fail-below <score>` | Exit `1` when score falls below threshold (`0–100`) |
| `csp-lint hash [--algo sha256\|sha384\|sha512] <file \| ->` | Compute a quoted CSP hash expression |
| `csp-lint harden [--target raw\|nginx\|apache\|headers] [file \| -]` | Output a tightened policy in server config format |
| `csp-lint version` | Print version information |

Exit codes: `0` pass, `1` policy failed validation or score threshold, `2` CLI usage / I/O error.

## Key Rules

- `csp-empty`, `csp-duplicate-directive`, `csp-meta-ignored-directive`
- `csp-missing-script-src`, `csp-script-unsafe-inline`, `csp-script-unsafe-inline-ignored`, `csp-script-unsafe-eval`
- `csp-wildcard-source`, `csp-dangerous-scheme`, `csp-cdn-bypass-host`
- `csp-weak-nonce`, `csp-invalid-hash`
- `csp-missing-object-src`, `csp-object-src-not-none`, `csp-missing-base-uri`, `csp-base-uri-broad`
- `csp-missing-frame-ancestors`, `csp-frame-ancestors-wildcard`, `csp-missing-form-action`, `csp-form-action-wildcard`
- `csp-style-unsafe-inline`, `csp-missing-upgrade-insecure`, `csp-deprecated-report-uri`

## Development

```bash
gofmt -w .
go vet ./...
go test -race -v ./...
go build -o bin/csp-lint ./cmd/csp-lint
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

MIT License © 2026 [MGH.CO](https://mghdotco.ir). Built as part of the open-source web engineering and security toolkit at [MGH.CO](https://mghdotco.ir).
