# Changelog

All notable changes to `csp-lint` will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### Added

- Zero-dependency Go 1.24 CSP Level 3 parser supporting `Content-Security-Policy` and `Content-Security-Policy-Report-Only` headers and duplicate directive detection.
- Security rule engine checking `'unsafe-inline'`, `'unsafe-eval'`, wildcards, broad schemes, weak nonces, invalid hashes, missing `object-src`/`base-uri`/`frame-ancestors`, deprecated `report-uri`, `<meta>` caveats, and public CDN/JSONP bypass hosts.
- `hash` subcommand generating `'sha256-...'`, `'sha384-...'`, and `'sha512-...'` CSP hash tokens.
- `harden` subcommand stripping dangerous expressions and exporting policies for `raw`, `nginx`, `apache`, and `_headers`.
- `text`, `json`, and `github` Actions annotation formatters with `--strict` and `--fail-below` CI gates.
