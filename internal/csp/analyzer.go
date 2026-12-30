package csp

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Severity grades diagnostic urgency.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityInfo    Severity = "info"
)

// Finding describes one CSP issue or recommendation.
type Finding struct {
	Rule      string   `json:"rule"`
	Severity  Severity `json:"severity"`
	Directive string   `json:"directive"`
	Message   string   `json:"message"`
	Fix       string   `json:"fix"`
	Impact    int      `json:"impact"`
}

// Report aggregates analysis results and strictness scoring.
type Report struct {
	Source   string    `json:"source"`
	Score    int       `json:"score"`
	Grade    string    `json:"grade"`
	Valid    bool      `json:"valid"`
	Errors   int       `json:"errors"`
	Warnings int       `json:"warnings"`
	Info     int       `json:"info"`
	Findings []Finding `json:"findings"`
	MetaMode bool      `json:"metaMode"`
	Hardened string    `json:"hardened,omitempty"`
}

// Options controls CSP evaluation rules.
type Options struct {
	Source   string
	MetaMode bool
	Strict   bool
}

// Known public CDNs / JSONP hosts commonly abused for CSP bypasses when strict-dynamic is absent.
var jsonpBypassHosts = []string{
	"ajax.googleapis.com",
	"apis.google.com",
	"googleapis.com",
	"cdn.jsdelivr.net",
	"unpkg.com",
	"cdnjs.cloudflare.com",
	"raw.githubusercontent.com",
	"cloudfront.net",
	"storage.googleapis.com",
	"yandex.st",
	"code.jquery.com",
}

// Analyze evaluates a CSP policy for bypasses, syntax flaws, missing directives, and spec caveats.
func Analyze(p Policy, opts Options) Report {
	var findings []Finding
	add := func(rule string, sev Severity, directive, msg, fix string, impact int) {
		findings = append(findings, Finding{
			Rule:      rule,
			Severity:  sev,
			Directive: directive,
			Message:   msg,
			Fix:       fix,
			Impact:    impact,
		})
	}

	if len(p.Directives) == 0 {
		add("csp-empty", SeverityError, "", "Content-Security-Policy is empty.", "Define at least default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'.", 100)
		return finalizeReport(opts, findings, p)
	}

	// 1. Duplicate directives (silently ignored by browsers!)
	for _, dup := range p.Duplicates {
		add("csp-duplicate-directive", SeverityWarning, dup, fmt.Sprintf("Duplicate directive %q is ignored by browsers; only the first declaration applies.", dup), "Merge all source expressions into a single directive.", 8)
	}

	// 2. Meta-tag caveats
	if opts.MetaMode {
		for _, ignored := range []string{"frame-ancestors", "report-uri", "sandbox"} {
			if _, ok := p.ByName[ignored]; ok {
				add("csp-meta-ignored-directive", SeverityWarning, ignored, fmt.Sprintf("Directive %q is ignored inside <meta http-equiv=\"Content-Security-Policy\">.", ignored), "Deliver this policy as an HTTP response header instead of a <meta> tag.", 10)
			}
		}
	}

	// 3. script-src analysis (highest XSS leverage)
	scriptVals, scriptSrc := p.Effective("script-src")
	if scriptSrc == "" {
		add("csp-missing-script-src", SeverityError, "script-src", "Neither script-src nor default-src is defined; arbitrary scripts can execute.", "Add script-src 'self' (ideally with nonces/hashes and 'strict-dynamic').", 30)
	} else {
		hasNonceHash := HasNonceOrHash(scriptVals)
		hasStrictDyn := HasToken(scriptVals, "'strict-dynamic'")
		hasUnsafeInline := HasToken(scriptVals, "'unsafe-inline'")
		if hasUnsafeInline && !hasNonceHash && !hasStrictDyn {
			add("csp-script-unsafe-inline", SeverityError, scriptSrc, "'unsafe-inline' allows arbitrary inline script execution (XSS bypass).", "Replace 'unsafe-inline' with per-request nonces or SHA-256/384 hashes.", 30)
		} else if hasUnsafeInline && (hasNonceHash || hasStrictDyn) {
			add("csp-script-unsafe-inline-ignored", SeverityInfo, scriptSrc, "'unsafe-inline' is ignored by modern browsers because a nonce, hash, or 'strict-dynamic' is present.", "Keep only if intentionally supporting legacy browsers.", 0)
		}
		if HasToken(scriptVals, "'unsafe-eval'") {
			add("csp-script-unsafe-eval", SeverityError, scriptSrc, "'unsafe-eval' permits eval(), Function(), and string timers, expanding XSS impact.", "Refactor templates/bundles to avoid dynamic evaluation.", 18)
		}
		for _, tok := range scriptVals {
			low := strings.ToLower(tok)
			if tok == "*" {
				add("csp-wildcard-source", SeverityError, scriptSrc, "Wildcard '*' allows scripts from any origin.", "Restrict script-src to explicit trusted origins or nonces/'strict-dynamic'.", 28)
			} else if low == "data:" || low == "blob:" || low == "http:" || low == "https:" || low == "filesystem:" {
				add("csp-dangerous-scheme", SeverityError, scriptSrc, fmt.Sprintf("Overly broad scheme %q in %s enables script injection bypasses.", tok, scriptSrc), "Remove broad scheme allowlists and use 'self', nonces, or hashes.", 22)
			} else if !hasStrictDyn {
				if isBypassHost(low) {
					add("csp-cdn-bypass-host", SeverityWarning, scriptSrc, fmt.Sprintf("Host %q hosts JSONP/gadget libraries that can bypass host-based script allowlists.", tok), "Adopt nonces/hashes with 'strict-dynamic' instead of host allowlisting public CDNs.", 14)
				}
			}
			checkNonceAndHash(tok, scriptSrc, add)
		}
	}

	// 4. object-src & base-uri & form-action & frame-ancestors
	if objVals, objSrc := p.Effective("object-src"); objSrc == "" {
		add("csp-missing-object-src", SeverityWarning, "object-src", "Missing object-src directive allows legacy plugin/object embedding.", "Add object-src 'none'.", 10)
	} else if !HasToken(objVals, "'none'") {
		add("csp-object-src-not-none", SeverityWarning, objSrc, fmt.Sprintf("%s is not set to 'none'.", objSrc), "Set object-src 'none' unless legacy plugin embeds are strictly required.", 8)
	}

	if baseVals, ok := p.ByName["base-uri"]; !ok {
		add("csp-missing-base-uri", SeverityWarning, "base-uri", "Missing base-uri allows <base> tag hijacking of relative script URLs.", "Add base-uri 'self' or base-uri 'none'.", 10)
	} else if HasToken(baseVals, "*") || HasToken(baseVals, "https:") || HasToken(baseVals, "http:") {
		add("csp-base-uri-broad", SeverityError, "base-uri", "base-uri permits arbitrary origins.", "Restrict base-uri to 'self' or 'none'.", 15)
	}

	if faVals, ok := p.ByName["frame-ancestors"]; !ok {
		if !opts.MetaMode {
			add("csp-missing-frame-ancestors", SeverityWarning, "frame-ancestors", "Missing frame-ancestors leaves clickjacking defense incomplete.", "Add frame-ancestors 'none' (or 'self').", 10)
		}
	} else if HasToken(faVals, "*") {
		add("csp-frame-ancestors-wildcard", SeverityError, "frame-ancestors", "frame-ancestors '*' allows any website to frame this page.", "Restrict frame-ancestors to 'none' or 'self'.", 16)
	}

	if formVals, ok := p.ByName["form-action"]; !ok {
		add("csp-missing-form-action", SeverityInfo, "form-action", "Missing form-action allows injected forms to submit data externally.", "Add form-action 'self'.", 4)
	} else if HasToken(formVals, "*") {
		add("csp-form-action-wildcard", SeverityWarning, "form-action", "form-action '*' allows form submission to any origin.", "Restrict form-action to 'self' and trusted payment/auth origins.", 8)
	}

	// 5. style-src & connect-src sanity
	if styleVals, styleSrc := p.Effective("style-src"); styleSrc == "style-src" && HasToken(styleVals, "'unsafe-inline'") {
		add("csp-style-unsafe-inline", SeverityInfo, "style-src", "'unsafe-inline' in style-src permits inline styles (CSS injection risk).", "Prefer nonces/hashes when feasible.", 2)
	}
	if _, hasUpgrade := p.ByName["upgrade-insecure-requests"]; !hasUpgrade {
		add("csp-missing-upgrade-insecure", SeverityInfo, "upgrade-insecure-requests", "upgrade-insecure-requests directive is not enabled.", "Consider adding upgrade-insecure-requests on HTTPS sites.", 2)
	}
	if _, hasReportURI := p.ByName["report-uri"]; hasReportURI {
		if _, hasReportTo := p.ByName["report-to"]; !hasReportTo {
			add("csp-deprecated-report-uri", SeverityInfo, "report-uri", "report-uri is deprecated in favor of report-to (Reporting API).", "Pair report-uri with report-to for modern browsers.", 1)
		}
	}

	return finalizeReport(opts, findings, p)
}

func isBypassHost(tok string) bool {
	if strings.HasPrefix(tok, "'") || strings.Contains(tok, ":") && !strings.HasPrefix(tok, "https://") && !strings.HasPrefix(tok, "http://") {
		return false
	}
	host := strings.TrimPrefix(strings.TrimPrefix(tok, "https://"), "http://")
	if idx := strings.IndexAny(host, "/?"); idx != -1 {
		host = host[:idx]
	}
	host = strings.TrimPrefix(host, "*.")
	for _, b := range jsonpBypassHosts {
		if host == b || strings.HasSuffix(host, "."+b) {
			return true
		}
	}
	return false
}

func checkNonceAndHash(tok, directive string, add func(string, Severity, string, string, string, int)) {
	low := strings.ToLower(tok)
	if strings.HasPrefix(low, "'nonce-") && strings.HasSuffix(low, "'") {
		inner := tok[len("'nonce-") : len(tok)-1]
		if len(inner) < 16 {
			add("csp-weak-nonce", SeverityWarning, directive, fmt.Sprintf("Nonce value %q is shorter than 16 characters (weak entropy).", tok), "Generate cryptographically random nonces with at least 128 bits of entropy.", 10)
		}
		return
	}
	for _, prefix := range []struct {
		name string
		size int
	}{
		{"'sha256-", 32},
		{"'sha384-", 48},
		{"'sha512-", 64},
	} {
		if strings.HasPrefix(low, prefix.name) && strings.HasSuffix(low, "'") {
			b64 := tok[len(prefix.name) : len(tok)-1]
			decoded, err := base64.StdEncoding.DecodeString(b64)
			if err != nil || len(decoded) != prefix.size {
				add("csp-invalid-hash", SeverityError, directive, fmt.Sprintf("Malformed CSP hash %q in %s.", tok, directive), "Recompute the hash with `csp-lint hash <file>`.", 12)
			}
			return
		}
	}
}

func finalizeReport(opts Options, findings []Finding, p Policy) Report {
	penalty := 0
	errs, warns, info := 0, 0, 0
	for _, f := range findings {
		penalty += f.Impact
		switch f.Severity {
		case SeverityError:
			errs++
		case SeverityWarning:
			warns++
		default:
			info++
		}
	}
	score := 100 - penalty
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	valid := errs == 0 && (!opts.Strict || warns == 0)
	return Report{
		Source:   opts.Source,
		Score:    score,
		Grade:    LetterGrade(score),
		Valid:    valid,
		Errors:   errs,
		Warnings: warns,
		Info:     info,
		Findings: findings,
		MetaMode: opts.MetaMode,
		Hardened: SuggestHardened(p),
	}
}

// SuggestHardened returns a tightened baseline policy keeping existing non-dangerous directives.
func SuggestHardened(p Policy) string {
	order := []string{}
	vals := map[string][]string{}
	set := func(name string, v []string) {
		if _, ok := vals[name]; !ok {
			order = append(order, name)
		}
		vals[name] = v
	}

	if len(p.Directives) == 0 {
		return "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests"
	}

	for _, d := range p.Directives {
		set(d.Name, append([]string(nil), d.Values...))
	}
	if _, ok := vals["default-src"]; !ok {
		set("default-src", []string{"'self'"})
	}
	if rawScript, ok := vals["script-src"]; ok {
		hasNonceHash := HasNonceOrHash(rawScript)
		hasStrictDyn := HasToken(rawScript, "'strict-dynamic'")
		var cleaned []string
		for _, tok := range rawScript {
			low := strings.ToLower(tok)
			if tok == "*" || low == "'unsafe-eval'" || low == "data:" || low == "blob:" || low == "http:" || low == "https:" || low == "filesystem:" {
				continue
			}
			if low == "'unsafe-inline'" && !hasNonceHash && !hasStrictDyn {
				continue
			}
			cleaned = append(cleaned, tok)
		}
		if len(cleaned) == 0 {
			cleaned = []string{"'self'"}
		}
		set("script-src", cleaned)
	}
	set("object-src", []string{"'none'"})
	if bv, ok := vals["base-uri"]; !ok || HasToken(bv, "*") || HasToken(bv, "https:") || HasToken(bv, "http:") {
		set("base-uri", []string{"'self'"})
	}
	if fv, ok := vals["frame-ancestors"]; !ok || HasToken(fv, "*") {
		set("frame-ancestors", []string{"'none'"})
	}
	if fav, ok := vals["form-action"]; !ok || HasToken(fav, "*") {
		set("form-action", []string{"'self'"})
	}
	if _, ok := vals["upgrade-insecure-requests"]; !ok {
		set("upgrade-insecure-requests", nil)
	}

	var parts []string
	for _, name := range order {
		v := vals[name]
		if len(v) == 0 {
			parts = append(parts, name)
		} else {
			parts = append(parts, name+" "+strings.Join(v, " "))
		}
	}
	return strings.Join(parts, "; ")
}

// LetterGrade maps a 0-100 strictness score to A+..F.
func LetterGrade(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}
