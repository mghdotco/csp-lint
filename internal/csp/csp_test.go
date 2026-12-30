package csp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAnalyzeStrictPolicyPasses(t *testing.T) {
	policy := "default-src 'self'; script-src 'nonce-rAnd0m1234567890abcdef' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests"
	rep := Analyze(Parse(policy), Options{Source: "strict.csp", Strict: true})
	if !rep.Valid || rep.Score != 100 || rep.Grade != "A+" {
		t.Fatalf("expected 100 A+ valid, got %+v", rep)
	}
}

func TestAnalyzeDetectsBypassesAndDuplicates(t *testing.T) {
	raw := "Content-Security-Policy: script-src 'unsafe-inline' 'unsafe-eval' data: https://cdn.jsdelivr.net 'nonce-short' 'sha256-bad'; script-src 'none'; frame-ancestors *"
	rep := Analyze(Parse(raw), Options{Source: "weak.csp", MetaMode: true})
	if rep.Valid {
		t.Fatal("weak policy must fail validation")
	}
	has := func(rule string) bool {
		for _, f := range rep.Findings {
			if f.Rule == rule {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		"csp-duplicate-directive",
		"csp-meta-ignored-directive",
		"csp-script-unsafe-eval",
		"csp-dangerous-scheme",
		"csp-cdn-bypass-host",
		"csp-weak-nonce",
		"csp-invalid-hash",
		"csp-frame-ancestors-wildcard",
		"csp-missing-object-src",
		"csp-missing-base-uri",
	} {
		if !has(want) {
			t.Errorf("expected rule %q in %+v", want, rep.Findings)
		}
	}
}

func TestAnalyzeEmptyAndMetaMissingFrameAncestors(t *testing.T) {
	emptyRep := Analyze(Parse("   "), Options{Source: "empty.csp"})
	if emptyRep.Valid || emptyRep.Score != 0 || emptyRep.Grade != "F" {
		t.Fatalf("expected empty policy to fail with 0 F, got %+v", emptyRep)
	}

	policy := "default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests"
	metaRep := Analyze(Parse(policy), Options{Source: "meta.html", MetaMode: true, Strict: true})
	if !metaRep.Valid {
		t.Fatalf("expected meta policy without frame-ancestors to pass in MetaMode, got %+v", metaRep)
	}
	headerRep := Analyze(Parse(policy), Options{Source: "header.csp", MetaMode: false, Strict: true})
	if headerRep.Valid {
		t.Fatalf("expected header policy without frame-ancestors to fail in strict mode, got %+v", headerRep)
	}
}

func TestSuggestHardenedStripsDangerousTokens(t *testing.T) {
	raw := "script-src 'unsafe-inline' 'unsafe-eval' data: https://app.example.com; frame-ancestors *; base-uri *"
	hardened := SuggestHardened(Parse(raw))
	for _, forbidden := range []string{"'unsafe-eval'", "'unsafe-inline'", "data:", "frame-ancestors *", "base-uri *"} {
		if strings.Contains(hardened, forbidden) {
			t.Errorf("hardened policy must not contain %q: %s", forbidden, hardened)
		}
	}
	for _, required := range []string{"https://app.example.com", "object-src 'none'", "base-uri 'self'", "frame-ancestors 'none'", "form-action 'self'", "upgrade-insecure-requests"} {
		if !strings.Contains(hardened, required) {
			t.Errorf("hardened policy missing %q: %s", required, hardened)
		}
	}
}

func TestComputeHashAndFormats(t *testing.T) {
	for _, algo := range []string{"sha256", "sha384", "sha512"} {
		tok, err := ComputeHashToken([]byte("console.log('ok');"), algo)
		if err != nil || !strings.HasPrefix(tok, "'"+algo+"-") || !strings.HasSuffix(tok, "'") {
			t.Fatalf("unexpected %s hash token %q err=%v", algo, tok, err)
		}
	}
	if _, err := ComputeHashToken([]byte("x"), "md5"); err == nil {
		t.Fatal("expected unsupported algorithm error for md5")
	}
	if !strings.Contains(FormatHeaderConfig("default-src 'self'", "nginx"), "add_header Content-Security-Policy") {
		t.Fatal("nginx export mismatch")
	}
	if !strings.Contains(FormatHeaderConfig("default-src 'self'", "apache"), "Header always set Content-Security-Policy") {
		t.Fatal("apache export mismatch")
	}
	if !strings.Contains(FormatHeaderConfig("default-src 'self'", "headers"), "/*\n  Content-Security-Policy:") {
		t.Fatal("_headers export mismatch")
	}

	rep := Analyze(Parse("script-src 'unsafe-eval'"), Options{Source: "a:b,c.csp"})
	rawJSON, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal([]byte(rawJSON), &decoded); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	gh := FormatGitHub(rep)
	if !strings.Contains(gh, "file=a%3Ab%2Cc.csp") || !strings.Contains(gh, "::error ") {
		t.Fatalf("unexpected GitHub annotation output: %s", gh)
	}
}

func TestParsePrefixAndBypassHosts(t *testing.T) {
	p := Parse("Content-Security-Policy-Report-Only: default-src 'self'; ; report-uri /csp;")
	if len(p.Directives) != 2 || p.Directives[0].Name != "default-src" || p.Directives[1].Name != "report-uri" {
		t.Fatalf("unexpected parsed directives: %+v", p.Directives)
	}
	if !isBypassHost("cdn.jsdelivr.net") || !isBypassHost("https://sub.googleapis.com/api") {
		t.Fatal("expected known bypass hosts to match")
	}
	if isBypassHost("evil-googleapis.com") || isBypassHost("'self'") {
		t.Fatal("unexpected bypass host false positive")
	}
}
