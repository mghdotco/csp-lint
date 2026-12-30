package csp

import "strings"

// Directive represents one Content-Security-Policy directive and its source expressions.
type Directive struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

// Policy represents a parsed CSP header along with duplicate directives spotted during parsing.
type Policy struct {
	Raw        string              `json:"raw"`
	Directives []Directive         `json:"directives"`
	ByName     map[string][]string `json:"-"`
	Duplicates []string            `json:"duplicates,omitempty"`
}

// Parse decodes a CSP header string (or strips a leading "Content-Security-Policy:" prefix).
func Parse(raw string) Policy {
	cleaned := strings.TrimSpace(raw)
	if idx := strings.IndexByte(cleaned, ':'); idx > 0 {
		prefix := strings.ToLower(strings.TrimSpace(cleaned[:idx]))
		if prefix == "content-security-policy" || prefix == "content-security-policy-report-only" {
			cleaned = strings.TrimSpace(cleaned[idx+1:])
		}
	}

	p := Policy{
		Raw:    cleaned,
		ByName: map[string][]string{},
	}

	for _, chunk := range strings.Split(cleaned, ";") {
		entry := strings.TrimSpace(chunk)
		if entry == "" {
			continue
		}
		fields := strings.Fields(entry)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		values := fields[1:]

		if _, exists := p.ByName[name]; exists {
			p.Duplicates = append(p.Duplicates, name)
			continue // Per CSP spec, browsers ignore duplicate directive names.
		}
		p.ByName[name] = values
		p.Directives = append(p.Directives, Directive{Name: name, Values: values})
	}
	return p
}

// Effective returns the active source expressions for a directive, falling back to default-src when appropriate.
func (p Policy) Effective(directive string) (values []string, source string) {
	if v, ok := p.ByName[directive]; ok {
		return v, directive
	}
	// Directives that do NOT fall back to default-src per CSP Level 3.
	switch directive {
	case "base-uri", "form-action", "frame-ancestors", "plugin-types", "sandbox", "report-uri", "report-to", "upgrade-insecure-requests":
		return nil, ""
	}
	if v, ok := p.ByName["default-src"]; ok {
		return v, "default-src"
	}
	return nil, ""
}

// HasToken returns true if values contains token (case-insensitive).
func HasToken(values []string, token string) bool {
	low := strings.ToLower(token)
	for _, v := range values {
		if strings.ToLower(v) == low {
			return true
		}
	}
	return false
}

// HasNonceOrHash returns true if a directive list contains a valid nonce or hash source.
func HasNonceOrHash(values []string) bool {
	for _, v := range values {
		low := strings.ToLower(v)
		if strings.HasPrefix(low, "'nonce-") && strings.HasSuffix(low, "'") {
			return true
		}
		if (strings.HasPrefix(low, "'sha256-") || strings.HasPrefix(low, "'sha384-") || strings.HasPrefix(low, "'sha512-")) && strings.HasSuffix(low, "'") {
			return true
		}
	}
	return false
}
