package csp

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FormatText prints human-readable audit diagnostics.
func FormatText(r Report) string {
	status := "PASS"
	if !r.Valid {
		status = "FAIL"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s — score %d/100 (%s) | %d error(s), %d warning(s), %d info\n",
		status, r.Source, r.Score, r.Grade, r.Errors, r.Warnings, r.Info)
	for _, f := range r.Findings {
		dir := f.Directive
		if dir == "" {
			dir = "(policy)"
		}
		fmt.Fprintf(&b, "  %-7s %-24s %s [%s]\n", f.Severity, dir, f.Message, f.Rule)
		fmt.Fprintf(&b, "          fix: %s\n", f.Fix)
	}
	return strings.TrimRight(b.String(), "\n")
}

// FormatJSON encodes the report as formatted JSON.
func FormatJSON(r Report) (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	return string(b), err
}

// FormatGitHub prints GitHub Actions workflow annotations.
func FormatGitHub(r Report) string {
	escProp := func(s string) string {
		s = strings.ReplaceAll(s, "%", "%25")
		s = strings.ReplaceAll(s, "\r", "%0D")
		s = strings.ReplaceAll(s, "\n", "%0A")
		s = strings.ReplaceAll(s, ":", "%3A")
		return strings.ReplaceAll(s, ",", "%2C")
	}
	escVal := func(s string) string {
		s = strings.ReplaceAll(s, "%", "%25")
		s = strings.ReplaceAll(s, "\r", "%0D")
		return strings.ReplaceAll(s, "\n", "%0A")
	}
	file := escProp(r.Source)
	var lines []string
	for _, f := range r.Findings {
		level := string(f.Severity)
		if level == "info" {
			level = "notice"
		}
		lines = append(lines, fmt.Sprintf("::%s file=%s::%s", level, file, escVal(fmt.Sprintf("[%s] %s — %s", f.Rule, f.Message, f.Fix))))
	}
	return strings.Join(lines, "\n")
}

// FormatHeaderConfig renders a policy string for nginx, apache, or Netlify/Cloudflare _headers.
func FormatHeaderConfig(policy, target string) string {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "nginx":
		return fmt.Sprintf(`add_header Content-Security-Policy "%s" always;`, policy)
	case "apache", "htaccess":
		return fmt.Sprintf(`Header always set Content-Security-Policy "%s"`, policy)
	case "headers":
		return fmt.Sprintf("/*\n  Content-Security-Policy: %s", policy)
	default:
		return policy
	}
}
