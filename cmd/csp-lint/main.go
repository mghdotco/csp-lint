package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mghdotco/csp-lint/internal/csp"
)

const version = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		printHelp()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "lint":
		os.Exit(cmdLint(os.Args[2:]))
	case "hash":
		os.Exit(cmdHash(os.Args[2:]))
	case "harden":
		os.Exit(cmdHarden(os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("csp-lint v%s\n", version)
	case "help", "-h", "--help":
		printHelp()
	default:
		// Default shorthand: `csp-lint [flags] <file | ->`
		os.Exit(cmdLint(os.Args[1:]))
	}
}

func printHelp() {
	fmt.Printf(`csp-lint v%s — Zero-dependency Content-Security-Policy (CSP Level 3) linter & hash helper.

Usage:
  csp-lint [lint] [options] <file | ->
  csp-lint hash [--algo sha256|sha384|sha512] <file | ->
  csp-lint harden [--target raw|nginx|apache|headers] [file | -]

Options (lint):
  --format <text|json|github>  Output format (default: text)
  --meta                       Check caveats for <meta http-equiv> CSP delivery
  --strict                     Exit 1 on warnings as well as errors
  --fail-below <score>         Exit 1 if score is below threshold (0-100)

Built by MGH.CO — https://mghdotco.ir
`, version)
}

func readInput(target string) (string, []byte, error) {
	if target == "-" {
		b, err := io.ReadAll(os.Stdin)
		return "stdin", b, err
	}
	b, err := os.ReadFile(target)
	return target, b, err
}

func cmdLint(args []string) int {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	format := fs.String("format", "text", "Output format: text, json, github")
	meta := fs.Bool("meta", false, "Flag directives ignored in <meta> CSP tags")
	strict := fs.Bool("strict", false, "Fail on warnings")
	failBelow := fs.Int("fail-below", -1, "Fail if score < threshold")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Error: provide a CSP file path or '-' for stdin")
		return 2
	}
	src, data, err := readInput(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", src, err)
		return 2
	}
	rep := csp.Analyze(csp.Parse(string(data)), csp.Options{
		Source:   src,
		MetaMode: *meta,
		Strict:   *strict,
	})

	switch strings.ToLower(*format) {
	case "text":
		fmt.Println(csp.FormatText(rep))
	case "json":
		out, err := csp.FormatJSON(rep)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		fmt.Println(out)
	case "github":
		if out := csp.FormatGitHub(rep); out != "" {
			fmt.Println(out)
		}
	default:
		fmt.Fprintf(os.Stderr, "Error: unsupported format %q (expected text, json, or github)\n", *format)
		return 2
	}

	if *failBelow >= 0 && rep.Score < *failBelow {
		return 1
	}
	if !rep.Valid {
		return 1
	}
	return 0
}

func cmdHash(args []string) int {
	fs := flag.NewFlagSet("hash", flag.ContinueOnError)
	algo := fs.String("algo", "sha256", "Hash algorithm: sha256, sha384, sha512")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Error: provide a script/style file path or '-' for stdin")
		return 2
	}
	src, data, err := readInput(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", src, err)
		return 2
	}
	tok, err := csp.ComputeHashToken(data, *algo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 2
	}
	fmt.Println(tok)
	return 0
}

func cmdHarden(args []string) int {
	fs := flag.NewFlagSet("harden", flag.ContinueOnError)
	target := fs.String("target", "raw", "Export format: raw, nginx, apache, headers")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var raw string
	if fs.NArg() >= 1 {
		src, data, err := readInput(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", src, err)
			return 2
		}
		raw = string(data)
	}
	suggested := csp.SuggestHardened(csp.Parse(raw))
	fmt.Println(csp.FormatHeaderConfig(suggested, *target))
	return 0
}
