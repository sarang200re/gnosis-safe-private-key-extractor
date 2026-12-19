package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

const usageText = `gnosis-safe-private - offline Gnosis Safe backup scanner

Usage:
  gnosis-safe-private scan [--wordlist FILE] [--json] PATH
  gnosis-safe-private validate [--wordlist FILE] PHRASE
  gnosis-safe-private version

All operations run offline. No key material is ever transmitted.
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr *os.File) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return fmt.Errorf("missing subcommand")
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout)
	case "validate":
		return runValidate(args[1:], stdout)
	case "version":
		fmt.Fprintln(stdout, "gnosis-safe-private v1.0.0")
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return nil
	default:
		fmt.Fprint(stderr, usageText)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func runScan(args []string, stdout *os.File) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	wordlist := fs.String("wordlist", "", "path to newline separated BIP39 wordlist")
	asJSON := fs.Bool("json", false, "emit findings as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("scan requires exactly one PATH argument")
	}
	validator, err := loadValidator(*wordlist)
	if err != nil {
		return err
	}
	ext := NewExtractor(validator, 0)
	findings, err := ext.ScanPath(fs.Arg(0))
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(findings)
	}
	sum := Summarize(findings)
	for _, f := range findings {
		status := "ok"
		if !f.Valid {
			status = "invalid"
		}
		fmt.Fprintf(stdout, "%s:%d %s %s %s", f.Source, f.Line, f.Kind, status, f.Value)
		if f.Reason != "" {
			fmt.Fprintf(stdout, " (%s)", f.Reason)
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintf(stdout, "total=%d valid=%d invalid=%d\n", sum.Total, sum.Valid, sum.Invalid)
	return nil
}

func runValidate(args []string, stdout *os.File) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	wordlist := fs.String("wordlist", "", "path to newline separated BIP39 wordlist")
	if err := fs.Parse(args); err != nil {
		return err
	}
	phrase := strings.Join(fs.Args(), " ")
	if phrase == "" {
		return fmt.Errorf("validate requires a PHRASE argument")
	}
	validator, err := loadValidator(*wordlist)
	if err != nil {
		return err
	}
	if err := validator.Validate(phrase); err != nil {
		fmt.Fprintln(stdout, "invalid:", err)
		return nil
	}
	fmt.Fprintln(stdout, "valid mnemonic")
	return nil
}

func loadValidator(path string) (*MnemonicValidator, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return NewMnemonicValidator(string(data))
}
