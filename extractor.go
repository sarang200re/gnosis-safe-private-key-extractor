package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Finding represents one candidate record discovered in a backup file.
type Finding struct {
	Source  string `json:"source"`
	Line    int    `json:"line"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Address string `json:"address,omitempty"`
	Valid   bool   `json:"valid"`
	Reason  string `json:"reason,omitempty"`
}

// Extractor scans wallet backup files and validates candidate key material.
// It performs no network access and never writes recovered material to disk.
type Extractor struct {
	validator *MnemonicValidator
	maxBytes  int64
}

// NewExtractor creates an Extractor with an optional mnemonic validator.
func NewExtractor(v *MnemonicValidator, maxBytes int64) *Extractor {
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	return &Extractor{validator: v, maxBytes: maxBytes}
}

// ScanPath walks a file or directory tree under root and returns findings.
func (e *Extractor) ScanPath(root string) ([]Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return e.scanFile(root)
	}
	var findings []Finding
	walkErr := filepath.Walk(root, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		if fi.Size() > e.maxBytes {
			return nil
		}
		part, err := e.scanFile(path)
		if err != nil {
			return nil
		}
		findings = append(findings, part...)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Source != findings[j].Source {
			return findings[i].Source < findings[j].Source
		}
		return findings[i].Line < findings[j].Line
	})
	return findings, nil
}

func (e *Extractor) scanFile(path string) ([]Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return e.scanReader(path, f)
}

func (e *Extractor) scanReader(source string, r io.Reader) ([]Finding, error) {
	var findings []Finding
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		findings = append(findings, e.classifyLine(source, lineNo, line)...)
	}
	if err := scanner.Err(); err != nil {
		return findings, err
	}
	return findings, nil
}

func (e *Extractor) classifyLine(source string, lineNo int, line string) []Finding {
	var out []Finding
	fields := parseFields(line)
	if fields == nil {
		return append(out, Finding{Source: source, Line: lineNo, Kind: "unparsed", Valid: false, Reason: "no recognizable fields"})
	}
	for _, key := range SortedKeys(fields) {
		value := fields[key]
		switch strings.ToLower(key) {
		case "mnemonic", "seed_phrase", "phrase":
			if e.validator == nil {
				out = append(out, Finding{Source: source, Line: lineNo, Kind: "mnemonic", Value: value, Valid: false, Reason: "no wordlist loaded"})
				continue
			}
			if err := e.validator.Validate(value); err != nil {
				out = append(out, Finding{Source: source, Line: lineNo, Kind: "mnemonic", Value: value, Valid: false, Reason: err.Error()})
				continue
			}
			out = append(out, Finding{Source: source, Line: lineNo, Kind: "mnemonic", Value: value, Valid: true})
		case "key", "signing_material", "asset_key":
			raw, err := ValidateHexKey(value)
			if err != nil {
				out = append(out, Finding{Source: source, Line: lineNo, Kind: "key", Value: value, Valid: false, Reason: err.Error()})
				continue
			}
			out = append(out, Finding{Source: source, Line: lineNo, Kind: "key", Value: mask(raw), Valid: true})
		case "address", "safe_address", "owner":
			addr := NormalizeAddress(value)
			if len(addr) != 40 {
				out = append(out, Finding{Source: source, Line: lineNo, Kind: "address", Value: addr, Valid: false, Reason: "expected 40 hex characters"})
				continue
			}
			out = append(out, Finding{Source: source, Line: lineNo, Kind: "address", Value: addr, Valid: true, Address: addr})
		}
	}
	if len(out) == 0 {
		out = append(out, Finding{Source: source, Line: lineNo, Kind: "unknown", Valid: false, Reason: "no supported fields"})
	}
	return out
}

// parseFields accepts JSON objects or key=value pairs on a single line.
func parseFields(line string) map[string]string {
	if strings.HasPrefix(line, "{") {
		var raw map[string]interface{}
		if err := json.Unmarshal([]byte(line), &raw); err == nil {
			out := make(map[string]string, len(raw))
			for k, v := range raw {
				if s, ok := v.(string); ok {
					out[k] = s
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	out := make(map[string]string)
	for _, part := range strings.FieldsFunc(line, func(r rune) bool { return r == ';' || r == ',' }) {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			kv = strings.SplitN(part, ":", 2)
		}
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(strings.Trim(kv[1], "\"'"))
		if k != "" && v != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// mask reveals only the first and last four characters of key material.
func mask(raw []byte) string {
	hexed := fmt.Sprintf("%x", raw)
	if len(hexed) <= 8 {
		return strings.Repeat("*", len(hexed))
	}
	return hexed[:4] + strings.Repeat("*", len(hexed)-8) + hexed[len(hexed)-4:]
}

// Summary aggregates findings for reporting.
type Summary struct {
	Total   int `json:"total"`
	Valid   int `json:"valid"`
	Invalid int `json:"invalid"`
}

// Summarize counts valid and invalid findings.
func Summarize(findings []Finding) Summary {
	s := Summary{Total: len(findings)}
	for _, f := range findings {
		if f.Valid {
			s.Valid++
		} else {
			s.Invalid++
		}
	}
	return s
}

// ErrNoFindings is returned when a scan produced no candidate records.
var ErrNoFindings = errors.New("no candidate records found")
