package main

import (
	"strings"
	"testing"
)

func TestValidateHexKey(t *testing.T) {
	good := "0x" + strings.Repeat("ab", 32)
	raw, err := ValidateHexKey(good)
	if err != nil {
		t.Fatalf("expected valid key, got %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(raw))
	}
	if _, err := ValidateHexKey("0x" + strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected all-zero key to be rejected")
	}
	if _, err := ValidateHexKey("0x1234"); err == nil {
		t.Fatal("expected short key to be rejected")
	}
}

func TestExtractorScanReader(t *testing.T) {
	wordlist := "alpha\nbravo\ncharlie\ndelta\necho\nfoxtrot\ngolf\nhotel\nindia\njuliet\nkilo\nlima\n"
	validator, err := NewMnemonicValidator(wordlist)
	if err != nil {
		t.Fatalf("validator setup failed: %v", err)
	}
	addr := "0x" + strings.Repeat("1", 40)
	input := strings.Join([]string{
		"key=0x" + strings.Repeat("cd", 32),
		"address=" + addr,
		"mnemonic=alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima",
	}, "\n")
	ext := NewExtractor(validator, 0)
	findings, err := ext.scanReader("backup.txt", strings.NewReader(input))
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(findings))
	}
	sum := Summarize(findings)
	if sum.Valid != 2 {
		t.Fatalf("expected 2 valid findings, got %d", sum.Valid)
	}
	if sum.Invalid != 1 {
		t.Fatalf("expected 1 invalid finding, got %d", sum.Invalid)
	}
	for _, f := range findings {
		if f.Kind == "key" && strings.Contains(f.Value, "cdcdcdcd") {
			t.Fatal("key material must be masked in findings")
		}
	}
}
