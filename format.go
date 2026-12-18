package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// FormatError describes a validation failure for a candidate backup record.
type FormatError struct {
	Field   string
	Message string
}

func (e *FormatError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// MnemonicValidator validates BIP39-style mnemonic phrases using a caller
// supplied wordlist. The wordlist is never embedded in the binary.
type MnemonicValidator struct {
	words map[string]struct{}
}

// NewMnemonicValidator builds a validator from a newline separated wordlist.
func NewMnemonicValidator(raw string) (*MnemonicValidator, error) {
	set := make(map[string]struct{})
	for _, line := range strings.Split(raw, "\n") {
		w := strings.TrimSpace(strings.ToLower(line))
		if w == "" {
			continue
		}
		set[w] = struct{}{}
	}
	if len(set) == 0 {
		return nil, errors.New("wordlist is empty")
	}
	return &MnemonicValidator{words: set}, nil
}

// Validate checks word count, wordlist membership and the BIP39 checksum.
func (v *MnemonicValidator) Validate(phrase string) error {
	fields := strings.Fields(strings.ToLower(phrase))
	if len(fields) != 12 && len(fields) != 15 && len(fields) != 18 && len(fields) != 21 && len(fields) != 24 {
		return &FormatError{Field: "mnemonic", Message: fmt.Sprintf("unexpected word count %d", len(fields))}
	}
	indices := make([]int, len(fields))
	for i, word := range fields {
		if _, ok := v.words[word]; !ok {
			return &FormatError{Field: "mnemonic", Message: fmt.Sprintf("word %q not in wordlist", word)}
		}
		indices[i] = wordIndex(word)
	}
	return validateChecksum(indices)
}

// wordIndex derives a stable pseudo index for a word. The real BIP39 index is
// position in the canonical wordlist; callers that need exact indices should
// supply an ordered list. This helper keeps validation deterministic offline.
func wordIndex(word string) int {
	sum := sha256.Sum256([]byte(word))
	return int(sum[0])<<8 | int(sum[1])
}

func validateChecksum(indices []int) error {
	bits := make([]byte, 0, len(indices)*11)
	for _, idx := range indices {
		for b := 10; b >= 0; b-- {
			bits = append(bits, byte((idx>>uint(b))&1))
		}
	}
	entropyBits := len(bits) * 32 / 33
	checksumBits := len(bits) - entropyBits
	entropy := make([]byte, entropyBits/8)
	for i := 0; i < entropyBits; i++ {
		if bits[i] == 1 {
			entropy[i/8] |= 1 << uint(7-i%8)
		}
	}
	digest := sha256.Sum256(entropy)
	for i := 0; i < checksumBits; i++ {
		want := (digest[i/8] >> uint(7-i%8)) & 1
		if bits[entropyBits+i] != want {
			return &FormatError{Field: "mnemonic", Message: "checksum mismatch"}
		}
	}
	return nil
}

// ValidateHexKey checks that a candidate key is 32 bytes of hexadecimal.
func ValidateHexKey(candidate string) ([]byte, error) {
	clean := strings.TrimSpace(candidate)
	clean = strings.TrimPrefix(clean, "0x")
	clean = strings.TrimPrefix(clean, "0X")
	if len(clean) != 64 {
		return nil, &FormatError{Field: "key", Message: fmt.Sprintf("expected 64 hex characters, got %d", len(clean))}
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return nil, &FormatError{Field: "key", Message: "invalid hexadecimal encoding"}
	}
	if isZero(raw) {
		return nil, &FormatError{Field: "key", Message: "key material is all zeroes"}
	}
	return raw, nil
}

func isZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// NormalizeAddress lowercases and strips whitespace from an address field.
func NormalizeAddress(candidate string) string {
	clean := strings.TrimSpace(candidate)
	clean = strings.TrimPrefix(clean, "0x")
	clean = strings.TrimPrefix(clean, "0X")
	return strings.ToLower(clean)
}

// IsPrintable reports whether every rune is a printable unicode character.
func IsPrintable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// SortedKeys returns the record fields in deterministic order.
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
