package api

import (
	"crypto/rand"
	"strings"
)

// Activation codes are 8 Crockford base32 characters (40 random bits), shown as XXXX-XXXX.
const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewActivationCode returns a fresh random code such as "K7F3Q9XM".
func NewActivationCode() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	out := make([]byte, 8)
	for i, v := range b {
		out[i] = codeAlphabet[v&31]
	}
	return string(out), nil
}

// NormalizeCode canonicalizes user input: it ignores case, spaces and dashes and
// maps the look-alikes O to 0 and I, L to 1. The second result is false when the
// input is not a valid 8-character code.
func NormalizeCode(s string) (string, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch r {
		case ' ', '-':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if r > 127 || !strings.ContainsRune(codeAlphabet, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	if b.Len() != 8 {
		return "", false
	}
	return b.String(), true
}

// FormatCode renders a normalized code as XXXX-XXXX.
func FormatCode(c string) string {
	if len(c) != 8 {
		return c
	}
	return c[:4] + "-" + c[4:]
}
