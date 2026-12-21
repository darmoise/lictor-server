// Package token implements the Lictor license token (protocol version 1).
//
// token = b64u(payload) + "." + b64u(signature), without padding. The
// signature is Ed25519 over the ASCII bytes "lictor.v1." + <payload segment>.
package token

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ProtocolVersion is the supported protocol version (see protocol/VERSION).
const ProtocolVersion = 1

const sigPrefix = "lictor.v1."

// Payload is the signed token body. Field order is the wire order.
type Payload struct {
	V       int    `json:"v"`
	LID     string `json:"lid"`
	Product string `json:"product"`
	Dev     string `json:"dev"`
	IAT     int64  `json:"iat"`
	EXP     int64  `json:"exp"`
}

// Verification errors. Their names are used as "error" values in test-vectors.json.
var (
	ErrMalformed   = errors.New("malformed")
	ErrSignature   = errors.New("bad_signature")
	ErrVersion     = errors.New("unsupported_version")
	ErrProduct     = errors.New("product_mismatch")
	ErrDevice      = errors.New("device_mismatch")
	ErrExpired     = errors.New("expired")
	b64            = base64.RawURLEncoding
	errBadKeyBytes = errors.New("invalid key")
)

// B64 encodes bytes as base64url without padding.
func B64(b []byte) string { return b64.EncodeToString(b) }

// DecodeB64 decodes strict base64url without padding.
func DecodeB64(s string) ([]byte, error) { return b64.Strict().DecodeString(s) }

// KID returns hex(sha256(pub)[:8]).
func KID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// Sign produces a token for p.
func Sign(priv ed25519.PrivateKey, p Payload) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errBadKeyBytes
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	seg := B64(raw)
	sig := ed25519.Sign(priv, []byte(sigPrefix+seg))
	return seg + "." + B64(sig), nil
}

// Verify checks the structure, the signature and the version. The signature is
// checked over the received payload segment; the JSON is never re-serialized.
// Expiry, product and device are checked separately by Validate.
func Verify(pub ed25519.PublicKey, tok string) (Payload, error) {
	var p Payload
	seg, sigSeg, ok := strings.Cut(tok, ".")
	if !ok || seg == "" || strings.Contains(sigSeg, ".") {
		return p, ErrMalformed
	}
	raw, err := DecodeB64(seg)
	if err != nil {
		return p, ErrMalformed
	}
	sig, err := DecodeB64(sigSeg)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return p, ErrMalformed
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte(sigPrefix+seg), sig) {
		return p, ErrSignature
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return Payload{}, ErrMalformed
	}
	if p.V != ProtocolVersion {
		return p, ErrVersion
	}
	return p, nil
}

// Validate checks product, device key (b64u) and expiry against now.
func Validate(p Payload, product, dev string, now time.Time) error {
	if p.Product != product {
		return ErrProduct
	}
	if p.Dev != dev {
		return ErrDevice
	}
	if p.EXP <= now.Unix() {
		return ErrExpired
	}
	return nil
}
