package token

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"strconv"
)

// ReclaimPrefix starts the message signed by a device to reclaim its slot.
const ReclaimPrefix = "lictor.reclaim.v1."

// ErrDeviceKey is returned for device public keys of an unsupported format.
var ErrDeviceKey = errors.New("device_pubkey must be a 65-byte uncompressed P-256 point or a 32-byte Ed25519 key")

// ParseDeviceKey checks the device public key format: an uncompressed P-256
// point (65 bytes, 0x04 prefix, on the curve) or a raw 32-byte Ed25519 key.
func ParseDeviceKey(b []byte) error {
	switch len(b) {
	case ed25519.PublicKeySize:
		return nil
	case 65:
		if b[0] != 4 {
			return ErrDeviceKey
		}
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b); err != nil {
			return ErrDeviceKey
		}
		return nil
	}
	return ErrDeviceKey
}

// ReclaimMessage builds the signed message: prefix + token + "." + decimal ts.
func ReclaimMessage(tok string, ts int64) []byte {
	return []byte(ReclaimPrefix + tok + "." + strconv.FormatInt(ts, 10))
}

// VerifyDeviceProof verifies a signature made by the device key over msg:
// ECDSA P-256 (ASN.1 DER, SHA-256) for 65-byte keys, Ed25519 for 32-byte keys.
func VerifyDeviceProof(devPub, msg, sig []byte) bool {
	switch len(devPub) {
	case ed25519.PublicKeySize:
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(devPub, msg, sig)
	case 65:
		pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), devPub)
		if err != nil {
			return false
		}
		h := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(pk, h[:], sig)
	}
	return false
}
