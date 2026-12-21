package token

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "regenerate ../../protocol/test-vectors.json")

const vectorsPath = "../../protocol/test-vectors.json"

type vectorFile struct {
	ProtocolVersion int    `json:"protocol_version"`
	Description     string `json:"description"`
	SeedBase64      string `json:"seed_base64"`
	PublicKeyBase64 string `json:"public_key_base64"`
	KID             string `json:"kid"`
	Valid           []struct {
		Name          string  `json:"name"`
		Payload       Payload `json:"payload"`
		Token         string  `json:"token"`
		ExpectProduct string  `json:"expect_product"`
		ExpectDev     string  `json:"expect_dev"`
		Now           int64   `json:"now"`
	} `json:"valid"`
	ActivationCodes []struct {
		Input      string  `json:"input"`
		Normalized *string `json:"normalized"`
	} `json:"activation_codes"`
	ReclaimProofs []reclaimVector `json:"reclaim_proofs"`
	Invalid       []struct {
		Name          string `json:"name"`
		Token         string `json:"token"`
		ExpectProduct string `json:"expect_product"`
		ExpectDev     string `json:"expect_dev"`
		Now           int64  `json:"now"`
		Error         string `json:"error"`
	} `json:"invalid"`
}

type reclaimVector struct {
	Name         string `json:"name"`
	Algorithm    string `json:"algorithm"`
	DevicePubkey string `json:"device_pubkey"`
	Token        string `json:"token"`
	TS           int64  `json:"ts"`
	Now          int64  `json:"now"`
	Proof        string `json:"proof"`
	Message      string `json:"message"`
	Valid        bool   `json:"valid"`
}

func fixedKey() ed25519.PrivateKey {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestSignVerifyRoundTrip(t *testing.T) {
	priv := fixedKey()
	pub := priv.Public().(ed25519.PublicKey)
	p := Payload{V: 1, LID: "11111111-2222-4333-8444-555555555555", Product: "premium", Dev: "AQID", IAT: 100, EXP: 200}
	tok, err := Sign(priv, p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(pub, tok)
	if err != nil || got != p {
		t.Fatalf("verify: %v %+v", err, got)
	}
	if err := Validate(got, "premium", "AQID", time.Unix(150, 0)); err != nil {
		t.Fatal(err)
	}
	if err := Validate(got, "premium", "AQID", time.Unix(200, 0)); err != ErrExpired {
		t.Fatalf("want expired, got %v", err)
	}
	if !strings.HasPrefix(tok, B64([]byte(`{"v":1,"lid":"`))) {
		t.Fatal("payload field order or spacing changed")
	}
}

func vectors(t *testing.T) vectorFile {
	t.Helper()
	b, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVectors(t *testing.T) {
	v := vectors(t)
	if v.ProtocolVersion != ProtocolVersion {
		t.Fatalf("protocol_version %d", v.ProtocolVersion)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(v.PublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.PublicKey(pubBytes)
	if KID(pub) != v.KID {
		t.Fatalf("kid %s != %s", KID(pub), v.KID)
	}
	seed, _ := base64.StdEncoding.DecodeString(v.SeedBase64)
	if !ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("seed does not match public key")
	}
	if len(v.Valid) == 0 || len(v.Invalid) < 8 {
		t.Fatal("vectors incomplete")
	}
	for _, c := range v.Valid {
		if k, err := DecodeB64(c.Payload.Dev); err != nil || ParseDeviceKey(k) != nil {
			t.Errorf("%s: dev is not a valid device key", c.Name)
		}
		p, err := Verify(pub, c.Token)
		if err == nil {
			err = Validate(p, c.ExpectProduct, c.ExpectDev, time.Unix(c.Now, 0))
		}
		if err != nil || p != c.Payload {
			t.Errorf("%s: %v", c.Name, err)
		}
		// Signing is deterministic: the real code must reproduce the vector.
		again, _ := Sign(ed25519.NewKeyFromSeed(seed), c.Payload)
		if again != c.Token {
			t.Errorf("%s: token is not reproducible", c.Name)
		}
	}
	for _, c := range v.Invalid {
		p, err := Verify(pub, c.Token)
		if err == nil {
			err = Validate(p, c.ExpectProduct, c.ExpectDev, time.Unix(c.Now, 0))
		}
		if err == nil || err.Error() != c.Error {
			t.Errorf("%s: want %s, got %v", c.Name, c.Error, err)
		}
	}
}

func TestReclaimVectors(t *testing.T) {
	v := vectors(t)
	if len(v.ReclaimProofs) < 8 {
		t.Fatalf("reclaim_proofs incomplete: %d", len(v.ReclaimProofs))
	}
	seen := map[string]bool{}
	for _, c := range v.ReclaimProofs {
		key, err := DecodeB64(c.DevicePubkey)
		if err != nil || ParseDeviceKey(key) != nil {
			t.Fatalf("%s: bad key: %v", c.Name, err)
		}
		sig, err := DecodeB64(c.Proof)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if want := "lictor.reclaim.v1." + c.Token + "." + strconv.FormatInt(c.TS, 10); string(ReclaimMessage(c.Token, c.TS)) != want || c.Message != want {
			t.Errorf("%s: message %q does not match the documented construction %q", c.Name, c.Message, want)
		}
		skew := c.Now - c.TS
		got := skew <= 300 && skew >= -300 && VerifyDeviceProof(key, ReclaimMessage(c.Token, c.TS), sig)
		if got != c.Valid {
			t.Errorf("%s: valid=%v, want %v", c.Name, got, c.Valid)
		}
		seen[c.Algorithm+fmt.Sprint(c.Valid)] = true
	}
	for _, k := range []string{"ecdsa-p256true", "ecdsa-p256false", "ed25519true", "ed25519false"} {
		if !seen[k] {
			t.Errorf("no vector for %s", k)
		}
	}
}

func TestDeviceKeyFormats(t *testing.T) {
	ed := make([]byte, 32)
	if err := ParseDeviceKey(ed); err != nil {
		t.Fatal(err)
	}
	p := privP256(7)
	pub, _ := p.PublicKey.Bytes()
	if err := ParseDeviceKey(pub); err != nil {
		t.Fatal(err)
	}
	off := append([]byte(nil), pub...)
	off[40] ^= 1 // off the curve
	compressed := append([]byte{2}, pub[1:33]...)
	for name, k := range map[string][]byte{"off curve": off, "compressed": compressed, "short": pub[:20], "empty": nil, "wrong prefix": append([]byte{3}, pub[1:]...)} {
		if ParseDeviceKey(k) == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}

func privP256(n byte) *ecdsa.PrivateKey {
	d := make([]byte, 32)
	d[31], d[0] = n, 1
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		panic(err)
	}
	return k
}

// TestGenerateVectors rewrites test-vectors.json: go test ./internal/token -run Generate -update
func TestGenerateVectors(t *testing.T) {
	if !*update {
		t.Skip("run with -update to regenerate")
	}
	priv := fixedKey()
	pub := priv.Public().(ed25519.PublicKey)
	// Device keys in the vectors use the real formats: raw Ed25519 and an uncompressed P-256 point.
	dev := B64(ed25519.NewKeyFromSeed(bytesOf(0x50, 32)).Public().(ed25519.PublicKey))
	otherDev := B64(ed25519.NewKeyFromSeed(bytesOf(0x51, 32)).Public().(ed25519.PublicKey))
	p256Pub, _ := privP256(11).PublicKey.Bytes()
	const now = int64(1700000100)
	base := Payload{V: 1, LID: "0b5e7a52-6a0b-4e0a-9d3c-1c2b3a4d5e6f", Product: "premium", Dev: dev, IAT: 1700000000, EXP: 1702592000}
	mk := func(p Payload) string { s, _ := Sign(priv, p); return s }
	resign := func(mut func(*Payload)) string { p := base; mut(&p); return mk(p) }

	good := mk(base)
	seg, sig, _ := strings.Cut(good, ".")
	raw, _ := DecodeB64(seg)
	swap := func(old, repl string) string {
		return B64([]byte(strings.Replace(string(raw), old, repl, 1))) + "." + sig
	}
	flipped := []byte(sig)
	if flipped[0] == 'A' {
		flipped[0] = 'B'
	} else {
		flipped[0] = 'A'
	}

	var f vectorFile
	f.ProtocolVersion = ProtocolVersion
	f.Description = "Lictor protocol test vectors. Signature input is the ASCII string 'lictor.v1.' + payload segment. Verification order: structure, signature, v, product, dev, exp."
	seed := priv.Seed()
	f.SeedBase64 = base64.StdEncoding.EncodeToString(seed)
	f.PublicKeyBase64 = base64.StdEncoding.EncodeToString(pub)
	f.KID = KID(pub)
	f.Valid = append(f.Valid, struct {
		Name          string  `json:"name"`
		Payload       Payload `json:"payload"`
		Token         string  `json:"token"`
		ExpectProduct string  `json:"expect_product"`
		ExpectDev     string  `json:"expect_dev"`
		Now           int64   `json:"now"`
	}{"basic", base, good, "premium", dev, now})
	p2 := base
	p2.Product, p2.Dev, p2.IAT, p2.EXP = "pro_plus", B64(p256Pub), 1700500000, 1703092000
	f.Valid = append(f.Valid, struct {
		Name          string  `json:"name"`
		Payload       Payload `json:"payload"`
		Token         string  `json:"token"`
		ExpectProduct string  `json:"expect_product"`
		ExpectDev     string  `json:"expect_dev"`
		Now           int64   `json:"now"`
	}{"other_product_and_p256_device", p2, mk(p2), "pro_plus", B64(p256Pub), 1700500100})

	add := func(name, tok, product, d string, at int64, errName string) {
		f.Invalid = append(f.Invalid, struct {
			Name          string `json:"name"`
			Token         string `json:"token"`
			ExpectProduct string `json:"expect_product"`
			ExpectDev     string `json:"expect_dev"`
			Now           int64  `json:"now"`
			Error         string `json:"error"`
		}{name, tok, product, d, at, errName})
	}
	add("corrupted_signature", seg+"."+string(flipped), "premium", dev, now, "bad_signature")
	add("tampered_dev_not_resigned", swap(dev, otherDev), "premium", dev, now, "bad_signature")
	add("tampered_product_not_resigned", swap(`"premium"`, `"pro_plus"`), "premium", dev, now, "bad_signature")
	add("tampered_version_not_resigned", swap(`"v":1`, `"v":2`), "premium", dev, now, "bad_signature")
	add("truncated_token", good[:len(good)-20], "premium", dev, now, "malformed")
	add("payload_only", seg, "premium", dev, now, "malformed")
	add("garbage_base64", "!!!not-base64!!!.@@@", "premium", dev, now, "malformed")
	add("too_many_segments", good+".AAAA", "premium", dev, now, "malformed")
	add("padded_base64", seg+"=."+sig, "premium", dev, now, "malformed")
	add("signed_unsupported_version", resign(func(p *Payload) { p.V = 2 }), "premium", dev, now, "unsupported_version")
	add("signed_for_other_product", resign(func(p *Payload) { p.Product = "pro_plus" }), "premium", dev, now, "product_mismatch")
	add("signed_for_other_device", resign(func(p *Payload) { p.Dev = otherDev }), "premium", dev, now, "device_mismatch")
	add("expired", good, "premium", dev, base.EXP+1, "expired")
	add("expires_exactly_now", good, "premium", dev, base.EXP, "expired")

	nilStr := (*string)(nil)
	str := func(x string) *string { return &x }
	for _, c := range []struct {
		in   string
		want *string
	}{
		{"k7f3-q9xm", str("K7F3Q9XM")}, {" K7F3 Q9XM ", str("K7F3Q9XM")}, {"K7F3-Q9XM", str("K7F3Q9XM")},
		{"O0O0-1I1L", str("00001111")}, {"K7F3-Q9X", nilStr}, {"K7F3-Q9XU", nilStr}, {"K7F3-Q9X!", nilStr},
		{"K7F3-Q9XMM", nilStr}, {"", nilStr},
	} {
		f.ActivationCodes = append(f.ActivationCodes, struct {
			Input      string  `json:"input"`
			Normalized *string `json:"normalized"`
		}{c.in, c.want})
	}

	// Reclaim proofs: Ed25519 is deterministic, ECDSA signatures are fixed once here.
	const rnow = int64(1700000100)
	edPriv := ed25519.NewKeyFromSeed(bytesOf(0x40, 32))
	edDevKey := edPriv.Public().(ed25519.PublicKey)
	ecPriv := privP256(9)
	ecPub, _ := ecPriv.PublicKey.Bytes()
	otherEc := privP256(10)
	otherEd := ed25519.NewKeyFromSeed(bytesOf(0x41, 32))
	signEC := func(k *ecdsa.PrivateKey, tok string, ts int64) string {
		h := sha256.Sum256(ReclaimMessage(tok, ts))
		sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return B64(sig)
	}
	signEd := func(k ed25519.PrivateKey, tok string, ts int64) string {
		return B64(ed25519.Sign(k, ReclaimMessage(tok, ts)))
	}
	tokFor := func(devKey []byte) string {
		p := base
		p.Dev = B64(devKey)
		s, _ := Sign(priv, p)
		return s
	}
	ecTok, edTok := tokFor(ecPub), tokFor(edDevKey)
	otherTok := mk(base)
	add2 := func(name, alg string, key []byte, tok string, ts int64, proof string, valid bool) {
		f.ReclaimProofs = append(f.ReclaimProofs, reclaimVector{name, alg, B64(key), tok, ts, rnow, proof, string(ReclaimMessage(tok, ts)), valid})
	}
	add2("ecdsa_valid", "ecdsa-p256", ecPub, ecTok, rnow, signEC(ecPriv, ecTok, rnow), true)
	add2("ecdsa_valid_5min_edge", "ecdsa-p256", ecPub, ecTok, rnow-300, signEC(ecPriv, ecTok, rnow-300), true)
	add2("ecdsa_other_key", "ecdsa-p256", ecPub, ecTok, rnow, signEC(otherEc, ecTok, rnow), false)
	add2("ecdsa_other_token", "ecdsa-p256", ecPub, ecTok, rnow, signEC(ecPriv, otherTok, rnow), false)
	add2("ecdsa_stale_ts", "ecdsa-p256", ecPub, ecTok, rnow-301, signEC(ecPriv, ecTok, rnow-301), false)
	add2("ed25519_valid", "ed25519", edDevKey, edTok, rnow, signEd(edPriv, edTok, rnow), true)
	add2("ed25519_valid_future_edge", "ed25519", edDevKey, edTok, rnow+300, signEd(edPriv, edTok, rnow+300), true)
	add2("ed25519_other_key", "ed25519", edDevKey, edTok, rnow, signEd(otherEd, edTok, rnow), false)
	add2("ed25519_other_token", "ed25519", edDevKey, edTok, rnow, signEd(edPriv, otherTok, rnow), false)
	add2("ed25519_future_ts", "ed25519", edDevKey, edTok, rnow+301, signEd(edPriv, edTok, rnow+301), false)

	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorsPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func bytesOf(v byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = v
	}
	return b
}

func TestProtocolVersionFile(t *testing.T) {
	b, err := os.ReadFile("../../protocol/VERSION")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(b)) != "1" {
		t.Fatalf("protocol/VERSION = %q, code supports %d", b, ProtocolVersion)
	}
}
