package jose

import (
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/go-jose/go-jose/v4/json"
)

// TestMLDSA65_SignVerify — fork-level roundtrip. Build a JWS signer
// with an ML-DSA-65 private key, sign a payload, parse the JWS, and
// verify against the corresponding public key.
func TestMLDSA65_SignVerify(t *testing.T) {
	_, priv, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	pub := priv.Public().(*mldsa65.PublicKey)

	signer, err := NewSigner(
		SigningKey{Algorithm: MLDSA65, Key: priv},
		&SignerOptions{ExtraHeaders: map[HeaderKey]interface{}{"url": "https://ca/keychange"}, EmbedJWK: true},
	)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	payload := []byte(`{"hello":"world"}`)
	sig, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Parse back and verify with the public key.
	serialized := sig.FullSerialize()
	parsed, err := ParseSigned(serialized, []SignatureAlgorithm{MLDSA65})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}
	got, err := parsed.Verify(pub)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if string(got) != string(payload) {
		t.Errorf("payload round-trip mismatch: %q vs %q", got, payload)
	}
}

// TestMLDSA65_JWKRoundtrip — ensure kty="AKP" JWKs marshal and
// unmarshal without loss and that Thumbprint is stable.
func TestMLDSA65_JWKRoundtrip(t *testing.T) {
	_, priv, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	pub := priv.Public().(*mldsa65.PublicKey)

	jwk := &JSONWebKey{Key: pub}
	out, err := json.Marshal(jwk)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !contains(out, []byte(`"kty":"AKP"`)) {
		t.Errorf("marshaled JWK missing kty=AKP: %s", out)
	}
	if !contains(out, []byte(`"alg":"ML-DSA-65"`)) {
		t.Errorf("marshaled JWK missing alg=ML-DSA-65: %s", out)
	}

	var back JSONWebKey
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := back.Key.(*mldsa65.PublicKey); !ok {
		t.Fatalf("unmarshal produced wrong type: %T", back.Key)
	}

	// Thumbprint stability: original and round-tripped must hash identically.
	tp1, err := jwk.Thumbprint(0x5)
	if err != nil {
		t.Fatalf("thumbprint 1: %v", err)
	}
	tp2, err := back.Thumbprint(0x5)
	if err != nil {
		t.Fatalf("thumbprint 2: %v", err)
	}
	if string(tp1) != string(tp2) {
		t.Errorf("thumbprint mismatch after JWK roundtrip")
	}
}

func contains(hay, needle []byte) bool {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if string(hay[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}

// TestMLDSA65_RejectsTypedNilKey checks that a typed nil ML-DSA-65 public
// key is refused at verify time, as for the other key types.
func TestMLDSA65_RejectsTypedNilKey(t *testing.T) {
	pub, priv, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	signer, err := NewSigner(SigningKey{Algorithm: MLDSA65, Key: priv}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	var nilKey *mldsa65.PublicKey
	if _, err := obj.Verify(nilKey); err == nil {
		t.Fatal("a typed nil ML-DSA-65 public key verified a signature")
	}
}

// TestMLDSA65_RejectsMalformedJWK checks that an AKP JWK whose key does not
// decode is an error rather than a key.
func TestMLDSA65_RejectsMalformedJWK(t *testing.T) {
	for name, raw := range map[string]string{
		"short pub":  `{"kty":"AKP","alg":"ML-DSA-65","pub":"AAAA"}`,
		"short priv": `{"kty":"AKP","alg":"ML-DSA-65","pub":"AAAA","priv":"AAAA"}`,
		"no pub":     `{"kty":"AKP","alg":"ML-DSA-65"}`,
	} {
		var k JSONWebKey
		if err := json.Unmarshal([]byte(raw), &k); err == nil {
			t.Errorf("%s: parsed as %T", name, k.Key)
		}
	}
}
