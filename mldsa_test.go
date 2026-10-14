package jose

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4/json"
)

var mldsaTestCases = []struct {
	alg    SignatureAlgorithm
	params mldsa.Parameters
}{
	{MLDSA44, mldsa.MLDSA44()},
	{MLDSA65, mldsa.MLDSA65()},
	{MLDSA87, mldsa.MLDSA87()},
}

// TestMLDSA_SignVerify builds a JWS signer with an ML-DSA private key,
// signs a payload, parses the JWS, and verifies it against the public
// key, for every supported parameter set.
func TestMLDSA_SignVerify(t *testing.T) {
	for _, tc := range mldsaTestCases {
		t.Run(string(tc.alg), func(t *testing.T) {
			priv, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			pub := priv.PublicKey()

			signer, err := NewSigner(
				SigningKey{Algorithm: tc.alg, Key: priv},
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

			parsed, err := ParseSigned(sig.FullSerialize(), []SignatureAlgorithm{tc.alg})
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
			if _, ok := parsed.Signatures[0].Protected.JSONWebKey.Key.(*mldsa.PublicKey); !ok {
				t.Errorf("embedded JWK has type %T", parsed.Signatures[0].Protected.JSONWebKey.Key)
			}

			// A key of another parameter set must not verify.
			other, _ := mldsa.GenerateKey(mldsa.MLDSA44())
			if tc.alg == MLDSA44 {
				other, _ = mldsa.GenerateKey(mldsa.MLDSA65())
			}
			if _, err := parsed.Verify(other.PublicKey()); err == nil {
				t.Errorf("verify with a key of another parameter set succeeded")
			}
		})
	}
}

// TestMLDSA_SignerAlgMismatch rejects a JWS alg that does not name the
// key's own parameter set.
func TestMLDSA_SignerAlgMismatch(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSigner(SigningKey{Algorithm: MLDSA44, Key: priv}, nil); err == nil {
		t.Fatal("NewSigner accepted ML-DSA-44 alg with an ML-DSA-65 key")
	}
}

// TestMLDSA_JWKRoundtrip checks that kty="AKP" JWKs marshal and
// unmarshal without loss, that `priv` is the 32-byte seed (RFC 9964),
// and that Thumbprint is stable.
func TestMLDSA_JWKRoundtrip(t *testing.T) {
	for _, tc := range mldsaTestCases {
		t.Run(string(tc.alg), func(t *testing.T) {
			priv, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			pub := priv.PublicKey()

			jwk := &JSONWebKey{Key: pub}
			out, err := json.Marshal(jwk)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if !bytes.Contains(out, []byte(`"kty":"AKP"`)) {
				t.Errorf("marshaled JWK missing kty=AKP: %s", out)
			}
			if !bytes.Contains(out, []byte(`"alg":"`+string(tc.alg)+`"`)) {
				t.Errorf("marshaled JWK missing alg=%s: %s", tc.alg, out)
			}

			var back JSONWebKey
			if err := json.Unmarshal(out, &back); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			backPub, ok := back.Key.(*mldsa.PublicKey)
			if !ok || !backPub.Equal(pub) {
				t.Fatalf("unmarshal produced %T, equal=%v", back.Key, ok && backPub.Equal(pub))
			}
			if !back.IsPublic() || !back.Valid() {
				t.Errorf("IsPublic=%v Valid=%v", back.IsPublic(), back.Valid())
			}

			tp1, err := jwk.Thumbprint(0x5)
			if err != nil {
				t.Fatalf("thumbprint 1: %v", err)
			}
			tp2, err := back.Thumbprint(0x5)
			if err != nil {
				t.Fatalf("thumbprint 2: %v", err)
			}
			if !bytes.Equal(tp1, tp2) {
				t.Errorf("thumbprint mismatch after JWK roundtrip")
			}
			want := sha256.Sum256([]byte(`{"alg":"` + string(tc.alg) + `","kty":"AKP","pub":"` +
				base64.RawURLEncoding.EncodeToString(pub.Bytes()) + `"}`))
			if !bytes.Equal(tp1, want[:]) {
				t.Errorf("thumbprint does not match the AKP canonical form")
			}

			// Private JWK: priv is the seed, pub is present.
			privJWK := &JSONWebKey{Key: priv}
			out, err = json.Marshal(privJWK)
			if err != nil {
				t.Fatalf("marshal private: %v", err)
			}
			var fields struct {
				Priv string `json:"priv"`
				Pub  string `json:"pub"`
			}
			if err := json.Unmarshal(out, &fields); err != nil {
				t.Fatal(err)
			}
			seed, _ := base64.RawURLEncoding.DecodeString(fields.Priv)
			if !bytes.Equal(seed, priv.Bytes()) || len(seed) != mldsa.PrivateKeySize {
				t.Errorf("priv is %d bytes, want the %d-byte seed", len(seed), mldsa.PrivateKeySize)
			}
			var backPriv JSONWebKey
			if err := json.Unmarshal(out, &backPriv); err != nil {
				t.Fatalf("unmarshal private: %v", err)
			}
			gotPriv, ok := backPriv.Key.(*mldsa.PrivateKey)
			if !ok || !gotPriv.Equal(priv) {
				t.Fatalf("private round-trip produced %T", backPriv.Key)
			}
			if backPriv.IsPublic() || !backPriv.Valid() {
				t.Errorf("private IsPublic=%v Valid=%v", backPriv.IsPublic(), backPriv.Valid())
			}
			pubOnly := backPriv.Public()
			if p, ok := pubOnly.Key.(*mldsa.PublicKey); !ok || !p.Equal(pub) {
				t.Errorf("Public() produced %T", pubOnly.Key)
			}
			tp3, err := backPriv.Thumbprint(0x5)
			if err != nil || !bytes.Equal(tp3, tp1) {
				t.Errorf("private thumbprint differs from public thumbprint (err=%v)", err)
			}
		})
	}
}

// TestMLDSA_JWKRejectsBadPrivate rejects expanded private keys and a
// `pub` that does not match the seed.
func TestMLDSA_JWKRejectsBadPrivate(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	expanded := b64(make([]byte, 4032))
	cases := map[string]string{
		"expanded": `{"kty":"AKP","alg":"ML-DSA-65","pub":"` + b64(priv.PublicKey().Bytes()) + `","priv":"` + expanded + `"}`,
		"mismatch": `{"kty":"AKP","alg":"ML-DSA-65","pub":"` + b64(other.PublicKey().Bytes()) + `","priv":"` + b64(priv.Bytes()) + `"}`,
		"badpub":   `{"kty":"AKP","alg":"ML-DSA-65","pub":"` + b64([]byte("short")) + `"}`,
	}
	for name, in := range cases {
		var k JSONWebKey
		err := json.Unmarshal([]byte(in), &k)
		if err == nil {
			t.Errorf("%s: unmarshal succeeded", name)
			continue
		}
		if name == "expanded" && !strings.Contains(err.Error(), "rotate") {
			t.Errorf("expanded: error does not mention rotation: %v", err)
		}
	}

	var k JSONWebKey
	if err := json.Unmarshal([]byte(`{"kty":"AKP","alg":"ML-DSA-99","pub":"AAAA"}`), &k); err != ErrUnsupportedKeyType {
		t.Errorf("unknown AKP alg: err=%v, want ErrUnsupportedKeyType", err)
	}
}

// TestMLDSA_RejectsTypedNilKey checks that a typed nil ML-DSA public key is
// refused at verify time, as for the other key types.
func TestMLDSA_RejectsTypedNilKey(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(SigningKey{Algorithm: MLDSA65, Key: priv}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	var nilKey *mldsa.PublicKey
	if _, err := obj.Verify(nilKey); err == nil {
		t.Fatal("a typed nil ML-DSA public key verified a signature")
	}
}

// TestMLDSA_RejectsMalformedJWK checks that an AKP JWK whose key does not
// decode is an error rather than a key.
func TestMLDSA_RejectsMalformedJWK(t *testing.T) {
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
