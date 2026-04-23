package jose

// mldsa.go — fork-only addition. Wires ML-DSA-65 (FIPS 204) into the
// JWS sign/verify dispatch by reusing the same recipientSigInfo /
// payloadVerifier patterns used for ed25519. Kept in a single file
// so the diff against upstream go-jose is easy to audit.
//
// Dependency: cloudflare/circl ML-DSA-65. Circl's API takes a
// message + io.Reader + crypto.SignerOpts; for raw-message signing
// (what JWS §5 needs) we pass crypto.Hash(0) exactly the way ed25519
// signing is done in asymmetric.go.
//
// JWK binding: kty="AKP", alg="ML-DSA-65". AKP is the IETF-drafted
// "Algorithmic Key Pair" JWK type for PQ signatures; the public key
// is a single `pub` member holding the raw public-key bytes (base64url
// encoded). Private keys put the raw private bytes in `priv`; this
// fork parses both but only public-key use is exercised by the CA.
//
// Thumbprint: RFC 7638 requires members be sorted; for AKP keys the
// canonical form is {"alg":"<alg>","kty":"AKP","pub":"<b64>"}. Any
// change to this template rotates every PQ account's thumbprint so
// it is load-bearing.

import (
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// mldsa65Signer adapts a circl ML-DSA-65 private key to the
// recipientSigInfo signer interface.
type mldsa65Signer struct {
	privateKey *mldsa65.PrivateKey
}

// mldsa65Verifier adapts an ML-DSA-65 public key to payloadVerifier.
type mldsa65Verifier struct {
	publicKey *mldsa65.PublicKey
}

// newMLDSA65Signer constructs a recipientSigInfo for ML-DSA-65.
func newMLDSA65Signer(sigAlg SignatureAlgorithm, privateKey *mldsa65.PrivateKey) (recipientSigInfo, error) {
	if sigAlg != MLDSA65 {
		return recipientSigInfo{}, ErrUnsupportedAlgorithm
	}
	if privateKey == nil {
		return recipientSigInfo{}, errors.New("go-jose/go-jose: invalid ML-DSA-65 private key")
	}
	return recipientSigInfo{
		sigAlg: sigAlg,
		publicKey: staticPublicKey(&JSONWebKey{
			Key: privateKey.Public(),
		}),
		signer: &mldsa65Signer{privateKey: privateKey},
	}, nil
}

// signPayload mirrors edDecrypterSigner.signPayload — the JWS
// signing input is ASCII(b64u(proto) || '.' || b64u(payload)) which
// ML-DSA signs raw (no pre-hash).
func (ctx *mldsa65Signer) signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error) {
	if alg != MLDSA65 {
		return Signature{}, ErrUnsupportedAlgorithm
	}
	// Circl's Sign honors opts.HashFunc()==0 for raw message.
	sig, err := ctx.privateKey.Sign(rand.Reader, payload, crypto.Hash(0))
	if err != nil {
		return Signature{}, fmt.Errorf("go-jose/go-jose: ML-DSA-65 sign: %w", err)
	}
	return Signature{
		Signature: sig,
		protected: &rawHeader{},
	}, nil
}

// verifyPayload mirrors edEncrypterVerifier.verifyPayload.
func (ctx *mldsa65Verifier) verifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error {
	if alg != MLDSA65 {
		return ErrUnsupportedAlgorithm
	}
	// mldsa65.Verify requires a Scheme. Circl's mldsa65.Scheme() is
	// the one we want; its Verify returns bool.
	if !mldsa65.Verify(ctx.publicKey, payload, nil, signature) {
		return errors.New("go-jose/go-jose: ML-DSA-65 signature failed to verify")
	}
	return nil
}
