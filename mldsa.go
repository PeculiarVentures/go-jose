package jose

// mldsa.go is a fork-only addition. It wires ML-DSA-44, ML-DSA-65 and
// ML-DSA-87 (FIPS 204) into JWS sign/verify dispatch and the JWK codec,
// reusing the recipientSigInfo and payloadVerifier patterns used for
// ed25519. Everything ML-DSA specific lives in this file so the diff
// against upstream go-jose is easy to audit.
//
// Dependency: the Go standard library crypto/mldsa package. Keys are
// *mldsa.PublicKey and *mldsa.PrivateKey; the parameter set is carried
// by the key itself and must match the JWS alg.
//
// JWK binding (RFC 9964): kty="AKP" and alg names the parameter set.
// The public key is the `pub` member holding the FIPS 204 public key
// encoding. The private key is the `priv` member holding the 32-byte
// seed (xi), not the FIPS 204 expanded private key. Expanded private
// keys are rejected; such keys must be rotated.
//
// Thumbprint: RFC 7638 requires members be sorted; for AKP keys the
// canonical form is {"alg":"<alg>","kty":"AKP","pub":"<b64>"}. Any
// change to this template rotates every PQ account's thumbprint, so it
// is load-bearing.

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
)

// mldsaParametersForAlg maps a JWS/JWK alg name to its ML-DSA
// parameter set.
func mldsaParametersForAlg(alg string) (mldsa.Parameters, bool) {
	switch SignatureAlgorithm(alg) {
	case MLDSA44:
		return mldsa.MLDSA44(), true
	case MLDSA65:
		return mldsa.MLDSA65(), true
	case MLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// mldsaAlgForParameters maps an ML-DSA parameter set to its JWS/JWK
// alg name.
func mldsaAlgForParameters(params mldsa.Parameters) (SignatureAlgorithm, error) {
	switch params {
	case mldsa.MLDSA44():
		return MLDSA44, nil
	case mldsa.MLDSA65():
		return MLDSA65, nil
	case mldsa.MLDSA87():
		return MLDSA87, nil
	}
	return "", fmt.Errorf("go-jose/go-jose: unsupported ML-DSA parameter set %s", params)
}

// mldsaSigner adapts an ML-DSA private key to the recipientSigInfo
// signer interface.
type mldsaSigner struct {
	privateKey *mldsa.PrivateKey
	alg        SignatureAlgorithm
}

// mldsaVerifier adapts an ML-DSA public key to payloadVerifier.
type mldsaVerifier struct {
	publicKey *mldsa.PublicKey
}

// newMLDSASigner constructs a recipientSigInfo for ML-DSA. The JWS
// alg must name the key's own parameter set.
func newMLDSASigner(sigAlg SignatureAlgorithm, privateKey *mldsa.PrivateKey) (recipientSigInfo, error) {
	if privateKey == nil {
		return recipientSigInfo{}, errors.New("go-jose/go-jose: invalid ML-DSA private key")
	}
	keyAlg, err := mldsaAlgForParameters(privateKey.PublicKey().Parameters())
	if err != nil {
		return recipientSigInfo{}, err
	}
	if sigAlg != keyAlg {
		return recipientSigInfo{}, ErrUnsupportedAlgorithm
	}
	return recipientSigInfo{
		sigAlg: sigAlg,
		publicKey: staticPublicKey(&JSONWebKey{
			Key: privateKey.PublicKey(),
		}),
		signer: &mldsaSigner{privateKey: privateKey, alg: keyAlg},
	}, nil
}

// signPayload mirrors edDecrypterSigner.signPayload. The JWS signing
// input is ASCII(b64u(proto) || '.' || b64u(payload)), which ML-DSA
// signs directly with an empty context (no pre-hash).
func (ctx *mldsaSigner) signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error) {
	if alg != ctx.alg {
		return Signature{}, ErrUnsupportedAlgorithm
	}
	sig, err := ctx.privateKey.Sign(rand.Reader, payload, crypto.Hash(0))
	if err != nil {
		return Signature{}, fmt.Errorf("go-jose/go-jose: %s sign: %w", alg, err)
	}
	return Signature{
		Signature: sig,
		protected: &rawHeader{},
	}, nil
}

// verifyPayload mirrors edEncrypterVerifier.verifyPayload. The JWS alg
// must name the key's own parameter set.
func (ctx *mldsaVerifier) verifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error {
	keyAlg, err := mldsaAlgForParameters(ctx.publicKey.Parameters())
	if err != nil {
		return err
	}
	if alg != keyAlg {
		return ErrUnsupportedAlgorithm
	}
	if err := mldsa.Verify(ctx.publicKey, payload, signature, nil); err != nil {
		return fmt.Errorf("go-jose/go-jose: %s signature failed to verify", alg)
	}
	return nil
}

// --- JWK (kty="AKP") ------------------------------------------------------

// mldsaThumbprintInput returns the canonical AKP thumbprint input for
// an ML-DSA public key.
func mldsaThumbprintInput(pub *mldsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("go-jose/go-jose: nil ML-DSA public key")
	}
	alg, err := mldsaAlgForParameters(pub.Parameters())
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(akpThumbprintTemplate, string(alg), newBuffer(pub.Bytes()).base64()), nil
}

// mldsaPublicKey parses the rawJSONWebKey's `pub` member as an ML-DSA
// public key of the parameter set named by `alg`.
func (key rawJSONWebKey) mldsaPublicKey() (*mldsa.PublicKey, error) {
	params, ok := mldsaParametersForAlg(key.Alg)
	if !ok {
		return nil, ErrUnsupportedKeyType
	}
	if key.Pub == nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid AKP/%s public key: missing 'pub'", key.Alg)
	}
	pub, err := mldsa.NewPublicKey(params, key.Pub.bytes())
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: decode AKP/%s public key: %w", key.Alg, err)
	}
	return pub, nil
}

// mldsaPrivateKey parses `priv` as the 32-byte ML-DSA seed defined by
// RFC 9964. When `pub` is present it must match the public key derived
// from the seed.
func (key rawJSONWebKey) mldsaPrivateKey() (*mldsa.PrivateKey, error) {
	params, ok := mldsaParametersForAlg(key.Alg)
	if !ok {
		return nil, ErrUnsupportedKeyType
	}
	if key.Priv == nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid AKP/%s private key: missing 'priv'", key.Alg)
	}
	seed := key.Priv.bytes()
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("go-jose/go-jose: invalid AKP/%s private key: 'priv' is %d bytes, want the %d-byte seed (expanded private keys are not supported; rotate the key)", key.Alg, len(seed), mldsa.PrivateKeySize)
	}
	priv, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: decode AKP/%s private key: %w", key.Alg, err)
	}
	if key.Pub != nil {
		pub, err := key.mldsaPublicKey()
		if err != nil {
			return nil, err
		}
		if !pub.Equal(priv.PublicKey()) {
			return nil, fmt.Errorf("go-jose/go-jose: invalid AKP/%s private key: 'pub' does not match 'priv'", key.Alg)
		}
	}
	return priv, nil
}

// fromMLDSAPublicKey constructs a rawJSONWebKey for marshalling. The
// `alg` member is load-bearing: downstream dispatch and the thumbprint
// use it to identify the AKP parameter set.
func fromMLDSAPublicKey(pub *mldsa.PublicKey) (*rawJSONWebKey, error) {
	if pub == nil {
		return nil, errors.New("go-jose/go-jose: nil ML-DSA public key")
	}
	alg, err := mldsaAlgForParameters(pub.Parameters())
	if err != nil {
		return nil, err
	}
	return &rawJSONWebKey{
		Kty: "AKP",
		Alg: string(alg),
		Pub: newBuffer(pub.Bytes()),
	}, nil
}

// fromMLDSAPrivateKey constructs a rawJSONWebKey carrying the seed in
// `priv` and the public key in `pub`.
func fromMLDSAPrivateKey(priv *mldsa.PrivateKey) (*rawJSONWebKey, error) {
	if priv == nil {
		return nil, errors.New("go-jose/go-jose: nil ML-DSA private key")
	}
	raw, err := fromMLDSAPublicKey(priv.PublicKey())
	if err != nil {
		return nil, err
	}
	raw.Priv = newBuffer(priv.Bytes())
	return raw, nil
}
