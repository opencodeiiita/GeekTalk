package crypto

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
)

const (
	// SignatureSize is the byte length of an Ed25519 signature.
	SignatureSize = ed25519.SignatureSize
	// PublicKeySize is the byte length of an Ed25519 public key.
	PublicKeySize = ed25519.PublicKeySize
	// PrivateKeySize is the byte length of an Ed25519 private key.
	PrivateKeySize = ed25519.PrivateKeySize
	// DetachedSignatureVersion is the current format version for DetachedSignature.
	DetachedSignatureVersion = 1
	// SignatureAlgorithm is the algorithm identifier stored in DetachedSignature.
	SignatureAlgorithm = "ed25519"
)

var (
	// ErrInvalidPrivateKey is returned when a private key does not match PrivateKeySize.
	ErrInvalidPrivateKey = errors.New("crypto: invalid ed25519 private key length")
	// ErrInvalidPublicKey is returned when a public key does not match PublicKeySize.
	ErrInvalidPublicKey = errors.New("crypto: invalid ed25519 public key length")
	// ErrInvalidSignature is returned when a signature is invalid or has the wrong length.
	ErrInvalidSignature = errors.New("crypto: invalid signature")
	// ErrEmptyDomain is returned when a required domain separation string is empty.
	ErrEmptyDomain = errors.New("crypto: empty signature domain")
	// ErrInvalidDetachedSignature is returned when a detached signature is nil or malformed.
	ErrInvalidDetachedSignature = errors.New("crypto: invalid detached signature")
	// ErrUnsupportedSignatureVersion is returned when a detached signature has an unsupported version.
	ErrUnsupportedSignatureVersion = errors.New("crypto: unsupported detached signature version")
)

// DetachedSignature is a versioned, JSON-serializable Ed25519 signature bound to a domain.
type DetachedSignature struct {
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Domain    string `json:"domain"`
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature"`
}

// Sign computes an Ed25519 signature over msg using priv.
// It returns ErrInvalidPrivateKey instead of panicking when len(priv) != PrivateKeySize.
func Sign(priv ed25519.PrivateKey, msg []byte) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidPrivateKey, len(priv), PrivateKeySize)
	}
	return ed25519.Sign(priv, msg), nil
}

// Verify reports whether sig is a valid Ed25519 signature of msg under pub.
// It returns false without panicking when pub or sig has an invalid length.
func Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// SignWithDomain signs msg under a length-prefixed domain separator:
// uint32_be(len(domain)) || []byte(domain) || msg.
func SignWithDomain(priv ed25519.PrivateKey, domain string, msg []byte) ([]byte, error) {
	if domain == "" {
		return nil, ErrEmptyDomain
	}
	if len(priv) != PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidPrivateKey, len(priv), PrivateKeySize)
	}
	input, err := domainSeparatedInput(domain, msg)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, input), nil
}

// VerifyWithDomain reports whether sig is a valid domain-separated Ed25519 signature of msg under pub.
func VerifyWithDomain(pub ed25519.PublicKey, domain string, msg, sig []byte) bool {
	if domain == "" || len(pub) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	input, err := domainSeparatedInput(domain, msg)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, input, sig)
}

// SignDetached creates a versioned, domain-separated DetachedSignature containing
// defensive copies of the derived public key and signature.
func SignDetached(priv ed25519.PrivateKey, domain string, msg []byte) (*DetachedSignature, error) {
	if domain == "" {
		return nil, ErrEmptyDomain
	}
	if len(priv) != PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidPrivateKey, len(priv), PrivateKeySize)
	}

	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != PublicKeySize {
		return nil, ErrInvalidPublicKey
	}

	sig, err := SignWithDomain(priv, domain, msg)
	if err != nil {
		return nil, err
	}

	pubCopy := make([]byte, PublicKeySize)
	copy(pubCopy, pub)
	sigCopy := make([]byte, SignatureSize)
	copy(sigCopy, sig)

	return &DetachedSignature{
		Version:   DetachedSignatureVersion,
		Algorithm: SignatureAlgorithm,
		Domain:    domain,
		PublicKey: pubCopy,
		Signature: sigCopy,
	}, nil
}

// VerifyDetached validates ds metadata and verifies its signature over msg against expectedDomain.
func VerifyDetached(ds *DetachedSignature, expectedDomain string, msg []byte) error {
	if ds == nil {
		return fmt.Errorf("%w: nil signature", ErrInvalidDetachedSignature)
	}
	if ds.Version != DetachedSignatureVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrUnsupportedSignatureVersion, ds.Version, DetachedSignatureVersion)
	}
	if ds.Algorithm != SignatureAlgorithm {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidDetachedSignature, ds.Algorithm)
	}
	if expectedDomain == "" {
		return ErrEmptyDomain
	}
	if ds.Domain != expectedDomain {
		return fmt.Errorf("%w: domain mismatch", ErrInvalidDetachedSignature)
	}
	if len(ds.PublicKey) != PublicKeySize {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidPublicKey, len(ds.PublicKey), PublicKeySize)
	}
	if len(ds.Signature) != SignatureSize {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidSignature, len(ds.Signature), SignatureSize)
	}
	if !VerifyWithDomain(ds.PublicKey, expectedDomain, msg, ds.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// MarshalDetached validates ds and encodes it as JSON.
func MarshalDetached(ds *DetachedSignature) ([]byte, error) {
	if err := validateDetachedStructure(ds); err != nil {
		return nil, err
	}
	data, err := json.Marshal(ds)
	if err != nil {
		return nil, fmt.Errorf("marshal detached signature: %w", err)
	}
	return data, nil
}

// UnmarshalDetached decodes a JSON-encoded DetachedSignature and validates its fields.
func UnmarshalDetached(data []byte) (*DetachedSignature, error) {
	var ds DetachedSignature
	if err := json.Unmarshal(data, &ds); err != nil {
		return nil, fmt.Errorf("%w: malformed json: %s", ErrInvalidDetachedSignature, err.Error())
	}
	if err := validateDetachedStructure(&ds); err != nil {
		return nil, err
	}
	return &ds, nil
}

func validateDetachedStructure(ds *DetachedSignature) error {
	if ds == nil {
		return fmt.Errorf("%w: nil signature", ErrInvalidDetachedSignature)
	}
	if ds.Version != DetachedSignatureVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrUnsupportedSignatureVersion, ds.Version, DetachedSignatureVersion)
	}
	if ds.Algorithm != SignatureAlgorithm {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidDetachedSignature, ds.Algorithm)
	}
	if ds.Domain == "" {
		return ErrEmptyDomain
	}
	if len(ds.PublicKey) != PublicKeySize {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidPublicKey, len(ds.PublicKey), PublicKeySize)
	}
	if len(ds.Signature) != SignatureSize {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidSignature, len(ds.Signature), SignatureSize)
	}
	return nil
}

func domainSeparatedInput(domain string, msg []byte) ([]byte, error) {
	if uint64(len(domain)) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: domain length exceeds uint32", ErrInvalidDetachedSignature)
	}
	buf := make([]byte, 4+len(domain)+len(msg))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(domain)))
	copy(buf[4:], domain)
	copy(buf[4+len(domain):], msg)
	return buf, nil
}
