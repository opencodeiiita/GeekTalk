package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Sizes and limits for the X25519 key agreement and HKDF-SHA256 derivation
// helpers in this file.
const (
	// X25519KeySize is the length in bytes of an X25519 private or public key
	// (RFC 7748, Section 5).
	X25519KeySize = 32

	// SharedSecretSize is the length in bytes of an X25519 shared secret.
	SharedSecretSize = 32

	// DefaultDerivedKeySize is the conventional output length for a symmetric
	// key derived with HKDF-SHA256 (256 bits).
	DefaultDerivedKeySize = 32

	// MaxHKDFOutputSize is the largest output RFC 5869 permits for HKDF with
	// SHA-256: 255 blocks of 32 bytes.
	MaxHKDFOutputSize = 255 * sha256.Size
)

// Sentinel errors returned by the key agreement and derivation helpers. They
// are wrapped with %w so callers can match them with errors.Is.
var (
	// ErrNilX25519KeyPair reports a nil key pair or a key pair with nil fields.
	ErrNilX25519KeyPair = errors.New("crypto: nil X25519 key pair")

	// ErrInvalidX25519PrivateKey reports a missing or malformed private key.
	ErrInvalidX25519PrivateKey = errors.New("crypto: invalid X25519 private key")

	// ErrInvalidX25519PublicKey reports a missing, malformed, or non-X25519
	// public key.
	ErrInvalidX25519PublicKey = errors.New("crypto: invalid X25519 public key")

	// ErrEmptyIKM reports empty input keying material.
	ErrEmptyIKM = errors.New("crypto: empty input keying material")

	// ErrInvalidPRK reports a pseudorandom key shorter than one hash block.
	ErrInvalidPRK = errors.New("crypto: invalid pseudorandom key")

	// ErrInvalidKeyLength reports a requested output length outside the range
	// RFC 5869 allows.
	ErrInvalidKeyLength = errors.New("crypto: invalid key length")
)

// X25519KeyPair is an X25519 key pair backed by crypto/ecdh. The zero value is
// not usable; build one with GenerateX25519KeyPair or
// X25519KeyPairFromPrivateBytes.
type X25519KeyPair struct {
	Private *ecdh.PrivateKey
	Public  *ecdh.PublicKey
}

// GenerateX25519KeyPair generates a fresh ephemeral X25519 key pair from
// crypto/rand.
func GenerateX25519KeyPair() (*X25519KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate X25519 key: %w", err)
	}

	return &X25519KeyPair{Private: priv, Public: priv.PublicKey()}, nil
}

// X25519KeyPairFromPrivateBytes parses a 32-byte X25519 private key and derives
// its public key.
func X25519KeyPairFromPrivateBytes(priv []byte) (*X25519KeyPair, error) {
	if len(priv) != X25519KeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidX25519PrivateKey, len(priv), X25519KeySize)
	}

	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidX25519PrivateKey, err)
	}

	return &X25519KeyPair{Private: key, Public: key.PublicKey()}, nil
}

// ParseX25519PublicKey parses a 32-byte X25519 public key.
func ParseX25519PublicKey(pub []byte) (*ecdh.PublicKey, error) {
	if len(pub) != X25519KeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidX25519PublicKey, len(pub), X25519KeySize)
	}

	key, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidX25519PublicKey, err)
	}

	return key, nil
}

// PublicBytes returns a fresh copy of the encoded public key.
func (kp *X25519KeyPair) PublicBytes() ([]byte, error) {
	if kp == nil {
		return nil, ErrNilX25519KeyPair
	}
	if kp.Public == nil {
		return nil, ErrInvalidX25519PublicKey
	}

	raw := kp.Public.Bytes()
	if len(raw) != X25519KeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidX25519PublicKey, len(raw), X25519KeySize)
	}

	out := make([]byte, X25519KeySize)
	copy(out, raw)

	return out, nil
}

// PrivateBytes returns a fresh copy of the encoded private key.
func (kp *X25519KeyPair) PrivateBytes() ([]byte, error) {
	if kp == nil {
		return nil, ErrNilX25519KeyPair
	}
	if kp.Private == nil {
		return nil, ErrInvalidX25519PrivateKey
	}

	raw := kp.Private.Bytes()
	if len(raw) != X25519KeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidX25519PrivateKey, len(raw), X25519KeySize)
	}

	out := make([]byte, X25519KeySize)
	copy(out, raw)

	return out, nil
}

// SharedSecret computes the 32-byte X25519 shared secret between this key pair
// and peerPub. Low-order peer public keys are rejected by crypto/ecdh.
func (kp *X25519KeyPair) SharedSecret(peerPub *ecdh.PublicKey) ([]byte, error) {
	if kp == nil {
		return nil, ErrNilX25519KeyPair
	}
	if kp.Private == nil {
		return nil, ErrInvalidX25519PrivateKey
	}
	if peerPub == nil {
		return nil, ErrInvalidX25519PublicKey
	}
	if peerPub.Curve() != ecdh.X25519() {
		return nil, fmt.Errorf("%w: peer key uses curve %s", ErrInvalidX25519PublicKey, peerPub.Curve())
	}

	secret, err := kp.Private.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("crypto: X25519 shared secret: %w", err)
	}

	return secret, nil
}

// X25519SharedSecret is a convenience helper that parses both keys from their
// encoded bytes and returns the 32-byte shared secret.
func X25519SharedSecret(privBytes, peerPubBytes []byte) ([]byte, error) {
	kp, err := X25519KeyPairFromPrivateBytes(privBytes)
	if err != nil {
		return nil, err
	}

	peerPub, err := ParseX25519PublicKey(peerPubBytes)
	if err != nil {
		return nil, err
	}

	return kp.SharedSecret(peerPub)
}

// HKDFExtract performs the HKDF-Extract step of RFC 5869 with SHA-256 and
// returns the 32-byte pseudorandom key. A nil or empty salt is allowed and
// stands for HashLen zero bytes, as the RFC specifies.
func HKDFExtract(ikm, salt []byte) ([]byte, error) {
	if len(ikm) == 0 {
		return nil, ErrEmptyIKM
	}

	return hkdf.Extract(sha256.New, ikm, salt), nil
}

// HKDFExpand performs the HKDF-Expand step of RFC 5869 with SHA-256 and returns
// length bytes of output keying material.
func HKDFExpand(prk, info []byte, length int) ([]byte, error) {
	if len(prk) < sha256.Size {
		return nil, fmt.Errorf("%w: got %d bytes, want at least %d", ErrInvalidPRK, len(prk), sha256.Size)
	}
	if length < 1 || length > MaxHKDFOutputSize {
		return nil, fmt.Errorf("%w: got %d, want 1..%d", ErrInvalidKeyLength, length, MaxHKDFOutputSize)
	}

	out := make([]byte, length)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, info), out); err != nil {
		return nil, fmt.Errorf("crypto: HKDF expand: %w", err)
	}

	return out, nil
}

// HKDFDerive runs HKDF-Extract followed by HKDF-Expand with SHA-256 in one
// call and returns length bytes of output keying material.
func HKDFDerive(ikm, salt, info []byte, length int) ([]byte, error) {
	if len(ikm) == 0 {
		return nil, ErrEmptyIKM
	}
	if length < 1 || length > MaxHKDFOutputSize {
		return nil, fmt.Errorf("%w: got %d, want 1..%d", ErrInvalidKeyLength, length, MaxHKDFOutputSize)
	}

	out := make([]byte, length)
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt, info), out); err != nil {
		return nil, fmt.Errorf("crypto: HKDF derive: %w", err)
	}

	return out, nil
}

// DeriveSharedKey computes the X25519 shared secret with peerPub and derives a
// symmetric key from it with HKDF-SHA256. The raw shared secret is cleared
// before returning.
func DeriveSharedKey(kp *X25519KeyPair, peerPub *ecdh.PublicKey, salt, info []byte, length int) ([]byte, error) {
	shared, err := kp.SharedSecret(peerPub)
	if err != nil {
		return nil, err
	}
	defer clear(shared)

	return HKDFDerive(shared, salt, info, length)
}
