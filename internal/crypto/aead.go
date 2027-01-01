package crypto

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// AEADKeySize is the required key length in bytes.
	AEADKeySize = chacha20poly1305.KeySize
	// AEADNonceSize is the XChaCha20 nonce length in bytes.
	AEADNonceSize = chacha20poly1305.NonceSizeX
	// AEADOverhead is the authentication tag length in bytes.
	AEADOverhead = chacha20poly1305.Overhead
	// AEADAlgorithm identifies the cipher used by SealedBox.
	AEADAlgorithm = "xchacha20-poly1305"
	// SealedBoxVersion identifies the supported JSON format.
	SealedBoxVersion = 1
)

var (
	// ErrInvalidAEADKey reports an incorrect key length.
	ErrInvalidAEADKey = errors.New("crypto: invalid AEAD key")
	// ErrInvalidNonce reports an incorrect nonce length.
	ErrInvalidNonce = errors.New("crypto: invalid nonce")
	// ErrCiphertextTooShort reports a missing or incomplete tag or wire prefix.
	ErrCiphertextTooShort = errors.New("crypto: ciphertext too short")
	// ErrDecryptionFailed reports an authentication failure.
	ErrDecryptionFailed = errors.New("crypto: decryption failed")
	// ErrInvalidSealedBox reports a missing box, invalid JSON or unknown algorithm.
	ErrInvalidSealedBox = errors.New("crypto: invalid sealed box")
	// ErrUnsupportedBoxVersion reports an unrecognized box version.
	ErrUnsupportedBoxVersion = errors.New("crypto: unsupported box version")
)

// GenerateNonce reads a fresh XChaCha20 nonce from the system random source.
func GenerateNonce() ([]byte, error) {
	nonce := make([]byte, AEADNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return nonce, nil
}

func checkAEADKey(key []byte) error {
	if len(key) != AEADKeySize {
		return fmt.Errorf("%w: got %d bytes", ErrInvalidAEADKey, len(key))
	}
	return nil
}

func checkNonce(nonce []byte) error {
	if len(nonce) != AEADNonceSize {
		return fmt.Errorf("%w: got %d bytes", ErrInvalidNonce, len(nonce))
	}
	return nil
}

// SealWithNonce returns ciphertext followed by its authentication tag.
// Never reuse a nonce with the same key. Prefer Encrypt for random nonces.
func SealWithNonce(key, nonce, plaintext, aad []byte) ([]byte, error) {
	if err := checkAEADKey(key); err != nil {
		return nil, err
	}
	if err := checkNonce(nonce); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// OpenWithNonce verifies the tag and associated data before returning plaintext.
func OpenWithNonce(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if err := checkAEADKey(key); err != nil {
		return nil, err
	}
	if err := checkNonce(nonce); err != nil {
		return nil, err
	}
	if len(ciphertext) < AEADOverhead {
		return nil, fmt.Errorf("%w: got %d bytes", ErrCiphertextTooShort, len(ciphertext))
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("open: %w", ErrDecryptionFailed)
	}
	return plaintext, nil
}

// Encrypt returns nonce || ciphertext || tag. The caller supplies aad separately.
func Encrypt(key, plaintext, aad []byte) ([]byte, error) {
	if err := checkAEADKey(key); err != nil {
		return nil, err
	}
	nonce, err := GenerateNonce()
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}
	wire := make([]byte, AEADNonceSize, AEADNonceSize+len(plaintext)+AEADOverhead)
	copy(wire, nonce)
	return aead.Seal(wire, nonce, plaintext, aad), nil
}

// Decrypt authenticates and opens a message produced by Encrypt.
func Decrypt(key, sealed, aad []byte) ([]byte, error) {
	if err := checkAEADKey(key); err != nil {
		return nil, err
	}
	if len(sealed) < AEADNonceSize+AEADOverhead {
		return nil, fmt.Errorf("%w: got %d wire bytes", ErrCiphertextTooShort, len(sealed))
	}
	return OpenWithNonce(key, sealed[:AEADNonceSize], sealed[AEADNonceSize:], aad)
}

// SealedBox carries a nonce and authenticated ciphertext. JSON encodes both as base64.
type SealedBox struct {
	Version    int    `json:"version"`
	Algorithm  string `json:"algorithm"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func (box *SealedBox) validate() error {
	switch {
	case box == nil:
		return fmt.Errorf("%w: nil box", ErrInvalidSealedBox)
	case box.Version != SealedBoxVersion:
		return fmt.Errorf("%w: %d", ErrUnsupportedBoxVersion, box.Version)
	case box.Algorithm != AEADAlgorithm:
		return fmt.Errorf("%w: unexpected algorithm", ErrInvalidSealedBox)
	}
	if err := checkNonce(box.Nonce); err != nil {
		return err
	}
	if len(box.Ciphertext) < AEADOverhead {
		return fmt.Errorf("%w: got %d bytes", ErrCiphertextTooShort, len(box.Ciphertext))
	}
	return nil
}

// SealBox seals plaintext with a fresh nonce. Both returned slices are box-owned.
func SealBox(key, plaintext, aad []byte) (*SealedBox, error) {
	if err := checkAEADKey(key); err != nil {
		return nil, err
	}
	nonce, err := GenerateNonce()
	if err != nil {
		return nil, err
	}
	ciphertext, err := SealWithNonce(key, nonce, plaintext, aad)
	if err != nil {
		return nil, err
	}
	return &SealedBox{Version: SealedBoxVersion, Algorithm: AEADAlgorithm, Nonce: nonce, Ciphertext: ciphertext}, nil
}

// OpenBox validates the container before authenticating its contents.
func OpenBox(key []byte, box *SealedBox, aad []byte) ([]byte, error) {
	if err := box.validate(); err != nil {
		return nil, err
	}
	return OpenWithNonce(key, box.Nonce, box.Ciphertext, aad)
}

// MarshalSealedBox encodes a structurally valid box as JSON.
func MarshalSealedBox(box *SealedBox) ([]byte, error) {
	if err := box.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(box)
}

// UnmarshalSealedBox validates JSON and box structure. Use OpenBox to authenticate it.
func UnmarshalSealedBox(data []byte) (*SealedBox, error) {
	var box *SealedBox
	if err := json.Unmarshal(data, &box); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSealedBox, err)
	}
	if err := box.validate(); err != nil {
		return nil, err
	}
	return box, nil
}
