package crypto

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

// RFC 7748, Section 6.1 test vector.
const (
	rfc7748AlicePriv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	rfc7748AlicePub  = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
	rfc7748BobPriv   = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
	rfc7748BobPub    = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
	rfc7748Shared    = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}

	return raw
}

func mustKeyPair(t *testing.T, privHex string) *X25519KeyPair {
	t.Helper()

	kp, err := X25519KeyPairFromPrivateBytes(mustHex(t, privHex))
	if err != nil {
		t.Fatalf("X25519KeyPairFromPrivateBytes: %v", err)
	}

	return kp
}

func TestX25519RFC7748Vector(t *testing.T) {
	alice := mustKeyPair(t, rfc7748AlicePriv)
	bob := mustKeyPair(t, rfc7748BobPriv)

	alicePub, err := alice.PublicBytes()
	if err != nil {
		t.Fatalf("alice PublicBytes: %v", err)
	}
	if want := mustHex(t, rfc7748AlicePub); !bytes.Equal(alicePub, want) {
		t.Fatalf("alice public key = %x, want %x", alicePub, want)
	}

	bobPub, err := bob.PublicBytes()
	if err != nil {
		t.Fatalf("bob PublicBytes: %v", err)
	}
	if want := mustHex(t, rfc7748BobPub); !bytes.Equal(bobPub, want) {
		t.Fatalf("bob public key = %x, want %x", bobPub, want)
	}

	wantShared := mustHex(t, rfc7748Shared)

	aliceShared, err := X25519SharedSecret(mustHex(t, rfc7748AlicePriv), mustHex(t, rfc7748BobPub))
	if err != nil {
		t.Fatalf("alice X25519SharedSecret: %v", err)
	}
	if !bytes.Equal(aliceShared, wantShared) {
		t.Fatalf("alice shared secret = %x, want %x", aliceShared, wantShared)
	}

	bobShared, err := X25519SharedSecret(mustHex(t, rfc7748BobPriv), mustHex(t, rfc7748AlicePub))
	if err != nil {
		t.Fatalf("bob X25519SharedSecret: %v", err)
	}
	if !bytes.Equal(bobShared, wantShared) {
		t.Fatalf("bob shared secret = %x, want %x", bobShared, wantShared)
	}

	if len(aliceShared) != SharedSecretSize {
		t.Fatalf("shared secret length = %d, want %d", len(aliceShared), SharedSecretSize)
	}

	privCopy, err := alice.PrivateBytes()
	if err != nil {
		t.Fatalf("alice PrivateBytes: %v", err)
	}
	if want := mustHex(t, rfc7748AlicePriv); !bytes.Equal(privCopy, want) {
		t.Fatalf("alice private key = %x, want %x", privCopy, want)
	}
}

// RFC 5869, Appendix A.1 (SHA-256, Test Case 1).
func TestHKDFRFC5869TestCase1(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")
	wantPRK := mustHex(t, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
	wantOKM := mustHex(t, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

	prk, err := HKDFExtract(ikm, salt)
	if err != nil {
		t.Fatalf("HKDFExtract: %v", err)
	}
	if !bytes.Equal(prk, wantPRK) {
		t.Fatalf("PRK = %x, want %x", prk, wantPRK)
	}

	okm, err := HKDFExpand(prk, info, 42)
	if err != nil {
		t.Fatalf("HKDFExpand: %v", err)
	}
	if !bytes.Equal(okm, wantOKM) {
		t.Fatalf("OKM (expand) = %x, want %x", okm, wantOKM)
	}

	derived, err := HKDFDerive(ikm, salt, info, 42)
	if err != nil {
		t.Fatalf("HKDFDerive: %v", err)
	}
	if !bytes.Equal(derived, wantOKM) {
		t.Fatalf("OKM (derive) = %x, want %x", derived, wantOKM)
	}
}

// RFC 5869, Appendix A.2 (SHA-256, Test Case 2: longer inputs and outputs).
func TestHKDFRFC5869TestCase2(t *testing.T) {
	ikm := mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f")
	salt := mustHex(t, "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
	info := mustHex(t, "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	wantPRK := mustHex(t, "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244")
	wantOKM := mustHex(t, "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87")

	prk, err := HKDFExtract(ikm, salt)
	if err != nil {
		t.Fatalf("HKDFExtract: %v", err)
	}
	if !bytes.Equal(prk, wantPRK) {
		t.Fatalf("PRK = %x, want %x", prk, wantPRK)
	}

	okm, err := HKDFExpand(prk, info, 82)
	if err != nil {
		t.Fatalf("HKDFExpand: %v", err)
	}
	if !bytes.Equal(okm, wantOKM) {
		t.Fatalf("OKM (expand) = %x, want %x", okm, wantOKM)
	}

	derived, err := HKDFDerive(ikm, salt, info, 82)
	if err != nil {
		t.Fatalf("HKDFDerive: %v", err)
	}
	if !bytes.Equal(derived, wantOKM) {
		t.Fatalf("OKM (derive) = %x, want %x", derived, wantOKM)
	}
}

// RFC 5869, Appendix A.3 (SHA-256, Test Case 3: zero-length salt and info).
func TestHKDFRFC5869TestCase3(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	wantPRK := mustHex(t, "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
	wantOKM := mustHex(t, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")

	for name, salt := range map[string][]byte{"nil salt": nil, "empty salt": {}} {
		t.Run(name, func(t *testing.T) {
			prk, err := HKDFExtract(ikm, salt)
			if err != nil {
				t.Fatalf("HKDFExtract: %v", err)
			}
			if !bytes.Equal(prk, wantPRK) {
				t.Fatalf("PRK = %x, want %x", prk, wantPRK)
			}

			okm, err := HKDFExpand(prk, nil, 42)
			if err != nil {
				t.Fatalf("HKDFExpand: %v", err)
			}
			if !bytes.Equal(okm, wantOKM) {
				t.Fatalf("OKM (expand) = %x, want %x", okm, wantOKM)
			}

			derived, err := HKDFDerive(ikm, salt, nil, 42)
			if err != nil {
				t.Fatalf("HKDFDerive: %v", err)
			}
			if !bytes.Equal(derived, wantOKM) {
				t.Fatalf("OKM (derive) = %x, want %x", derived, wantOKM)
			}
		})
	}
}

func TestX25519EphemeralRoundTrip(t *testing.T) {
	alice, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair (alice): %v", err)
	}
	bob, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair (bob): %v", err)
	}

	aliceShared, err := alice.SharedSecret(bob.Public)
	if err != nil {
		t.Fatalf("alice SharedSecret: %v", err)
	}
	bobShared, err := bob.SharedSecret(alice.Public)
	if err != nil {
		t.Fatalf("bob SharedSecret: %v", err)
	}

	if !bytes.Equal(aliceShared, bobShared) {
		t.Fatalf("shared secrets differ: %x != %x", aliceShared, bobShared)
	}
	if len(aliceShared) != SharedSecretSize {
		t.Fatalf("shared secret length = %d, want %d", len(aliceShared), SharedSecretSize)
	}
	if bytes.Equal(aliceShared, make([]byte, SharedSecretSize)) {
		t.Fatal("shared secret is all zeroes")
	}

	salt := []byte("geektalk-kex-salt")
	info := []byte("geektalk session key")

	aliceKey, err := DeriveSharedKey(alice, bob.Public, salt, info, DefaultDerivedKeySize)
	if err != nil {
		t.Fatalf("alice DeriveSharedKey: %v", err)
	}
	bobKey, err := DeriveSharedKey(bob, alice.Public, salt, info, DefaultDerivedKeySize)
	if err != nil {
		t.Fatalf("bob DeriveSharedKey: %v", err)
	}

	if !bytes.Equal(aliceKey, bobKey) {
		t.Fatalf("derived keys differ: %x != %x", aliceKey, bobKey)
	}
	if len(aliceKey) != DefaultDerivedKeySize {
		t.Fatalf("derived key length = %d, want %d", len(aliceKey), DefaultDerivedKeySize)
	}
}

func TestDeriveSharedKeyDomainSeparation(t *testing.T) {
	alice, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair (alice): %v", err)
	}
	bob, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair (bob): %v", err)
	}

	salt := []byte("salt-a")

	base, err := DeriveSharedKey(alice, bob.Public, salt, []byte("info-a"), DefaultDerivedKeySize)
	if err != nil {
		t.Fatalf("DeriveSharedKey (base): %v", err)
	}

	otherInfo, err := DeriveSharedKey(alice, bob.Public, salt, []byte("info-b"), DefaultDerivedKeySize)
	if err != nil {
		t.Fatalf("DeriveSharedKey (other info): %v", err)
	}
	if bytes.Equal(base, otherInfo) {
		t.Fatal("different info values produced the same derived key")
	}

	otherSalt, err := DeriveSharedKey(alice, bob.Public, []byte("salt-b"), []byte("info-a"), DefaultDerivedKeySize)
	if err != nil {
		t.Fatalf("DeriveSharedKey (other salt): %v", err)
	}
	if bytes.Equal(base, otherSalt) {
		t.Fatal("different salt values produced the same derived key")
	}

	longer, err := DeriveSharedKey(alice, bob.Public, salt, []byte("info-a"), 64)
	if err != nil {
		t.Fatalf("DeriveSharedKey (64 bytes): %v", err)
	}
	if len(longer) != 64 {
		t.Fatalf("derived key length = %d, want 64", len(longer))
	}
	if !bytes.Equal(longer[:DefaultDerivedKeySize], base) {
		t.Fatal("HKDF output is not a prefix-consistent stream")
	}
}

func TestX25519LowOrderPublicKeyRejected(t *testing.T) {
	kp, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair: %v", err)
	}

	if _, err := X25519SharedSecret(mustHex(t, rfc7748AlicePriv), make([]byte, X25519KeySize)); err == nil {
		t.Fatal("all-zero peer public key was accepted")
	}

	zeroPub, err := ParseX25519PublicKey(make([]byte, X25519KeySize))
	if err != nil {
		t.Fatalf("ParseX25519PublicKey (zeroes): %v", err)
	}
	if _, err := kp.SharedSecret(zeroPub); err == nil {
		t.Fatal("shared secret with all-zero public key was accepted")
	}
}

func TestX25519NonX25519KeyRejected(t *testing.T) {
	kp, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair: %v", err)
	}

	p256, err := ecdh.P256().GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x7f}, 512)))
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}

	if _, err := kp.SharedSecret(p256.PublicKey()); !errors.Is(err, ErrInvalidX25519PublicKey) {
		t.Fatalf("SharedSecret with P-256 key error = %v, want %v", err, ErrInvalidX25519PublicKey)
	}
}

func TestX25519KeyPairValidation(t *testing.T) {
	var nilPair *X25519KeyPair

	if _, err := nilPair.PublicBytes(); !errors.Is(err, ErrNilX25519KeyPair) {
		t.Fatalf("nil PublicBytes error = %v, want %v", err, ErrNilX25519KeyPair)
	}
	if _, err := nilPair.PrivateBytes(); !errors.Is(err, ErrNilX25519KeyPair) {
		t.Fatalf("nil PrivateBytes error = %v, want %v", err, ErrNilX25519KeyPair)
	}
	if _, err := nilPair.SharedSecret(nil); !errors.Is(err, ErrNilX25519KeyPair) {
		t.Fatalf("nil SharedSecret error = %v, want %v", err, ErrNilX25519KeyPair)
	}

	emptyPair := &X25519KeyPair{}
	if _, err := emptyPair.PublicBytes(); !errors.Is(err, ErrInvalidX25519PublicKey) {
		t.Fatalf("empty pair PublicBytes error = %v, want %v", err, ErrInvalidX25519PublicKey)
	}
	if _, err := emptyPair.PrivateBytes(); !errors.Is(err, ErrInvalidX25519PrivateKey) {
		t.Fatalf("empty pair PrivateBytes error = %v, want %v", err, ErrInvalidX25519PrivateKey)
	}
	if _, err := emptyPair.SharedSecret(nil); !errors.Is(err, ErrInvalidX25519PrivateKey) {
		t.Fatalf("empty pair SharedSecret error = %v, want %v", err, ErrInvalidX25519PrivateKey)
	}

	full, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair: %v", err)
	}
	noPeer := &X25519KeyPair{Private: full.Private}
	if _, err := noPeer.SharedSecret(nil); !errors.Is(err, ErrInvalidX25519PublicKey) {
		t.Fatalf("nil peer SharedSecret error = %v, want %v", err, ErrInvalidX25519PublicKey)
	}

	badPriv := [][]byte{nil, {}, make([]byte, 31), make([]byte, 33)}
	for _, priv := range badPriv {
		if _, err := X25519KeyPairFromPrivateBytes(priv); !errors.Is(err, ErrInvalidX25519PrivateKey) {
			t.Fatalf("X25519KeyPairFromPrivateBytes(len=%d) error = %v, want %v", len(priv), err, ErrInvalidX25519PrivateKey)
		}
	}

	badPub := [][]byte{nil, {}, make([]byte, 31), make([]byte, 33)}
	for _, raw := range badPub {
		if _, err := ParseX25519PublicKey(raw); !errors.Is(err, ErrInvalidX25519PublicKey) {
			t.Fatalf("ParseX25519PublicKey(len=%d) error = %v, want %v", len(raw), err, ErrInvalidX25519PublicKey)
		}
	}

	if _, err := X25519SharedSecret(make([]byte, 31), mustHex(t, rfc7748BobPub)); !errors.Is(err, ErrInvalidX25519PrivateKey) {
		t.Fatalf("X25519SharedSecret short priv error = %v, want %v", err, ErrInvalidX25519PrivateKey)
	}
	if _, err := X25519SharedSecret(mustHex(t, rfc7748AlicePriv), make([]byte, 33)); !errors.Is(err, ErrInvalidX25519PublicKey) {
		t.Fatalf("X25519SharedSecret long peer error = %v, want %v", err, ErrInvalidX25519PublicKey)
	}
}

func TestHKDFValidation(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	prk, err := HKDFExtract(ikm, nil)
	if err != nil {
		t.Fatalf("HKDFExtract: %v", err)
	}

	if _, err := HKDFExtract(nil, nil); !errors.Is(err, ErrEmptyIKM) {
		t.Fatalf("HKDFExtract(nil ikm) error = %v, want %v", err, ErrEmptyIKM)
	}
	if _, err := HKDFExtract([]byte{}, nil); !errors.Is(err, ErrEmptyIKM) {
		t.Fatalf("HKDFExtract(empty ikm) error = %v, want %v", err, ErrEmptyIKM)
	}
	if _, err := HKDFDerive(nil, nil, nil, 32); !errors.Is(err, ErrEmptyIKM) {
		t.Fatalf("HKDFDerive(nil ikm) error = %v, want %v", err, ErrEmptyIKM)
	}

	badPRKs := [][]byte{nil, {}, prk[:31]}
	for _, bad := range badPRKs {
		if _, err := HKDFExpand(bad, nil, 32); !errors.Is(err, ErrInvalidPRK) {
			t.Fatalf("HKDFExpand(len=%d) error = %v, want %v", len(bad), err, ErrInvalidPRK)
		}
	}

	badLengths := []int{0, -1, MaxHKDFOutputSize + 1}
	for _, length := range badLengths {
		if _, err := HKDFExpand(prk, nil, length); !errors.Is(err, ErrInvalidKeyLength) {
			t.Fatalf("HKDFExpand(length=%d) error = %v, want %v", length, err, ErrInvalidKeyLength)
		}
		if _, err := HKDFDerive(ikm, nil, nil, length); !errors.Is(err, ErrInvalidKeyLength) {
			t.Fatalf("HKDFDerive(length=%d) error = %v, want %v", length, err, ErrInvalidKeyLength)
		}
	}

	max, err := HKDFExpand(prk, []byte("info"), MaxHKDFOutputSize)
	if err != nil {
		t.Fatalf("HKDFExpand(max length): %v", err)
	}
	if len(max) != MaxHKDFOutputSize {
		t.Fatalf("max output length = %d, want %d", len(max), MaxHKDFOutputSize)
	}
	if MaxHKDFOutputSize != 255*32 {
		t.Fatalf("MaxHKDFOutputSize = %d, want %d", MaxHKDFOutputSize, 255*32)
	}
}

func TestKexConcurrentUse(t *testing.T) {
	const goroutines = 16

	var wg sync.WaitGroup
	wg.Add(goroutines)

	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()

			alice, err := GenerateX25519KeyPair()
			if err != nil {
				t.Errorf("GenerateX25519KeyPair (alice): %v", err)
				return
			}
			bob, err := GenerateX25519KeyPair()
			if err != nil {
				t.Errorf("GenerateX25519KeyPair (bob): %v", err)
				return
			}

			aliceKey, err := DeriveSharedKey(alice, bob.Public, []byte("salt"), []byte("info"), DefaultDerivedKeySize)
			if err != nil {
				t.Errorf("alice DeriveSharedKey: %v", err)
				return
			}
			bobKey, err := DeriveSharedKey(bob, alice.Public, []byte("salt"), []byte("info"), DefaultDerivedKeySize)
			if err != nil {
				t.Errorf("bob DeriveSharedKey: %v", err)
				return
			}

			if !bytes.Equal(aliceKey, bobKey) {
				t.Error("concurrent derived keys differ")
			}
		}()
	}

	wg.Wait()
}
