package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func generateTestKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey() unexpected error: %v", err)
	}
	return pub, priv
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	pub, priv := generateTestKeypair(t)
	otherPub, _ := generateTestKeypair(t)

	largePayload := bytes.Repeat([]byte("geektalk-message-"), 4096)
	messages := []struct {
		name string
		msg  []byte
	}{
		{name: "empty", msg: nil},
		{name: "short", msg: []byte("hello geektalk")},
		{name: "large", msg: largePayload},
	}

	for _, tc := range messages {
		t.Run(tc.name, func(t *testing.T) {
			sig1, err := Sign(priv, tc.msg)
			if err != nil {
				t.Fatalf("Sign() unexpected error: %v", err)
			}
			if len(sig1) != SignatureSize {
				t.Fatalf("sig length = %d, want %d", len(sig1), SignatureSize)
			}

			// Ed25519 signing is deterministic.
			sig2, err := Sign(priv, tc.msg)
			if err != nil {
				t.Fatalf("second Sign() unexpected error: %v", err)
			}
			if !bytes.Equal(sig1, sig2) {
				t.Error("Sign() was not deterministic for the same key and message")
			}

			if !Verify(pub, tc.msg, sig1) {
				t.Error("Verify() = false for valid signature")
			}
			if Verify(otherPub, tc.msg, sig1) {
				t.Error("Verify() = true for wrong public key")
			}
			if Verify(pub, append([]byte("x"), tc.msg...), sig1) {
				t.Error("Verify() = true for tampered message")
			}

			badSig := bytes.Clone(sig1)
			badSig[0] ^= 0xff
			if Verify(pub, tc.msg, badSig) {
				t.Error("Verify() = true for tampered signature")
			}
		})
	}
}

func TestSignAndVerifyPanicSafety(t *testing.T) {
	pub, priv := generateTestKeypair(t)
	msg := []byte("panic-safety")
	sig, err := Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign() unexpected error: %v", err)
	}

	badPrivs := []ed25519.PrivateKey{
		nil,
		{},
		make(ed25519.PrivateKey, PrivateKeySize-1),
		make(ed25519.PrivateKey, PrivateKeySize+1),
	}
	for _, bad := range badPrivs {
		if _, err := Sign(bad, msg); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("Sign(len=%d) error = %v, want %v", len(bad), err, ErrInvalidPrivateKey)
		}
		if _, err := SignWithDomain(bad, "domain", msg); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("SignWithDomain(len=%d) error = %v, want %v", len(bad), err, ErrInvalidPrivateKey)
		}
		if _, err := SignDetached(bad, "domain", msg); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("SignDetached(len=%d) error = %v, want %v", len(bad), err, ErrInvalidPrivateKey)
		}
	}

	badPubs := []ed25519.PublicKey{
		nil,
		{},
		make(ed25519.PublicKey, PublicKeySize-1),
		make(ed25519.PublicKey, PublicKeySize+1),
	}
	for _, bad := range badPubs {
		if Verify(bad, msg, sig) {
			t.Errorf("Verify(pub len=%d) = true, want false", len(bad))
		}
		if VerifyWithDomain(bad, "domain", msg, sig) {
			t.Errorf("VerifyWithDomain(pub len=%d) = true, want false", len(bad))
		}
	}

	badSigs := [][]byte{
		nil,
		{},
		make([]byte, SignatureSize-1),
		make([]byte, SignatureSize+1),
	}
	for _, bad := range badSigs {
		if Verify(pub, msg, bad) {
			t.Errorf("Verify(sig len=%d) = true, want false", len(bad))
		}
		if VerifyWithDomain(pub, "domain", msg, bad) {
			t.Errorf("VerifyWithDomain(sig len=%d) = true, want false", len(bad))
		}
	}
}

func TestSignAndVerifyWithDomain(t *testing.T) {
	pub, priv := generateTestKeypair(t)

	// Empty domain must be rejected.
	if _, err := SignWithDomain(priv, "", []byte("msg")); !errors.Is(err, ErrEmptyDomain) {
		t.Errorf("SignWithDomain(empty domain) error = %v, want %v", err, ErrEmptyDomain)
	}
	sigValid, err := SignWithDomain(priv, "geektalk.chat.v1", []byte("hello"))
	if err != nil {
		t.Fatalf("SignWithDomain() unexpected error: %v", err)
	}
	if !VerifyWithDomain(pub, "geektalk.chat.v1", []byte("hello"), sigValid) {
		t.Error("VerifyWithDomain() = false for valid domain-separated signature")
	}
	if VerifyWithDomain(pub, "", []byte("hello"), sigValid) {
		t.Error("VerifyWithDomain() = true for empty domain")
	}
	if VerifyWithDomain(pub, "geektalk.peer.v1", []byte("hello"), sigValid) {
		t.Error("VerifyWithDomain() = true for mismatched domain")
	}

	// Concatenation ambiguity test: ("ab", "c") vs ("a", "bc").
	sigAB, err := SignWithDomain(priv, "ab", []byte("c"))
	if err != nil {
		t.Fatalf("SignWithDomain(ab, c) error: %v", err)
	}
	sigA, err := SignWithDomain(priv, "a", []byte("bc"))
	if err != nil {
		t.Fatalf("SignWithDomain(a, bc) error: %v", err)
	}
	if bytes.Equal(sigAB, sigA) {
		t.Error("domain-separated signatures collided for (ab, c) and (a, bc)")
	}
	if VerifyWithDomain(pub, "a", []byte("bc"), sigAB) {
		t.Error("VerifyWithDomain(a, bc) accepted signature for (ab, c)")
	}
	if VerifyWithDomain(pub, "ab", []byte("c"), sigA) {
		t.Error("VerifyWithDomain(ab, c) accepted signature for (a, bc)")
	}
}

func TestDetachedSignatureRoundTripAndDefensiveCopy(t *testing.T) {
	pub, priv := generateTestKeypair(t)
	origPriv := ed25519.PrivateKey(bytes.Clone(priv))
	msg := []byte("detached-payload")
	origMsg := bytes.Clone(msg)
	domain := "geektalk.detached.v1"

	ds, err := SignDetached(priv, domain, msg)
	if err != nil {
		t.Fatalf("SignDetached() unexpected error: %v", err)
	}

	// Mutating caller slices must not alter DetachedSignature or fail verification.
	for i := range priv {
		priv[i] ^= 0xff
	}
	for i := range msg {
		msg[i] ^= 0xff
	}

	if !bytes.Equal(ds.PublicKey, pub) {
		t.Error("DetachedSignature.PublicKey does not match signer public key")
	}
	if err := VerifyDetached(ds, domain, origMsg); err != nil {
		t.Fatalf("VerifyDetached() unexpected error after caller mutation: %v", err)
	}

	raw, err := MarshalDetached(ds)
	if err != nil {
		t.Fatalf("MarshalDetached() unexpected error: %v", err)
	}

	decoded, err := UnmarshalDetached(raw)
	if err != nil {
		t.Fatalf("UnmarshalDetached() unexpected error: %v", err)
	}
	if err := VerifyDetached(decoded, domain, origMsg); err != nil {
		t.Fatalf("VerifyDetached(decoded) unexpected error: %v", err)
	}

	// Confirm original key matches decoded public key.
	rePub, ok := origPriv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("origPriv.Public() did not return ed25519.PublicKey")
	}
	if !bytes.Equal(decoded.PublicKey, rePub) {
		t.Error("decoded PublicKey does not match original public key")
	}
}

func TestDetachedSignatureErrors(t *testing.T) {
	_, priv := generateTestKeypair(t)
	otherPub, _ := generateTestKeypair(t)
	msg := []byte("signed-body")
	domain := "geektalk.msg.v1"

	valid, err := SignDetached(priv, domain, msg)
	if err != nil {
		t.Fatalf("SignDetached() unexpected error: %v", err)
	}

	if _, err := SignDetached(priv, "", msg); !errors.Is(err, ErrEmptyDomain) {
		t.Errorf("SignDetached(empty domain) error = %v, want %v", err, ErrEmptyDomain)
	}
	if err := VerifyDetached(nil, domain, msg); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Errorf("VerifyDetached(nil) error = %v, want %v", err, ErrInvalidDetachedSignature)
	}
	if _, err := MarshalDetached(nil); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Errorf("MarshalDetached(nil) error = %v, want %v", err, ErrInvalidDetachedSignature)
	}
	if err := VerifyDetached(valid, "", msg); !errors.Is(err, ErrEmptyDomain) {
		t.Errorf("VerifyDetached(empty expectedDomain) error = %v, want %v", err, ErrEmptyDomain)
	}
	if err := VerifyDetached(valid, "other.domain", msg); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Errorf("VerifyDetached(wrong domain) error = %v, want %v", err, ErrInvalidDetachedSignature)
	}
	if err := VerifyDetached(valid, domain, []byte("tampered")); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("VerifyDetached(tampered msg) error = %v, want %v", err, ErrInvalidSignature)
	}

	tamperedSig := *valid
	tamperedSig.Signature = bytes.Clone(valid.Signature)
	tamperedSig.Signature[0] ^= 0xff
	if err := VerifyDetached(&tamperedSig, domain, msg); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("VerifyDetached(tampered sig) error = %v, want %v", err, ErrInvalidSignature)
	}

	tamperedPub := *valid
	tamperedPub.PublicKey = bytes.Clone(otherPub)
	if err := VerifyDetached(&tamperedPub, domain, msg); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("VerifyDetached(tampered pub) error = %v, want %v", err, ErrInvalidSignature)
	}

	badAlg := *valid
	badAlg.Algorithm = "rsa"
	if err := VerifyDetached(&badAlg, domain, msg); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Errorf("VerifyDetached(bad alg) error = %v, want %v", err, ErrInvalidDetachedSignature)
	}
	if _, err := MarshalDetached(&badAlg); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Errorf("MarshalDetached(bad alg) error = %v, want %v", err, ErrInvalidDetachedSignature)
	}

	badVersion := *valid
	badVersion.Version = 99
	if err := VerifyDetached(&badVersion, domain, msg); !errors.Is(err, ErrUnsupportedSignatureVersion) {
		t.Errorf("VerifyDetached(version 99) error = %v, want %v", err, ErrUnsupportedSignatureVersion)
	}
	if _, err := MarshalDetached(&badVersion); !errors.Is(err, ErrUnsupportedSignatureVersion) {
		t.Errorf("MarshalDetached(version 99) error = %v, want %v", err, ErrUnsupportedSignatureVersion)
	}

	// Malformed JSON and invalid unmarshaled payloads.
	if _, err := UnmarshalDetached([]byte("{bad-json")); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Errorf("UnmarshalDetached(malformed) error = %v, want %v", err, ErrInvalidDetachedSignature)
	}
	rawBadVersion, err := json.Marshal(&badVersion)
	if err != nil {
		t.Fatalf("json.Marshal() error: %v", err)
	}
	if _, err := UnmarshalDetached(rawBadVersion); !errors.Is(err, ErrUnsupportedSignatureVersion) {
		t.Errorf("UnmarshalDetached(version 99) error = %v, want %v", err, ErrUnsupportedSignatureVersion)
	}

	badPubLen := *valid
	badPubLen.PublicKey = []byte{1, 2, 3}
	if err := VerifyDetached(&badPubLen, domain, msg); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("VerifyDetached(bad pub len) error = %v, want %v", err, ErrInvalidPublicKey)
	}
	rawBadPubLen, err := json.Marshal(&badPubLen)
	if err != nil {
		t.Fatalf("json.Marshal() error: %v", err)
	}
	if _, err := UnmarshalDetached(rawBadPubLen); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("UnmarshalDetached(bad pub len) error = %v, want %v", err, ErrInvalidPublicKey)
	}

	badSigLen := *valid
	badSigLen.Signature = []byte{1, 2, 3}
	if err := VerifyDetached(&badSigLen, domain, msg); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("VerifyDetached(bad sig len) error = %v, want %v", err, ErrInvalidSignature)
	}
	rawBadSigLen, err := json.Marshal(&badSigLen)
	if err != nil {
		t.Fatalf("json.Marshal() error: %v", err)
	}
	if _, err := UnmarshalDetached(rawBadSigLen); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("UnmarshalDetached(bad sig len) error = %v, want %v", err, ErrInvalidSignature)
	}

	emptyDomain := *valid
	emptyDomain.Domain = ""
	if _, err := MarshalDetached(&emptyDomain); !errors.Is(err, ErrEmptyDomain) {
		t.Errorf("MarshalDetached(empty domain) error = %v, want %v", err, ErrEmptyDomain)
	}
	rawEmptyDomain, err := json.Marshal(&emptyDomain)
	if err != nil {
		t.Fatalf("json.Marshal() error: %v", err)
	}
	if _, err := UnmarshalDetached(rawEmptyDomain); !errors.Is(err, ErrEmptyDomain) {
		t.Errorf("UnmarshalDetached(empty domain) error = %v, want %v", err, ErrEmptyDomain)
	}
}

func TestConcurrentSignAndVerify(t *testing.T) {
	pub, priv := generateTestKeypair(t)
	msg := []byte("concurrent-geektalk-message")
	const domain = "geektalk.concurrent.v1"
	const workers = 16

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()

			sig, err := Sign(priv, msg)
			if err != nil {
				t.Errorf("Sign() error: %v", err)
				return
			}
			if !Verify(pub, msg, sig) {
				t.Error("Verify() failed")
			}

			dSig, err := SignWithDomain(priv, domain, msg)
			if err != nil {
				t.Errorf("SignWithDomain() error: %v", err)
				return
			}
			if !VerifyWithDomain(pub, domain, msg, dSig) {
				t.Error("VerifyWithDomain() failed")
			}

			ds, err := SignDetached(priv, domain, msg)
			if err != nil {
				t.Errorf("SignDetached() error: %v", err)
				return
			}
			if err := VerifyDetached(ds, domain, msg); err != nil {
				t.Errorf("VerifyDetached() error: %v", err)
			}
		}()
	}
	wg.Wait()
}
