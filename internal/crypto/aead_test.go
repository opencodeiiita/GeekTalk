package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func checkAEADError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func checkPlaintext(t *testing.T, got, want []byte, err error) {
	t.Helper()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("round trip: got %d bytes, want %d, error: %v", len(got), len(want), err)
	}
}

// draft-irtf-cfrg-xchacha-03, Appendix A.3.1.
func TestAEADVector(t *testing.T) {
	key := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustHex(t, "404142434445464748494a4b4c4d4e4f5051525354555657")
	aad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	msg := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := mustHex(t, "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"+
		"731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"+
		"2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"+
		"21f9664c97637da9768812f615c68b13b52e"+"c0875924c1c7987947deafd8780acf49")
	got, err := SealWithNonce(key, nonce, msg, aad)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ciphertext and tag: %x, error: %v", got, err)
	}
	plain, err := OpenWithNonce(key, nonce, want, aad)
	checkPlaintext(t, plain, msg, err)
}

func checkRandomFormats(t *testing.T, send, recv, msg, aad []byte) {
	t.Helper()
	wire, err := Encrypt(send, msg, aad)
	if err != nil || len(wire) != AEADNonceSize+len(msg)+AEADOverhead {
		t.Fatalf("wire length %d, error %v", len(wire), err)
	}
	plain, err := Decrypt(recv, wire, aad)
	checkPlaintext(t, plain, msg, err)
	plain, err = OpenWithNonce(recv, wire[:AEADNonceSize], wire[AEADNonceSize:], aad)
	checkPlaintext(t, plain, msg, err)
	box, err := SealBox(send, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	if box.Version != 1 || box.Algorithm != "xchacha20-poly1305" || len(box.Nonce) != AEADNonceSize || len(box.Ciphertext) != len(msg)+AEADOverhead {
		t.Fatal("incorrect box format")
	}
	data, err := MarshalSealedBox(box)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := UnmarshalSealedBox(data)
	if err != nil {
		t.Fatal(err)
	}
	plain, err = OpenBox(recv, decoded, aad)
	checkPlaintext(t, plain, msg, err)
}

func TestAEADRoundTrips(t *testing.T) {
	key := make([]byte, AEADKeySize)
	for i, msg := range [][]byte{nil, {}, []byte("hello"), bytes.Repeat([]byte{0xff, 0}, 1<<19)} {
		for j, aad := range [][]byte{nil, {}, []byte("room")} {
			t.Run(fmt.Sprintf("payload%d/aad%d", i, j), func(t *testing.T) {
				nonce, err := GenerateNonce()
				if err != nil || len(nonce) != AEADNonceSize {
					t.Fatalf("nonce: %v, %v", nonce, err)
				}
				ct, err := SealWithNonce(key, nonce, msg, aad)
				if err != nil || len(ct) != len(msg)+AEADOverhead {
					t.Fatalf("seal length %d, error %v", len(ct), err)
				}
				plain, err := OpenWithNonce(key, nonce, ct, aad)
				checkPlaintext(t, plain, msg, err)
				checkRandomFormats(t, key, key, msg, aad)
			})
		}
	}
}

func TestAEADFreshNonces(t *testing.T) {
	key, msg := make([]byte, AEADKeySize), []byte("hello")
	var wires [2][]byte
	var boxes [2]*SealedBox
	for i := range wires {
		var err error
		wires[i], err = Encrypt(key, msg, nil)
		if err != nil {
			t.Fatal(err)
		}
		boxes[i], err = SealBox(key, msg, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Equal(wires[0][:AEADNonceSize], wires[1][:AEADNonceSize]) || bytes.Equal(wires[0][AEADNonceSize:], wires[1][AEADNonceSize:]) {
		t.Fatal("Encrypt repeated nonce or ciphertext")
	}
	if bytes.Equal(boxes[0].Nonce, boxes[1].Nonce) || bytes.Equal(boxes[0].Ciphertext, boxes[1].Ciphertext) {
		t.Fatal("SealBox repeated nonce or ciphertext")
	}
}

func TestAEADTamper(t *testing.T) {
	key, msg, aad := make([]byte, AEADKeySize), []byte("secret"), []byte("room")
	box, err := SealBox(key, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte, i int) []byte { out := bytes.Clone(b); out[i] ^= 1; return out }
	n, c := box.Nonce, box.Ciphertext
	for _, tc := range []struct {
		name                string
		key, nonce, ct, aad []byte
	}{
		{"key", flip(key, 0), n, c, aad},
		{"nonce", key, flip(n, 0), c, aad},
		{"ciphertext", key, n, flip(c, 0), aad},
		{"tag", key, n, flip(c, len(c)-1), aad},
		{"truncated", key, n, c[:len(c)-1], aad},
		{"wrong AAD", key, n, c, []byte("ROOM")},
		{"missing AAD", key, n, c, nil},
		{"extra AAD", key, n, c, []byte("room!")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := *box
			bad.Nonce, bad.Ciphertext = tc.nonce, tc.ct
			_, err := OpenWithNonce(tc.key, tc.nonce, tc.ct, tc.aad)
			checkAEADError(t, err, ErrDecryptionFailed)
			_, err = Decrypt(tc.key, append(bytes.Clone(tc.nonce), tc.ct...), tc.aad)
			checkAEADError(t, err, ErrDecryptionFailed)
			_, err = OpenBox(tc.key, &bad, tc.aad)
			checkAEADError(t, err, ErrDecryptionFailed)
		})
	}
}

func TestAEADLengths(t *testing.T) {
	key, nonce, tag := make([]byte, 32), make([]byte, 24), make([]byte, 16)
	box := &SealedBox{Version: 1, Algorithm: AEADAlgorithm, Nonce: nonce, Ciphertext: tag}
	for _, bad := range [][]byte{nil, {}, make([]byte, 31), make([]byte, 33)} {
		_, err := SealWithNonce(bad, nonce, nil, nil)
		checkAEADError(t, err, ErrInvalidAEADKey)
		_, err = OpenWithNonce(bad, nonce, tag, nil)
		checkAEADError(t, err, ErrInvalidAEADKey)
		_, err = Encrypt(bad, nil, nil)
		checkAEADError(t, err, ErrInvalidAEADKey)
		_, err = Decrypt(bad, nil, nil)
		checkAEADError(t, err, ErrInvalidAEADKey)
		_, err = SealBox(bad, nil, nil)
		checkAEADError(t, err, ErrInvalidAEADKey)
		_, err = OpenBox(bad, box, nil)
		checkAEADError(t, err, ErrInvalidAEADKey)
	}
	for _, bad := range [][]byte{nil, {}, make([]byte, 12), make([]byte, 23), make([]byte, 25)} {
		_, err := SealWithNonce(key, bad, nil, nil)
		checkAEADError(t, err, ErrInvalidNonce)
		_, err = OpenWithNonce(key, bad, tag, nil)
		checkAEADError(t, err, ErrInvalidNonce)
	}
	for _, bad := range [][]byte{nil, {}, tag[:AEADOverhead-1]} {
		_, err := OpenWithNonce(key, nonce, bad, nil)
		checkAEADError(t, err, ErrCiphertextTooShort)
		_, err = Decrypt(key, bad, nil)
		checkAEADError(t, err, ErrCiphertextTooShort)
	}
	_, err := Decrypt(key, make([]byte, AEADNonceSize+AEADOverhead-1), nil)
	checkAEADError(t, err, ErrCiphertextTooShort)
}

func TestSealedBoxValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		box  *SealedBox
		want error
	}{
		{"nil", nil, ErrInvalidSealedBox},
		{"version", &SealedBox{Version: 99}, ErrUnsupportedBoxVersion},
		{"algorithm", &SealedBox{Version: 1, Algorithm: "aes-256-gcm"}, ErrInvalidSealedBox},
		{"nonce", &SealedBox{Version: 1, Algorithm: AEADAlgorithm, Nonce: make([]byte, 23)}, ErrInvalidNonce},
		{"short", &SealedBox{Version: 1, Algorithm: AEADAlgorithm, Nonce: make([]byte, 24), Ciphertext: make([]byte, 15)}, ErrCiphertextTooShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A bad key must not mask an earlier structural error.
			_, err := OpenBox(nil, tc.box, nil)
			checkAEADError(t, err, tc.want)
			_, err = MarshalSealedBox(tc.box)
			checkAEADError(t, err, tc.want)
			data, err := json.Marshal(tc.box)
			if err != nil {
				t.Fatal(err)
			}
			_, err = UnmarshalSealedBox(data)
			checkAEADError(t, err, tc.want)
		})
	}
	for _, s := range []string{"{", "null", "[]", `{"nonce":"!"}`} {
		_, err := UnmarshalSealedBox([]byte(s))
		checkAEADError(t, err, ErrInvalidSealedBox)
	}
}

func TestAEADInputOwnership(t *testing.T) {
	// Include spare capacity in the snapshots to catch appends into caller buffers.
	watch := func(name string, b []byte) []byte {
		buf := append(bytes.Clone(b), bytes.Repeat([]byte{0xa5}, 64)...)
		before := bytes.Clone(buf)
		t.Cleanup(func() {
			if !bytes.Equal(buf, before) {
				t.Errorf("%s modified", name)
			}
		})
		return buf[:len(b)]
	}
	key := watch("key", make([]byte, AEADKeySize))
	nonce := watch("nonce", make([]byte, AEADNonceSize))
	msg, aad := watch("message", []byte("hello")), watch("aad", []byte("header"))
	ct, err := SealWithNonce(key, nonce, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := OpenWithNonce(key, nonce, watch("ciphertext", ct), aad)
	checkPlaintext(t, plain, msg, err)
	wire, err := Encrypt(key, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	plain, err = Decrypt(key, watch("wire", wire), aad)
	checkPlaintext(t, plain, msg, err)
	box, err := SealBox(key, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	box.Nonce = watch("box nonce", box.Nonce)
	box.Ciphertext = watch("box ciphertext", box.Ciphertext)
	plain, err = OpenBox(key, box, aad)
	checkPlaintext(t, plain, msg, err)
}

func TestAEADSharedKey(t *testing.T) {
	alice := mustKeyPair(t, rfc7748AlicePriv)
	bob := mustKeyPair(t, rfc7748BobPriv)
	info := []byte("GeekTalk AEAD integration")
	send, err := DeriveSharedKey(alice, bob.Public, nil, info, AEADKeySize)
	if err != nil {
		t.Fatal(err)
	}
	recv, err := DeriveSharedKey(bob, alice.Public, nil, info, AEADKeySize)
	if err != nil {
		t.Fatal(err)
	}
	checkRandomFormats(t, send, recv, []byte("hello"), []byte("room"))
}

func TestAEADConcurrent(t *testing.T) {
	key, msg, aad := make([]byte, AEADKeySize), []byte("hello"), []byte("room")
	for i := range 16 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			checkRandomFormats(t, key, key, msg, aad)
		})
	}
}
