package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/opencodeiiita/GeekTalk/internal/identity"
)

func newEnvelopeSender(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func checkEnvelopeError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func signedRoundTrip(t *testing.T, id *identity.Identity, e Envelope) {
	t.Helper()
	signing, err := e.SigningBytes()
	checkEnvelopeError(t, err, nil)
	checkEnvelopeError(t, e.Sign(id.Private), nil)
	checkEnvelopeError(t, e.Verify(id.Public), nil)
	first := bytes.Clone(e.Signature)
	checkEnvelopeError(t, e.Sign(id.Private), nil)
	if !bytes.Equal(first, e.Signature) {
		t.Fatal("signature changed")
	}
	again, err := e.SigningBytes()
	checkEnvelopeError(t, err, nil)
	if !bytes.Equal(signing, again) {
		t.Fatal("signing bytes changed")
	}
	wire, err := e.MarshalBinary()
	checkEnvelopeError(t, err, nil)
	h, err := e.Hash()
	checkEnvelopeError(t, err, nil)
	if h != sha256.Sum256(wire) {
		t.Fatal("hash does not cover the signed frame")
	}
	second, err := e.Hash()
	checkEnvelopeError(t, err, nil)
	if h != second {
		t.Fatal("hash changed")
	}
	var decoded Envelope
	input := bytes.Clone(wire)
	checkEnvelopeError(t, decoded.UnmarshalBinary(input), nil)
	clear(input)
	checkEnvelopeError(t, decoded.Verify(id.Public), nil)
	encoded, err := decoded.MarshalBinary()
	checkEnvelopeError(t, err, nil)
	digest, err := decoded.Hash()
	checkEnvelopeError(t, err, nil)
	if digest != h || !bytes.Equal(wire, encoded) {
		t.Fatal("round trip changed envelope")
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	id := newEnvelopeSender(t)
	var nilEnvelope *Envelope
	if nilEnvelope.Type() != MsgDM {
		t.Fatal("nil envelope must route as DM")
	}
	for _, room := range []string{"", "general"} {
		e := Envelope{Sender: id.Addr, Timestamp: 1700000000123, Room: room}
		want := MsgDM
		if room != "" {
			want = MsgRoomMessage
			e.Prev = [][32]byte{{1}, {2}}
		}
		var msg Message = &e
		if msg.Type() != want {
			t.Fatal("wrong message type")
		}
		for _, payload := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{0xab}, 512<<10)} {
			e.Payload = payload
			signedRoundTrip(t, id, e)
		}
	}
}

func TestEnvelopeCanonicalBytes(t *testing.T) {
	id := newEnvelopeSender(t)
	e := Envelope{Sender: id.Addr, Room: "山", Timestamp: 0x0102030405060708, Prev: [][32]byte{{1}, {2}}, Payload: []byte{0xff, 0}}
	// Construct the expected bytes independently of the production encoder.
	fields := []byte{1, 0, byte(len(id.Addr))}
	fields = append(fields, id.Addr.String()...)
	fields = append(fields, 0, 3, 0xe5, 0xb1, 0xb1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 2)
	fields = append(fields, e.Prev[0][:]...)
	fields = append(fields, e.Prev[1][:]...)
	fields = append(fields, 0, 0, 0, 2, 0xff, 0)
	signing, err := e.SigningBytes()
	checkEnvelopeError(t, err, nil)
	if !bytes.Equal(signing, append([]byte("geektalk-envelope-v1\x00"), fields...)) {
		t.Fatal("incorrect signing domain or field layout")
	}
	unsigned, err := e.MarshalBinary()
	checkEnvelopeError(t, err, nil)
	if !bytes.Equal(unsigned, append(bytes.Clone(fields), 0, 0)) {
		t.Fatal("incorrect unsigned layout")
	}
	var decoded Envelope
	checkEnvelopeError(t, decoded.UnmarshalBinary(unsigned), nil)
	checkEnvelopeError(t, e.Sign(id.Private), nil)
	wire, err := e.MarshalBinary()
	checkEnvelopeError(t, err, nil)
	expected := append(fields, 0, 64)
	expected = append(expected, e.Signature...)
	if !bytes.Equal(wire, expected) || !ed25519.Verify(id.Public, signing, e.Signature) {
		t.Fatal("incorrect signed layout")
	}
}

func TestEnvelopeAuthentication(t *testing.T) {
	id, other := newEnvelopeSender(t), newEnvelopeSender(t)
	e := Envelope{Sender: id.Addr, Timestamp: 42, Room: "general", Prev: [][32]byte{{1}, {2}}, Payload: []byte("hello")}
	checkEnvelopeError(t, e.Sign(id.Private), nil)
	for name, mutate := range map[string]func(*Envelope){
		"room":      func(x *Envelope) { x.Room = "other" },
		"timestamp": func(x *Envelope) { x.Timestamp++ },
		"parent":    func(x *Envelope) { x.Prev[1][31] ^= 1 },
		"order":     func(x *Envelope) { x.Prev[0], x.Prev[1] = x.Prev[1], x.Prev[0] },
		"payload":   func(x *Envelope) { x.Payload[0] ^= 1 },
		"signature": func(x *Envelope) { x.Signature[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			x := e
			x.Prev = append([][32]byte(nil), e.Prev...)
			x.Payload = bytes.Clone(e.Payload)
			x.Signature = bytes.Clone(e.Signature)
			mutate(&x)
			checkEnvelopeError(t, x.Verify(id.Public), ErrInvalidSignature)
		})
	}
	checkEnvelopeError(t, e.Sign(other.Private), ErrSenderKeyMismatch)
	checkEnvelopeError(t, e.Sign(nil), ErrSenderKeyMismatch)
	bad := bytes.Clone(id.Private)
	bad[0] ^= 1
	checkEnvelopeError(t, e.Sign(bad), ErrSenderKeyMismatch)
	checkEnvelopeError(t, e.Verify(id.Public), nil)
	checkEnvelopeError(t, e.Verify(other.Public), ErrSenderKeyMismatch)
	checkEnvelopeError(t, e.Verify(nil), ErrSenderKeyMismatch)
	e.Sender = other.Addr
	checkEnvelopeError(t, e.Verify(id.Public), ErrSenderKeyMismatch)
	checkEnvelopeError(t, e.Verify(other.Public), ErrInvalidSignature)
}

func TestEnvelopeValidation(t *testing.T) {
	id := newEnvelopeSender(t)
	var e *Envelope
	_, err := e.SigningBytes()
	checkEnvelopeError(t, err, ErrNilEnvelope)
	checkEnvelopeError(t, e.Sign(nil), ErrNilEnvelope)
	checkEnvelopeError(t, e.Verify(nil), ErrNilEnvelope)
	_, err = e.MarshalBinary()
	checkEnvelopeError(t, err, ErrNilEnvelope)
	checkEnvelopeError(t, e.UnmarshalBinary(nil), ErrNilEnvelope)
	_, err = e.Hash()
	checkEnvelopeError(t, err, ErrNilEnvelope)
	for _, tc := range []struct {
		e    Envelope
		want error
	}{
		{Envelope{Timestamp: 1}, ErrInvalidSender},
		{Envelope{Sender: "!", Timestamp: 1}, ErrInvalidSender},
		{Envelope{Sender: id.Addr}, ErrInvalidTimestamp},
		{Envelope{Sender: id.Addr, Timestamp: -1}, ErrInvalidTimestamp},
		{Envelope{Sender: id.Addr, Timestamp: 1, Room: strings.Repeat("x", MaxRoomNameLength+1)}, ErrInvalidRoom},
		{Envelope{Sender: id.Addr, Timestamp: 1, Room: "\xff"}, ErrInvalidRoom},
		{Envelope{Sender: id.Addr, Timestamp: 1, Prev: make([][32]byte, MaxPrevHashes+1)}, ErrTooManyPrevHashes},
		{Envelope{Sender: id.Addr, Timestamp: 1, Payload: make([]byte, MaxFrameSize+1)}, ErrEnvelopeTooLarge},
	} {
		_, err := tc.e.SigningBytes()
		checkEnvelopeError(t, err, tc.want)
		_, err = tc.e.MarshalBinary()
		checkEnvelopeError(t, err, tc.want)
		checkEnvelopeError(t, tc.e.Sign(id.Private), tc.want)
		checkEnvelopeError(t, tc.e.Verify(id.Public), tc.want)
	}
	e = &Envelope{Sender: id.Addr, Timestamp: 1}
	_, err = e.Hash()
	checkEnvelopeError(t, err, ErrInvalidSignature)
	checkEnvelopeError(t, e.Verify(id.Public), ErrInvalidSignature)
	e.Signature = []byte{1}
	_, err = e.MarshalBinary()
	checkEnvelopeError(t, err, ErrInvalidSignature)
}

func TestEnvelopeFrameLimit(t *testing.T) {
	id := newEnvelopeSender(t)
	e := Envelope{Sender: id.Addr, Room: strings.Repeat("é", 128), Timestamp: 1, Prev: make([][32]byte, 64)}
	header, err := e.MarshalBinary()
	checkEnvelopeError(t, err, nil)
	e.Payload = make([]byte, MaxFrameSize-len(header)-ed25519.SignatureSize)
	signedRoundTrip(t, id, e)
	checkEnvelopeError(t, e.Sign(id.Private), nil)
	wire, err := e.MarshalBinary()
	checkEnvelopeError(t, err, nil)
	if len(wire) != MaxFrameSize {
		t.Fatal("frame boundary miscalculated")
	}
	e.Payload = append(e.Payload, 1)
	_, err = e.MarshalBinary()
	checkEnvelopeError(t, err, ErrEnvelopeTooLarge)
	_, err = e.SigningBytes()
	checkEnvelopeError(t, err, ErrEnvelopeTooLarge)
	checkEnvelopeError(t, e.Sign(id.Private), ErrEnvelopeTooLarge)
}

func TestEnvelopeMalformedFrames(t *testing.T) {
	id := newEnvelopeSender(t)
	e := Envelope{Sender: id.Addr, Room: "a", Timestamp: 1, Prev: [][32]byte{{1}}, Payload: []byte("xyz")}
	checkEnvelopeError(t, e.Sign(id.Private), nil)
	wire, err := e.MarshalBinary()
	checkEnvelopeError(t, err, nil)
	target := Envelope{Sender: id.Addr, Timestamp: 99, Room: "keep", Payload: []byte("keep"), Prev: [][32]byte{{99}}, Signature: bytes.Repeat([]byte{9}, 64)}
	before := target
	before.Payload = bytes.Clone(target.Payload)
	before.Signature = bytes.Clone(target.Signature)
	before.Prev = append([][32]byte(nil), target.Prev...)
	reject := func(data []byte, want error) {
		t.Helper()
		checkEnvelopeError(t, target.UnmarshalBinary(data), want)
		if !reflect.DeepEqual(target, before) {
			t.Fatal("failed decode modified receiver")
		}
	}
	for i := 0; i < len(wire); i++ {
		reject(wire[:i], ErrMalformedEnvelope)
	}
	reject(append(bytes.Clone(wire), 1), ErrMalformedEnvelope)
	reject(make([]byte, MaxFrameSize+1), ErrEnvelopeTooLarge)
	room := 3 + len(id.Addr) + 2
	timestamp := room + 1
	count := timestamp + 8
	payloadLength := count + 2 + 32
	signatureLength := payloadLength + 4 + len(e.Payload)
	for _, tc := range []struct {
		offset int
		value  byte
		want   error
	}{
		{0, 99, ErrUnsupportedEnvelopeVersion},
		{3, '!', ErrInvalidSender},
		{room, 0xff, ErrInvalidRoom},
		{timestamp + 7, 0, ErrInvalidTimestamp},
		{count + 1, 65, ErrTooManyPrevHashes},
		{signatureLength + 1, 63, ErrInvalidSignature},
	} {
		data := bytes.Clone(wire)
		data[tc.offset] = tc.value
		reject(data, tc.want)
	}
	bad := bytes.Clone(wire)
	binary.BigEndian.PutUint32(bad[payloadLength:], 0xffffffff)
	reject(bad, ErrMalformedEnvelope)
}

func TestEnvelopeConcurrent(t *testing.T) {
	id := newEnvelopeSender(t)
	for i := range 16 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			signedRoundTrip(t, id, Envelope{Sender: id.Addr, Timestamp: int64(i + 1), Room: "general", Payload: []byte("hello")})
		})
	}
}
