package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/opencodeiiita/GeekTalk/internal/crypto"
	"github.com/opencodeiiita/GeekTalk/internal/identity"
)

var _ Message = (*Envelope)(nil)

const (
	// EnvelopeVersion identifies the canonical wire encoding.
	EnvelopeVersion uint8 = 1
	// EnvelopeSignDomain separates envelope signatures from other signed data.
	EnvelopeSignDomain = "geektalk-envelope-v1"
	// MaxRoomNameLength limits the UTF-8 byte length of a room name.
	MaxRoomNameLength = 256
	// MaxPrevHashes bounds the number of parent messages.
	MaxPrevHashes = 64

	// Version, two string lengths, timestamp, parent count, payload and signature lengths.
	envelopeOverhead = 1 + 2 + 2 + 8 + 2 + 4 + 2
)

var (
	// ErrNilEnvelope reports a missing receiver.
	ErrNilEnvelope = errors.New("protocol: nil envelope")
	// ErrInvalidSender reports an invalid GeekTalk address.
	ErrInvalidSender = errors.New("protocol: invalid sender")
	// ErrInvalidTimestamp reports a nonpositive Unix millisecond value.
	ErrInvalidTimestamp = errors.New("protocol: invalid timestamp")
	// ErrInvalidRoom reports an oversized or invalid UTF-8 room name.
	ErrInvalidRoom = errors.New("protocol: invalid room")
	// ErrTooManyPrevHashes reports an excessive parent count.
	ErrTooManyPrevHashes = errors.New("protocol: too many previous hashes")
	// ErrEnvelopeTooLarge reports a frame exceeding MaxFrameSize.
	ErrEnvelopeTooLarge = errors.New("protocol: envelope too large")
	// ErrInvalidSignature reports a missing, malformed or unverifiable signature.
	ErrInvalidSignature = errors.New("protocol: invalid signature")
	// ErrSenderKeyMismatch reports a key that cannot represent the sender.
	ErrSenderKeyMismatch = errors.New("protocol: sender key mismatch")
	// ErrMalformedEnvelope reports invalid framing, truncation or trailing bytes.
	ErrMalformedEnvelope = errors.New("protocol: malformed envelope")
	// ErrUnsupportedEnvelopeVersion reports an unknown wire version.
	ErrUnsupportedEnvelopeVersion = errors.New("protocol: unsupported envelope version")
)

// Type returns MsgDM for nil or direct messages and MsgRoomMessage otherwise.
func (e *Envelope) Type() MsgType {
	if e == nil || e.Room == "" {
		return MsgDM
	}
	return MsgRoomMessage
}

// validate returns the sender ID and the unsigned wire size, including the
// signature length prefix. Signing must leave room for a full signature.
func (e *Envelope) validate(sigSize int) (identity.NodeID, int, error) {
	if e == nil {
		return identity.NodeID{}, 0, fmt.Errorf("validate: %w", ErrNilEnvelope)
	}
	// A 37-byte Base58Check address fits within 51 characters. Bound the
	// input before passing untrusted strings to the big integer decoder.
	if len(e.Sender) > 51 {
		return identity.NodeID{}, 0, fmt.Errorf("%w: address too long", ErrInvalidSender)
	}
	id, err := identity.ParseAddress(e.Sender.String())
	if err != nil {
		return id, 0, fmt.Errorf("%w: %v", ErrInvalidSender, err)
	}
	switch {
	case e.Timestamp <= 0:
		return id, 0, fmt.Errorf("%w: %d", ErrInvalidTimestamp, e.Timestamp)
	case len(e.Room) > MaxRoomNameLength || !utf8.ValidString(e.Room):
		return id, 0, fmt.Errorf("%w: expected up to %d UTF-8 bytes", ErrInvalidRoom, MaxRoomNameLength)
	case len(e.Prev) > MaxPrevHashes:
		return id, 0, fmt.Errorf("%w: %d", ErrTooManyPrevHashes, len(e.Prev))
	}
	size := envelopeOverhead + len(e.Sender) + len(e.Room) + len(e.Prev)*sha256.Size
	if len(e.Payload) > MaxFrameSize-size-sigSize {
		return id, 0, fmt.Errorf("%w: limit %d", ErrEnvelopeTooLarge, MaxFrameSize)
	}
	return id, size + len(e.Payload), nil
}

// appendFields is shared by signing and wire encoding. All lengths have
// already been bounded by validate.
func (e *Envelope) appendFields(dst []byte) []byte {
	be := binary.BigEndian
	dst = append(dst, EnvelopeVersion)
	dst = be.AppendUint16(dst, uint16(len(e.Sender)))
	dst = append(dst, e.Sender.String()...)
	dst = be.AppendUint16(dst, uint16(len(e.Room)))
	dst = append(dst, e.Room...)
	dst = be.AppendUint64(dst, uint64(e.Timestamp))
	dst = be.AppendUint16(dst, uint16(len(e.Prev)))
	for i := range e.Prev {
		dst = append(dst, e.Prev[i][:]...)
	}
	dst = be.AppendUint32(dst, uint32(len(e.Payload)))
	return append(dst, e.Payload...)
}

func (e *Envelope) signingBytes(size int) []byte {
	const prefix = EnvelopeSignDomain + "\x00"
	dst := make([]byte, 0, len(prefix)+size-2)
	return e.appendFields(append(dst, prefix...))
}

// SigningBytes returns the domain-separated canonical message without its signature.
func (e *Envelope) SigningBytes() ([]byte, error) {
	_, size, err := e.validate(ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	return e.signingBytes(size), nil
}

// Sign replaces the signature only after checking the sender and signing successfully.
func (e *Envelope) Sign(priv ed25519.PrivateKey) error {
	id, size, err := e.validate(ed25519.SignatureSize)
	if err != nil {
		return err
	}
	signer, err := identity.FromPrivateKey(priv)
	if err != nil || signer.ID != id || !priv.Equal(ed25519.NewKeyFromSeed(priv.Seed())) {
		return fmt.Errorf("sign: %w", ErrSenderKeyMismatch)
	}
	sig, err := crypto.Sign(priv, e.signingBytes(size))
	if err != nil {
		return fmt.Errorf("sign envelope: %w", err)
	}
	e.Signature = sig
	return nil
}

// Verify authenticates all unsigned fields and binds the public key to Sender.
func (e *Envelope) Verify(pub ed25519.PublicKey) error {
	id, size, err := e.validate(ed25519.SignatureSize)
	if err != nil {
		return err
	}
	if len(e.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: length %d", ErrInvalidSignature, len(e.Signature))
	}
	signer, err := identity.NodeIDFromPublicKey(pub)
	if err != nil || signer != id {
		return fmt.Errorf("verify: %w", ErrSenderKeyMismatch)
	}
	if !crypto.Verify(pub, e.signingBytes(size), e.Signature) {
		return fmt.Errorf("verify: %w", ErrInvalidSignature)
	}
	return nil
}

// MarshalBinary encodes a signed or unsigned envelope in canonical wire order.
func (e *Envelope) MarshalBinary() ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("marshal: %w", ErrNilEnvelope)
	}
	n := len(e.Signature)
	if n != 0 && n != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: length %d", ErrInvalidSignature, n)
	}
	_, size, err := e.validate(n)
	if err != nil {
		return nil, err
	}
	dst := e.appendFields(make([]byte, 0, size+n))
	dst = binary.BigEndian.AppendUint16(dst, uint16(n))
	return append(dst, e.Signature...), nil
}

// readField consumes exactly one length-prefixed field, without allocating
// based on an untrusted length.
func readField(buf *bytes.Buffer, width int) ([]byte, error) {
	prefix := buf.Next(width)
	if len(prefix) != width {
		return nil, fmt.Errorf("%w: missing length", ErrMalformedEnvelope)
	}
	var n uint32
	if width == 2 {
		n = uint32(binary.BigEndian.Uint16(prefix))
	} else {
		n = binary.BigEndian.Uint32(prefix)
	}
	if uint64(n) > uint64(buf.Len()) {
		return nil, fmt.Errorf("%w: truncated field", ErrMalformedEnvelope)
	}
	return buf.Next(int(n)), nil
}

// UnmarshalBinary replaces e only after a complete, structurally valid frame.
// Use Verify separately to authenticate a decoded envelope.
func (e *Envelope) UnmarshalBinary(data []byte) error {
	if e == nil {
		return fmt.Errorf("unmarshal: %w", ErrNilEnvelope)
	}
	if len(data) > MaxFrameSize {
		return fmt.Errorf("%w: %d bytes", ErrEnvelopeTooLarge, len(data))
	}
	if len(data) == 0 {
		return fmt.Errorf("%w: empty frame", ErrMalformedEnvelope)
	}
	if data[0] != EnvelopeVersion {
		return fmt.Errorf("%w: %d", ErrUnsupportedEnvelopeVersion, data[0])
	}
	buf := bytes.NewBuffer(data[1:])
	sender, err := readField(buf, 2)
	if err != nil {
		return err
	}
	room, err := readField(buf, 2)
	if err != nil {
		return err
	}
	var next Envelope
	next.Sender = identity.Address(sender)
	next.Room = string(room)
	var count uint16
	if binary.Read(buf, binary.BigEndian, &next.Timestamp) != nil || binary.Read(buf, binary.BigEndian, &count) != nil {
		return fmt.Errorf("%w: truncated header", ErrMalformedEnvelope)
	}
	if count > MaxPrevHashes {
		return fmt.Errorf("%w: %d", ErrTooManyPrevHashes, count)
	}
	if count > 0 {
		next.Prev = make([][32]byte, count)
		for i := range next.Prev {
			if copy(next.Prev[i][:], buf.Next(32)) != 32 {
				return fmt.Errorf("%w: truncated parent hash", ErrMalformedEnvelope)
			}
		}
	}
	payload, err := readField(buf, 4)
	if err != nil {
		return err
	}
	sig, err := readField(buf, 2)
	if err != nil {
		return err
	}
	if len(sig) != 0 && len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: length %d", ErrInvalidSignature, len(sig))
	}
	if buf.Len() != 0 {
		return fmt.Errorf("%w: trailing bytes", ErrMalformedEnvelope)
	}
	next.Payload = payload
	if _, _, err := next.validate(len(sig)); err != nil {
		return err
	}
	next.Payload = bytes.Clone(payload)
	next.Signature = bytes.Clone(sig)
	*e = next
	return nil
}

// Hash returns the SHA-256 digest of the signed wire encoding. It does not verify the signature.
func (e *Envelope) Hash() ([32]byte, error) {
	if e == nil {
		return [32]byte{}, fmt.Errorf("hash: %w", ErrNilEnvelope)
	}
	if len(e.Signature) != ed25519.SignatureSize {
		return [32]byte{}, fmt.Errorf("hash: %w", ErrInvalidSignature)
	}
	data, err := e.MarshalBinary()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}
