package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

var quotePrefix = []byte{'k', 'm', 'd', 1}

type RegistrationQuote struct {
	Name              string `json:"name"`
	Amount            uint64 `json:"amount"`
	StopHeight        uint64 `json:"stopHeight"`
	Years             int    `json:"years"`
	BuyerPublicKeyHex string `json:"buyerPublicKeyHex"`
}

func (q RegistrationQuote) encode() ([]byte, error) {
	name, err := NormalizeName(q.Name)
	if err != nil || name != q.Name || q.Amount == 0 || q.Amount > MaxSafeInteger ||
		q.StopHeight == 0 || q.StopHeight > MaxSafeInteger || q.Years < 1 || q.Years > 100 {
		return nil, errors.New("invalid registration quote")
	}
	key, err := PublicKey(q.BuyerPublicKeyHex)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), quotePrefix...)
	out = binary.AppendUvarint(out, q.Amount)
	out = binary.AppendUvarint(out, q.StopHeight)
	out = append(out, byte(q.Years))
	out = append(out, key.SerializeCompressed()...)
	return append(out, q.Name...), nil
}

func SignRegistrationQuote(q RegistrationQuote, key *secp256k1.PrivateKey) ([]byte, error) {
	payload, err := q.encode()
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(payload)
	signature := ecdsa.SignCompact(key, digest[:], true)
	return quoteScript(append(payload, signature[1:]...)), nil
}

func quoteScript(payload []byte) []byte {
	script := []byte{0, 0x6a}
	if len(payload) <= 75 {
		script = append(script, byte(len(payload)))
	} else if len(payload) <= 255 {
		script = append(script, 0x4c, byte(len(payload)))
	} else {
		script = binary.LittleEndian.AppendUint16(append(script, 0x4d), uint16(len(payload)))
	}
	return append(script, payload...)
}

func VerifyRegistrationQuote(script []byte, key *secp256k1.PublicKey) (RegistrationQuote, error) {
	var q RegistrationQuote
	invalid := errors.New("invalid registration quote script")
	if len(script) < 3 || script[0] != 0 || script[1] != 0x6a {
		return q, invalid
	}
	offset := 3
	switch script[2] {
	case 0x4c:
		offset++
	case 0x4d:
		offset += 2
	}
	if len(script) < offset+len(quotePrefix)+2+1+33+1+64 ||
		len(script) > 380 || !bytes.Equal(script, quoteScript(script[offset:])) {
		return q, invalid
	}
	payload := script[offset : len(script)-64]
	if !bytes.HasPrefix(payload, quotePrefix) {
		return q, invalid
	}
	fields := payload[len(quotePrefix):]
	amount, n := binary.Uvarint(fields)
	if n < 1 {
		return q, invalid
	}
	height, h := binary.Uvarint(fields[n:])
	if h < 1 || len(fields[n+h:]) < 35 {
		return q, invalid
	}
	tail := fields[n+h:]
	q = RegistrationQuote{string(tail[34:]), amount, height, int(tail[0]), hex.EncodeToString(tail[1:34])}
	canonical, err := q.encode()
	if err != nil || !bytes.Equal(canonical, payload) {
		return q, invalid
	}
	sig := script[len(script)-64:]
	digest := sha256.Sum256(payload)
	var r, s secp256k1.ModNScalar
	if r.SetByteSlice(sig[:32]) || s.SetByteSlice(sig[32:]) || r.IsZero() || s.IsZero() ||
		s.IsOverHalfOrder() || !ecdsa.NewSignature(&r, &s).Verify(digest[:], key) {
		return q, errors.New("invalid registration quote signature")
	}
	return q, nil
}
