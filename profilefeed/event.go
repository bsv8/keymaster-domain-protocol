// Package profilefeed defines signed owner profile updates carried by SSP.
package profilefeed

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	domain "github.com/bsv8/keymaster-domain-protocol"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const signatureDomain = "keymaster.domain.profile-update.v1"

type Update struct {
	Network   string          `json:"network"`
	Revision  int64           `json:"revision"`
	PublicKey string          `json:"publicKeyHex"`
	Profile   *domain.Profile `json:"profile"`
}

type packet struct {
	Update    Update `json:"update"`
	Signature string `json:"signature"`
}

func Channel(network string, publisher *secp.PublicKey) string {
	return signatureDomain + ":" + network + ":" + hex.EncodeToString(publisher.SerializeCompressed())
}

func digest(update Update) ([32]byte, error) {
	body, err := json.Marshal(update)
	return sha256.Sum256(append([]byte(signatureDomain+"\x00"), body...)), err
}

func Sign(update Update, key *secp.PrivateKey) ([]byte, error) {
	hash, err := digest(update)
	if err != nil {
		return nil, err
	}
	signature := ecdsa.SignCompact(key, hash[:], true)[1:]
	return json.Marshal(packet{update, hex.EncodeToString(signature)})
}

func Verify(raw []byte, network string, publisher *secp.PublicKey) (Update, error) {
	var p packet
	if err := json.Unmarshal(raw, &p); err != nil {
		return Update{}, err
	}
	u := p.Update
	if u.Network != network || u.Revision < 1 || u.Revision > domain.MaxSafeInteger {
		return Update{}, errors.New("invalid profile update scope")
	}
	if _, err := domain.PublicKey(u.PublicKey); err != nil {
		return Update{}, err
	}
	if u.Profile != nil && u.Profile.PublicKeyHex != u.PublicKey {
		return Update{}, errors.New("profile owner mismatch")
	}
	signature, err := hex.DecodeString(p.Signature)
	if err != nil || len(signature) != 64 {
		return Update{}, errors.New("invalid profile update signature")
	}
	var r, s secp.ModNScalar
	if r.SetByteSlice(signature[:32]) || r.IsZero() || s.SetByteSlice(signature[32:]) || s.IsZero() || s.IsOverHalfOrder() {
		return Update{}, errors.New("invalid profile update signature")
	}
	hash, err := digest(u)
	if err != nil {
		return Update{}, err
	}
	if !ecdsa.NewSignature(&r, &s).Verify(hash[:], publisher) {
		return Update{}, errors.New("profile update signature mismatch")
	}
	return u, nil
}
