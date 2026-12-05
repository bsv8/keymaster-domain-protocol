package domain

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/adraffy/go-ens-normalize/ensip15"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	IntentContentType       = "application/vnd.keymaster.domain-intent+json"
	MaxNameBytes            = 255
	MaxBatchNames           = 100
	MaxBatchProfiles        = 1000
	OfficialSuffix          = "bsv8"
	YearSeconds       int64 = 365 * 24 * 60 * 60
	MaxSafeInteger          = 1<<53 - 1
)

type Owner struct {
	PublicKeyHex string `json:"publicKeyHex"`
}
type BitFS struct {
	SeedHashHex string `json:"seedHashHex"`
}
type Records struct {
	Text   map[string]string `json:"text,omitempty"`
	Avatar *BitFS            `json:"avatar,omitempty"`
	Header *BitFS            `json:"header,omitempty"`
}
type Name struct {
	Name      string  `json:"name"`
	Owner     Owner   `json:"owner"`
	Revision  int64   `json:"revision"`
	ExpiresAt int64   `json:"expiresAt"`
	Records   Records `json:"records"`
}

type Profile struct {
	PublicKeyHex string `json:"publicKeyHex"`
	Domain       string `json:"domain"`
	ExpiresAt    int64  `json:"expiresAt"`
	Records
}

func (n Name) Profile() Profile {
	return Profile{PublicKeyHex: n.Owner.PublicKeyHex, Domain: n.Name + "." + OfficialSuffix, ExpiresAt: n.ExpiresAt, Records: n.Records}
}

type ProfilesRequest struct {
	PublicKeys []string `json:"publicKeys"`
}

func DecodeProfilesRequest(raw []byte) (ProfilesRequest, error) {
	var input struct {
		PublicKeys []*string `json:"publicKeys"`
	}
	if err := DecodeJSON(raw, &input, "publicKeys"); err != nil {
		return ProfilesRequest{}, err
	}
	if input.PublicKeys == nil || len(input.PublicKeys) > MaxBatchProfiles {
		return ProfilesRequest{}, errors.New("expected up to 1000 public keys")
	}
	keys := make([]string, len(input.PublicKeys))
	for i, key := range input.PublicKeys {
		if key == nil {
			return ProfilesRequest{}, errors.New("public keys must be strings")
		}
		keys[i] = *key
	}
	return ProfilesRequest{PublicKeys: keys}, nil
}

type ProfileError struct {
	Code string `json:"code"`
}

type ProfileResult struct {
	PublicKeyHex string        `json:"publicKeyHex"`
	Profile      *Profile      `json:"profile,omitempty"`
	Error        *ProfileError `json:"error,omitempty"`
}

type ProfilesResponse struct {
	Revision int64           `json:"revision"`
	Results  []ProfileResult `json:"results"`
}
type Output struct {
	Amount int64  `json:"amount"`
	Script string `json:"script"`
}
type Order struct {
	ID                    string   `json:"orderId"`
	Operation             string   `json:"operation"`
	Name                  string   `json:"name"`
	Years                 int      `json:"years,omitempty"`
	ExpiresAt             int64    `json:"expiresAt"`
	Outputs               []Output `json:"outputs"`
	Status                string   `json:"status"`
	RegistrationExpiresAt int64    `json:"registrationExpiresAt,omitempty"`
	TxID                  string   `json:"txid,omitempty"`
}
type Listing struct {
	ID        string `json:"listingId"`
	Name      string `json:"name"`
	Seller    Owner  `json:"seller"`
	Price     int64  `json:"priceSats"`
	ExpiresAt int64  `json:"expiresAt"`
	Reserved  bool   `json:"reserved"`
}
type Intent struct {
	RequestID string          `json:"requestId"`
	Service   string          `json:"service"`
	Method    string          `json:"method"`
	Path      string          `json:"path"`
	Input     json.RawMessage `json:"input"`
}
type Proof struct {
	SignedEnvelope []byte `json:"signedEnvelope"`
	Signature      []byte `json:"signature"`
}
type SignedRequest struct {
	Intent []byte `json:"intent"`
	Proof  Proof  `json:"proof"`
}
type Fault struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Fault) Error() string { return e.Message }

func NormalizeName(value string) (string, error) {
	if !utf8.ValidString(value) || len(value) == 0 || len(value) > MaxNameBytes || strings.Contains(value, ".") {
		return "", errors.New("expected a single name label")
	}
	normalized, err := ensip15.Shared().Normalize(value)
	if err != nil || len(normalized) == 0 || len(normalized) > MaxNameBytes || strings.Contains(normalized, ".") {
		return "", errors.New("invalid name label")
	}
	return normalized, nil
}

func PublicKey(value string) (*secp256k1.PublicKey, error) {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 33 || value != strings.ToLower(value) {
		return nil, errors.New("expected a lowercase compressed public key")
	}
	return secp256k1.ParsePubKey(raw)
}

func PrimaryName(names []string, selected string) (string, string) {
	switch len(names) {
	case 0:
		return "", "name_not_found"
	case 1:
		return names[0], ""
	}
	for _, name := range names {
		if name == selected {
			return name, ""
		}
	}
	return "", "primary_name_required"
}

// DecodeJSON checks exact field names and duplicate keys before decoding typed input.
func DecodeJSON(raw []byte, target any, allowed ...string) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := readJSON(decoder, 0)
	if err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("unexpected JSON content")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return errors.New("expected a JSON object")
	}
	for key := range object {
		known := false
		for _, field := range allowed {
			if key == field {
				known = true
				break
			}
		}
		if !known {
			return errors.New("unknown field: " + key)
		}
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	return strict.Decode(target)
}

func readJSON(d *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("JSON nesting limit")
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		result := make(map[string]any)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			name := key.(string)
			if _, exists := result[name]; exists {
				return nil, errors.New("duplicate JSON key: " + name)
			}
			value, err := readJSON(d, depth+1)
			if err != nil {
				return nil, err
			}
			result[name] = value
		}
		_, err = d.Token()
		return result, err
	case json.Delim('['):
		for d.More() {
			if _, err := readJSON(d, depth+1); err != nil {
				return nil, err
			}
		}
		_, err = d.Token()
		return nil, err
	default:
		return token, nil
	}
}
