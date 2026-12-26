package files

import (
	"bytes"
	"fmt"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The request of a second bundle for a copy of the secrets of a root card (record 0003, rule 9). It holds no secret and no name of a bundle.
// The answer is a sealed file of the card's secrets, which software.OpenCardSecretsAnswer holds to the request.

const (
	// MaxCardSecretsRequestSize is the most bytes of a request. A longer one is refused before anything of it is read.
	MaxCardSecretsRequestSize = 1 << 10

	cardSecretsRequestType = "card-secrets-request"
	cardSecretsRequestWhat = "card-secrets request"

	cardSecretsRequestSuffix = ".card-secrets.json"
	cardSecretsAnswerSuffix  = ".card-secrets.age"
)

// CardSecretsRequest names the card whose secrets are asked for, as the requester's bundle knows it.
type CardSecretsRequest struct {
	// Name is the name of the request: its folder is requests/<name>.
	Name string
	// Card is the name of the requester's card file, without ".yaml", and Serial the serial of the card, without leading zeros.
	Card   string
	Serial string
	// Generation is the generation that the answer is sealed for, from 1.
	Generation int64
}

type cardSecretsRequestJSON struct {
	Version    int64  `json:"version"`
	Type       string `json:"type"`
	Name       string `json:"name"`
	Card       string `json:"card"`
	Serial     string `json:"serial"`
	Generation int64  `json:"generation"`
}

// check holds a request to its rules. The errors repeat nothing of the request.
func (r CardSecretsRequest) check() error {
	c := checker{cardSecretsRequestWhat}
	switch {
	case !isStem(r.Name):
		return formatError(c.what, "name", "is not the name of a request")
	case wanted.ValidName(r.Card) != nil:
		return formatError(c.what, "card", "is not the name of a card file")
	case r.Serial == "0" || r.Serial == "" || wanted.SerialKey(r.Serial) != r.Serial:
		return formatError(c.what, "serial", "is not a serial of 1 to %d digits without leading zeros, other than 0", wanted.MaxSerialDigits)
	case r.Generation < 1 || r.Generation > MaxGeneration:
		return formatError(c.what, "generation", "is not a whole number from 1 to %d", MaxGeneration)
	}
	return nil
}

// Marshal checks the request and returns its bytes: canonical JSON.
func (r CardSecretsRequest) Marshal() ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	return canonjson.Marshal(&cardSecretsRequestJSON{Version: FormatVersion, Type: cardSecretsRequestType,
		Name: r.Name, Card: r.Card, Serial: r.Serial, Generation: r.Generation})
}

// ReadCardSecretsRequest reads the request of the folder requests/<name> strictly: at most [MaxCardSecretsRequestSize] bytes of canonical JSON,
// every member once, no other member, and the name of the folder as its own. No error repeats a byte of the file.
func ReadCardSecretsRequest(name string, data []byte) (CardSecretsRequest, error) {
	var none CardSecretsRequest
	// The texts of the JSON packages are not repeated: the file can be any file that a person put there.
	malformed := func(why string) (CardSecretsRequest, error) {
		return none, fmt.Errorf("%s: %s: %w", cardSecretsRequestWhat, why, strictjson.ErrMalformed)
	}
	if len(data) > MaxCardSecretsRequestSize {
		return malformed("the file is too long")
	}
	version, ok, err := strictjson.PeekInt(data, "version", MaxCardSecretsRequestSize)
	switch {
	case err != nil:
		return malformed("the file is not one JSON object")
	case !ok:
		return none, formatError(cardSecretsRequestWhat, "version", "is required and missing")
	case version != FormatVersion:
		return none, &VersionError{What: cardSecretsRequestWhat, Version: version}
	}
	var j cardSecretsRequestJSON
	if err := strictjson.Unmarshal(data, &j, strictjson.Options{MaxBytes: MaxCardSecretsRequestSize}); err != nil {
		return malformed("the file has an unknown or a repeated member, or a wrong type")
	}
	if canonical, err := canonjson.Canonicalize(data); err != nil || !bytes.Equal(canonical, data) {
		return malformed("the file is not canonical JSON")
	}
	r := CardSecretsRequest{Name: j.Name, Card: j.Card, Serial: j.Serial, Generation: j.Generation}
	if j.Type != cardSecretsRequestType {
		return none, formatError(cardSecretsRequestWhat, "type", "is not %s", cardSecretsRequestType)
	}
	if err := r.check(); err != nil {
		return none, err
	}
	if r.Name != name {
		return none, formatError(cardSecretsRequestWhat, "name", "is not the name of the folder of the request")
	}
	return r, nil
}

// CardSecretsRequestPaths are the paths in a bundle of the request of a name and of its answer: requests/<name>/<name>.card-secrets.json and
// requests/<name>/<name>.card-secrets.age.
func CardSecretsRequestPaths(name string) (request, answer string, err error) {
	if !isStem(name) {
		return "", "", formatError(cardSecretsRequestWhat, "name", "is not the name of a request")
	}
	base := "requests/" + name + "/" + name
	return base + cardSecretsRequestSuffix, base + cardSecretsAnswerSuffix, nil
}
