package recoverypair

import (
	"crypto/sha256"
	"encoding/base32"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/canonjson"
)

// Label is the short name of a pair, which a person compares between programs: the SHA-256 of the recipient, MLKEM1024
// followed by P384, in the base32 of RFC 4648 in lower case and without padding, 52 characters. It stands in no file.
func (p Pair) Label() string {
	sum := sha256.Sum256(slices.Concat(p.MLKEM1024, p.P384))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
}

// Record is the public halves as a file keeps them: canonical JSON, with no line end. A bundle and the folder of a pair
// that is made alone hold the same bytes.
func (p Pair) Record() ([]byte, error) { return canonjson.Marshal(p) }
