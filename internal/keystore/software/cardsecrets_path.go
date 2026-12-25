package software

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"ritueel.id/ritueel/internal/wanted"
)

// CardSecretsDir is the folder of the sealed files in a bundle.
const CardSecretsDir = "sealed/cards"

const (
	// sealedExt ends the name of a sealed file.
	sealedExt = ".age"
	// sealedDigestChars is how many characters of the digest the name holds.
	sealedDigestChars = 8
)

// CardSecretsPath is the path in the bundle of the sealed file of a card:
// sealed/cards/<name>-<first 8 hex of the SHA-256 of the file>.age, with "/" as the separator.
func CardSecretsPath(card string, file []byte) (string, error) {
	if wanted.ValidName(card) != nil {
		return "", refuse(ErrParams, "the card is not the name of a card file")
	}
	if len(file) == 0 || len(file) > MaxCardSecretsFileSize {
		return "", refuse(ErrSealedFile, "the file is empty or longer than %d bytes", MaxCardSecretsFileSize)
	}
	sum := sha256.Sum256(file)
	return CardSecretsDir + "/" + card + "-" + hex.EncodeToString(sum[:])[:sealedDigestChars] + sealedExt, nil
}

// CheckCardSecretsPath checks that path is the name of a sealed file that fits the bytes of the
// file, and returns the name of its card.
func CheckCardSecretsPath(path string, file []byte) (string, error) {
	rest, inDir := strings.CutPrefix(path, CardSecretsDir+"/")
	rest, ext := strings.CutSuffix(rest, sealedExt)
	cut := len(rest) - sealedDigestChars - 1
	if !inDir || !ext || cut < 1 || wanted.ValidName(rest[:cut]) != nil {
		return "", refuse(ErrSealedFile, "the name is not the name of a sealed file of a card")
	}
	card := rest[:cut]
	want, err := CardSecretsPath(card, file)
	if err != nil {
		return "", err
	}
	if path != want {
		return "", refuse(ErrSealedFile, "the name does not fit the bytes of the file")
	}
	return card, nil
}
