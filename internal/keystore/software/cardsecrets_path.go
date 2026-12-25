package software

import "ritueel.id/ritueel/internal/wanted"

// CardSecretsDir is the folder of the sealed files in a bundle.
const CardSecretsDir = "sealed/cards"

// CardSecretsPath is the path in the bundle of the sealed file of a card:
// sealed/cards/<name>-<first 8 hex of the SHA-256 of the file>.age, with "/" as the separator.
func CardSecretsPath(card string, file []byte) (string, error) {
	if wanted.ValidName(card) != nil {
		return "", refuse(ErrParams, "the card is not the name of a card file")
	}
	return sealedPath(ErrSealedFile, CardSecretsDir, card, file, MaxCardSecretsFileSize)
}

// CheckCardSecretsPath checks that path is the name of a sealed file that fits the bytes of the
// file, and returns the name of its card.
func CheckCardSecretsPath(path string, file []byte) (string, error) {
	card, ok := sealedName(path, CardSecretsDir)
	if !ok || wanted.ValidName(card) != nil {
		return "", refuse(ErrSealedFile, "the name is not the name of a sealed file of a card")
	}
	want, err := CardSecretsPath(card, file)
	if err != nil {
		return "", err
	}
	if path != want {
		return "", refuse(ErrSealedFile, "the name does not fit the bytes of the file")
	}
	return card, nil
}
