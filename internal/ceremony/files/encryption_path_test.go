package files_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
)

// The name of a backup is made and read in two places: here, for the ceremony and the history, and beside the sealing of the file. They agree.
func TestEncryptionKeyPathAgreesWithTheOneOfTheSealedFile(t *testing.T) {
	data := []byte("the bytes of a backup")
	fp, digest := strings.Repeat("ab", 20), files.Digest(data)
	path := files.EncryptionKeyPath(fp, digest)
	if theirs, err := software.EncryptionKeyPath(fp, data); err != nil || theirs != path || path == "" {
		t.Fatalf("%q and %q, %v", path, theirs, err)
	}
	if got, err := software.CheckEncryptionKeyPath(path, data); err != nil || got != fp || !files.EncryptionKeyFits(files.FileRef{Path: path, SHA256: digest}) {
		t.Fatalf("a good path: %q, %v", got, err)
	}
	eight := digest[:8]
	for name, bad := range map[string]string{
		"a short fingerprint":      "sealed/encryption/" + fp[:39] + "-" + eight + ".age",
		"an upper-case one":        "sealed/encryption/" + strings.ToUpper(fp) + "-" + eight + ".age",
		"one that is not hex":      "sealed/encryption/" + strings.Repeat("g", 40) + "-" + eight + ".age",
		"another folder":           "sealed/cards/" + fp + "-" + eight + ".age",
		"a folder under it":        "sealed/encryption/x/" + fp + "-" + eight + ".age",
		"another end":              "sealed/encryption/" + fp + "-" + eight + ".bin",
		"no digest":                "sealed/encryption/" + fp + ".age",
		"a short digest":           "sealed/encryption/" + fp + "-" + eight[:7] + ".age",
		"the digest of other data": "sealed/encryption/" + fp + "-" + files.Digest([]byte("other"))[:8] + ".age",
		"nothing":                  "",
	} {
		if _, err := software.CheckEncryptionKeyPath(bad, data); err == nil {
			t.Errorf("%s: the sealed file takes %q", name, bad)
		}
		if files.EncryptionKeyFits(files.FileRef{Path: bad, SHA256: digest}) {
			t.Errorf("%s: the ceremony takes %q", name, bad)
		}
	}
	for _, bad := range []string{fp[:39], strings.ToUpper(fp), ""} {
		if _, err := software.EncryptionKeyPath(bad, data); err == nil || files.EncryptionKeyPath(bad, digest) != "" {
			t.Errorf("the fingerprint %q makes a name", bad)
		}
	}
}
