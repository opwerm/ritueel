//go:build linux || darwin

package ceremony_test

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// Versions 0.1.0 and 0.2.0 make a company's root with both halves. What they write into a bundle, and what this program
// writes for the same wanted files, must stay the same byte for byte. The names start with sm.

// smChanging are the texts that no two births share: digests, fingerprints, serials of certificates and the names that hold a digest.
var smChanging = regexp.MustCompile(`\b[0-9a-f]{16,}\b|-[0-9a-f]{8}\b`)

// smWritten are the JSON files of the ceremonies, of roots/ and of trust/, with the texts of smChanging taken out.
func smWritten(t *testing.T, w *crunW) string {
	t.Helper()
	names := crunNames(t, w.dir, "history", "roots", "trust")
	var out []string
	for _, name := range names {
		if path.Ext(name) != ".json" && path.Ext(name) != ".jsonl" || strings.HasSuffix(name, "-pair.json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(w.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, smChanging.ReplaceAllString(name+"\n"+strings.TrimSuffix(string(data), "\n"), "#"))
	}
	slices.Sort(out)
	return strings.Join(out, "\n") + "\n"
}

// The digests were taken from the program before a root could be a certificate root only.
func TestSmBothHalvesAreWrittenAsBefore(t *testing.T) {
	for name, c := range map[string]struct {
		o             ckOptions
		birth, renews string
	}{
		"with recovery keys": {ckOptions{both: true},
			"376ade7b086533b3c15c57640ba320abb0d93d9a5b35f0b0928e6e3dfb3a7563", "75dbdc50143f3df3ddd8649e37f02d8abad70d4a379f9eaaf2a74d389b6236f1"},
		"without recovery keys": {ckOptions{both: true, noRecovery: true},
			"1105e001580c3a1240794c000e706f911cb87cfd1416e538959bed2b58c607d9", "058b203d7df6ec5db25dea550b040077fee010a380b8e01dc80d1bf6439b6805"},
	} {
		t.Run(name, func(t *testing.T) {
			w := &cwW{crunW: crunNew(t, c.o), born: aoClock, pin: map[string]string{"101": cpPINA, "202": cpPINB}}
			if _, err := w.run(aoClock, nil); err != nil {
				t.Fatal(err)
			}
			if text := smWritten(t, w.crunW); files.Digest([]byte(text)) != c.birth {
				t.Errorf("the birth writes other bytes, digest %s:\n%s", files.Digest([]byte(text)), text)
			}
			if _, err := w.renew(w.born.AddDate(0, 10, 0), "", ""); err != nil {
				t.Fatal(err)
			}
			if text := smWritten(t, w.crunW); files.Digest([]byte(text)) != c.renews {
				t.Errorf("the renewal writes other bytes, digest %s:\n%s", files.Digest([]byte(text)), text)
			}
		})
	}
}
