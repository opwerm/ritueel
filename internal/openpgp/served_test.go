package openpgp_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

const servedBlock = "PGP PUBLIC KEY BLOCK"

// servedArmour is the block that a server answers with.
func servedArmour(t testing.TB, packets []byte) []byte {
	return append(fkArmour(t, packets, servedBlock, map[string]string{"Comment": "a server"}), '\n')
}

func servedKey(t testing.TB, change func(*exporttest.Spec)) *exporttest.Key {
	s := exporttest.Spec{
		Identities: []exporttest.Identity{{Name: "Ada Example", Email: "ada@example.com"}},
		Subkeys:    exporttest.EncryptionAndSigning, PublicOnly: true,
	}
	if change != nil {
		change(&s)
	}
	return exporttest.Make(t, s)
}

func readServed(t *testing.T, answer []byte, want ...string) *openpgp.ServedKeys {
	t.Helper()
	got, err := openpgp.ReadServedKeys(answer, want)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAServedKeyIsReadWithItsUserIDsSubkeysAndEnd(t *testing.T) {
	const life = 1000 * 24 * time.Hour
	k := servedKey(t, func(s *exporttest.Spec) { s.EndsAfter = life })
	got := readServed(t, servedArmour(t, k.File), k.Fingerprint)
	s := got.Keys[k.Fingerprint]
	if s == nil || got.Others != 0 || s.Fingerprint != k.Fingerprint || s.Revoked {
		t.Fatalf("%+v", got)
	}
	if len(s.UserIDs) != 1 || s.UserIDs[0].Text != "Ada Example <ada@example.com>" || len(s.Subkeys) != 2 {
		t.Errorf("%+v", s)
	}
	if !s.EndKnown || !s.Ends.Equal(k.Created.Add(life)) {
		t.Errorf("the end is %v, known %v", s.Ends, s.EndKnown)
	}
}

func TestAServedKeyWithoutAUserIDIsReadByItsSubkeys(t *testing.T) {
	k := servedKey(t, nil)
	var bare []fkPacket
	inUser := false
	for _, p := range fkSplit(t, k.File) {
		if p.Tag != 2 {
			inUser = p.Tag == 13
		}
		if !inUser {
			bare = append(bare, p)
		}
	}
	s := readServed(t, servedArmour(t, fkJoin(bare...)), k.Fingerprint).Keys[k.Fingerprint]
	if s == nil || len(s.UserIDs) != 0 || len(s.Subkeys) != 2 || s.EndKnown {
		t.Errorf("%+v", s)
	}
}

func TestSeveralBlocksAndKeysInOneAnswerAreTakenApart(t *testing.T) {
	mine := servedKey(t, nil)
	other := servedKey(t, func(s *exporttest.Spec) { s.Variant = 1 })
	third := servedKey(t, func(s *exporttest.Spec) { s.Variant = 2 })
	answer := servedArmour(t, append(bytes.Clone(other.File), third.File...))
	answer = append(append(answer, '\n'), servedArmour(t, mine.File)...)
	got := readServed(t, answer, mine.Fingerprint)
	if len(got.Keys) != 1 || got.Keys[mine.Fingerprint] == nil || got.Others != 2 {
		t.Errorf("%+v", got)
	}
}

func TestAnAnswerWithAnEmptyBlockHoldsNoKey(t *testing.T) {
	block := "-----BEGIN " + servedBlock + "-----\nNote: there is no key here.\n\n=twTO\n-----END " + servedBlock + "-----\n"
	if got := readServed(t, []byte(block), strings.Repeat("a", 40)); len(got.Keys) != 0 || got.Others != 0 {
		t.Errorf("%+v", got)
	}
}

func TestAPartThatTheMainKeyDidNotSignIsNotInAServedKey(t *testing.T) {
	mine := servedKey(t, func(s *exporttest.Spec) { s.Subkeys = exporttest.NoSubkey })
	other := servedKey(t, func(s *exporttest.Spec) {
		s.Variant, s.Identities = 1, []exporttest.Identity{{Name: "Somebody Else", Email: "else@example.com"}}
	})
	forged := append(bytes.Clone(mine.File), fkJoin(fkSplit(t, other.File)[1:]...)...)
	s := readServed(t, servedArmour(t, forged), mine.Fingerprint).Keys[mine.Fingerprint]
	if s == nil || len(s.UserIDs) != 1 || len(s.Subkeys) != 0 {
		t.Errorf("%+v", s)
	}
}

func TestAPartThatIsShownTwiceIsJudgedOnce(t *testing.T) {
	k := servedKey(t, nil)
	ps := fkSplit(t, k.File)
	// the user ID once more with no signature at all, and the last subkey once more with its binding
	var twice []byte
	for _, p := range ps {
		if p.Tag == 13 {
			twice = append(twice, fkJoin(p)...)
		}
		twice = append(twice, fkJoin(p)...)
	}
	twice = append(twice, fkJoin(ps[len(ps)-2:]...)...)
	s := readServed(t, servedArmour(t, twice), k.Fingerprint).Keys[k.Fingerprint]
	if s == nil || len(s.Subkeys) != 2 || len(s.UserIDs) != 1 {
		t.Errorf("%+v", s)
	}
}

func TestARevokedServedKeyIsRevoked(t *testing.T) {
	k := servedKey(t, func(s *exporttest.Spec) { s.Revoked = true })
	if s := readServed(t, servedArmour(t, k.File), k.Fingerprint).Keys[k.Fingerprint]; s == nil || !s.Revoked {
		t.Errorf("%+v", s)
	}
}

func TestAHostileAnswerIsAnErrorThatRepeatsNothingOfIt(t *testing.T) {
	k := servedKey(t, nil)
	secret := servedKey(t, func(s *exporttest.Spec) { s.PublicOnly = false })
	good := string(servedArmour(t, k.File))
	end := "\n-----END " + servedBlock + "-----"
	noEnd, _, _ := strings.Cut(good, end)
	for name, answer := range map[string]string{
		"empty":              "",
		"a web page":         "<html>\x1b[31mEVIL</html>",
		"text before":        "EVIL\n" + good,
		"text after":         good + "EVIL\n",
		"no end line":        noEnd,
		"another kind":       strings.ReplaceAll(good, servedBlock, "PGP MESSAGE"),
		"a secret key":       string(servedArmour(t, secret.File)),
		"not base64":         strings.Replace(good, "\n\n", "\n\n\x1b]0;EVIL\x07!\n", 1),
		"a wrong checksum":   good[:strings.LastIndex(good, "\n=")] + "\n=AAAA" + end + "\n",
		"cut packets":        string(servedArmour(t, k.File[:len(k.File)-3])),
		"no main key first":  string(servedArmour(t, fkJoin(fkSplit(t, k.File)[1:]...))),
		"the key twice":      good + good,
		"many blocks":        strings.Repeat("-----BEGIN "+servedBlock+"-----\n"+end+"\n", openpgp.MaxServedBlocks+1),
		"too long":           strings.Repeat("A", openpgp.MaxServedBytes+1),
		"a long header line": strings.Replace(good, "\n\n", "\nNote: "+strings.Repeat("x", 5000)+"\n\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := openpgp.ReadServedKeys([]byte(answer), []string{k.Fingerprint})
			if err == nil || got != nil || !errors.Is(err, openpgp.ErrServed) {
				t.Fatalf("%+v, %v", got, err)
			}
			if strings.Contains(err.Error(), "EVIL") || strings.Contains(err.Error(), "\x1b") {
				t.Errorf("the error repeats the answer: %q", err)
			}
		})
	}
}

func TestAKeyThatNobodyAskedForDoesNotSpoilTheAnswer(t *testing.T) {
	k := servedKey(t, nil)
	// a version 6 key packet, which the reader does not take, before the key that was asked for
	odd := fkJoin(fkPacket{6, []byte{6, 0, 0, 0, 0, 27}}, fkPacket{13, []byte("x")})
	got := readServed(t, append(servedArmour(t, odd), servedArmour(t, k.File)...), k.Fingerprint)
	if got.Others != 1 || got.Keys[k.Fingerprint] == nil {
		t.Errorf("%+v", got)
	}
}

func TestReadPublicCopyTakesTheOwnCertificate(t *testing.T) {
	k := servedKey(t, nil)
	s, err := openpgp.ReadPublicCopy(k.File)
	if err != nil || s.Fingerprint != k.Fingerprint || len(s.Subkeys) != 2 {
		t.Errorf("%+v, %v", s, err)
	}
	if _, err := openpgp.ReadPublicCopy([]byte("no key")); !errors.Is(err, openpgp.ErrServed) {
		t.Errorf("%v", err)
	}
}

// A photograph goes out with the public key, so the view says that there is one.
func TestThePhotographsOfACopyAreCounted(t *testing.T) {
	b := fkNamed(t, "ed25519")
	head := fkTemplateHead(t, b.file(t, fkProt{}))
	photo := fkAttribute(t, 40)
	k, err := openpgp.ReadForeignKey(fkJoin(head[0], head[1], head[2], photo, fkPacket{2, fkAttrSig(t, b, photo.Body, 1000)}))
	if err != nil {
		t.Fatal(err)
	}
	s, err := openpgp.ReadPublicCopy(k.Certificate())
	if err != nil || s.Photos != 1 {
		t.Errorf("%+v, %v", s, err)
	}
	if s, err := openpgp.ReadPublicCopy(servedKey(t, nil).File); err != nil || s.Photos != 0 {
		t.Errorf("%+v, %v", s, err)
	}
}

func FuzzReadServedKeys(f *testing.F) {
	k := servedKey(f, nil)
	f.Add(servedArmour(f, k.File))
	f.Add([]byte("-----BEGIN " + servedBlock + "-----\n\n-----END " + servedBlock + "-----\n"))
	f.Fuzz(func(t *testing.T, answer []byte) {
		got, err := openpgp.ReadServedKeys(answer, []string{k.Fingerprint})
		if (got == nil) == (err == nil) {
			t.Fatalf("%+v, %v", got, err)
		}
	})
}
