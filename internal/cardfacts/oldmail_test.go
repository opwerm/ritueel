//go:build linux || darwin

package cardfacts_test

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// flags are the key flags of one signature. none writes no flags at all.
type flags struct{ none, certify, sign, encrypt, authenticate bool }

func (f flags) put(s *packet.Signature) {
	s.FlagsValid, s.FlagCertify, s.FlagSign, s.FlagAuthenticate = !f.none, f.certify, f.sign, f.authenticate
	s.FlagEncryptCommunications, s.FlagEncryptStorage = f.encrypt, f.encrypt
}

// rsaKey is an RSA key from before ritueel with one RSA subkey, made in memory.
func rsaKey(t *testing.T) *pgp.Entity {
	t.Helper()
	e, err := pgp.NewEntity("Quokka Tester", "", "quokka@example.org", rsaConfig(severaltest.Adopted.AddDate(-2, 0, 0)))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func rsaConfig(at time.Time) *packet.Config {
	return &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 4096, DefaultHash: crypto.SHA512, Time: func() time.Time { return at }}
}

// taken is a bundle that took over the key with the flags of its main key and of the bindings of its subkey, from the
// oldest to the newest. No binding leaves the subkey out.
func taken(t *testing.T, e *pgp.Entity, primary flags, bindings ...flags) *severaltest.Bundle {
	t.Helper()
	made := e.PrimaryKey.CreationTime
	for _, id := range e.Identities {
		primary.put(id.SelfSignature)
		if err := id.SelfSignature.SignUserId(id.UserId.Id, e.PrimaryKey, e.PrivateKey, rsaConfig(made)); err != nil {
			t.Fatal(err)
		}
	}
	whole := *e
	if len(bindings) == 0 {
		whole.Subkeys = nil
	}
	var export bytes.Buffer
	for i, f := range bindings {
		// The subkey is the last packet of the export, so a signature that is written after it is one more binding.
		s := *e.Subkeys[0].Sig
		s.CreationTime = made.AddDate(0, i, 0)
		f.put(&s)
		if err := s.SignKey(e.Subkeys[0].PublicKey, e.PrivateKey, rsaConfig(s.CreationTime)); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			whole.Subkeys = []pgp.Subkey{e.Subkeys[0]}
			whole.Subkeys[0].Sig = &s
			if err := whole.SerializePrivateWithoutSigning(&export, rsaConfig(made)); err != nil {
				t.Fatal(err)
			}
		} else if err := s.Serialize(&export); err != nil {
			t.Fatal(err)
		}
	}
	if len(bindings) == 0 {
		if err := whole.SerializePrivateWithoutSigning(&export, rsaConfig(made)); err != nil {
			t.Fatal(err)
		}
	}
	k, err := openpgp.ReadForeignKey(export.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range k.Subkeys {
		if len(s.Signatures) != len(bindings) || !s.InCertificate {
			t.Fatalf("the subkey is %+v", s)
		}
	}
	b := severaltest.New(t)
	b.Take(k.Certificate(), e.PrivateKey.PrivateKey.(*rsa.PrivateKey))
	b.Adopt()
	return b
}

// An RSA key from before ritueel that ended can be the only key for old mail: the main key itself, and a subkey that an
// older binding gave for encryption. The whole folder is read.
func TestTheRSAKeysFromBeforeThatOpenOldMail(t *testing.T) {
	e := rsaKey(t)
	signs := flags{certify: true, sign: true}
	mails, signsIn := flags{encrypt: true}, flags{authenticate: true}
	for _, row := range []struct {
		name     string
		primary  flags
		bindings []flags
		role     cardview.Role
		mail     bool
	}{
		{"main key with a flag for encryption", flags{certify: true, sign: true, encrypt: true}, nil, cardview.RoleMainKey, true},
		{"main key without flags", flags{none: true}, nil, cardview.RoleMainKey, true},
		{"main key that certifies and signs", signs, nil, cardview.RoleMainKey, false},
		{"subkey that was for mail and now signs in", signs, []flags{mails, signsIn}, cardview.RoleAuthentication, true},
		{"subkey that said nothing and now signs in", signs, []flags{{none: true}, signsIn}, cardview.RoleAuthentication, true},
		{"subkey that always signed in", signs, []flags{signsIn, signsIn}, cardview.RoleAuthentication, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			b := taken(t, e, row.primary, row.bindings...)
			w := newWorld(t)
			w.owner("Ada", b.Dir)
			public, place := der(t, e.PrimaryKey.PublicKey), "decryption"
			if len(row.bindings) > 0 {
				public, place = der(t, e.Subkeys[0].PublicKey.PublicKey), "authentication"
			}
			shown := card(t, spare, at{place, public})
			_, v := w.clean(shown)
			refused(t, "the key is in use", v, cardview.ReasonInUse)

			b.RevokeKey("A", openpgp.Superseded)
			in, v := w.clean(shown)
			if k := key(t, in, public); k.Role != row.role || k.State != cardview.KeyEnded || k.OpensMail != row.mail {
				t.Errorf("the key is %+v", k)
			}
			if row.mail {
				refused(t, "the key ended", v, cardview.ReasonOldMail)
			} else {
				allowed(t, "the key ended", v, cardview.NormalYes, cardview.NormalYes)
			}
		})
	}
}

// A card that a test folder wrote can be used again after the test. The mark of the wanted file alone, or the one of the
// records alone, does not free it.
func TestTheCardOfATestFolderIsUsedAgain(t *testing.T) {
	for _, test := range []bool{true, false} {
		b := onCards(t, 2)
		cards := b.EditRoot
		b.EditRoot = func(r *files.RootJSON) { cards(r); r.Test = test }
		b.FirstBirth(nil)
		b.BindCard("B", "sign", "day", severaltest.Card{Name: "day-a", Serial: dayCard}, true, later)
		signing := b.LastSubkey()
		b.RevokeKey("B", openpgp.Superseded)
		cardFile(t, b.Dir, "day-a", dayCard, "day-to-day")
		w := newWorld(t)
		w.owner("Ada", b.Dir)
		empty, written := card(t, dayCard), card(t, dayCard, at{"signature", signing})
		for _, marked := range []string{"false", "true"} {
			put(t, b.Dir, "want/roots/person.yaml", []byte("version: 1\nkind: openpgp\ntest: "+marked+"\n"))
			for name, c := range map[string]cardview.Card{"empty": empty, "written": written} {
				what := name + " card, the wanted file says " + marked
				in, v := w.clean(c)
				if got := in.Folders[0].Cards[0]; got.OldMail != cardview.Yes || got.RecordTest != test || got.WantedTest != (marked == "true") {
					t.Errorf("%s: the card file is %+v", what, got)
				}
				if test && marked == "true" {
					allowed(t, what, v, cardview.NormalYes, cardview.NormalYes)
				} else {
					refused(t, what, v, cardview.ReasonOldMail)
				}
			}
		}
		_, v := w.clean(card(t, dayCard, at{"9a", stranger(t)}))
		refused(t, "a key that no record explains", v, cardview.ReasonOldMail)
	}
}
