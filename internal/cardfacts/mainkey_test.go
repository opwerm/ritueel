package cardfacts

import (
	"bytes"
	"crypto"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/files"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
)

// An RSA main key from before ritueel that ended can be the only key for old mail. A card that shows it is refused, as for
// an ended encryption key. The key is made here, in memory, because the builders of bundles make no RSA key.
func TestAnEndedMainKeyThatOpensOldMail(t *testing.T) {
	config := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 4096, DefaultHash: crypto.SHA512}
	rsa, err := pgp.NewEntity("Quokka", "", "quokka@example.org", config)
	if err != nil {
		t.Fatal(err)
	}
	small := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, DefaultHash: crypto.SHA512}
	ed25519, err := pgp.NewEntity("Quokka", "", "quokka@example.org", small)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name                          string
		key                           *pgp.Entity
		flags, certify, sign, encrypt bool
		want                          bool
	}{
		{"RSA with a flag for encryption", rsa, true, true, true, true, true},
		{"RSA without flags", rsa, false, false, false, false, true},
		{"RSA that certifies and signs", rsa, true, true, true, false, false},
		{"RSA that only certifies", rsa, true, true, false, false, false},
		{"Ed25519 without flags", ed25519, false, false, false, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			for _, id := range row.key.Identities {
				s := id.SelfSignature
				s.FlagsValid, s.FlagCertify, s.FlagSign, s.FlagEncryptCommunications = row.flags, row.certify, row.sign, row.encrypt
				if err := s.SignUserId(id.UserId.Id, row.key.PrimaryKey, row.key.PrivateKey, config); err != nil {
					t.Fatal(err)
				}
			}
			var export bytes.Buffer
			if err := row.key.SerializePrivateWithoutSigning(&export, config); err != nil {
				t.Fatal(err)
			}
			read, err := openpgp.ReadForeignKey(export.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			certificate := read.Certificate()
			if got := decrypts(certificate); got != row.want {
				t.Errorf("decrypts is %v", got)
			}

			publics, err := publicsIn("trust/1-aa/x.pgp", certificate)
			if err != nil {
				t.Fatal(err)
			}
			ask := func(ended bool) cardview.View {
				b := &bundle{out: cardview.Folder{Owner: "Ada", Readable: true}, told: map[string]bool{}, publics: []*found{{public: publics[0]}},
					roots: []*files.RootJSON{{Label: "A", Store: files.StoreSoftware, OpenPGPFingerprint: read.Primary.Fingerprint, Adopted: true}}}
				now := standing{ended: map[string]bool{}, live: map[string]bool{}, since: map[string]time.Time{}}
				now.mainKeys([]personalstate.MainKey{{Label: "A", Revoked: ended, OwnCertificate: certificate}})
				b.giveRoots(now)
				if len(b.out.Keys) != 1 || b.out.Keys[0].Role != cardview.RoleMainKey || len(b.why) != 0 {
					t.Fatalf("the keys are %+v, %q", b.out.Keys, b.why)
				}
				return cardview.Of(cardview.Input{ListRead: true, PlansRead: true, Folders: []cardview.Folder{b.out}, Card: shows(publics[0].der)})
			}
			for part := cardview.PartPIV; part <= cardview.PartOpenPGP; part++ {
				if got := ask(false).Part(part).Verdict; got.Kind != cardview.Refused || got.Refusals[0].Reason != cardview.ReasonInUse {
					t.Errorf("part %d, the key is in use: %+v", part, got)
				}
				got := ask(true).Part(part).Verdict
				if row.want && (got.Kind != cardview.Refused || got.Refusals[0].Reason != cardview.ReasonOldMail) || !row.want && got.Kind != cardview.NormalYes {
					t.Errorf("part %d, the key ended: %+v", part, got)
				}
			}
		})
	}
	if !decrypts([]byte("no certificate")) {
		t.Error("a certificate that cannot be read is taken for that of a key that opens no mail")
	}
}

// shows is a card with the key in the place for decryption, and no other key.
func shows(der []byte) cardview.Card {
	c := cardview.Card{Serial: 9999999, Firmware: "5.7.4", Whole: true, Passkeys: cardview.Yes, PIVBlocked: cardview.No, OpenPGPBlocked: cardview.No,
		PasskeysBlocked: cardview.No, ConfigLocked: cardview.No, FIPS: cardview.No, BioMultiProtocol: cardview.No}
	for _, id := range evidencepiv.Slots() {
		c.PIV = append(c.PIV, cardview.Place{ID: id, Presence: cardview.PlaceNoKey})
	}
	for _, id := range []string{"signature", "authentication"} {
		c.OpenPGP = append(c.OpenPGP, cardview.Place{ID: id, Presence: cardview.PlaceNoKey})
	}
	c.OpenPGP = append(c.OpenPGP, cardview.Place{ID: "decryption", Presence: cardview.PlaceHasKey, Public: der})
	return c
}
