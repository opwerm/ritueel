package cardview

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/stophelp"
	"ritueel.id/ritueel/internal/wanted"
)

const (
	thisSerial  = 12345678
	thisCard    = "12345678"
	otherSerial = "87654321"
)

// p384 is a P-384 key as PIV gives it (der) and as the OpenPGP application gives it (point).
func p384(t testing.TB) (der, point []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	e, err := k.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return der, e.Bytes()
}

// empty is a card with no key, and folders that were all read.
func empty() Input {
	c := Card{
		Serial: thisSerial, Firmware: "5.8.0", Whole: true, Passkeys: Yes,
		PIVBlocked: No, OpenPGPBlocked: No, PasskeysBlocked: No, ConfigLocked: No, FIPS: No, BioMultiProtocol: No,
	}
	for _, id := range pivIDs() {
		c.PIV = append(c.PIV, Place{ID: id, Presence: PlaceNoKey})
	}
	for _, id := range openPGPIDs() {
		c.OpenPGP = append(c.OpenPGP, Place{ID: id, Presence: PlaceNoKey})
	}
	return Input{Card: c, ListRead: true, PlansRead: true, CardName: "spare-a"}
}

// hold puts a key into a place of the input.
func hold(in *Input, id string, public []byte) {
	for _, places := range [][]Place{in.Card.PIV, in.Card.OpenPGP} {
		for i := range places {
			if places[i].ID == id {
				places[i] = Place{ID: id, Presence: PlaceHasKey, Algorithm: "P-384", Public: public}
			}
		}
	}
}

func place(in *Input, id string, p Place) {
	for _, places := range [][]Place{in.Card.PIV, in.Card.OpenPGP} {
		for i := range places {
			if places[i].ID == id {
				p.ID = id
				places[i] = p
			}
		}
	}
}

// folder adds a folder of Anna with the keys.
func folder(in *Input, keys ...Key) *Folder {
	in.Folders = append(in.Folders, Folder{Owner: "Anna", Readable: true, Keys: keys})
	return &in.Folders[len(in.Folders)-1]
}

func rootKey(public []byte, homes ...Home) Key {
	// A key in use whose homes are told has one: a card that is not this one.
	if len(homes) == 0 {
		homes = []Home{{Serial: otherSerial}}
	}
	return Key{Role: RoleRoot, State: KeyInUse, Public: public, Part: PartPIV, HomesTold: Yes, Homes: homes}
}

// holdsTheRules holds what every view must hold.
func holdsTheRules(t *testing.T, in Input, v View) {
	t.Helper()
	all := []PartView{v.PIV, v.OpenPGP, v.Passkeys}
	for i, p := range all {
		switch p.Verdict.Kind {
		case Refused:
			if len(p.Verdict.Refusals) == 0 {
				t.Errorf("part %d: refused with no reason", i+1)
			}
		case NormalYes, StrongerYes:
			if len(p.Verdict.Refusals) != 0 {
				t.Errorf("part %d: allowed with a refusal", i+1)
			}
		}
		for _, r := range p.Verdict.Refusals {
			if r.Words == "" || r.WayOut == "" {
				t.Errorf("%s: no words", r.Reason)
			}
			if _, ok := stophelp.ForReason(r.Reason); !ok {
				t.Errorf("%s: no help code", r.Reason)
			}
		}
		texts := []string{p.Summary}
		for _, l := range p.Lines {
			texts = append(texts, l.Text)
		}
		texts = append(texts, p.Verdict.Notes...)
		for _, r := range p.Verdict.Refusals {
			texts = append(texts, r.Words, r.WayOut)
		}
		if in.Card.Serial != 0 {
			for _, text := range texts {
				if strings.Contains(text, thisCard) || strings.Contains(text, thisCard[4:]) || strings.Contains(text, otherSerial) {
					t.Errorf("a serial number is in %q", text)
				}
			}
		}
	}
	if v.Passkeys.Verdict.Kind == NormalYes {
		t.Error("passkeys got the normal yes")
	}
	for _, p := range all {
		holdsTheSecondLine(t, p.Verdict)
	}
}

// holdsTheSecondLine: a stronger yes always has a second line that counts something, and no other kind has one.
func holdsTheSecondLine(t *testing.T, v Verdict) {
	t.Helper()
	if (v.Kind == StrongerYes) != (v.SecondLine != "") || strings.Contains(v.SecondLine, " 0 ") {
		t.Errorf("kind %d, second line %q", v.Kind, v.SecondLine)
	}
}

func reasons(p PartView) []string {
	var out []string
	for _, r := range p.Verdict.Refusals {
		out = append(out, r.Reason)
	}
	return out
}

func want(t *testing.T, name string, p PartView, kind Kind, reason ...string) {
	t.Helper()
	if p.Verdict.Kind != kind || !slices.Equal(reasons(p), reason) {
		t.Errorf("%s: kind %d %v, want %d %v", name, p.Verdict.Kind, reasons(p), kind, reason)
	}
}

func text(p PartView) string {
	var b strings.Builder
	for _, l := range p.Lines {
		b.WriteString(l.Text + "\n")
	}
	b.WriteString(p.Summary)
	return b.String()
}

func TestAPartThatCannotBeReadIsNeverCalledEmpty(t *testing.T) {
	der, _ := p384(t)
	unread := func(in *Input) { in.Card.Whole, in.Card.PIV, in.Card.OpenPGP = false, nil, nil }
	for _, row := range []struct {
		name    string
		change  func(*Input)
		kind    Kind
		reasons []string
	}{
		{"busy", unread, Refused, []string{ReasonNotReadable}},
		{"no permission", func(in *Input) { in.Card = Card{Serial: thisSerial, Firmware: "5.8.0"} }, Refused, []string{ReasonNotReadable}},
		{"pulled while reading", func(in *Input) { in.Card.Whole = false }, Refused, []string{ReasonNotReadable}},
		{"one slot not reported", func(in *Input) { place(in, "9a", Place{}) }, Refused, []string{ReasonNotReadable}},
		{"one slot not given", func(in *Input) { in.Card.PIV = in.Card.PIV[1:] }, Refused, []string{ReasonNotReadable}},
		{"key without a certificate", func(in *Input) { hold(in, "9a", der) }, StrongerYes, nil},
		{"certificate that cannot be read", func(in *Input) {
			place(in, "9a", Place{Presence: PlaceHasKey, Certificate: rootcard.OtherCertificate})
		}, StrongerYes, nil},
		{"firmware 5.2.6", func(in *Input) { in.Card.Firmware = "5.2.6" }, Refused, []string{ReasonTooOld}},
		{"RSA key without public key", func(in *Input) {
			place(in, "9a", Place{Presence: PlaceHasKey, Algorithm: "RSA 2048"})
		}, StrongerYes, nil},
	} {
		in := empty()
		row.change(&in)
		v := Of(in)
		holdsTheRules(t, in, v)
		want(t, row.name, v.PIV, row.kind, row.reasons...)
		if v.PIV.Empty {
			t.Errorf("%s: the part is called empty", row.name)
		}
		got := strings.ToLower(text(v.PIV))
		// A key place that was seen beside an unknown key may be counted as empty; a part that was not seen may not.
		if row.kind == Refused && (strings.Contains(got, "empty") || strings.Contains(got, "no key")) {
			t.Errorf("%s: %q", row.name, got)
		}
		if row.kind == StrongerYes && (v.PIV.Verdict.Unknown != 1 || !strings.Contains(got, "place 9a: a key that ritueel does not know.") ||
			strings.Contains(got, "no key") || strings.Contains(got, "part is empty")) {
			t.Errorf("%s: %d %q", row.name, v.PIV.Verdict.Unknown, got)
		}
	}
	in := empty()
	v := Of(in)
	if !v.PIV.Empty || !v.OpenPGP.Empty || v.PIV.Summary != "This part is empty." || v.Passkeys.Empty {
		t.Errorf("an empty card: %+v", v)
	}
}

func TestTheHomeOfAKeyInUseIsNeverReset(t *testing.T) {
	der, point := p384(t)
	other, _ := p384(t)
	here := Home{Serial: thisCard, Name: "root-a"}
	there := Home{Serial: otherSerial, Name: "root-b"}
	type row struct {
		name    string
		build   func(*Input)
		part    Part
		kind    Kind
		reasons []string
		says    string
	}
	rows := []row{
		// The first table of section 4.
		{"card held by another program", func(in *Input) { in.Card.Whole = false }, PartPIV, Refused, []string{ReasonNotReadable}, ""},
		{"a place that does not say", func(in *Input) { place(in, "83", Place{}) }, PartPIV, Refused, []string{ReasonNotReadable}, "does not say"},
		{"firmware below 5.7.4", func(in *Input) { in.Card.Firmware = "5.7.3" }, PartPIV, Refused, []string{ReasonTooOld}, ""},
		{"firmware 5.7.4", func(in *Input) { in.Card.Firmware = "5.7.4" }, PartPIV, NormalYes, nil, ""},
		{"a key whose public key is not seen", func(in *Input) { hold(in, "83", nil) }, PartPIV, StrongerYes, nil, "does not know"},
		{"every key ended or a test key", func(in *Input) {
			hold(in, "83", der)
			k := rootKey(der, here)
			k.State = KeyEnded
			folder(in, k)
		}, PartPIV, NormalYes, nil, "the old root key of Anna. Ended."},
		{"no key at all", func(*Input) {}, PartPIV, NormalYes, nil, ""},
		{"a key in use", func(in *Input) {
			hold(in, "83", der)
			k := rootKey(der, here)
			k.Partner, k.PartnerName = Yes, "root-b"
			folder(in, k)
		}, PartPIV, Refused, []string{ReasonInUse}, "Place 83: the root key of Anna. In use. The second card is root-b."},
		{"a copy of the key on a second card", func(in *Input) { hold(in, "83", der); folder(in, rootKey(der, here, there)) },
			PartPIV, Refused, []string{ReasonInUse}, "The second card is root-b."},
		{"passkeys", func(*Input) {}, PartPasskeys, StrongerYes, nil, "cannot list"},
		{"reset blocked", func(in *Input) { in.Card.PIVBlocked = Yes }, PartPIV, Refused, []string{ReasonResetBlock}, ""},
		{"reset of GPG blocked leaves PIV", func(in *Input) { in.Card.OpenPGPBlocked = Yes }, PartPIV, NormalYes, nil, ""},
		{"GPG blocked", func(in *Input) { in.Card.OpenPGPBlocked = Yes }, PartOpenPGP, Refused, []string{ReasonResetBlock}, ""},
		{"passkeys blocked", func(in *Input) { in.Card.PasskeysBlocked = Yes }, PartPasskeys, Refused, []string{ReasonResetBlock}, ""},
		{"configuration lock", func(in *Input) { in.Card.ConfigLocked = Yes }, PartPIV, Refused, []string{ReasonResetBlock}, ""},
		{"FIPS", func(in *Input) { in.Card.FIPS = Yes }, PartOpenPGP, Refused, []string{ReasonResetBlock}, ""},
		{"Bio Multi-protocol", func(in *Input) { in.Card.BioMultiProtocol = Yes }, PartPasskeys, Refused, []string{ReasonResetBlock}, ""},

		// The second table.
		{"a folder of the list cannot be read", func(in *Input) {
			folder(in).Readable = false
		}, PartPIV, Refused, []string{ReasonFolder}, ""},
		{"the same, and the card has no name", func(in *Input) {
			in.CardName = ""
			folder(in).Readable = false
		}, PartPIV, NormalYes, nil, ""},
		{"that folder was taken off the list", func(in *Input) { hold(in, "83", der) }, PartPIV, StrongerYes, nil, "does not know"},
		{"the folder was never here", func(in *Input) {
			hold(in, "83", der)
			folder(in, rootKey(other, there)).Cards = []CardRecord{{Serial: thisCard, Name: "root-a", Kind: wanted.CardRoot, OldMail: No}}
		}, PartPIV, StrongerYes, nil, "Do you have a newer copy of the folder of Anna on another computer?"},
		{"practice", func(in *Input) {
			hold(in, "83", der)
			k := rootKey(der, here)
			k.RecordTest, k.WantedTest = true, true
			folder(in, k)
		}, PartPIV, NormalYes, nil, "a test key of Anna."},
		{"only the record says test", func(in *Input) {
			hold(in, "83", der)
			k := rootKey(der, here)
			k.RecordTest = true
			folder(in, k)
		}, PartPIV, Refused, []string{ReasonInUse}, "In use."},
		{"only the wanted file says test", func(in *Input) {
			hold(in, "83", der)
			k := rootKey(der, here)
			k.WantedTest = true
			folder(in, k)
		}, PartPIV, Refused, []string{ReasonInUse}, "In use."},
		{"a stopped plan names the serial", func(in *Input) {
			in.Stops = []Stop{{CardsTold: Yes, Serials: []string{"0" + thisCard}}}
		}, PartPIV, Refused, []string{ReasonInPlan}, ""},
		{"a stopped plan names the card", func(in *Input) {
			in.Stops = []Stop{{CardsTold: Yes, Names: []string{"spare-a"}}}
		}, PartPasskeys, Refused, []string{ReasonInPlan}, ""},
		{"a ceremony names the card by the name of its card file", func(in *Input) {
			in.CardName = ""
			folder(in).Cards = []CardRecord{{Serial: thisCard, Name: "root-a", Kind: wanted.CardRoot, OldMail: No}}
			in.Stops = []Stop{{CardsTold: Yes, Names: []string{"root-a"}}}
		}, PartOpenPGP, Refused, []string{ReasonInPlan}, ""},
		{"a plan of another card", func(in *Input) {
			in.ListCards = []Home{{Serial: otherSerial, Name: "root-b"}}
			in.Stops = []Stop{{CardsTold: Yes, Serials: []string{otherSerial}, Names: []string{"root-b"}}}
		}, PartPIV, NormalYes, nil, ""},
		{"a plan that names a card nothing knows", func(in *Input) {
			in.Stops = []Stop{{CardsTold: Yes, Names: []string{"root-b"}}}
		}, PartPIV, Refused, []string{ReasonInPlan}, ""},
		// Once a normal yes. But in another copy of the folder the same step can have finished, and then the key is in use.
		{"after the plan is ended the half-made keys count as unknown", func(in *Input) {
			hold(in, "83", der)
			folder(in, Key{Role: RoleRoot, State: KeyNeverUsed, PublicSHA256: sum(der), Part: PartPIV, Homes: []Home{here}})
		}, PartPIV, StrongerYes, nil, "a key of a step that did not finish. Your records here say that it was never used. Do you have a newer copy"},
		{"ended here, newer record elsewhere", func(in *Input) {
			hold(in, "83", der)
			folder(in, rootKey(other, there))
		}, PartPIV, StrongerYes, nil, "does not know"},
		{"ended elsewhere, old record here", func(in *Input) { hold(in, "83", der); folder(in, rootKey(der, there)) }, PartPIV,
			Refused, []string{ReasonInUse}, "In use."},
		{"the record names the card and the key is not on it", func(in *Input) { folder(in, rootKey(der, here)) }, PartPIV,
			Refused, []string{ReasonKeyGone}, ""},
		{"the same, and another key is there", func(in *Input) { hold(in, "83", other); folder(in, rootKey(der, here)) }, PartPIV,
			Refused, []string{ReasonKeyGone}, ""},
		{"the record does not say the part", func(in *Input) {
			k := rootKey(der, here)
			k.Part = 0
			folder(in, k)
		}, PartPasskeys, Refused, []string{ReasonKeyGone}, ""},
		{"PIN and PUK blocked, key in use", func(in *Input) { hold(in, "83", der); folder(in, rootKey(der, here)) }, PartPIV,
			Refused, []string{ReasonInUse}, ""},
		{"both root cards unusable", func(in *Input) { hold(in, "83", der); folder(in, rootKey(der, here, there)) }, PartPIV,
			Refused, []string{ReasonInUse}, ""},
		{"a root with one card", func(in *Input) {
			hold(in, "83", der)
			k := rootKey(der, here)
			k.Partner = No
			folder(in, k)
		}, PartPIV, Refused, []string{ReasonInUse}, "There is no second card."},
		{"a healthy card with a real key, ended by revoke and apply", func(in *Input) {
			hold(in, "signature", point)
			folder(in, Key{Role: RoleSigning, State: KeyEnded, Public: point, Part: PartOpenPGP, Homes: []Home{here},
				EndedOn: time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)})
		}, PartOpenPGP, NormalYes, nil, "the old GPG signing key of Anna. Ended on 2 Jan 2027."},
		{"server card", func(in *Input) {
			folder(in).Cards = []CardRecord{{Serial: thisCard, Kind: wanted.CardServer, OldMail: No}}
		}, PartPIV, Refused, []string{ReasonNotReset}, ""},
		{"server card whose file is out of the folder", func(in *Input) { hold(in, "83", der); folder(in) }, PartPIV, StrongerYes, nil, ""},
		{"old day card that opens old mail", func(in *Input) {
			folder(in).Cards = []CardRecord{{Serial: thisCard, Kind: wanted.CardDayToDay, OldMail: Yes}}
		}, PartPasskeys, Refused, []string{ReasonOldMail}, ""},
		{"ended backup-recovery key", func(in *Input) {
			hold(in, "85", der)
			folder(in, Key{Role: RoleBackupRecovery, State: KeyEnded, Public: der, Part: PartPIV, Homes: []Home{here}})
		}, PartPIV, StrongerYes, nil, "the old backup recovery key of Anna."},
		{"an unknown PIV key does not stop GPG", func(in *Input) { hold(in, "9a", der) }, PartOpenPGP, NormalYes, nil, ""},
		{"a PIV key in use stops GPG", func(in *Input) { hold(in, "83", der); folder(in, rootKey(der, here)) }, PartOpenPGP,
			Refused, []string{ReasonInUse}, ""},
		{"a PIV key in use stops passkeys", func(in *Input) { hold(in, "83", der); folder(in, rootKey(der, here)) }, PartPasskeys,
			Refused, []string{ReasonInUse}, ""},
		{"a PIV key in use found in GPG", func(in *Input) { hold(in, "signature", point); folder(in, rootKey(der, there)) },
			PartOpenPGP, Refused, []string{ReasonInUse}, "In use."},
		{"only the fingerprint of a GPG key is known", func(in *Input) {
			fp := []byte("01234567890123456789")
			place(in, "decryption", Place{Presence: PlaceHasKey, Fingerprint: fp})
			folder(in, Key{Role: RoleEncryption, State: KeyInUse, Fingerprint: fp, Part: PartOpenPGP, HomesTold: Yes, Homes: elsewhere})
		}, PartOpenPGP, Refused, []string{ReasonInUse}, "does not know"},
		{"an in-use key in a read that broke off", func(in *Input) {
			hold(in, "83", der)
			in.Card.Whole = false
			folder(in, rootKey(der, here))
		}, PartPIV, Refused, []string{ReasonNotReadable, ReasonInUse}, ""},
		{"one folder ended it, another uses it", func(in *Input) {
			hold(in, "83", der)
			k := rootKey(der)
			k.State = KeyEnded
			folder(in, k)
			folder(in, rootKey(der))
		}, PartPIV, Refused, []string{ReasonInUse}, "In use."},

		// What is not known, or not filled, refuses.
		{"the list was not read", func(in *Input) { in.ListRead = false }, PartPIV, Refused, []string{ReasonRecords}, ""},
		{"the plans were not read", func(in *Input) { in.PlansRead = false }, PartPIV, Refused, []string{ReasonRecords}, ""},
		{"a plan that does not tell its cards", func(in *Input) { in.Stops = []Stop{{}} }, PartPIV, Refused, []string{ReasonRecords}, ""},
		{"no serial number", func(in *Input) { in.Card.Serial = 0 }, PartPasskeys, Refused, []string{ReasonNotReadable}, ""},
		{"no firmware", func(in *Input) { in.Card.Firmware = "" }, PartPIV, Refused, []string{ReasonNotReadable}, ""},
		{"passkeys off", func(in *Input) { in.Card.Passkeys = No }, PartPasskeys, Refused, []string{ReasonPartOff}, ""},
		{"passkeys off leaves PIV", func(in *Input) { in.Card.Passkeys = No }, PartPIV, NormalYes, nil, ""},
		{"a fact not filled", func(in *Input) { in.Card.FIPS = Unknown }, PartPIV, Refused, []string{ReasonNotReadable}, ""},
		{"a place with no key and a public key", func(in *Input) { place(in, "83", Place{Presence: PlaceNoKey, Public: der}) },
			PartPIV, Refused, []string{ReasonNotReadable}, ""},
		{"nothing at all", func(in *Input) { *in = Input{} }, PartPIV, Refused, []string{ReasonNotReadable, ReasonRecords}, ""},
	}
	for _, r := range rows {
		in := empty()
		r.build(&in)
		v := Of(in)
		holdsTheRules(t, in, v)
		p := v.Part(r.part)
		want(t, r.name, p, r.kind, r.reasons...)
		if !strings.Contains(text(p), r.says) {
			t.Errorf("%s: %q does not say %q", r.name, text(p), r.says)
		}
	}
}

func TestTheStrongerYesCountsTheUnknownKeysAndNamesOldBackups(t *testing.T) {
	a, _ := p384(t)
	b, _ := p384(t)
	in := empty()
	hold(&in, "83", a)
	hold(&in, "9a", b)
	v := Of(in)
	want(t, "two unknown", v.PIV, StrongerYes)
	if v.PIV.Verdict.Unknown != 2 || len(v.PIV.Lines) != 2 || v.PIV.Summary != "22 places are empty." {
		t.Errorf("%+v", v.PIV)
	}
	// Unknown keys stand first.
	in = empty()
	hold(&in, "9a", a)
	hold(&in, "83", b)
	folder(&in, Key{Role: RoleBackupRecovery, State: KeyEnded, Public: a})
	v = Of(in)
	if v.PIV.Lines[0].Place != "83" || v.PIV.Lines[0].Answer != UnknownKey || v.PIV.Lines[1].Answer != KnownKey {
		t.Errorf("%+v", v.PIV.Lines)
	}
	if v.PIV.Verdict.OldBackups != 1 || v.PIV.Verdict.SecondLine != "delete 1 unknown key and 1 old backup key" ||
		!slices.Equal(v.PIV.Verdict.Notes, []string{"Old backups may open only with this card."}) ||
		v.OpenPGP.Verdict.Kind != NormalYes {
		t.Errorf("%+v", v.PIV.Verdict)
	}
}

func TestNoTextHoldsTheSerialNumber(t *testing.T) {
	a, _ := p384(t)
	b, _ := p384(t)
	in := empty()
	hold(&in, "9a", a)
	hold(&in, "83", b)
	place(&in, "9c", Place{Presence: PlaceHasKey, Algorithm: thisCard})
	k := rootKey(b, Home{Serial: thisCard, Name: "a" + thisCard}, Home{Serial: otherSerial, Name: "b-" + otherSerial})
	in.Folders = []Folder{{Owner: "Anna " + thisCard + "\x1b", Readable: true, Keys: []Key{k}}}
	v := Of(in)
	holdsTheRules(t, in, v)
	if strings.ContainsRune(text(v.PIV), 0x1b) {
		t.Error("a control character is in a line")
	}
}

// TestEveryMixOfAnswers goes over the answers of the places. All 5^27 mixes cannot be run: every pair of places with
// every pair of answers is, against a card whose other places hold no key, and mixes by chance of all 27.
func TestEveryMixOfAnswers(t *testing.T) {
	ids := slices.Concat(pivIDs(), openPGPIDs())
	if len(ids) != 27 {
		t.Fatalf("%d places", len(ids))
	}
	const (
		none = iota
		notSeen
		unknown
		ended
		inUse
		answers
	)
	unknownKey, _ := p384(t)
	endedKey, _ := p384(t)
	usedKey, _ := p384(t)
	build := func(mix []int) Input {
		in := empty()
		k := rootKey(endedKey)
		k.State = KeyEnded
		folder(&in, k, rootKey(usedKey))
		for i, a := range mix {
			switch a {
			case notSeen:
				place(&in, ids[i], Place{})
			case unknown:
				hold(&in, ids[i], unknownKey)
			case ended:
				hold(&in, ids[i], endedKey)
			case inUse:
				hold(&in, ids[i], usedKey)
			}
		}
		return in
	}
	check := func(mix []int) {
		v := Of(build(mix))
		// A key in use anywhere stops the whole card.
		anyUse := slices.Contains(mix, inUse)
		for _, p := range []PartView{v.PIV, v.OpenPGP, v.Passkeys} {
			holdsTheSecondLine(t, p.Verdict)
		}
		if anyUse != slices.Contains(reasons(v.Passkeys), ReasonInUse) || anyUse && v.Passkeys.Verdict.Kind != Refused {
			t.Fatalf("mix %v: passkeys %v", mix, reasons(v.Passkeys))
		}
		for _, part := range []struct {
			view   PartView
			of     []int
			places int
		}{{v.PIV, mix[:24], 24}, {v.OpenPGP, mix[24:], 3}} {
			var has [answers]int
			for _, a := range part.of {
				has[a]++
			}
			p := part.view
			var expect Kind
			switch {
			case has[notSeen] > 0 || anyUse:
				expect = Refused
			case has[unknown] > 0:
				expect = StrongerYes
			default:
				expect = NormalYes
			}
			if p.Verdict.Kind != expect || p.Verdict.Unknown != has[unknown] || p.Empty != (has[none] == part.places) ||
				slices.Contains(reasons(p), ReasonNotReadable) != (has[notSeen] > 0) ||
				slices.Contains(reasons(p), ReasonInUse) != anyUse || len(p.Lines) != part.places-has[none] {
				t.Fatalf("mix %v: kind %d %v, unknown %d, empty %v, %d lines", mix, p.Verdict.Kind, reasons(p),
					p.Verdict.Unknown, p.Empty, len(p.Lines))
			}
		}
	}
	mix := make([]int, 27)
	for i := range mix {
		for j := i; j < len(mix); j++ {
			for a := range answers {
				for b := range answers {
					clear(mix)
					mix[i], mix[j] = a, b
					check(mix)
				}
			}
		}
	}
	// Mixes by chance, the same in every run.
	state := uint64(1)
	next := func(n int) int {
		state = state*6364136223846793005 + 1442695040888963407
		return int((state >> 33) % uint64(n))
	}
	for range 3000 {
		// Few answers at a time, so that every verdict comes often.
		some := []int{next(answers), next(answers)}
		for i := range mix {
			mix[i] = some[next(2)]
		}
		check(mix)
	}
}

func TestAnUnknownValueIsRefused(t *testing.T) {
	der, _ := p384(t)
	base := func() Input {
		in := empty()
		k := rootKey(der, Home{Serial: otherSerial})
		k.State = KeyEnded
		folder(&in, k).Cards = []CardRecord{{Serial: otherSerial, Kind: wanted.CardRoot, OldMail: No}}
		in.Stops = []Stop{{CardsTold: Yes}}
		return in
	}
	want(t, "the base", Of(base()).PIV, NormalYes)
	key := func(in *Input) *Key { return &in.Folders[0].Keys[0] }
	record := func(in *Input) *CardRecord { return &in.Folders[0].Cards[0] }
	changes := map[string]func(*Input){}
	for _, n := range []int{-1, 99} {
		add := func(name string, change func(*Input)) { changes[fmt.Sprintf("%s %d", name, n)] = change }
		add("presence", func(in *Input) { in.Card.PIV[0].Presence = Presence(n) })
		add("presence GPG", func(in *Input) { in.Card.OpenPGP[0].Presence = Presence(n) })
		add("certificate", func(in *Input) { in.Card.PIV[0].Certificate = rootcard.Certificate(n) })
		add("passkeys", func(in *Input) { in.Card.Passkeys = Tri(n) })
		add("piv blocked", func(in *Input) { in.Card.PIVBlocked = Tri(n) })
		add("gpg blocked", func(in *Input) { in.Card.OpenPGPBlocked = Tri(n) })
		add("passkeys blocked", func(in *Input) { in.Card.PasskeysBlocked = Tri(n) })
		add("lock", func(in *Input) { in.Card.ConfigLocked = Tri(n) })
		add("fips", func(in *Input) { in.Card.FIPS = Tri(n) })
		add("bio", func(in *Input) { in.Card.BioMultiProtocol = Tri(n) })
		add("role", func(in *Input) { key(in).Role = Role(n) })
		add("state", func(in *Input) { key(in).State = KeyState(n) })
		add("part", func(in *Input) { key(in).Part = Part(n) })
		add("old mail", func(in *Input) { record(in).OldMail = Tri(n) })
		add("cards told", func(in *Input) { in.Stops[0].CardsTold = Tri(n) })
		add("homes told", func(in *Input) { key(in).HomesTold = Tri(n) })
		add("partner", func(in *Input) { key(in).Partner = Tri(n) })
	}
	for name, change := range map[string]func(*Input){
		"role not said":          func(in *Input) { key(in).Role = 0 },
		"state not said":         func(in *Input) { key(in).State = 0 },
		"part passkeys":          func(in *Input) { key(in).Part = PartPasskeys },
		"old mail not said":      func(in *Input) { record(in).OldMail = Unknown },
		"card kind":              func(in *Input) { record(in).Kind = "new-kind" },
		"card record serial":     func(in *Input) { record(in).Serial = "x" },
		"home serial":            func(in *Input) { key(in).Homes[0].Serial = "" },
		"stop serial":            func(in *Input) { in.Stops[0].Serials = []string{"x"} },
		"list card serial":       func(in *Input) { in.ListCards = []Home{{Serial: "x", Name: "root-b"}} },
		"a place of no name":     func(in *Input) { in.Card.PIV = append(in.Card.PIV, Place{ID: "f9", Presence: PlaceNoKey}) },
		"a place twice":          func(in *Input) { in.Card.PIV = append(in.Card.PIV, in.Card.PIV[0]) },
		"a GPG place in the PIV": func(in *Input) { in.Card.PIV = append(in.Card.PIV, in.Card.OpenPGP[0]) },
		"a fourth GPG place":     func(in *Input) { in.Card.OpenPGP = append(in.Card.OpenPGP, Place{ID: "4"}) },
	} {
		changes[name] = change
	}
	for name, change := range changes {
		in := base()
		change(&in)
		v := Of(in)
		for _, p := range []Part{PartPIV, PartOpenPGP, PartPasskeys} {
			if got := v.Part(p).Verdict.Kind; got != Refused {
				t.Errorf("%s: part %d got %d", name, p, got)
			}
		}
	}
	for _, p := range []Part{0, -1, 4} {
		if v := Of(empty()).Part(p); v.Verdict.Kind != Refused || v.Empty {
			t.Errorf("part %d: %+v", p, v)
		}
	}
	if (Verdict{}).Kind != Refused {
		t.Error("the zero verdict is not a refusal")
	}
}

func TestTheDigestIsOverWhatWasReadAndNotOverTheTries(t *testing.T) {
	a, _ := p384(t)
	b, _ := p384(t)
	base := Of(empty()).Digest
	ids := slices.Concat(pivIDs(), openPGPIDs())
	seen := map[[32]byte]string{base: "empty"}
	differs := func(name string, change func(*Input)) {
		t.Helper()
		in := empty()
		change(&in)
		d := Of(in).Digest
		if other, ok := seen[d]; ok {
			t.Errorf("%s and %s give one digest", name, other)
		}
		seen[d] = name
	}
	for _, id := range ids {
		differs(id+" a key", func(in *Input) { hold(in, id, a) })
		differs(id+" another key", func(in *Input) { hold(in, id, b) })
		differs(id+" not seen", func(in *Input) { place(in, id, Place{}) })
		differs(id+" no public key", func(in *Input) { place(in, id, Place{Presence: PlaceHasKey, Algorithm: "P-384"}) })
		differs(id+" another algorithm", func(in *Input) { place(in, id, Place{Presence: PlaceHasKey, Algorithm: "RSA", Public: a}) })
		differs(id+" fingerprint", func(in *Input) {
			place(in, id, Place{Presence: PlaceHasKey, Algorithm: "P-384", Public: a, Fingerprint: []byte{1}})
		})
		differs(id+" certificate", func(in *Input) { place(in, id, Place{Presence: PlaceNoKey, Certificate: rootcard.Placeholder}) })
		differs(id+" origin", func(in *Input) {
			place(in, id, Place{Presence: PlaceHasKey, Algorithm: "P-384", Public: a, Origin: "imported"})
		})
	}
	differs("serial", func(in *Input) { in.Card.Serial++ })
	differs("firmware", func(in *Input) { in.Card.Firmware = "5.7.4" })
	differs("not whole", func(in *Input) { in.Card.Whole = false })
	differs("passkeys", func(in *Input) { in.Card.Passkeys = No })
	differs("lock", func(in *Input) { in.Card.ConfigLocked = Yes })
	differs("piv blocked", func(in *Input) { in.Card.PIVBlocked = Yes })
	differs("gpg blocked", func(in *Input) { in.Card.OpenPGPBlocked = Yes })
	differs("passkeys blocked", func(in *Input) { in.Card.PasskeysBlocked = Yes })
	differs("fips", func(in *Input) { in.Card.FIPS = Yes })
	differs("bio", func(in *Input) { in.Card.BioMultiProtocol = Yes })

	// The lengths and the counts are in the digest: bytes that move from one field or part to the next change it.
	one1 := Card{PIV: []Place{{ID: "9a", Algorithm: "ab", Public: []byte("c")}}}
	one2 := Card{PIV: []Place{{ID: "9a", Algorithm: "a", Public: []byte("bc")}}}
	if digest(one1) == digest(one2) {
		t.Error("the lengths are not in the digest")
	}
	x, y := Place{ID: "9a"}, Place{ID: "9c"}
	if digest(Card{PIV: []Place{x, y}}) == digest(Card{PIV: []Place{x}, OpenPGP: []Place{y}}) {
		t.Error("the counts are not in the digest")
	}

	in := empty()
	slices.Reverse(in.Card.PIV)
	folder(&in, rootKey(a))
	in.CardName = "another"
	if Of(in).Digest != base {
		t.Error("the order of the places or a folder changed the digest")
	}

	state := rootcard.State{Serial: thisSerial, PIN: rootcard.Secret{TriesLeft: 3}, PUK: rootcard.Secret{TriesLeft: 3},
		Other: []rootcard.SlotState{{Slot: "9a", Key: rootcard.Yes, SPKI: a}}}
	one := empty()
	one.Card.PIV = PIVPlaces(state)
	state.PIN.TriesLeft, state.PUK.TriesLeft = 1, 0
	two := empty()
	two.Card.PIV = PIVPlaces(state)
	if Of(one).Digest != Of(two).Digest {
		t.Error("the tries changed the digest")
	}
}

func TestThePlacesOfTheTwoReads(t *testing.T) {
	a, point := p384(t)
	var st rootcard.State
	for i, id := range pivIDs() {
		s := rootcard.SlotState{Slot: id, Key: rootcard.No}
		switch id {
		case "9a":
			s.Key, s.SPKI = rootcard.Yes, a
		case "9c":
			s.Key = rootcard.NotReported
		case "9d":
			s.Key = rootcard.Answer(7)
		}
		if i < 4 {
			st.Other = append(st.Other, s)
		} else {
			st.Slots = append(st.Slots, s)
		}
	}
	slots := [3]openpgpapp.KeySlot{
		{Slot: openpgpapp.SlotSignature, Origin: openpgpapp.KeyGenerated, Fingerprint: [20]byte{1}},
		{Slot: openpgpapp.SlotDecryption, Origin: openpgpapp.KeyNotReported},
		{Slot: openpgpapp.SlotAuthentication, Origin: openpgpapp.KeyAbsent},
	}
	in := empty()
	in.Card.PIV = PIVPlaces(st)
	in.Card.OpenPGP = OpenPGPPlaces(slots, map[openpgpapp.Slot]openpgpapp.PublicKey{
		openpgpapp.SlotSignature: {Algorithm: openpgpapp.ECDSAP384, Bytes: point},
	})
	v := Of(in)
	answers := func(p PartView) map[string]Answer {
		out := map[string]Answer{}
		for _, l := range p.Lines {
			out[l.Place] = l.Answer
		}
		return out
	}
	if got := answers(v.PIV); len(got) != 3 || got["9a"] != UnknownKey || got["9c"] != CouldNotSee || got["9d"] != CouldNotSee {
		t.Errorf("PIV: %v", got)
	}
	if got := answers(v.OpenPGP); len(got) != 2 || got["signature"] != UnknownKey || got["decryption"] != CouldNotSee {
		t.Errorf("OpenPGP: %v", got)
	}
	if !slices.Equal(in.Card.OpenPGP[0].Public, point) || in.Card.OpenPGP[0].Fingerprint[0] != 1 {
		t.Errorf("%+v", in.Card.OpenPGP[0])
	}
	// A read that filled nothing gives no place, and so nothing is seen.
	in.Card.OpenPGP = OpenPGPPlaces([3]openpgpapp.KeySlot{}, nil)
	if v := Of(in); v.OpenPGP.Verdict.Kind != Refused || v.OpenPGP.Empty {
		t.Errorf("%+v", v.OpenPGP)
	}
}

func TestOneKeyInEveryForm(t *testing.T) {
	der, point := p384(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	x, xder := x25519Key(t)
	for name, forms := range map[string]struct{ card, folder []byte }{
		"P-384, DER on the card":     {der, point},
		"P-384, point on the card":   {point, der},
		"Ed25519, DER in the folder": {pub, spki},
		"Ed25519 with 0x40":          {pub, append([]byte{0x40}, pub...)},
		"X25519, DER on the card":    {xder, x},
		"X25519, DER in the folder":  {x, xder},
	} {
		in := empty()
		hold(&in, "signature", forms.card)
		folder(&in, Key{Role: RoleSigning, State: KeyInUse, Public: forms.folder, HomesTold: Yes, Homes: elsewhere})
		if got := Of(in).OpenPGP; got.Verdict.Kind != Refused || !slices.Equal(reasons(got), []string{ReasonInUse}) {
			t.Errorf("%s: %d %v", name, got.Verdict.Kind, reasons(got))
		}
	}
}
