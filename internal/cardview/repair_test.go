package cardview

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/stophelp"
	"ritueel.id/ritueel/internal/wanted"
)

// everyPartIs checks the same verdict and reasons for the three parts.
func everyPartIs(t *testing.T, name string, in Input, reason ...string) {
	t.Helper()
	v := Of(in)
	holdsTheRules(t, in, v)
	for _, p := range []Part{PartPIV, PartOpenPGP, PartPasskeys} {
		got := v.Part(p)
		if got.Verdict.Kind != Refused || !slices.Equal(reasons(got), reason) {
			t.Errorf("%s: part %d got %d %v, want %v", name, p, got.Verdict.Kind, reasons(got), reason)
		}
	}
}

func TestWhatStopsTheWholeCard(t *testing.T) {
	der, _ := p384(t)
	other, _ := p384(t)
	here := Home{Serial: thisCard, Name: "root-a"}

	in := empty()
	in.Card.Whole = false
	everyPartIs(t, "the read broke off", in, ReasonNotReadable)

	in = empty()
	in.Card.ConfigLocked = Yes
	everyPartIs(t, "configuration lock", in, ReasonResetBlock)

	in = empty()
	in.Card.BioMultiProtocol = Yes
	everyPartIs(t, "Bio", in, ReasonResetBlock)

	in = empty()
	folder(&in).Readable = false
	everyPartIs(t, "a folder cannot be read", in, ReasonFolder)

	// A test record of a key does not free the real one of the same key, in either order.
	test := rootKey(der, here)
	test.RecordTest, test.WantedTest = true, true
	for name, keys := range map[string][]Key{"test first": {test, rootKey(der, here)}, "test last": {rootKey(der, here), test}} {
		in = empty()
		hold(&in, "83", der)
		folder(&in, keys...)
		everyPartIs(t, name, in, ReasonInUse)
	}

	// One key in use is found, and another that the records put here is not.
	in = empty()
	hold(&in, "83", der)
	folder(&in, rootKey(der, here), rootKey(other, here))
	everyPartIs(t, "one found, one gone", in, ReasonInUse, ReasonKeyGone)

	// Serial numbers may be written with zeros before them.
	zeros := "00" + thisCard
	in = empty()
	folder(&in).Cards = []CardRecord{{Serial: zeros, Kind: wanted.CardServer, OldMail: No}}
	everyPartIs(t, "a card file with zeros", in, ReasonNotReset)
	in = empty()
	folder(&in, rootKey(der, Home{Serial: zeros}))
	everyPartIs(t, "a home with zeros", in, ReasonKeyGone)
}

func TestTheNamesOfACard(t *testing.T) {
	der, _ := p384(t)
	stop := func(name string) []Stop { return []Stop{{CardsTold: Yes, Names: []string{name}}} }

	// A name of another card frees the card from a plan.
	in := empty()
	in.ListCards = []Home{{Serial: otherSerial, Name: "root-b"}}
	in.Stops = stop("root-b")
	want(t, "another card", Of(in).PIV, NormalYes)

	// A name that this card and another one have stops it: in a record of a key, in the list, in another case.
	in = empty()
	in.ListCards = []Home{{Serial: otherSerial, Name: "dup"}}
	folder(&in, Key{Role: RoleRoot, State: KeyEnded, Public: der, Homes: []Home{{Serial: thisCard, Name: "dup"}}})
	in.Stops = stop("dup")
	everyPartIs(t, "a name in a home", in, ReasonInPlan)

	in = empty()
	in.ListCards = []Home{{Serial: otherSerial, Name: "dup"}, {Serial: thisCard, Name: "dup"}}
	in.Stops = stop("dup")
	everyPartIs(t, "a name in the list", in, ReasonInPlan)

	in = empty()
	in.ListCards = []Home{{Serial: otherSerial, Name: "SPARE-A"}}
	in.Stops = stop("SPARE-A")
	everyPartIs(t, "a name in another case", in, ReasonInPlan)
}

func TestTheOldMailOfACard(t *testing.T) {
	der, point := p384(t)
	fp := []byte("01234567890123456789")
	ended := func(change func(*Key)) Key {
		k := Key{Role: RoleEncryption, State: KeyEnded, Public: der}
		change(&k)
		return k
	}
	plain := ended(func(*Key) {})

	in := empty()
	hold(&in, "decryption", point)
	folder(&in, plain)
	everyPartIs(t, "an ended encryption key on the card, no card file", in, ReasonOldMail)

	in.Folders[0].Cards = []CardRecord{{Serial: thisCard, Kind: wanted.CardDayToDay, OldMail: No}}
	// Once a normal yes. But the card shows the key for the old mail, and "no" says only that no ceremony wrote the card
	// under an earlier main key: that is true of every card from before ritueel.
	everyPartIs(t, "a card file of the folder says no", in, ReasonOldMail)
	hold(&in, "decryption", nil)
	in.Folders[0].Keys[0].Homes = []Home{{Serial: thisCard}}
	everyPartIs(t, "the card hides a key, and its card file says no", in, ReasonOldMail)

	in.Folders[0].Cards[0].Serial = otherSerial
	everyPartIs(t, "the card file of another card says no", in, ReasonOldMail)

	in = empty()
	place(&in, "decryption", Place{Presence: PlaceHasKey, Fingerprint: fp})
	folder(&in, ended(func(k *Key) { k.Public, k.Fingerprint = nil, fp }))
	everyPartIs(t, "found by fingerprint", in, ReasonOldMail)

	in = empty()
	hold(&in, "9a", nil)
	folder(&in, ended(func(k *Key) { k.Homes = []Home{{Serial: thisCard}} }))
	everyPartIs(t, "the records name a card that hides a key", in, ReasonOldMail)

	in = empty()
	hold(&in, "decryption", point)
	folder(&in, ended(func(k *Key) { k.RecordTest, k.WantedTest = true, true }))
	want(t, "a test key", Of(in).OpenPGP, NormalYes)

	in = empty()
	hold(&in, "decryption", point)
	folder(&in, ended(func(k *Key) { k.Role = RoleMainKey }))
	want(t, "an ended main key that opens no mail", Of(in).OpenPGP, NormalYes)
	in.Folders[0].Keys[0].OpensMail = true
	everyPartIs(t, "an ended main key that opens old mail", in, ReasonOldMail)
}

// A card that a test folder wrote under a main key that ended can be used again. Any sign of a folder without both marks,
// and any key that no record explains, keeps the refusal.
func TestTheOldMailOfATestCard(t *testing.T) {
	der, point := p384(t)
	other, _ := p384(t)
	fp := []byte("01234567890123456789")
	file := CardRecord{Serial: thisCard, Kind: wanted.CardDayToDay, OldMail: Yes, RecordTest: true, WantedTest: true}
	test := Key{Role: RoleEncryption, State: KeyEnded, Public: der, RecordTest: true, WantedTest: true, Homes: []Home{{Serial: thisCard}}}
	base := func() Input {
		in := empty()
		folder(&in, test).Cards = []CardRecord{file}
		return in
	}
	in := base()
	want(t, "an empty card", Of(in).OpenPGP, NormalYes)
	hold(&in, "decryption", point)
	v := Of(in)
	holdsTheRules(t, in, v)
	want(t, "the card shows the test key: GPG", v.OpenPGP, NormalYes)
	want(t, "the card shows the test key: PIV", v.PIV, NormalYes)

	for name, change := range map[string]func(*Input){
		"no mark in the record":      func(in *Input) { in.Folders[0].Cards[0].RecordTest = false },
		"no mark in the wanted file": func(in *Input) { in.Folders[0].Cards[0].WantedTest = false },
		"a card file of another folder": func(in *Input) {
			folder(in).Cards = []CardRecord{{Serial: "0" + thisCard, Kind: wanted.CardDayToDay, OldMail: No}}
		},
		"a record of another folder that names the card": func(in *Input) {
			folder(in, Key{Role: RoleSigning, State: KeyEnded, Public: other, Homes: []Home{{Serial: thisCard}}})
		},
		"a record of another folder for the same key": func(in *Input) {
			hold(in, "decryption", point)
			folder(in, Key{Role: RoleSigning, State: KeyEnded, Public: der})
		},
		"a record of another folder for the fingerprint": func(in *Input) {
			place(in, "decryption", Place{Presence: PlaceHasKey, Public: point, Fingerprint: fp})
			folder(in, Key{Role: RoleSigning, State: KeyEnded, Fingerprint: fp})
		},
		"a key that no record explains": func(in *Input) { hold(in, "9a", other) },
		"a key that is not shown":       func(in *Input) { hold(in, "9a", nil) },
	} {
		in := base()
		change(&in)
		everyPartIs(t, name, in, ReasonOldMail)
	}
}

func TestAKeyInUseThatNeedsMoreThanTheRecord(t *testing.T) {
	der, point := p384(t)
	in := empty()
	k := rootKey(der)
	k.HomesTold = Unknown
	folder(&in, k)
	everyPartIs(t, "homes not told", in, ReasonRecords)
	in.Folders[0].Keys[0].HomesTold = No
	want(t, "homes not all told, an empty card", Of(in).PIV, NormalYes)
	hold(&in, "9a", nil)
	everyPartIs(t, "homes not all told, a key that is not shown", in, ReasonRecords)

	// A record with only a fingerprint, and a key on the card that has none.
	used := Key{Role: RoleSigning, State: KeyInUse, Fingerprint: []byte("01234567890123456789"), Part: PartOpenPGP, HomesTold: Yes,
		Homes: elsewhere}
	for name, fp := range map[string][]byte{"none": nil, "zero": make([]byte, 20), "short": []byte("0123")} {
		in = empty()
		place(&in, "signature", Place{Presence: PlaceHasKey, Public: point, Fingerprint: fp})
		folder(&in, used)
		everyPartIs(t, name, in, ReasonRecords)
	}
	in = empty()
	place(&in, "signature", Place{Presence: PlaceHasKey, Public: point, Fingerprint: []byte("98765432109876543210")})
	folder(&in, used)
	want(t, "another fingerprint", Of(in).OpenPGP, StrongerYes)

	// A fingerprint compares only a key of the OpenPGP application, and only a whole one: also with no such key on the
	// card.
	for name, change := range map[string]func(*Key){
		"in PIV":    func(k *Key) { k.Part = PartPIV },
		"no part":   func(k *Key) { k.Part = 0 },
		"too short": func(k *Key) { k.Fingerprint = []byte("0123") },
	} {
		k := used
		change(&k)
		in = empty()
		folder(&in, k)
		everyPartIs(t, name, in, ReasonRecords)
	}
}

func TestTheSecondLine(t *testing.T) {
	a, _ := p384(t)
	b, _ := p384(t)
	c, _ := p384(t)
	backup := func(k []byte) Key { return Key{Role: RoleBackupRecovery, State: KeyEnded, Public: k} }
	for _, row := range []struct {
		unknown, backups [][]byte
		line             string
	}{
		{[][]byte{a}, nil, "delete 1 unknown key"},
		{[][]byte{a, b}, nil, "delete 2 unknown keys"},
		{nil, [][]byte{a}, "delete 1 old backup key"},
		{nil, [][]byte{a, b}, "delete 2 old backup keys"},
		{[][]byte{a, b}, [][]byte{c}, "delete 2 unknown keys and 1 old backup key"},
	} {
		in := empty()
		places := []string{"9a", "9c", "9d"}
		for _, k := range row.unknown {
			hold(&in, places[0], k)
			places = places[1:]
		}
		for _, k := range row.backups {
			hold(&in, places[0], k)
			places = places[1:]
			folder(&in, backup(k))
		}
		v := Of(in)
		holdsTheRules(t, in, v)
		if v.PIV.Verdict.SecondLine != row.line || v.Passkeys.Verdict.SecondLine != "delete all passkeys" {
			t.Errorf("%q and %q, want %q", v.PIV.Verdict.SecondLine, v.Passkeys.Verdict.SecondLine, row.line)
		}
	}
}

func TestTheWordsOfTheSecondCard(t *testing.T) {
	der, _ := p384(t)
	said := func(change func(*Key)) string {
		in := empty()
		hold(&in, "83", der)
		k := rootKey(der, Home{Serial: thisCard, Name: "root-a"})
		change(&k)
		folder(&in, k)
		return text(Of(in).PIV)
	}
	if got := said(func(k *Key) { k.Partner = Yes }); !strings.Contains(got, "There is a second card.") {
		t.Errorf("a partner with no name: %q", got)
	}
	if got := said(func(*Key) {}); strings.Contains(got, "second card") {
		t.Errorf("not told: %q", got)
	}
	if got := said(func(k *Key) { k.Partner, k.Role = No, RoleSigning }); strings.Contains(got, "second card") {
		t.Errorf("not a root: %q", got)
	}
}

func TestTheKeyThatIsMissedMayBeOneThatIsNotShown(t *testing.T) {
	der, _ := p384(t)
	in := empty()
	hold(&in, "83", nil)
	folder(&in, rootKey(der, Home{Serial: thisCard}))
	v := Of(in)
	note := "Place 83 holds a key that the card does not show. It may be that key."
	if !slices.Contains(v.PIV.Verdict.Notes, note) {
		t.Errorf("%q", v.PIV.Verdict.Notes)
	}
}

func TestAnImportedGPGKeyIsAKey(t *testing.T) {
	places := OpenPGPPlaces([3]openpgpapp.KeySlot{{Slot: openpgpapp.SlotSignature, Origin: openpgpapp.KeyImported}}, nil)
	if places[0].Presence != PlaceHasKey || places[0].Origin != "imported" {
		t.Errorf("%+v", places[0])
	}
	in := empty()
	place(&in, "signature", Place{Presence: PlaceHasKey, Origin: "imported", Certificate: rootcard.NoCertificate})
	if got := text(Of(in).OpenPGP); !strings.Contains(got, "Copied onto this card.") {
		t.Errorf("%q", got)
	}
}

// The words of a refusal are the words of the help page, and no way out leads to a loss.
func TestTheWaysOut(t *testing.T) {
	for _, r := range refusals {
		help, ok := stophelp.ForReason(r.Reason)
		if !ok {
			t.Errorf("%s: no help code", r.Reason)
			continue
		}
		// An old card stands under the code that the other commands use for it.
		if r.Reason != ReasonTooOld && (help.What != r.Words || help.Do != r.WayOut) {
			t.Errorf("%s: the help page says %q %q", r.Reason, help.What, help.Do)
		}
		if strings.Contains(strings.ToLower(r.WayOut), "then empty") {
			t.Errorf("%s: %q", r.Reason, r.WayOut)
		}
		if (r.Reason == ReasonRecords || r.Reason == ReasonOldMail || r.Reason == ReasonInUse) &&
			strings.Contains(r.WayOut, "maker") {
			t.Errorf("%s: %q names the tool of the maker", r.Reason, r.WayOut)
		}
	}
	for reason, words := range map[string]string{
		ReasonInUse:   "publish the stored revocation by hand",
		ReasonKeyGone: "stays in use until a new one replaces it",
	} {
		help, _ := stophelp.ForReason(reason)
		if !strings.Contains(help.Do, words) {
			t.Errorf("%s: %q", reason, help.Do)
		}
	}
}
