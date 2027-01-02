package cardview

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/wanted"
)

// The inputs of the second safety review.

var elsewhere = []Home{{Serial: otherSerial}}

var printOfAKey = []byte("01234567890123456789")

func TestG1ACardFileFreesOnlyTheOldMailOfItsOwnFolder(t *testing.T) {
	der, _ := p384(t)
	in := empty()
	// The card hides the key: one that shows it is refused whatever a card file says.
	hold(&in, "decryption", nil)
	folder(&in, Key{Role: RoleEncryption, State: KeyEnded, Public: der, Homes: []Home{{Serial: thisCard}}})
	folder(&in).Cards = []CardRecord{{Serial: thisCard, Kind: wanted.CardDayToDay, OldMail: No}}
	everyPartIs(t, "the card file of another folder", in, ReasonOldMail)
}

func TestG2SerialZeroIsNoCard(t *testing.T) {
	der, _ := p384(t)
	in := empty()
	in.ListCards = []Home{{Serial: "0", Name: "root-a"}}
	in.Stops = []Stop{{CardsTold: Yes, Names: []string{"root-a"}}}
	everyPartIs(t, "a plan of a card of serial 0", in, ReasonInPlan)

	in = empty()
	in.ListCards = []Home{{Serial: "0", Name: "root-b"}}
	want(t, "serial 0 in the list, no plan", Of(in).PIV, NormalYes)

	in = empty()
	in.CardName = "root-a"
	hold(&in, "83", nil)
	folder(&in, Key{Role: RoleRoot, State: KeyInUse, Public: der, Part: PartPIV, HomesTold: Yes,
		Homes: []Home{{Serial: "0", Name: "root-a"}}})
	everyPartIs(t, "a home of serial 0", in, ReasonRecords)
}

func TestG3HomesThatNobodyKnowsStopOnlyACardThatHidesAKey(t *testing.T) {
	der, _ := p384(t)
	other, _ := p384(t)
	key := Key{Role: RoleSigning, State: KeyInUse, Public: der, HomesTold: No}

	in := empty()
	folder(&in, key)
	want(t, "an empty card", Of(in).PIV, NormalYes)
	hold(&in, "9a", other)
	want(t, "every key shows its public key", Of(in).PIV, StrongerYes)

	hold(&in, "9a", nil)
	everyPartIs(t, "a key with no public key", in, ReasonRecords)

	in = empty()
	place(&in, "9a", Place{})
	folder(&in, key)
	v := Of(in)
	for _, p := range []Part{PartOpenPGP, PartPasskeys} {
		if got := reasons(v.Part(p)); !slices.Equal(got, []string{ReasonRecords}) {
			t.Errorf("a place not seen: part %d got %v", p, got)
		}
	}

	in = empty()
	key.HomesTold = Unknown
	folder(&in, key)
	everyPartIs(t, "forgotten", in, ReasonRecords)
}

func TestHomesToldWithNoHomeRefuses(t *testing.T) {
	der, _ := p384(t)
	in := empty()
	folder(&in, Key{Role: RoleSigning, State: KeyInUse, Public: der, HomesTold: Yes})
	everyPartIs(t, "told, and none", in, ReasonRecords)
}

func TestACloudKeyWithNoCardStopsNoCardByItself(t *testing.T) {
	der, _ := p384(t)
	other, _ := p384(t)
	cloud := Key{Role: RoleSigning, State: KeyInUse, Public: der, HomesTold: NoCard}
	// An empty card, another owner's card, and one with a key that it does not show.
	for name, build := range map[string]func(*Input){
		"an empty card": func(*Input) {},
		"another owner's card": func(in *Input) {
			hold(in, "9a", other)
			in.Folders = append(in.Folders, Folder{Owner: "Home", Readable: true,
				Keys: []Key{rootKey(other, Home{Serial: otherSerial})}})
		},
		"a key that is not shown": func(in *Input) { hold(in, "9a", nil) },
	} {
		without := empty()
		build(&without)
		with := empty()
		build(&with)
		folder(&with, cloud)
		a, b := Of(without), Of(with)
		for _, p := range []Part{PartPIV, PartOpenPGP, PartPasskeys} {
			if x, y := a.Part(p).Verdict, b.Part(p).Verdict; x.Kind != y.Kind || !slices.Equal(x.Refusals, y.Refusals) {
				t.Errorf("%s: part %d got %d %v, without the key %d %v", name, p, y.Kind, y.Refusals, x.Kind, x.Refusals)
			}
		}
	}
}

func TestNoCardWithAHomeIsRefused(t *testing.T) {
	der, _ := p384(t)
	for _, state := range []KeyState{KeyInUse, KeyEnded} {
		in := empty()
		folder(&in, Key{Role: RoleSigning, State: state, Public: der, HomesTold: NoCard, Homes: elsewhere})
		everyPartIs(t, "a home", in, ReasonRecords)
	}
	// NoCard is a value of HomesTold only.
	in := empty()
	folder(&in, Key{Role: RoleSigning, State: KeyEnded, Public: der, Partner: NoCard})
	everyPartIs(t, "as partner", in, ReasonRecords)
}

func TestACardThatShowsANoCardKeyIsRefused(t *testing.T) {
	der, point := p384(t)
	in := empty()
	hold(&in, "signature", point)
	folder(&in, Key{Role: RoleSigning, State: KeyInUse, Public: der, HomesTold: NoCard})
	everyPartIs(t, "by public key", in, ReasonInUse)

	in = empty()
	place(&in, "signature", Place{Presence: PlaceHasKey, Fingerprint: printOfAKey})
	folder(&in, Key{Role: RoleSigning, State: KeyInUse, Fingerprint: printOfAKey, Part: PartOpenPGP, HomesTold: NoCard})
	everyPartIs(t, "by fingerprint", in, ReasonInUse)
}

func TestG4AKeyFoundByItsFingerprintIsNotGone(t *testing.T) {
	in := empty()
	in.Card.OpenPGP[0] = Place{ID: "signature", Presence: PlaceHasKey, Fingerprint: printOfAKey}
	folder(&in, Key{Role: RoleSigning, State: KeyInUse, Fingerprint: printOfAKey, Part: PartOpenPGP, HomesTold: Yes,
		Homes: []Home{{Serial: thisCard}}})
	// The fingerprint in use stops every part.
	everyPartIs(t, "found by fingerprint", in, ReasonInUse)
}

func TestG5ARecordWithNoPublicKeyIsAFaultOfTheRecords(t *testing.T) {
	_, point := p384(t)
	in := empty()
	place(&in, "signature", Place{Presence: PlaceHasKey, Public: point})
	folder(&in, Key{Role: RoleSigning, State: KeyInUse, Fingerprint: printOfAKey, Part: PartOpenPGP, HomesTold: Yes,
		Homes: elsewhere})
	everyPartIs(t, "a fingerprint alone", in, ReasonRecords)
}

func TestTheFingerprintRuleIsOnlyForAKeyInUseThatHasNothingElse(t *testing.T) {
	_, point := p384(t)
	for name, k := range map[string]Key{
		"it has a digest": {State: KeyInUse, PublicSHA256: sum([]byte("another")), HomesTold: Yes, Homes: elsewhere},
		"it is ended":     {State: KeyEnded},
	} {
		k.Role, k.Fingerprint, k.Part = RoleSigning, printOfAKey, PartOpenPGP
		in := empty()
		place(&in, "signature", Place{Presence: PlaceHasKey, Public: point})
		folder(&in, k)
		want(t, name, Of(in).OpenPGP, StrongerYes)
	}
}

func TestG6AnEmptyCardDoesNotOpenOldMail(t *testing.T) {
	der, _ := p384(t)
	other, _ := p384(t)
	named := Key{Role: RoleEncryption, State: KeyEnded, Public: der, Homes: []Home{{Serial: thisCard}}}

	in := empty()
	folder(&in, named)
	want(t, "an empty card", Of(in).PIV, NormalYes)
	hold(&in, "9a", other)
	want(t, "every key shows its public key", Of(in).PIV, StrongerYes)
	hold(&in, "9a", nil)
	everyPartIs(t, "a key that is not shown", in, ReasonOldMail)

	in = empty()
	place(&in, "9a", Place{})
	folder(&in, named)
	if got := reasons(Of(in).Passkeys); !slices.Equal(got, []string{ReasonOldMail}) {
		t.Errorf("a place not seen: %v", got)
	}
}

func TestG6TheWords(t *testing.T) {
	in := empty()
	hold(&in, "9a", nil)
	if got := text(Of(in).PIV); !strings.Contains(got, "Another program may have put it there.") {
		t.Errorf("%q", got)
	}
	place(&in, "9a", Place{Presence: PlaceHasKey, Certificate: rootcard.Placeholder})
	if got := text(Of(in).PIV); !strings.Contains(got, "ritueel made a key in this place. Your records here do not show which one.") {
		t.Errorf("%q", got)
	}
	in.ListRead = false
	r := Of(in).PIV.Verdict.Refusals[0]
	if r.Words != "ritueel could not read your list, a folder or a plan, or a record in it. So it cannot say whether a key "+
		"on this card is in use." || r.WayOut != "Repair or bring back what cannot be read: the list, the folder or the "+
		"plan. Then look at this page again. Do not reset this card in another way before that." {
		t.Errorf("%q %q", r.Words, r.WayOut)
	}
}

// A card file gives its name to the card, also for a plan.
func TestTheNameOfACardFileCountsForAPlan(t *testing.T) {
	in := empty()
	in.CardName = ""
	in.ListCards = []Home{{Serial: otherSerial, Name: "root-a"}}
	folder(&in).Cards = []CardRecord{{Serial: thisCard, Name: "root-a", Kind: wanted.CardRoot, OldMail: No}}
	in.Stops = []Stop{{CardsTold: Yes, Names: []string{"root-a"}}}
	everyPartIs(t, "a name of a card file", in, ReasonInPlan)
}

func TestThePIVPlacesKeepOriginAndCertificate(t *testing.T) {
	got := PIVPlaces(rootcard.State{Slots: []rootcard.SlotState{{Slot: "9a", Key: rootcard.Yes, Origin: "imported",
		Certificate: rootcard.OtherCertificate}}})
	if len(got) != 1 || got[0].Origin != "imported" || got[0].Certificate != rootcard.OtherCertificate {
		t.Errorf("%+v", got)
	}
}

func TestAViewDoesNotPrintItsDigest(t *testing.T) {
	v := Of(empty())
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		if got := fmt.Sprintf(verb, v); got != "cardview.View{}" {
			t.Errorf("%s: %q", verb, got)
		}
	}
}
