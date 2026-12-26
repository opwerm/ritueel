package ceremony

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
)

// mdCard answers for the attestation only.
type mdCard struct {
	MainKeyBirthCard
	err error
}

func (c mdCard) CheckAttestation(context.Context, []byte) error { return c.err }

func mdBirth(digest string) *files.MainKeyBirthPlan {
	k := func(label, serial string) files.MainKeyPlan {
		return files.MainKeyPlan{Label: label, Card: "root-" + label, Serial: serial, Slot: "83",
			HalfBorn: &files.HalfBornKey{Ceremony: "c", Label: label, PublicKeySHA256: digest}}
	}
	return &files.MainKeyBirthPlan{Keys: []files.MainKeyPlan{k("B", "101"), k("C", "202")}}
}

func TestTheMainKeyDeleteNeverTakesAKeyThatIsNamedOrNotTheOne(t *testing.T) {
	spki := []byte("a public key")
	digest := digestHex(spki)
	held := rootcard.SlotState{Slot: "83", Key: rootcard.Yes, SPKI: spki}
	for name, c := range map[string]struct {
		recorded string
		named    [][]byte
		digests  map[string]bool
		slot     rootcard.SlotState
		attest   error
		says     string
	}{
		"named by a certificate": {digest, [][]byte{spki}, nil, held, nil, "a completed ceremony of this bundle names"},
		"named by a journal":     {digest, [][]byte{}, map[string]bool{digest: true}, held, nil, "a completed ceremony of this bundle names"},
		"named, and not read":    {"", [][]byte{spki}, nil, held, nil, "a completed ceremony of this bundle names"},
		"another than recorded":  {digestHex([]byte("other")), [][]byte{}, nil, held, nil, "another key than the one"},
		"no public key":          {"", [][]byte{}, nil, rootcard.SlotState{Slot: "83", Key: rootcard.Yes}, nil, "does not give"},
		"not attested":           {"", [][]byte{}, nil, held, rootcard.ErrNotAccepted, "PIN always and touch always"},
		"not attested, recorded": {digest, [][]byte{}, nil, held, rootcard.ErrNotAccepted, "PIN always and touch always"},
	} {
		s := &mainRun{run: &run{ctx: context.Background()}, birth: mdBirth(c.recorded)}
		s.old.named, s.old.digests = c.named, c.digests
		err := s.lookAtHalfBorn(mdCard{err: c.attest}, 0, c.slot)
		var r *RefusedError
		if !errors.As(err, &r) || !strings.Contains(err.Error(), c.says) || s.old.doomed[0] != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	s := &mainRun{run: &run{ctx: context.Background()}, birth: mdBirth("")}
	if err := s.lookAtHalfBorn(mdCard{}, 0, held); err != nil || string(s.old.doomed[0]) != string(spki) || s.old.ask[0].Recorded {
		t.Errorf("an unread key that the card attests: %v", err)
	}
}

func TestTheMainKeyDeletePlanRefusesAKeyItCannotReach(t *testing.T) {
	// another slot of a card that the plan uses
	h := personalstate.HalfBornSlot{Serial: "101", Slot: "87", Ceremony: "c"}
	err := planHalfBorn(&personalstate.Facts{HalfBorn: []personalstate.HalfBornSlot{h}}, mdBirth(""))
	var r *RefusedError
	if !errors.As(err, &r) || r.Reasons[0] != ReasonBirthStopped {
		t.Errorf("%+v: %v", h, err)
	}
}

// At a stop, each key that is deleted and the one that may be are named.
func TestTheMainKeyDeleteWordsOfAStopNameTheKeys(t *testing.T) {
	k := func(card string) MainKeyBorn {
		return MainKeyBorn{Card: card, Slot: "83", SPKI: []byte("key of " + card)}
	}
	unknown := k("root-c")
	s := &mainRun{made: &MainKeyMade{DeleteAsked: true, Deleted: []MainKeyBorn{k("root-a"), k("root-b")}, DeleteUnknown: &unknown}}
	words := s.deletedWords()
	for _, want := range []string{
		"the key in slot 83 of the card root-a, public key SHA-256 " + digestHex([]byte("key of root-a")) + ", is deleted",
		"the key in slot 83 of the card root-b, public key SHA-256 " + digestHex([]byte("key of root-b")) + ", is deleted",
		"the key in slot 83 of the card root-c may be deleted", "do not delete anything by hand",
	} {
		if !strings.Contains(words, want) {
			t.Errorf("the words miss %q: %s", want, words)
		}
	}
}

// A key on a card that the plan does not use is listed, and no step is added for it.
func TestTheMainKeyDeletePlanListsAKeyOfACardItNamesNoMore(t *testing.T) {
	b := mdBirth("")
	b.Keys[0].HalfBorn, b.Keys[1].HalfBorn = nil, nil
	h := personalstate.HalfBornSlot{Serial: "303", Slot: "83", Card: "root-x", Ceremony: "c", Label: "D"}
	if err := planHalfBorn(&personalstate.Facts{HalfBorn: []personalstate.HalfBornSlot{h}}, b); err != nil {
		t.Fatal(err)
	}
	want := files.LeftBehindKey{Ceremony: "c", Label: "D", Card: "root-x", Serial: "303", Slot: "83"}
	if len(b.LeftBehind) != 1 || b.LeftBehind[0] != want || b.Keys[0].HalfBorn != nil || b.Keys[1].HalfBorn != nil {
		t.Errorf("%+v %+v", b.LeftBehind, b.Keys)
	}
	if words := strings.Join(leftBehindWords(b), "\n"); !strings.Contains(words, "public key not read") || !strings.Contains(words, "do not reset it: it may hold other root keys") {
		t.Errorf("%s", words)
	}
}

func TestTheMainKeyDeleteNeedsFreeFolders(t *testing.T) {
	for _, path := range []string{"roots/B/root.json", "roots/C/attestation/card.pem", "trust/1-abc/x.pgp"} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		w, err := fsx.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		err = checkBirthFolders(w.FS, &personalstate.Facts{}, mdBirth(""))
		var r *RefusedError
		if !errors.As(err, &r) || r.Reasons[0] != ReasonSetStands {
			t.Errorf("%s: %v", path, err)
		}
		_ = w.Close()
	}
}

func TestTheMainKeyDeleteLinesOfTheRecordAreThoseOfThePlan(t *testing.T) {
	spki := digestHex([]byte("a public key"))
	line := func(label, place, digest string) []byte {
		raw, err := (&files.BirthLine{At: "2026-01-02T03:04:05Z", Label: label, Purpose: files.PurposeHalfBornDeleted, Store: files.StorePIV,
			Place: place, PublicKeySHA256: digest}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	b := mdBirth(spki)
	b.Keys[1].HalfBorn = nil
	r := &recordReader{}
	if born, err := r.halfBornLines(b, [][]byte{line("B", "101/83", spki)}); err != nil || len(born) != 0 {
		t.Errorf("the line of the plan: %v", err)
	}
	for name, lines := range map[string][][]byte{
		"none":            {},
		"twice":           {line("B", "101/83", spki), line("B", "101/83", spki)},
		"another digest":  {line("B", "101/83", digestHex(nil))},
		"another slot":    {line("B", "101/87", spki)},
		"a key with none": {line("B", "101/83", spki), line("C", "202/83", spki)},
	} {
		if _, err := r.halfBornLines(b, lines); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
