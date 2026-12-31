//go:build linux || darwin

package ceremony_test

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootlist"
)

// The tests of revoke while three root keys are active, on simulated cards after a real birth and a real adding. During
// such an overlap a card gets lost as at any other time. Key A is on the card with the serial 101, B on 202 and C, which A
// vouched for, on 303. The names start with or.

// orKit is one bundle with three keys for all these tests: a birth is slow and a revoke changes nothing on a card.
type orKit struct{ cvKit }

func orNew(t *testing.T) *orKit {
	t.Helper()
	az := azNew(t)
	return orOf(t, az)
}

// orOf adds the key C to the bundle of az.
func orOf(t *testing.T, az *azW) *orKit {
	t.Helper()
	if _, err := az.add(azAt, nil); err != nil {
		t.Fatalf("%v\n%s", err, az.console.String())
	}
	// the holder keeps the files of both ceremonies in one place
	if err := os.CopyFS(az.out, os.DirFS(az.first)); err != nil {
		t.Fatal(err)
	}
	return &orKit{cvKit{w: &cwW{crunW: az.crunW, born: azAt}, born: az.dir}}
}

func (k *orKit) bundle(t *testing.T) *cwW {
	t.Helper()
	w := k.cvKit.bundle(t)
	w.plugged["303"], w.pin["303"] = true, azPIN
	w.swaps, w.swapDoes = nil, nil
	return w
}

func TestOrRevokeWhileThreeKeysAreActive(t *testing.T) {
	k := orNew(t)
	for _, x := range []struct {
		name string
		run  func(*testing.T, *orKit)
	}{
		{"each key can be the lost one", orEachKey},
		{"one card at a time", orOneCardAtATime},
		{"a card that must sign is missing", orMissing},
		{"no touch at any signature", orNoTouch},
		{"a stop at each write", orStops},
		{"the removal of a key that stays", orRemovalOfAnother},
		{"two keys, one after the other", orTwoInTurn},
		{"a wrong PIN", orWrongPIN}, // the last one: a try of the PIN is gone after it
	} {
		t.Run(x.name, func(t *testing.T) { x.run(t, k) })
	}
}

func orEachKey(t *testing.T, k *orKit) {
	for _, x := range []struct {
		label, lost string
		signers     []string // the serials, in the order in which they sign
		touches     int
		files       []string // beside the four of every set
		revokes     int      // the cross-certificates that a CRL lists
	}{
		// A has a CRL since it vouched for C, so it signs its next one before the list
		{"B", "202", []string{"101", "303"}, 3, []string{"crl-A.pem", "vouches/openpgp-C-by-A.pgp", "vouches/x509-C-by-A.pem"}, 0},
		{"C", "303", []string{"101", "202"}, 3, []string{"crl-A.pem"}, 1},
		// the CRL and the vouches of A leave with it
		{"A", "101", []string{"202", "303"}, 2, nil, 0},
	} {
		t.Run(x.label, func(t *testing.T) {
			w := k.bundle(t)
			delete(w.plugged, x.lost)
			done, err := w.revoke(cvIn{label: x.label})
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			w.clean(3)
			if w.touch != x.touches || len(w.asked) != 2 || slices.ContainsFunc(w.opens, func(o string) bool { return strings.HasPrefix(o, x.lost) }) {
				t.Errorf("%d touches, asked %v, opened %v", w.touch, w.asked, w.opens)
			}
			set := strings.Join(strings.Split(done.Artifacts[0].Path, "/")[:2], "/")
			var got []string
			for _, a := range done.Artifacts {
				if name := strings.TrimPrefix(a.Path, set+"/"); !slices.Contains(files.CompanySetFiles(false), name) {
					got = append(got, name)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, x.files) {
				t.Errorf("the set has %v, want %v", got, x.files)
			}
			list := w.list(set)
			if len(list.Roots) != 2 || slices.ContainsFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == x.label }) || len(list.Removals) != 1 {
				t.Errorf("the list: %+v", list)
			}
			text := w.console.String()
			saSays(t, text, "root key "+x.label+" is revoked", "the root keys that are left", "touch "+strconv.Itoa(x.touches)+" of "+strconv.Itoa(x.touches)+":")
			saNotSaid(t, text, "one root key is left", "is the one that is left", "cannot be added yet")
			if (x.revokes > 0) != strings.Contains(text, "with a cross-certificate") {
				t.Errorf("the cross-certificates: %s", text)
			}
			// said again to a person who lost the last words
			if err := func() error { _, err := w.revoke(cvIn{label: x.label}); return err }(); cvCode(err) != ceremony.ReasonKeyRevoked {
				t.Errorf("the same key again: %v", err)
			}
			saSays(t, w.console.String(), "the root keys that are left")
		})
	}
}

// With one port the run asks for each card when it needs it, and never for the lost one.
func orOneCardAtATime(t *testing.T, k *orKit) {
	w := k.bundle(t)
	w.plugged = map[string]bool{"101": true}
	if _, err := w.revoke(cvIn{label: "B", swap: true}); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.clean(3)
	var asked []string
	for _, s := range w.swaps {
		asked = append(asked, s.Serial)
	}
	// each card is looked at, then proven in the other order, then signs: three swaps and not five
	if want := []string{"303", "101", "303"}; !slices.Equal(asked, want) {
		t.Errorf("swaps to %v, want %v", asked, want)
	}
}

func orMissing(t *testing.T, k *orKit) {
	for name, plugged := range map[string]map[string]bool{"C": {"101": true}, "A": {"303": true}} {
		for _, swap := range []bool{false, true} {
			w := k.bundle(t)
			w.plugged = plugged
			w.swapDoes = func(ceremony.CompanySwap) error { return nil } // Enter, and the card is not there
			said := w.refusedWithNoTrace(cvIn{label: "B", swap: swap}, ceremony.ReasonRootAbsent)
			saSays(t, said, "of the key "+name)
			if w.touch != 0 || len(w.asked) != 0 || swap != (len(w.swaps) == 3) {
				t.Errorf("%s: %d touches, asked %v, %d swaps", name, w.touch, w.asked, len(w.swaps))
			}
			// another key still stands, so the words for a root with no card left are not said, and those for two lost cards are
			saNotSaid(t, w.console.String(), "with no root card left")
			left := map[string]string{"A": "C", "C": "A"}[name]
			saSays(t, w.console.String(), "with the keys B and "+name+" both lost this version can take neither off it", "to trust only the key "+left+", pin "+w.root(left).X509SPKISHA256+",",
				"take no later root list of this company", "keep the card of the key "+left+" safe", "make a new root in a new bundle soon")
			saSays(t, said, "cannot take two keys off the list", "by hand is said above")
		}
	}
	w := k.bundle(t)
	w.plugged = map[string]bool{"101": true}
	w.swapDoes = func(ceremony.CompanySwap) error { return errors.New("the terminal is gone") }
	if _, err := w.revoke(cvIn{label: "B", swap: true}); err == nil || w.touch != 0 {
		t.Errorf("a swap that was not answered: %v", err)
	}
}

func orNoTouch(t *testing.T, k *orKit) {
	for n := 1; n <= 3; n++ {
		w := k.bundle(t)
		before := rvkFiles(t, w.dir)
		w.noTouch = n
		_, err := w.revoke(cvIn{label: "B"})
		if err == nil || w.touch != n {
			t.Fatalf("touch %d: %v, %d touches", n, err, w.touch)
		}
		saSays(t, err.Error(), "nothing was written", "run revoke again")
		if after := rvkFiles(t, w.dir); len(after) != len(before) {
			t.Errorf("touch %d: a file is written", n)
		}
		for _, c := range w.cards {
			c.Touch()
		}
		w.noTouch = 0
		if _, err := w.revoke(cvIn{label: "B"}); err != nil {
			t.Fatalf("after a missed touch %d: %v", n, err)
		}
		w.clean(3)
	}
}

func orStops(t *testing.T, k *orKit) {
	w := k.bundle(t)
	gone := errors.New("test: the disk is gone")
	dry := &qsFSState{kind: "write", err: gone}
	if _, err := w.revoke(cvIn{label: "B", fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }}); err != nil {
		t.Fatal(err)
	}
	writes := 0
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes++
		}
	}
	seen := map[string]int{}
	for i := range writes {
		w := k.bundle(t)
		st := &qsFSState{kind: "write", at: i + 1, err: gone}
		if _, err := w.revoke(cvIn{label: "B", fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }}); err == nil {
			t.Fatalf("write %d failed and the run did not say so", i+1)
		}
		names := strings.Join(crunNames(t, w.dir, "history", "trust"), " ")
		set, record := strings.Contains(names, "trust/3-"), strings.Contains(names, "-revoke/record.json")
		if set && !record {
			// the same set is not the one of another lost key
			w.refusedWithNoTrace(cvIn{label: "C", at: azAt.AddDate(0, 2, 1)}, ceremony.ReasonSetStands)
		}
		_, err := w.revoke(cvIn{label: "B", at: azAt.AddDate(0, 2, 1)})
		switch {
		case record:
			seen["the record stands"]++
			if cvCode(err) != ceremony.ReasonKeyRevoked {
				t.Errorf("after a record: %v", err)
			}
		case err != nil:
			t.Fatalf("the second run after write %d: %v", i+1, err)
		case set:
			seen["the set stands"]++
			if len(w.opens) != 0 || w.touch != 0 {
				t.Errorf("the set stood: opened %v, %d touches", w.opens, w.touch)
			}
			saSays(t, w.console.String(), "a run of this command stopped before its record", "signed with the keys A and C", "no card is needed")
		default:
			seen["nothing stands"]++
			if w.touch != 3 {
				t.Errorf("%d touches", w.touch)
			}
		}
		w.clean(3)
	}
	if len(seen) != 3 {
		t.Errorf("the stops of the sweep: %v", seen)
	}
}

func orRemovalOfAnother(t *testing.T, k *orKit) {
	for _, stays := range []string{"A", "C"} {
		w := k.bundle(t)
		said := w.refusedWithNoTrace(cvIn{label: "B", removal: w.removalOf(stays)}, ceremony.ReasonRevocationMismatch)
		saSays(t, said, "of key "+stays+", which stays")
	}
}

// The second card may be lost later in the same overlap. Two keys are left by then, so the words and the record are those
// of a revocation with one key that stays.
func orTwoInTurn(t *testing.T, k *orKit) {
	w := k.bundle(t)
	if _, err := w.revoke(cvIn{label: "B"}); err != nil {
		t.Fatal(err)
	}
	delete(w.plugged, "101")
	if _, err := w.revoke(cvIn{label: "A", reason: openpgp.Superseded, at: azAt.AddDate(0, 2, 1)}); err != nil {
		t.Fatal(err)
	}
	w.clean(4)
	if w.touch != 1 || !slices.Equal(w.asked, []string{"303"}) {
		t.Errorf("%d touches, asked %v", w.touch, w.asked)
	}
	saSays(t, w.console.String(), "one root key is left, C on the card root-c")
}

func orWrongPIN(t *testing.T, k *orKit) {
	w := k.bundle(t)
	w.pin["303"] = "99999999"
	w.refusedWithNoTrace(cvIn{label: "B"}, ceremony.ReasonWrongPIN)
	if w.touch != 0 || len(w.asked) != 1 {
		t.Errorf("%d touches, asked %v: a wrong PIN is not asked for again, and no other card is asked", w.touch, w.asked)
	}
}
