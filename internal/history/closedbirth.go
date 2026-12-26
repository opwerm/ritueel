package history

import (
	"maps"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalset"
)

// The trust set that a stopped birth of main keys left (record 0006, rule 45; record 0008, rule 19). The run writes
// its files one by one, so the set can be a part of one. The closing record lists the files that stand, and each is
// held to its digest and to the names that the plan of the birth writes. The set is not judged as a set of the key: it
// is not trust, and no ceremony follows it. All of it is behind the switch of the sets with several keys.

// closedBirthSet judges the listed set name when the one closing record that lists it closed a birth. It is false for
// every other set, also for one that a completed record lists too: that one is judged as every set is.
func (ck *checker) closedBirthSet(name string) (bool, error) {
	l := ck.listed[name]
	if !severalOn() || l == nil || l.closes == "" || l.conflict {
		return false, nil
	}
	cp, err := ck.planOfClosed(l.closes, l.attempt)
	if err == nil && cp.why == "" && cp.company != nil {
		return true, nil // the set of a closed company's birth is judged in company.go
	}
	if err != nil || cp.why != "" || cp.birth == nil {
		return false, err
	}
	set := "trust/" + name
	if n, ok := trustNumberFrom1(name); !ok || n != cp.sequence {
		ck.col.add(PersonalSetInvalid, set, "a closing record lists it, and its trust number is not the one that the plan of the closed birth names")
	}
	// A birth is of a personal key, and a bundle is one kind or the other.
	if len(ck.rootLists) > 0 {
		ck.col.add(PersonalSetInvalid, set, "a closing record lists it as the set of a closed birth of main keys, and another set of the bundle has a root list")
	}
	for _, p := range ck.closedPaths[name] {
		if file := strings.TrimPrefix(p, set+"/"); !cp.birth.SetFile(file) && !copiedVouch(cp.birth, file) {
			ck.col.add(PersonalSetInvalid, p, "a closing record lists it, and the plan of the closed birth writes no file of this name")
		}
	}
	if ck.bornSets == nil {
		ck.bornSets = map[string]bool{}
	}
	ck.bornSets[name] = true
	return true, nil
}

// copiedVouch reports whether the name is a vouch file that the set of a birth of one key copies from the set before
// it: one that neither certifies the new key nor is made by it.
func copiedVouch(b *files.MainKeyBirthPlan, name string) bool {
	rest, ok1 := strings.CutPrefix(name, personalset.VouchesDir+"/")
	if !ok1 || len(b.Keys) != 1 {
		return false
	}
	for c := 'A'; c <= 'Z'; c++ {
		for s := 'A'; s <= 'Z'; s++ {
			if rest == personalset.VouchName(string(c), string(s)) {
				return string(c) != b.Keys[0].Label && string(s) != b.Keys[0].Label
			}
		}
	}
	return false
}

// leftByClosedBirth reports whether the unlisted set name holds no finished file and has the trust number of a birth
// that a closing record closed: the folder that a stopped birth left before its first file. No record can list it.
func (ck *checker) leftByClosedBirth(name string, number int64) (bool, error) {
	if !severalOn() {
		return false, nil
	}
	for _, c := range slices.Sorted(maps.Keys(ck.closedAttempts)) {
		cp, err := ck.planOfClosed(c, ck.closedAttempts[c])
		if err != nil {
			return false, err
		}
		if cp.why == "" && (cp.birth != nil || cp.company != nil) && cp.sequence == number {
			return ck.noFinishedFile("trust/"+name, 2)
		}
	}
	return false, nil
}

// noFinishedFile reports whether dir holds, depth folders down, only folders and temporary names.
func (ck *checker) noFinishedFile(dir string, depth int) (bool, error) {
	ents, err := fsx.ReadDir(ck.fsys, dir)
	if err != nil {
		return false, err
	}
	if err := ck.count(len(ents)); err != nil {
		return false, err
	}
	for _, e := range ents {
		switch {
		case hasTempPrefix(e.Name()):
		case !e.IsDir() || depth == 1 || fsx.CheckName(e.Name()) != nil:
			return false, nil
		default:
			if empty, err := ck.noFinishedFile(dir+"/"+e.Name(), depth-1); err != nil || !empty {
				return false, err
			}
		}
	}
	return true, nil
}
