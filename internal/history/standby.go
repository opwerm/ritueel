package history

import (
	"bytes"
	"maps"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// The births of main keys after the first one: of one standby key (record 0008, rule 34), and of a new pair
// ([checker.pairDiffers]). A birth of one key is accepted only when the published key of the set before certifies it, and
// no live standby of that key stands. Its set adds the files of the new key and its vouches, and changes nothing else.

// birthNote is what one record of a birth of one key or of two says, and whether its set was held to it.
type birthNote struct {
	folder, set string
	// labels are those of the new keys, one or two, in order.
	labels []string
	// overlap is the member overlap_until of the record, and pair is true when the record lists a vouch file of an older
	// born key, as that of a new pair does.
	overlap string
	pair    bool
	held    bool
}

// birthSets are the set of a birth and the set before it in the chain of records: their names, the place of the birth
// in the chain, and their certificates and vouch files.
type birthSets struct {
	name, base             string
	place                  int
	before, certs          map[string][]byte
	beforeVouches, vouches map[string]personalset.Vouch
}

// noteBirth keeps a record whose applied names one born key or two, until its set has its place in the chain.
func (ck *checker) noteBirth(folder string, rec *files.Record, named map[string]bool) {
	if len(named) != 1 && len(named) != 2 {
		return
	}
	n := &birthNote{folder: folder, labels: slices.Sorted(maps.Keys(named)), overlap: rec.OverlapUntil, pair: rec.BearsNewPair()}
	for _, a := range rec.Artifacts {
		if rest, ok := strings.CutPrefix(a.Path, "trust/"); ok {
			n.set, _, _ = strings.Cut(rest, "/")
			break
		}
	}
	ck.births = append(ck.births, n)
}

func (ck *checker) birthFinding(n *birthNote, why string) {
	ck.col.add(RecordInvalid, "history/"+n.folder+"/"+files.RecordFile, why)
}

// unheldBirths refuses a record of a birth of one key, or of a new pair, whose set was never held to it.
func (ck *checker) unheldBirths() {
	for _, n := range ck.births {
		if !n.held && (len(n.labels) == 1 || n.pair) {
			ck.birthFinding(n, "the trust set that it lists is not judged as a set of the key with a place in the chain, so what the birth adds cannot be known")
		}
	}
}

// holdBirths holds the born keys that the set brings to the births. The set before it in the chain of records is empty
// for the first. Once a born key stands, only a birth of one standby or of a new pair brings another.
func (ck *checker) holdBirths(in birthSets) {
	born := slices.ContainsFunc(ck.mainKeys, func(k personalset.MainKey) bool { return !k.Adopted && in.before[k.Fingerprint] != nil })
	noted := map[string]bool{} // the fingerprints that such a birth names
	for _, n := range ck.births {
		if n.set != in.name {
			continue
		}
		n.held = true
		adds := false // whether a key of the birth is not in the set before
		for _, label := range n.labels {
			if k, ok := ck.mainKey(label); ok { // else the finding of its root.json says it
				noted[k.Fingerprint] = true
				adds = adds || in.before[k.Fingerprint] == nil
			}
		}
		why := ""
		switch {
		case len(n.labels) == 2 && born && (n.pair || adds): // a record that only repeats the first birth reads as it did before new pairs
			why = ck.pairDiffers(n, in)
		case len(n.labels) == 2:
		default:
			k, ok := ck.mainKey(n.labels[0])
			if !ok {
				continue
			}
			if !born {
				why = "a birth of one key makes a new standby, and no born key stands before it"
				break
			}
			why = ck.standbyDiffers(k, in)
		}
		if why != "" {
			ck.birthFinding(n, why)
		}
	}
	for _, k := range ck.mainKeys {
		if born && !k.Adopted && in.certs[k.Fingerprint] != nil && in.before[k.Fingerprint] == nil && !noted[k.Fingerprint] {
			ck.col.add(PersonalSetInvalid, "trust/"+in.name, "the set holds the new born key "+k.Fingerprint+
				", which no birth of a standby or of a new pair made")
		}
	}
}

// holdsRevocation reports whether the certificate holds a revocation of its key. One that cannot be read counts as one.
func holdsRevocation(cert []byte) bool {
	held, err := openpgp.HoldsKeyRevocation(cert)
	return held || err != nil
}

// madeBefore reports whether a record before the place in the chain made the key.
func (ck *checker) madeBefore(fingerprint string, place int) bool {
	for prev := range ck.madeAfter[fingerprint] {
		if at, ok := ck.afterRecord(prev); ok && at < place {
			return true
		}
	}
	return false
}

// standbyDiffers says what is wrong with the birth of the standby k, or "".
func (ck *checker) standbyDiffers(k personalset.MainKey, in birthSets) string {
	published := ck.setPublished[in.base]
	certifier, ok := ck.mainKey(k.VouchedBy)
	switch {
	case in.before[k.Fingerprint] != nil || in.certs[k.Fingerprint] == nil:
		return "its trust set does not add the key"
	case !ok || certifier.Adopted || certifier.Fingerprint != published || in.before[published] == nil:
		return "the new standby is not certified by the key that was published before it"
	case holdsRevocation(in.before[published]):
		return "the published key that certifies the new standby was revoked before it"
	case !ck.madeBefore(published, in.place):
		return "no earlier record made the published key that certifies the new standby"
	}
	vouches := []string{personalset.VouchName(k.Label, k.VouchedBy)}
	for _, m := range ck.mainKeys {
		switch {
		case m.Fingerprint == published || m.Fingerprint == k.Fingerprint || in.before[m.Fingerprint] == nil || holdsRevocation(in.before[m.Fingerprint]):
		case m.Adopted: // it still certifies
			vouches = append(vouches, personalset.VouchName(k.Label, m.Label))
		case m.VouchedBy == certifier.Label: // one behind an earlier published key is not a standby of this one
			return "a standby that is not revoked stood already"
		}
	}
	return in.adds([]string{k.Fingerprint}, vouches)
}

// adds says how the set differs from the set before with the files of the new keys and the new vouch files, by their
// names, or "".
func (in birthSets) adds(keys, vouches []string) string {
	if len(in.certs) != len(in.before)+len(keys) {
		return "its trust set does not add the files of the new key alone"
	}
	for _, fp := range slices.Sorted(maps.Keys(in.before)) {
		if !bytes.Equal(in.before[fp], in.certs[fp]) {
			return "its trust set changes the certificate of another key than the new one"
		}
	}
	want := map[string]string{}
	for name, v := range in.beforeVouches {
		want[name] = v.SHA256
	}
	for _, name := range vouches {
		want[name] = in.vouches[name].SHA256
	}
	got := map[string]string{}
	for name, v := range in.vouches {
		got[name] = v.SHA256
	}
	if !maps.Equal(want, got) {
		return "its trust set does not add the vouch files of the new key alone, beside those of the set before it"
	}
	return ""
}
