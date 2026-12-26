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

// The birth of one standby key (record 0008, rule 34). A birth of two keys is the first one. A birth of one key is
// accepted only when the published key of the set before certifies it, and no live standby stands. Its set adds the
// files of the new key and its vouches, and changes nothing else.

// standbyNote is what one record of a birth of one key says, and whether its set was held to it.
type standbyNote struct {
	folder, label, set string
	held               bool
}

// noteStandbyBirth keeps a record whose applied names one born key, until its set has its place in the chain.
func (ck *checker) noteStandbyBirth(folder string, rec *files.Record, named map[string]bool) {
	if len(named) != 1 {
		return
	}
	n := &standbyNote{folder: folder, label: slices.Collect(maps.Keys(named))[0]}
	for _, a := range rec.Artifacts {
		if rest, ok := strings.CutPrefix(a.Path, "trust/"); ok {
			n.set, _, _ = strings.Cut(rest, "/")
			break
		}
	}
	ck.standbys = append(ck.standbys, n)
}

func (ck *checker) standbyFinding(n *standbyNote, why string) {
	ck.col.add(RecordInvalid, "history/"+n.folder+"/"+files.RecordFile, why)
}

// unheldStandbys refuses a record of a birth of one key whose set was never held to it.
func (ck *checker) unheldStandbys() {
	for _, n := range ck.standbys {
		if !n.held {
			ck.standbyFinding(n, "the trust set that it lists is not judged as a set of the key with a place in the chain, so what the birth adds cannot be known")
		}
	}
}

// holdBirths holds the born keys that the set name brings to the births. base, before and beforeVouches are the set
// before it in the chain of records, empty for the first. Once a born key stands, only a birth of one key brings
// another: a birth of two keys is the first one.
func (ck *checker) holdBirths(name, base string, place int, before, certs map[string][]byte, beforeVouches, vouches map[string]personalset.Vouch) {
	born := slices.ContainsFunc(ck.mainKeys, func(k personalset.MainKey) bool { return !k.Adopted && before[k.Fingerprint] != nil })
	noted := map[string]bool{} // the fingerprints that a birth of one key names
	for _, n := range ck.standbys {
		if n.set != name {
			continue
		}
		n.held = true
		k, ok := ck.mainKey(n.label)
		if !ok {
			continue // the finding of its root.json says it
		}
		noted[k.Fingerprint] = true
		if !born {
			ck.standbyFinding(n, "a birth of one key makes a new standby, and no born key stands before it")
			continue
		}
		if why := ck.standbyDiffers(k, base, place, before, certs, beforeVouches, vouches); why != "" {
			ck.standbyFinding(n, why)
		}
	}
	for _, k := range ck.mainKeys {
		if born && !k.Adopted && certs[k.Fingerprint] != nil && before[k.Fingerprint] == nil && !noted[k.Fingerprint] {
			ck.col.add(PersonalSetInvalid, "trust/"+name, "the set holds the new born key "+k.Fingerprint+
				", which no birth of one standby made; a birth of two keys is the first one")
		}
	}
}

// standbyDiffers says what is wrong with the birth of the standby k, or "".
func (ck *checker) standbyDiffers(k personalset.MainKey, base string, place int, before, certs map[string][]byte, beforeVouches, vouches map[string]personalset.Vouch) string {
	revoked := func(cert []byte) bool {
		held, err := openpgp.HoldsKeyRevocation(cert)
		return held || err != nil
	}
	published := ck.setPublished[base]
	certifier, ok := ck.mainKey(k.VouchedBy)
	switch {
	case before[k.Fingerprint] != nil || certs[k.Fingerprint] == nil:
		return "its trust set does not add the key"
	case !ok || certifier.Adopted || certifier.Fingerprint != published || before[published] == nil:
		return "the new standby is not certified by the key that was published before it"
	case revoked(before[published]):
		return "the published key that certifies the new standby was revoked before it"
	}
	made := false // whether an earlier record made the published key
	for prev := range ck.madeAfter[published] {
		at, ok := ck.afterRecord(prev)
		made = made || ok && at < place
	}
	if !made {
		return "no earlier record made the published key that certifies the new standby"
	}
	adopted := false // whether the adopted key still certifies
	signer := ""
	for _, m := range ck.mainKeys {
		switch {
		case m.Adopted:
			signer = m.Label
			adopted = before[m.Fingerprint] != nil && !revoked(before[m.Fingerprint])
		case m.Fingerprint != published && m.Fingerprint != k.Fingerprint && before[m.Fingerprint] != nil && !revoked(before[m.Fingerprint]):
			return "a standby that is not revoked stood already"
		}
	}
	if len(certs) != len(before)+1 {
		return "its trust set does not add the files of the new key alone"
	}
	for _, fp := range slices.Sorted(maps.Keys(before)) {
		if !bytes.Equal(before[fp], certs[fp]) {
			return "its trust set changes the certificate of another key than the new one"
		}
	}
	want := map[string]string{}
	for name, v := range beforeVouches {
		want[name] = v.SHA256
	}
	added := []string{personalset.VouchName(k.Label, k.VouchedBy)}
	if adopted {
		added = append(added, personalset.VouchName(k.Label, signer))
	}
	for _, name := range added {
		want[name] = vouches[name].SHA256
	}
	got := map[string]string{}
	for name, v := range vouches {
		got[name] = v.SHA256
	}
	if !maps.Equal(want, got) {
		return "its trust set does not add the vouch files of the new key alone, beside those of the set before it"
	}
	return ""
}
