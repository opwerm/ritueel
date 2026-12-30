//go:build linux || darwin

package history

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
)

// The bundle of a person who had no key before (record 0027): the birth of B and C is the first ceremony of a key, no
// key is adopted, and B alone certifies C. The record and the root.json of B say so. A bundle that only lost its
// adopted key, or never named it, is refused.

// firstBirth is what such a birth writes. says makes its record say it.
func firstBirth(t testing.TB) (w *severalWorld, bn *birth, says func(*rec)) {
	t.Helper()
	w, bn = newBirth(t)
	delete(bn.certs, "A")
	delete(bn.vouches, "openpgp-B-by-A.pgp")
	delete(bn.vouches, "openpgp-C-by-A.pgp")
	bn.certs["B"] = w.b.own
	bn.certs["C"] = must(openpgp.MergeCertifications(w.c.own, w.bc...))
	b := bornRoot("B", w.b.fp, "", 2, nil)
	b.Vouches, b.NoEarlierKey = nil, true
	b.Version = b.LowestVersion()
	bn.roots["B"] = b
	return w, bn, func(r *rec) {
		r.record.NoEarlierKey = true
		r.record.Confirmation = &files.Confirmation{By: files.ConfirmedTyped}
		r.record.Version = r.record.LowestVersion()
	}
}

func TestABirthWithNoEarlierKeyIsClean(t *testing.T) {
	w, bn, says := firstBirth(t)
	b := newBundle(t)
	b.apply(bn.write(t, w, 1, says))
	wantFindings(t, b.run(), nil)
	// a later set of the same keys, by a ceremony that makes no key, follows it
	bn.roots = nil
	b.apply(bn.write(t, w, 2))
	wantFindings(t, b.run(), nil)
}

func TestABundleIsWithoutAnEarlierKeyOnlyBecauseItSaysSo(t *testing.T) {
	for name, c := range map[string]struct {
		change func(w *severalWorld, bn *birth)
		silent bool // the record does not say it
		record string
		set    string
		member string
	}{
		"the record does not say it": {
			silent: true, record: "and the record does not say so", set: "no record of the bundle made or adopted", member: "B",
		},
		"the root.json does not say it": {
			change: func(w *severalWorld, bn *birth) {
				bn.roots["B"].NoEarlierKey, bn.roots["B"].StoreRef = false, nil
			},
			record: "not exactly one root.json that it lists says so", set: "no record of the bundle made or adopted", member: "B",
		},
		"the root.json names an adopted key that is lost": {
			change: func(w *severalWorld, bn *birth) { bn.roots["B"] = bornRoot("B", w.b.fp, "A", 2, []byte("x")) },
			record: "not exactly one root.json that it lists says so", set: "the set does not hold the adopted key",
		},
		"neither says it and the adopted key is lost": {
			change: func(w *severalWorld, bn *birth) { bn.roots["B"] = bornRoot("B", w.b.fp, "A", 2, []byte("x")) },
			silent: true, set: "the set does not hold the adopted key",
		},
		"both keys say it": {
			change: func(w *severalWorld, bn *birth) {
				bn.roots["C"].VouchedBy, bn.roots["C"].Vouches, bn.roots["C"].NoEarlierKey = "", nil, true
			},
			record: "not exactly one root.json that it lists says so", set: "two keys that say that there was no key before them",
		},
		"another key certifies the first": {
			change: func(w *severalWorld, bn *birth) {
				bn.vouches["openpgp-B-by-C.pgp"] = must(openpgp.CertificationFile(w.cb...))
				bn.certs["B"] = must(openpgp.MergeCertifications(w.b.own, w.cb...))
			},
			set: "with no adopted key no other key certifies it", member: "vouches/openpgp-B-by-C.pgp",
		},
		"a certification in the first key that no vouch file holds": {
			change: func(w *severalWorld, bn *birth) { bn.certs["B"] = must(openpgp.MergeCertifications(w.b.own, w.ab...)) },
			set:    "no vouch file of the set holds", member: "B",
		},
		"the published key does not certify the standby": {
			change: func(w *severalWorld, bn *birth) { bn.certs["C"] = w.c.own },
			set:    "does not hold the certification of the key that vouched for it", member: "C",
		},
		"the certificate of the adopted key stands in the set": {
			change: func(w *severalWorld, bn *birth) { bn.certs["A"] = w.a.own },
			set:    "no record of the bundle made or adopted", member: "A",
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, bn, says := firstBirth(t)
			if c.change != nil {
				c.change(w, bn)
			}
			for _, root := range bn.roots {
				root.Version = root.LowestVersion()
			}
			if c.silent {
				says = func(*rec) {}
			}
			b := newBundle(t)
			r := b.apply(bn.write(t, w, 1, says))
			got := b.run()
			if c.record != "" {
				wantOne(t, got, RecordInvalid, "history/"+r.folder+"/"+files.RecordFile, c.record)
			}
			path := "trust/" + r.set
			switch {
			case len(c.member) == 1:
				path += "/" + w.fpOf(c.member) + ".pgp"
			case c.member != "":
				path += "/" + c.member
			}
			wantOne(t, got, PersonalSetInvalid, path, c.set)
		})
	}
}

// An adopted key anywhere in the history and a birth that says that there was none do not stand together, in either order.
func TestAnAdoptionAndABirthWithNoEarlierKey(t *testing.T) {
	const words = "it says that the person had no key before, and a record of this history adopted a key"
	t.Run("the adoption first", func(t *testing.T) {
		w, bn, says := firstBirth(t)
		b := newBundle(t)
		b.apply(adoption(t, w))
		r := b.apply(bn.write(t, w, 2, says))
		wantOne(t, b.run(), RecordInvalid, "history/"+r.folder+"/"+files.RecordFile, words)
	})
	t.Run("the birth first", func(t *testing.T) {
		w, bn, says := firstBirth(t)
		b := newBundle(t)
		r := b.apply(bn.write(t, w, 1, says))
		b.apply(adoption(t, w))
		wantOne(t, b.run(), RecordInvalid, "history/"+r.folder+"/"+files.RecordFile, words)
	})
	t.Run("two births that say it", func(t *testing.T) {
		w, bn, says := firstBirth(t)
		b := newBundle(t)
		b.apply(bn.write(t, w, 1, says))
		r := b.apply(bn.write(t, w, 2, says))
		wantOne(t, b.run(), RecordInvalid, "history/"+r.folder+"/"+files.RecordFile, "another record of this history says so too")
	})
}

// A birth of one key never says it: the reader of a record refuses it.
func TestABirthOfOneKeyNeverSaysThatThereWasNone(t *testing.T) {
	w, bn, says := firstBirth(t)
	delete(bn.roots, "C")
	b := newBundle(t)
	r := b.apply(bn.write(t, w, 1, says))
	for _, f := range b.run().Findings {
		if f.Path == "history/"+r.folder+"/"+files.RecordFile && strings.Contains(f.Detail, "no_earlier_key") {
			return
		}
	}
	t.Error("the record was taken")
}
