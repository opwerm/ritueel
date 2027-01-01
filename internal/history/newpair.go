package history

import (
	"slices"

	"ritueel.id/ritueel/internal/personalset"
)

// The birth of a new pair of main keys (record 0035): a birth of two keys beside older born ones. The key that was
// published before certifies both, and the new published key certifies the new standby. Its set adds the files of the two
// keys and those three vouches, and changes nothing else. A birth of two keys in a bundle with no born key is the first
// one, and is not held here.

// pairDiffers says what is wrong with the birth of a new pair, or "".
func (ck *checker) pairDiffers(n *birthNote, in birthSets) string {
	first, ok1 := ck.mainKey(n.labels[0])
	second, ok2 := ck.mainKey(n.labels[1])
	if !ok1 || !ok2 {
		return "" // the finding of its root.json says it
	}
	if first.VouchedBy == second.Label {
		first, second = second, first
	}
	published := ck.setPublished[in.base]
	certifier, ok := ck.mainKey(first.VouchedBy)
	switch {
	case second.VouchedBy != first.Label:
		return "the two new keys are not a published key and the standby that it certifies"
	case in.before[first.Fingerprint] != nil || in.before[second.Fingerprint] != nil || in.certs[first.Fingerprint] == nil || in.certs[second.Fingerprint] == nil:
		return "its trust set does not add the two keys"
	case !ok || certifier.Adopted || certifier.Fingerprint != published || in.before[published] == nil:
		return "the new pair is not certified by the key that was published before it"
	case holdsRevocation(in.before[published]):
		return "the published key that certifies the new pair was revoked before it"
	case !ck.madeBefore(published, in.place):
		return "no earlier record made the published key that certifies the new pair"
	case n.overlap == "":
		return "it does not say the day the overlap of the two pairs ends"
	}
	for _, m := range ck.mainKeys {
		switch {
		case m.Fingerprint == published || in.before[m.Fingerprint] == nil || holdsRevocation(in.before[m.Fingerprint]):
		case m.Adopted:
			return "the adopted key was not ended before it, and one replacement goes on at a time"
		case slices.ContainsFunc(ck.mainKeys, func(o personalset.MainKey) bool { return o.VouchedBy == m.Label && in.before[o.Fingerprint] != nil }):
			return "an earlier published key was not ended before it, and one replacement goes on at a time"
		}
	}
	return in.adds([]string{first.Fingerprint, second.Fingerprint}, []string{
		personalset.VouchName(first.Label, certifier.Label),
		personalset.VouchName(second.Label, certifier.Label),
		personalset.VouchName(second.Label, first.Label),
	})
}
