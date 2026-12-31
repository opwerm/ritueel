package publish

import (
	"slices"

	"ritueel.id/ritueel/internal/openpgp"
)

// FoundBytes are the found keys as public keys in text, for the ceremony that adds them (record 0021, rule 13): one block for
// each main key, with the main key itself, the named day-to-day keys, and the signatures of the main key on them that any
// copy has. Every signature was checked when the copies were read. No user ID and no signature of another key is in it. The
// command line writes the bytes into a file, because the process that writes the bundle talks to no server.
func FoundBytes(found []Found) ([]byte, error) {
	var mains []*Key
	for _, f := range found {
		if !slices.Contains(mains, f.Main) {
			mains = append(mains, f.Main)
		}
	}
	var out []byte
	for _, main := range mains {
		var copies []*openpgp.ServedKey
		var fingerprints []string
		for _, f := range found {
			if f.Main != main {
				continue
			}
			fingerprints = append(fingerprints, f.Fingerprint)
			for _, c := range f.copies {
				if !slices.Contains(copies, c) {
					copies = append(copies, c)
				}
			}
		}
		block, err := openpgp.FoundSubkeysBlock(copies, fingerprints)
		if err != nil {
			return nil, err
		}
		out = append(out, block...)
	}
	return out, nil
}
