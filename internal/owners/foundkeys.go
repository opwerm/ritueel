package owners

import (
	"errors"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
)

// FoundKeys is what a plan keeps of the change of one main key from "Keys we found": the answers of the person and public
// material only. The ceremony judges all of it again, so nothing here is trusted.
type FoundKeys struct {
	// Label is that of the main key.
	Label string `json:"label"`
	// Add are the fingerprints of the keys to add, and End the keys to end. One may be in both.
	Add []string   `json:"add,omitempty"`
	End []FoundEnd `json:"end,omitempty"`
	// RootCard is the name of the root card that signs, "" for none.
	RootCard string `json:"root_card,omitempty"`
	// OldMail is true when a key that ends is one that mail is encrypted to.
	OldMail bool `json:"old_mail,omitempty"`
	// Packets are the public keys to add, as the armoured blocks that were found.
	Packets string `json:"packets,omitempty"`
}

// FoundEnd is one key to end: Reason is compromised or superseded.
type FoundEnd struct {
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
}

// The most that a plan holds of found keys. The packets of all entries together fit into the file of a plan.
const (
	maxFoundMains   = 8
	maxFoundKeys    = 64
	maxFoundPackets = 768 << 10
)

// FoundKeysAnswers are the answers of the plan that holds found keys: it ends with the public key published.
func FoundKeysAnswers() guide.Answers {
	return guide.Answers{Goal: guide.GoalPublish, Key: guide.KeyGPG}
}

var errFoundKeys = errors.New("what it keeps of the keys that were found is not what ritueel writes")

// checkFoundKeys holds the found keys of a plan to their form. Only the plan of that goal has them, and it must.
func checkFoundKeys(goal guide.GoalID, found []FoundKeys) error {
	if (goal == guide.GoalPublish) != (len(found) > 0) || len(found) > maxFoundMains {
		return errFoundKeys
	}
	var labels []string
	size := 0
	for _, f := range found {
		if f.Label == "" || len(f.Label) > 63 || wanted.ValidName(strings.ToLower(f.Label)) != nil || slices.Contains(labels, f.Label) ||
			len(f.Add)+len(f.End) == 0 || len(f.Add) > maxFoundKeys || len(f.End) > maxFoundKeys ||
			(len(f.Add) > 0) != (f.Packets != "") ||
			f.Packets != "" && !strings.HasPrefix(f.Packets, "-----BEGIN PGP PUBLIC KEY BLOCK-----") ||
			f.RootCard != "" && (len(f.End) == 0 || wanted.ValidName(f.RootCard) != nil || looksLikeSerial(f.RootCard)) {
			return errFoundKeys
		}
		labels = append(labels, f.Label)
		size += len(f.Packets)
		prints := slices.Clone(f.Add)
		for _, e := range f.End {
			if e.Reason != openpgp.Compromised.Text && e.Reason != openpgp.Superseded.Text {
				return errFoundKeys
			}
			prints = append(prints, e.Fingerprint)
		}
		if slices.ContainsFunc(prints, func(p string) bool { return len(p) != 40 || strings.Trim(p, "0123456789abcdef") != "" }) {
			return errFoundKeys
		}
	}
	if size > maxFoundPackets {
		return errFoundKeys
	}
	return nil
}
