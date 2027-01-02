package cli

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

// The part of status for a bundle with several main keys (record 0008, rules 19 to 23): the keys with their roles and
// ends, what is due under the published key, and the retirement rule of the adopted key. All of it is facts.

// mainKeyStore is the key store of a main key: a key file for the adopted one, the PIV application of a root card for a
// born one.
func mainKeyStore(k personalstate.MainKey) string {
	if k.Role == personalstate.RoleAdopted {
		return "software"
	}
	return "piv"
}

// mainKeyRefs are the members roots, due_under_published and retirement for a bundle with several main keys.
func mainKeyRefs(r *status.Result, res *Result) {
	res.Roots = nil
	for _, k := range r.MainKeys {
		root := RootRef{Label: k.Label, Store: mainKeyStore(k), Test: r.Key.Test, OpenPGPFingerprint: k.Fingerprint, Role: string(k.Role), Active: k.Active && !k.Revoked, Revoked: k.Reason}
		if k.HasEnd {
			root.NotAfter = k.End.UTC().Format(time.RFC3339)
		}
		if k.CardSerial != "" {
			root.Card = &CardRow{Serial: k.CardSerial, Row: k.Row}
		}
		res.Roots = append(res.Roots, root)
	}
	if d := r.Due; d != nil {
		res.DueUnderPublished = &DueRef{Label: d.Label, Capabilities: append([]string{}, d.Capabilities...), Encryption: d.Encryption, Standby: d.Standby}
	}
	if x := r.Retirement; x != nil {
		res.Retirement = &RetirementRef{Label: x.Label, OverlapEnds: x.OverlapEnds.UTC().Format(time.RFC3339), OverlapOver: x.Over, Missing: append([]string{}, x.Missing...)}
	}
}

// writeMainKeys writes the lines of each main key. cloud are the keys in AWS KMS of its signing keys, by fingerprint.
func writeMainKeys(b *strings.Builder, keys []personalstate.MainKey, cloud, cards map[string]string, test bool) {
	for _, k := range keys {
		where := "software key in a key file"
		if k.CardSerial != "" {
			// the attestation of the card is not verified here
			card := "a root card without a name"
			if name := cards[k.CardSerial]; name != "" {
				card = "the root card " + jsonset.Escape(name)
			}
			where = fmt.Sprintf("key on %s, row %d, as the bundle says", card, k.Row)
		}
		role := string(k.Role)
		switch {
		case k.Active && k.Revoked:
			role += ", revoked, so no key is active"
		case k.Active:
			role += ", the active key"
		}
		fmt.Fprintf(b, "key %s: %s, %s, fingerprint %s\n", k.Label, role, where, k.Fingerprint)
		if test {
			b.WriteString("  this is a TEST key (TEST ONLY): never rely on it and never publish it\n")
		}
		end := "the certificate states no end"
		if k.HasEnd {
			end = "ends " + k.End.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(b, "  made %s, %s\n", k.Created.UTC().Format(time.RFC3339), end)
		if k.Revoked {
			fmt.Fprintf(b, "  revoked: %s\n", k.Reason)
		}
		if k.TookOver {
			b.WriteString("  it was the published key after a takeover, before it was revoked\n")
		}
		for _, u := range k.UserIDs {
			fmt.Fprintf(b, "  user ID: %s\n", jsonset.Escape(u))
		}
		for _, s := range k.Subkeys {
			fmt.Fprintf(b, "  subkey %s\n", subkeyLine(s))
			if arn := cloud[s.Fingerprint]; arn != "" {
				fmt.Fprintf(b, "    its key is in AWS KMS: %s; status asks AWS KMS nothing\n", jsonset.Escape(arn))
			}
		}
	}
}

// dueNothing reports whether a bundle with several main keys waits for nothing under its published key.
func dueNothing(d *personalstate.Due) bool {
	return d == nil || (len(d.Capabilities) == 0 && !d.Encryption && !d.Standby)
}

// writeDue writes what is due under the published key, and the retirement rule of the adopted key.
func writeDue(b *strings.Builder, r *status.Result) {
	for _, k := range r.MainKeys {
		if k.Role == personalstate.RolePublished && k.Revoked {
			fmt.Fprintf(b, "the published key %s is revoked: nothing can be bound under it\n", k.Label)
		}
	}
	if k := oldWithoutNew(r.MainKeys); k != nil {
		fmt.Fprintf(b, "key %s, which your new main keys replaced, is not ended, but the old key is not taken back; start a new bundle\n", k.Label)
		fmt.Fprintf(b, "  ritueel revoke %s --reason compromised --material FILE ends it, on any day; FILE is its compromised revocation file, which its birth wrote\n", k.Label)
	}
	if d := r.Due; !dueNothing(d) {
		for _, what := range d.Capabilities {
			if what != "encrypt" { // the next line says it
				fmt.Fprintf(b, "due under key %s: a subkey to %s; no live one is bound under it\n", d.Label, what)
			}
		}
		// a person who had no key before has no earlier one until a standby takes over
		earlier := slices.ContainsFunc(r.MainKeys, func(k personalstate.MainKey) bool {
			return k.Role == personalstate.RoleAdopted || k.Role == personalstate.RoleFormer || k.Role == personalstate.RoleReplaced
		})
		switch {
		case d.Encryption && earlier:
			fmt.Fprintf(b, "due under key %s: a new encryption key; the one under an earlier key is not taken over\n", d.Label)
		case d.Encryption:
			fmt.Fprintf(b, "due under key %s: an encryption key\n", d.Label)
		}
		if d.Standby {
			fmt.Fprintf(b, "due under key %s: a new standby key\n", d.Label)
		}
	}
	writeLeftStandby(b, r.MainKeys)
	x := r.Retirement
	if x == nil {
		return
	}
	over := "ends"
	if x.Over {
		over = "ended"
	}
	if slices.ContainsFunc(r.MainKeys, func(k personalstate.MainKey) bool { return k.Label == x.Under && k.Revoked }) {
		fmt.Fprintf(b, "retirement of key %s: the overlap %s %s; key %s is revoked, so it has no live binding; key %s may not retire\n",
			x.Label, over, x.OverlapEnds.UTC().Format(time.RFC3339), x.Under, x.Label)
		return
	}
	live := "sign, authenticate and encrypt each have a live binding under key " + x.Under
	if len(x.Missing) > 0 {
		live = "no live binding under key " + x.Under + " yet for: " + strings.Join(x.Missing, ", ")
	}
	may := "it may not retire yet"
	if x.Over && len(x.Missing) == 0 {
		may = "it may retire"
	}
	fmt.Fprintf(b, "retirement of key %s: the overlap %s %s; %s; %s\n", x.Label, over, x.OverlapEnds.UTC().Format(time.RFC3339), live, may)
	if !x.Over || len(x.Missing) > 0 {
		return
	}
	if slices.ContainsFunc(r.MainKeys, func(k personalstate.MainKey) bool { return k.Label == x.Label && k.Role == personalstate.RoleReplaced }) {
		fmt.Fprintf(b, "  ritueel revoke %s --reason superseded --material FILE ends it; FILE is its superseded revocation file, which its birth wrote\n", x.Label)
		return
	}
	fmt.Fprintf(b, "  ritueel revoke %s --reason superseded --key-dir DIR ends it; DIR is the key directory of its adoption\n", x.Label)
}

// leftStandbys are the standby keys that are not ended although the published key that they stood behind is: a new pair replaced that key
// (record 0035). Nothing waits for their end, because they were never published.
func leftStandbys(keys []personalstate.MainKey) []personalstate.MainKey {
	var out []personalstate.MainKey
	for _, k := range keys {
		if !k.Revoked && behindReplaced(keys, k) && slices.ContainsFunc(keys, func(o personalstate.MainKey) bool { return o.Label == k.VouchedBy && o.Revoked }) {
			out = append(out, k)
		}
	}
	return out
}

// behindReplaced reports whether k is a standby key of the published key that a new pair replaced: it never takes over.
func behindReplaced(keys []personalstate.MainKey, k personalstate.MainKey) bool {
	return k.Role == personalstate.RoleStandby &&
		slices.ContainsFunc(keys, func(p personalstate.MainKey) bool { return p.Replaces != "" && p.Replaces == k.VouchedBy })
}

// oldWithoutNew is the key that a new pair replaced and that is not ended although both keys of the pair are: nil for none. It ends as
// compromised only, because nothing took its place.
func oldWithoutNew(keys []personalstate.MainKey) *personalstate.MainKey {
	if !slices.ContainsFunc(keys, func(k personalstate.MainKey) bool { return k.Role == personalstate.RolePublished && k.Revoked }) {
		return nil
	}
	if i := slices.IndexFunc(keys, func(k personalstate.MainKey) bool { return k.Role == personalstate.RoleReplaced }); i >= 0 {
		return &keys[i]
	}
	return nil
}

// writeLeftStandby asks for the end of each of [leftStandbys].
func writeLeftStandby(b *strings.Builder, keys []personalstate.MainKey) {
	for _, k := range leftStandbys(keys) {
		fmt.Fprintf(b, "key %s stood behind key %s, which is ended, and has no work left: end it too, on any day\n", k.Label, k.VouchedBy)
		fmt.Fprintf(b, "  ritueel revoke %s --reason superseded --material FILE ends it; FILE is its superseded revocation file, which its birth wrote\n", k.Label)
	}
}

// publishedWords says a finding of the published key; "" when the finding has the words of any key.
func publishedWords(f status.Finding, days string) string {
	switch f.Name {
	case status.NameKeyEnded:
		return "the published key ended on " + f.ExpiresAt + days
	case status.NameKeyEnds:
		return "the published key ends on " + f.ExpiresAt + days
	case status.NameKeyNoEnd:
		return "the certificate of the published key states no end, and a main key always has one"
	case status.NameKeyRevoked:
		return "the certificate of the published key is revoked"
	}
	return ""
}
