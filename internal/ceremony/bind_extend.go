package ceremony

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the extension of the adopted key inside a ceremony that uses it. A key that has ended, or that ends before what the ceremony signs, is
// extended first: it signs its own user IDs again with a new end (record 0007, rule 15), and the plan lists those signatures before the bindings. A key that
// lasts long enough, and a key with no end, is left as it is.

// ReasonExtensionRefused is an adopted key that must be extended for the ceremony and whose new self-signatures cannot be planned (exit code 3).
const ReasonExtensionRefused = "extension-refused"

// KeyExtension is the member extension of bindings: the new end of the adopted key and the user IDs that the key signs again. It is there only when the
// ceremony extends the key.
type KeyExtension struct {
	// End is the new end of the key: 00:00 UTC of a day, not before the end of any subkey of the plan.
	End string `json:"end"`
	// UserIDs are the live user IDs, in the order of their signatures. The subject of the signature of the k-th is the label of the key, a slash and
	// user-id-k.
	UserIDs []ExtendedUserID `json:"user_ids"`
}

// ExtendedUserID is a user ID that is signed again: the digest of its bytes, and its text as an adoption shows it, plain or escaped.
type ExtendedUserID struct {
	SHA256  string `json:"sha256"`
	Text    string `json:"text,omitempty"`
	Escaped string `json:"escaped,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// extensionPlan is the planned extension with what the run signs from.
type extensionPlan struct {
	doc    *KeyExtension
	sigs   []BindSignature
	params openpgp.AdoptionParams
	// planned are the entries of the signatures, in their order.
	planned []openpgp.PlannedSignature
	end     time.Time
	// announce, when set, is called before each signature is asked for.
	announce func() error
}

// extendedEnd says whether a key that ends at end must be extended for what ends at needed, and the new end: valid_until of the root file when that is not
// before needed, and otherwise the first day whose 00:00 UTC is not before it, which is the shortest extension that does.
func extendedEnd(hasEnd bool, end, needed, wantedEnd time.Time) (time.Time, bool) {
	if !hasEnd || !end.Before(needed) {
		return time.Time{}, false
	}
	if !wantedEnd.Before(needed) {
		return wantedEnd.UTC(), true
	}
	needed = needed.UTC()
	day := time.Date(needed.Year(), needed.Month(), needed.Day(), 0, 0, 0, 0, time.UTC)
	if day.Before(needed) {
		day = day.AddDate(0, 0, 1)
	}
	return day, true
}

// publishedEnd says whether a published key that ends at end must be extended for what ends at needed at the ceremony time t, and the new end: the
// whole day that is [wanted.MaxValidMonths] after the ceremony, as the renewal sets it. The root file holds no end of a published key.
func publishedEnd(hasEnd bool, end, needed, t time.Time) (time.Time, bool, error) {
	if !hasEnd || !end.Before(needed) {
		return time.Time{}, false, nil
	}
	latest, err := pki.AddMonths(t, wanted.MaxValidMonths)
	if err != nil {
		return time.Time{}, false, err
	}
	return latest.UTC().Truncate(24 * time.Hour), true, nil
}

// planExtension plans the extension of the key fk, whose state is st, at the ceremony time t for subkeys that end at needed. It returns nil when the key
// lasts long enough or has no end.
func planExtension(st *personalstate.State, fk *openpgp.ForeignKey, root *wanted.Root, wantedEnd, needed, t time.Time) (*extensionPlan, error) {
	var params openpgp.AdoptionParams
	var end time.Time
	if publishedOf(st) != nil {
		to, extend, err := publishedEnd(st.HasEnd, st.End, needed, t)
		if err != nil {
			return nil, ownErr(err, "the new end of %s cannot be computed; nothing was written", signerWords(st))
		}
		if !extend {
			return nil, nil
		}
		end = to
		if params, err = mainKeyExtension(st, fk, t, end); err != nil {
			return nil, refused(ReasonExtensionRefused, "%s must be extended for this ceremony, and its new self-signatures cannot be planned: %s", signerWords(st), errText(err))
		}
	} else {
		to, extend := extendedEnd(st.HasEnd, st.End, needed, wantedEnd)
		if !extend {
			return nil, nil
		}
		end = to
		if end.Equal(wantedEnd) {
			if why := adoptedKeys(root)[0].ExpiryProblem(t); why != "" {
				return nil, refused(ReasonExpiryBound, "%s must be extended for this ceremony, and the new end that the root file asks for is refused: %s", signerWords(st), why)
			}
		}
		params = openpgp.AdoptionParams{CeremonyTime: t, ExpiresAt: end, PrimaryUserID: st.PrimaryUserID}
	}
	plan, err := openpgp.PlanAdoption(fk, params)
	if err != nil {
		return nil, refused(ReasonExtensionRefused, "%s must be extended for this ceremony, and its new self-signatures cannot be planned: %s", signerWords(st), errText(err))
	}
	x := &extensionPlan{doc: &KeyExtension{End: timeText(end)}, params: params, planned: plan.Signatures, end: end}
	for i, p := range plan.Signatures {
		subject := st.Label
		switch p.Kind {
		case openpgp.PlannedSelfSignature:
			u := ExtendedUserID{SHA256: digestHex([]byte(p.Subject)), Primary: p.Primary}
			if isPlainUserID(p.Subject) {
				u.Text = p.Subject
			} else {
				u.Escaped = escapeUserID(p.Subject)
			}
			x.doc.UserIDs = append(x.doc.UserIDs, u)
			subject = userIDWord(st.Label, len(x.doc.UserIDs))
		case openpgp.PlannedDirectKey:
		default:
			return nil, ownf("the extension of the key plans a signature of another kind than an extension has; nothing was written")
		}
		x.sigs = append(x.sigs, BindSignature{
			N: int64(i) + 1, Kind: files.KindPrimarySelfSignature, Subject: subject, Key: st.Fingerprint, SigType: int64(p.Type),
			NotBefore: timeText(t), NotAfter: x.doc.End, TBSSHA256: hex.EncodeToString(p.TBSSHA256[:]), Content: contentOf(p, nil),
		})
	}
	return x, nil
}

// leavesOutAfter is leaves_out of a plan after which the key ends at end: the entry of the key itself is judged against the new end, at its place before the
// requests.
func (f *Found) leavesOutAfter(end time.Time) []LeftOut {
	if f.UnderPublished() {
		// the published key has no wanted end, and the entry of the key is of what its end does not change
		return slices.Clone(f.LeavesOut)
	}
	object := f.Root.Name + "/" + leftOutKeyWord
	out := slices.DeleteFunc(slices.Clone(f.LeavesOut), func(l LeftOut) bool { return l.Object == object })
	reason := keyLeftReason(f.keyDiffers, f.wantedEnd, end)
	if reason == "" {
		return out
	}
	at := slices.IndexFunc(out, func(l LeftOut) bool { return strings.HasPrefix(l.Object, "requests/") })
	if at < 0 {
		at = len(out)
	}
	return slices.Insert(out, at, LeftOut{Object: object, Reason: reason})
}

// check judges the member extension of a ceremony at t, for a key that ends at old and subkeys the last of which ends at needed. One user ID is the
// primary one, but for the one user ID of a release key with the label, which has no such mark. An empty label is that of no release key.
func (x *KeyExtension) check(label string, t, old, needed time.Time) error {
	end, err := planTime(x.End)
	if err != nil {
		return fmt.Errorf("end: %w", err)
	}
	latest, err := pki.AddMonths(t, wanted.MaxValidMonths)
	switch {
	case err != nil:
		return err
	case !old.Before(needed):
		return errors.New("the key lasts as long as its new subkeys, and is not extended")
	case !end.Equal(end.Truncate(24*time.Hour)) || end.Before(needed) || end.After(latest):
		return fmt.Errorf("end is not 00:00 UTC of a day from the end of the subkeys to %d months after the ceremony", wanted.MaxValidMonths)
	case len(x.UserIDs) < 1 || len(x.UserIDs) > maxAdoptionUserIDs:
		return fmt.Errorf("user_ids has 1 to %d entries", maxAdoptionUserIDs)
	}
	seen, primary := map[string]bool{}, 0
	for i, u := range x.UserIDs {
		same := AdoptUserID{SHA256: u.SHA256, Text: u.Text, Escaped: u.Escaped}
		if err := same.checkText(fmt.Sprintf("user_ids[%d]", i+1), seen); err != nil {
			return err
		}
		seen[u.SHA256] = true
		if u.Primary {
			primary++
		}
	}
	release := primary == 0 && len(x.UserIDs) == 1 && openpgp.IsReleaseUserID(x.UserIDs[0].Text, label)
	if primary != 1 && !release {
		return errors.New("user_ids has not one primary user ID")
	}
	return nil
}

// checkSignatures holds the first signatures of sigs to the extension: one self-signature for each user ID in its order, then the direct-key signature
// when the key has one. The first of them has the number first+1. It returns how many of them there are.
func (x *KeyExtension) checkSignatures(sigs []BindSignature, first int64, label, fingerprint string, t time.Time) (int, error) {
	n := len(x.UserIDs)
	if len(sigs) > n && sigs[n].Kind == files.KindPrimarySelfSignature {
		n++
	}
	if len(sigs) < n {
		return 0, errors.New("signatures lacks a self-signature of the extension")
	}
	for i, s := range sigs[:n] {
		want := BindSignature{N: first + int64(i) + 1, Kind: files.KindPrimarySelfSignature, Subject: label, Key: fingerprint, SigType: sigTypeDirectKey, NotBefore: timeText(t), NotAfter: x.End, TBSSHA256: s.TBSSHA256, Content: s.Content}
		primary := false
		if i < len(x.UserIDs) {
			want.Subject, want.SigType, primary = userIDWord(label, i+1), sigTypeCertification, x.UserIDs[i].Primary
		}
		if !files.IsDigest(s.TBSSHA256) || s != want || s.Content == nil {
			return 0, fmt.Errorf("signatures[%d] is not the self-signature at that place", i+1)
		}
		if err := s.Content.check(x.End, 0); err != nil {
			return 0, fmt.Errorf("signatures[%d]: %w", i+1, err)
		}
		if s.Content.Primary != primary {
			return 0, fmt.Errorf("signatures[%d] has the primary mark of another user ID", i+1)
		}
	}
	return n, nil
}

// extensionTouch is what the line of a touch says of a signature that extends the key on a root card, before the new subkeys that need it are bound.
func extensionTouch(s BindSignature) string {
	return fmt.Sprintf("the extension of your key itself (%s), new end %s: the bytes of digest %s of the plan", s.Subject, s.NotAfter, prefixOf(s.TBSSHA256))
}

// sign makes the signatures of the extension, each one verified by the second library and counted before the next is made.
func (x *extensionPlan) sign(ctx context.Context, m *changeMaker) (*openpgp.Extension, error) {
	i := 0
	// with a root card each signature is announced before it is asked for; a renewal says its own words
	announce := func() error {
		if i >= len(x.sigs) {
			return nil
		}
		// the plan entry of a self-signature is taken only after it was made
		m.tell.sign()
		switch {
		case x.announce != nil:
			return x.announce()
		case m.touch != nil:
			return m.touch(extensionTouch(x.sigs[i]))
		}
		return nil
	}
	if err := announce(); err != nil {
		return nil, err
	}
	ext, err := openpgp.ExtendAdoptedEach(nil, m.issuer, x.params, func(p openpgp.PlannedSignature, add openpgp.Addition) error {
		if i >= len(x.sigs) {
			return ownf("the extension of the key has more signatures than the plan lists")
		}
		s, err := m.next(ctx, x.sigs[i].Kind, x.sigs[i].Subject)
		if err != nil {
			return err
		}
		if fmt.Sprintf("%x", add.PlannedDigest()) != s.tbs || !sameEntry(p, x.planned[i]) {
			return ownf("the self-signature %d is not the one that the plan lists", s.n)
		}
		if err := verifyWithLibrary(m.primary, add.Signature(), x.planned[i]); err != nil {
			return ownErr(err, "the self-signature %d does not verify", s.n)
		}
		i++
		if err := m.count(s, add.Signature()); err != nil {
			return err
		}
		return announce()
	})
	if err != nil {
		return nil, ownErr(err, "the key was not extended")
	}
	return ext, nil
}
