package ceremony

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is what the history keeps of a revoked root key of a company, and what revoke says to a person.

// CompanyRevokedKey is a root key of a company that a completed revoke took off the root list.
type CompanyRevokedKey struct {
	// Label and Card are the key and the card file that its birth named, and Pin and Fingerprint its two halves.
	Label, Card, Pin, Fingerprint string
	// Reason is compromised or superseded.
	Reason string
	// Ceremony is the folder of the revoke, SetDir the trust set that it wrote, and Signer the label of the key that signed it.
	Ceremony, SetDir, Signer string
}

// active are the keys of the birth that no later record revoked, by label.
func (p companyPast) active() []files.CompanyKeyPlan {
	if p.made == nil {
		return nil
	}
	out := slices.DeleteFunc(slices.Clone(p.made.Keys), func(k files.CompanyKeyPlan) bool {
		return slices.ContainsFunc(p.revoked, func(r CompanyRevokedKey) bool { return r.Label == k.Label })
	})
	slices.SortFunc(out, func(a, b files.CompanyKeyPlan) int { return strings.Compare(a.Label, b.Label) })
	return out
}

// takeRevoke takes a completed revoke of a root key into what the history holds. It is false when the record is not one, or does not fit there: both
// keys must be active. The key that signed counts for the card of the year.
func (p *companyPast) takeRevoke(folder string, at int, rec *files.Record) bool {
	if p.made == nil || !rec.RevokesCompanyKey() {
		return false
	}
	k := rec.Revokes
	i := slices.IndexFunc(p.active(), func(a files.CompanyKeyPlan) bool { return a.Label == k.Label })
	if _, stays := p.used[rec.Root.Label]; i < 0 || !stays {
		return false
	}
	p.revoked = append(p.revoked, CompanyRevokedKey{Label: k.Label, Card: p.active()[i].Card, Pin: k.X509SPKISHA256, Fingerprint: k.Fingerprint,
		Reason: k.Reason, Ceremony: folder, SetDir: k.TrustSet, Signer: rec.Root.Label})
	delete(p.used, k.Label)
	p.used[rec.Root.Label] = at
	return true
}

// describe says what the command would do, before the card is looked at and before the confirmation.
func (p *companyRevocation) describe(out *Console, reason openpgp.Reason) {
	k, s := p.key, p.signer
	esc := jsonset.EscapeExact
	out.Err("revoke root key %s of this company, on the root card %s, serial %s, as %s", k.Label, esc(k.Card), esc(k.Serial), reason.Text)
	out.Err("  its X.509 pin is %s", p.keyRoot.X509SPKISHA256)
	out.Err("  its OpenPGP fingerprint is %s", p.keyRoot.OpenPGPFingerprint)
	if p.test {
		out.Err("this is a TEST root (TEST ONLY)")
	}
	if p.stands != nil {
		out.Err("a run of this command stopped before its record: the trust set %s stands, signed with key %s, and only its record is written now; no card is needed", p.draft.SetDir(), s.Label)
	} else {
		out.Err("the root card %s, serial %s, signs the new root list with key %s: its PIN once and one touch; the card %s is not needed", esc(s.Card), esc(s.Serial), s.Label, esc(k.Card))
	}
	out.Err("what stops being trusted, once a host or a user has the new files:")
	out.Err("  the certificate of key %s, and everything that chains to key %s only", k.Label, k.Label)
	out.Err("  the OpenPGP primary of key %s, and what it certified", k.Label)
	if reason == openpgp.Compromised {
		out.Err("  every OpenPGP signature that it made, older ones too, for a program that reads the revocation")
	}
	out.Err("one root key is left, %s on the card %s: until a second one is made, losing that card ends this root", s.Label, esc(s.Card))
	out.Err("the removal authorisation of key %s becomes public with the new root list; this is needed, so that a host that took a list from a thief takes this one", k.Label)
	out.Err("this command publishes nothing: it writes the bundle only")
	if reason == openpgp.Superseded {
		for _, w := range SupersededWarning {
			out.Err("%s", w)
		}
	}
}

// noRootLeft says what a person does by hand when no root key of the company can sign: both root cards are lost.
func noRootLeft(out *Console) {
	for _, l := range []string{
		"with no root card left, no root list can take a key off the hosts. What is left to do, by hand:",
		"  1. publish the compromised revocation file of each lost key, from its stored copy, where the OpenPGP keys are published",
		"  2. tell every host and every user, over another way that they trust, to take out the CA bundle, the root list, the pins and the keyring of this company",
		"  3. make a new root in a new bundle, and give out its pins and its files as at the first time",
		"  4. have everything that this root certified certified again by the new root",
		"  5. keep this bundle and the stored files: they say what was trusted, and when",
	} {
		out.Err("%s", l)
	}
}

// companyRevokedSteps says what the person does after the revocation, in order. It is said after the record, and again by a run for a key that is
// revoked already.
func companyRevokedSteps(out *Console, k CompanyRevokedKey, active []files.CompanyKeyPlan) {
	d := jsonset.EscapeExact(k.SetDir)
	out.Err("next steps, in this order:")
	out.Err("1. publish by hand, now, to every host and user that trusts the company root:")
	out.Err("  %s/%s and %s/%s (the root list without key %s)", d, trustset.RootListFile, d, trustset.RootListJWSFile, k.Label)
	out.Err("  %s/%s (the CA bundle) and %s/%s (the OpenPGP keys), without key %s", d, trustset.CABundleFile, d, trustset.KeyringFile, k.Label)
	out.Err("  a later trust set takes the place of this one, but a host that holds an older list needs this list first")
	out.Err("2. publish the revocation file of key %s, the %s one, beside the keyring and where the key was published: it is not in the bundle", k.Label, k.Reason)
	out.Err("3. a host that has only the pins of this root, and no list yet, still trusts key %s: give it new pins, without %s", k.Label, k.Pin)
	out.Err("4. everything that only key %s certified is no longer trusted: have it certified again by the key that is left", k.Label)
	out.Err("5. if the lost card holds keys of another bundle too, revoke them in that bundle")
	for _, a := range active {
		out.Err("root key %s, on the card %s, is the one that is left: keep it safe; a second root key cannot be added yet", a.Label, jsonset.EscapeExact(a.Card))
	}
	out.Err("delete the working copies of the two files that you gave; keep the stored copies")
}

// finish checks the history after the record, and says the last words.
func (p *companyRevocation) finish(ctx context.Context, in CompanyRevokeIn, done *RevokeDone) error {
	out := in.Env.Out
	insp, err := history.Inspect(ctx, in.Writer.FS)
	if err != nil {
		return fmt.Errorf("the record is written, and the history could not be checked after it: %w", err)
	}
	if insp.Report == nil || !insp.Report.Clean() || insp.State == nil || insp.State.End != done.RecordSHA256 {
		return errors.New("the record is written, and the check of the history refuses the bundle or does not end at it: run ritueel check history and read what it says")
	}
	past, err := readCompanyPast(in.Writer.FS, insp.State)
	if err != nil {
		return fmt.Errorf("the record is written, and the keys could not be read after it: %w", err)
	}
	i := slices.IndexFunc(past.revoked, func(k CompanyRevokedKey) bool { return k.Label == p.key.Label })
	if i < 0 {
		return errors.New("the record is written, and the keys after it do not hold the revoked key: run ritueel status")
	}
	out.Err("the record is %s, digest %s", done.RecordPath, done.RecordSHA256)
	out.Err("root key %s is revoked (%s)", p.key.Label, in.Reason.Text)
	companyRevokedSteps(out, past.revoked[i], past.active())
	out.Err("next: %s", keepBundleWords)
	out.Out("%s", insp.Report.EndLine())
	return nil
}
