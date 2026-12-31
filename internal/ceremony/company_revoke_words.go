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
	// Label and Card are the key and the card file that its birth named, and Pin and Fingerprint its two halves. A key of
	// a certificate root has no fingerprint.
	Label, Card, Pin, Fingerprint string
	// CertificateOnly is a key of a certificate root, and CRLs are the labels of the keys that signed a CRL, which is in SetDir.
	CertificateOnly bool
	CRLs            []string
	// Reason is compromised or superseded.
	Reason string
	// Ceremony is the folder of the revoke, SetDir the trust set that it wrote, and Signer the label of the key that signed it, or
	// the labels of the keys, with " and " between them.
	Ceremony, SetDir, Signer string
}

// active are the keys that no later record revoked or ended, by label.
func (p companyPast) active() []files.CompanyKeyPlan {
	out := slices.DeleteFunc(p.keys(), func(k files.CompanyKeyPlan) bool {
		return slices.ContainsFunc(p.revoked, func(r CompanyRevokedKey) bool { return r.Label == k.Label }) ||
			slices.ContainsFunc(p.retired, func(r CompanyRetiredKey) bool { return r.Label == k.Label })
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
	var signers, crls []string // the key that stays, or each of them, and those that signed a CRL
	for _, s := range rec.RootListSignatures() {
		signers = append(signers, s.Label)
		if s.CRL != "" {
			crls = append(crls, s.Label)
		}
	}
	for _, l := range signers {
		if _, stays := p.used[l]; i < 0 || !stays {
			return false
		}
	}
	p.revoked = append(p.revoked, CompanyRevokedKey{Label: k.Label, Card: p.active()[i].Card, Pin: k.X509SPKISHA256, Fingerprint: k.Fingerprint,
		CertificateOnly: rec.CertificateOnly, CRLs: crls,
		Reason: k.Reason, Ceremony: folder, SetDir: k.TrustSet, Signer: strings.Join(signers, " and ")})
	delete(p.used, k.Label)
	for _, l := range signers {
		p.used[l] = at
	}
	return true
}

// keysOnCards names root keys with their cards: "A on the card root-a and C on the card root-c".
func keysOnCards(keys []files.CompanyKeyPlan) string {
	var out []string
	for _, k := range keys {
		out = append(out, k.Label+" on the card "+jsonset.EscapeExact(k.Card))
	}
	return strings.Join(out, " and ")
}

// describe says what the command would do, before the card is looked at and before the confirmation.
func (p *companyRevocation) describe(out *Console, reason openpgp.Reason) {
	k, gpg := p.key, !p.past.made.CertificateOnly
	esc := jsonset.EscapeExact
	out.Err("revoke root key %s of this company, on the root card %s, serial %s, as %s", k.Label, esc(k.Card), esc(k.Serial), reason.Text)
	out.Err("  its X.509 pin is %s", p.keyRoot.X509SPKISHA256)
	if gpg {
		out.Err("  its OpenPGP fingerprint is %s", p.keyRoot.OpenPGPFingerprint)
	}
	if p.test {
		out.Err("this is a TEST root (TEST ONLY)")
	}
	labels := p.draft.Signers()
	several := len(labels) > 1
	switch {
	case p.stands != nil && several:
		out.Err("a run of this command stopped before its record: the trust set %s stands, signed with the keys %s, and only its record is written now; no card is needed", p.draft.SetDir(), strings.Join(labels, " and "))
	case p.stands != nil:
		out.Err("a run of this command stopped before its record: the trust set %s stands, signed with key %s, and only its record is written now; no card is needed", p.draft.SetDir(), labels[0])
	case several:
		out.Err("%d root cards sign, one after the other, because every root key that stays signs the new root list; one of them connected at a time is enough", len(labels))
	}
	for _, l := range labels {
		if p.stands != nil {
			break
		}
		s, what, touches := p.staying(l), "the new root list", "one touch"
		if len(p.draft.Touches(l)) > 1 {
			what, touches = "its next CRL and the new root list", "two touches"
		}
		out.Err("the root card %s, serial %s, signs %s with key %s: its PIN once and %s; the card %s is not needed", esc(s.Card), esc(s.Serial), what, l, touches, esc(k.Card))
	}
	for _, l := range labels {
		if n := p.draft.revoked(l); n > 0 {
			out.Err("key %s vouched for key %s with a cross-certificate: the new CRL of key %s revokes each one that has not ended, %d in all", l, k.Label, l, n)
		}
	}
	out.Err("what stops being trusted, once a host or a user has the new files:")
	out.Err("  the certificate of key %s, and everything that chains to key %s only", k.Label, k.Label)
	if gpg {
		out.Err("  the OpenPGP primary of key %s, and what it certified", k.Label)
	}
	if gpg && reason == openpgp.Compromised {
		out.Err("  every OpenPGP signature that it made, older ones too, for a program that reads the revocation")
	}
	if several {
		out.Err("the root keys that are left are %s", keysOnCards(p.stay))
	} else {
		out.Err("one root key is left, %s: until a second one is made, losing that card ends this root", keysOnCards(p.stay))
	}
	out.Err("the removal authorisation of key %s becomes public with the new root list; this is needed, so that a host that took a list from a thief takes this one", k.Label)
	out.Err("this command publishes nothing: it writes the bundle only")
	if gpg && reason == openpgp.Superseded { // the warning is about old signatures of an OpenPGP key
		for _, w := range SupersededWarning {
			out.Err("%s", w)
		}
	}
}

// noRootLeft says what a person does by hand when no root key of the company can sign: both root cards are lost, or the
// one key of a root in the cloud key service is no longer to be trusted. A certificate root has no revocation file and no
// keyring.
func noRootLeft(out *Console, certificateOnly, cloud bool) {
	steps := []string{
		"publish the compromised revocation file of each lost key, from its stored copy, where the OpenPGP keys are published",
		"tell every host and every user, over another way that they trust, to take out the CA bundle, the root list, the pins and the keyring of this company",
	}
	if certificateOnly {
		steps = []string{"tell every host and every user, over another way that they trust, to take out the CA bundle, the root list and the pins of this company"}
	}
	steps = append(steps,
		"make a new root in a new bundle, and give out its pins and its files as at the first time",
		"have everything that this root certified certified again by the new root",
		"keep this bundle and the stored files: they say what was trusted, and when")
	why := "with no root card left"
	if cloud {
		why = "this root has one key, in AWS KMS, and with no other root key"
	}
	out.Err("%s, no root list can take a key off the hosts. What is left to do, by hand:", why)
	for i, l := range steps {
		out.Err("  %d. %s", i+1, l)
	}
}

// twoKeysLost says what a person does by hand when the card of the key other is lost at the same time as that of the key
// lost, while the keys left still sign. This command takes one key off the list, and every key that stays signs it, so
// neither of the two can go first.
func twoKeysLost(out *Console, lost, other string, left []files.CompanyKeyPlan, pin func(label string) string, certificateOnly bool) {
	out.Err("each key that stays signs the new root list, so with the keys %s and %s both lost this version can take neither off it. What is left to do, by hand:", lost, other)
	var steps, labels []string
	if !certificateOnly {
		steps = append(steps, "publish the compromised revocation file of each lost key, from its stored copy, where the OpenPGP keys are published")
	}
	trust := "tell every host and every user, over another way that they trust, to trust only"
	for _, k := range left {
		labels = append(labels, "the key "+k.Label)
		trust += " the key " + k.Label + ", pin " + pin(k.Label)
	}
	steps = append(steps, trust+", and to take no later root list of this company: each one still holds the two lost keys",
		"sign nothing with the lost keys again if a card is found, and keep the card of "+strings.Join(labels, " and ")+" safe",
		"make a new root in a new bundle soon, give out its pins and its files as at the first time, and have everything that this root certified certified again by it",
		"keep this bundle and the stored files: they say what was trusted, and when")
	for i, l := range steps {
		out.Err("  %d. %s", i+1, l)
	}
}

// companyRevokedSteps says what the person does after the revocation, in order. It is said after the record, and again by a run for a key that is
// revoked already.
func companyRevokedSteps(out *Console, k CompanyRevokedKey, active []files.CompanyKeyPlan) {
	d, n := jsonset.EscapeExact(k.SetDir), 1
	step := func(format string, args ...any) {
		n++
		out.Err("%d. %s", n, fmt.Sprintf(format, args...))
	}
	out.Err("next steps, in this order:")
	out.Err("1. publish by hand, now, to every host and user that trusts the company root:")
	out.Err("  %s/%s and %s/%s (the root list without key %s)", d, trustset.RootListFile, d, trustset.RootListJWSFile, k.Label)
	if k.CertificateOnly {
		out.Err("  %s/%s (the CA bundle), without key %s", d, trustset.CABundleFile, k.Label)
	} else {
		out.Err("  %s/%s (the CA bundle) and %s/%s (the OpenPGP keys), without key %s", d, trustset.CABundleFile, d, trustset.KeyringFile, k.Label)
	}
	for _, l := range k.CRLs {
		out.Err("  %s/%s (the next CRL of key %s); no CRL of key %s is in the trust set any more", d, crlFileName(l), l, k.Label)
	}
	out.Err("  a later trust set takes the place of this one, but a host that holds an older list needs this list first")
	if !k.CertificateOnly {
		step("publish the revocation file of key %s, the %s one, beside the keyring and where the key was published: it is not in the bundle", k.Label, k.Reason)
	}
	step("a host that has only the pins of this root, and no list yet, still trusts key %s: give it new pins, without %s", k.Label, k.Pin)
	by := "by the key that is left"
	if len(active) > 1 {
		by = "by a key that is left"
	}
	step("everything that only key %s certified is no longer trusted: have it certified again %s", k.Label, by)
	step("if the lost card holds keys of another bundle too, revoke them in that bundle")
	switch len(active) {
	case 0:
	case 1:
		a := active[0]
		out.Err("root key %s, on the card %s, is the one that is left: keep it safe, and add a new root key soon: in root_keys of ritueel.yaml write a new label in the place of %s, then run ritueel apply",
			a.Label, jsonset.EscapeExact(a.Card), k.Label)
	default:
		out.Err("the root keys that are left are %s: keep the cards safe, in different places", keysOnCards(active))
	}
	if k.CertificateOnly {
		out.Err("delete the working copy of the file that you gave; keep the stored copies")
		return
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
