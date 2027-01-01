package ceremony

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the one visit of the standby's card (record 0008, rule 39): apply --with CARD plans a renewal whose one
// item is the standby key itself, which its own card signs. It is a renewal in every format: only the key and the card
// differ from the renewal under the published key, and nothing else is signed.

// ReasonRenewalDue is what the plan of a visit leaves out when a renewal by the published key is due: it needs the
// other card.
const ReasonRenewalDue = "renewal-due"

// standbyWithWords is the usage error of --with in a person's bundle.
const standbyWithWords = "in a person's bundle" + standbyWithOne

const standbyWithOne = " --with is for one thing: ritueel apply --with CARD extends the standby key on its own root card, " +
	"and CARD is the name of that card's file (record 0008, rule 39)"

// standbyReasonWords is the usage error of --reason in a person's bundle, and softwareReasonWords that in the bundle of a software key.
const (
	standbyReasonWords  = "--reason is for a renewal of a company's root: in a person's bundle apply takes none, so leave it out"
	softwareReasonWords = "--reason is for a renewal of a company's root: in the bundle of a software key apply takes none, so leave it out"
)

// standbyWords is the usage error of --with in a person's bundle, or in the bundle of a software key.
func standbyWords(software bool) string {
	if software {
		return "in the bundle of a software key" + standbyWithOne
	}
	return standbyWithWords
}

// standbyVisit is what a visit needs beside the [dueRenewal] of the standby.
type standbyVisit struct {
	signer *files.RootSigner
	// published is what a renewal under the published key would sign again, nil without one.
	published *dueRenewal
}

// planStandbyVisit makes found the visit of the standby on the card with the name: that renewal and nothing else.
func planStandbyVisit(found *Found, fsys fsx.FS, chain []history.CeremonyInfo, pf personalFiles, name string) error {
	if err := planRenewal(found, fsys, chain, pf); err != nil {
		return err
	}
	var standby *personalstate.MainKey
	if publishedOf(found.Key) != nil {
		standby = found.Key.LiveStandby()
	}
	if standby == nil {
		return &UsageError{Msg: standbyWords(SoftwareKey(found.Key)) + "; this bundle has no standby key that is not revoked"}
	}
	byName := slices.IndexFunc(pf.cards, func(c *wanted.Card) bool { return c.Name == name })
	if byName < 0 || pf.cards[byName].SerialKey() != standby.CardSerial {
		msg := standbyWords(SoftwareKey(found.Key))
		if i := slices.IndexFunc(pf.cards, func(c *wanted.Card) bool { return c.SerialKey() == standby.CardSerial }); i >= 0 {
			msg += "; the card of your standby key is " + jsonset.EscapeExact(pf.cards[i].Name)
		}
		return &UsageError{Msg: msg}
	}
	slots := files.RootCardSlots(standby.Row)
	if slots == nil {
		return refused(ReasonRenewalRefused, "the standby key %s is on no row of a root card that this version knows", standby.Label)
	}
	at, err := Env{Now: found.now}.now()
	if err != nil {
		return err
	}
	r := &dueRenewal{
		label: standby.Label, fingerprint: standby.Fingerprint, own: standby.OwnCertificate, full: standby.Certificate,
		setDir: found.Key.SetDir, at: at, due: true,
		visit: &standbyVisit{
			signer:    &files.RootSigner{Card: name, Serial: standby.CardSerial, Row: standby.Row, Slot: slots[1]},
			published: found.renewal,
		},
	}
	if err := r.readSet(fsys); err != nil {
		return err
	}
	r.wanted = append(personalWanted(found.Settings, found.Root, pf), pf.cards[byName].File)
	found.Applies, found.binds, found.setup, found.encryption, found.load = nil, nil, nil, nil, nil
	found.rootCard, found.cardAnswer, found.mainKeys = nil, nil, nil
	found.LeavesOut, found.Notes = nil, nil
	found.renewal, found.renewalNow = r, true
	return nil
}

// visitAt holds the standby key to the time t of a visit: it returns the key to sign with, and what the plan says is left
// for the card of the published key. The new end, 36 months after t, must be later than the end that the key has; a key
// that has ended is extended too.
func (r *dueRenewal) visitAt(t time.Time) (*openpgp.ForeignKey, []renewalThing, error) {
	fk, err := readOwnCertificate(r.own)
	if err != nil {
		return nil, nil, ownErr(err, "the certificate of the standby cannot be read again; nothing was written")
	}
	basis := fk.SigningBasis()
	switch {
	case fk.Primary.Revoked || basis.Revoked:
		return nil, nil, refused(ReasonKeyRevoked, "the standby key %s is revoked, and a revoked key is not extended", r.label)
	case !t.After(basis.Newest) || t.Before(fk.Primary.Created):
		return nil, nil, refused(ReasonTimeBeforeKey, "the ceremony time %s is not after the newest signature of the standby key (%s): check the clock of this machine", timeText(t), timeText(basis.Newest))
	case basis.ExpiryEarliest.IsZero():
		return nil, nil, refused(ReasonRenewalRefused, "the standby key %s never ends, so there is nothing to extend", r.label)
	}
	ends, err := pki.AddMonths(t, mainKeyMonths)
	if err != nil {
		return nil, nil, fmt.Errorf("the new end of the key cannot be computed: %w", err)
	}
	if !ends.After(basis.ExpiryEarliest) {
		return nil, nil, refused(ReasonRenewalRefused, "the standby key %s ends %s, which is not before the new end %s, so there is nothing to extend", r.label, timeText(basis.ExpiryEarliest), timeText(ends))
	}
	var left []renewalThing
	if p := r.visit.published; p != nil {
		due, _, err := p.at4(t)
		if err != nil {
			return nil, nil, err
		}
		if len(due) > 0 {
			left = []renewalThing{{object: "renewal", code: ReasonRenewalDue,
				why: "a renewal under your published key is due too: run ritueel apply after this one, with the card of that key"}}
		}
	}
	return fk, left, nil
}

// standbyOnly reports whether a plan of a renewal signs the key itself that signs and nothing else. A visit of the
// standby is planned so, and so is a renewal of the published key or of a key file when only the end of the key itself is
// due: which of them it is, the root of the plan says ([visitsStandby]).
func standbyOnly(r *files.RenewalPlan, root *files.PlanRoot) bool {
	return r != nil && root != nil && len(r.Items) == 1 && r.Items[0].Object == renewalRootPrefix+root.Label
}

// visitsStandby reports whether the plan of the stopped run was the visit of a standby: it signs one key on a root card,
// and that key is not the published key of the set that the renewal started from, whose name ends in the first eight
// characters of the digest of the published certificate.
func visitsStandby(fsys fsx.FS, r *files.RenewalPlan, root *files.PlanRoot) bool {
	if !standbyOnly(r, root) || root.Store == storeSoftware {
		return false
	}
	cert, err := fsx.ReadFile(fsys, r.PreviousSet+"/"+root.OpenPGP+personalset.CertificateExt)
	_, eight, ok := strings.Cut(r.PreviousSet, "-")
	return err != nil || !ok || eight == "" || !strings.HasPrefix(digestHex(cert), eight)
}

// renewsStandby reports whether the plan is the plan of a visit of the standby.
func (p *PlanOut) renewsStandby() bool {
	return p.Renews() && !p.renewsByFile() && !p.ofPublished && standbyOnly(p.Plan.Renewal, p.Plan.Root)
}

// cardFileName is the name of the one card file among the wanted files of a plan, or "".
func cardFileName(refs []files.FileRef) string {
	for _, w := range refs {
		if name, ok := strings.CutPrefix(w.Path, wanted.CardsDir+"/"); ok {
			return strings.TrimSuffix(name, ".yaml")
		}
	}
	return ""
}

// standbyKey is the live standby of the state with the label and the fingerprint, or nil.
func standbyKey(st *personalstate.State, label, fingerprint string) *personalstate.MainKey {
	if st == nil {
		return nil
	}
	if s := st.LiveStandby(); s != nil && s.Label == label && s.Fingerprint == fingerprint {
		return s
	}
	return nil
}

// signedCertificate is the certificate of the newest set that the run adds signatures to, and its digest as the record
// holds it: that of the active key, or of the standby in a visit.
func (r *run) signedCertificate() ([]byte, string) {
	if r.plan.renewsStandby() {
		k := r.plan.changeKey()
		if s := standbyKey(r.state, k.label, k.fingerprint); s != nil {
			return s.Certificate, s.CertificateSHA256
		}
		return nil, ""
	}
	return r.state.Certificate, r.state.CertificateSHA256
}

// rootKeyWords names the key on the root card of the run, for a sentence about that card.
func (r *run) rootKeyWords() string {
	if r.plan.renewsStandby() {
		return "the standby key"
	}
	if k := r.signsAsReplaced(); k != nil {
		return "the earlier main key " + jsonset.EscapeExact(k.Label)
	}
	return "the published key"
}

// standbyMadeHeld reports whether the state read after the run holds the certificate that was made, for the key it was made for.
func standbyMadeHeld(st *personalstate.State, made *ChangeMade) bool {
	s := standbyKey(st, made.Label, made.Fingerprint)
	return s != nil && s.CertificateSHA256 == made.CertificateSHA256
}

// checkVisitSet is the check of close of the set that a stopped visit left: the published key of the set is not the key
// of the plan, and the set has the name of a set of the same published certificate as the set before it.
func checkVisitSet(fsys fsx.FS, dir string, sequence int64, plan *files.RenewalPlan, standby string, chain []history.CeremonyInfo) ([]files.FileRef, error) {
	_, before, _ := strings.Cut(plan.PreviousSet, "-")
	_, now, _ := strings.Cut(dir, "-")
	if before == "" || now != before {
		return nil, ownf("its published certificate is not that of the set before it")
	}
	refs, published, err := judgeCloseSet(fsys, dir, sequence, chain)
	if err == nil && published == standby {
		err = ownf("its published key is the standby of the plan")
	}
	if err != nil {
		return nil, err
	}
	return refs, nil
}
