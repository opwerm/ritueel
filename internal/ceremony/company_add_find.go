package ceremony

import (
	"context"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file finds that root_keys of ritueel.yaml asks for a root key that a company does not have yet (record 0007, rules
// 5 to 9 and 16). A change of the root keys runs alone, so it is offered when nothing else is due: a renewal comes first.
// It is not in the table of the ceremonies yet, so apply does not offer it.

// ReasonRootReturns is a new root key that is one that the bundle had before: a label, a pin or a fingerprint that an
// earlier root list held (record 0006, rule 54).
const ReasonRootReturns = trustset.CodeRootReturns

// dueCompanyAdd is the adding of a root key as Find judged it: the plan without what depends on the ceremony time.
type dueCompanyAdd struct {
	plan     files.CompanyAddPlan
	sequence int64
	// set is the newest completed trust set, which the ceremony starts from, and jws the signatures of its root list.
	set *dueCompanyRenewal
	jws []byte
	// reason says why another key than that of the card of the year vouches, or is empty.
	reason string
}

// findCompanyAdd is Find for a company whose root is made and whose root_keys holds one key more. It returns nil when no
// key is asked for, when a renewal is due, and when the wanted files ask for another root: the renewal says that. While the
// card of the new key has no answer with its secrets, due is nil and found holds the request.
func findCompanyAdd(w companyWanted) (found *Found, due *dueCompanyAdd, err error) {
	in, s, past := w.in, w.s, w.past
	added, same := sameCompany(in.FS, past, s, w.rf.roots[0].Test, w.cards)
	if !same || len(added) == 0 {
		return nil, nil, nil
	}
	turn, err := companyTurnOf(w)
	if err != nil {
		return nil, nil, err
	}
	r, year := turn.r, turn.year
	if turn.due() {
		return nil, nil, nil
	}
	settings := func(format string, args ...any) error {
		return companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: fmt.Sprintf(format, args...)})
	}
	switch {
	case past.made.CertificateOnly:
		return nil, nil, fmt.Errorf("%w: root_keys asks for the new root key %s, and this version adds no root key to a certificate root; nothing was written", ErrNotBuilt, added[0].Label)
	case len(added) > 1:
		return nil, nil, settings("root_keys asks for the new root keys %s and %s, and each new root key is made alone: remove one entry, and add it again after the first is made",
			added[0].Label, added[1].Label)
	}
	key := added[0]
	if err := checkNewCompanyLabel(w, key.Label); err != nil {
		return nil, nil, err
	}
	if key.Replaces != "" {
		// Two days of this form are in the order of their texts.
		switch day := r.at.UTC().Format(time.DateOnly); {
		case !past.isActive(key.Replaces):
			return nil, nil, settings("the new root key %s replaces %s, and that key signs no more for this company: remove replaces and overlap_until", key.Label, key.Replaces)
		case key.OverlapUntil.String() <= day:
			return nil, nil, settings("overlap_until of the new root key %s is %s, and today is %s: write a later day", key.Label, key.OverlapUntil, day)
		}
	}
	voucher, reason, err := pickCompanyCard(in, past, year)
	if err != nil {
		return nil, nil, err
	}

	at := slices.IndexFunc(w.cards, func(c *wanted.Card) bool { return c.Name == key.Card })
	if at < 0 {
		return nil, nil, fmt.Errorf("the card file of %s was not read, so the new root key is not planned; nothing was written", jsonset.EscapeExact(key.Card))
	}
	card := w.cards[at]
	row, err := companyRow(card, false)
	if err != nil {
		return nil, nil, companyFileRefused(err)
	}
	ask, answer, err := askCardSecrets(in.FS, card)
	if err != nil {
		return nil, nil, err
	}
	found = &Found{Settings: s, State: w.st, company: &dueCompany{made: true}}
	if answer == nil || !ask.Stands {
		found.company.asks = []CardSecretsAsk{ask}
		return found, nil, nil
	}
	due = &dueCompanyAdd{set: r, reason: reason, plan: files.CompanyAddPlan{Name: s.Name, ReleaseAddress: s.ReleaseAddress, Test: past.made.Test,
		Store: files.StorePIV, PreviousSet: r.setDir, VouchedBy: voucher.Label, Replaces: key.Replaces, OverlapUntil: key.OverlapUntil.String()}}
	due.plan.Reasons = slices.Clone((&files.CompanyBirthPlan{}).RevocationReasons())
	if due.plan.Key, err = newCompanyKeyPlan(s, card, int64(row), key.Label, past.made.Test, ask, answer); err != nil {
		return nil, nil, err
	}
	if err := due.halfBorn(past); err != nil {
		return nil, nil, err
	}
	for _, k := range past.active() {
		now, err := readCompanyKey(r, k.Label)
		if err != nil {
			return nil, nil, err
		}
		due.plan.Signers = append(due.plan.Signers, files.CompanyAddSigner{Label: k.Label, X509: now.pin, OpenPGP: now.fingerprint,
			Store: files.StorePIV, Card: k.Card, CardSerial: k.Serial, Row: k.Row})
	}
	if due.sequence, err = nextCompanySequence(in.FS, past); err != nil {
		return nil, nil, err
	}
	if due.jws, err = fsx.ReadFile(in.FS, r.setDir+"/"+trustset.RootListJWSFile); err != nil {
		return nil, nil, fmt.Errorf("%s/%s cannot be read, and nothing was written: %w", jsonset.EscapeExact(r.setDir), trustset.RootListJWSFile, err)
	}

	requests, err := requestNames(in.FS)
	if err != nil {
		return nil, nil, err
	}
	for _, name := range requests {
		found.LeavesOut = append(found.LeavesOut, LeftOut{Object: "requests/" + name, Reason: leftOutReason})
	}
	found.Wanted = []wanted.File{s.File, card.File}
	for _, c := range w.cards {
		if slices.ContainsFunc(due.plan.Signers, func(k files.CompanyAddSigner) bool { return k.Card == c.Name }) {
			found.Wanted = append(found.Wanted, c.File)
		}
	}
	for _, root := range w.rf.roots {
		found.Wanted = append(found.Wanted, root.File)
	}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	found.Applies = []Change{{Change: files.ChangeAddCompanyKey, Object: key.Label}}
	return found, due, nil
}

// currentCompanyAdd is findCompanyAdd on a bundle that no judge has read yet. It is there until the table of the ceremonies
// has the adding: [Find] gives it then.
func currentCompanyAdd(ctx context.Context, in FindInput) (*Found, *dueCompanyAdd, error) {
	s, rf, pf, err := readWanted(ctx, in.FS, in.Now)
	if err != nil {
		return nil, nil, err
	}
	insp, err := inspect(ctx, in.FS)
	if err != nil {
		return nil, nil, err
	}
	past, err := readCompanyPast(in.FS, insp.State)
	if err != nil {
		return nil, nil, err
	}
	return findCompanyAdd(companyWanted{in: in, s: s, rf: rf, cards: pf.cards, st: insp.State, past: past})
}

// checkNewCompanyLabel refuses a label that a root key has or had, and one that a stopped ceremony used: a label names one
// key for ever (record 0007, rule 4), and the files of a stopped one are never replaced.
func checkNewCompanyLabel(w companyWanted, label string) error {
	if slices.ContainsFunc(w.past.keys(), func(k files.CompanyKeyPlan) bool { return k.Label == label }) {
		return refused(ReasonRootReturns, "a root key of this company has already had the label %s, and a key that left never returns: "+
			"give the new key a new label in root_keys of ritueel.yaml, then run apply again", label)
	}
	used := slices.Contains(w.past.labels, label) || slices.ContainsFunc(w.st.Lists, func(l history.RootList) bool {
		return slices.ContainsFunc(l.Keys, func(k history.RootKey) bool { return k.Label == label })
	})
	if used {
		return refused(ReasonBirthStopped, "a stopped ceremony was to make the root key %s, and a label is never used again: "+
			"give the new key another label in root_keys of ritueel.yaml, then run apply again", label)
	}
	held, err := holdsFile(rootsDir+"/"+label, w.in.FS)
	if err != nil {
		return err
	}
	if held {
		return refused(ReasonSetStands, "roots/ holds files under the label %s, and a new root key replaces nothing: look at them with ritueel check history", label)
	}
	return nil
}

// newCompanyKeyPlan is what is born on the card of a new root key, without the serial of its certificate.
func newCompanyKeyPlan(s *wanted.Settings, card *wanted.Card, row int64, label string, test bool, ask CardSecretsAsk, answer []byte) (files.CompanyKeyPlan, error) {
	certificateName, userID, err := companyTexts(false, s.Name, s.ReleaseAddress, label, test)
	if err != nil {
		return files.CompanyKeyPlan{}, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: err.Error()})
	}
	slots := files.SlotsOfCompanyKey(row, false, s.BackupRecovery())
	return files.CompanyKeyPlan{Label: label, Card: card.Name, Serial: card.SerialKey(), Row: row,
		Slots: slots, Needs: files.NeedsOfCompanyKey(s.Policy.MinFirmware),
		CertificateName: certificateName, UserID: userID, Rules: files.RulesOfCompanySlots(row, slots),
		CardSteps: files.StepsOfCompanySlots(0, slots),
		Request:   &files.FileRef{Path: ask.Path, SHA256: files.Digest(ask.Data)},
		Answer:    &files.FileRef{Path: ask.AnswerPath, SHA256: files.Digest(answer)}}, nil
}

// halfBorn adds to the plan the delete of the keys that closed ceremonies may have left in the row of the new key, and lists
// those on other cards as left behind. What an earlier ceremony that was completed has dealt with is not counted: its keys
// took those slots.
func (d *dueCompanyAdd) halfBorn(past companyPast) error {
	left := slices.DeleteFunc(slices.Clone(past.halfBorn), func(h personalstate.HalfBornSlot) bool {
		return h.Ceremony < past.handled && slices.ContainsFunc(past.keys(), func(k files.CompanyKeyPlan) bool {
			return k.Serial == h.Serial && slices.Contains(files.RootCardSlots(k.Row), h.Slot)
		})
	})
	b := birthOfAdded(&d.plan)
	if err := planCompanyHalfBorn(b, left); err != nil {
		return err
	}
	d.plan.Key, d.plan.LeftBehind = b.Keys[0], b.LeftBehind
	return nil
}

// birthOfAdded is what is born in the ceremony that adds a root key, as the birth of a company's root with one key.
func birthOfAdded(a *files.CompanyAddPlan) *files.CompanyBirthPlan {
	return &files.CompanyBirthPlan{Name: a.Name, ReleaseAddress: a.ReleaseAddress, Test: a.Test, Ends: a.Ends, Keys: []files.CompanyKeyPlan{a.Key},
		Reasons: a.Reasons, Writes: a.Writes, OutsideFiles: a.OutsideFiles, LeftBehind: a.LeftBehind}
}

// addIn is the input of [AddCompanyKey] at the ceremony time t, without what the cards give.
func (d *dueCompanyAdd) addIn(t time.Time, end string, serial, cross *big.Int) CompanyAddIn {
	previous := d.set.extras.files()
	maps.Copy(previous, map[string][]byte{trustset.RootListFile: d.set.list, trustset.CABundleFile: d.set.caBundle, trustset.KeyringFile: d.set.keyring,
		trustset.RootListJWSFile: d.jws})
	return CompanyAddIn{Name: d.plan.Name, Address: d.plan.ReleaseAddress, Test: d.plan.Test, Time: t, Sequence: d.sequence, LastRecordSHA256: end,
		Previous: previous, Entries: d.set.entries, Earlier: d.set.earlier, DeadNumbers: d.set.dead, Label: d.plan.Key.Label, Voucher: d.plan.VouchedBy,
		Serial: serial, CrossSerial: cross}
}
