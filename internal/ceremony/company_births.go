package ceremony

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/rootcard"
)

// This file makes the keys of a company's birth on both root cards, after [companyPrep] proved and sealed them: the
// question for the delete of half-born keys, which comes before the attempt, and the deletes and births, which come
// after it. It signs nothing, and writes nothing but the journal of births of the caller's [Trace].

// The steps that a [*CompanyKeysStopError] names.
const (
	StepCompanyInput        = "input"
	StepCompanyCards        = "cards"
	StepCompanyDelete       = "delete"
	StepCompanyBirth        = "birth"
	StepCompanyFingerprints = "fingerprints"
)

// What stands in a slot of which a key was asked.
const (
	// CompanyPlaceholder: the certificate that marks the slot stands, or may stand, and no key was made.
	CompanyPlaceholder = "placeholder"
	// CompanyKeyMayExist: the card was asked to make the key and did not give its public key.
	CompanyKeyMayExist = "may exist"
	// CompanyKeyExists: the card gave the public key.
	CompanyKeyExists = "exists"
)

// CompanyBirthCard is what the birth does at a card, as a *[rootcard.Card] opened for [rootcard.JobBirth] does it.
type CompanyBirthCard interface {
	MainKeyBirthCard
	ProveAgreementBy(ctx context.Context, pin []byte, touch func(), use func(ecdh.KeyExchanger) error) (rootcard.Agreement, error)
}

// CompanyKeysPrompts is what the making of the keys asks a person at a terminal.
type CompanyKeysPrompts interface {
	// Fingerprints asks, after the keys were shown, for the word yes, and returns the line that was typed.
	Fingerprints(ctx context.Context, shown []CompanyKeyMade) ([]byte, error)
}

// CompanyKeysIn is what [companyPrep.makeCompanyKeys] takes. Every member is required, but Doomed for a plan without
// half-born keys.
type CompanyKeysIn struct {
	// AttemptWritten says that the attempt is written and the journals are open.
	AttemptWritten bool
	Env            Env
	Trace          Trace
	// About is called before each key birth (record 0005, rules 10 and 38). An error stops.
	About   func(MainKeyAct) error
	Prompts CompanyKeysPrompts
	// Doomed is what [companyPrep.confirmCompanyDeletes] returned.
	Doomed *CompanyDoomed
	// Seeds are the typed seeds of the papers by label, one for each recovery key of the plan. Each is wiped after the
	// proof of its key.
	Seeds map[string][]byte
}

// CompanyDoomed are the keys of stopped births that the person confirmed for delete.
type CompanyDoomed struct {
	// named are the public keys that completed ceremonies name, none of which is deleted.
	named [][]byte
	// keys is the public key to delete, by serial number and slot.
	keys map[string][]byte
}

// CompanyKeyMade is a slot of which a key was asked.
type CompanyKeyMade struct {
	Label, Purpose, Card, Serial, Slot string
	// Stands is [CompanyPlaceholder], [CompanyKeyMayExist] or [CompanyKeyExists].
	Stands string
	// SPKI is the public key as DER SubjectPublicKeyInfo, and Pin its SHA-256. Both are set from [CompanyKeyExists] on.
	SPKI []byte
	Pin  string
	// Attestation is the certificate of the slot and Signer the certificate of the card that signed it, both DER.
	Attestation, Signer []byte
	// Created is the creation time of the key, which the ceremony time gives.
	Created time.Time
	// Fingerprint is that of the OpenPGP primary, and empty for another key.
	Fingerprint string
	// Checked is true when the attestation and the card's own words were accepted, and Evidence is then what the check
	// of the attestation read.
	Checked  bool
	Evidence *handoff.Evidence
	// Recovery is the public file of a backup recovery key, set once the key was proven and its line written.
	Recovery []byte
	// Pair is the recovery-pair.json of a backup recovery key, set with Recovery. It holds no secret.
	Pair []byte
}

// CompanyKeysMade is what [companyPrep.makeCompanyKeys] returns. After an error it says what stands on the cards.
type CompanyKeysMade struct {
	// Keys are the slots of which a key was asked, in the order of the births of the plan.
	Keys []CompanyKeyMade
	// Deleted are the keys of a stopped birth that were deleted, DeleteAsked is true once a card was asked to, and
	// DeleteUnknown is the key whose delete has no known result, or nil.
	Deleted       []MainKeyBorn
	DeleteAsked   bool
	DeleteUnknown *MainKeyBorn
	// Unknown says which act may have happened without a result, or is empty. It is ready to be shown.
	Unknown string
	// Births are the lines that the journal of births took.
	Births JournalRead
	// Touches is the number of the last touch that was asked for, and TouchesInAll the number of the whole birth.
	Touches, TouchesInAll int64
}

// Attested are the public keys of the accepted keys, as [CompanyMakeIn] takes them. A backup recovery key that was not
// proven is not one of them.
func (m *CompanyKeysMade) Attested() map[CompanyKey][]byte {
	out := map[CompanyKey][]byte{}
	for _, k := range m.Keys {
		if k.Checked && (k.Purpose != port.PurposeBackupRecovery || k.Recovery != nil) {
			out[CompanyKey{k.Label, k.Purpose}] = slices.Clone(k.SPKI)
		}
	}
	return out
}

// Recovery are the public files of the proven backup recovery keys by label, as [CompanyMakeIn] takes them.
func (m *CompanyKeysMade) Recovery() map[string][]byte {
	out := map[string][]byte{}
	for _, k := range m.Keys {
		if k.Recovery != nil {
			out[k.Label] = slices.Clone(k.Recovery)
		}
	}
	return out
}

// CompanyKeysStopError is a making of keys that stopped. No card command but a close follows it.
type CompanyKeysStopError struct {
	Step string
	Err  error
}

func (e *CompanyKeysStopError) Error() string {
	return fmt.Sprintf("the birth of the company's keys stopped at the step %s: %v", e.Step, e.Err)
}

// Unwrap gives the cause.
func (e *CompanyKeysStopError) Unwrap() error { return e.Err }

// companyKind is the words for the key of a purpose.
func companyKind(purpose string) string {
	switch purpose {
	case purposeX509Root:
		return "X.509 root key"
	case port.PurposeOpenPGPPrimary:
		return "OpenPGP primary key"
	}
	return "backup recovery key"
}

// companyHalfBorn are the half-born keys of one card, each with the target of its delete.
func companyHalfBorn(k files.CompanyKeyPlan) (out []struct {
	purpose string
	target  slotTarget
}) {
	h := k.HalfBorn
	if h == nil {
		return nil
	}
	slots := files.RootCardSlots(k.Row)
	for _, d := range []struct {
		purpose, slot string
		key           *files.HalfBornKey
	}{{purposeX509Root, slots[0], h.X509Root}, {port.PurposeOpenPGPPrimary, slots[1], h.OpenPGPPrimary}, {port.PurposeBackupRecovery, slots[3], h.BackupRecovery}} {
		if d.key != nil {
			out = append(out, struct {
				purpose string
				target  slotTarget
			}{d.purpose, slotTarget{Label: k.Label, Card: k.Card, Serial: k.Serial, Slot: d.slot, HalfBorn: d.key}})
		}
	}
	return out
}

// openBirthCard opens the card of the key i for the key of one purpose. nothing is as in [companyPrep.bringCard].
func (s *companyPrep) openBirthCard(i int, purpose, nothing string) (CompanyBirthCard, error) {
	k := s.birth.Keys[i]
	name := jsonset.EscapeExact(k.Card)
	end := ""
	if nothing != "" {
		end = "; " + nothing
	}
	_, serial, err := serialOfCompanyCard(k, nothing)
	if err != nil {
		return nil, err
	}
	open := s.input.Birth
	if open == nil {
		open = func(ctx context.Context, serial uint32, row int, purpose string) (CompanyBirthCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Purpose: purpose, Job: rootcard.JobBirth})
			if err != nil {
				return nil, err // not c: a nil *Card in an interface is not nil
			}
			return c, nil
		}
	}
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	var card CompanyBirthCard
	if err := guardCard(func() (e error) { card, e = open(s.ctx, serial, int(k.Row), purpose); return e }); err != nil {
		return nil, ownErr(err, "the root card %s, serial %s, could not be opened for its %s: %s%s", name, jsonset.EscapeExact(k.Serial), companyKind(purpose), causeText(err), end)
	}
	if isNilValue(card) {
		return nil, ownf("the root card %s was not opened%s", name, end)
	}
	return card, nil
}

// lookAt opens the card of the key i, reads it and closes it.
func (s *companyPrep) lookAt(i int, purpose string) (st rootcard.State, err error) {
	card, err := s.openBirthCard(i, purpose, "")
	if err != nil {
		return st, err
	}
	defer func() { _ = guardCard(card.Close) }()
	k := s.birth.Keys[i]
	if err := guardCard(func() (e error) { st, e = card.Look(s.ctx); return e }); err != nil {
		return st, ownErr(err, "the root card %s, serial %s, could not be read: %s", jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial), causeText(err))
	}
	if strconv.FormatUint(uint64(st.Serial), 10) != k.Serial {
		return st, ownf("the card that was opened for %s is not the card of the plan", jsonset.EscapeExact(k.Card))
	}
	return st, nil
}

// confirmCompanyDeletes is the question for the delete of the half-born keys of the plan, before the attempt. It looks
// at each card that has one, which may ask for a swap, holds each key to what may be deleted and asks for the word
// delete once. It changes nothing. named are the public keys that completed ceremonies of the bundle name, never nil,
// and digests theirs, never nil.
func (s *companyPrep) confirmCompanyDeletes(named [][]byte, digests map[string]bool, prompt deletePrompt) (*CompanyDoomed, error) {
	if named == nil || digests == nil || isNilValue(prompt) {
		return nil, ownf("the input of the delete is not whole; %s", companyPrepNothing)
	}
	out := &CompanyDoomed{named: named, keys: map[string][]byte{}}
	var asked []MainKeyHalfBorn
	// the card of the second label is in the reader after both were proven
	for i, k := range slices.Backward(s.birth.Keys) {
		half := companyHalfBorn(k)
		if len(half) == 0 {
			continue
		}
		if _, err := s.bringCard(s.ctx, i, companyPrepNothing); err != nil {
			return nil, err
		}
		for _, h := range half {
			shown, err := s.lookAtCompanySlot(out, i, h.purpose, h.target, digests)
			if err != nil {
				return nil, err
			}
			if shown != nil {
				asked = append(asked, *shown)
			}
		}
	}
	if err := s.confirmSlotDeletes(asked, prompt); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *companyPrep) lookAtCompanySlot(doomed *CompanyDoomed, i int, purpose string, t slotTarget, digests map[string]bool) (*MainKeyHalfBorn, error) {
	card, err := s.openBirthCard(i, purpose, companyPrepNothing)
	if err != nil {
		return nil, err
	}
	defer func() { _ = guardCard(card.Close) }()
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = card.Look(s.ctx); return e }); err != nil {
		return nil, ownErr(err, "the root card %s could not be read: %s; %s", jsonset.EscapeExact(t.Card), causeText(err), companyPrepNothing)
	}
	at := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Slot == t.Slot })
	if at < 0 || strconv.FormatUint(uint64(st.Serial), 10) != t.Serial {
		return nil, ownf("the slot %s of the root card %s was not read; %s", jsonset.EscapeExact(t.Slot), jsonset.EscapeExact(t.Card), companyPrepNothing)
	}
	key, shown, err := s.lookAtSlot(card, t, st.Slots[at], doomed.named, digests)
	if err != nil {
		return nil, err
	}
	if key != nil {
		doomed.keys[t.Serial+"/"+t.Slot] = key
	}
	return shown, nil
}

// companyMaking is one call of [companyPrep.makeCompanyKeys].
type companyMaking struct {
	*companyPrep
	in   CompanyKeysIn
	made *CompanyKeysMade
	// lines holds the journal of births and what the deletes note.
	lines *MainKeyMade
	step  string
}

// makeCompanyKeys makes the keys of the plan on both cards, in the order of the births of the plan: on each card it
// holds the card to what the start of the run saw, deletes the confirmed half-born keys, makes each key, checks its
// attestation, proves the recovery key and holds the other slots to the snapshot. Then it shows the keys and asks for
// yes. Any error stops: there is no retry. The result is not nil once the input was accepted. The management keys are
// wiped on return, and the PINs after an error.
func (s *companyPrep) makeCompanyKeys(in CompanyKeysIn) (*CompanyKeysMade, error) {
	m := &companyMaking{companyPrep: s, in: in, made: &CompanyKeysMade{}, lines: &MainKeyMade{}, step: StepCompanyInput}
	err := m.check()
	if err != nil {
		return nil, &CompanyKeysStopError{Step: m.step, Err: err}
	}
	s.begun = true
	err = guardMake("card or key", m.run)
	for _, p := range s.proofs[:len(s.birth.Keys)] {
		clear(p.managementKey)
		if err != nil {
			clear(p.pin)
		}
	}
	m.made.Deleted, m.made.DeleteAsked, m.made.DeleteUnknown = m.lines.Deleted, m.lines.DeleteAsked, m.lines.DeleteUnknown
	m.made.Unknown, m.made.Births = m.lines.Unknown, m.lines.Births
	m.made.Touches, m.made.TouchesInAll = s.touches, s.touchesInAll
	if err != nil {
		return m.made, &CompanyKeysStopError{Step: m.step, Err: err}
	}
	return m.made, nil
}

// check refuses everything that can be seen before a card is asked.
func (m *companyMaking) check() error {
	in := m.in
	switch {
	case m.begun:
		return ownf("the keys of this run were asked for already")
	case slices.Contains(m.proofs[:len(m.birth.Keys)], nil) || len(m.sealed) != len(m.birth.Keys) ||
		slices.ContainsFunc(m.sealed, func(f companySealed) bool { return f.file != written || f.misnamed }):
		return ownf("every root card that gets keys is proven and sealed before a key is made")
	case !in.AttemptWritten || isNilValue(in.Trace) || in.About == nil || isNilValue(in.Prompts):
		return ownf("the input of the making of the keys is not whole")
	}
	for _, k := range m.birth.Keys {
		if k.HalfBorn != nil && in.Doomed == nil {
			return ownf("the plan deletes keys, and the delete was not confirmed")
		}
		if k.Slots.BackupRecovery != "" && len(in.Seeds[k.Label]) != recoverypair.SeedSize {
			return ownf("the plan makes a recovery key of the label %s, and its paper was not typed back", jsonset.EscapeExact(k.Label))
		}
	}
	return nil
}

func (m *companyMaking) run() error {
	m.countTouches()
	for n := 0; n < len(m.plan.Births); {
		label := m.plan.Births[n].Label
		end := n + 1
		for end < len(m.plan.Births) && m.plan.Births[end].Label == label {
			end++
		}
		i := slices.IndexFunc(m.birth.Keys, func(k files.CompanyKeyPlan) bool { return k.Label == label })
		if i < 0 {
			return ownf("a birth of the plan is of no card of it")
		}
		if err := m.card(i, m.plan.Births[n:end]); err != nil {
			return err
		}
		n = end
	}
	m.step = StepCompanyFingerprints
	return m.showKeys()
}

// countTouches sets the number of touches of the whole birth: those of the plan, but for a placeholder that stands
// already and a delete of a slot that holds no key. The two proofs of the management keys were asked for already, as touches 1 and 2.
func (m *companyMaking) countTouches() {
	skipped := 0
	snapshot := func(i int, slot string) rootcard.SlotState {
		slots := m.proofs[i].state.Slots
		if at := slices.IndexFunc(slots, func(x rootcard.SlotState) bool { return x.Slot == slot }); at >= 0 {
			return slots[at]
		}
		return rootcard.SlotState{}
	}
	for _, b := range m.plan.Births {
		for i, k := range m.birth.Keys {
			if slot, ok := strings.CutPrefix(b.Place, k.Serial+"/"); ok && snapshot(i, slot).Certificate == rootcard.Placeholder {
				skipped++
			}
		}
	}
	for i, k := range m.birth.Keys {
		for _, h := range companyHalfBorn(k) {
			if snapshot(i, h.target.Slot).Key == rootcard.No {
				skipped++
			}
		}
	}
	m.touches, m.touchesInAll = int64(len(m.birth.Keys)), m.plan.Touches-int64(skipped)
}

// card does everything that is done on the card of the key i before its signatures. The card is closed between the
// keys, and on return.
func (m *companyMaking) card(i int, births []PlanBirth) error {
	m.step = StepCompanyCards
	k, proof := m.birth.Keys[i], m.proofs[i]
	if _, err := m.bringCard(m.ctx, i, ""); err != nil {
		return err
	}
	st, err := m.lookAt(i, births[0].Purpose)
	if err != nil {
		return err
	}
	if slot := changedSlot(proof.state.Slots, st.Slots, nil); slot != "" {
		return ownf("slot %s of the root card %s, serial %s, is not as it was when the card was proven; nothing was written on this card",
			jsonset.EscapeExact(slot), jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial))
	}
	m.step = StepCompanyDelete
	var emptied []string
	for _, h := range companyHalfBorn(k) {
		if err := m.delete(i, h.purpose, h.target); err != nil {
			return err
		}
		emptied = append(emptied, h.target.Slot)
	}
	m.step = StepCompanyBirth
	var born []string
	first := len(m.made.Keys)
	for _, b := range births {
		slot, ok := strings.CutPrefix(b.Place, k.Serial+"/")
		if !ok {
			return ownf("a birth of the plan is not in a slot of its card")
		}
		born = append(born, slot)
		if err := m.bear(i, b.Purpose, slot); err != nil {
			return err
		}
	}
	after, err := m.lookAt(i, births[0].Purpose)
	if err != nil {
		return err
	}
	// a slot that was emptied and gets no new key stays empty
	for _, x := range after.Slots {
		if slices.Contains(emptied, x.Slot) && !slices.Contains(born, x.Slot) && x.Key != rootcard.No {
			return ownf("slot %s of the root card %s holds a key after its delete", jsonset.EscapeExact(x.Slot), jsonset.EscapeExact(k.Card))
		}
	}
	if slot := changedSlot(proof.state.Slots, after.Slots, append(born, emptied...)); slot != "" {
		return ownf("slot %s of the root card %s, serial %s, changed during the births, and no birth of the plan is in it",
			jsonset.EscapeExact(slot), jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial))
	}
	for _, key := range m.made.Keys[first:] {
		at := slices.IndexFunc(after.Slots, func(x rootcard.SlotState) bool { return x.Slot == key.Slot })
		if at < 0 || after.Slots[at].Key != rootcard.Yes || !bytes.Equal(after.Slots[at].SPKI, key.SPKI) || after.Slots[at].Certificate != rootcard.Placeholder {
			return ownf("slot %s of the root card %s, serial %s, does not hold the key that was made in it, with the certificate that marks it",
				jsonset.EscapeExact(key.Slot), jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial))
		}
	}
	return nil
}

// changedSlot is the first slot, not in except, that is not as before, or "".
func changedSlot(before, after []rootcard.SlotState, except []string) string {
	for _, x := range before {
		if slices.Contains(except, x.Slot) {
			continue
		}
		at := slices.IndexFunc(after, func(y rootcard.SlotState) bool { return y.Slot == x.Slot })
		if at < 0 || !reflect.DeepEqual(x, after[at]) {
			return x.Slot
		}
	}
	return ""
}

// delete deletes one confirmed half-born key, with its line.
func (m *companyMaking) delete(i int, purpose string, t slotTarget) error {
	doomed := m.in.Doomed.keys[t.Serial+"/"+t.Slot]
	at := slices.IndexFunc(m.proofs[i].state.Slots, func(x rootcard.SlotState) bool { return x.Slot == t.Slot })
	// without a confirmed key the line of a delete says that the slot was empty, so it must have been
	if doomed == nil && (at < 0 || m.proofs[i].state.Slots[at].Key != rootcard.No) {
		return ownf("the delete of the key in slot %s of the root card %s was not confirmed", jsonset.EscapeExact(t.Slot), jsonset.EscapeExact(t.Card))
	}
	card, err := m.openBirthCard(i, purpose, "")
	if err != nil {
		return err
	}
	defer func() { _ = guardCard(card.Close) }()
	d := slotDeleter{env: m.in.Env, trace: m.in.Trace, made: m.lines, tell: m.tell,
		about: func(MainKeyAct) error { return m.stands() },
		touch: func(x MainKeyTouch) {
			m.say(x.Card, x.Serial, "to delete the key that the stopped birth left in slot "+jsonset.EscapeExact(t.Slot))
		}}
	if err := d.deleteSlot(m.ctx, t, card, doomed, m.in.Doomed.named, m.proofs[i].managementKey); err != nil {
		return ownErr(err, "the delete of the key in slot %s of the root card %s, serial %s, stopped: %s",
			jsonset.EscapeExact(t.Slot), jsonset.EscapeExact(t.Card), jsonset.EscapeExact(t.Serial), causeText(err))
	}
	return nil
}

// bear makes one key: the placeholder, the key, its line, the check of its attestation and, for a recovery key, the
// proof and its line. While the card is asked to change something, the result says that the change may have happened.
func (m *companyMaking) bear(i int, purpose, slot string) error {
	k, proof := m.birth.Keys[i], m.proofs[i]
	where := "slot " + jsonset.EscapeExact(slot) + " of the card " + jsonset.EscapeExact(k.Card) + ", serial " + jsonset.EscapeExact(k.Serial)
	failed := func(what string, err error) error {
		return ownErr(err, "%s of the label %s in %s: %s: %s", companyKind(purpose), jsonset.EscapeExact(k.Label), where, what, causeText(err))
	}
	// a check that the end of the context stopped says nothing about the key
	refusedKey := func(err error) error {
		if ended := m.ctx.Err(); ended != nil {
			return failed("the key is in the slot and was not checked", errors.Join(ended, err))
		}
		return failed("the key is in the slot and was not accepted", err)
	}
	card, err := m.openBirthCard(i, purpose, "")
	if err != nil {
		return err
	}
	defer func() { _ = guardCard(card.Close) }()
	entry := func(stands string) *CompanyKeyMade {
		m.made.Keys = append(m.made.Keys, CompanyKeyMade{Label: k.Label, Purpose: purpose, Card: k.Card, Serial: k.Serial, Slot: slot,
			Stands: stands, Created: m.plan.Time})
		return &m.made.Keys[len(m.made.Keys)-1]
	}
	var made *CompanyKeyMade
	at := slices.IndexFunc(proof.state.Slots, func(x rootcard.SlotState) bool { return x.Slot == slot })
	m.tell.begin(LineWritePlaceholder, k.Card)
	if at >= 0 && proof.state.Slots[at].Certificate == rootcard.Placeholder {
		made = entry(CompanyPlaceholder)
	} else {
		if err := m.stands(); err != nil {
			return err
		}
		m.say(k.Card, k.Serial, "to write the certificate that marks slot "+jsonset.EscapeExact(slot))
		m.tell.waits()
		m.lines.Unknown = "the placeholder of the " + where
		var out rootcard.Outcome
		err := guardCard(func() (e error) { out, e = card.WritePlaceholder(m.ctx, proof.managementKey); return e })
		if err == nil || out != rootcard.Unknown {
			m.lines.Unknown = ""
		}
		if err != nil {
			if out == rootcard.Unchanged {
				return failed("the certificate that marks the slot was not written", err)
			}
			entry(CompanyPlaceholder)
			return failed("the certificate that marks the slot may have been written", err)
		}
		made = entry(CompanyPlaceholder)
		m.tell.touched()
	}
	m.tell.done()
	m.tell.begin(LineMakeKey, k.Card)
	if err := m.in.About(MainKeyAct{Label: k.Label, Purpose: purpose}); err != nil {
		return err
	}
	if err := m.stands(); err != nil {
		return err
	}
	m.say(k.Card, k.Serial, "to make the "+companyKind(purpose)+" of the label "+jsonset.EscapeExact(k.Label))
	m.tell.waits()
	m.lines.Unknown = "the birth of the " + companyKind(purpose) + " in the " + where
	made.Stands = CompanyKeyMayExist
	var born rootcard.Born
	var out rootcard.Outcome
	err = guardCard(func() (e error) { born, out, e = card.MakeKey(m.ctx, proof.managementKey); return e })
	if len(born.SPKI) == 0 {
		if err == nil {
			return ownf("the card gave no public key for the %s in %s", companyKind(purpose), where)
		}
		if out == rootcard.Unchanged {
			made.Stands, m.lines.Unknown = CompanyPlaceholder, ""
			return failed("the key was not made", err)
		}
		return failed("the key may have been made", err)
	}
	m.lines.Unknown = ""
	m.tell.touched()
	m.tell.done()
	made.Stands, made.SPKI, made.Pin = CompanyKeyExists, slices.Clone(born.SPKI), digestHex(born.SPKI)
	made.Attestation, made.Signer = slices.Clone(born.Attestation), slices.Clone(born.Signer)
	// the line is written before anything about the key is judged
	if lineErr := m.line(made, purpose); lineErr != nil {
		return errors.Join(lineErr, err)
	}
	if err != nil {
		return refusedKey(err)
	}
	parsed, parseErr := x509.ParsePKIXPublicKey(born.SPKI)
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || parseErr != nil {
		pub = nil
	}
	if err := checkBornKey(m.ctx, k.Label, k.Serial, slot, born, pub, card); err != nil {
		return refusedKey(err)
	}
	if purpose == port.PurposeOpenPGPPrimary {
		if made.Fingerprint, err = openpgp.Fingerprint(pub, m.plan.Time); err != nil {
			return failed("the fingerprint was not computed", err)
		}
	}
	made.Checked, made.Evidence = true, born.Evidence
	if purpose != port.PurposeBackupRecovery {
		return nil
	}
	// the pair of the typed paper and the attested key
	seed := m.in.Seeds[k.Label]
	point, err := recoveryPoint(born.SPKI)
	if err != nil {
		return failed("the key is not one of a recovery pair", err)
	}
	pair, err := recoverypair.NewPair(seed, point)
	if err != nil {
		return failed("the pair of the paper and the key was not made", err)
	}
	form, err := canonjson.Marshal(pair)
	if err != nil {
		return failed("the public halves of the pair were not written", err)
	}
	if err := m.stands(); err != nil {
		return err
	}
	var agreed rootcard.Agreement
	if err := guardCard(func() (e error) {
		agreed, e = card.ProveAgreementBy(m.ctx, proof.pin, func() {
			m.say(k.Card, k.Serial, "to prove that the backup recovery key of the label "+jsonset.EscapeExact(k.Label)+" agrees")
		}, func(cardKey ecdh.KeyExchanger) error { return pair.Test(seed, cardKey) })
		return e
	}); err != nil {
		what := "the key is made and is not proven to agree"
		var refusal *rootcard.Error
		if errors.As(err, &refusal) && refusal.TryMayBeSpent {
			what += ", and a try of the PIN may have been used"
		}
		return failed(what, err)
	}
	if len(agreed.PublicKey) == 0 {
		return ownf("the card gave no public file for the proven key in %s", where)
	}
	if err := m.line(made, files.PurposeRecoveryProven); err != nil {
		return err
	}
	recoverypair.Wipe(seed)
	made.Recovery, made.Pair = slices.Clone(agreed.PublicKey), form
	return nil
}

// line writes one line of the journal of births for the key.
func (m *companyMaking) line(k *CompanyKeyMade, purpose string) error {
	at, err := m.in.Env.now()
	if err != nil {
		return err
	}
	raw, err := (&files.BirthLine{At: timeText(at), Label: k.Label, Purpose: purpose, Store: files.StorePIV,
		Place: k.Serial + "/" + k.Slot, PublicKeySHA256: k.Pin}).Canonical()
	if err == nil {
		err = m.in.Trace.Births().Append(raw)
	}
	if err != nil {
		return ownErr(err, "the line %s of the key %s was not written: %v", purpose, jsonset.EscapeExact(k.Label), err)
	}
	m.lines.Births.Lines = append(m.lines.Births.Lines, raw)
	return nil
}

// showKeys shows every new key and asks for the word yes. Nothing is signed before it.
func (m *companyMaking) showKeys() error {
	seen := map[string]bool{}
	for _, k := range m.made.Keys {
		if seen[k.Pin] {
			return ownf("the cards hold one key twice")
		}
		seen[k.Pin] = true
	}
	exists := "every key exists on its card; these are their fingerprints and the SHA-256 of their public keys:"
	if m.birth.CertificateOnly {
		exists = "every key exists on its card; these are the SHA-256 of their public keys:"
	}
	m.console.Err("%s", exists)
	for _, k := range m.made.Keys {
		id := "public key SHA-256 " + k.Pin
		if k.Fingerprint != "" {
			id = "fingerprint " + k.Fingerprint + ", " + id
		}
		m.console.Err("  key %s, on the card %s, %s: %s", jsonset.EscapeExact(k.Label), jsonset.EscapeExact(k.Card), companyKind(k.Purpose), id)
	}
	m.console.Err("nothing is signed yet")
	if err := m.stands(); err != nil {
		return err
	}
	var typed []byte
	err := guardMake("question to the person", func() (e error) { typed, e = m.in.Prompts.Fingerprints(m.ctx, slices.Clone(m.made.Keys)); return e })
	if err == nil {
		err = m.ctx.Err()
	}
	switch {
	case err != nil:
		return ownErr(err, "the answer to the fingerprints was not read: the question was interrupted or it failed, so nothing was signed")
	case string(typed) != "yes":
		return ownf("the fingerprints were not confirmed with yes, so nothing was signed")
	}
	return nil
}
