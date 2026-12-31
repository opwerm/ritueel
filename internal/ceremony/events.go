package ceremony

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what a run tells a program about its work, beside the text for a person: the list of what the plan does,
// and then each line of the list as it begins, waits for a touch and is done. The list comes from the plan alone, so it
// is known before a card is asked. An event holds codes and names of the bundle, and never a sentence, a serial number,
// a fingerprint, a user ID, a path or a secret.
//
// The birth of main keys, the adoption of a root card, every change of a key, the birth of a certificate root and the
// signature of an intermediate tell events. The first apply, the adoption of an old key, the set-up of a card, the load of
// an encryption key, the answer to a request for card secrets and the other ceremonies of a company tell none.

// EventKind says what an [Event] tells.
type EventKind string

const (
	// EventList is the first event, right after the person confirmed the plan: Lines holds every line.
	EventList EventKind = "list"
	// EventLineBegins is the begin of the work of a line.
	EventLineBegins EventKind = "line-begins"
	// EventLineDone is the end of the work of a line. A line that is done is not begun again.
	EventLineDone EventKind = "line-done"
	// EventTouchWaits is a card that waits for a touch.
	EventTouchWaits EventKind = "touch-waits"
	// EventTouchDone is the end of that wait: the card did its work.
	EventTouchDone EventKind = "touch-done"
	// EventStopped is the last event of a run that did not end well. It says where the run was, and not why.
	EventStopped EventKind = "stopped"
)

// Event is one thing that a run tells.
type Event struct {
	Kind EventKind
	// Lines is the whole list, in [EventList] only.
	Lines []Line
	// Line is the place in the list of the line that the event is about, from 1. It is 0 in the list itself, and in a
	// stop between two lines, as at a question to the person.
	Line int
	// Touch is the number of the touch in its line, from 1. In a stop it is the touch that the card still waited for,
	// and 0 when it waited for none.
	Touch int64
	// Maybe is true for a wait that the plan does not count, because only the card knows whether it asks for a touch.
	// Its Touch is 0.
	Maybe bool
}

// LineCode says what a line does. The codes are stable: a program holds its own words for each.
type LineCode string

// The lines at a root card that gets a main key.
const (
	LineCheckManagementKey LineCode = files.StepCheckManagementKey
	LineDeleteHalfBorn     LineCode = files.StepDeleteHalfBorn
	LineWritePlaceholder   LineCode = files.StepWritePlaceholder
	LineMakeKey            LineCode = files.StepMakeKey
)

// The lines of the adoption of a root card. The check of its management key has the code of [LineCheckManagementKey].
const (
	LineSealCardSecrets  LineCode = "seal-card-secrets"
	LineSetPUK           LineCode = StepSetPUK
	LineSetManagementKey LineCode = StepSetManagementKey
	LineOTPOff           LineCode = StepOTPOff
)

// The lines that make and seal other keys.
const (
	LineMakeSubkey        LineCode = "make-subkey"
	LineMakeEncryptionKey LineCode = "make-encryption-key"
	LineSealBackup        LineCode = "seal-backup"
)

// The lines of signatures.
const (
	// LineSignOwnCertificate is a new root key that signs its own certificate.
	LineSignOwnCertificate LineCode = "sign-own-certificate"
	// LineSignRootList is a root key that signs the list of the roots.
	LineSignRootList LineCode = "sign-root-list"
	// LineSignCertificate is a root key that signs the certificate of the service Subject, with everything that the same
	// ceremony renews of the root.
	LineSignCertificate LineCode = "sign-certificate"
	// LineSignOwnNames is a new main key that signs its user IDs.
	LineSignOwnNames LineCode = "sign-own-names"
	// LineSignEndNotices is a new main key that signs its revocations, which are kept for later.
	LineSignEndNotices LineCode = "sign-end-notices"
	// LineCertifyKey is a main key that certifies the main key Subject.
	LineCertifyKey LineCode = "certify-key"
	// LineRenewCertification is a main key that certifies the main key Subject again.
	LineRenewCertification LineCode = "renew-certification"
	// LineConfirmSubkey is the signature of a new subkey itself, on the day-to-day card.
	LineConfirmSubkey LineCode = "confirm-subkey"
	// LineExtendKey is a main key that signs its user IDs again with a later end.
	LineExtendKey LineCode = "extend-key"
	// LineBindSubkey is a main key that binds the new subkey of the delegation Subject.
	LineBindSubkey LineCode = "bind-subkey"
	// LineBindEncryptionKey is a main key that binds its new encryption key.
	LineBindEncryptionKey LineCode = "bind-encryption-key"
	// LineRenewSubkey is a main key that binds the subkey of the delegation Subject again with a later end.
	LineRenewSubkey LineCode = "renew-subkey"
	// LineRenewEncryptionKey is a main key that binds its encryption key again with a later end.
	LineRenewEncryptionKey LineCode = "renew-encryption-key"
	// LineRevokeSubkey is a main key that revokes the subkey of the delegation Subject. Subject is empty for a subkey that no
	// delegation of the bundle was made for, and such subkeys that follow each other are one line.
	LineRevokeSubkey LineCode = "revoke-subkey"
)

// Line is one line of the list of a run.
type Line struct {
	Code LineCode
	// Card is the name of the card file of the card that does the work, empty for work on the computer, as a signature
	// by a key file is.
	Card string
	// Key is the label of the main key that the line makes or that signs, or that the subkey of the line belongs to. It
	// is empty in the adoption of a root card.
	Key string
	// Subject is what the line is about beside Key: the label of the certified key, or the name of a delegation.
	Subject string
	// First and Last are the numbers of the first and the last signature of the line in the plan, 0 for a line that
	// signs nothing.
	First, Last int64
	// Touches is the number of touches that the plan counts for the line. Fewer are asked for when a card turns out to
	// have a part of the work done already.
	Touches int64
}

// Lines is what the run of the plan does, in its order. It is nil for a plan whose run tells no events.
func (p *PlanOut) Lines() []Line {
	switch {
	case p.BearsMainKeys():
		return p.mainKeyLines()
	case p.AdoptsCard():
		return p.rootCardLines()
	case p.ChangesKey():
		return p.changeLines()
	case p.BearsCompanyBirth():
		return p.companyLines()
	case p.SignsIntermediate():
		// every signature of the plan is made by the one card
		return []Line{{Code: LineSignCertificate, Card: p.Plan.Renewal.Card, Subject: p.Plan.Intermediate.Stem,
			First: 1, Last: p.Plan.Touches, Touches: p.Plan.Touches}}
	}
	return nil
}

// companyLines are the lines of the birth of a certificate root. A birth with backup recovery keys or with a GPG half has no
// list yet. The management keys of both cards are checked first, then each card gets its key, and the keys sign.
func (p *PlanOut) companyLines() []Line {
	b := p.CompanyBirth
	if !b.CertificateOnly || slices.ContainsFunc(b.Keys, func(k files.CompanyKeyPlan) bool { return k.Slots.BackupRecovery != "" }) {
		return nil
	}
	var out []Line
	steps := func(k files.CompanyKeyPlan, codes ...LineCode) {
		for _, step := range k.CardSteps {
			if slices.Contains(codes, LineCode(step)) {
				out = append(out, Line{Code: LineCode(step), Card: k.Card, Key: k.Label, Touches: 1})
			}
		}
	}
	for _, k := range b.Keys {
		steps(k, LineCheckManagementKey)
	}
	cards := map[string]string{}
	for _, k := range b.Keys {
		cards[k.Label] = k.Card
	}
	// the keys are born in the order of the births of the plan
	for n, birth := range p.Births {
		if i := slices.IndexFunc(b.Keys, func(k files.CompanyKeyPlan) bool { return k.Label == birth.Label }); i >= 0 &&
			(n == 0 || p.Births[n-1].Label != birth.Label) {
			steps(b.Keys[i], LineDeleteHalfBorn, LineWritePlaceholder, LineMakeKey)
		}
	}
	for _, s := range p.CompanySignatures {
		l := Line{Code: LineSignOwnCertificate, Card: cards[s.Key], Key: s.Key, First: s.N}
		switch s.Kind {
		case kindRootRemoval:
			l.Code = LineSignEndNotices
		case kindRootList:
			l.Code = LineSignRootList
		}
		out = addSignature(out, l, true)
	}
	return out
}

// mainKeyLines are the lines of a birth of main keys. Every management key is checked, and every key of a stopped birth
// deleted, before the first new key is made.
func (p *PlanOut) mainKeyLines() []Line {
	b := p.MainKeyBirth
	var out []Line
	steps := func(k files.MainKeyPlan, codes ...LineCode) {
		for _, code := range codes {
			if slices.Contains(k.CardSteps, string(code)) {
				out = append(out, Line{Code: code, Card: k.Card, Key: k.Label, Touches: 1})
			}
		}
	}
	for _, code := range []LineCode{LineCheckManagementKey, LineDeleteHalfBorn} {
		for _, k := range b.Keys {
			steps(k, code)
		}
	}
	// the adopted key has no card: it signs from its key file
	cards := map[string]string{}
	if c := b.Certifier; c != nil {
		cards[c.Label] = c.Card
	}
	for _, k := range b.Keys {
		steps(k, LineWritePlaceholder, LineMakeKey)
		cards[k.Label] = k.Card
	}
	for _, s := range p.MainKeySignatures {
		l := Line{Code: LineSignOwnNames, Card: cards[s.Key], Key: s.Key, First: s.N}
		switch s.Kind {
		case kindPrimaryRevocation:
			l.Code = LineSignEndNotices
		case kindOpenPGPVouch:
			l.Code, l.Subject = LineCertifyKey, labelOfUserID(s.Subject)
		}
		out = addSignature(out, l, l.Card != "")
	}
	return out
}

// rootCardLines are the lines of the adoption of a root card. One that finishes a stopped adoption seals nothing.
func (p *PlanOut) rootCardLines() []Line {
	card := p.CardAdoption.Card
	var out []Line
	if p.CardAdoption.Finishes == nil {
		out = append(out, Line{Code: LineSealCardSecrets, Card: card})
	}
	return append(out,
		Line{Code: LineSetPUK, Card: card},
		Line{Code: LineSetManagementKey, Card: card},
		Line{Code: LineCheckManagementKey, Card: card, Touches: 1},
		Line{Code: LineOTPOff, Card: card})
}

// changeLines are the lines of a change of a key: the keys that are made, the signatures, and the backup.
func (p *PlanOut) changeLines() []Line {
	key, root := p.changeKey().label, p.signingCard()
	var out []Line
	var born []PlanSubkey
	if p.Binds() {
		born = p.Bindings.born()
	}
	for _, s := range born {
		out = append(out, Line{Code: LineMakeSubkey, Card: s.Card, Key: key, Subject: s.Delegation})
	}
	newBackup := p.MakesEncryptionKey() && p.EncryptionKey.Finishes == nil
	if newBackup {
		out = append(out, Line{Code: LineMakeEncryptionKey, Key: key})
	}
	confirmed, revoked := 0, 0
	for _, s := range p.BindSignatures {
		l := Line{Card: root, Key: key, Subject: s.Subject, First: s.N}
		touch := root != ""
		switch s.Kind {
		case files.KindSubkeyBackSignature:
			l.Code = LineConfirmSubkey
			if confirmed < len(born) && confirmed < len(p.CardBirths) {
				l.Card, touch = born[confirmed].Card, p.CardBirths[confirmed].Touch != wanted.TouchOff
			}
			confirmed++
		case files.KindPrimarySelfSignature:
			l.Code, l.Subject = LineExtendKey, ""
		case files.KindSubkeyBinding:
			l.Code, l.Subject = p.bindingLine(s.Subject)
		case kindOpenPGPVouch:
			l.Code, l.Subject = LineRenewCertification, labelOfUserID(s.Subject)
		case files.KindSubkeyRevocation:
			// the plan names the subkey by its fingerprint
			l.Code, l.Subject = LineRevokeSubkey, ""
			if r := p.revocations(); r != nil && revoked < len(r.Subkeys) {
				l.Subject = r.Subkeys[revoked].Delegation
			}
			revoked++
		}
		out = addSignature(out, l, touch)
	}
	if newBackup {
		out = append(out, Line{Code: LineSealBackup, Key: key})
	}
	return out
}

// bindingLine is the code and the subject of a binding with the subject that the plan gives it.
func (p *PlanOut) bindingLine(subject string) (LineCode, string) {
	switch {
	case p.MakesEncryptionKey():
		return LineBindEncryptionKey, ""
	case !p.Renews():
		return LineBindSubkey, subject
	case strings.HasSuffix(subject, files.EncryptionObjectSuffix):
		return LineRenewEncryptionKey, ""
	}
	return LineRenewSubkey, subject[strings.LastIndex(subject, "/")+1:]
}

// signingCard is the name of the root card that signs the plan of a change, empty when a key file signs it.
func (p *PlanOut) signingCard() string {
	var c *files.RootSigner
	switch {
	case p.Binds():
		c = p.Bindings.RootCard
	case p.MakesEncryptionKey():
		c = p.EncryptionKey.RootCard
	case p.ChangesSubkeys():
		c = p.revocations().RootCard
	case p.Renews():
		return cardFileName(p.Wanted)
	}
	if c == nil {
		return ""
	}
	return c.Card
}

// labelOfUserID is the label in the subject of a signature on a user ID, as [userIDWord] makes it.
func labelOfUserID(subject string) string {
	label, _, _ := strings.Cut(subject, "/")
	return label
}

// addSignature adds the signature l.First to the list. It joins the line before it when that one does the same.
func addSignature(out []Line, l Line, touch bool) []Line {
	l.Last = l.First
	if touch {
		l.Touches = 1
	}
	if n := len(out) - 1; n >= 0 {
		was := &out[n]
		if was.Last == l.First-1 && was.Code == l.Code && was.Card == l.Card && was.Key == l.Key && was.Subject == l.Subject {
			was.Last = l.Last
			was.Touches += l.Touches
			return out
		}
	}
	return append(out, l)
}

// lineTeller tells the events of one run. The code of a run says what it does, and the teller finds the line of the
// list. All its methods do nothing on a nil teller, which is a run that nobody listens to.
type lineTeller struct {
	to    func(Event)
	lines []Line
	ended []bool
	// at is the place of the line that is under way, from 1, and 0 for none.
	at int
	// touch counts the touches that the line asked for. waiting is true while a card waits, and maybe while it may.
	touch          int64
	waiting, maybe bool
	// signatures is the number of signatures of the plan that were made and counted.
	signatures int64
}

// startTelling tells the list and returns the teller, nil when nobody listens or the run has no lines.
func startTelling(to func(Event), lines []Line) *lineTeller {
	if to == nil || len(lines) == 0 {
		return nil
	}
	t := &lineTeller{to: to, lines: lines, ended: make([]bool, len(lines))}
	t.say(Event{Kind: EventList, Lines: slices.Clone(lines)})
	return t
}

// say gives the listener one event. A listener that panics does not stop a run that may have a card half done.
func (t *lineTeller) say(e Event) {
	defer func() { _ = recover() }()
	t.to(e)
}

// begin starts the first line with the code and the card that is not done. It does nothing when that line is under way.
func (t *lineTeller) begin(code LineCode, card string) {
	t.beginWhere(func(l Line) bool { return l.Code == code && l.Card == card })
}

// sign starts the line of the signature that comes next, unless it is under way.
func (t *lineTeller) sign() {
	if t == nil {
		return
	}
	n := t.signatures + 1
	t.beginWhere(func(l Line) bool { return l.First <= n && n <= l.Last })
}

func (t *lineTeller) beginWhere(is func(Line) bool) {
	if t == nil || t.at > 0 && is(t.lines[t.at-1]) {
		return
	}
	for i, l := range t.lines {
		if !t.ended[i] && is(l) {
			t.at, t.touch, t.waiting, t.maybe = i+1, 0, false, false
			t.say(Event{Kind: EventLineBegins, Line: t.at})
			return
		}
	}
}

// waits says that the card waits for the next touch of the line.
func (t *lineTeller) waits() {
	if t == nil || t.at == 0 {
		return
	}
	t.touch++
	t.waiting, t.maybe = true, false
	t.say(Event{Kind: EventTouchWaits, Line: t.at, Touch: t.touch})
}

// mayWait says that the card may wait for a touch that the plan does not count.
func (t *lineTeller) mayWait() {
	if t == nil || t.at == 0 {
		return
	}
	t.waiting, t.maybe = true, true
	t.say(Event{Kind: EventTouchWaits, Line: t.at, Maybe: true})
}

// touched says that the wait has ended well. It does nothing when no card waits.
func (t *lineTeller) touched() {
	if t == nil || !t.waiting {
		return
	}
	t.waiting = false
	t.say(Event{Kind: EventTouchDone, Line: t.at, Touch: t.openTouch(), Maybe: t.maybe})
}

func (t *lineTeller) openTouch() int64 {
	if t.maybe {
		return 0
	}
	return t.touch
}

// counted notes a signature that was made and whose line stands in the journal.
func (t *lineTeller) counted() {
	if t != nil {
		t.signatures++
	}
}

// full ends the line when all its signatures are counted.
func (t *lineTeller) full() {
	if t != nil && t.at > 0 && t.lines[t.at-1].Last > 0 && t.signatures >= t.lines[t.at-1].Last {
		t.done()
	}
}

// done ends the line that is under way.
func (t *lineTeller) done() {
	if t == nil || t.at == 0 {
		return
	}
	at := t.at
	t.ended[at-1], t.at, t.waiting = true, 0, false
	t.say(Event{Kind: EventLineDone, Line: at})
}

// stopped tells where the run was when it stopped.
func (t *lineTeller) stopped() {
	if t == nil {
		return
	}
	e := Event{Kind: EventStopped, Line: t.at}
	if t.waiting {
		e.Touch, e.Maybe = t.openTouch(), t.maybe
	}
	t.say(e)
}

// accepted is the end of every confirmation of a plan: its time is taken, and the list is told.
func (r *run) accepted() error {
	if err := r.stampConfirmed(); err != nil {
		return err
	}
	r.tell = startTelling(r.in.Events, r.plan.Lines())
	return nil
}
