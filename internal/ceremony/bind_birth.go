package ceremony

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of the plan of a ceremony that binds subkeys for a key that a card makes in that ceremony: the birth, the slot it takes and what
// may already be in that slot. The plan opens no card (record 0005, rule 7). The run of such a plan is in change_card.go.

// ReasonTwoCards is a bundle whose wanted files ask for keys to be made on more than one card: one ceremony works with one card (exit code 3).
const ReasonTwoCards = "two-cards"

const (
	// sigTypeBackSignature is the type of the signature by which a new subkey says that it belongs to the primary.
	sigTypeBackSignature = 0x19
	// birthAlgorithm is the algorithm of every key that a card makes.
	birthAlgorithm = "ECDSA P-384"
	// birthPurposePrefix and the capability are the purpose of a birth.
	birthPurposePrefix = "openpgp-"
)

// The slots of the OpenPGP application of a card, as the place of a birth names them after the serial.
var birthSlots = map[string]string{"sign": "signature", "authenticate": "authentication"}

// CardBirth is one key that a card makes in the ceremony, as the member births of the plan lists it.
type CardBirth struct {
	// Label is the label of the adopted key, and Purpose openpgp-sign or openpgp-authenticate.
	Label   string `json:"label"`
	Purpose string `json:"purpose"`
	// Store is openpgp-card, and Place the serial of the card, a slash and the slot: signature or authentication.
	Store string `json:"store"`
	Place string `json:"place"`
	// Algorithm is ECDSA P-384, CreationTime the ceremony time, and Touch on, off or cached.
	Algorithm    string `json:"algorithm"`
	CreationTime string `json:"creation_time"`
	Touch        string `json:"touch"`
	// Destroys are the keys that closed attempts made in this place and that were never bound, each with its attempt. A run destroys such a key.
	Destroys []OldKey `json:"destroys,omitempty"`
	// Unjournaled are the closed attempts that planned a key in this place and have no line of it in their journal of births. A key of such an attempt may
	// be in the slot; a run destroys a key there that shows no fingerprint of its own.
	Unjournaled []string `json:"unjournaled,omitempty"`
}

// OldKey is a key that a closed attempt made and that was never bound: the name of its ceremony and the digest of its public key.
type OldKey struct {
	Ceremony        string `json:"ceremony"`
	PublicKeySHA256 string `json:"public_key_sha256"`
}

// MakesKeys reports whether the plan that this Found makes has a card make a key.
func (f *Found) MakesKeys() bool {
	if f == nil {
		return false
	}
	for _, b := range f.binds {
		if b.birth != nil {
			return true
		}
	}
	return false
}

// MakesKeys reports whether the plan has a card make a key under the adopted key.
func (p *PlanOut) MakesKeys() bool { return p != nil && len(p.CardBirths) > 0 }

// cardBirth is what Find knows of the birth of one delegation: the slot, and what closed attempts left in it.
type cardBirth struct {
	place       string
	destroys    []OldKey
	unjournaled []string
}

// findBirth is the birth of the delegation d, which has the member touch and no request, on its card: what the closed attempts of the bundle say of the
// slot. chain are the records of the history in their order. A closed attempt with no line of its key counts only while no ceremony after it, completed
// or closed, bore a key in that place: such a birth took the slot, so a key that the attempt may have left there is gone.
func findBirth(fsys fsx.FS, card *wanted.Card, facts *personalstate.Facts, chain []history.CeremonyInfo, bound map[string]bool, d *wanted.Delegation) (*cardBirth, error) {
	if birthSlots[d.Capability] == "" {
		return nil, errors.New("a card makes no key with the capability of a delegation, so no plan is made")
	}
	b := &cardBirth{place: card.SerialKey() + "/" + birthSlots[d.Capability]}
	superseded, err := closedBeforeBirth(fsys, chain, b.place)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, closed := range facts.Closed {
		planned, lines, err := closedBirths(fsys, closed.Ceremony, b.place)
		if err != nil {
			return nil, fmt.Errorf("the closed ceremony %s cannot be read, so what stands in a slot of a card is not known; nothing was written: %w", jsonset.EscapeExact(closed.Ceremony), err)
		}
		for _, digest := range lines {
			if !bound[digest] && !seen[digest] {
				seen[digest] = true
				b.destroys = append(b.destroys, OldKey{Ceremony: closed.Ceremony, PublicKeySHA256: digest})
			}
		}
		if len(lines) > 0 {
			b.unjournaled = nil
		}
		if planned && len(lines) == 0 && i >= superseded {
			b.unjournaled = append(b.unjournaled, closed.Ceremony)
		}
	}
	return b, nil
}

// refuseKeyOfRequest refuses a birth that would destroy the key of a request that stands under another name: the folder requests/<name>/ is bound with no new
// key by the delegation of its name. A request whose subkey cannot be read is no reason to keep a key, since nothing can bind it.
func refuseKeyOfRequest(fsys fsx.FS, requests []string, d *wanted.Delegation, b *cardBirth) error {
	if len(b.destroys) == 0 {
		return nil
	}
	for _, name := range requests {
		file, err := fsx.ReadFile(fsys, "requests/"+name+"/"+name+"."+handoff.FileSubkey)
		if err != nil {
			continue
		}
		pkt, _, err := openpgp.SplitSubkeyFile(file, handoff.MaxPrimaries)
		if err != nil {
			continue
		}
		held, err := boundKeys(pkt)
		if err != nil {
			continue
		}
		for _, old := range b.destroys {
			if held[old.PublicKeySHA256] {
				shown := jsonset.EscapeExact(name)
				return refused(ReasonSlotOccupied, "the new key for the delegation %s would destroy the key of the request requests/%s, which is finished and can still be bound: name the delegation %s, or move requests/%s out of the bundle when its key is not wanted; nothing was written",
					jsonset.EscapeExact(d.Name), shown, shown, shown)
			}
		}
	}
	return nil
}

// closedBeforeBirth is the number of closing records that stand in the chain before the last completed ceremony that bore a key in place, 0 when none did.
// The closed attempts of the facts are in the order of these records, and no ceremony starts while an attempt is open.
func closedBeforeBirth(fsys fsx.FS, chain []history.CeremonyInfo, place string) (int, error) {
	closes, before := 0, 0
	for _, c := range chain {
		switch {
		case c.Command == files.CommandClose:
			closes++
		case c.Command == files.CommandApply && c.Outcome == files.OutcomeCompleted:
			_, lines, err := closedBirths(fsys, c.Folder, place)
			if err != nil {
				return 0, fmt.Errorf("the ceremony %s cannot be read, so what stands in a slot of a card is not known; nothing was written: %w", jsonset.EscapeExact(c.Folder), err)
			}
			if len(lines) > 0 {
				before = closes
			}
		}
	}
	return before, nil
}

// closedBirths reads a ceremony that is closed or completed: whether its plan has a birth in place on a card, and the digests of the public keys that its journal of births
// lists for that place. A journal that is not there, and a last line that was cut, list nothing.
func closedBirths(fsys fsx.FS, ceremony, place string) (planned bool, digests []string, err error) {
	dir := historyDir + "/" + ceremony + "/"
	attempt, err := fsx.ReadFile(fsys, dir+files.AttemptFile)
	if err != nil {
		return false, nil, err
	}
	a, err := files.ReadAttempt(attempt)
	if err != nil {
		return false, nil, err
	}
	raw, err := fsx.ReadFile(fsys, dir+files.PlanFile)
	if err != nil {
		return false, nil, err
	}
	if files.Digest(raw) != a.PlanSHA256 {
		return false, nil, errors.New("the plan is not the plan that the attempt names")
	}
	plan, err := files.ReadPlan(raw)
	if err != nil {
		return false, nil, err
	}
	list, err := json.Marshal(plan.Births)
	if err != nil {
		return false, nil, err
	}
	var births []struct {
		Label   string `json:"label"`
		Purpose string `json:"purpose"`
		Store   string `json:"store"`
		Place   string `json:"place"`
	}
	if err := json.Unmarshal(list, &births); err != nil {
		return false, nil, errors.New("the births of the plan are not of the form that ritueel writes")
	}
	var label, purpose string // of the birth that the plan has in the place
	for _, x := range births {
		if x.Store == string(handoff.StoreOpenPGPCard) && x.Place == place {
			planned, label, purpose = true, x.Label, x.Purpose
		}
	}
	lines, _, err := fsx.ReadJournal(fsys, dir+files.BirthsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return planned, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	if len(lines) > files.MaxJournalLines {
		return false, nil, fmt.Errorf("the journal of births has more than %d lines", files.MaxJournalLines)
	}
	for _, l := range lines {
		line, err := files.ReadBirthLine(l)
		if err != nil {
			return false, nil, err
		}
		if line.Store != string(handoff.StoreOpenPGPCard) || line.Place != place {
			continue
		}
		if !planned || line.Label != label || line.Purpose != purpose {
			return false, nil, errors.New("the journal of births lists a key that the plan of the ceremony does not have in that slot")
		}
		digests = append(digests, line.PublicKeySHA256)
	}
	return planned, digests, nil
}

// addClosedBound adds to bound the keys of the certificates of the closed trust sets. A run that wrote its set and stopped made those bindings, so such a
// key counts as bound although no completed ceremony holds it. A set that was closed before the adoption has no such key, and may be of another primary.
func addClosedBound(fsys fsx.FS, key *personalstate.State, closed []personalstate.ClosedAttempt, bound map[string]bool) error {
	for _, c := range closed {
		if c.Set == "" || c.BeforeAdoption || c.Birth { // a birth binds no subkey
			continue
		}
		cert, err := key.ClosedCertificate(fsys, c)
		var keys map[string]bool
		if err == nil {
			keys, err = boundKeys(cert)
		}
		if err != nil {
			return fmt.Errorf("the closed trust set trust/%s cannot be read, so which keys were bound is not known; nothing was written: %w", jsonset.EscapeExact(c.Set), err)
		}
		maps.Copy(bound, keys)
	}
	return nil
}

// boundKeys are the digests of the public keys, as a birth journal gives them, of the subkeys of a certificate that are on P-384: the only keys that a card
// makes here.
func boundKeys(cert []byte) (map[string]bool, error) {
	const tagSubkey = 14
	out := map[string]bool{}
	r := packet.NewOpaqueReader(bytes.NewReader(cert))
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if p.Tag != tagSubkey {
			continue
		}
		var buf bytes.Buffer
		if err := p.Serialize(&buf); err != nil {
			return nil, err
		}
		sub, err := openpgp.ReadSubkey(buf.Bytes())
		if errors.Is(err, openpgp.ErrAlgorithm) {
			continue // a key of another algorithm, which no card made here
		}
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKIXPublicKey(sub.PublicKey())
		if err != nil {
			return nil, err
		}
		out[files.Digest(der)] = true
	}
}

// planBirth plans the subkey that a card makes for one delegation, the birth, the back signature that the new key makes and the binding. Both signatures
// are derived: they cover a key that does not exist yet, so the plan has no digest of their bytes (record 0005, rule 8).
func planBirth(b bindWanted, st *personalstate.State, t time.Time) (sub PlanSubkey, born CardBirth, back, binding BindSignature, err error) {
	ends, err := pki.AddMonths(t, pki.IntermediateValidityMonths)
	if err != nil {
		return sub, born, back, binding, fmt.Errorf("the end of a subkey cannot be computed: %w", err)
	}
	d := b.delegation
	sub = PlanSubkey{
		Delegation: d.Name, Request: d.Name, Store: string(handoff.StoreOpenPGPCard), Card: d.Card, Capability: d.Capability,
		Created: timeText(t), Ends: timeText(ends),
	}
	born = CardBirth{
		Label: st.Label, Purpose: birthPurposePrefix + d.Capability, Store: sub.Store, Place: b.birth.place, Algorithm: birthAlgorithm,
		CreationTime: timeText(t), Touch: d.Touch, Destroys: b.birth.destroys, Unjournaled: b.birth.unjournaled,
	}
	back = backSignature(sub.Request, t)
	binding = derivedBinding(sub, st.Fingerprint, t)
	return sub, born, back, binding, nil
}

// backSignature is the entry of the back signature of a new key; the new key signs, so the entry names no key.
func backSignature(subject string, t time.Time) BindSignature {
	return BindSignature{Kind: files.KindSubkeyBackSignature, Subject: subject, SigType: sigTypeBackSignature, NotBefore: timeText(t), Derived: true}
}

// derivedBinding is the entry of the binding of a key that the ceremony makes.
func derivedBinding(s PlanSubkey, primary string, t time.Time) BindSignature {
	return BindSignature{Kind: files.KindSubkeyBinding, Subject: s.Request, Key: primary, SigType: sigTypeSubkeyBinding, NotBefore: timeText(t), NotAfter: s.Ends, Derived: true}
}

// touchesOf is the number of touches that the back signatures of the births ask for. A card with the setting on or cached asks for one.
func touchesOf(births []CardBirth) int64 {
	var n int64
	for _, b := range births {
		if b.Touch != wanted.TouchOff {
			n++
		}
	}
	return n
}

// born are the subkeys of the plan that a card makes: those with no fingerprint.
func (b *Bindings) born() []PlanSubkey {
	var out []PlanSubkey
	for _, s := range b.Subkeys {
		if s.Fingerprint == "" {
			out = append(out, s)
		}
	}
	return out
}

// checkBirths holds the member births to the subkeys that a card makes: one birth for each, in their order, all on one card and each in its own slot.
func (d *bindPlanDoc) checkBirths() error {
	b := d.Bindings
	born := b.born()
	switch {
	case len(d.Births) != len(born):
		return errors.New("births has not one entry for each subkey without a fingerprint")
	case d.Touches != touchesOf(d.Births):
		return errors.New("touches is not the number of births that ask for a touch")
	case len(born) == 0 && b.CardSerial != "":
		return errors.New("card_serial is only in a plan with births")
	case len(born) > 0 && (b.CardSerial == "" || wanted.SerialKey(b.CardSerial) != b.CardSerial):
		return errors.New("card_serial is not the serial of a card")
	}
	for i, x := range d.Births {
		s := born[i]
		slot := birthSlots[s.Capability]
		switch {
		case s.Card != born[0].Card:
			return errors.New("births are on two cards, and one ceremony works with one card")
		case x.Label != b.Label || x.Purpose != birthPurposePrefix+s.Capability:
			return fmt.Errorf("births[%d]: label or purpose", i+1)
		case x.Store != string(handoff.StoreOpenPGPCard):
			return fmt.Errorf("births[%d]: store is not openpgp-card", i+1)
		case x.Place != b.CardSerial+"/"+slot:
			return fmt.Errorf("births[%d]: place is not the slot of its capability on the card of the plan", i+1)
		case x.Algorithm != birthAlgorithm:
			return fmt.Errorf("births[%d]: algorithm is not %s", i+1, birthAlgorithm)
		case x.CreationTime != d.CeremonyTime:
			return fmt.Errorf("births[%d]: creation_time is not the ceremony time", i+1)
		case x.Touch != wanted.TouchOn && x.Touch != wanted.TouchOff && x.Touch != wanted.TouchCached:
			return fmt.Errorf("births[%d]: touch is not on, off or cached", i+1)
		}
		if err := checkLeftInSlot(x); err != nil {
			return fmt.Errorf("births[%d]: %w", i+1, err)
		}
	}
	return nil
}

// checkLeftInSlot judges what a birth says closed attempts left in its slot.
func checkLeftInSlot(x CardBirth) error {
	seen := map[string]bool{}
	for _, k := range x.Destroys {
		if !isCeremonyName(k.Ceremony) || !files.IsDigest(k.PublicKeySHA256) || seen[k.PublicKeySHA256] {
			return errors.New("destroys has an entry that is not a ceremony and the digest of a key, each key once")
		}
		seen[k.PublicKeySHA256] = true
	}
	for _, name := range x.Unjournaled {
		if !isCeremonyName(name) || seen[name] {
			return errors.New("unjournaled has an entry that is not the name of a ceremony, each once")
		}
		seen[name] = true
	}
	return nil
}

// isCeremonyName says whether s has the form of the name of a ceremony that applies: its time and the command.
func isCeremonyName(s string) bool {
	at, ok := strings.CutSuffix(s, "-"+files.CommandApply)
	if !ok {
		return false
	}
	t, err := time.Parse("20060102T150405Z", at)
	return err == nil && ceremonyName(t) == s
}

// touchWords says what the card asks for at each use of a key with this setting.
func touchWords(touch string) string {
	switch touch {
	case wanted.TouchOn:
		return "the card asks for a touch at each use"
	case wanted.TouchCached:
		return "the card asks for a touch, and for no other for a short time after it"
	}
	return "the card asks for no touch"
}

// birthWords are the lines of one subkey that a card makes: what is made, where, and what happens to the slot. The person confirms these lines, so every
// key that a run would destroy is said here.
func (p *PlanOut) birthWords(n int, s PlanSubkey, x CardBirth) []string {
	esc := jsonset.EscapeExact
	slot := birthSlots[s.Capability]
	lines := []string{
		fmt.Sprintf("subkey %d: a new key that the card %s makes, for the delegation %s, capability %s, made %s, ends %s", n, esc(s.Card), esc(s.Delegation), esc(s.Capability), esc(s.Created), esc(s.Ends)),
		fmt.Sprintf("subkey %d: %s, in the %s slot of the card with the serial %s", n, birthAlgorithm, slot, esc(p.Bindings.CardSerial)),
		fmt.Sprintf("subkey %d: touch %s: %s", n, esc(x.Touch), touchWords(x.Touch)),
	}
	if len(x.Destroys) == 0 && len(x.Unjournaled) == 0 {
		return append(lines, fmt.Sprintf("subkey %d: the %s slot must be empty; a run refuses a card that holds a key there", n, slot))
	}
	for _, k := range x.Destroys {
		lines = append(lines, fmt.Sprintf("subkey %d: DESTROYS a key: the closed attempt %s made it, it was never bound, and the digest of its public key is %s", n, esc(k.Ceremony), esc(k.PublicKeySHA256)))
	}
	for _, name := range x.Unjournaled {
		lines = append(lines, fmt.Sprintf("subkey %d: DESTROYS a key that shows no fingerprint of its own: a key of the closed attempt %s may be in the %s slot", n, esc(name), slot))
	}
	return append(lines,
		fmt.Sprintf("subkey %d: a run refuses any other key in the %s slot", n, slot),
		fmt.Sprintf("subkey %d: when you confirm, you agree that the keys named here are destroyed", n))
}
