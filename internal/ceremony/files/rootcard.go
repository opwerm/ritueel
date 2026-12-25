package files

import (
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The adoption of a root card: the one change of an apply that seals a new PUK and a new management key of a root card in the bundle and sets them on
// the card. Its plan and its record sign nothing and write no trust set. All of it is read only with [wanted.CardBornKeys].

const (
	// ChangeAdoptCard is the change of the adoption of a root card. Its object is cards/<name>, and it is the only change of its plan and record.
	ChangeAdoptCard = "adopt-card"
	// RootCardPUKTries is the number of tries of the PUK that a root card needs left.
	RootCardPUKTries = 3
	// RootCardFirmware is the oldest firmware of a root card (record 0003, rule 13).
	RootCardFirmware = "5.7.4"
	// RootCardPINNotFactory is what the plan says the PIN of the card must be: not the factory value.
	RootCardPINNotFactory = "not-factory"
)

// CardAdoptionPlan is the member card_adoption of a plan. It holds no secret.
type CardAdoptionPlan struct {
	// Card is the name of the card file, without ".yaml", and Serial the serial of the card.
	Card   string `json:"card"`
	Serial string `json:"serial"`
	// Generation is the generation of the secrets, from 1, and Row the row of the card that is this bundle's.
	Generation int64 `json:"generation"`
	Row        int64 `json:"row"`
	// Writes is where the new sealed file is written, and "" when the adoption finishes Finishes.
	Writes string `json:"writes,omitempty"`
	// Finishes is the sealed file of a stopped adoption that this one finishes.
	Finishes *FileRef `json:"finishes,omitempty"`
	// GivesUp are the sealed files of stopped adoptions that this one gives up, in the order of their paths, each once. It is never beside
	// Finishes. The files stay in the bundle.
	GivesUp []FileRef `json:"gives_up,omitempty"`
	// Needs is what the card must be before anything is changed.
	Needs CardAdoptionNeeds `json:"needs"`
}

// CardAdoptionNeeds is what the run of an adoption needs of the card.
type CardAdoptionNeeds struct {
	PUKTries   int64    `json:"puk_tries"`
	PIN        string   `json:"pin"`
	Firmware   string   `json:"firmware"`
	EmptySlots []string `json:"empty_slots"`
}

// CardAdoption is the member card_adoption of the record of a completed adoption.
type CardAdoption struct {
	Card       string `json:"card"`
	Serial     string `json:"serial"`
	Firmware   string `json:"firmware"`
	Generation int64  `json:"generation"`
	Row        int64  `json:"row"`
}

// RootCardSlots are the four PIV slots of a row of a root card (record 0003, rule 3): 9a, 9c, 9d and 9e, then 82 to 95. It is nil for another number.
func RootCardSlots(row int64) []string {
	if row < 1 || row > wanted.LastRow {
		return nil
	}
	slots := []string{"9a", "9c", "9d", "9e"}
	for n := 0x82; n <= 0x95; n++ {
		slots = append(slots, strconv.FormatInt(int64(n), 16))
	}
	return slots[(row-1)*4 : row*4]
}

// NeedsOfRootCard is what the run of the adoption of a card needs when the bundle's keys are in the row.
func NeedsOfRootCard(row int64) CardAdoptionNeeds {
	return CardAdoptionNeeds{PUKTries: RootCardPUKTries, PIN: RootCardPINNotFactory, Firmware: RootCardFirmware, EmptySlots: RootCardSlots(row)}
}

// NewSealedCardPaths is where the new sealed file of the card is written: the digest of its bytes completes the name.
func NewSealedCardPaths(name string) string { return SealedCardsDir + "/" + name + "-*" + sealedSuffix }

// firmwareHolds reports whether text is a firmware version x.y.z that is not older than [RootCardFirmware].
func firmwareHolds(text string) bool {
	parse := func(s string) (v [3]int, ok bool) {
		parts := strings.Split(s, ".")
		if len(parts) != len(v) {
			return v, false
		}
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || n > 255 || strconv.Itoa(n) != p {
				return v, false
			}
			v[i] = n
		}
		return v, true
	}
	have, ok := parse(text)
	floor, _ := parse(RootCardFirmware)
	return ok && slices.Compare(have[:], floor[:]) >= 0
}

// refuseCardAdoptionOff refuses a member card_adoption while the switch is off, with the words of a member that no version knows.
func refuseCardAdoptionOff(present bool) error {
	if !present || wanted.CardBornKeys() {
		return nil
	}
	return strictjson.Unmarshal([]byte(`{"card_adoption":{}}`), &struct{}{}, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes})
}

// cardAdoptionObject reads the one change of an adoption and returns the name of its card.
func cardAdoptionObject(changes []any) (name string, ok bool) {
	object, ok := oneChange(changes, ChangeAdoptCard)
	if !ok {
		return "", false
	}
	name, ok = strings.CutPrefix(object, CardObjectPrefix)
	return name, ok && wanted.ValidName(name) == nil
}

// AdoptedCard is the name of the card of the record of an adoption of a root card, and ok is false for every other record. [ReadRecord] refuses a record
// that holds card_adoption and is not exactly one.
func (r *Record) AdoptedCard() (name string, ok bool) {
	if r.CardAdoption == nil {
		return "", false
	}
	return r.CardAdoption.Card, true
}

// cardNumbers checks the members that the plan and the record of an adoption share.
func (c checker) cardNumbers(serial string, generation, row int64) error {
	switch {
	case serial == "" || wanted.SerialKey(serial) != serial:
		return formatError(c.what, "card_adoption.serial", "is not a serial of 1 to %d digits without leading zeros", wanted.MaxSerialDigits)
	case generation < 1 || generation > MaxGeneration:
		return formatError(c.what, "card_adoption.generation", "is not a whole number from 1 to %d", MaxGeneration)
	case row < wanted.FirstBundleRow || row > wanted.LastRow:
		return formatError(c.what, "card_adoption.row", "is not a row from %d to %d", wanted.FirstBundleRow, wanted.LastRow)
	}
	return nil
}

// cardAdoptionRecord checks a record that holds the adoption of a root card: in applied, in card_adoption, or in both.
func (c checker) cardAdoptionRecord(data []byte, r *Record) error {
	a := r.CardAdoption
	switch {
	case r.Command != CommandApply || r.Outcome != OutcomeCompleted:
		return formatError(c.what, "card_adoption", "is only in a record of an apply that was completed")
	case a == nil:
		return c.missing("card_adoption")
	}
	if name, ok := cardAdoptionObject(r.Applied); !ok || name != a.Card {
		return formatError(c.what, "applied", "the adoption of a root card is the one change of its record, and its object is cards/<name> of card_adoption")
	}
	if err := c.refuseMembers(data, "is absent in the record of the adoption of a root card",
		"root", "root_reason", "trust_sequence", "births_sha256", "signatures_sha256", "signatures", "requests", "revocations"); err != nil {
		return err
	}
	if !firmwareHolds(a.Firmware) {
		return formatError(c.what, "card_adoption.firmware", "is not a version of the form x.y.z, %s or later", RootCardFirmware)
	}
	return c.cardNumbers(a.Serial, a.Generation, a.Row)
}

// cardAdoptionPlan checks the plan of the adoption of a root card.
func (c checker) cardAdoptionPlan(data []byte, p *Plan) error {
	a := p.CardAdoption
	if a == nil {
		return c.missing("card_adoption")
	}
	if name, ok := cardAdoptionObject(p.Applies); !ok || name != a.Card {
		return formatError(c.what, "applies", "a plan with card_adoption applies the one change %s of the card it names, and no other", ChangeAdoptCard)
	}
	if err := c.refuseMembers(data, "is absent in the plan of the adoption of a root card",
		"trust_sequence", "base_sequence", "root", "root_reason", "signatures", "births", "touches", "requests", "adoption", "bindings", "card_setup", "encryption_key", "card_load"); err != nil {
		return err
	}
	if err := c.cardNumbers(a.Serial, a.Generation, a.Row); err != nil {
		return err
	}
	want := NeedsOfRootCard(a.Row)
	if n := a.Needs; n.PUKTries != want.PUKTries || n.PIN != want.PIN || n.Firmware != want.Firmware || !slices.Equal(n.EmptySlots, want.EmptySlots) {
		return formatError(c.what, "card_adoption.needs", "is not what a root card needs for that row")
	}
	f := a.Finishes
	if a.GivesUp != nil && (len(a.GivesUp) == 0 || f != nil || a.Generation < 2) {
		return formatError(c.what, "card_adoption.gives_up", "is only in a plan of a new sealed file with a higher generation, and is not empty")
	}
	for i, g := range a.GivesUp {
		if err := c.digest("card_adoption.gives_up.sha256", g.SHA256, true); err != nil {
			return err
		}
		if !SealedCardFits(g, a.Card) || i > 0 && g.Path <= a.GivesUp[i-1].Path {
			return formatError(c.what, "card_adoption.gives_up", "are not the sealed files of the card with their digests, in the order of their paths, each once")
		}
	}
	if f == nil {
		if a.Writes != NewSealedCardPaths(a.Card) {
			return formatError(c.what, "card_adoption.writes", "is not the new sealed file of the card")
		}
		return nil
	}
	if a.Writes != "" {
		return formatError(c.what, "card_adoption.writes", "is absent in a plan that finishes a sealed file")
	}
	if err := c.digest("card_adoption.finishes.sha256", f.SHA256, true); err != nil {
		return err
	}
	if !SealedCardFits(*f, a.Card) {
		return formatError(c.what, "card_adoption.finishes.path", "is not the sealed file of the card with that digest")
	}
	return nil
}
