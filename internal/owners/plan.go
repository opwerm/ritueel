package owners

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// Plan is what a person agreed on and what is not finished yet (record 0028). It is no yes: every plan of a ceremony is
// shown and gets its own. What is done is never in it, because the bundle says that.
type Plan struct {
	// AgreedAt is when the person agreed on the result.
	AgreedAt time.Time
	// Bundle is the name of the folder of the bundle, without its path.
	Bundle string
	// Answers are the answers that the plan is made from: the goal, the places in words, and the names of the cards.
	Answers guide.Answers
	// FoundKeys is only in the plan of the change from "Keys we found": see [FoundKeysAnswers].
	FoundKeys []FoundKeys

	seen string
}

type planFile struct {
	Version  int           `json:"version"`
	AgreedAt string        `json:"agreed_at"`
	Bundle   string        `json:"bundle"`
	Answers  guide.Answers `json:"answers"`
	Found    []FoundKeys   `json:"found_keys,omitempty"`
}

// ReadPlan reads the plan of the owner that is not finished. The errors are those of [Store.Read].
func (s *Store) ReadPlan(o Owner) (*Plan, error) {
	place, err := s.ownerPlace(o)
	if err != nil {
		return nil, err
	}
	data, err := s.readFile(place, planName)
	if err != nil {
		return nil, err
	}
	return parsePlan(data)
}

func parsePlan(data []byte) (*Plan, error) {
	if err := readVersion(data); err != nil {
		return nil, err
	}
	var f planFile
	if err := strictjson.Unmarshal(data, &f, strictjson.Options{MaxBytes: maxFileSize}); err != nil {
		return nil, &Damaged{Why: "it is not a plan that ritueel wrote", Err: err}
	}
	at, err := time.Parse(time.RFC3339, f.AgreedAt)
	if err != nil || f.AgreedAt != at.UTC().Format(time.RFC3339) {
		return nil, &Damaged{Why: "it does not say when the plan was agreed"}
	}
	p := &Plan{AgreedAt: at.UTC(), Bundle: f.Bundle, Answers: f.Answers, FoundKeys: f.Found, seen: digest(data)}
	if err := p.check(); err != nil {
		return nil, &Damaged{Why: err.Error(), Err: err}
	}
	return p, nil
}

// SavePlan writes the plan in the folder of the owner. A plan that was not read from the file does not take the place of
// one that is there: that is [ErrChanged].
func (s *Store) SavePlan(o Owner, p *Plan) error {
	place, err := s.ownerPlace(o)
	if err != nil {
		return err
	}
	if err := p.check(); err != nil {
		return fmt.Errorf("the plan was not written: %w", err)
	}
	data, err := canonjson.Marshal(planFile{Version: Version, AgreedAt: p.AgreedAt.UTC().Format(time.RFC3339), Bundle: p.Bundle, Answers: p.Answers, Found: p.FoundKeys})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := s.replace(place, planName, data, p.seen); err != nil {
		return err
	}
	p.seen = digest(data)
	return nil
}

// DropPlan deletes the file of a plan that is finished, or that the person dropped. It deletes only the plan that was read
// or written before.
func (s *Store) DropPlan(o Owner, p *Plan) error {
	if p.seen == "" {
		return errors.New("this plan was never written")
	}
	place, err := s.ownerPlace(o)
	if err != nil {
		return err
	}
	if err := s.remove(place, planName, p.seen); err != nil {
		return err
	}
	p.seen = ""
	return nil
}

// Cards are the names of all cards of the plan, in the order in which they are used.
func (p *Plan) Cards() []string {
	n, err := guide.NameCards(p.Answers)
	if err != nil {
		return nil // check has refused such a plan
	}
	var out []string
	for _, l := range [][]string{n.Root, n.NewPair, {n.NewRoot}, n.Daily, n.NewDaily, n.Signing} {
		for _, name := range l {
			if name != "" {
				out = append(out, name)
			}
		}
	}
	return out
}

// check holds a plan to record 0028: answers that make a plan, and nothing that could be a serial number or a place.
func (p *Plan) check() error {
	if p.AgreedAt.IsZero() {
		return errors.New("it does not say when the plan was agreed")
	}
	if p.Bundle == "" || p.Bundle == "." || p.Bundle == ".." || len(p.Bundle) > 255 || !utf8.ValidString(p.Bundle) ||
		strings.Contains(p.Bundle, "/") || strings.ContainsFunc(p.Bundle, unicode.IsControl) {
		return errors.New("it does not name the folder of the keys")
	}
	a, n := p.Answers, p.Answers.Names
	// an answer that the goal does not ask for is read by nobody, so it is held to the form here
	words := []string{string(a.Goal), string(a.Key), string(a.Place), string(a.Below), string(a.NewPlace), string(a.Request), a.Lost, n.NewRoot}
	for _, l := range [][]string{n.Root, n.Daily, n.NewDaily, n.NewPair, n.Signing} {
		words = append(words, l...)
	}
	for _, w := range words {
		if w == "" {
			continue
		}
		if wanted.ValidName(w) != nil {
			return fmt.Errorf("%+q is not an answer that a plan can hold", w)
		}
		if looksLikeSerial(w) {
			return errSerial
		}
	}
	if a.Service != "" {
		if wanted.ValidName(a.Service) != nil {
			return fmt.Errorf("%+q is not an answer that a plan can hold", a.Service)
		}
		// the name that sluis gives a request ends in digits of its digest, which the goal held to the request before it wrote the plan
		service := a.Service
		if before, _, ok := guide.CutSluisName(service); ok && a.Request == guide.RequestSluis {
			service = before
		}
		if looksLikeSerial(service) {
			return errSerial
		}
	}
	if looksLikeSerial(p.Bundle) {
		return errSerial
	}
	if _, err := guide.PlanOf(a); err != nil {
		return fmt.Errorf("its answers make no plan: %w", err)
	}
	return checkFoundKeys(a.Goal, p.FoundKeys)
}

// minSerial is the fewest digits in a row that could be the serial number of a card. The names day-1 and root-2026 are fine.
const minSerial = 6

var errSerial = fmt.Errorf("a name in it has %d digits or more in a row, which could be the serial number of a card, and a plan holds none", minSerial)

func looksLikeSerial(name string) bool {
	row := 0
	for _, r := range name {
		if row++; r < '0' || r > '9' {
			row = 0
		}
		if row == minSerial {
			return true
		}
	}
	return false
}
