package publish

import (
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
)

// This file turns what a person says about the keys that were found into one plan (record 0021, rules 11 to 13). It signs
// nothing: the ceremony that adds and ends the keys of a Plan is in internal/ceremony, in a process that talks to no server.
// It gets the keys to add from FoundBytes.

// Say is what the person said about one day-to-day key.
type Say string

// The answers.
const (
	// SayUnused is "I do not use it any more": the key is ended as superseded.
	SayUnused Say = "unused"
	// SayLost is "It is lost or stolen": the key is ended as compromised.
	SayLost Say = "lost"
	// SayMine and SayNotMine answer whether the person made a key that their own copy lacks.
	SayMine    Say = "mine"
	SayNotMine Say = "not-mine"
)

// Choice is one answer about one key.
type Choice struct {
	Fingerprint string
	Say         Say
}

// Ending is a day-to-day key that its main key has to end. A key is ended and never removed (rule 12).
type Ending struct {
	Main        *Key
	Fingerprint string
	Reason      openpgp.Reason
}

// Plan is all answers together. Nothing is in it that the person did not say (rule 11).
type Plan struct {
	// End are the keys to end, and Add the keys that the person made and that their own copy lacks.
	End []Ending
	Add []Found
	// Stolen are the main keys under which there is a key that the person did not make, so somebody else can use them. Such a
	// main key has no entry in End or Add: the plan for a stolen main key ends all under it.
	Stolen []*Key
	// Open are the keys that are still valid and about which the person said nothing.
	Open []Found
}

// The answers that make no plan.
var (
	ErrSay        = errors.New("this is not an answer that ritueel knows")
	ErrNoSuchKey  = errors.New("no key with that fingerprint was found")
	ErrEnded      = errors.New("that key has ended already")
	ErrTwoAnswers = errors.New("there are two answers about one key that do not go together")
	ErrOwnCopy    = errors.New("that key is in your own copy, so nothing is asked about who made it")
	ErrMineFirst  = errors.New("your own copy does not have that key: say first whether you made it")
)

// answers are what was said about one key.
type answers struct {
	end           openpgp.Reason
	mine, notMine bool
}

func (a answers) ends() bool { return a.end != (openpgp.Reason{}) }

// Decide makes the one plan from the keys that were found and what the person said about them.
func Decide(found []Found, said []Choice) (Plan, error) {
	all, err := gather(said)
	if err != nil {
		return Plan{}, err
	}
	for _, c := range said { // in the order of the answers, so that the same ones give the same error
		if err := fits(found, c.Fingerprint, all[c.Fingerprint]); err != nil {
			return Plan{}, fmt.Errorf("%w: %s", err, jsonset.Escape(c.Fingerprint))
		}
	}
	var p Plan
	for _, f := range found {
		if all[f.Fingerprint].notMine && !slices.Contains(p.Stolen, f.Main) {
			p.Stolen = append(p.Stolen, f.Main)
		}
	}
	for _, f := range found {
		a := all[f.Fingerprint]
		if slices.Contains(p.Stolen, f.Main) {
			continue
		}
		if a.mine {
			p.Add = append(p.Add, f)
		}
		switch {
		case a.ends():
			p.End = append(p.End, Ending{Main: f.Main, Fingerprint: f.Fingerprint, Reason: a.end})
		case !a.mine && f.Group != AlreadyEnded:
			p.Open = append(p.Open, f)
		}
	}
	return p, nil
}

// gather joins the answers by key. Saying the same twice is one answer.
func gather(said []Choice) (map[string]answers, error) {
	all := map[string]answers{}
	for _, c := range said {
		a := all[c.Fingerprint]
		switch c.Say {
		case SayUnused, SayLost:
			reason := openpgp.Superseded
			if c.Say == SayLost {
				reason = openpgp.Compromised
			}
			if a.ends() && a.end != reason {
				return nil, ErrTwoAnswers
			}
			a.end = reason
		case SayMine:
			a.mine = true
		case SayNotMine:
			a.notMine = true
		default:
			return nil, ErrSay
		}
		if a.notMine && (a.mine || a.ends()) {
			return nil, ErrTwoAnswers
		}
		all[c.Fingerprint] = a
	}
	return all, nil
}

// fits holds the answers about one key to what was found of it.
func fits(found []Found, fingerprint string, a answers) error {
	known := false
	for _, f := range found {
		if f.Fingerprint != fingerprint {
			continue
		}
		known = true
		switch {
		case (a.mine || a.notMine) && f.Own:
			return ErrOwnCopy
		case a.ends() && f.Group == AlreadyEnded:
			return ErrEnded
		case a.ends() && !f.Own && !a.mine:
			return ErrMineFirst
		}
	}
	if !known {
		return ErrNoSuchKey
	}
	return nil
}
