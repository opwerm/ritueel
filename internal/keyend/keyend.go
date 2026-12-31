// Package keyend judges whether an old root key may end on the day that the person named (record 0007, rules 5 and 8;
// record 0019, rules 13 to 15; docs/reference/transitions.md, "Retiring a root key"). It reads no file, asks no clock
// and ends nothing: the caller brings the facts and gets an answer with every obstacle at once.
//
// It is for a company's root and for a person's key. The caller lists what depends on the key as [Need] entries; this
// package knows only their kinds. What it is not told, or does not know, holds the key: a key that ends too late does no
// harm, and one that ends too early breaks what depends on it.
//
// A key that ends in good order is not a thief's key: an answer here is never a reason for a removal authorisation.
package keyend

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// The codes of the obstacles, those of docs/reference/transitions.md.
const (
	// LastRoot is that no other root key would stay that can sign.
	LastRoot = "last-root"
	// RootAbsent is that an active root key cannot sign the next root list, or that the key is not an active one.
	RootAbsent = "root-absent"
	// TargetRequired is that no active key replaces it and the holder did not say that the set gets smaller.
	TargetRequired = "target-required"
	// OverlapOpen is that the day is not over, or is not named.
	OverlapOpen = "overlap-open"
	// StillNeeded is that something depends on this key alone.
	StillNeeded = "still-needed"
)

// The kinds of things that depend on a root key.
const (
	// NeedIntermediate is an intermediate certificate, NeedSubkey a subkey of another machine or program, and NeedSSH the
	// key of an SSH CA. They are the types of a delegation.
	NeedIntermediate = "x509-intermediate"
	NeedSubkey       = "openpgp-subkey"
	NeedSSH          = "ssh-ca-key"
	// NeedSign, NeedAuthenticate and NeedEncrypt are what a person's primary carries.
	NeedSign         = "sign"
	NeedAuthenticate = "authenticate"
	NeedEncrypt      = "encrypt"
	// NeedTrustFile is a file of the trust set that is about this key.
	NeedTrustFile = "trust-file"
)

// MinLeft is how long what another key gave must still be valid when the old key ends.
const MinLeft = 30 * 24 * time.Hour

const primaryFix = "Bind a subkey for it under the new key with the next ritueel apply."

// fixes is what to do about each kind when no other key carries it.
var fixes = map[string]string{
	NeedIntermediate: "Bring a new request over the same key, and let another active root key sign it.",
	NeedSubkey:       "Bring a new request over the same key, and let another active root key bind the subkey.",
	NeedSSH:          "Let another active root key sign for the same SSH CA key.",
	NeedSign:         primaryFix,
	NeedAuthenticate: primaryFix,
	NeedEncrypt:      primaryFix,
	NeedTrustFile:    "Use a version of ritueel that knows this file.",
}

// NeedKinds are the kinds that this package knows, in the order of their names.
func NeedKinds() []string {
	out := make([]string, 0, len(fixes))
	for kind := range fixes {
		out = append(out, kind)
	}
	slices.Sort(out)
	return out
}

// Key is one active root key.
type Key struct {
	Label string
	// Signs is true when the key can sign the next root list. Why says what stops it when it is false.
	Signs bool
	Why   string
}

// Need is one thing that the key that ends has carried, or that every root key must carry.
type Need struct {
	Kind, Object string
	// By is the other active key that carries it too, and Until the end of what that key gave. By is empty when no other
	// key does. Serial is the serial of the certificate that By gave, in lower-case hexadecimal digits, when it is one.
	By     string
	Until  time.Time
	Serial string
	// Given is how many certificates that are still valid the key that ends gave for it, and GivenUntil the last end of
	// them. It is 0 for a thing that the key only has to carry.
	Given      int
	GivenUntil time.Time
	// Unknown says why it is not known whether another key carries it. It holds the key, whatever By says.
	Unknown string
	// Do is what the person can do, when that is not the usual thing for the kind.
	Do string
}

// Question is what [Judge] needs.
type Question struct {
	// Key is the label of the key that is to end, and Active are all active root keys, that one included.
	Key    string
	Active []Key
	// ReplacedBy is the active key that took its place, and Until the day that the person named for the end of the
	// overlap. Both are empty for a set that gets smaller.
	ReplacedBy string
	Until      time.Time
	// RetireOn and Reason are the day that the person moved the end to, with the reason. They stand in the place of Until.
	// With no ReplacedBy they are the word that the set gets smaller.
	RetireOn time.Time
	Reason   string
	// Needs is what depends on the key, and NeedsRead is true when all of it was read.
	Needs     []Need
	NeedsRead bool
	// CertificateRoot is true when the key has a root certificate that machines may trust.
	CertificateRoot bool
	Now             time.Time
}

// Obstacle is one reason why the key does not end now. Kind and Object are set for [StillNeeded] alone, and name the thing
// that depends on it.
type Obstacle struct {
	Code, Kind, Object string
	// Why is a sentence about what is so, and Do one about what the person can do.
	Why, Do string
}

// Answer is what [Judge] says.
type Answer struct {
	// Obstacles are all reasons why the key does not end now, in the order of the codes above.
	Obstacles []Obstacle
	// Unseen are the codes of what no program can know and the person has to check, also when the answer is yes. The
	// sentence of each is that of [UnseenText].
	Unseen []string
	judged bool
}

// UnseenMachineTrust is the code of the machines that trust the root certificate of the key alone (record 0019, rule 15).
// A plan holds the code and not the sentence, so that better words do not make a saved plan another one.
const UnseenMachineTrust = "machine-trust"

// UnseenText is the sentence of a code of [Answer.Unseen] for the key. ok is false for a code that this version does not know.
func UnseenText(code, key string) (text string, ok bool) {
	if code != UnseenMachineTrust {
		return "", false
	}
	return fmt.Sprintf("ritueel cannot see which machines still trust only the certificate of root key %s. "+
		"Give each of them the new root certificates before this key ends.", key), true
}

// MayEnd reports whether the key may end now. It is false for an answer that [Judge] did not make.
func (a Answer) MayEnd() bool { return a.judged && len(a.Obstacles) == 0 }

// Judge answers the question.
func Judge(q Question) Answer {
	a := Answer{judged: true}
	a.Obstacles = slices.Concat(q.keys(), q.target(), q.day(), q.needs())
	if q.CertificateRoot {
		a.Unseen = []string{UnseenMachineTrust}
	}
	return a
}

func (q Question) active(label string) (Key, bool) {
	i := slices.IndexFunc(q.Active, func(k Key) bool { return k.Label == label })
	if i < 0 {
		return Key{}, false
	}
	return q.Active[i], true
}

// keys finds the last key and the keys that cannot sign.
func (q Question) keys() (out []Obstacle) {
	stays := slices.ContainsFunc(q.Active, func(k Key) bool { return k.Label != q.Key && k.Signs })
	if !stays {
		out = append(out, Obstacle{Code: LastRoot, Why: fmt.Sprintf("No other active root key can sign when %s ends.", q.Key),
			Do: "Add a new root key first. The last one never ends."})
	}
	if _, ok := q.active(q.Key); !ok {
		out = append(out, Obstacle{Code: RootAbsent, Why: fmt.Sprintf("%s is not an active root key.", q.Key),
			Do: "Look at the root keys with ritueel status."})
	}
	seen := map[string]bool{}
	for _, k := range q.Active {
		switch {
		case seen[k.Label]:
			out = append(out, Obstacle{Code: RootAbsent, Why: fmt.Sprintf("The label %s stands twice among the active root keys.", k.Label),
				Do: "Run ritueel check history."})
		case !k.Signs && k.Label == q.Key:
			out = append(out, Obstacle{Code: RootAbsent, Why: fmt.Sprintf("%s cannot sign the next root list: %s.", k.Label, k.Why),
				Do: "A root key that cannot sign does not end this way. Revoke it instead."})
		case !k.Signs:
			out = append(out, Obstacle{Code: RootAbsent, Why: fmt.Sprintf("%s cannot sign the next root list: %s.", k.Label, k.Why),
				Do: "Every active root key signs when one ends. Renew this key, or revoke it when it is lost."})
		}
		seen[k.Label] = true
	}
	return out
}

// moved reports whether the person moved the day and said why.
func (q Question) moved() bool { return !q.RetireOn.IsZero() && strings.TrimSpace(q.Reason) != "" }

// target finds what takes the place of the key.
func (q Question) target() []Obstacle {
	refuse := func(why, do string) []Obstacle { return []Obstacle{{Code: TargetRequired, Why: why, Do: do}} }
	const name = "Name an active root key as the one that replaces it."
	if q.ReplacedBy == "" {
		if q.moved() {
			return nil
		}
		return refuse(fmt.Sprintf("No root key replaces %s.", q.Key),
			"Add a new root key that replaces it. When you want fewer root keys, write the day and the reason at this key.")
	}
	if q.ReplacedBy == q.Key {
		return refuse(fmt.Sprintf("%s cannot replace itself.", q.Key), name)
	}
	if _, ok := q.active(q.ReplacedBy); !ok {
		return refuse(fmt.Sprintf("%s is not an active root key, so it does not replace %s.", q.ReplacedBy, q.Key), name)
	}
	return nil
}

// over reports whether the day is over at the time now, in UTC, as the day of a person's key is.
func over(day, now time.Time) bool { return !now.Before(day.Add(24 * time.Hour)) }

// day finds a day that is not named or not over.
func (q Question) day() []Obstacle {
	refuse := func(why, do string) []Obstacle { return []Obstacle{{Code: OverlapOpen, Why: why, Do: do}} }
	day := q.Until
	switch {
	case q.Now.IsZero():
		return refuse("The time is not known.", "Set the clock of this computer.")
	case !q.RetireOn.IsZero() && !q.moved():
		return refuse(fmt.Sprintf("The day of %s was moved, and no reason is given.", q.Key), "Write the reason beside the new day.")
	case q.moved():
		day = q.RetireOn
	case q.ReplacedBy == "":
		return nil // target says it
	case day.IsZero():
		return refuse(fmt.Sprintf("There is no day on which %s ends.", q.Key), "Write the day at the key that replaces it.")
	}
	if !over(day, q.Now) {
		return refuse(fmt.Sprintf("The day of %s is %s, and it is not over.", q.Key, day.Format(time.DateOnly)),
			"Wait until that day is over in UTC. To end the key earlier, write an earlier day and the reason at this key.")
	}
	return nil
}

// needs finds what depends on the key alone.
func (q Question) needs() (out []Obstacle) {
	if !q.NeedsRead {
		out = append(out, Obstacle{Code: StillNeeded, Why: fmt.Sprintf("ritueel could not read everything that depends on %s.", q.Key),
			Do: "Run ritueel check history, and repair what it names."})
	}
	var given []Need // the need of each obstacle below, in their order
	for _, n := range q.Needs {
		why := q.missing(n)
		if why == "" {
			continue
		}
		do, known := fixes[n.Kind]
		switch {
		case !known:
			do = "Use a version of ritueel that knows this kind."
		case n.Do != "":
			do = n.Do
		}
		// Two certificates for one thing hold the key once: the person brings one request, or waits for the last end.
		at := slices.IndexFunc(given, func(g Need) bool { return n.Given > 0 && g.Given > 0 && g.Kind == n.Kind && g.Object == n.Object })
		if at < 0 {
			given, out = append(given, n), append(out, Obstacle{Code: StillNeeded, Kind: n.Kind, Object: n.Object, Why: why, Do: do})
			continue
		}
		g := &given[at]
		if g.Given += n.Given; n.GivenUntil.After(g.GivenUntil) {
			g.GivenUntil = n.GivenUntil
		}
		if o := &out[len(out)-len(given)+at]; !strings.Contains(o.Why, why) {
			o.Why += " " + why
		}
	}
	for i, g := range given {
		if g.Given > 1 {
			o := &out[len(out)-len(given)+i]
			o.Why += fmt.Sprintf(" %s signed %d certificates for it that are still valid, the last one until %s.", q.Key, g.Given, g.GivenUntil.UTC().Format(time.DateOnly))
		}
	}
	return out
}

// missing says why the thing still depends on the key, or "".
func (q Question) missing(n Need) string {
	what := fmt.Sprintf("%s (%s)", n.Object, n.Kind)
	if _, known := fixes[n.Kind]; !known {
		return what + " is of a kind that this version does not know."
	}
	if n.Unknown != "" {
		return fmt.Sprintf("It is not known whether %s needs %s: %s.", what, q.Key, n.Unknown)
	}
	k, active := q.active(n.By)
	switch {
	case n.By == "" || n.By == q.Key || !active || !k.Signs:
		return fmt.Sprintf("%s depends on %s alone.", what, q.Key)
	case n.Until.Before(q.Now.Add(MinLeft)):
		return fmt.Sprintf("What %s gave to %s is not valid for 30 more days.", n.By, what)
	}
	return ""
}

// Overlap is the time in which a key and the key that replaces it are both active, as status shows it: a notice until the
// day is over, and an alert after it.
type Overlap struct {
	Key, ReplacedBy string
	Until           time.Time
	// Over is true when the day is over and the old key is still there. The day alone ends nothing.
	Over bool
}

// OverlapAt is the overlap of two active keys at the time now. ok is false when no day was named.
func OverlapAt(key, replacedBy string, until, now time.Time) (o Overlap, ok bool) {
	if until.IsZero() {
		return Overlap{}, false
	}
	return Overlap{Key: key, ReplacedBy: replacedBy, Until: until, Over: over(until, now)}, true
}
