package wanted

import (
	"fmt"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// The limits of the keys of a root file.
const (
	// MaxKeys is the most entries of keys.
	MaxKeys = 8
	// FingerprintLen is the length of the fingerprint of a version 4 OpenPGP key: 40 hexadecimal digits.
	FingerprintLen = 40
	// firstYear and lastYear are the years that a date of a root file may have.
	firstYear, lastYear = 2000, 2105
)

// The two fingerprints that are never a person's own, each refused by name. PlaceholderFingerprint is what the
// starter of a personal bundle holds until the person writes the fingerprint of their own key: 40 zeros.
// ExampleFingerprint is the fingerprint of the examples in the pages.
const (
	PlaceholderFingerprint = "0000000000000000000000000000000000000000"
	ExampleFingerprint     = "0123456789abcdef0123456789abcdef01234567"
)

// KeyRole is the role of a key of a root file.
type KeyRole string

// The roles of a key. The role adopted is a key the person has; the roles published and standby are born on root cards.
const (
	// RoleAdopted is a key the person already has, taken over as it is.
	RoleAdopted KeyRole = "adopted"
	// RolePublished is the main key that is born on a root card and published.
	RolePublished KeyRole = "published"
	// RoleStandby is the main key that is born on another root card and kept beside the published one.
	RoleStandby KeyRole = "standby"
)

// keyMembers is the table of the members that every key may hold; [bornKeyMembers] adds the others. fingerprint and
// valid_until are required for the role adopted, and are checked by the code.
var keyMembers = []member{
	{name: "label", required: true},
	{name: "role", required: true},
	{name: "fingerprint"},
	{name: "valid_until"},
}

// Date is a day of the calendar, from the year 2000 to the year 2105. The zero value is no date.
type Date struct {
	year  int
	month time.Month
	day   int
}

// IsZero reports whether d is no date.
func (d Date) IsZero() bool { return d.year == 0 }

// String is the date as YYYY-MM-DD, and "" for no date.
func (d Date) String() string {
	if d.IsZero() {
		return ""
	}
	return fmt.Sprintf("%04d-%02d-%02d", d.year, int(d.month), d.day)
}

// Time is 00:00 UTC of the day, which is the moment a key that is valid until it expires. It is the zero time
// for no date.
func (d Date) Time() time.Time {
	if d.IsZero() {
		return time.Time{}
	}
	return time.Date(d.year, d.month, d.day, 0, 0, 0, 0, time.UTC)
}

// Key is one key of an OpenPGP root file. The role adopted is a key the person already has, with its
// fingerprint and the day it expires. The roles published and standby are born on root cards. A Key has no
// reference inside it, so a copy is a whole copy.
type Key struct {
	// Label is one letter, A to Z, that is not used by another key of the file.
	Label string
	// Role is [RoleAdopted], [RolePublished] or [RoleStandby].
	Role KeyRole
	// Fingerprint is 40 hexadecimal digits in lower case. It is empty for a key that is born on a card.
	Fingerprint string
	// ValidUntil is the day the key expires, at 00:00 UTC of that day, set once at adoption. It is no date for a
	// key that is born on a card.
	ValidUntil Date
	// Card is the name of the card file of the card that the key is born on. It is empty for the adopted key.
	Card string
	// Replaces is the label of the key that the published key replaces: the adopted key of the file, or, when the file lists
	// no adopted key, a published key of the history that a new pair replaces. It is empty for any other key.
	Replaces string
	// First is true for a published key that the file gives the word [ReplacesNone]: the person had no key before, and
	// the file has no adopted key. It is never true because something is missing.
	First bool
	// OverlapUntil is the day the overlap ends, of a published key that replaces another key only.
	OverlapUntil Date
	// RetireOn is the day the adopted key, or the published key that a new pair replaces, retires, or no date.
	RetireOn Date
	// RetireReason says why that key retires. It stands with RetireOn only.
	RetireReason string

	userIDs  [MaxKeyUserIDs]string
	nUserIDs int
	line     int
}

// keys reads the member keys: 1 to [MaxKeys] entries. The length is checked before the first entry is read.
// The second result is the published key that a new pair replaces, when the file still lists it.
func (m *mapping) keys() ([]Key, Key, error) {
	v := m.val[rootMemberKeys]
	if v.Kind != yaml.SequenceNode {
		return nil, Key{}, m.d.fail(v, rootMemberKeys+" must be a list")
	}
	if len(v.Content) == 0 || len(v.Content) > MaxKeys {
		return nil, Key{}, m.d.fail(v, fmt.Sprintf("%s must hold 1 to %d entries", rootMemberKeys, MaxKeys))
	}
	out := make([]Key, 0, len(v.Content))
	for i, e := range v.Content {
		at := fmt.Sprintf("%s[%d]", rootMemberKeys, i+1)
		k, err := m.keyEntry(e, at)
		if err != nil {
			return nil, Key{}, err
		}
		for _, p := range out {
			switch {
			case p.Label == k.Label:
				return nil, Key{}, m.d.fail(e, at+".label is used twice: each key has its own label")
			case p.Fingerprint == k.Fingerprint && !k.born():
				return nil, Key{}, m.d.fail(e, at+".fingerprint is the fingerprint of an earlier key: a key is listed once")
			case p.Role == k.Role && k.Role != RolePublished: // two published keys are for takeReplaced
				return nil, Key{}, m.d.fail(e, at+".role "+string(k.Role)+" is used twice: at most one key is "+string(k.Role))
			}
		}
		out = append(out, k)
	}
	out, replaced, err := m.takeReplaced(out)
	if err != nil {
		return nil, Key{}, err
	}
	if err := m.checkKeys(out, replaced); err != nil {
		return nil, Key{}, err
	}
	return out, replaced, nil
}

// keyEntry reads one entry of keys; at names it in a message.
func (m *mapping) keyEntry(e *yaml.Node, at string) (Key, error) {
	km, err := m.d.mappingOf(e, at, bornKeyMembers)
	if err != nil {
		return Key{}, err
	}
	k := Key{line: e.Line}
	if k.Label, err = km.str("label"); err != nil {
		return Key{}, err
	}
	if !isKeyLabel(k.Label) {
		return Key{}, km.fail("label", at+".label is one letter from A to Z")
	}
	role, err := km.str("role")
	if err != nil {
		return Key{}, err
	}
	switch KeyRole(role) {
	case RoleAdopted:
		k.Role = RoleAdopted
	case RolePublished, RoleStandby:
		k.Role = KeyRole(role)
		if err := km.bornKey(&k, at); err != nil {
			return Key{}, err
		}
		return k, nil
	default:
		return Key{}, km.fail("role", at+".role must be adopted, published or standby")
	}
	// The members below are those of a key that is born on a card.
	if err := km.refuseMembers(at, "is for a key that is born on a card (role published or standby)", keyCard, keyUserIDs); err != nil {
		return Key{}, err
	}
	if err := km.refuseMembers(at, "is for the published key only", keyReplaces, keyOverlapUntil); err != nil {
		return Key{}, err
	}
	if err := km.adopted(&k, at); err != nil {
		return Key{}, err
	}
	if err := km.retirement(&k.RetireOn, &k.RetireReason, at); err != nil {
		return Key{}, err
	}
	return k, nil
}

// isKeyLabel reports whether s is the label of a key: one letter from A to Z.
func isKeyLabel(s string) bool { return len(s) == 1 && s[0] >= 'A' && s[0] <= 'Z' }

// adopted reads the members of a key of the role adopted: its fingerprint and the day it expires.
func (km *mapping) adopted(k *Key, at string) error {
	for _, name := range []string{"fingerprint", "valid_until"} {
		if !km.has(name) {
			return km.d.fail(km.node, "the member "+at+"."+name+" is required for the role adopted")
		}
	}
	fp, err := km.str("fingerprint")
	if err != nil {
		return err
	}
	if len(fp) != FingerprintLen || strings.Trim(fp, "0123456789abcdefABCDEF") != "" {
		return km.fail("fingerprint", at+".fingerprint is 40 hexadecimal digits")
	}
	switch k.Fingerprint = strings.ToLower(fp); k.Fingerprint {
	case PlaceholderFingerprint:
		return km.fail("fingerprint", at+".fingerprint is the placeholder of the starter: replace the placeholder with the fingerprint of your key")
	case ExampleFingerprint:
		return km.fail("fingerprint", at+".fingerprint is the fingerprint of the examples: replace it with the fingerprint of your key")
	}
	day, err := km.str("valid_until")
	if err != nil {
		return err
	}
	var why string
	if k.ValidUntil, why = parseDate(day); why != "" {
		return km.fail("valid_until", at+".valid_until "+why)
	}
	return nil
}

// parseDate reads a day written YYYY-MM-DD, and says what is wrong in fixed words and numbers: the text of the
// date is never echoed.
func parseDate(s string) (Date, string) {
	const form = "is a date written \"YYYY-MM-DD\" in quotes, such as \"2029-11-26\""
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return Date{}, form
	}
	num := func(from, to int) (int, bool) {
		n := 0
		for _, c := range []byte(s[from:to]) {
			if c < '0' || c > '9' {
				return 0, false
			}
			n = n*10 + int(c-'0')
		}
		return n, true
	}
	y, okY := num(0, 4)
	mo, okM := num(5, 7)
	d, okD := num(8, 10)
	switch {
	case !okY || !okM || !okD:
		return Date{}, form
	case y < firstYear || y > lastYear:
		return Date{}, fmt.Sprintf("has a year from %d to %d", firstYear, lastYear)
	}
	if t := time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC); t.Year() != y || int(t.Month()) != mo || t.Day() != d {
		return Date{}, "is not a day of the calendar"
	}
	return Date{year: y, month: time.Month(mo), day: d}, ""
}
