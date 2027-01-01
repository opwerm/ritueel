package wanted

import (
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The limits of the members of a key that is born on a card.
const (
	// MaxKeyUserIDs is the most entries of user_ids of a key.
	MaxKeyUserIDs = 8
	// MaxRetireReason is the most characters of retire_reason.
	MaxRetireReason = 128
)

// The members of a key beyond those of [keyMembers].
const (
	keyCard         = "card"
	keyReplaces     = "replaces"
	keyOverlapUntil = "overlap_until"
	keyRetireOn     = "retire_on"
	keyRetireReason = "retire_reason"
	keyUserIDs      = "user_ids"
)

// ReplacesNone is the word of replaces for a published key that replaces no key, because the person had none (record
// 0027). It is not a label: a label is one capital letter.
const ReplacesNone = "none"

// bornKeyMembers is the table of the members of a key. Which of them a key holds
// depends on its role, and is checked by the code.
var bornKeyMembers = append(slices.Clone(keyMembers),
	member{name: keyCard},
	member{name: keyReplaces},
	member{name: keyOverlapUntil},
	member{name: keyRetireOn},
	member{name: keyRetireReason},
	member{name: keyUserIDs},
)

// whyRetireOn refuses retire_on and retire_reason at a key that no key of the file replaces.
const whyRetireOn = "is for the adopted key only, or for a published key that another published key of this file replaces"

// born reports whether the key is one that is born on a root card: the role published or standby.
func (k Key) born() bool { return k.Role == RolePublished || k.Role == RoleStandby }

// UserIDs returns a copy of the addresses of user_ids, in the order written: the first is the primary user ID.
// It is empty for the adopted key.
func (k Key) UserIDs() []string { return slices.Clone(k.userIDs[:k.nUserIDs]) }

// refuseMembers refuses the first of the members that the key holds, with why.
func (km *mapping) refuseMembers(at, why string, names ...string) error {
	for _, name := range names {
		if km.has(name) {
			return km.fail(name, at+": the member "+name+" "+why)
		}
	}
	return nil
}

// requireMembers refuses the first of the members that the key lacks.
func (km *mapping) requireMembers(at string, role KeyRole, names ...string) error {
	for _, name := range names {
		if !km.has(name) {
			return km.d.fail(km.node, "the member "+at+"."+name+" is required for the role "+string(role))
		}
	}
	return nil
}

// retirement reads retire_on and retire_reason of the adopted key, or of a root key of a company, which stand together.
func (km *mapping) retirement(on *Date, reason *string, at string) error {
	switch {
	case !km.has(keyRetireOn) && !km.has(keyRetireReason):
		return nil
	case !km.has(keyRetireOn):
		return km.fail(keyRetireReason, at+".retire_reason stands only with retire_on")
	case !km.has(keyRetireReason):
		return km.fail(keyRetireOn, at+".retire_on needs retire_reason: say why the key retires")
	}
	day, err := km.str(keyRetireOn)
	if err != nil {
		return err
	}
	var why string
	if *on, why = parseDate(day); why != "" {
		return km.fail(keyRetireOn, at+".retire_on "+why)
	}
	if *reason, err = km.str(keyRetireReason); err != nil {
		return err
	}
	if why := RetireReasonFault(*reason); why != "" {
		return km.fail(keyRetireReason, at+".retire_reason "+why)
	}
	return nil
}

// RetireReasonFault says what is wrong with the reason of a key that retires, after the name of its member, or "". The
// reader of a plan asks it too, so a plan holds no reason that ritueel.yaml cannot have.
func RetireReasonFault(r string) string {
	if r == "" || len(r) > MaxRetireReason || strings.TrimSpace(r) != r || strings.ContainsFunc(r, func(c rune) bool { return c < 0x20 || c > 0x7e }) {
		return fmt.Sprintf("is 1 to %d characters of printable ASCII, with no space at the start or the end", MaxRetireReason)
	}
	return ""
}

// bornKey reads the members of a key of the role published or standby. It has no fingerprint and no day of
// expiry: it is not born when the file is written.
func (km *mapping) bornKey(k *Key, at string) error {
	if err := km.refuseMembers(at, "is for the adopted key only", "fingerprint", "valid_until"); err != nil {
		return err
	}
	if k.Role != RolePublished {
		if err := km.refuseMembers(at, whyRetireOn, keyRetireOn, keyRetireReason); err != nil {
			return err
		}
	} else if err := km.retirement(&k.RetireOn, &k.RetireReason, at); err != nil {
		return err
	}
	need := []string{keyCard, keyUserIDs}
	k.First = k.Role == RolePublished && km.firstKey()
	if k.First {
		if err := km.refuseMembers(at, "is absent beside replaces: "+ReplacesNone+": with no earlier key there is no overlap", keyOverlapUntil); err != nil {
			return err
		}
	} else if k.Role == RolePublished {
		need = append(need, keyReplaces, keyOverlapUntil)
	} else if err := km.refuseMembers(at, "is for the published key only", keyReplaces, keyOverlapUntil); err != nil {
		return err
	}
	if k.Role == RolePublished && !k.First && !km.has(keyOverlapUntil) {
		return km.d.fail(km.node, "the member "+at+".overlap_until is required for the role published: write the day the overlap ends, as YYYY-MM-DD; ritueel does not fill it in")
	}
	if err := km.requireMembers(at, k.Role, need...); err != nil {
		return err
	}
	var err error
	if k.Card, err = km.str(keyCard); err != nil {
		return err
	}
	if err := ValidName(k.Card); err != nil {
		return km.fail(keyCard, at+".card is the name of a card file: "+err.Error())
	}
	if err := km.keyUserIDs(k, at); err != nil {
		return err
	}
	if k.Role != RolePublished || k.First {
		return nil
	}
	if k.Replaces, err = km.str(keyReplaces); err != nil {
		return err
	}
	day, err := km.str(keyOverlapUntil)
	if err != nil {
		return err
	}
	var why string
	if k.OverlapUntil, why = parseDate(day); why != "" {
		return km.fail(keyOverlapUntil, at+".overlap_until "+why)
	}
	return nil
}

// firstKey reports whether replaces is the word [ReplacesNone]. A member that is not there, or is not a text, is not it.
func (km *mapping) firstKey() bool {
	v := km.val[keyReplaces]
	return km.has(keyReplaces) && v.Kind == yaml.ScalarNode && v.Tag == "!!str" && v.Value == ReplacesNone
}

// keyUserIDs reads user_ids of a key: 1 to [MaxKeyUserIDs] bare addresses, none twice in any case of the letters.
// The length is checked before the first entry is read.
func (km *mapping) keyUserIDs(k *Key, at string) error {
	v := km.val[keyUserIDs]
	list := at + "." + keyUserIDs
	if v.Kind != yaml.SequenceNode || len(v.Content) == 0 || len(v.Content) > MaxKeyUserIDs {
		return km.fail(keyUserIDs, fmt.Sprintf("%s is a list of 1 to %d addresses", list, MaxKeyUserIDs))
	}
	for i, e := range v.Content {
		entry := fmt.Sprintf("%s entry %d", list, i+1)
		if e.Kind != yaml.ScalarNode || e.Tag != "!!str" {
			return km.d.fail(e, entry+" must be a string")
		}
		if why := addressProblem(e.Value); why != "" {
			return km.d.fail(e, entry+" "+why)
		}
		if slices.ContainsFunc(k.userIDs[:k.nUserIDs], func(p string) bool { return strings.EqualFold(p, e.Value) }) {
			return km.d.fail(e, entry+" is an address that an earlier entry has, in any case of the letters: write it once")
		}
		k.userIDs[k.nUserIDs] = e.Value
		k.nUserIDs++
	}
	return nil
}

// takeReplaced takes the published key that a new pair replaces out of the keys of a root file (record 0035): of two keys
// of the role published, the one that the other names in replaces. It is the zero Key when the file has no such key.
func (m *mapping) takeReplaced(keys []Key) ([]Key, Key, error) {
	var published []int
	for i, k := range keys {
		if k.Role == RolePublished {
			published = append(published, i)
		}
	}
	if len(published) < 2 {
		return keys, Key{}, nil
	}
	a, b := keys[published[0]], keys[published[1]]
	old := published[0]
	if a.Replaces == b.Label {
		old = published[1]
	}
	if len(published) > 2 || (a.Replaces == b.Label) == (b.Replaces == a.Label) {
		k := keys[published[len(published)-1]]
		return nil, Key{}, errorf(m.d.file.Path, k.line, fmt.Sprintf("%s[%d].role published is used twice: at most one key is published, and a second one stands only when one of the two names the other in replaces",
			rootMemberKeys, published[len(published)-1]+1))
	}
	replaced := keys[old]
	return slices.Delete(slices.Clone(keys), old, old+1), replaced, nil
}

// checkKeys judges the keys of a root file against each other. No role is there twice: replaced is the one published key
// that [mapping.takeReplaced] took out.
func (m *mapping) checkKeys(keys []Key, replaced Key) error {
	var adopted, published, standby *Key
	for i := range keys {
		switch keys[i].Role {
		case RoleAdopted:
			adopted = &keys[i]
		case RolePublished:
			published = &keys[i]
		case RoleStandby:
			standby = &keys[i]
		}
	}
	fail := func(k *Key, msg string) error { return errorf(m.d.file.Path, k.line, msg) }
	switch {
	case standby != nil && published == nil:
		return fail(standby, "a key of the role standby stands only beside a key of the role published; after a takeover, give this key the role published, with replaces and overlap_until")
	case published != nil && published.First && adopted != nil:
		return fail(published, "replaces of the published key is none, and this file lists an adopted key: write the label of the adopted key, or take that key out if you never had it")
	case published != nil && adopted != nil && published.Replaces != adopted.Label:
		return fail(published, "replaces of the published key must be the label of the adopted key of this file. A new pair of main keys replaces the key that is published now: the file then lists the two new keys, and no adopted key")
	case published != nil && published.Replaces == published.Label:
		return fail(published, "the published key names itself in replaces: write the label of the key that it replaces")
	case published != nil && !published.RetireOn.IsZero():
		return fail(published, "the member retire_on "+whyRetireOn)
	case standby != nil && published.Card == standby.Card:
		return fail(standby, "the published key and the standby are on one card: each needs a root card of its own")
	case replaced.Label != "" && (published.Card == replaced.Card || standby != nil && standby.Card == replaced.Card):
		return fail(published, "a new main key is on the card of the key "+replaced.Label+", which it is to replace: each needs a root card of its own")
	case adopted != nil && !adopted.RetireOn.IsZero() && published == nil:
		return fail(adopted, "retire_on stands only beside a published key that replaces this one")
	}
	return nil
}

// checkBornKeys judges the keys that are born on root cards against the card files and the user IDs. further
// holds the entries of want/openpgp.yaml. A real key is on a card of the kind root, and a test key on a card of the
// kind rehearsal (record 0005, rule 26).
func checkBornKeys(root *Root, person *Person, further []UserID, cards []*Card) error {
	for i, k := range root.keys {
		if !k.born() {
			continue
		}
		at := fmt.Sprintf("keys[%d]", i+1)
		fail := func(msg string) error { return errorf(root.File.Path, k.line, at+msg) }
		if why, _ := bornCardProblem(root.Test, k.Card, "a key of a person", cards); why != "" {
			return fail(".card: " + why)
		}
		for j, address := range k.userIDs[:k.nUserIDs] {
			entry := fmt.Sprintf(".user_ids entry %d", j+1)
			var names []string
			if strings.EqualFold(person.Address, address) {
				names = append(names, person.Name)
			}
			for _, u := range further {
				if !u.Retire && strings.EqualFold(u.Address, address) {
					names = append(names, u.Name)
				}
			}
			switch {
			case len(names) == 0:
				return fail(entry + " is not the address of person in " + SettingsPath + " and of no user ID in " + UserIDsPath + " that is not retired")
			case len(names) > 1:
				return fail(entry + " is the address of more than one user ID, so it does not say which one is meant")
			case root.Test && !strings.HasSuffix(names[0], personTestMark):
				return fail(entry + " is a user ID without" + personTestMark + " at the end of its name, and this is a test key (test: true)")
			case !root.Test && strings.Contains(strings.ToLower(names[0]), "test only"):
				return fail(entry + " is a user ID that says \"test only\", and this is not a test key")
			}
		}
	}
	return nil
}

// bornCardProblem is what is wrong with the card of a key that is born on it, and what to do about it; both are ""
// when nothing is wrong. whose names the key in the refusal of a card of another kind than root.
func bornCardProblem(test bool, name, whose string, cards []*Card) (why, todo string) {
	i := slices.IndexFunc(cards, func(c *Card) bool { return c.Name == name })
	if i < 0 {
		return "the card " + name + " has no card file in " + CardsDir, "add " + cardPath(name) + " or name another card"
	}
	c := cards[i]
	switch {
	case test && c.Kind != CardRehearsal:
		return "the card " + name + " is of the kind " + string(c.Kind) + ": a test key (test: true) is born on a rehearsal card only", "name a rehearsal card"
	case !test && c.Kind != CardRoot:
		return "the card " + name + " is of the kind " + string(c.Kind) + ": " + whose + " is born on a card of the kind root", "name a root card"
	case !slices.Contains(c.Applications, AppPIV):
		return "the card " + name + " does not list the application piv", "add piv to applications in " + cardPath(name)
	case len(c.OtherRows) >= MaxOtherRows:
		return "the card " + name + " declares every row in " + otherRowsMember + ", so no row is free for this bundle", "correct " + cardPath(name) + " or name another card"
	}
	for _, o := range cards {
		if o.Name != name && o.SerialKey() == c.SerialKey() {
			return "the card " + name + " has the serial of the card " + o.Name + ": one card is listed once", "keep one of " + cardPath(name) + " and " + cardPath(o.Name)
		}
	}
	return "", ""
}
