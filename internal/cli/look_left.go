package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

// What is left to do, in words for a person. Package status judges; this file only says it, and names the command that
// goes on.

// The codes of things that status does not name itself.
const (
	leftSubkeyDue     = "key-due"
	leftEncryptionDue = "encryption-key-due"
	leftSetupWaits    = "card-setup-waits"
	leftCardWaits     = "card-waits-for-encryption-key"
	leftLostCard      = "lost-card-named"
	leftNotApplied    = "not-applied"
	leftNotCompared   = "not-compared"
	leftPlan          = "plan-unfinished"
)

// thing is one thing that is left to do.
type thing struct {
	code, object, at string
	words            string
	// next is the command that goes on, without the program and its folder; "" when there is none.
	next string
}

const (
	nextStatus = "status"
	nextPlan   = "apply --plan-only"
	// nextMakeGPG and nextMakeRoot go on with the goals of one's own GPG key and certificate root.
	nextMakeGPG  = "keys make gpg"
	nextMakeRoot = "keys make root"
	// nextMakeSoftware goes on with the goal of a software key, whatever is done of it.
	nextMakeSoftware = "keys make software"
	// nextSign goes on with a signature of a certificate root that is not finished.
	nextSign = "keys sign intermediate"
)

// whatIsLeft are the things of one bundle, the most urgent first.
func (b *bundleLook) whatIsLeft(ctx context.Context, fsys fsx.FS, now time.Time) ([]thing, error) {
	r := b.res
	renews := slices.ContainsFunc(r.Info, func(i status.Info) bool { return i.Code == status.InfoRenewalDue })
	var out []thing
	settled := true // false when the bundle is in a state in which apply plans nothing
	for _, f := range r.Findings {
		settled = settled && f.Kind != status.KindAttempt && f.Kind != status.KindHistory && f.Name != status.NameKeyUnverified && f.Name != status.NameKeyNotJudged
		out = append(out, b.finding(f, renews))
	}
	// The end of an intermediate or of a CRL says nothing of the root's own ends, so the line that says a renewal is due stays.
	ownEnd := slices.ContainsFunc(r.Findings, func(f status.Finding) bool {
		return r.Company == nil || f.Kind != status.KindIntermediate && f.Kind != status.KindCRL
	})
	out = append(out, b.information(ownEnd)...)
	out = append(out, b.dueKeys()...)
	out = append(out, b.dueCards()...)
	if !settled || slices.ContainsFunc(out, func(t thing) bool { return strings.HasPrefix(t.next, "apply") }) {
		return out, nil // what apply does next is said already, or it does nothing before the first thing is settled
	}
	found, err := ceremony.Find(ctx, ceremony.FindInput{FS: fsys, Now: func() time.Time { return now }})
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		out = append(out, thing{code: leftNotCompared, next: nextPlan, words: "What you asked for in this folder could not be compared with your keys."})
	case !found.Nothing():
		out = append(out, thing{code: leftNotApplied, next: nextPlan, words: "You asked for a change that is not made yet."})
	}
	return out, nil
}

// finding says one finding. A date has words of its own, and every other finding those of status.
func (b *bundleLook) finding(f status.Finding, renews bool) thing {
	t := thing{code: f.Name, object: f.Object, at: f.ExpiresAt, next: nextStatus}
	switch {
	case f.Kind == status.KindAttempt:
		t.code, t.object = "attempt-open", f.Name
		t.words = "A step stopped before its end, and it has to be closed before the next one."
		t.next = "close " + f.Name + " --reason TEXT"
		return t
	case f.Kind == status.KindHistory && f.Name != status.NameHistoryTooLong:
		t.words, t.next = "The records of this folder do not hold, so nothing of its keys is shown.", "check history"
		return t
	case f.Kind == status.KindIntermediate && b.res.Company != nil:
		service := strings.TrimPrefix(f.Object, "delegations/")
		says := "The intermediate of " + service + " ends soon, on "
		switch f.Name {
		case status.NameIntermediateEnded:
			says = "The intermediate of " + service + " ended on "
		case status.NameIntermediateRootRevoked:
			says = "Only a root key that is revoked or ended signed the intermediate of " + service + ", which ends on "
		}
		t.words = says + dayOf(f.ExpiresAt) + ". Bring a new request of that service into a new folder under requests/."
		if onlyRevoked(f, b.res.Company) {
			t.words += " " + sentence(ceremony.TakeOutWords(service))
		}
		t.next = nextPlan
		return t
	}
	if what := b.whatEnds(f); what != "" && f.ExpiresAt != "" {
		says := " ends soon, on "
		if strings.HasSuffix(f.Name, "-ended") {
			says = " ended on "
		}
		t.words = what + says + dayOf(f.ExpiresAt) + "."
		if f.Kind == status.KindRootList && f.Key != "" { // the CRL of this key ends on the same day: one job
			says = " end soon, on "
			if f.Name == status.NameRootListEnded {
				says = " ended on "
			}
			t.words = what + " and the revocation list of " + b.cardOfKey(f.Key) + says + dayOf(f.ExpiresAt) + "."
		}
		if renews && f.NotRenewed == "" {
			t.next = nextPlan
		}
		return t
	}
	words := ""
	if b.res.Company != nil {
		words = companyFindingWords(f, b.res.Company)
	}
	if words == "" {
		words = findingWords(f)
	}
	t.words = sentence(words)
	if c := b.res.Company; c != nil && f.Name == status.NameRootOverlap && !c.Open {
		if k := keyEndOf(f, c); k != nil && k.Over && len(k.Obstacles) == 0 {
			t.next = nextPlan
		}
	}
	return t
}

// whatEnds names what a finding with a date is about; "" for a finding of something else.
func (b *bundleLook) whatEnds(f status.Finding) string {
	switch f.Name {
	case status.NameKeyEnds, status.NameKeyEnded:
		if f.Published {
			return "Your main key"
		}
		return "Your GPG key"
	case status.NameAdoptedKeyEnds, status.NameAdoptedKeyEnded:
		return "Your old GPG key"
	case status.NameStandbyKeyEnds, status.NameStandbyKeyEnded:
		return "Your standby main key"
	case status.NameReplacedKeyEnds, status.NameReplacedKeyEnded:
		return "Your earlier main key"
	case status.NameSubkeyEnds, status.NameSubkeyEnded, status.NameEncryptionKeyEnds, status.NameEncryptionKeyEnded,
		status.NameStandbyCertificationEnds, status.NameStandbyCertificationEnded:
		return objectWords(f.Object)
	case status.NameRootListEnds, status.NameRootListEnded:
		return "The list of your root keys"
	case status.NameRootCertificateEnds, status.NameRootCertificateEnded:
		return "The certificate of " + b.cardOfKey(f.Key)
	case status.NameRootPrimaryEnds, status.NameRootPrimaryEnded:
		return "The OpenPGP key of " + b.cardOfKey(f.Key)
	case status.NameCRLEnds, status.NameCRLEnded:
		return "The revocation list of " + b.cardOfKey(f.Key)
	}
	return ""
}

// cardOfKey is the card of a company's root key. label is escaped, as a finding has it.
func (b *bundleLook) cardOfKey(label string) string {
	for _, k := range b.res.Company.State.Keys {
		if jsonset.EscapeExact(k.Label) == label && k.Card != "" { // a key in AWS KMS has no card
			return jsonset.EscapeExact(k.Card)
		}
	}
	return "the root key " + label
}

// objectWords says an object of a renewal, which is escaped already.
func objectWords(object string) string {
	name := object[strings.LastIndex(object, "/")+1:]
	switch {
	case strings.HasPrefix(object, "vouches/"):
		return "The signature on your standby main key"
	case strings.HasPrefix(object, "delegations/"):
		return "The key " + name
	case strings.HasPrefix(object, "roots/"):
		return "The main key " + name
	case strings.HasSuffix(object, "/encryption"):
		return "The key that opens your mail"
	}
	return "The key " + object
}

// information are the things that status gives as information. ends is true when a finding says already what ends.
func (b *bundleLook) information(ends bool) []thing {
	var out []thing
	for _, i := range b.res.Info {
		t := thing{code: i.Code, object: i.Object, at: i.At, next: nextPlan}
		switch i.Code {
		case status.InfoNoAdoption:
			t.words, t.next = "This folder holds no key yet.", nextPlan+" --import FILE"
			if b.res.NoEarlierKey { // there is nothing to import: the keys are born on the root cards
				t.next = nextPlan
			}
		case status.InfoRequestMissing:
			if slices.ContainsFunc(b.res.Findings, func(f status.Finding) bool { return f.Object == i.Object }) {
				continue // the end of this intermediate is said, with the request to bring
			}
			t.words = sentence(ceremony.MissingRequestWords(strings.TrimPrefix(i.Object, "delegations/")))
		case status.InfoCompanyRootNotMade:
			t.words = "Your certificate root is not made yet."
		case status.InfoCompanyCardSecrets:
			t.words = "Your certificate root is not made yet. It waits for the secrets of its root cards."
		case status.InfoCompanyNotJudged:
			t.words = "Your certificate root is not made yet, and something is in its way."
		case status.InfoRootKeyNotMade:
			t.words = "The new root key " + strings.TrimPrefix(i.Object, "roots/") + " is not made yet."
		case status.InfoStandbyVisit:
			t.words = "Your standby main key ends on " + dayOf(i.At) + ", and only its own card can renew it. Bring that card home once."
			t.next = "apply --with " + jsonset.EscapeExact(i.Object)
		case status.InfoRenewalDue:
			if ends {
				continue // each end is said, with the command that renews it
			}
			what := objectWords(jsonset.EscapeExact(i.Object))
			if b.res.Company != nil {
				what = sentence(i.Object)
				what = strings.TrimSuffix(what, ".")
			}
			t.words = "It is time to renew. " + what + " ends first, on " + dayOf(i.At) + "."
		default:
			continue
		}
		out = append(out, t)
	}
	return out
}

// dueKeys are the keys that no live one stands for under the published main key.
func (b *bundleLook) dueKeys() []thing {
	d := b.res.Due
	if d == nil {
		return nil
	}
	var out []thing
	var uses []string
	for _, c := range d.Capabilities {
		if c != holdsEncrypt { // the next thing says it
			uses = append(uses, c)
		}
	}
	if len(uses) > 0 {
		out = append(out, thing{code: leftSubkeyDue, next: nextPlan, words: "You have no key " + usesWords(uses) + " under your new main key."})
	}
	if d.Encryption {
		out = append(out, thing{code: leftEncryptionDue, next: nextPlan, words: "You have no key to open mail under your new main key."})
	}
	said := func(f status.Finding) bool {
		return f.Name == status.NameStandbyDue || f.Name == status.NameFormerKeyRevoked
	}
	if d.Standby && !slices.ContainsFunc(b.res.Findings, said) {
		out = append(out, thing{code: status.NameStandbyDue, next: nextPlan, words: "You have no standby main key."})
	}
	return out
}

// dueCards are the cards that wait for something.
func (b *bundleLook) dueCards() []thing {
	var out []thing
	for _, w := range b.res.Waiting {
		out = append(out, thing{code: leftSetupWaits, object: w.Card, next: "apply", words: "The set-up of the card " + jsonset.Escape(w.Card) + " is not finished."})
	}
	for _, c := range b.res.Cards {
		if c.Waits {
			out = append(out, thing{code: leftCardWaits, object: c.Card, next: "apply", words: "The card " + jsonset.Escape(c.Card) + " has no key to open your mail yet."})
		}
	}
	for _, l := range b.res.Lost {
		if l.HoldsKey || len(l.Delegations) > 0 {
			name := "with serial " + l.Serial
			if l.Card != "" {
				name = l.Card
			}
			out = append(out, thing{code: leftLostCard, object: l.Card, next: nextStatus, words: "The keys of the card " + jsonset.Escape(name) + " are revoked, and something is left to do about that card."})
		}
	}
	return out
}

// goalStart is the bundle of an unfinished goal in which the keys are not born yet, with the command that goes on; nil when
// there is none. apply cannot go on from there by itself, as the goal writes the wanted files step by step. So the goal is what
// leads on. That is a GPG key of a person who had none before, and a certificate root.
func (o *ownerLook) goalStart() (*bundleLook, string) {
	if o.plan == nil {
		return nil, ""
	}
	for i := range o.bundles {
		b := &o.bundles[i]
		if folderName(b.path) != o.plan.Bundle || b.state != folderRead || b.res == nil {
			continue
		}
		switch {
		case o.plan.Answers.Goal == guide.GoalMakeGPG && b.res.NoEarlierKey && len(b.res.MainKeys) == 0:
			return b, nextMakeGPG
		case o.plan.Answers.Goal == guide.GoalMakeRoot && b.res.Company != nil && !b.res.Company.State.Made:
			return b, nextMakeRoot
		}
	}
	return nil, ""
}

// saidByPlan reports whether a thing only says that a goal has not come to its keys yet, which the plan says.
func saidByPlan(t thing) bool {
	return slices.Contains([]string{status.InfoNoAdoption, status.InfoCompanyRootNotMade, status.InfoCompanyCardSecrets, status.InfoCompanyNotJudged}, t.code)
}

// planThing says where a plan stopped. What is done comes from the bundle (record 0028, rule 3), so it is said only for the
// goals that give new keys to cards.
func (o *ownerLook) planThing() (t thing, done []string, b *bundleLook) {
	t = thing{code: leftPlan}
	i := slices.IndexFunc(o.bundles, func(x bundleLook) bool { return folderName(x.path) == o.plan.Bundle })
	if i >= 0 {
		b, t.next = &o.bundles[i], nextPlan
	}
	goal, _ := guide.GoalOf(o.plan.Answers.Goal)
	t.words = "Your plan is not finished: " + goal.Title + "."
	if start, command := o.goalStart(); b != nil && b == start {
		t.next = command
	}
	if b != nil && goal.ID == guide.GoalSignIntermediate {
		t.next = nextSign // the goal goes on, also after the root signed
	}
	if b != nil && goal.ID == guide.GoalMakeSoftware {
		t.next = nextMakeSoftware // the goal goes on, also after the main keys are made
	}
	names := o.plan.Cards()
	if !slices.Contains([]guide.GoalID{guide.GoalMakeGPG, guide.GoalMakeRoot, guide.GoalMakeSoftware, guide.GoalAddCard, guide.GoalPractise}, goal.ID) || len(names) == 0 || b == nil || b.state != folderRead {
		return t, nil, b
	}
	for _, n := range names {
		if slices.ContainsFunc(b.cards, func(c heldCard) bool { return c.name == n && !c.listed && len(c.holds) > 0 }) {
			done = append(done, n)
		} else if t.object == "" {
			t.object = n
		}
	}
	switch {
	case t.object == "":
		t.words = "Every card of your plan is done: " + goal.Title + "."
	case len(done) == 0:
		t.words = "Your plan has not begun: " + goal.Title + ". The first card is " + t.object + "."
	case len(done) == 1:
		t.words = fmt.Sprintf("Your plan stopped at %s. %s is done.", t.object, done[0])
	default:
		t.words = fmt.Sprintf("Your plan stopped at %s. %s are done.", t.object, wordsAnd(done))
	}
	return t, done, b
}

// folderThing says a folder that could not be judged; ok is false for one that was.
func (b *bundleLook) folderThing() (t thing, ok bool) {
	t = thing{code: "folder-" + b.state}
	switch b.state {
	case folderMissing:
		t.words = "The folder " + jsonset.EscapeExact(b.path) + " is not there. It stays in the list. If it is on a disk or a stick, connect that first."
	case folderNoKeys:
		t.words = "The folder " + jsonset.EscapeExact(b.path) + " holds no keys of ritueel."
	case folderNotJudged:
		t.words, t.next = "ritueel does not judge the keys of this folder yet. It can check the records.", "check history"
	case folderUnreadable:
		t.words, t.next = "The folder "+jsonset.EscapeExact(b.path)+" cannot be read: "+jsonset.Escape(b.err.Error()), nextStatus
	default:
		return thing{}, false
	}
	return t, true
}

// usesWords are the uses of keys: "to sign, to log in and to open mail".
func usesWords(uses []string) string {
	words := map[string]string{holdsSign: "to sign", holdsAuthenticate: "to log in", holdsEncrypt: "to open mail"}
	var out []string
	for _, u := range []string{holdsSign, holdsAuthenticate, holdsEncrypt} {
		if slices.Contains(uses, u) {
			out = append(out, words[u])
		}
	}
	return wordsAnd(out)
}

func wordsAnd(words []string) string {
	if len(words) < 2 {
		return strings.Join(words, "")
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}

// sentence makes a sentence of words that begin with a small letter and have no full stop.
func sentence(words string) string {
	r, size := utf8.DecodeRuneInString(words)
	return string(unicode.ToUpper(r)) + strings.TrimSuffix(words[size:], ".") + "."
}

// dayOf is a time of the result as a day for a person.
func dayOf(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return at
	}
	return day(t)
}

func day(t time.Time) string { return t.UTC().Format("2 Jan 2006") }

// commandAt is a whole command for a folder, as a person can paste it into a shell.
func commandAt(path, rest string) string {
	if path == "." || rest == nextMakeGPG || rest == nextMakeRoot || rest == nextMakeSoftware || rest == nextSign { // a goal finds its folder in the list, and takes no --dir
		return programName + " " + rest
	}
	return programName + " --dir " + shellWord(path) + " " + rest
}

// shellWord writes a text as one word of a shell. What is no printable ASCII is written byte by byte, so that nothing of a
// folder's name reaches the terminal raw.
func shellWord(s string) string {
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./+:@%,="
	odd := func(r rune) bool { return r != '-' && !strings.ContainsRune(plain, r) }
	if s != "" && s[0] != '-' && !strings.ContainsFunc(s, odd) {
		return s
	}
	if !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	var b strings.Builder
	b.WriteString("$'")
	for i := range len(s) {
		switch c := s[i]; {
		case c == '\'' || c == '\\':
			b.WriteString(`\` + string(c))
		case c < 0x20 || c > 0x7e:
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String() + "'"
}

// firstEnd is what ends first of all that is live in the bundle; ok is false when nothing has an end.
func (b *bundleLook) firstEnd(now time.Time) (what string, at time.Time, ok bool) {
	take := func(name string, end time.Time) {
		if end.After(now) && (!ok || end.Before(at)) {
			what, at, ok = name, end, true
		}
	}
	if b.res == nil {
		return "", time.Time{}, false
	}
	if c := b.res.Company; c != nil {
		if c.State.Made {
			take("the list of the root keys", c.State.ListEnd)
		}
		for _, k := range c.State.Keys {
			take("the certificate of "+jsonset.EscapeExact(k.Card), k.CertificateEnd)
			take("the OpenPGP key of "+jsonset.EscapeExact(k.Card), k.PrimaryEnd)
			take("the revocation list of "+b.cardOfKey(jsonset.EscapeExact(k.Label)), k.CRLEnd)
		}
		return what, at, ok
	}
	subkeys := func(keys []personalstate.Subkey) {
		for _, s := range keys {
			if s.HasEnd && !s.Revoked {
				take(strings.TrimSpace("a key "+usesWords(s.Capabilities)), s.End)
			}
		}
	}
	for _, k := range b.res.MainKeys {
		if k.Revoked || !k.HasEnd {
			continue
		}
		take(roleWords(b.res.MainKeys, k), k.End)
		if k.Active {
			subkeys(k.Subkeys)
		}
	}
	if k := b.res.Key; k != nil && len(b.res.MainKeys) == 0 {
		if k.HasEnd {
			take("the GPG key", k.End)
		}
		subkeys(k.Subkeys)
	}
	return what, at, ok
}

// roleWords names the key k of a bundle with the main keys keys.
func roleWords(keys []personalstate.MainKey, k personalstate.MainKey) string {
	switch k.Role {
	case personalstate.RoleAdopted:
		return "the old GPG key"
	case personalstate.RoleStandby:
		if behindReplaced(keys, k) {
			return "the earlier standby main key"
		}
		return "the standby main key"
	case personalstate.RoleReplaced:
		return "the earlier main key"
	}
	return "the main key"
}

// planOf is the plan of the owner as the JSON object has it.
func planOf(p *owners.Plan, t thing, done []string) *UnfinishedPlanRef {
	return &UnfinishedPlanRef{Goal: string(p.Answers.Goal), Bundle: p.Bundle, AgreedAt: p.AgreedAt.UTC().Format(time.RFC3339), Done: append([]string{}, done...), Next: t.object}
}
