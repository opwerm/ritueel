package ceremony

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file ends day-to-day keys that the person names one by one, each with its own reason: a key on a card, and also one
// that no wanted file and no card names, such as an old subkey of the key that the person brought along (record 0021, rules
// 11 and 12). A key is ended and never removed. The same plan may add keys first (add_keys.go). Only the judgement, the
// plan's member and the words are here. The signatures, the trust set, the journal and the record are those of the
// revocation of a lost card (card_revoke_plan.go).
//
// One ceremony changes keys of one main key, because a run signs with one key. Keys of two main keys are two ceremonies,
// one after the other.

// Reason codes of the end of named keys (exit code 3).
const (
	// ReasonNoSuchKey is a fingerprint that is of no day-to-day key in the person's own copy.
	ReasonNoSuchKey = "no-such-key"
	// ReasonAlreadyEnded is a day-to-day key that is revoked, or whose end has passed.
	ReasonAlreadyEnded = "already-ended"
	// ReasonTwoMainKeys are named keys that belong to more than one main key.
	ReasonTwoMainKeys = "two-main-keys"
)

// endCommand is the command that ends named keys, as a stop names it.
const endCommand = "ritueel revoke --lost or --unused"

// EndKey names one day-to-day key to end.
type EndKey struct {
	// Fingerprint is that of the subkey, 40 lower-case hexadecimal digits, and Reason compromised or superseded.
	Fingerprint string
	Reason      openpgp.Reason
}

// judgedKeys is what the judgement found out about the named keys, for the plan.
type judgedKeys struct {
	// Added are the keys that are added, in the order in which they go into the certificate, and found their packets.
	Added []files.AddedKey
	found []openpgp.FoundSubkey
	// Ended are the keys that end, in the order of the certificate, so that one set of answers makes one plan.
	Ended []files.EndedKey
	// LeavesWithout are the capabilities for which the main key has no valid subkey after the ceremony.
	LeavesWithout []string
	// cloudKeys are the keys in the cloud key service of the ended signing keys, by fingerprint.
	cloudKeys map[string]string
}

// JudgeNamedKeys judges the addition and the end of the named keys at the time at. It writes nothing and signs nothing. The
// main key that they belong to is By of the result: the published key, or the adopted one during the overlap.
func JudgeNamedKeys(ctx context.Context, fsys fsx.FS, named NamedKeys, at time.Time) (*CardRevocation, error) {
	reasons, err := named.reasons()
	if err != nil {
		return nil, err
	}
	what, whatDoes := "the end of a day-to-day key", "the end of single day-to-day keys"
	if len(named.Add) > 0 {
		what, whatDoes = "the addition of a day-to-day key", "the addition of single day-to-day keys"
	}
	st, err := revocableState(ctx, fsys, what, whatDoes)
	if err != nil {
		return nil, err
	}
	at = at.UTC().Truncate(time.Second)
	keys := slices.Clone(st.MainKeys)
	offers, err := named.offer(keys)
	if err != nil {
		return nil, err
	}
	main, err := mainKeyOf(keys, named.fingerprints())
	if err != nil {
		return nil, err
	}
	switch {
	case main.Revoked:
		return nil, refused(ReasonKeyRevoked, "the main key %s is revoked, and with it every day-to-day key of it is ended: nothing is left to change", main.Label)
	case main.EndedAt(at):
		return nil, refused(ReasonKeyExpired, "the main key %s has ended, and with it every day-to-day key of it: nothing is left to change", main.Label)
	case main.Role != personalstate.RolePublished && main.Role != personalstate.RoleAdopted:
		return nil, refused(ReasonNoSuchKey, "the main key %s is neither your published key nor the key that you brought along, so no day-to-day key of it is changed", main.Label)
	}
	over := func(s personalstate.Subkey) bool { return s.Revoked || s.HasEnd && !s.End.After(at) }
	out := &CardRevocation{At: at, state: st, named: &judgedKeys{cloudKeys: map[string]string{}}}
	if err := out.named.add(main, st.MainKeys, offers, func(s personalstate.Subkey) bool {
		_, ends := reasons[s.Fingerprint]
		return ends || over(s)
	}); err != nil {
		return nil, err
	}
	out.By = *main
	bound := st.SubkeyDelegations()
	var ended []string
	for _, s := range main.Subkeys {
		reason, ok := reasons[s.Fingerprint]
		if !ok {
			continue
		}
		if over(s) {
			return nil, refused(ReasonAlreadyEnded, "the key %s has ended already: leave it out", s.Fingerprint)
		}
		b := bound[s.Fingerprint]
		if b.KeyARN != "" {
			out.named.cloudKeys[s.Fingerprint] = b.KeyARN
		}
		out.named.Ended = append(out.named.Ended, files.EndedKey{
			Fingerprint: s.Fingerprint, Reason: reason.Text, Capabilities: slices.Clone(s.Capabilities), Delegation: b.Delegation, Card: b.Card,
		})
		out.Subkeys = append(out.Subkeys, personalstate.CardSubkey{
			Fingerprint: s.Fingerprint, Capability: capabilityWords(s.Capabilities), Delegation: b.Delegation, Label: main.Label, Under: main.Fingerprint,
		})
		ended = append(ended, s.Fingerprint)
	}
	out.named.LeavesWithout = main.LeftWithout(ended, at)
	if err := out.readSigner(fsys); err != nil {
		return nil, err
	}
	return out, nil
}

// reasons gives the reason of each key to end by its fingerprint, and holds the number of the named keys to the limit.
func (n NamedKeys) reasons() (map[string]openpgp.Reason, error) {
	if n.none() || len(n.Add) > files.MaxNamedKeys || len(n.End) > files.MaxNamedKeys {
		return nil, fmt.Errorf("ceremony: one run adds or ends 1 to %d day-to-day keys", files.MaxNamedKeys)
	}
	out := map[string]openpgp.Reason{}
	for _, k := range n.End {
		if k.Reason != openpgp.Compromised && k.Reason != openpgp.Superseded {
			return nil, refused(ReasonRevocationReason, "a day-to-day key is ended as compromised or superseded")
		}
		if was, ok := out[k.Fingerprint]; ok && was != k.Reason {
			return nil, errors.New("ceremony: one day-to-day key has two reasons")
		}
		out[k.Fingerprint] = k.Reason
	}
	return out, nil
}

// mainKeyOf is the one main key that all named keys belong to.
func mainKeyOf(keys []personalstate.MainKey, named []string) (*personalstate.MainKey, error) {
	var main *personalstate.MainKey
	for _, fp := range named {
		found := false
		for i := range keys {
			k := &keys[i]
			if !slices.ContainsFunc(k.Subkeys, func(s personalstate.Subkey) bool { return s.Fingerprint == fp }) {
				continue
			}
			found = true
			if main != nil && main != k {
				return nil, refused(ReasonTwoMainKeys, "the named keys belong to the main keys %s and %s, and one run changes the keys of one main key: "+
					"name the keys of one of them, and then those of the other in a second run", main.Label, k.Label)
			}
			main = k
		}
		if !found {
			return nil, refused(ReasonNoSuchKey, "no main key of the bundle has a day-to-day key with the fingerprint %s: "+
				"ritueel keys publish --find-older shows the fingerprints; the fingerprint of a main key is not one of them", jsonset.EscapeExact(fp))
		}
	}
	return main, nil
}

// reasonOfWord is the reason with the word that a plan holds: compromised or superseded.
func reasonOfWord(word string) openpgp.Reason {
	if word == files.CardReasonSuperseded {
		return openpgp.Superseded
	}
	return openpgp.Compromised
}

// makeNamedPlan judges the named keys and makes the plan at the time of env.
func makeNamedPlan(ctx context.Context, fsys fsx.FS, named NamedKeys, env Env) (*cardPlan, error) {
	now, err := env.now()
	if err != nil {
		return nil, err
	}
	c, err := JudgeNamedKeys(ctx, fsys, named, now)
	if err != nil {
		return nil, err
	}
	return planRevocation(ctx, fsys, c, env)
}

// PlanNamedKeys judges the named keys and returns their plan at the time of env, for a front that shows what it takes
// before anybody is asked. It writes nothing. The run makes its own plan.
func PlanNamedKeys(ctx context.Context, fsys fsx.FS, named NamedKeys, env Env) (*PlanOut, error) {
	c, err := makeNamedPlan(ctx, fsys, named, env)
	if err != nil {
		return nil, err
	}
	return c.out, nil
}

// NamesKeys reports whether the plan adds or ends day-to-day keys that the person named.
func (p *PlanOut) NamesKeys() bool { return p != nil && p.SubkeyChanges != nil }

// namedKeys are the keys that the plan adds and ends, as the person named them. found are the bytes that the plan was made
// from: the plan holds only their digests.
func (p *PlanOut) namedKeys(found []byte) NamedKeys {
	var out NamedKeys
	if !p.NamesKeys() {
		return out
	}
	for _, k := range p.SubkeyChanges.Added {
		out.Add, out.Found = append(out.Add, k.Fingerprint), found
	}
	for _, k := range p.SubkeyChanges.Ended {
		out.End = append(out.End, EndKey{Fingerprint: k.Fingerprint, Reason: reasonOfWord(k.Reason)})
	}
	return out
}

// capabilityWords says what a key may do.
func capabilityWords(capabilities []string) string {
	if len(capabilities) == 0 {
		return "no use named"
	}
	return strings.Join(capabilities, " and ")
}

// endReasonWords says a reason as the person chose it.
func endReasonWords(reason string) string {
	if reason == files.CardReasonSuperseded {
		return "you do not use it any more (superseded)"
	}
	return "it is lost or stolen (compromised)"
}

// namedWords are the lines of the plan that a person reads before the confirmation.
func (p *PlanOut) namedWords() []string {
	r, esc := p.SubkeyChanges, jsonset.EscapeExact
	out := append([]string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
	}, p.addedWords()...)
	out = append(out, p.endedWords()...)
	if p.testKey() {
		out = append(out, TestKeyWords)
	}
	out = append(out, "writes: "+esc(r.Writes[0])+", "+esc(r.Writes[1]))
	switch { // without a signature no key is used, so no limit of a key is accepted
	case r.RootCard != nil:
		out = append(out, AcceptedRootCardLimit)
	case p.SignsNothing():
		out = append(out, "no key signs: no card and no key file is asked for")
	default:
		out = append(out, p.limit(AcceptedChangeLimit, AcceptedTestChangeLimit))
	}
	return append(out, "plan digest "+esc(p.SHA256))
}

// endedWords are the lines of the plan about the keys that it ends.
func (p *PlanOut) endedWords() []string {
	r, esc := p.SubkeyChanges, jsonset.EscapeExact
	if len(r.Ended) == 0 {
		return nil
	}
	signer := fmt.Sprintf("the key %s that you brought along signs with its key file", esc(r.Label))
	if r.RootCard != nil {
		signer = fmt.Sprintf("the published key %s signs on the root card %s, serial %s, with %s", esc(r.Label), esc(r.RootCard.Card), esc(r.RootCard.Serial), plural(p.Plan.Touches, "touch", "touches"))
	}
	out := []string{fmt.Sprintf("ends %s of the main key %s; %s", plural(int64(len(r.Ended)), "day-to-day key", "day-to-day keys"), esc(r.Label), signer)}
	for _, s := range r.Ended {
		out = append(out, "  "+capabilityWords(s.Capabilities)+endedPlace(s)+": key "+groupedFingerprint(s.Fingerprint)+": "+endReasonWords(s.Reason))
	}
	out = append(out, "a key is ended and never removed: once the new certificate is published, these keys stop being valid, and they stay in it, marked as ended. The main key and every other key stay as they are.")
	return append(out, p.endedConsequences()...)
}

// endedPlace names what the bundle knows of the place of a key.
func endedPlace(s files.EndedKey) string {
	switch {
	case s.Card != "":
		return ", delegation " + jsonset.EscapeExact(s.Delegation) + ", card " + jsonset.EscapeExact(s.Card)
	case s.Delegation != "":
		return ", delegation " + jsonset.EscapeExact(s.Delegation)
	}
	return ""
}

// endedConsequences says what follows from the end of these keys, one line for each thing that is so.
func (p *PlanOut) endedConsequences() []string {
	r := p.SubkeyChanges
	has := func(is func(files.EndedKey) bool) bool { return slices.ContainsFunc(r.Ended, is) }
	var out []string
	if has(func(s files.EndedKey) bool { return s.Reason == files.CardReasonCompromised }) {
		out = append(out, "a key that is ended as lost or stolen: its old signatures stop being believed too.")
	}
	if has(func(s files.EndedKey) bool { return s.Reason == files.CardReasonSuperseded }) {
		out = append(out, "a key that you do not use any more: its signatures from before the end stay believed. For a key that is lost or stolen this is the wrong reason.")
	}
	if has(func(s files.EndedKey) bool { return slices.Contains(s.Capabilities, "encrypt") }) {
		out = append(out, "an ended encryption key still opens the old mail that was sent to it: keep the key, its backup and its card.")
	}
	for _, what := range r.LeavesWithout {
		out = append(out, "after this the main key "+jsonset.EscapeExact(r.Label)+" has no valid key "+leftWithoutWords[what]+".")
	}
	if cards := endedCards(r); len(cards) > 0 {
		out = append(out, "ritueel counts the card "+strings.Join(cards, ", ")+" as lost from then on: it writes nothing more to it and renews no key on it.")
	}
	return append(out, p.endedWanted()...)
}

var leftWithoutWords = map[string]string{"sign": "to sign with", "encrypt": "to get encrypted mail with", "authenticate": "to log in with"}

// endedCards are the names of the cards that the ended keys were bound for, each once.
func endedCards(r *files.SubkeyChangesPlan) []string {
	var out []string
	for _, s := range r.Ended {
		if name := jsonset.EscapeExact(s.Card); s.Card != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// endedWanted says what the person changes in want/, so that the next apply asks for no ended key again. A ceremony never
// writes a wanted file (record 0005).
func (p *PlanOut) endedWanted() []string {
	r := p.SubkeyChanges
	var names, out []string
	for _, s := range r.Ended {
		name := jsonset.EscapeExact(s.Delegation)
		switch arn := p.cloudKeys[s.Fingerprint]; {
		case arn != "":
			out = append(out, "the signing key "+name+" stays in AWS KMS as "+jsonset.EscapeExact(arn)+", and its signing role can still sign with it: "+
				"take that role away from the workflow, let the deletion role schedule the deletion of the key with a waiting period of 30 days, "+
				"and take the entry "+name+" out of signing_keys in "+wanted.SettingsPath+". A new key needs an entry with a new name.")
		case s.Delegation != "":
			names = append(names, wanted.DelegationsDir+"/"+name+".yaml")
		}
	}
	if len(names) > 0 {
		out = append(out, "afterwards take "+strings.Join(names, ", ")+" out of the bundle, if still there: apply makes no key for an ended one again. A new key needs a delegation with a new name.")
	}
	// the encryption key of the adopted key is not taken over, so only the published key gets a new one
	if r.Fingerprint == r.Published && slices.Contains(r.LeavesWithout, "encrypt") {
		out = append(out, "for a new encryption key, write a higher encryption_generation into the root file and run ritueel apply; without it apply stops and names the number.")
	}
	return out
}

// namedSummary says what the run did, after its record, and returns the last of the next steps.
func (r *run) namedSummary() string {
	for _, s := range r.plan.SubkeyChanges.Added {
		r.console.Err("key %s: added, %s", s.Fingerprint, addedState(s))
	}
	for _, s := range r.plan.SubkeyChanges.Ended {
		r.console.Err("key %s%s: ended as %s", s.Fingerprint, endedPlace(s), s.Reason)
	}
	return strings.Join(append(r.plan.endedWanted(), "Then run ritueel status, which says what is due."), " ")
}
