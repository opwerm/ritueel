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
// 11 and 12). A key is ended and never removed. Only the judgement, the plan's member and the words are here. The
// signatures, the trust set, the journal and the record are those of the revocation of a lost card (card_revoke_plan.go).
//
// One ceremony ends keys of one main key, because a run signs with one key. Keys of two main keys are two ceremonies, one
// after the other.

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

// EndedKeys is what the judgement found out about the named keys, for the plan.
type EndedKeys struct {
	// Keys are the named keys in the order of the certificate, so that one set of answers makes one plan.
	Keys []files.EndedKey
	// LeavesWithout are the capabilities for which the main key has no valid subkey after the ceremony.
	LeavesWithout []string
}

// JudgeEndedKeys judges the end of the named keys at the time at. It writes nothing and signs nothing. The main key that
// signs is By of the result: the published key, or the adopted one during the overlap.
func JudgeEndedKeys(ctx context.Context, fsys fsx.FS, named []EndKey, at time.Time) (*CardRevocation, error) {
	reasons, err := endReasons(named)
	if err != nil {
		return nil, err
	}
	st, err := revocableState(ctx, fsys, "the end of a day-to-day key", "the end of single day-to-day keys")
	if err != nil {
		return nil, err
	}
	at = at.UTC().Truncate(time.Second)
	main, err := mainKeyOf(st, named)
	if err != nil {
		return nil, err
	}
	switch {
	case main.Revoked:
		return nil, refused(ReasonKeyRevoked, "the main key %s is revoked, and with it every day-to-day key of it is ended: nothing is left to end", main.Label)
	case main.EndedAt(at):
		return nil, refused(ReasonKeyExpired, "the main key %s has ended, and with it every day-to-day key of it: nothing is left to end", main.Label)
	case main.Role != personalstate.RolePublished && main.Role != personalstate.RoleAdopted:
		return nil, refused(ReasonNoSuchKey, "the main key %s is neither your published key nor the key that you brought along, so no day-to-day key is ended with it", main.Label)
	}
	out := &CardRevocation{At: at, By: *main, state: st, named: &EndedKeys{}}
	bound := st.SubkeyDelegations()
	var ended []string
	for _, s := range main.Subkeys {
		reason, ok := reasons[s.Fingerprint]
		if !ok {
			continue
		}
		if s.Revoked || s.HasEnd && !s.End.After(at) {
			return nil, refused(ReasonAlreadyEnded, "the key %s has ended already: leave it out", s.Fingerprint)
		}
		b := bound[s.Fingerprint]
		out.named.Keys = append(out.named.Keys, files.EndedKey{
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

// endReasons gives the reason of each named key by its fingerprint.
func endReasons(named []EndKey) (map[string]openpgp.Reason, error) {
	if len(named) == 0 || len(named) > files.MaxEndedKeys {
		return nil, fmt.Errorf("ceremony: one run ends 1 to %d day-to-day keys", files.MaxEndedKeys)
	}
	out := map[string]openpgp.Reason{}
	for _, k := range named {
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
func mainKeyOf(st *personalstate.State, named []EndKey) (*personalstate.MainKey, error) {
	var main *personalstate.MainKey
	for _, n := range named {
		found := false
		for i := range st.MainKeys {
			k := &st.MainKeys[i]
			if !slices.ContainsFunc(k.Subkeys, func(s personalstate.Subkey) bool { return s.Fingerprint == n.Fingerprint }) {
				continue
			}
			found = true
			if main != nil && main != k {
				return nil, refused(ReasonTwoMainKeys, "the named keys belong to the main keys %s and %s, and one run signs with one main key: "+
					"end the keys of one of them, and then those of the other in a second run", main.Label, k.Label)
			}
			main = k
		}
		if !found {
			return nil, refused(ReasonNoSuchKey, "no main key of the bundle has a day-to-day key with the fingerprint %s: "+
				"ritueel keys publish --find-older shows the fingerprints; the fingerprint of a main key is not one of them", jsonset.EscapeExact(n.Fingerprint))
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

// makeEndPlan judges the named keys and makes the plan at the time of env.
func makeEndPlan(ctx context.Context, fsys fsx.FS, named []EndKey, env Env) (*cardPlan, error) {
	now, err := env.now()
	if err != nil {
		return nil, err
	}
	c, err := JudgeEndedKeys(ctx, fsys, named, now)
	if err != nil {
		return nil, err
	}
	return planRevocation(ctx, fsys, c, env)
}

// EndsKeys reports whether the plan ends day-to-day keys that the person named.
func (p *PlanOut) EndsKeys() bool { return p != nil && p.EndedKeys != nil }

// namedKeys are the keys that the plan ends, as the person named them.
func (p *PlanOut) namedKeys() []EndKey {
	if !p.EndsKeys() {
		return nil
	}
	var out []EndKey
	for _, k := range p.EndedKeys.Subkeys {
		out = append(out, EndKey{Fingerprint: k.Fingerprint, Reason: reasonOfWord(k.Reason)})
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

// endedWords are the lines of the plan that a person reads before the confirmation.
func (p *PlanOut) endedWords() []string {
	r, esc := p.EndedKeys, jsonset.EscapeExact
	signer := fmt.Sprintf("the key %s that you brought along signs with its key file", esc(r.Label))
	if r.RootCard != nil {
		signer = fmt.Sprintf("the published key %s signs on the root card %s, serial %s, with %s", esc(r.Label), esc(r.RootCard.Card), esc(r.RootCard.Serial), plural(p.Plan.Touches, "touch", "touches"))
	}
	out := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("ends %s of the main key %s; %s", plural(int64(len(r.Subkeys)), "day-to-day key", "day-to-day keys"), esc(r.Label), signer),
	}
	for _, s := range r.Subkeys {
		out = append(out, "  "+capabilityWords(s.Capabilities)+endedPlace(s)+": key "+groupedFingerprint(s.Fingerprint)+": "+endReasonWords(s.Reason))
	}
	out = append(out, "a key is ended and never removed: once the new certificate is published, these keys stop being valid, and they stay in it, marked as ended. The main key and every other key stay as they are.")
	out = append(out, p.endedConsequences()...)
	if p.testKey() {
		out = append(out, TestKeyWords)
	}
	out = append(out, "writes: "+esc(r.Writes[0])+", "+esc(r.Writes[1]))
	limit := p.limit(AcceptedChangeLimit, AcceptedTestChangeLimit)
	if r.RootCard != nil {
		limit = AcceptedRootCardLimit
	}
	return append(out, limit, "plan digest "+esc(p.SHA256))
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
	r := p.EndedKeys
	has := func(is func(files.EndedKey) bool) bool { return slices.ContainsFunc(r.Subkeys, is) }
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
func endedCards(r *files.EndedKeysPlan) []string {
	var out []string
	for _, s := range r.Subkeys {
		if name := jsonset.EscapeExact(s.Card); s.Card != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// endedWanted says what the person changes in want/, so that the next apply asks for no ended key again. A ceremony never
// writes a wanted file (record 0005).
func (p *PlanOut) endedWanted() []string {
	r := p.EndedKeys
	var names []string
	for _, s := range r.Subkeys {
		if s.Delegation != "" {
			names = append(names, wanted.DelegationsDir+"/"+jsonset.EscapeExact(s.Delegation)+".yaml")
		}
	}
	var out []string
	if len(names) > 0 {
		out = append(out, "afterwards take "+strings.Join(names, ", ")+" out of the bundle, if still there: apply makes no key for an ended one again. A new key needs a delegation with a new name.")
	}
	// the encryption key of the adopted key is not taken over, so only the published key gets a new one
	if r.Fingerprint == r.Published && slices.Contains(r.LeavesWithout, "encrypt") {
		out = append(out, "for a new encryption key, write a higher encryption_generation into the root file and run ritueel apply; without it apply stops and names the number.")
	}
	return out
}

// endedSummary says what the run did, after its record, and returns the last of the next steps.
func (r *run) endedSummary() string {
	for _, s := range r.plan.EndedKeys.Subkeys {
		r.console.Err("key %s%s: ended as %s", s.Fingerprint, endedPlace(s), s.Reason)
	}
	return strings.Join(append(r.plan.endedWanted(), "Then run ritueel status, which says what is due."), " ")
}
