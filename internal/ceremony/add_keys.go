package ceremony

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file adds day-to-day keys that only a copy on a server has, after the person said that they made them (record 0021,
// rule 13). The main key bound such a key long ago, so an addition makes no signature: the subkey and the signatures of
// the main key on it go into the person's own copy. One plan may add keys and end keys, also a key that it adds.
//
// A plan that only adds is confirmed, has an attempt, a journal with no line, a trust set and a record, as every change
// of a key. No card and no key file is opened for it.

// Reason codes of the addition of named keys (exit code 3).
const (
	// ReasonKeyInYourCopy is a key that is in the person's own copy already, with the same signatures or with others.
	ReasonKeyInYourCopy = "key-in-your-copy"
	// ReasonFoundFile is a file of found keys that cannot be read.
	ReasonFoundFile = "found-file"
	// ReasonWeakBinding is a key that the main key bound with SHA-1.
	ReasonWeakBinding = "weak-binding"
	// ReasonCertificateFull is a certificate that would hold more than a certificate may.
	ReasonCertificateFull = "certificate-full"
)

// NamedKeys are the day-to-day keys of one main key that the person named, for one plan.
type NamedKeys struct {
	// Add are the fingerprints of the keys to add. The person said that they made them.
	Add []string
	// Found are the blocks of public keys that a look at the servers saved: [openpgp.FoundSubkeysBlock] makes one for each
	// main key. A key of Add is taken from here, and nothing else is.
	Found []byte
	// End are the keys to end. One may be of Add.
	End []EndKey
}

func (n NamedKeys) none() bool { return len(n.Add)+len(n.End) == 0 }

// fingerprints are all named keys, each once.
func (n NamedKeys) fingerprints() []string {
	var out []string
	for _, fp := range n.Add {
		if !slices.Contains(out, fp) {
			out = append(out, fp)
		}
	}
	for _, k := range n.End {
		if !slices.Contains(out, k.Fingerprint) {
			out = append(out, k.Fingerprint)
		}
	}
	return out
}

// offered is a key of the found file that the person wants, before it is judged.
type offered struct {
	packets openpgp.FoundSubkey
	weak    bool
}

// offer reads the found file and puts each key of Add into keys, the main keys of the state, under the main key that bound
// it. The added keys stand after those of the certificate, in the order of the file.
func (n NamedKeys) offer(keys []personalstate.MainKey) (map[string]offered, error) {
	if len(n.Add) == 0 {
		if len(n.Found) > 0 {
			return nil, errors.New("ceremony: there are found keys, and none is named to be added")
		}
		return nil, nil
	}
	var mains []string
	for _, k := range keys {
		mains = append(mains, k.Fingerprint)
		for _, s := range k.Subkeys {
			if slices.Contains(n.Add, s.Fingerprint) {
				return nil, inYourCopy(s.Fingerprint, k.Label)
			}
		}
	}
	served, err := openpgp.ReadServedKeys(n.Found, mains)
	if err != nil {
		return nil, refused(ReasonFoundFile, "the file of found keys cannot be read: %s; make it again with ritueel keys publish --find-older and --save", jsonset.Escape(err.Error()))
	}
	out := map[string]offered{}
	for i := range keys {
		k := &keys[i]
		copied := served.Keys[k.Fingerprint]
		if copied == nil {
			continue
		}
		for _, s := range copied.Subkeys {
			packets, ok := copied.Found(s.Fingerprint)
			if !ok || !slices.Contains(n.Add, s.Fingerprint) {
				continue
			}
			k.Subkeys = append(slices.Clone(k.Subkeys), personalstate.SubkeyOf(s))
			out[s.Fingerprint] = offered{packets: packets, weak: s.WeakHash}
		}
	}
	for _, fp := range n.Add {
		if _, ok := out[fp]; !ok {
			return nil, refused(ReasonNoSuchKey, "the file of found keys has no key %s with a good signature of one of your main keys, so nothing says that it is yours", jsonset.EscapeExact(fp))
		}
	}
	return out, nil
}

func inYourCopy(fp, label string) error {
	return refused(ReasonKeyInYourCopy, "the key %s is in your own copy already, under the main key %s: it is not added again, and what stands there is never replaced; leave it out", fp, label)
}

// add judges the offered keys of the main key and puts them into its certificate. all are the main keys, and ended says
// which keys are of no use after the plan, because it ends them or they ended before.
func (e *judgedKeys) add(main *personalstate.MainKey, all []personalstate.MainKey, offers map[string]offered, ended func(personalstate.Subkey) bool) error {
	certs := map[string][]byte{}
	for _, k := range all {
		certs[k.Fingerprint] = k.OwnCertificate
	}
	for _, s := range main.Subkeys {
		o, ok := offers[s.Fingerprint]
		if !ok {
			continue
		}
		// a key may stand there under another fingerprint, which a look at the fingerprints does not show
		holder, err := holderOf(certs, o.packets)
		if err != nil {
			return fmt.Errorf("the key %s or a main key of the bundle cannot be read: %w", s.Fingerprint, err)
		}
		if i := slices.IndexFunc(all, func(k personalstate.MainKey) bool { return k.Fingerprint == holder }); i >= 0 {
			return inYourCopy(s.Fingerprint, all[i].Label)
		}
		if o.weak && !ended(s) {
			return refused(ReasonWeakBinding, "the main key %s signed the key %s with SHA-1, which can be forged: it is added only by a plan that ends it too", main.Label, s.Fingerprint)
		}
		a := files.AddedKey{Fingerprint: s.Fingerprint, Capabilities: slices.Clone(s.Capabilities), Revoked: s.Revoked, PacketsSHA256: digestHex(o.packets.Packets)}
		if s.HasEnd {
			a.Ends = timeText(s.End)
		}
		e.Added = append(e.Added, a)
		e.found = append(e.found, o.packets)
	}
	if len(e.found) == 0 {
		return nil
	}
	cert, err := openpgp.MergeFoundSubkeys(main.OwnCertificate, e.found...)
	switch {
	case errors.Is(err, openpgp.ErrForeignLimit):
		return refused(ReasonCertificateFull, "the public key of the main key %s would hold more than a public key may: at most %d day-to-day keys and %d bytes; add fewer keys",
			main.Label, openpgp.MaxForeignSubkeys, openpgp.MaxForeignKeyBytes)
	case err != nil:
		return fmt.Errorf("the found keys do not go into the public key of the main key %s: %w", main.Label, err)
	}
	main.OwnCertificate = cert
	return nil
}

// changesRoot is the member root of the plan. A published key is on its root card, also when nothing is signed. So is the key that a new pair of main
// keys replaces, and onCard says so: a plan that signs nothing names no root card.
func changesRoot(r *files.SubkeyRevocations, test, onCard bool) *files.PlanRoot {
	root := planRootWant(r.Label, r.Fingerprint, test, r.RootCard)
	if r.Fingerprint == r.Published || onCard {
		root.Store, root.Copyable = files.StorePIV, false
	}
	return root
}

// saysOnCard reports whether a plan that signs nothing may say, and does say, that its main key is on a root card. The plan is made again before the run,
// and the key that the bundle holds decides then.
func saysOnCard(r *files.SubkeyRevocations, root *files.PlanRoot) bool {
	return len(r.Subkeys) == 0 && root.Store == files.StorePIV
}

// SignsNothing reports whether the plan only adds day-to-day keys: no key signs, so no card and no key file is asked for.
func (p *PlanOut) SignsNothing() bool { return p.NamesKeys() && len(p.BindSignatures) == 0 }

// underEarlier reports whether the plan changes the subkeys of an earlier key and not of the published one: of the adopted key, or of the one that a new
// pair replaces.
func (p *PlanOut) underEarlier() bool {
	r := p.revocations()
	return r != nil && r.Fingerprint != r.Published
}

// addedWords are the lines of the plan about the keys that it adds.
func (p *PlanOut) addedWords() []string {
	r := p.SubkeyChanges
	if len(r.Added) == 0 {
		return nil
	}
	out := []string{fmt.Sprintf("adds %s to the public key of the main key %s: you say that you made %s",
		plural(int64(len(r.Added)), "day-to-day key", "day-to-day keys"), jsonset.EscapeExact(r.Label), oneOrMore(len(r.Added), "it", "them"))}
	for _, s := range r.Added {
		out = append(out, "  "+capabilityWords(s.Capabilities)+": key "+groupedFingerprint(s.Fingerprint)+": "+addedState(s))
	}
	return append(out,
		"the main key "+jsonset.EscapeExact(r.Label)+" signed "+oneOrMore(len(r.Added), "this key", "these keys")+" long ago, so adding needs no new signature. Nothing else of the copy on the server is taken.",
		"if you did not make "+oneOrMore(len(r.Added), "this key", "one of these keys")+", somebody else can use your main key: do not confirm. Keep the file, and run ritueel keys publish --find-older with --not-mine, which says what to do.")
}

// addingStands is [run.changeStands] for an open attempt of a plan that signs nothing: its journal of signatures stays empty.
func (r *run) addingStands(name string, w *changeProgress) string {
	words := name + " holds an attempt that is open"
	if w.overtaken {
		words = name + " holds the attempt of this run and no record of it, and the attempt may be closed by now"
	}
	words += "; the run signs nothing, so its journal of signatures is empty"
	if w.transcript {
		words += "; transcript.txt may stand"
	}
	switch {
	case w.recordTried:
		return words + "; the trust set " + w.setDir + " stands, and record.json may or may not stand"
	case w.set:
		return words + "; the trust set " + w.setDir + " stands, and no record lists it, so it is not trust and no key was added"
	}
	return words + "; no trust set and no record was written, so no key was added"
}

// addedState says whether an added key is of use.
func addedState(s files.AddedKey) string {
	switch {
	case s.Revoked:
		return "ended already, and it goes in as ended"
	case s.Ends != "":
		return "ends " + s.Ends
	}
	return "has no end"
}

func oneOrMore(n int, one, more string) string {
	if n == 1 {
		return one
	}
	return more
}

// namedDoes says what the plan does with day-to-day keys.
func namedDoes(p *PlanOut) string {
	switch r := p.SubkeyChanges; {
	case len(r.Added) == 0:
		return "ends"
	case len(r.Ended) == 0:
		return "adds"
	}
	return "adds and ends"
}

// namedCommand is the command that makes this plan, as a stop names it.
func (p *PlanOut) namedCommand() string {
	switch r := p.SubkeyChanges; {
	case len(r.Added) == 0:
		return endCommand
	case len(r.Ended) == 0:
		return addCommand
	}
	return addCommand + " and " + strings.TrimPrefix(endCommand, "ritueel revoke ")
}

// addCommand is the command that adds named keys, as a stop names it.
const addCommand = "ritueel revoke --mine and --found"
