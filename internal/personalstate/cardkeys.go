package personalstate

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// What a revocation of one card must name: a card that is lost takes with it the subkeys that were bound for it.

// The answers of [State.CardSubkeys] when there is nothing to list.
var (
	// ErrNoSuchCard is a serial that no ceremony of the history wrote.
	ErrNoSuchCard = errors.New("no ceremony of the history wrote a card with this serial")
	// ErrRootCard is the serial of a card that holds a main key or the secrets of a root card. This list is not for it.
	ErrRootCard = errors.New("the card with this serial is a root card")
	// ErrNothingToRevoke is a card that the history wrote and that has no live subkey.
	ErrNothingToRevoke = errors.New("no subkey that is live was bound for the card with this serial")
)

// CardSubkey is a live subkey that was bound for a card.
type CardSubkey struct {
	// Fingerprint is the fingerprint of the subkey, and Capability sign or authenticate.
	Fingerprint, Capability string
	// Delegation is the name of the delegation that was bound, and Store the key store that its request says. For the
	// store software the history does not show that the key is on the card.
	Delegation, Store string
	// Label and Under are the label and the fingerprint of the main key that bound the subkey.
	Label, Under string
}

// CardSubkeys lists the subkeys that a revocation of the card with the serial must name: those that a completed
// ceremony bound for it and that are live at now, neither revoked nor ended, under a main key that is not revoked. They
// stand by main key, then as the certificate has them. The serial that a card had is the one of the card file that the
// ceremony kept, never of the wanted files of today.
//
// The encryption subkey is not in the list: every card holds it, and the loss of a card does not revoke it. The person
// raises encryption_generation instead. A subkey that the adopted key had when it was adopted is in no list: no
// ceremony says which card holds it.
func (st *State) CardSubkeys(fsys fsx.FS, serial string, now time.Time) ([]CardSubkey, error) {
	key := wanted.SerialKey(serial)
	if key == "" || st.Facts == nil {
		return nil, ErrNoSuchCard
	}
	if st.rootCard(key) {
		return nil, ErrRootCard
	}
	written, bound, err := st.boundFor(fsys, key)
	if err != nil {
		return nil, err
	}
	var out []CardSubkey
	for _, k := range st.MainKeys {
		if k.Revoked {
			continue
		}
		for _, s := range k.Subkeys {
			r, ok := bound[s.Fingerprint]
			if !ok || s.Revoked || s.HasEnd && !s.End.After(now) {
				continue
			}
			out = append(out, CardSubkey{
				Fingerprint: s.Fingerprint, Capability: r.Policy.Delegation.Capability,
				Delegation: r.Stem, Store: r.Store, Label: k.Label, Under: k.Fingerprint,
			})
		}
	}
	switch {
	case len(out) > 0:
		return out, nil
	case written:
		return nil, ErrNothingToRevoke
	}
	return nil, ErrNoSuchCard
}

// CardSerialsOfName are the serials, as [wanted.SerialKey] writes them, that the card file with the name held in the
// ceremonies that ran, each once. It is the history's own name of a card, which stays when the card file is removed.
// More than one serial means that the name stood for more than one card.
func (st *State) CardSerialsOfName(fsys fsx.FS, name string) ([]string, error) {
	if st.Facts == nil || wanted.ValidName(name) != nil {
		return nil, nil
	}
	path := wanted.CardsDir + "/" + name + ".yaml"
	var out []string
	for _, c := range st.Facts.ran {
		words := "the plan of history/" + jsonset.EscapeExact(c.folder) + " or a card file of it cannot be read, so which card a name stands for is not known"
		plan, err := c.plan(fsys, words)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(plan.Wanted, func(f files.FileRef) bool { return f.Path == path }) {
			continue
		}
		serial, err := serialThen(fsys, c.folder, plan, name, words)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, serial) {
			out = append(out, serial)
		}
	}
	return out, nil
}

// SubkeyCards gives, for each subkey that a completed ceremony bound for a card, the name of the card file, by the
// fingerprint of the subkey. It is the name that the record of the ceremony holds, and a card may have another one today.
// An encryption subkey is not in it, because every card may hold it, and neither is a subkey from before the adoption.
func (st *State) SubkeyCards() map[string]string {
	out := map[string]string{}
	if st.Facts == nil {
		return out
	}
	for _, c := range st.Facts.ran {
		if c.rec.Closes != nil {
			continue // it bound nothing
		}
		for _, r := range c.rec.Requests {
			if r.Policy != nil && r.Policy.Delegation.Card != "" {
				out[r.Key] = r.Policy.Delegation.Card
			}
		}
	}
	return out
}

// plan reads the plan of a ceremony that ran: its own, or that of the attempt that its closing record settled.
func (c ranCeremony) plan(fsys fsx.FS, words string) (*files.Plan, error) {
	if c.rec.Closes != nil {
		return closedPlanOf(fsys, c.rec, words)
	}
	return planAt(fsys, c.folder, c.rec.PlanSHA256, words)
}

// rootCard reports whether the serial, as [wanted.SerialKey] writes it, is that of a root card.
func (st *State) rootCard(serial string) bool {
	for s := range st.Facts.RootCards {
		if wanted.SerialKey(s) == serial {
			return true
		}
	}
	return slices.ContainsFunc(st.MainKeys, func(k MainKey) bool { return wanted.SerialKey(k.CardSerial) == serial })
}

// boundFor reads the ceremonies that ran. It reports whether one of them wrote the card with the serial, and gives the
// requests of the completed bindings for that card, by the fingerprint of the subkey. The record of a binding holds
// the fingerprint of every subkey, of a key that the card made too.
func (st *State) boundFor(fsys fsx.FS, serial string) (written bool, bound map[string]files.RecordRequest, err error) {
	for id := range st.Facts.Cards {
		written = written || id.Serial == serial
	}
	bound = map[string]files.RecordRequest{}
	for _, c := range st.Facts.ran {
		words := "the plan of history/" + jsonset.EscapeExact(c.folder) + " or a card file of it cannot be read, so which subkeys a card holds is not known"
		plan, err := c.plan(fsys, words)
		if err != nil {
			return false, nil, err
		}
		if l := plan.CardLoad; l != nil && wanted.SerialKey(l.Serial) == serial {
			written = true
		}
		if plan.Bindings == nil {
			continue
		}
		var b struct {
			CardSerial string `json:"card_serial"`
			Subkeys    []struct {
				Card string `json:"card"`
			} `json:"subkeys"`
		}
		if err := json.Unmarshal(plan.Bindings, &b); err != nil {
			return false, nil, fault(StageFiles, err, "%s", words)
		}
		if wanted.SerialKey(b.CardSerial) == serial {
			written = true
		}
		serialOf := func(name string) (string, error) { return serialThen(fsys, c.folder, plan, name, words) }
		for _, s := range b.Subkeys {
			if s.Card == "" {
				continue
			}
			on, err := serialOf(s.Card)
			if err != nil {
				return false, nil, err
			}
			written = written || on == serial
		}
		if c.rec.Closes != nil {
			continue // it bound nothing
		}
		if c.rec.Requests == nil {
			return false, nil, fault(StageFiles, nil, "the record of history/%s binds subkeys and holds no requests, so which subkeys a card holds is not known", jsonset.EscapeExact(c.folder))
		}
		for _, r := range c.rec.Requests {
			if r.Policy == nil {
				return false, nil, fault(StageFiles, nil, "%s", words)
			}
			if r.Policy.Delegation.Card == "" {
				continue // a signing key in the cloud key service is on no card
			}
			on, err := serialOf(r.Policy.Delegation.Card)
			if err != nil {
				return false, nil, err
			}
			if on == serial {
				bound[r.Key] = r
			}
		}
	}
	return written, bound, nil
}
