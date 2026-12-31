package personalstate

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/wanted"
)

// What the main keys of a person have bound, and which cards were written for a key that is not the published one.
// A subkey stays bound to its main key for as long as it lives, whatever key is the active one.

// BoundSubkey is a subkey that a certificate of a main key holds, in the newest trust set or in a closed one.
type BoundSubkey struct {
	// Label is the label of the main key that binds it, and "" for a certificate of a closed set whose key is no main
	// key of the bundle.
	Label string
	// Fingerprint is the fingerprint of the subkey, and "" for a key that cannot be read.
	Fingerprint string
	// PublicKeySHA256 is the digest of the public key, as the journal of births gives it. It is "" for a key that is not
	// an ECDSA key on P-384: no card makes another key here.
	PublicKeySHA256 string
	// ClosedSet is the folder name, without trust/, of the closed set that alone holds the subkey, and "" for a subkey
	// of the newest set.
	ClosedSet string
}

// BoundSubkeys lists the subkeys of the certificates of every main key: those of the newest set, then those that only a
// closed set holds. Revoked and ended subkeys are listed too: what a main key has bound is never free. It reads the
// closed sets from fsys, and a set that cannot be read is an error.
func (st *State) BoundSubkeys(fsys fsx.FS) ([]BoundSubkey, error) {
	var out []BoundSubkey
	seen := map[string]bool{}
	labels := map[string]string{} // by fingerprint of the primary
	add := func(label, set string, cert []byte) error {
		const tagSubkey = 14
		r := packet.NewOpaqueReader(bytes.NewReader(cert))
		for {
			p, err := r.Next()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if p.Tag != tagSubkey || seen[label+"/"+string(p.Contents)] {
				continue
			}
			seen[label+"/"+string(p.Contents)] = true
			sub, err := boundSubkey(p)
			if err != nil {
				return err
			}
			sub.Label, sub.ClosedSet = label, set
			out = append(out, sub)
		}
	}
	for _, k := range st.MainKeys {
		labels[k.Fingerprint] = k.Label
		if err := add(k.Label, "", k.Certificate); err != nil {
			return nil, fault(StageFiles, err, "the certificate of the key %s cannot be read, so which keys it bound is not known", k.Label)
		}
	}
	for _, c := range st.Closed {
		if c.BeforeAdoption { // it made no subkey, and its set may be of another key
			continue
		}
		for _, f := range c.files {
			parts := strings.Split(f.Path, "/")
			if len(parts) != 3 || path.Ext(f.Path) != personalset.CertificateExt {
				continue // the armoured form, or a vouch file
			}
			b, err := fsx.ReadFile(fsys, f.Path)
			if err == nil && files.Digest(b) != f.SHA256 {
				err = errors.New("a file of the set is not the one that the closing record lists")
			}
			if err == nil {
				err = add(labels[strings.TrimSuffix(parts[2], personalset.CertificateExt)], parts[1], b)
			}
			if err != nil {
				return nil, fault(StageFiles, err, "the closed trust set trust/%s cannot be read, so which keys were bound is not known", jsonset.EscapeExact(parts[1]))
			}
		}
	}
	return out, nil
}

// boundSubkey takes the fingerprint and the public key of one subkey packet. A key of a kind that is not read keeps
// its place in the list with neither.
func boundSubkey(p *packet.OpaquePacket) (BoundSubkey, error) {
	var out BoundSubkey
	if parsed, err := p.Parse(); err == nil {
		if pk, ok := parsed.(*packet.PublicKey); ok {
			out.Fingerprint = hex.EncodeToString(pk.Fingerprint)
		}
	}
	var buf bytes.Buffer
	if err := p.Serialize(&buf); err != nil {
		return out, err
	}
	sub, err := openpgp.ReadSubkey(buf.Bytes())
	if errors.Is(err, openpgp.ErrAlgorithm) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	der, err := x509.MarshalPKIXPublicKey(sub.PublicKey())
	if err != nil {
		return out, err
	}
	out.Fingerprint, out.PublicKeySHA256 = sub.Fingerprint(), files.Digest(der)
	return out, nil
}

// OldCard reports whether the card with the serial is in [State.OldCards].
func (st *State) OldCard(serial string) bool {
	return slices.Contains(st.OldCards, wanted.SerialKey(serial))
}

// WrittenCards are the serials of the cards that any ceremony bound a subkey for, or loaded an encryption key of, under any main key.
func (st *State) WrittenCards(fsys fsx.FS) ([]string, error) {
	return st.oldCards(fsys, &MainKey{Revoked: true})
}

// ranCeremony is a ceremony that a record says ran: completed, or stopped and closed. rec is that record.
type ranCeremony struct {
	folder string
	rec    *files.Record
}

// oldCards are the serials of the cards that a ceremony bound a subkey for, or loaded an encryption key of, under a
// main key other than the published one, or, when the published key is revoked, under any main key. They come from the
// plans of the history and the copies of the card files that each ceremony kept, never from the wanted files of today.
func (st *State) oldCards(fsys fsx.FS, published *MainKey) ([]string, error) {
	var out []string
	current := func(fingerprint string) bool { return !published.Revoked && fingerprint == published.Fingerprint }
	for _, c := range st.Facts.ran {
		words := "the plan of history/" + jsonset.EscapeExact(c.folder) + " or a card file of it cannot be read, so which cards it wrote is not known"
		var plan *files.Plan
		var err error
		if c.rec.Closes != nil {
			plan, err = closedPlanOf(fsys, c.rec, words)
		} else {
			plan, err = planAt(fsys, c.folder, c.rec.PlanSHA256, words)
		}
		if err != nil {
			return nil, err
		}
		if l := plan.CardLoad; l != nil && !current(st.Facts.keyUnder[l.Key.Sealed]) {
			out = append(out, wanted.SerialKey(l.Serial))
		}
		if plan.Bindings == nil {
			continue
		}
		var b struct {
			Fingerprint string `json:"fingerprint"`
			CardSerial  string `json:"card_serial"`
			Subkeys     []struct {
				Card string `json:"card"`
			} `json:"subkeys"`
		}
		if err := json.Unmarshal(plan.Bindings, &b); err != nil {
			return nil, fault(StageFiles, err, "%s", words)
		}
		if current(b.Fingerprint) {
			continue
		}
		if b.CardSerial != "" {
			out = append(out, wanted.SerialKey(b.CardSerial))
		}
		for _, s := range b.Subkeys {
			if s.Card == "" {
				continue
			}
			serial, err := serialThen(fsys, c.folder, plan, s.Card, words)
			if err != nil {
				return nil, err
			}
			out = append(out, serial)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// LostCard reports whether the card with the serial is in [State.LostCards].
func (st *State) LostCard(serial string) bool {
	return st != nil && slices.Contains(st.LostCards, wanted.SerialKey(serial))
}

// lostCards are the serials of the cards for which a completed binding made a subkey that a main key has revoked. The
// serial is the one of the copy of the card file that the binding kept.
func (st *State) lostCards(fsys fsx.FS) ([]string, error) {
	revoked := map[string]bool{}
	for _, k := range st.MainKeys {
		for _, s := range k.Subkeys {
			if s.Revoked {
				revoked[s.Fingerprint] = true
			}
		}
	}
	if len(revoked) == 0 {
		return nil, nil
	}
	var out []string
	for _, c := range st.Facts.ran {
		// a renewal binds nothing: the card of its request was counted at the binding, and its plan may keep no card file
		if c.rec.Closes != nil || kindOfChanges(c.rec) == KindRenewal || !slices.ContainsFunc(c.rec.Requests, func(r files.RecordRequest) bool { return revoked[r.Key] }) {
			continue
		}
		words := "the plan of history/" + jsonset.EscapeExact(c.folder) + " or a card file of it cannot be read, so which cards were revoked is not known"
		plan, err := c.plan(fsys, words)
		if err != nil {
			return nil, err
		}
		for _, r := range c.rec.Requests {
			if !revoked[r.Key] {
				continue
			}
			if r.Policy == nil {
				return nil, fault(StageFiles, nil, "%s", words)
			}
			if r.Policy.Delegation.Card == "" {
				continue // a signing key in the cloud key service is on no card
			}
			serial, err := serialThen(fsys, c.folder, plan, r.Policy.Delegation.Card, words)
			if err != nil {
				return nil, err
			}
			out = append(out, serial)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// serialThen is the serial of the card with the name, as the card file of the ceremony in folder gave it.
func serialThen(fsys fsx.FS, folder string, plan *files.Plan, name, words string) (string, error) {
	p := wanted.CardsDir + "/" + name + ".yaml"
	i := slices.IndexFunc(plan.Wanted, func(f files.FileRef) bool { return f.Path == p })
	if i < 0 {
		return "", fault(StageFiles, nil, "%s", words)
	}
	b, err := fsx.ReadFile(fsys, "history/"+folder+"/"+files.WantedDir+"/"+p)
	if err != nil {
		return "", fileFault("the copy of a card file in history/"+jsonset.EscapeExact(folder), err)
	}
	if files.Digest(b) != plan.Wanted[i].SHA256 {
		return "", fault(StageFiles, nil, "%s", words)
	}
	card, err := wanted.ParseCard(name, b)
	if err != nil {
		return "", fault(StageFiles, err, "%s", words)
	}
	return card.SerialKey(), nil
}

// EncryptionOf are the encryption keys that were made under the main key: its current one, the ones that it replaced,
// and the backups that stopped makes under it left. A key of another main key is never among them. A make whose plan
// names no key is of the adopted key. Held stays the count of the whole history.
func (st *State) EncryptionOf(k *MainKey) Encryption {
	var out Encryption
	if st.Facts == nil || k == nil {
		return out
	}
	all := st.Facts.Encryption
	out.Held = all.Held
	mine := func(x *EncryptionKey) bool {
		return x != nil && (x.Under == k.Fingerprint || x.Under == "" && k.Role == RoleAdopted)
	}
	for _, x := range append(slices.Clone(all.Replaced), all.Current) {
		if !mine(x) {
			continue
		}
		if out.Current != nil {
			out.Replaced = append(out.Replaced, out.Current)
		}
		out.Current = x
	}
	for _, x := range all.Candidates {
		if mine(x) {
			out.Candidates = append(out.Candidates, x)
		}
	}
	return out
}
