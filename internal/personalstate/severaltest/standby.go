package severaltest

import (
	"maps"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/wanted"
)

// Reborn is the time of the birth of a later standby.
var Reborn = Born.AddDate(0, 2, 0)

// Standby is a birth of one standby key.
type Standby struct {
	// Label is the label of the new key, and By that of the key that certifies it.
	Label, By string
	// NoAdopted leaves out the certification of the adopted key; it is left out too when A is revoked.
	NoAdopted bool
	// RevokedAdopted makes the certification of the adopted key although A is revoked.
	RevokedAdopted bool
	// Stopped is a birth that stopped after it wrote its trust set, and its closing record.
	Stopped bool
	// Edit, when it is set, changes the record of the birth before it is written: what a forger writes.
	Edit func(*files.Record)
}

// NewStandby writes the ceremony of the birth of one standby key.
func (b *Bundle) NewStandby(s Standby) {
	b.t.Helper()
	if !wanted.CardBornKeys() {
		b.t.Fatal("a birth of one key is read only with the switch of the keys on root cards on: the test turns it on")
	}
	b.keys[s.Label] = b.newKey(s.Label)
	before, vouches := slices.Clone(b.labels), maps.Clone(b.vouches)
	b.born = true
	b.labels = append(b.labels, s.Label)
	b.vouchedBy[s.Label] = s.By
	b.certifyAt(s.By, s.Label, Reborn)
	if len(before) == 1 {
		b.published = s.Label // the first birth: there is no other born key
	} else {
		b.publish()
	}
	if !s.NoAdopted && s.By != "A" && (s.RevokedAdopted || b.keys["A"].revocation == nil) {
		b.certifyAt("A", s.Label, Reborn)
	}
	extra := map[string][]byte{}
	revocations := b.rootFile(s.Label, Reborn, extra)
	change := map[string]any{"change": files.ChangeMakeMainKey, "object": "openpgp/" + s.Label}
	r := run{extra: extra, stopped: s.Stopped}
	if s.Stopped {
		k := &files.MainKeyBirthPlan{
			Certifier: &files.MainKeyCertifier{Label: s.By, Fingerprint: b.Fingerprint(s.By)},
			Keys: []files.MainKeyPlan{{Label: s.Label, Card: "root-new", Serial: Serial, Slot: "83", Created: Reborn.Format(time.RFC3339),
				UserIDs: []string{UserID}, CardSteps: files.StepsOfMainKey(false)}},
			Reasons: []string{}, Writes: []string{}, RevocationFiles: []string{},
		}
		if b.vouches[personalset.VouchName(s.Label, "A")] != nil {
			k.Adopted = &files.MainKeyAdopted{Label: "A", Fingerprint: b.Fingerprint("A")}
		}
		r.plan = func(p *files.Plan) { p.Applies, p.MainKeyBirth = []any{change}, k }
	} else {
		r.tweak = func(rec *files.Record) {
			rec.Revocations = revocations
			rec.Applied = append(rec.Applied, change)
			if s.Edit != nil {
				s.Edit(rec)
			}
		}
	}
	b.run(r)
	if s.Stopped {
		b.labels, b.vouches = before, vouches
		delete(b.vouchedBy, s.Label)
	}
}

// Certify adds the certification of the key target by the key issuer to the sets that are written from now on, without
// a ceremony of its own.
func (b *Bundle) Certify(issuer, target string) {
	b.t.Helper()
	b.certifyAt(issuer, target, Reborn)
}

// AddVouch adds the vouch file of the key target by the key issuer to the sets that are written from now on, and leaves
// the certificate of target as it is.
func (b *Bundle) AddVouch(issuer, target string) {
	b.t.Helper()
	k := b.keys[target]
	n := len(k.certs)
	b.certifyAt(issuer, target, Reborn)
	k.certs = k.certs[:n]
}

// Uncertify takes the certification of the key target by the key issuer out of the sets that are written from now on.
func (b *Bundle) Uncertify(issuer, target string) {
	b.t.Helper()
	fp := b.Fingerprint(issuer)
	k := b.keys[target]
	for i := len(k.certs) - 1; i >= 0; i-- {
		if k.certs[i].Issuer() == fp {
			k.certs = slices.Delete(k.certs, i, i+1)
		}
	}
	delete(b.vouches, personalset.VouchName(target, issuer))
}

// Drop takes the key out of the sets that are written from now on, with its vouch files.
func (b *Bundle) Drop(label string) {
	b.labels = slices.DeleteFunc(b.labels, func(l string) bool { return l == label })
	for _, by := range []string{"A", "B", "C"} {
		delete(b.vouches, personalset.VouchName(label, by))
	}
}
