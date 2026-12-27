package severaltest

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// RenewedItem is one subkey that a renewal signs again: its object, delegations/<name> or <root>/encryption, and its
// fingerprint.
type RenewedItem struct{ Object, Key string }

// Renewal is one renewal as [Bundle.Renew] writes it. The members after Stopped spoil it, for the tests of what refuses
// it.
type Renewal struct {
	// By is the label of the key that signs, and At the creation time of its signatures.
	By string
	At time.Time
	// Subkeys get a new binding that ends 13 months after At.
	Subkeys []RenewedItem
	// Self signs the self-signatures of By again, with an end 3 years after At.
	Self bool
	// Standbys are the labels of the keys whose certification by By is signed again.
	Standbys []string
	// Stopped is a renewal that wrote its trust set and was closed, and NoSet one that was closed before it wrote one.
	Stopped, NoSet bool

	// Ends, when it is not zero, is the new end of the subkeys. KeepVouch leaves the vouch files as they were.
	Ends      time.Time
	KeepVouch bool
	// From, when it is not nil, is an earlier certificate of By, from [Bundle.Certificate]: the bindings are signed from
	// it and put at the end of the certificate of now, whatever it says of the subkey.
	From []byte
	// After changes the bundle after the signatures were made and before the trust set is written.
	After func(*Bundle)
	// Plan changes the plan, and Record the record.
	Plan   func(*files.Plan)
	Record func(*files.Record)
	// Unlisted leaves the newest signature out of the plan, the journal and the record.
	Unlisted bool
	// Extra are files that the ceremony writes and lists beside its trust set.
	Extra map[string][]byte
	// Bad spoils the first new signature of the kind BadKind, a kind of a signature of a record, in the way that the
	// constants say. The journal and the record name the spoiled bytes.
	Bad, BadKind string
}

// Certificate is the certificate of the key with the label without the certifications of others, as it is now.
func (b *Bundle) Certificate(label string) []byte { return slices.Clone(b.keys[label].own) }

// CertifyAgain puts a new certification of the key target by the key issuer into the certificate and into the vouch
// file, which keeps the old ones, with no ceremony: the next trust set holds it.
func (b *Bundle) CertifyAgain(issuer, target string, at time.Time) {
	b.t.Helper()
	b.certifyAt(issuer, target, at)
	var all []*openpgp.Certification
	for _, c := range b.keys[target].certs {
		if c.Issuer() == b.Fingerprint(issuer) {
			all = append(all, c)
		}
	}
	file, err := openpgp.CertificationFile(all...)
	b.vouches[personalset.VouchName(target, issuer)] = must(b, file, err)
}

// RenewalSeed is the record, the transcript, the attempt and the plan of a renewal of a key, for the seeds of fuzz
// targets that read such files.
func RenewalSeed(t testing.TB) (record, transcript, attempt, plan []byte) {
	t.Helper()
	b := New(t)
	b.Adopt()
	b.Birth()
	sign := b.BindCard("B", "sign", "work", Card{Name: "day", Serial: "7000001"}, true, Born.Add(time.Hour))
	b.Renew(Renewal{By: "B", At: Born.AddDate(1, 0, 0), Self: true, Standbys: []string{"C"},
		Subkeys: []RenewedItem{{Object: "delegations/work", Key: sign}}})
	folder := filepath.Join(b.Dir, "history", fmt.Sprintf("2026%04dT100000Z-apply", b.made))
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(folder, name))
		return must(b, data, err)
	}
	return read(files.RecordFile), read(files.TranscriptFile), read(files.AttemptFile), read(files.PlanFile)
}

// Set is the folder of the newest trust set that a completed ceremony wrote.
func (b *Bundle) Set() string { return b.newestSet }

type madeSignature struct{ digest, kind string }

// Renew writes a renewal.
func (b *Bundle) Renew(r Renewal) {
	b.t.Helper()
	k := b.keys[r.By]
	previous := b.newestSet
	before := map[string][]byte{}
	for label := range b.keys {
		if label == "A" || b.born {
			before[label] = b.full(label)
		}
	}
	oldOwn, oldVouches := map[string][]byte{}, maps.Clone(b.vouches)
	oldCerts := map[string][]*openpgp.Certification{}
	for label, key := range b.keys {
		oldOwn[label], oldCerts[label] = key.own, slices.Clone(key.certs)
	}
	from := k.own
	if r.From != nil {
		from = r.From
	}
	key := b.read(from)
	var digests [][]byte
	signer := recorder{k.signer, &digests}
	first := map[string][]byte{} // the first new signature of each kind
	keep := func(kind string, sig []byte) {
		if first[kind] == nil {
			first[kind] = sig
		}
	}
	issuer, err := openpgp.NewAdoptedIssuer(key, signer)
	issuer = must(b, issuer, err)
	fp := key.Primary.Fingerprint

	var items []files.RenewalItem
	var ext *openpgp.Extension
	when := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	if r.Self {
		ends := r.At.AddDate(3, 0, 0)
		items = append(items, files.RenewalItem{Object: "roots/" + r.By, Key: fp, EndsBefore: when(key.SigningBasis().ExpiryEarliest), Ends: when(ends)})
		p, err := openpgp.RenewalExtension(key, r.At, ends)
		p = must(b, p, err)
		ext, err = openpgp.ExtendAdopted(rand.Reader, issuer, p)
		ext = must(b, ext, err)
		keep(files.KindPrimarySelfSignature, ext.Additions()[0].Signature())
	}
	var bindings []*openpgp.RenewedBinding
	ends := r.At.AddDate(0, 13, 0)
	if !r.Ends.IsZero() {
		ends = r.Ends
	}
	for _, s := range r.Subkeys {
		i := slices.IndexFunc(key.Subkeys, func(x openpgp.ForeignSubkey) bool { return x.Fingerprint == s.Key })
		if i < 0 {
			b.t.Fatalf("no subkey %s", s.Key)
		}
		items = append(items, files.RenewalItem{Object: s.Object, Key: s.Key, EndsBefore: when(key.Subkeys[i].Expires), Ends: when(ends)})
		binding, err := openpgp.RenewBinding(rand.Reader, issuer, key, openpgp.RenewBindingParams{CeremonyTime: r.At, Subkey: s.Key, Ends: ends, Extension: ext})
		bindings = append(bindings, must(b, binding, err))
		keep(files.KindSubkeyBinding, binding.Signature())
	}
	switch {
	case r.From != nil:
		for _, binding := range bindings {
			k.own = append(slices.Clone(k.own), binding.Signature()...)
		}
	case ext != nil || len(bindings) > 0:
		own, err := openpgp.MergeRenewal(k.own, ext, bindings...)
		k.own = must(b, own, err)
	}
	for _, label := range r.Standbys {
		t := b.keys[label]
		name := personalset.VouchName(label, r.By)
		issuerKey, target := b.read(k.own), b.read(t.own)
		is, err := openpgp.NewAdoptedIssuer(issuerKey, signer)
		is = must(b, is, err)
		var mine []*openpgp.Certification
		for _, c := range t.certs {
			if c.Issuer() == fp {
				mine = append(mine, c)
			}
		}
		end := mine[len(mine)-1].Expires()
		plan, err := openpgp.PlanCertification(issuerKey, target, openpgp.CertificationParams{CeremonyTime: r.At, UserIDs: []string{UserID}})
		plan = must(b, plan, err)
		certs, err := openpgp.Certify(rand.Reader, is, plan)
		certs = must(b, certs, err)
		items = append(items, files.RenewalItem{Object: "vouches/" + name, Key: target.Primary.Fingerprint, EndsBefore: when(end), Ends: when(certs[0].Expires())})
		keep(files.KindOpenPGPVouch, certs[0].Signature())
		t.certs = append(t.certs, certs...)
		file, err := openpgp.CertificationFile(append(mine, certs...)...)
		b.vouches[name] = must(b, file, err)
	}
	if r.KeepVouch {
		b.vouches = maps.Clone(oldVouches)
	}
	if r.After != nil {
		r.After(b)
	}

	if r.Bad != "" {
		b.spoil(r.Bad, first[r.BadKind], b.keys[r.By].own, digests)
	}

	var made []madeSignature
	for _, label := range slices.Sorted(maps.Keys(before)) {
		added, err := openpgp.AddedSignatures(before[label], b.full(label))
		if err != nil {
			continue // a test changed more than signatures, which no record names
		}
		for _, a := range added {
			kind := files.KindPrimarySelfSignature
			switch {
			case a.Subkey != "":
				kind = files.KindSubkeyBinding
			case a.Issuer != b.Fingerprint(label):
				kind = files.KindOpenPGPVouch
			}
			made = append(made, madeSignature{hex.EncodeToString(a.SHA256[:]), kind})
		}
	}
	if r.Unlisted {
		made = made[:len(made)-1]
	}
	var journal []byte
	var planned, recorded []any
	for i, m := range made {
		entry := map[string]any{"n": i + 1, "kind": m.kind, "key": fp, "derived": true}
		planned = append(planned, entry)
		signed := maps.Clone(entry)
		signed["signature_sha256"] = m.digest
		recorded = append(recorded, signed)
		line, err := (&files.SignatureLine{At: when(r.At), N: int64(i + 1), Kind: m.kind, Key: fp, SignatureSHA256: m.digest}).Canonical()
		journal = append(append(journal, must(b, line, err)...), '\n')
	}
	var applies []any
	var objects []string
	for _, item := range items {
		if !slices.Contains(objects, item.Object) {
			objects = append(objects, item.Object)
			applies = append(applies, map[string]any{"change": files.ChangeRenew, "object": item.Object})
		}
	}
	x := run{root: r.By, extra: r.Extra, stopped: r.Stopped || r.NoSet, noSet: r.NoSet}
	x.plan = func(p *files.Plan) {
		sequence := b.sequence
		if r.NoSet {
			sequence++
		}
		p.TrustSequence = &sequence
		p.Root = &files.PlanRoot{Label: r.By, Store: files.StorePIV, OpenPGP: b.Fingerprint(r.By)}
		if r.By == "A" {
			p.Root.Store, p.Root.Copyable = files.StoreSoftware, true
		}
		p.Applies, p.Signatures = applies, planned
		p.Renewal = &files.RenewalPlan{PreviousSet: previous, Items: items, Writes: []string{"trust/" + fmt.Sprint(sequence) + "-*"}}
		if r.Plan != nil {
			r.Plan(p)
		}
	}
	x.tweak = func(rec *files.Record) {
		if !r.Stopped && !r.NoSet {
			rec.Signatures = recorded
			rec.SignaturesSHA256 = files.Digest(journal)
			folder := rec.Ceremony
			b.put("history/"+folder+"/"+files.SignaturesFile, journal)
		}
		if r.Record != nil {
			r.Record(rec)
		}
	}
	b.run(x)
	if r.Stopped || r.NoSet {
		for label, key := range b.keys {
			key.own, key.certs = oldOwn[label], oldCerts[label]
		}
		b.vouches = oldVouches
	}
}
