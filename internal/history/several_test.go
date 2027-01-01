//go:build linux || darwin

package history

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// mainKey is a primary of a person as the builders make it, with what signs as it.
type mainKey struct {
	label, fp string
	own       []byte // the certificate with what the primary signed
	key       *openpgp.ForeignKey
	signer    *ecdsa.PrivateKey
}

// severalWorld is the adopted key A, the published key B and the standby C of one person, with the certifications, and D,
// a key that no record of the bundle made.
type severalWorld struct {
	a, b, c, d *mainKey
	ab, ac, bc []*openpgp.Certification
	// cb is the standby's certification of the published key, which no rule asks for; ab2 and ac2 are those of the
	// adopted key made again, later.
	cb, ab2, ac2 []*openpgp.Certification
	// ad and bd are those of D, for the cases that need a second standby.
	ad, bd []*openpgp.Certification
}

// secondStandby adds D to the birth, as a standby like C.
func (w *severalWorld) secondStandby(bn *birth) {
	ad, bd := must(openpgp.CertificationFile(w.ad...)), must(openpgp.CertificationFile(w.bd...))
	bn.certs["D"] = must(openpgp.MergeCertifications(w.d.own, append(append([]*openpgp.Certification{}, w.ad...), w.bd...)...))
	bn.vouches["openpgp-D-by-A.pgp"], bn.vouches["openpgp-D-by-B.pgp"] = ad, bd
	bn.roots["D"] = bornRoot("D", w.d.fp, "B", 2, bd)
}

var severalNow = time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)

var makeSeveral = sync.OnceValue(func() *severalWorld {
	key := func(label string) *mainKey {
		s := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
		plan := must(openpgp.PlanPersonPrimary(&s.PublicKey, openpgp.PersonPrimaryParams{
			CreationTime: severalNow.Add(-time.Hour), CeremonyTime: severalNow, ExpiresAt: severalNow.AddDate(3, 0, 0),
			UserIDs: []openpgp.NewIdentity{{Name: "Quokka Tester", Address: "quokka@example.org"}},
		}))
		cert := must(openpgp.NewPersonPrimary(rand.Reader, s, plan))
		k := must(openpgp.ReadForeignCertificate(cert, must(openpgp.ParseHeldDigest(files.Digest(cert)))))
		return &mainKey{label: label, fp: k.Primary.Fingerprint, own: cert, key: k, signer: s}
	}
	w := &severalWorld{a: key("A"), b: key("B"), c: key("C"), d: key("D")}
	certify := func(issuer, target *mainKey, at time.Time) []*openpgp.Certification {
		plan := must(openpgp.PlanCertification(issuer.key, target.key, openpgp.CertificationParams{
			CeremonyTime: at, UserIDs: []string{target.key.UserIDs[0].Text},
		}))
		return must(openpgp.Certify(rand.Reader, must(openpgp.NewAdoptedIssuer(issuer.key, issuer.signer)), plan))
	}
	w.ab, w.ac, w.bc = certify(w.a, w.b, severalNow), certify(w.a, w.c, severalNow), certify(w.b, w.c, severalNow)
	w.cb = certify(w.c, w.b, severalNow)
	w.ad, w.bd = certify(w.a, w.d, severalNow), certify(w.b, w.d, severalNow)
	w.ab2, w.ac2 = certify(w.a, w.b, severalNow.Add(time.Hour)), certify(w.a, w.c, severalNow.Add(time.Hour))
	return w
})

// birth is what a ceremony that births B and C writes: the certificates and vouch files of the set, and the root
// files of the keys.
type birth struct {
	certs   map[string][]byte // label -> certificate
	armour  map[string][]byte // label -> armoured form, when it is not that of the certificate
	vouches map[string][]byte // name -> file
	roots   map[string]*files.RootJSON
	setOf   string // the label of the certificate that names the folder
	// leaveOut is the label of a key whose files are not written, though its root.json is listed
	leaveOut string
	extra    map[string][]byte
	// unlisted are files of the set that the record does not list
	unlisted map[string][]byte
}

func bornRoot(label, fp, by string, row int64, vouch []byte) *files.RootJSON {
	return &files.RootJSON{
		Version: 1, Label: label, Store: files.StorePIV, CreatedAt: "2026-01-02T10:00:00Z",
		OpenPGPFingerprint: fp, OpenPGPCreated: "2026-01-02T09:00:00Z",
		Revocations: map[string]string{files.ReasonCompromised: files.Digest([]byte("c" + label)), files.ReasonSuperseded: files.Digest([]byte("s" + label))},
		StoreRef:    &files.StoreRef{Serial: "1234567", Row: row}, VouchedBy: by,
		Vouches: &files.Vouches{OpenPGPSHA256: files.Digest(vouch)},
	}
}

func adoptedRoot(k *mainKey) *files.RootJSON {
	return &files.RootJSON{
		Version: 1, Label: k.label, Store: files.StoreSoftware, CreatedAt: "2026-01-02T10:00:00Z",
		OpenPGPFingerprint: k.fp, OpenPGPCreated: "2026-01-02T09:00:00Z", Adopted: true,
		Revocations: map[string]string{files.ReasonCompromised: files.Digest([]byte("c")), files.ReasonSuperseded: files.Digest([]byte("s"))},
	}
}

func newBirth(t testing.TB) (*severalWorld, *birth) {
	t.Helper()
	w := makeSeveral()
	ab, ac, bc := must(openpgp.CertificationFile(w.ab...)), must(openpgp.CertificationFile(w.ac...)), must(openpgp.CertificationFile(w.bc...))
	bn := &birth{
		certs: map[string][]byte{
			"A": w.a.own,
			"B": must(openpgp.MergeCertifications(w.b.own, w.ab...)),
			"C": must(openpgp.MergeCertifications(w.c.own, append(append([]*openpgp.Certification{}, w.ac...), w.bc...)...)),
		},
		vouches: map[string][]byte{"openpgp-B-by-A.pgp": ab, "openpgp-C-by-A.pgp": ac, "openpgp-C-by-B.pgp": bc},
		roots: map[string]*files.RootJSON{
			"B": bornRoot("B", w.b.fp, "A", 2, ab),
			"C": bornRoot("C", w.c.fp, "B", 2, bc),
		},
		setOf: "B", armour: map[string][]byte{}, extra: map[string][]byte{}, unlisted: map[string][]byte{},
	}
	return w, bn
}

func (w *severalWorld) fpOf(label string) string {
	return map[string]string{"A": w.a.fp, "B": w.b.fp, "C": w.c.fp, "D": w.d.fp}[label]
}

// renew replaces the adopted key's vouch file of a born key with one that holds its certifications and newer ones,
// and puts the newer ones into the certificate.
func (bn *birth) renew(label string, was, again []*openpgp.Certification) {
	all := append(append([]*openpgp.Certification{}, was...), again...)
	bn.vouches["openpgp-"+label+"-by-A.pgp"] = must(openpgp.CertificationFile(all...))
	bn.certs[label] = must(openpgp.MergeCertifications(bn.certs[label], again...))
}

// write makes a record list the set and the root files of the birth, at a trust number.
func (bn *birth) write(t testing.TB, w *severalWorld, seq int64, tweak ...func(*rec)) func(*rec) {
	t.Helper()
	return func(r *rec) {
		r.set = personalset.SetName(seq, files.Digest(bn.certs[bn.setOf]))
		dir := "trust/" + r.set + "/"
		r.artifacts = map[string][]byte{}
		for label, cert := range bn.certs {
			if label == bn.leaveOut {
				continue
			}
			asc := bn.armour[label]
			if asc == nil {
				asc = must(openpgp.ArmourPublicKey(cert))
			}
			r.artifacts[dir+w.fpOf(label)+".pgp"] = cert
			r.artifacts[dir+w.fpOf(label)+".asc"] = asc
		}
		for name, data := range bn.vouches {
			r.artifacts[dir+"vouches/"+name] = data
		}
		for label, root := range bn.roots {
			r.artifacts["roots/"+label+"/root.json"] = must(root.Canonical())
			for _, p := range files.BornAttestationPaths(root) {
				r.artifacts[p] = []byte(p)
			}
		}
		for name, data := range bn.extra {
			r.artifacts[dir+name] = data
		}
		r.record.TrustSequence = seq
		r.plan.TrustSequence = &seq
		r.record.Root = nil
		r.record.Applied = nil
		for _, label := range slices.Sorted(maps.Keys(bn.roots)) {
			r.record.Applied = append(r.record.Applied, map[string]any{"change": files.ChangeMakeMainKey, "object": "openpgp/" + label})
		}
		for _, f := range tweak {
			f(r)
		}
		r.refresh()
		for name, data := range bn.unlisted {
			r.b.put(dir+name, data)
		}
	}
}

// adoption makes the ceremony that adopts A: the set of one key and its root file.
func adoption(t testing.TB, w *severalWorld) func(*rec) {
	t.Helper()
	root := adoptedRoot(w.a)
	set := qrPersonalFrom(w.a.own, must(openpgp.ArmourPublicKey(w.a.own)), w.a.fp, 1, nil)
	return func(r *rec) {
		set(r)
		r.artifacts["roots/A/root.json"] = must(root.Canonical())
		r.refresh()
	}
}

func born(t testing.TB) (*severalWorld, *birth, *bundle) {
	t.Helper()
	w, bn := newBirth(t)
	b := newBundle(t)
	b.apply(adoption(t, w))
	return w, bn, b
}

// wantOne wants the report to hold a finding of the code at the path whose detail holds the words.
func wantOne(t *testing.T, r *Report, code Code, path, words string) {
	t.Helper()
	for _, f := range r.Findings {
		if f.Code == code && f.Path == path && strings.Contains(f.Detail, words) {
			return
		}
	}
	t.Errorf("no finding %v at %s with %q in %+v", code, path, words, r.Findings)
}

func TestABirthSetWithSeveralKeysIsClean(t *testing.T) {
	w, bn, b := born(t)
	b.apply(bn.write(t, w, 2))
	wantFindings(t, b.run(), nil)
	// a later set of the same keys follows it
	b.apply(bn.write(t, w, 3))
	wantFindings(t, b.run(), nil)
}

// A birth is read by its change word and by its files: a record with one and not the other is refused. The record reader
// refuses a birth record whose root.json files are not exactly those of its words, and a root.json with a vouch file and
// no word. A root.json of a born key with no vouch file and no word passes the reader, and the history refuses it.
func TestABirthWithoutItsChangeWordIsRefused(t *testing.T) {
	word := func(labels ...string) []any {
		var out []any
		for _, l := range labels {
			out = append(out, map[string]any{"change": files.ChangeMakeMainKey, "object": "openpgp/" + l})
		}
		return out
	}
	identity := []any{map[string]any{"change": "identity", "object": "openpgp/B"}}
	const unworded = "applied does not say make-main-key for that key"
	const others = "a birth of main keys lists the root.json of each of its keys, no other root.json, and the vouch files"
	for name, c := range map[string]struct {
		applied []any
		vouched bool // the record lists the vouch files
		words   string
	}{
		"no word":                     {nil, false, unworded},
		"another word":                {identity, false, unworded},
		"no word, with vouch files":   {nil, true, "and applied does not say make-main-key"},
		"another word, with vouches":  {identity, true, "and applied does not say make-main-key"},
		"the word of one key":         {word("B"), true, others},
		"a word with no root":         {word("B", "D"), true, others},
		"more words than a birth has": {word("B", "C", "D"), true, "a birth of main keys is one change make-main-key or two"},
	} {
		t.Run(name, func(t *testing.T) {
			w, bn, b := born(t)
			r := b.apply(bn.write(t, w, 2, func(r *rec) {
				r.record.Applied = c.applied
				if !c.vouched {
					maps.DeleteFunc(r.artifacts, func(path string, _ []byte) bool { return strings.Contains(path, "/vouches/") })
				}
			}))
			wantOne(t, b.run(), RecordInvalid, "history/"+r.folder+"/record.json", c.words)
		})
	}
}

func TestWhatASetWithSeveralKeysMayNotBe(t *testing.T) {
	cases := map[string]struct {
		before bool // a birth of B and C stands before the ceremony under test
		change func(w *severalWorld, bn *birth)
		tweak  func(r *rec)
		member string // the path inside the set, "" for the set
		words  string
	}{
		"a vouch file by a key that is not of the bundle": {
			change: func(w *severalWorld, bn *birth) { bn.vouches["openpgp-B-by-D.pgp"] = bn.vouches["openpgp-B-by-A.pgp"] },
			member: "vouches/openpgp-B-by-D.pgp", words: "names a key that is not a key of the set",
		},
		"a vouch file that another key made": {
			change: func(w *severalWorld, bn *birth) { bn.vouches["openpgp-B-by-C.pgp"] = bn.vouches["openpgp-B-by-A.pgp"] },
			member: "vouches/openpgp-B-by-C.pgp", words: "is not a certification",
		},
		"a vouch file of the adopted key": {
			change: func(w *severalWorld, bn *birth) { bn.vouches["openpgp-A-by-B.pgp"] = bn.vouches["openpgp-B-by-A.pgp"] },
			member: "vouches/openpgp-A-by-B.pgp", words: "not born on a card",
		},
		"a second published key": {
			change: func(w *severalWorld, bn *birth) {
				bn.roots["C"] = bornRoot("C", w.c.fp, "A", 2, bn.vouches["openpgp-C-by-A.pgp"])
			},
			words: "a second published key",
		},
		"no published key": {
			change: func(w *severalWorld, bn *birth) {
				bn.roots["B"] = bornRoot("B", w.b.fp, "C", 2, bn.vouches["openpgp-B-by-A.pgp"])
			},
			words: "no published key",
		},
		// The history carries no signature: who can write the bundle can take B out of the set and of the records and
		// leave the standby with the adopted key's vouch only.
		"the standby made to count as published": {
			change: func(w *severalWorld, bn *birth) {
				delete(bn.certs, "B")
				delete(bn.roots, "B")
				delete(bn.vouches, "openpgp-B-by-A.pgp")
				delete(bn.vouches, "openpgp-C-by-B.pgp")
				bn.certs["C"] = must(openpgp.MergeCertifications(w.c.own, w.ac...))
				bn.roots["C"] = bornRoot("C", w.c.fp, "A", 2, bn.vouches["openpgp-C-by-A.pgp"])
				bn.setOf = "C"
			},
			words: "no standby that the published key vouched for",
		},
		"a key that no record made": {
			change: func(w *severalWorld, bn *birth) { delete(bn.roots, "C") },
			member: "C.pgp", words: "no record of the bundle made or adopted",
		},
		"no adopted key": {
			change: func(w *severalWorld, bn *birth) { delete(bn.certs, "A") },
			words:  "does not hold the adopted key",
		},
		"the folder named by the standby": {
			change: func(w *severalWorld, bn *birth) { bn.setOf = "C" },
			words:  "the name of the folder",
		},
		"the armoured form of another certificate": {
			change: func(w *severalWorld, bn *birth) { bn.armour["B"] = must(openpgp.ArmourPublicKey(w.b.own)) },
			member: "B.asc", words: "armoured form",
		},
		"a certificate under another name": {
			change: func(w *severalWorld, bn *birth) { bn.certs["B"] = bn.certs["C"] },
			member: "B.pgp", words: "another key",
		},
		"a certification that no vouch file holds": {
			change: func(w *severalWorld, bn *birth) { delete(bn.vouches, "openpgp-C-by-A.pgp") },
			member: "C.pgp", words: "no vouch file of the set holds",
		},
		"no certification of the adopted key in the certificate": {
			change: func(w *severalWorld, bn *birth) { bn.certs["B"] = w.b.own },
			member: "B.pgp", words: "does not hold the certification of the adopted key",
		},
		"no vouch file of the adopted key": {
			change: func(w *severalWorld, bn *birth) {
				delete(bn.vouches, "openpgp-C-by-A.pgp")
				bn.certs["C"] = must(openpgp.MergeCertifications(w.c.own, w.bc...))
			},
			member: "vouches", words: "by the adopted key",
		},
		"a certification out of the place where it is written": {
			change: func(w *severalWorld, bn *birth) {
				sig := w.ab[0].Signature()
				// before the self-certification of the user ID
				cut := len(w.b.own) - len(selfSignatureOf(w.b.own))
				bn.certs["B"] = append(append(append([]byte{}, w.b.own[:cut]...), sig...), w.b.own[cut:]...)
			},
			member: "B.pgp", words: "where ritueel writes them",
		},
		"another vouch digest in root.json": {
			change: func(w *severalWorld, bn *birth) { bn.roots["C"] = bornRoot("C", w.c.fp, "B", 2, []byte("other")) },
			member: "vouches/openpgp-C-by-B.pgp", words: "that the root.json of the key names",
		},
		"a file that is no part of a set": {
			change: func(w *severalWorld, bn *birth) { bn.extra["notes.txt"] = []byte("x") },
			member: "notes.txt", words: "is not a file of a set",
		},
		"a file in the folder of vouches that is none": {
			change: func(w *severalWorld, bn *birth) { bn.vouches["notes.txt"] = []byte("x") },
			member: "vouches/notes.txt", words: "is not a vouch file",
		},
		"a file that the record does not list": {
			change: func(w *severalWorld, bn *birth) { bn.unlisted["vouches/openpgp-B-by-C.pgp"] = []byte("x") },
			member: "vouches/openpgp-B-by-C.pgp", words: "is not listed",
		},
		"a key without its armoured form": {
			tweak: func(r *rec) {
				for p := range r.artifacts {
					if strings.HasSuffix(p, ".asc") {
						delete(r.artifacts, p)
						return
					}
				}
			},
			member: "*", words: "has not both",
		},
		// The record of a birth names no root: the ceremony that does is a later one, which bears no key.
		"a record that names a key that the set does not hold": {
			before: true,
			change: func(_ *severalWorld, bn *birth) { bn.roots = nil },
			tweak: func(r *rec) {
				root := &files.PlanRoot{Label: "D", Store: "piv", OpenPGP: makeSeveral().d.fp}
				r.record.Root, r.plan.Root = root, root
			},
			words: "is not that of the published key",
		},
		"a record that names the adopted key": {
			before: true,
			change: func(_ *severalWorld, bn *birth) { bn.roots = nil },
			tweak: func(r *rec) {
				root := &files.PlanRoot{Label: "A", Store: "software", OpenPGP: makeSeveral().a.fp}
				r.record.Root, r.plan.Root = root, root
			},
			words: "is not that of the published key",
		},
		// a birth is of one key or two, so the third key has a record of its own
		"a born key left out of the set": {
			before: true,
			change: func(w *severalWorld, bn *birth) {
				w.secondStandby(bn)
				delete(bn.roots, "B")
				delete(bn.roots, "C")
				bn.leaveOut = "C"
				delete(bn.vouches, "openpgp-C-by-A.pgp")
				delete(bn.vouches, "openpgp-C-by-B.pgp")
			},
			words: "does not hold the born key",
		},
		"no certification of the published key in the standby": {
			change: func(w *severalWorld, bn *birth) { bn.certs["C"] = must(openpgp.MergeCertifications(w.c.own, w.ac...)) },
			member: "C.pgp", words: "does not hold the certification of the key that vouched for it",
		},
		"no vouch file of the standby by the published key": {
			change: func(w *severalWorld, bn *birth) {
				delete(bn.vouches, "openpgp-C-by-B.pgp")
				bn.certs["C"] = must(openpgp.MergeCertifications(w.c.own, w.ac...))
			},
			member: "vouches", words: "by the key that vouched for it",
		},
		"a first set with another vouch file than the one of root.json": {
			change: func(w *severalWorld, bn *birth) { bn.renew("B", w.ab, w.ab2) },
			member: "vouches/openpgp-B-by-A.pgp", words: "the first set that holds the key",
		},
		"more vouch files than a set has": {
			change: func(w *severalWorld, bn *birth) {
				for i := range 62 { // each names a key of the birth: a vouch of two older keys is that of a new pair
					other := string(rune('D' + i/4))
					bn.vouches["openpgp-"+[]string{other + "-by-B", other + "-by-C", "B-by-" + other, "C-by-" + other}[i%4]+".pgp"] = []byte("x")
				}
			},
			words: "more files than a set does",
		},
		// the packets repeat, so verifying them would give another refusal
		"more certifications in the vouch files than a set has": {
			change: func(w *severalWorld, bn *birth) {
				for range 260 {
					bn.vouches["openpgp-B-by-A.pgp"] = append(bn.vouches["openpgp-B-by-A.pgp"], w.ab[0].Signature()...)
				}
			},
			words: "the vouch files of the set hold more than 256",
		},
		"more certifications in the certificates than a set has": {
			change: func(w *severalWorld, bn *birth) {
				for range 260 {
					bn.certs["B"] = append(bn.certs["B"], w.ab[0].Signature()...)
				}
			},
			words: "the certificates of the set hold more than 256",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w, bn, b := born(t)
			seq := int64(2)
			if c.before {
				b.apply(bn.write(t, w, seq))
				seq++
			}
			if c.change != nil {
				c.change(w, bn)
			}
			var tweaks []func(*rec)
			if c.tweak != nil {
				tweaks = append(tweaks, c.tweak)
			}
			r := b.apply(bn.write(t, w, seq, tweaks...))
			got := b.run()
			path := "trust/" + r.set
			switch {
			case c.member == "*":
				for _, f := range got.Findings {
					if f.Code == PersonalSetInvalid && strings.Contains(f.Detail, c.words) {
						return
					}
				}
				t.Errorf("no finding with %q in %+v", c.words, got.Findings)
				return
			case c.member != "":
				m := c.member
				for _, l := range []string{"B", "C"} {
					m = strings.Replace(m, l+".pgp", w.fpOf(l)+".pgp", 1)
					m = strings.Replace(m, l+".asc", w.fpOf(l)+".asc", 1)
				}
				if strings.HasPrefix(c.member, "vouches") {
					m = c.member
				}
				path += "/" + m
			}
			wantOne(t, got, PersonalSetInvalid, path, c.words)
		})
	}
}

// selfSignatureOf is the last packet of a certificate with one user ID: its self-certification.
func selfSignatureOf(cert []byte) []byte {
	var last []byte
	for rest := cert; len(rest) > 0; {
		n, head := int(rest[1]), 2
		if n >= 192 {
			n, head = (n-192)<<8+int(rest[2])+192, 3
		}
		last, rest = rest[:head+n], rest[head+n:]
	}
	return last
}

func TestABornKeyWithoutItsAttestationFilesIsRefused(t *testing.T) {
	for _, file := range []string{"slot-83.pem", "card.pem", "result.json"} {
		t.Run(file, func(t *testing.T) {
			w, bn, b := born(t)
			r := b.apply(bn.write(t, w, 2, func(r *rec) { delete(r.artifacts, "roots/C/attestation/"+file) }))
			got := b.run()
			wantOne(t, got, RecordInvalid, "history/"+r.folder+"/record.json", "roots/C/attestation/"+file)
			wantOne(t, got, PersonalSetInvalid, "trust/"+r.set+"/"+w.c.fp+".pgp", "no record of the bundle made or adopted")
		})
	}
}

func TestASetOfSeveralKeysFollowsTheOneBeforeIt(t *testing.T) {
	t.Run("a set that drops a key", func(t *testing.T) {
		w, bn, b := born(t)
		b.apply(bn.write(t, w, 2))
		// a set without C is judged only while it still holds a standby, so a third key is born first. A birth is of one
		// key or two, so D has a record of its own, which is refused because C still stands; the set itself is whole.
		_, second := newBirth(t)
		w.secondStandby(second)
		delete(second.roots, "B")
		delete(second.roots, "C")
		birthOfD := b.apply(second.write(t, w, 3))
		wantOne(t, b.run(), RecordInvalid, "history/"+birthOfD.folder+"/record.json", "a standby that is not revoked stood already")
		// a later ceremony, which bears no key, writes a set without C
		_, less := newBirth(t)
		w.secondStandby(less)
		less.roots = nil
		delete(less.certs, "C")
		delete(less.vouches, "openpgp-C-by-A.pgp")
		delete(less.vouches, "openpgp-C-by-B.pgp")
		r := b.apply(less.write(t, w, 4))
		got := b.run()
		wantOne(t, got, PersonalSetContinuity, "trust/"+r.set, w.c.fp)
		wantOne(t, got, PersonalSetContinuity, "trust/"+r.set+"/vouches/openpgp-C-by-B.pgp", "stays in every later set")
		wantOne(t, got, PersonalSetInvalid, "trust/"+r.set, "does not hold the born key "+w.c.fp)
	})
	t.Run("a later set with a newer vouch file", func(t *testing.T) {
		w, bn, b := born(t)
		b.apply(bn.write(t, w, 2))
		_, newer := newBirth(t)
		newer.renew("B", w.ab, w.ab2)
		b.apply(newer.write(t, w, 3))
		wantFindings(t, b.run(), nil)
		// and never an older one after it
		r := b.apply(bn.write(t, w, 4))
		got := b.run()
		wantOne(t, got, PersonalSetContinuity, "trust/"+r.set+"/vouches/openpgp-B-by-A.pgp", "does not hold every certification")
		wantOne(t, got, PersonalSetContinuity, "trust/"+r.set+"/"+w.b.fp+".pgp", "does not hold every packet")
	})
	t.Run("a vouch file that is left out later", func(t *testing.T) {
		w, bn, b := born(t)
		bn.vouches["openpgp-B-by-C.pgp"] = must(openpgp.CertificationFile(w.cb...))
		b.apply(bn.write(t, w, 2))
		wantFindings(t, b.run(), nil)
		_, less := newBirth(t)
		r := b.apply(less.write(t, w, 3))
		wantFindings(t, b.run(), []wf{{PersonalSetContinuity, "trust/" + r.set + "/vouches/openpgp-B-by-C.pgp"}})
	})
	t.Run("a set of one key after a set of several", func(t *testing.T) {
		w, bn, b := born(t)
		b.apply(bn.write(t, w, 2))
		r := b.apply(qrPersonalFrom(w.a.own, must(openpgp.ArmourPublicKey(w.a.own)), w.a.fp, 3, nil))
		got := b.run()
		for _, fp := range []string{w.b.fp, w.c.fp} {
			wantOne(t, got, PersonalSetContinuity, "trust/"+r.set, "does not hold the key "+fp)
			wantOne(t, got, PersonalSetInvalid, "trust/"+r.set, "does not hold the born key "+fp)
		}
	})
}

// The adopted key publishes its revocation after the birth: the vouches that it made stay readable.
func TestASetIsCleanAfterTheAdoptedKeyIsRevoked(t *testing.T) {
	w, bn, b := born(t)
	b.apply(bn.write(t, w, 2))
	_, later := newBirth(t)
	later.certs["A"] = revokedCert(w.a, openpgp.Superseded)
	b.apply(later.write(t, w, 3))
	wantFindings(t, b.run(), nil)
}

// revokedCert is the certificate of a key with its revocation after the primary key packet, which has a header of two
// bytes.
func revokedCert(k *mainKey, reason openpgp.Reason) []byte {
	rev := must(openpgp.RevocationSignature(rand.Reader, openpgp.PrimaryParams{
		Key: k.signer, CreationTime: severalNow.Add(-time.Hour), CeremonyTime: severalNow,
	}, reason))
	cut := 2 + int(k.own[1])
	return append(append(append([]byte{}, k.own[:cut]...), rev...), k.own[cut:]...)
}

// Whoever holds a revoked key makes no vouch with it: not the first one of a born key, and not a newer one.
func TestARevokedKeyMakesNoVouch(t *testing.T) {
	const words = "by a key that is revoked in this set"
	for name, reason := range map[string]openpgp.Reason{"compromised": openpgp.Compromised, "superseded": openpgp.Superseded} {
		t.Run("a birth after the adopted key is revoked as "+name, func(t *testing.T) {
			w, bn := newBirth(t)
			revoked := revokedCert(w.a, reason)
			b := newBundle(t)
			b.apply(qrPersonalFrom(revoked, must(openpgp.ArmourPublicKey(revoked)), w.a.fp, 1, nil), func(r *rec) {
				r.artifacts["roots/A/root.json"] = must(adoptedRoot(w.a).Canonical())
				r.refresh()
			})
			bn.certs["A"] = revoked
			r := b.apply(bn.write(t, w, 2))
			got := b.run()
			for _, vouch := range []string{"openpgp-B-by-A.pgp", "openpgp-C-by-A.pgp"} {
				wantOne(t, got, PersonalSetInvalid, "trust/"+r.set+"/vouches/"+vouch, words)
			}
		})
	}
	t.Run("the first set of the standby after the published key is revoked", func(t *testing.T) {
		w, bn, b := born(t)
		bn.certs["B"] = must(openpgp.MergeCertifications(revokedCert(w.b, openpgp.Compromised), w.ab...))
		bn.setOf = "C" // the standby is published, and names the folder
		r := b.apply(bn.write(t, w, 2))
		// no record of a revoke brought the revocation, so it is a finding of its own
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set + "/" + w.b.fp + ".pgp"},
			{PersonalSetInvalid, "trust/" + r.set + "/vouches/openpgp-C-by-B.pgp"}})
	})
	t.Run("a newer vouch of the adopted key after it is revoked", func(t *testing.T) {
		w, bn, b := born(t)
		b.apply(bn.write(t, w, 2))
		_, later := newBirth(t)
		later.certs["A"] = revokedCert(w.a, openpgp.Compromised)
		later.renew("B", w.ab, w.ab2)
		r := b.apply(later.write(t, w, 3))
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set + "/vouches/openpgp-B-by-A.pgp"}})
	})
}

// A record names no root or the published key; a closed set is held by the root of its plan the same way.
func TestTheRootThatASetWithSeveralKeysIsListedUnder(t *testing.T) {
	for name, label := range map[string]string{"the published key": "B", "the adopted key": "A"} {
		for _, closed := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", closed"}[closed], func(t *testing.T) {
				w, bn, b := born(t)
				b.apply(bn.write(t, w, 2))
				seq := int64(3)
				root := &files.PlanRoot{Label: label, Store: "piv", OpenPGP: w.fpOf(label)}
				// the record of a birth names no root: the ceremony that does is a later one, which bears no key
				_, change := newBirth(t)
				change.roots = nil
				named := change.write(t, w, seq, func(r *rec) {
					r.record.Root, r.plan.Root = root, root
					r.refresh()
				})
				var r *rec
				if closed {
					named = bn.write(t, w, seq, func(r *rec) { r.plan.Root = root; r.refresh() })
					stopped := b.unfinished(named)
					r = b.closing(stopped, func(c *rec) {
						c.set, c.artifacts = stopped.set, stopped.artifacts
						c.refresh()
					})
					r.set = stopped.set
				} else {
					r = b.apply(named)
				}
				got := b.run()
				refused := slices.ContainsFunc(got.Findings, func(f Finding) bool {
					return f.Code == PersonalSetInvalid && f.Path == "trust/"+r.set && strings.Contains(f.Detail, "is not that of the published key")
				})
				if refused != (label == "A") {
					t.Errorf("refused %v: %+v", refused, got.Findings)
				}
				if label == "B" && !closed {
					wantFindings(t, got, nil)
				}
			})
		}
	}
}

// Two root files that say different things of one key are a finding: here one key stands under two labels.
func TestTwoRootFilesOfOneKeyThatDifferAreAFinding(t *testing.T) {
	w, bn, b := born(t)
	b.apply(bn.write(t, w, 2))
	_, other := newBirth(t)
	other.roots["D"] = bornRoot("D", w.b.fp, "A", 3, other.vouches["openpgp-B-by-A.pgp"])
	delete(other.roots, "B") // a birth is of one key or two: this one lists the new root file alone
	delete(other.roots, "C")
	r := b.apply(other.write(t, w, 3))
	wantOne(t, b.run(), RecordInvalid, "history/"+r.folder+"/record.json", "says another thing")
}
