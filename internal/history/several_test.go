//go:build linux || darwin

package history

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	certify := func(issuer, target *mainKey) []*openpgp.Certification {
		plan := must(openpgp.PlanCertification(issuer.key, target.key, openpgp.CertificationParams{
			CeremonyTime: severalNow, UserIDs: []string{target.key.UserIDs[0].Text},
		}))
		return must(openpgp.Certify(rand.Reader, must(openpgp.NewAdoptedIssuer(issuer.key, issuer.signer)), plan))
	}
	w.ab, w.ac, w.bc = certify(w.a, w.b), certify(w.a, w.c), certify(w.b, w.c)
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
	extra   map[string][]byte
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

// write makes a record list the set and the root files of the birth, at a trust number.
func (bn *birth) write(t testing.TB, w *severalWorld, seq int64, tweak ...func(*rec)) func(*rec) {
	t.Helper()
	return func(r *rec) {
		r.set = personalset.SetName(seq, files.Digest(bn.certs[bn.setOf]))
		dir := "trust/" + r.set + "/"
		r.artifacts = map[string][]byte{}
		for label, cert := range bn.certs {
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
	SeveralMainKeysForTest(t)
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

func TestASetWithSeveralKeysIsRefusedWithTheSwitchOff(t *testing.T) {
	w, bn, b := born(t)
	r := b.apply(bn.write(t, w, 2))
	wantFindings(t, b.run(), nil)
	judgeSeveralKeys = false // the cleanup of born restores it
	got := b.run()
	wantFindings(t, got, []wf{{PersonalSetInvalid, "trust/" + r.set}})
	wantOne(t, got, PersonalSetInvalid, "trust/"+r.set, "the set has no root list, and it is not the two files of a personal set; no version of ritueel writes such a set")
}

func TestWhatASetWithSeveralKeysMayNotBe(t *testing.T) {
	cases := map[string]struct {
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
		"a record that names a key that the set does not hold": {
			tweak: func(r *rec) {
				r.record.Root = &files.PlanRoot{Label: "D", Store: "piv", OpenPGP: makeSeveral().d.fp}
			},
			words: "that the set does not hold",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w, bn, b := born(t)
			if c.change != nil {
				c.change(w, bn)
			}
			var tweaks []func(*rec)
			if c.tweak != nil {
				tweaks = append(tweaks, c.tweak)
			}
			r := b.apply(bn.write(t, w, 2, tweaks...))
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
		_, less := newBirth(t)
		delete(less.certs, "C")
		delete(less.roots, "C")
		delete(less.vouches, "openpgp-C-by-A.pgp")
		delete(less.vouches, "openpgp-C-by-B.pgp")
		r := b.apply(less.write(t, w, 3))
		got := b.run()
		wantFindings(t, got, []wf{{PersonalSetContinuity, "trust/" + r.set}})
		wantOne(t, got, PersonalSetContinuity, "trust/"+r.set, w.c.fp)
	})
	t.Run("a certificate older than the last one", func(t *testing.T) {
		w, bn, b := born(t)
		b.apply(bn.write(t, w, 2))
		_, older := newBirth(t)
		older.certs["C"] = must(openpgp.MergeCertifications(w.c.own, w.ac...))
		r := b.apply(older.write(t, w, 3))
		got := b.run()
		wantFindings(t, got, []wf{{PersonalSetContinuity, "trust/" + r.set + "/" + w.c.fp + ".pgp"}})
	})
	t.Run("a set of one key after a set of several", func(t *testing.T) {
		w, bn, b := born(t)
		b.apply(bn.write(t, w, 2))
		r := b.apply(qrPersonalFrom(w.a.own, must(openpgp.ArmourPublicKey(w.a.own)), w.a.fp, 3, nil))
		got := b.run()
		wantFindings(t, got, []wf{{PersonalSetContinuity, "trust/" + r.set}, {PersonalSetContinuity, "trust/" + r.set}})
	})
}

// Two root files that say different things of one key are a finding: here one key stands under two labels.
func TestTwoRootFilesOfOneKeyThatDifferAreAFinding(t *testing.T) {
	w, bn, b := born(t)
	b.apply(bn.write(t, w, 2))
	_, other := newBirth(t)
	other.roots["D"] = bornRoot("D", w.b.fp, "A", 3, other.vouches["openpgp-B-by-A.pgp"])
	r := b.apply(other.write(t, w, 3))
	wantOne(t, b.run(), RecordInvalid, "history/"+r.folder+"/record.json", "says another thing")
}
