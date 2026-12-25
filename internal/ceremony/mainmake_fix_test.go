package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/verifier"
)

// mmkExpiring is an exported secret key whose self-signature, which says when the key ends, has a signature
// expiration time. Package exporttest makes no such key.
func mmkExpiring(t *testing.T) []byte {
	t.Helper()
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP384, KeyLifetimeSecs: 10 * 365 * 86400,
		SigLifetimeSecs: 10 * 365 * 86400, Time: func() time.Time { return exporttest.Epoch }}
	e, err := pgp.NewEntity("Quokka Tester", "", "quokka@example.org", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := e.SerializePrivate(&buf, cfg); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMainKeyMakeRefusesAnAdoptedKeyThatDoesNotCertify(t *testing.T) {
	b := mmkNew(t, 2)
	year := 365 * 24 * time.Hour
	two := []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org", EndsAfter: 10 * year},
		{Name: "Newer Name", Email: "newer@example.org", EndsAfter: 11 * year}}
	cases := map[string]struct {
		key  func(t *testing.T) ([]byte, *openpgp.AdoptedIssuer)
		says string
	}{
		"ends that do not agree": {func(t *testing.T) ([]byte, *openpgp.AdoptedIssuer) {
			return mmkAdopted(t, exporttest.Spec{Identities: two})
		}, "do not agree on when the key ends"},
		"a signature with an expiry of its own": {func(t *testing.T) ([]byte, *openpgp.AdoptedIssuer) {
			return mmkIssuer(t, mmkExpiring(t))
		}, "signature expiration time"},
		"an ended key": {func(t *testing.T) ([]byte, *openpgp.AdoptedIssuer) {
			return mmkAdopted(t, exporttest.Spec{EndsAfter: year})
		}, "has ended at the ceremony time"},
		"a test key beside real keys": {func(t *testing.T) ([]byte, *openpgp.AdoptedIssuer) {
			return mmkAdopted(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "Quokka Tester", Comment: "TEST ONLY", Email: "quokka@example.org"}}})
		}, "one key is a test key"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := b.with(c.key(t)).run(t)
			made, err := r.make()
			var stop *ceremony.MainKeyStopError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepMainKeyInput || made != nil || !strings.Contains(err.Error(), c.says) || len(r.log) != 0 {
				t.Errorf("%v (%q)", err, r.log)
			}
		})
	}
}

// mmkPanics is a card that panics when the act of the name has been done.
type mmkPanics struct {
	ceremony.MainKeyBirthCard
	after string
}

func (p mmkPanics) WritePlaceholder(ctx context.Context, key []byte) (rootcard.Outcome, error) {
	out, err := p.MainKeyBirthCard.WritePlaceholder(ctx, key)
	if p.after == "placeholder" {
		panic("the driver")
	}
	return out, err
}

func (p mmkPanics) MakeKey(ctx context.Context, key []byte) (rootcard.Born, rootcard.Outcome, error) {
	born, out, err := p.MainKeyBirthCard.MakeKey(ctx, key)
	if p.after == "make" {
		panic("the driver")
	}
	return born, out, err
}

// mmkPanicSigner panics when the second signature has been made.
type mmkPanicSigner struct {
	crypto.Signer
	n *int
}

func (s mmkPanicSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := s.Signer.Sign(random, digest, opts)
	if *s.n++; *s.n == 2 {
		panic("the driver")
	}
	return sig, err
}

func TestMainKeyMakeKeepsWhatAPanicLeaves(t *testing.T) {
	b := mmkNew(t, 2)
	for after, keys := range map[string]int{"placeholder": 1, "make": 2} {
		t.Run(after, func(t *testing.T) {
			r := b.run(t)
			r.in.Cards[1].Birth = mmkPanics{r.in.Cards[1].Birth, after}
			made, err := r.make()
			r.stopped(made, err, ceremony.StepMainKeyBirth)
			if len(made.Keys) != keys || !strings.Contains(made.Unknown, "the card root-b") {
				t.Errorf("%d keys, unknown %q", len(made.Keys), made.Unknown)
			}
			if keys == 2 && len(made.Keys) == 2 && made.Keys[1].SPKI != nil {
				t.Errorf("a public key that was not read: %+v", made.Keys[1])
			}
		})
	}
	t.Run("sign", func(t *testing.T) {
		r := b.run(t)
		n := 0
		r.signer = func(_ string, s crypto.Signer) crypto.Signer { return mmkPanicSigner{s, &n} }
		made, err := r.make()
		r.stopped(made, err, ceremony.StepMainKeySign)
		if len(made.Signatures) != 1 || made.Unknown != "the signature 2 by the key B" {
			t.Errorf("%d signatures, unknown %q", len(made.Signatures), made.Unknown)
		}
	})
}

func TestMainKeyMakeRefusesTwoCardsWithOneKey(t *testing.T) {
	b := mmkNew(t, 2)
	r := b.run(t)
	var first rootcard.Born
	r.born = func(label string, born *rootcard.Born) {
		if label == "B" {
			first = *born
			return
		}
		e := *born.Evidence
		e.Key = first.Evidence.Key
		born.SPKI, born.Evidence = first.SPKI, &e
	}
	r.look = func(label string, s *rootcard.State) {
		for i := range s.Slots {
			if label == "C" && s.Slots[i].Key == rootcard.Yes {
				s.Slots[i].SPKI = first.SPKI
			}
		}
	}
	made, err := r.make()
	var stop *ceremony.MainKeyStopError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepMainKeyBirth || !strings.Contains(err.Error(), "the two cards hold one key") || len(made.Signatures) != 0 {
		t.Errorf("%v", err)
	}
}

func TestMainKeyMakeRefusesFilesThatAreNotThePlanned(t *testing.T) {
	b := mmkNew(t, 2)
	for name, change := range map[string]func(*ceremony.PlanOut){
		"a file of the bundle": func(p *ceremony.PlanOut) { p.MainKeyBirth.Writes = p.MainKeyBirth.Writes[1:] },
		"a revocation file":    func(p *ceremony.PlanOut) { p.MainKeyBirth.RevocationFiles = p.MainKeyBirth.RevocationFiles[1:] },
	} {
		t.Run(name, func(t *testing.T) {
			other := b.with(b.cert, b.adopted)
			r := other.run(t)
			// changed after the plan was judged
			r.in.Show = func([]ceremony.MainKeyShown) error { change(other.plan); return nil }
			made, err := r.make()
			r.stopped(made, err, ceremony.StepMainKeyResult)
			if !strings.Contains(err.Error(), "are not those that the plan lists") {
				t.Errorf("%v", err)
			}
		})
	}
}

func TestMainKeyMakeJudgesWhatWasSigned(t *testing.T) {
	b := mmkNew(t, 2)
	judge := func(t *testing.T, says string, change func(ceremony.MainKeyInsideForTest)) {
		t.Helper()
		err := ceremony.MainKeyResultForTest(context.Background(), b.run(t).in, change)
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("want %q: %v", says, err)
		}
	}
	t.Run("the revocation of another key", func(t *testing.T) {
		err := ceremony.MainKeyResultForTest(context.Background(), b.run(t).in, func(x ceremony.MainKeyInsideForTest) {
			if err := x.Revokes(0, 0); err != nil {
				t.Errorf("its own revocation: %v", err)
			}
			if err := x.Revokes(0, 1); err == nil || !strings.Contains(err.Error(), "does not revoke it") {
				t.Errorf("the revocation of another key: %v", err)
			}
		})
		if err != nil {
			t.Error(err)
		}
	})
	t.Run("the wrong reason", func(t *testing.T) {
		// signature 3 is the revocation of B for the reason compromised
		judge(t, "a revocation of the key B does not read back", func(x ceremony.MainKeyInsideForTest) { x.Reason(3, "superseded") })
	})
	// 9 and 10: B certifies C; 11 to 14: A certifies B and C
	for _, n := range []int{9, 11, 14} {
		t.Run(fmt.Sprintf("without the certification %d", n), func(t *testing.T) {
			judge(t, "certification", func(x ceremony.MainKeyInsideForTest) { x.Drop(n) })
		})
	}
}

func TestMainKeyMakeInputsDoNotPrintSecrets(t *testing.T) {
	b := mmkNew(t, 2)
	r := b.run(t)
	for _, v := range []any{r.in, &r.in, r.in.Cards, r.in.Cards[0], &r.in.Cards[0]} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x"} {
			out := fmt.Sprintf(verb, v)
			if !strings.Contains(out, "ceremony.MainKey") || len(out) > 100 {
				t.Errorf("%s of %T prints %.200s", verb, v, out)
			}
		}
	}
}

func TestMainKeyMakeInGnuPG(t *testing.T) {
	b := mmkNew(t, 2)
	r := b.run(t)
	made, err := r.make()
	if err != nil {
		t.Fatal(err)
	}
	h := verifier.NewGPGHome(t)
	gpg := func(stdin []byte, args ...string) string {
		t.Helper()
		out, status, err := h.Run(stdin, args...)
		if err != nil {
			t.Fatalf("gpg %v: %v\n%s", args, err, status)
		}
		return string(out)
	}
	for _, f := range made.Files {
		if strings.HasPrefix(f.Path, made.SetDir) && strings.HasSuffix(f.Path, ".asc") {
			gpg(f.Data, "--import")
		}
	}
	adopted := b.adopted.Fingerprint()
	published, standby := made.Keys[0].Fingerprint, made.Keys[1].Fingerprint
	// by gpg: A certified B, and A and B certified C, each on both user IDs
	for target, issuers := range map[string][]string{published: {adopted}, standby: {adopted, published}} {
		out := gpg(nil, "--with-colons", "--check-signatures", target)
		for _, issuer := range issuers {
			good := 0
			for line := range strings.Lines(out) {
				if strings.HasPrefix(line, "sig:!:") && strings.Contains(line, ":"+strings.ToUpper(issuer[len(issuer)-16:])+":") {
					good++
				}
			}
			if good != 2 {
				t.Errorf("%d good certifications of %s by %s:\n%s", good, target, issuer, out)
			}
		}
		if strings.Contains(out, "sig:-:") {
			t.Errorf("a bad signature:\n%s", out)
		}
	}
	file := made.RevocationFiles[slices.IndexFunc(made.RevocationFiles, func(f ceremony.MainKeyFile) bool { return strings.HasPrefix(f.Path, published) })]
	if out := gpg(nil, "--with-colons", "--list-keys", published); !strings.Contains(out, "pub:-:") {
		t.Errorf("before the revocation:\n%s", out)
	}
	// The binary packet: the import of gpg leaves out a file that is armoured as a signature. The armoured file
	// that gpg takes follows on another branch.
	revocation, err := openpgp.ReadSignatureFile(file.Data)
	if err != nil {
		t.Fatal(err)
	}
	gpg(revocation, "--import")
	if out := gpg(nil, "--with-colons", "--list-keys", published); !strings.Contains(out, "pub:r:") {
		t.Errorf("after the revocation:\n%s", out)
	}
}
