package ceremony_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the make step of the birth of one standby key (mainmake_one.go). The names have MainKeyOne. First a
// birth of two keys gives B and its card; then D is born on a third card, certified by B and A.

var (
	mmoPIN = []byte("77553311")
	mmoKey = slices.Concat(mmkKeys[1][:12], mmkKeys[0][12:])
)

// mmoBase is the first birth: what B is, and what A is.
type mmoBase struct {
	b     *mmkBase
	first *mmkRun
	made  *ceremony.MainKeyMade
	setB  []byte // the .pgp of B in the set, with the certification of A
	fpB   string
}

func mmoFirst(t *testing.T, userIDs int) *mmoBase {
	t.Helper()
	b := mmkNew(t, userIDs)
	r := b.run(t)
	made, err := r.make()
	if err != nil {
		t.Fatalf("the first birth: %v", err)
	}
	o := &mmoBase{b: b, first: r, made: made, fpB: made.Keys[0].Fingerprint}
	for _, f := range made.Files {
		if path.Base(f.Path) == o.fpB+".pgp" {
			o.setB = f.Data
		}
	}
	return o
}

// mmoRun is one case of a birth of D: the card of B is the one of the first birth, D is a new card.
type mmoRun struct {
	*mmkRun
	o    *mmoBase
	b, d *rootcardtest.Card
	// open is the number of cards that are open now. It is never more than 1.
	open int
	// before are the commands that B's card got before this run.
	signs int
}

type mmoCard struct {
	*mmkCard
	r      *mmoRun
	closed bool
}

func (c *mmoCard) Close() error {
	if !c.closed {
		c.closed = true
		c.r.open--
		c.r.note(nil, "%s:close", c.label)
	}
	return c.mmkCard.Close()
}

func (r *mmoRun) opened(label string, c *rootcardtest.Card, job rootcard.Job) (*mmoCard, error) {
	card, err := rootcard.Open(context.Background(), c.Options(job))
	r.note(err, "%s:open", label)
	if err != nil {
		return nil, err
	}
	r.t.Cleanup(func() { _ = card.Close() })
	if r.open++; r.open != 1 {
		r.t.Errorf("%d cards are open together: %q", r.open, r.log)
	}
	return &mmoCard{mmkCard: &mmkCard{r: r.mmkRun, label: label, c: card}, r: r}, nil
}

func (o *mmoBase) run(t *testing.T, edit func(*files.MainKeyBirthPlan)) *mmoRun {
	t.Helper()
	return o.runAfter(t, 24*time.Hour, edit)
}

func (o *mmoBase) runAfter(t *testing.T, after time.Duration, edit func(*files.MainKeyBirthPlan)) *mmoRun {
	t.Helper()
	plan, err := ceremony.OneKeyPlanForTest(o.b.plan, o.fpB, after, edit)
	if err != nil {
		t.Fatal(err)
	}
	r := &mmoRun{mmkRun: &mmkRun{t: t, births: &mmkJournal{}, sigs: &mmkJournal{}}, o: o, b: o.first.cards[0],
		d: rootcardtest.New(t, rootcardtest.Options{Serial: 303, PIN: string(mmoPIN), PUK: "87654321", ManagementKey: mmoKey, ManagementKeyTouch: true})}
	r.b.Insert()
	r.b.Touch()
	r.signs = r.b.Received(rootcardtest.Authenticate)
	r.in = ceremony.MainKeyMakeIn{Env: o.b.w.env(""), Plan: plan, Adopted: o.b.adopted, AdoptedCertificate: o.b.cert, Trace: r,
		Certifier: &ceremony.MainKeyCertifierIn{Certificate: o.setB, PIN: mmkPINs[0],
			Open: func(_ context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
				if serial != 101 || row != 2 {
					t.Errorf("opened serial %d row %d", serial, row)
				}
				c, err := r.opened("B", r.b, rootcard.JobSign)
				if err != nil {
					return nil, err
				}
				return c, nil
			}},
		About: func(a ceremony.MainKeyAct) error { r.note(nil, "about %s %d", a.Label, a.N); return nil },
		Show: func(s []ceremony.MainKeyShown) error {
			r.note(nil, "show %d", len(s))
			return nil
		},
		Touch: func(m ceremony.MainKeyTouch) {
			r.touches = append(r.touches, m)
			r.note(nil, "%s:touch %s %d", m.Label, m.Step, m.N)
			if r.onTouch != nil {
				c := r.d
				if m.Label == "B" {
					c = r.b
				}
				r.onTouch(len(r.touches)-1, c)
			}
		},
		Cards: []ceremony.MainKeyCard{{PIN: mmoPIN, ManagementKey: mmoKey,
			OpenBirth: func(context.Context) (ceremony.MainKeyBirthCard, error) {
				c, err := r.opened("D", r.d, rootcard.JobBirth)
				if err != nil {
					return nil, err
				}
				return c, nil
			},
			Sign: func(context.Context) (ceremony.MainKeySignCard, error) {
				c, err := r.opened("D", r.d, rootcard.JobSign)
				if err != nil {
					return nil, err
				}
				return c, nil
			}}},
	}
	if plan.MainKeyBirth.Adopted == nil {
		r.in.Adopted, r.in.AdoptedCertificate = nil, nil
	}
	return r
}

func (r *mmoRun) make() (*ceremony.MainKeyMade, error) {
	r.t.Helper()
	return r.makeWith(context.Background())
}

func (r *mmoRun) makeWith(ctx context.Context) (*ceremony.MainKeyMade, error) {
	r.t.Helper()
	made, err := ceremony.MakeMainKeys(ctx, r.in)
	if r.open != 0 {
		r.t.Errorf("%d cards stay open", r.open)
	}
	if _, given := r.in.Cards[0].Birth.(mmoNoCard); !given && r.in.Cards[0].Birth != nil {
		r.t.Errorf("the input of the caller was changed")
	}
	said := fmt.Sprintf("%v %+v %q %q %v %q %v %+v", err, made, r.births.lines, r.sigs.lines, r.touches, r.log, r.in.Certifier, r.in)
	for _, secret := range [][]byte{mmkPINs[0], mmoPIN, mmoKey} {
		if strings.Contains(said, string(secret)) || strings.Contains(said, fmt.Sprintf("%d", secret)) {
			r.t.Errorf("a secret is in an output: %s", said)
		}
	}
	return made, err
}

// noKey holds a run that was refused before D's key: no result, no key on D's card, nothing signed.
func (r *mmoRun) noKey(made *ceremony.MainKeyMade, err error, step, says string) {
	r.t.Helper()
	var stop *ceremony.MainKeyStopError
	if !errors.As(err, &stop) || stop.Step != step || made != nil || !strings.Contains(err.Error(), says) {
		r.t.Errorf("want a stop at %s with %q: %v (%q)", step, says, err, r.log)
	}
	if n := r.d.Received(rootcardtest.GenerateKey) + r.d.Received(rootcardtest.PutData); n != 0 || len(r.births.lines) != 0 || len(r.sigs.lines) != 0 || len(r.touches) != 0 {
		r.t.Errorf("D's card was changed, or a touch was asked: %d, %q", n, r.log)
	}
}

// stoppedOne holds a run that stopped after a card was asked to change something.
func (r *mmoRun) stoppedOne(made *ceremony.MainKeyMade, err error, step string) {
	r.t.Helper()
	var stop *ceremony.MainKeyStopError
	if !errors.As(err, &stop) || stop.Step != step || made == nil {
		r.t.Fatalf("want a stop at %s: %v (%q)", step, err, r.log)
	}
	if made.Files != nil || made.RevocationFiles != nil || made.Revocations != nil || made.Evidence != nil || made.SetDir != "" {
		r.t.Errorf("a run that stopped gave files")
	}
	if len(made.SignatureLines.Lines) != len(r.sigs.lines) || len(made.Signatures) < len(r.sigs.lines) {
		r.t.Errorf("the journal and the result do not agree: %d, %d", len(r.sigs.lines), len(made.Signatures))
	}
	r.d.Insert()
	r.d.Touch()
	card := r.d.Open(rootcard.JobBirth)
	defer func() { _ = card.Close() }()
	s, err := card.Look(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	if slices.ContainsFunc(s.Slots, func(x rootcard.SlotState) bool { return x.Slot == "83" && x.Key == rootcard.Yes }) && len(made.Keys) != 1 {
		r.t.Errorf("D's card holds a key that the result does not name")
	}
}

func TestMainKeyOneIsMade(t *testing.T) {
	for _, ids := range []int{1, 2} {
		o := mmoFirst(t, ids)
		for _, adopted := range []bool{true, false} {
			t.Run(fmt.Sprintf("%d user IDs, A %v", ids, adopted), func(t *testing.T) {
				var edit func(*files.MainKeyBirthPlan)
				if !adopted {
					edit = func(b *files.MainKeyBirthPlan) { b.Adopted = nil }
				}
				r := o.run(t, edit)
				made, err := r.make()
				if err != nil {
					t.Fatalf("%v (%q)", err, r.log)
				}
				byA := 0
				if adopted {
					byA = ids
				}
				count := map[string]int{}
				for _, m := range r.touches {
					count[m.Label]++
				}
				// D: the management key, the placeholder, the key, a self-signature per user ID, two revocations
				if count["D"] != 5+ids || count["B"] != ids || len(r.touches) != int(r.in.Plan.Touches) || len(made.Signatures) != 2*ids+2+byA {
					t.Errorf("%d and %d touches, the plan %d, %d signatures", count["D"], count["B"], r.in.Plan.Touches, len(made.Signatures))
				}
				// ritueel gives each card its PIN twice, at its proof and at its open for signatures; the driver sends it
				// once more before each signature, which the count of VERIFY commands, with its reads of the counter, hides
				calls := func(line string) (n int) {
					for _, l := range r.log {
						if l == line {
							n++
						}
					}
					return n
				}
				if calls("B:unlock") != 2 || calls("D:unlock") != 2 || calls("B:sign") != ids || calls("D:sign") != ids+2 {
					t.Errorf("PIN %d and %d, signatures %d and %d", calls("B:unlock"), calls("D:unlock"), calls("B:sign"), calls("D:sign"))
				}
				if n := r.b.Received(rootcardtest.Authenticate) - r.signs; n != ids {
					t.Errorf("B signed %d times", n)
				}
				if r.b.Received(rootcardtest.GenerateKey) != 1 || r.d.Received(rootcardtest.GenerateKey) != 1 {
					t.Errorf("keys made")
				}
				mmoOrder(t, r)
				mmoFiles(t, r, made, ids, adopted)
			})
		}
	}
}

// mmoOrder holds the run to its order: B's PIN, then D's, both before D's key; then D signs; then B; then A.
func mmoOrder(t *testing.T, r *mmoRun) {
	t.Helper()
	var got []string
	for _, l := range r.log {
		if strings.HasSuffix(l, ":open") || strings.HasSuffix(l, ":close") || strings.HasSuffix(l, ":unlock") ||
			strings.HasSuffix(l, ":make") || strings.HasPrefix(l, "show") {
			if len(got) == 0 || got[len(got)-1] != l || !strings.HasSuffix(l, ":unlock") {
				got = append(got, l)
			}
		}
	}
	want := "B:open B:close B:open B:unlock B:close D:open D:close D:open D:unlock D:close D:open D:make show 1 " +
		"D:close D:open D:unlock D:close B:open B:unlock B:close"
	if strings.Join(got, " ") != want {
		t.Errorf("the order:\n%s\nwant\n%s", strings.Join(got, " "), want)
	}
}

// mmoFiles holds the files to those of D alone, certified by B and, when named, A.
func mmoFiles(t *testing.T, r *mmoRun, made *ceremony.MainKeyMade, ids int, adopted bool) {
	t.Helper()
	d := made.Keys[0].Fingerprint
	if !strings.HasPrefix(made.SetDir, "trust/3-") {
		t.Errorf("the folder %s", made.SetDir)
	}
	want := []string{"roots/D/attestation/card.pem", "roots/D/attestation/result.json", "roots/D/attestation/slot-83.pem", "roots/D/root.json",
		made.SetDir + "/" + d + ".asc", made.SetDir + "/" + d + ".pgp", made.SetDir + "/vouches/openpgp-D-by-B.pgp"}
	if adopted {
		want = append(want, made.SetDir+"/vouches/openpgp-D-by-A.pgp")
	}
	slices.Sort(want)
	var got []string
	data := map[string][]byte{}
	for _, f := range made.Files {
		got = append(got, f.Path)
		data[path.Base(f.Path)] = f.Data
	}
	if !slices.Equal(got, want) {
		t.Errorf("the files %v", got)
	}
	// the folder is named by the certificate of B as the present set holds it
	if _, of, _ := strings.Cut(r.o.made.SetDir, "-"); !strings.HasSuffix(made.SetDir, "-"+of) {
		t.Errorf("the folder %s, the first %s", made.SetDir, r.o.made.SetDir)
	}
	root, err := files.ReadRootJSON(data["root.json"])
	if err != nil || root.VouchedBy != "B" || root.Label != "D" || root.OpenPGPFingerprint != d {
		t.Errorf("root.json %+v %v", root, err)
	}
	if len(made.RevocationFiles) != 2 || len(made.Revocations) != 2 || len(made.Keys) != 1 || made.Unknown != "" || made.Evidence["D"]["slot"] != "83" ||
		len(made.Births.Lines) != 1 || len(made.SignatureLines.Lines) != len(made.Signatures) {
		t.Errorf("%d files, %d entries, %d keys, unknown %q", len(made.RevocationFiles), len(made.Revocations), len(made.Keys), made.Unknown)
	}
	// the certifications verify against the certificates of B and A
	cert, _, err := openpgp.SplitCertifications(data[d+".pgp"])
	if err != nil {
		t.Fatal(err)
	}
	read := func(c []byte) *openpgp.ForeignKey {
		held, err := openpgp.ParseHeldDigest(files.Digest(c))
		if err != nil {
			t.Fatal(err)
		}
		k, err := openpgp.ReadForeignCertificate(c, held)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	own, _, err := openpgp.SplitCertifications(r.o.setB)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*openpgp.ForeignKey{"openpgp-D-by-B.pgp": read(own)}
	if adopted {
		byName["openpgp-D-by-A.pgp"] = read(r.o.b.cert)
	}
	for name, issuer := range byName {
		if certs, err := openpgp.ReadCertificationFile(data[name], issuer, read(cert)); err != nil || len(certs) != ids {
			t.Errorf("%s: %d %v", name, len(certs), err)
		}
	}
}

// Every touch nobody gives, and every touch at which the card is pulled, stops the run with no touch after it.
func TestMainKeyOneStops(t *testing.T) {
	o := mmoFirst(t, 1)
	// 3 on D to set up the key, 3 signatures of D, 1 of B
	for i := range 7 {
		for _, pulled := range []bool{false, true} {
			t.Run(fmt.Sprintf("touch %d, pulled %v", i, pulled), func(t *testing.T) {
				r := o.run(t, nil)
				r.onTouch = func(n int, c *rootcardtest.Card) {
					if n > i {
						t.Errorf("touch %d after the stop", n)
					}
					if n != i {
						return
					}
					if pulled {
						c.PullBefore(rootcardtest.Point{Command: rootcardtest.AnyCommand, N: 1})
					} else {
						c.NoTouch()
					}
				}
				made, err := r.make()
				step := ceremony.StepMainKeyBirth
				if i >= 3 {
					step = ceremony.StepMainKeySign
				}
				r.stoppedOne(made, err, step)
				if i >= 3 && len(made.Signatures) != i-3 {
					t.Errorf("%d signatures", len(made.Signatures))
				}
				if i >= 3 && (pulled != (made.Unknown != "")) {
					t.Errorf("unknown %q", made.Unknown)
				}
				if i == 6 && slices.ContainsFunc(r.log, func(l string) bool { return l == "about A 5" }) {
					t.Errorf("A was asked after B failed: %q", r.log)
				}
			})
		}
	}
	for name, act := range map[string]string{"the self-signature": "about D 1", "B": "about B 4", "A": "about A 5"} {
		t.Run("the person stops before "+name, func(t *testing.T) {
			r := o.run(t, nil)
			r.in.About = func(a ceremony.MainKeyAct) error {
				if fmt.Sprintf("about %s %d", a.Label, a.N) == act {
					return errors.New("no")
				}
				return nil
			}
			made, err := r.make()
			r.stoppedOne(made, err, ceremony.StepMainKeySign)
		})
	}
	t.Run("the fingerprint", func(t *testing.T) {
		r := o.run(t, nil)
		r.in.Show = func([]ceremony.MainKeyShown) error { return errors.New("no") }
		made, err := r.make()
		r.stoppedOne(made, err, ceremony.StepMainKeyShow)
		if len(made.Signatures) != 0 || r.b.Received(rootcardtest.Authenticate) != r.signs {
			t.Errorf("something was signed")
		}
	})
}

func TestMainKeyOneRefusesBeforeTheKey(t *testing.T) {
	o := mmoFirst(t, 1)
	input := func(name, says string, edit func(r *mmoRun)) {
		t.Run(name, func(t *testing.T) {
			r := o.run(t, nil)
			edit(r)
			made, err := r.make()
			r.noKey(made, err, ceremony.StepMainKeyInput, says)
			if len(r.log) != 0 {
				t.Errorf("a card was asked: %q", r.log)
			}
		})
	}
	t.Run("the switch off", func(t *testing.T) {
		r := o.run(t, nil)
		t.Cleanup(wanted.SetCardBornKeys(false))
		if made, err := r.make(); made != nil || !errors.Is(err, ceremony.ErrNotBuilt) || len(r.log) != 0 {
			t.Errorf("%v", err)
		}
	})
	input("no certifier", "not those of the plan", func(r *mmoRun) { r.in.Certifier = nil })
	input("an empty PIN of the published key", "not those of the plan", func(r *mmoRun) { r.in.Certifier.PIN = nil })
	input("no certificate of the published key", "not those of the plan", func(r *mmoRun) { r.in.Certifier.Certificate = nil })
	input("the certificate of another key", "not of the key of the plan", func(r *mmoRun) { r.in.Certifier.Certificate = o.b.cert })
	input("B revoked", "is revoked and certifies nothing", func(r *mmoRun) { r.in.Certifier.Certificate = mmoRevoked(t, o.setB, o.made) })
	input("a card of D open already", "input of a card", func(r *mmoRun) { r.in.Cards[0].Birth = mmoNoCard{} })
	input("A revoked", "the adopted key is revoked", func(r *mmoRun) {
		r.in.AdoptedCertificate, _ = mmkAdoptedRevoked(t)
	})
	input("A given that the plan does not name", "not whole", func(r *mmoRun) {
		p := *r.in.Plan
		b := *p.MainKeyBirth
		b.Adopted, p.MainKeyBirth = nil, &b
		p.MainKeySignatures = p.MainKeySignatures[:len(p.MainKeySignatures)-1]
		r.in.Plan = &p
	})
	// B was born for 36 months; 26 months later a certification of 13 months would outlive it
	t.Run("B ends first", func(t *testing.T) {
		r := o.runAfter(t, 26*31*24*time.Hour, func(b *files.MainKeyBirthPlan) { b.Adopted.Ends = "" })
		made, err := r.make()
		r.noKey(made, err, ceremony.StepMainKeyInput, "ends before its certification")
	})
	input("an adopted key that does not certify", "cannot certify", func(r *mmoRun) {
		cert, issuer := mmkAdopted(t, exporttest.Spec{EndsAfter: 365 * 24 * time.Hour})
		p := *r.in.Plan
		b := *p.MainKeyBirth
		a := *b.Adopted
		a.Fingerprint = issuer.Fingerprint()
		b.Adopted, p.MainKeyBirth = &a, &b
		r.in.Plan, r.in.Adopted, r.in.AdoptedCertificate = &p, issuer, cert
	})

	cards := func(name, says string, edit func(r *mmoRun)) {
		t.Run(name, func(t *testing.T) {
			// a wrong PIN costs a try of B's card, so this case has its own first birth
			o := o
			if strings.Contains(name, "PIN of B") {
				o = mmoFirst(t, 1)
			}
			r := o.run(t, nil)
			edit(r)
			made, err := r.make()
			r.noKey(made, err, ceremony.StepMainKeyCards, says)
		})
	}
	cards("a wrong PIN of B", "did not take the PIN", func(r *mmoRun) { r.in.Certifier.PIN = []byte("999999") })
	cards("a wrong PIN of D", "did not take its PIN", func(r *mmoRun) { r.in.Cards[0].PIN = []byte("999999") })
	other := func() *rootcardtest.Card {
		return rootcardtest.New(t, rootcardtest.Options{Serial: 101, PIN: string(mmkPINs[0]), PUK: "87654321", ManagementKey: mmkKeys[0], ManagementKeyTouch: true})
	}
	cards("B's card is missing", "root card root-a", func(r *mmoRun) {
		r.in.Certifier.Open = func(context.Context, uint32, int) (ceremony.RootSignCard, error) { return nil, errors.New("no card") }
	})
	cards("B's card is D's", "root card root-a", func(r *mmoRun) { r.b = r.d })
	cards("B's card holds another key", "does not hold the published key", func(r *mmoRun) { r.b = other() })
	cards("D's card is B's", "is not the card of the plan", func(r *mmoRun) {
		open, sign, d := r.in.Cards[0].OpenBirth, r.in.Cards[0].Sign, r.d
		swapped := func() func() { r.d = r.b; return func() { r.d = d } }
		r.in.Cards[0].OpenBirth = func(ctx context.Context) (ceremony.MainKeyBirthCard, error) {
			defer swapped()()
			return open(ctx)
		}
		r.in.Cards[0].Sign = func(ctx context.Context) (ceremony.MainKeySignCard, error) {
			defer swapped()()
			return sign(ctx)
		}
	})
	cards("D's card is changed after its PIN", "is not the card of the plan", func(r *mmoRun) {
		another := rootcardtest.New(t, rootcardtest.Options{Serial: 404, PIN: string(mmoPIN), PUK: "87654321", ManagementKey: mmoKey, ManagementKeyTouch: true})
		open, n := r.in.Cards[0].OpenBirth, 0
		r.in.Cards[0].OpenBirth = func(ctx context.Context) (ceremony.MainKeyBirthCard, error) {
			if n++; n == 2 {
				r.d = another
			}
			return open(ctx)
		}
	})
	// B's card is replaced by another one after D's key exists
	t.Run("B's card is replaced at its open", func(t *testing.T) {
		r := o.run(t, nil)
		replaced := other()
		r.in.Show = func([]ceremony.MainKeyShown) error { r.b = replaced; return nil }
		made, err := r.make()
		r.stoppedOne(made, err, ceremony.StepMainKeySign)
		if len(made.Signatures) != 3 || made.Unknown != "" || r.d.Received(rootcardtest.Verify) == 0 {
			t.Errorf("%d signatures, unknown %q", len(made.Signatures), made.Unknown)
		}
	})
	t.Run("one key on both cards", func(t *testing.T) {
		r := o.run(t, nil)
		r.born = func(_ string, x *rootcard.Born) {
			x.SPKI, x.Evidence.Key = o.made.Keys[0].SPKI, mmoPublic(t, o.made.Keys[0].SPKI)
		}
		r.look = func(label string, s *rootcard.State) {
			for i := range s.Slots {
				if label == "D" && s.Slots[i].Key == rootcard.Yes {
					s.Slots[i].SPKI = o.made.Keys[0].SPKI
				}
			}
		}
		made, err := r.make()
		var stop *ceremony.MainKeyStopError
		if !errors.As(err, &stop) || !strings.Contains(err.Error(), "the two cards hold one key") || len(made.Signatures) != 0 {
			t.Errorf("%v", err)
		}
	})
}

// The run itself judges the files of the new key: a vouch file that certifies one of two user IDs is refused.
func TestMainKeyOneRefusesItsFiles(t *testing.T) {
	o := mmoFirst(t, 2)
	// 1 and 2 are of D, 3 and 4 its revocations, 5 and 6 are by B, 7 and 8 by A
	err := ceremony.MainKeyResultForTest(context.Background(), o.run(t, nil).in, func(x ceremony.MainKeyInsideForTest) { x.Remove(6) })
	if err == nil || !strings.Contains(err.Error(), "a vouch file does not certify each user ID") {
		t.Errorf("%v", err)
	}
}

// The key that a stopped birth left on D's card is deleted, and no key that is named.
func TestMainKeyOneDeletesAHalfBornKey(t *testing.T) {
	o := mmoFirst(t, 1)
	named := [][]byte{o.made.Keys[0].SPKI, mmoSPKI(t, o.b.cert)}
	stopped := o.run(t, nil)
	stopped.in.Show = func([]ceremony.MainKeyShown) error { return errors.New("no") }
	first, err := stopped.make()
	stopped.stoppedOne(first, err, ceremony.StepMainKeyShow)
	doomed := first.Keys[0].SPKI
	again := func(t *testing.T, d *rootcardtest.Card, named [][]byte) *mmoRun {
		r := o.run(t, func(b *files.MainKeyBirthPlan) {
			b.Keys[0].HalfBorn = &files.HalfBornKey{Ceremony: "earlier", Label: "D", PublicKeySHA256: files.Digest(doomed)}
			b.Keys[0].CardSteps = files.StepsOfMainKey(true)
		})
		d.Insert()
		d.Touch()
		r.d = d
		r.in.Cards[0].Doomed, r.in.Cards[0].Named = doomed, named
		return r
	}
	t.Run("a named key", func(t *testing.T) {
		r := again(t, stopped.d, append(slices.Clone(named), doomed))
		made, err := r.make()
		var stop *ceremony.MainKeyStopError
		if !errors.As(err, &stop) || stop.Step != ceremony.StepMainKeyBirth || !errors.Is(err, rootcard.ErrBundleKey) {
			t.Fatalf("%v (%q)", err, r.log)
		}
		if r.d.Received(rootcardtest.DeleteKey) != 0 || r.d.Received(rootcardtest.GenerateKey) != 1 || len(made.Deleted) != 0 || len(made.Keys) != 0 || made.Unknown != "" {
			t.Errorf("%+v %q", made, r.log)
		}
	})
	t.Run("the key of the stopped birth", func(t *testing.T) {
		r := again(t, stopped.d, named)
		made, err := r.make()
		if err != nil {
			t.Fatalf("%v (%q)", err, r.log)
		}
		if r.d.Received(rootcardtest.DeleteKey) != 1 || r.b.Received(rootcardtest.DeleteKey) != 0 || r.d.Received(rootcardtest.GenerateKey) != 2 {
			t.Errorf("%q", r.log)
		}
		if len(made.Deleted) != 1 || !slices.Equal(made.Deleted[0].SPKI, doomed) || made.Deleted[0].Card != "root-c" || slices.Equal(made.Keys[0].SPKI, doomed) {
			t.Errorf("%+v", made.Deleted)
		}
	})
}

// mmoSPKI is the public key of a certificate of a P-384 key.
func mmoSPKI(t *testing.T, cert []byte) []byte {
	t.Helper()
	held, err := openpgp.ParseHeldDigest(files.Digest(cert))
	if err != nil {
		t.Fatal(err)
	}
	k, err := openpgp.ReadForeignCertificate(cert, held)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := openpgp.AdoptedPrimaryKey(k)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(primary.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return spki
}

// A cancelled run says what exists: nothing before D's key, and what was signed before the published key certifies.
func TestMainKeyOneCancelled(t *testing.T) {
	o := mmoFirst(t, 1)
	t.Run("before the key", func(t *testing.T) {
		r := o.run(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r.unlock = func(label string) {
			if label == "D" {
				cancel()
			}
		}
		made, err := r.makeWith(ctx)
		if !errors.Is(err, context.Canceled) || made != nil && (len(made.Keys) != 0 || made.Unknown != "") {
			t.Errorf("%v %+v (%q)", err, made, r.log)
		}
		if r.d.Received(rootcardtest.GenerateKey) != 0 || len(r.births.lines) != 0 || len(r.touches) != 0 {
			t.Errorf("%q", r.log)
		}
	})
	t.Run("before the published key certifies", func(t *testing.T) {
		r := o.run(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r.in.About = func(a ceremony.MainKeyAct) error {
			if a.Label == "B" {
				cancel()
			}
			return nil
		}
		made, err := r.makeWith(ctx)
		r.stoppedOne(made, err, ceremony.StepMainKeySign)
		byB := 0
		for _, s := range made.Signatures {
			if s.Key == o.fpB {
				byB++
			}
		}
		signed := r.b.Received(rootcardtest.Authenticate) - r.signs
		if !errors.Is(err, context.Canceled) || len(made.Keys) != 1 || len(made.Signatures) != 3+byB || byB != signed || made.Unknown != "" {
			t.Errorf("%v: %d signatures, %d by B and %d asked, unknown %q", err, len(made.Signatures), byB, signed, made.Unknown)
		}
	})
}

// The copy of the published key's PIN that the run holds is wiped when it returns, and the caller's is not.
func TestMainKeyOneWipesThePIN(t *testing.T) {
	r := mmoFirst(t, 1).run(t, nil)
	var held []byte
	open := r.in.Certifier.Open
	r.in.Certifier.Open = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
		c, err := open(ctx, serial, row)
		if err != nil {
			return nil, err
		}
		return mmoKeeps{c, &held}, nil
	}
	if _, err := r.make(); err != nil {
		t.Fatal(err)
	}
	if held == nil || slices.ContainsFunc(held, func(b byte) bool { return b != 0 }) {
		t.Errorf("the PIN is not wiped")
	}
	if string(r.in.Certifier.PIN) != string(mmkPINs[0]) {
		t.Errorf("the PIN of the caller was changed")
	}
}

// mmoKeeps keeps the slice in which the PIN comes.
type mmoKeeps struct {
	ceremony.RootSignCard
	held *[]byte
}

func (k mmoKeeps) Unlock(ctx context.Context, pin []byte) error {
	*k.held = pin
	return k.RootSignCard.Unlock(ctx, pin)
}

// The words of a stop name what was to be born.
func TestMainKeyOneStopWords(t *testing.T) {
	r := mmoFirst(t, 1).run(t, nil)
	r.in.Certifier = nil
	if _, err := r.make(); err == nil || !strings.HasPrefix(err.Error(), "the birth of the new standby key stopped at the step input: ") {
		t.Errorf("%v", err)
	}
	two := mmkNew(t, 1).run(t)
	two.in.About = nil
	if _, err := two.make(); err == nil || !strings.HasPrefix(err.Error(), "the birth of the new main keys stopped at the step input: ") {
		t.Errorf("%v", err)
	}
}

// The files of the new key alone are judged from the bytes.
func TestMainKeyOneJudgesTheNewKey(t *testing.T) {
	o := mmoFirst(t, 1)
	var inside ceremony.MainKeyInsideForTest
	for name, c := range map[string]struct {
		says   string
		change func(set map[string][]byte, own []byte)
	}{
		"as made": {"", func(map[string][]byte, []byte) {}},
		"the certificate of another key": {"does not hold what its primary signed", func(set map[string][]byte, _ []byte) {
			mmoCertificate(t, set, o.b.cert)
		}},
		"another key in the place of the new one": {"is not of the key", func(set map[string][]byte, _ []byte) {
			inside.Cert(o.b.cert)
			mmoCertificate(t, set, o.b.cert)
		}},
		"the certifications before the self-signature": {"not where ritueel writes them", func(set map[string][]byte, own []byte) {
			for n, cert := range set {
				if !strings.Contains(n, "/") && strings.HasSuffix(n, ".pgp") {
					_, others, err := openpgp.SplitCertifications(cert)
					if err != nil {
						t.Fatal(err)
					}
					at := mmoAfterUserID(t, own)
					mmoCertificate(t, set, slices.Concat(own[:at], slices.Concat(others...), own[at:]))
				}
			}
		}},
		"no certification inside": {"lacks a certification", func(set map[string][]byte, own []byte) {
			mmoCertificate(t, set, own)
		}},
		"the certification of the published key twice": {"no vouch file holds, or one twice", func(set map[string][]byte, _ []byte) {
			for n, cert := range set {
				if !strings.Contains(n, "/") && strings.HasSuffix(n, ".pgp") {
					_, others, err := openpgp.SplitCertifications(cert)
					if err != nil {
						t.Fatal(err)
					}
					mmoCertificate(t, set, slices.Concat(cert, others[0]))
				}
			}
		}},
		"another armoured form": {"armoured form", func(set map[string][]byte, _ []byte) {
			for n := range set {
				if strings.HasSuffix(n, ".asc") {
					set[n] = append(set[n], '\n')
				}
			}
		}},
		"a vouch file of the other issuer": {"a vouch file does not certify", func(set map[string][]byte, _ []byte) {
			set["vouches/openpgp-D-by-B.pgp"] = set["vouches/openpgp-D-by-A.pgp"]
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var judged error
			err := ceremony.MainKeyResultForTest(context.Background(), o.run(t, nil).in, func(x ceremony.MainKeyInsideForTest) {
				inside = x
				judged = x.JudgeOne(c.change)
			})
			if err != nil {
				t.Fatal(err)
			}
			if c.says == "" && judged != nil || c.says != "" && (judged == nil || !strings.Contains(judged.Error(), c.says)) {
				t.Errorf("want %q: %v", c.says, judged)
			}
		})
	}
}

// mmoAfterUserID is where the packets after the first user ID of a certificate start. Its packets have the new format.
func mmoAfterUserID(t *testing.T, cert []byte) int {
	t.Helper()
	for at := 0; at+1 < len(cert); {
		tag, n, head := cert[at]&0x3F, int(cert[at+1]), 2
		switch {
		case n >= 192 && n < 224:
			n, head = (n-192)<<8+int(cert[at+2])+192, 3
		case n >= 224:
			t.Fatalf("a packet of a length that is not read here")
		}
		if at += head + n; tag == 13 {
			return at
		}
	}
	t.Fatal("no user ID")
	return 0
}

// mmoCertificate puts cert in the place of the certificate of the new key, in both its forms.
func mmoCertificate(t *testing.T, set map[string][]byte, cert []byte) {
	t.Helper()
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	for n := range set {
		if strings.HasSuffix(n, ".asc") {
			set[n] = armoured
		}
		if !strings.Contains(n, "/") && strings.HasSuffix(n, ".pgp") {
			set[n] = cert
		}
	}
}

// A birth of two keys takes no published key from outside.
func TestMainKeyOneInputOfATwoKeyBirth(t *testing.T) {
	r := mmkNew(t, 1).run(t)
	r.in.Certifier = &ceremony.MainKeyCertifierIn{PIN: mmoPIN, Certificate: []byte("x")}
	made, err := r.make()
	if made != nil || err == nil || !strings.Contains(err.Error(), "not those of the plan") || len(r.log) != 0 {
		t.Errorf("%v (%q)", err, r.log)
	}
}

// mmoNoCard stands for a card that the caller opened: nothing but its Close is called.
type mmoNoCard struct{ ceremony.MainKeyBirthCard }

func (mmoNoCard) Close() error { return nil }

// mmkAdoptedRevoked is the adopted key of [mmkNew] with a revocation of its own.
func mmkAdoptedRevoked(t *testing.T) ([]byte, string) {
	t.Helper()
	fk, err := openpgp.ReadForeignKey(exporttest.Make(t, exporttest.Spec{Revoked: true,
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}}).File)
	if err != nil || !fk.Primary.Revoked {
		t.Fatal(err)
	}
	return fk.Certificate(), fk.Primary.Fingerprint
}

// mmoRevoked puts the revocation that was made at the first birth into the certificate of B.
func mmoRevoked(t *testing.T, cert []byte, made *ceremony.MainKeyMade) []byte {
	t.Helper()
	name := made.Keys[0].Fingerprint + ".compromised.asc"
	at := slices.IndexFunc(made.RevocationFiles, func(f ceremony.MainKeyFile) bool { return f.Path == name })
	rev, err := openpgp.ReadSignatureFile(made.RevocationFiles[at].Data)
	if err != nil {
		t.Fatal(err)
	}
	cut := 2 + int(cert[1])
	return slices.Concat(cert[:cut], rev, cert[cut:])
}

func mmoPublic(t *testing.T, spki []byte) *ecdsa.PublicKey {
	t.Helper()
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	return k.(*ecdsa.PublicKey)
}
