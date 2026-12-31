//go:build linux || darwin

package ceremony_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The tests of a certificate root that prepares its own two root cards (record 0019, rule 3). The names start with co.

const coCardFile = "version: 1\nserial: \"SERIAL\"\nkind: rehearsal\napplications: [piv]\n"

func coCard(serial string) string { return strings.Replace(coCardFile, "SERIAL", serial, 1) }

// coW is a certificate root whose card files name no other rows, with two cards as they leave the factory.
type coW struct {
	*cwW
	now time.Time
}

func coNew(t *testing.T) *coW {
	t.Helper()
	w := &coW{cwW: ceNew(t, ckOptions{}), now: aoClock}
	cbWrite(t, w.dir, "want/cards/root-a.yaml", coCard("101"))
	cbWrite(t, w.dir, "want/cards/root-b.yaml", coCard("202"))
	if err := os.RemoveAll(filepath.Join(w.dir, "requests")); err != nil {
		t.Fatal(err)
	}
	w.row = 2
	for serial, n := range map[string]uint32{"101": 101, "202": 202} {
		w.cards[serial] = rootcardtest.New(t, rootcardtest.Options{Serial: n, Row: 2, PIN: w.pins[serial]})
	}
	return w
}

func (w *coW) find() (*ceremony.Found, error) {
	return ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(w.t, w.dir), Now: func() time.Time { return w.now }})
}

func (w *coW) env() ceremony.Env {
	env := aoClockEnv()
	env.Now = func() time.Time { return w.now }
	return env
}

// plan finds the adoption that is due and plans it.
func (w *coW) planAdoption() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	w.now = w.now.Add(time.Hour)
	found, err := w.find()
	if err != nil {
		w.t.Fatalf("Find: %v", err)
	}
	if !found.AdoptsCard() || found.BearsCompanyBirth() {
		w.t.Fatalf("applies %v, want the adoption of a card", found.Applies)
	}
	p, err := ceremony.MakeRootCardPlan(found, w.env())
	if err != nil {
		w.t.Fatal(err)
	}
	return p, found
}

// adopt runs the adoption of the card that is due, with the card of the serial plugged in.
func (w *coW) adopt(serial uint32, who *rrPerson) (*ceremony.PlanOut, *ceremony.Done, error) {
	w.t.Helper()
	p, found := w.planAdoption()
	env := w.env()
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	writer := &fsx.Writer{FS: pfOpen(w.t, w.dir)}
	w.t.Cleanup(func() { _ = writer.Close() })
	otp := &rrOTP{serial: serial}
	card := w.cards[strconv.FormatUint(uint64(serial), 10)]
	done, err := ceremony.Run(w.ctx, ceremony.RunIn{Writer: writer, Env: env, Plan: p, Wanted: found.Wanted, BundleDir: w.dir,
		Confirm: ceremony.Confirm{Flag: true, Digest: p.SHA256},
		RootCard: ceremony.RootCardIn{Prompts: who, Management: otp.open,
			Wait: func(context.Context, time.Duration) error { return nil },
			Open: func(ctx context.Context, n uint32, row int) (ceremony.RootCard, error) {
				o := card.Options(rootcard.JobAdopt)
				o.Serial, o.Row = n, row
				c, err := rootcard.Open(ctx, o)
				if err != nil {
					return nil, err
				}
				w.t.Cleanup(func() { _ = c.Close() })
				return c, nil
			}}})
	return p, done, err
}

// both adopts the two cards and gives the person the passphrases of the sealed files.
func (w *coW) both() []string {
	w.t.Helper()
	var sealed []string
	for _, serial := range []uint32{101, 202} {
		_, done, err := w.adopt(serial, rrSomeone())
		if err != nil || len(done.Artifacts) != 1 {
			w.t.Fatalf("the adoption of %d: %v", serial, err)
		}
		sealed = append(sealed, done.Artifacts[0].Path)
		w.hand[done.Artifacts[0].Path] = rrPass
	}
	return sealed
}

// born runs the birth after the adoptions.
func (w *coW) birth() (*ceremony.Done, error) {
	w.t.Helper()
	w.now = w.now.Add(time.Hour)
	return w.run(w.now, nil)
}

func (w *coW) history(records int) {
	w.t.Helper()
	rep, err := history.Check(context.Background(), pfOpen(w.t, w.dir))
	if err != nil || !rep.Clean() || rep.Records != records {
		w.t.Errorf("history: %v, %+v", err, rep)
	}
}

func TestCompanyOwnCardsAreAdoptedThenTheRootIsMade(t *testing.T) {
	w := coNew(t)
	sealed := w.both()
	found, err := w.find()
	if err != nil || !found.BearsCompanyBirth() || found.AdoptsCard() {
		t.Fatalf("after the two adoptions: %v, %+v", err, found)
	}
	plan, err := ceremony.MakeCompanyPlan(found, w.env())
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range plan.CompanyBirth.Keys {
		if k.Sealed == nil || k.Answer != nil || k.Request != nil || k.Row != 2 || k.Sealed.Path != sealed[i] ||
			k.Needs.ManagementKey != files.CompanyManagementSealed {
			t.Errorf("key %d of the plan: %+v", i, k)
		}
	}
	words := strings.Join(plan.Words(), "\n")
	for _, line := range []string{"its sealed file " + sealed[0] + " of this bundle and the passphrase of that file", "the PUK of the sealed file"} {
		if !strings.Contains(words, line) {
			t.Errorf("the words miss %q:\n%s", line, words)
		}
	}
	if strings.Contains(words, "answer") {
		t.Errorf("the words speak of an answer:\n%s", words)
	}
	done, err := w.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, w.console.String())
	}
	if len(done.Roots) != 2 || done.Records != 3 {
		t.Errorf("%+v", done)
	}
	w.history(3)
	ceNoGPG(t, w.cwW)
	if found, err := w.find(); err != nil || !found.CompanyRootMade() || len(found.Applies) != 0 {
		t.Errorf("after the birth: %v, %+v", err, found)
	}
	w.noSecretAnywhere(nil)
}

func TestCompanyOwnCardsRefusals(t *testing.T) {
	refusedFind := func(t *testing.T, w *coW, words ...string) {
		t.Helper()
		before := w.files()
		_, err := w.find()
		if err == nil {
			t.Fatal("Find took it")
		}
		for _, s := range words {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("%q does not say %q", err, s)
			}
		}
		if !slices.Equal(before, w.files()) {
			t.Errorf("the files changed: %v", w.files())
		}
	}
	t.Run("a company with a GPG key writes other_rows", func(t *testing.T) {
		dir := cbNew(t, false, func(m map[string]string) { m["want/cards/root-a.yaml"] = coCard("101") })
		if _, err := cbFind(t, dir); err == nil || !strings.Contains(err.Error(), "other_rows") {
			t.Errorf("%v", err)
		}
	})
	t.Run("one card of its own and one of another bundle", func(t *testing.T) {
		w := coNew(t)
		cbWrite(t, w.dir, "want/cards/root-b.yaml", coCard("202")+"other_rows: [2]\n")
		refusedFind(t, w, "row")
	})
	t.Run("other_rows after the adoption", func(t *testing.T) {
		w := coNew(t)
		w.both()
		cbWrite(t, w.dir, "want/cards/root-a.yaml", coCard("101")+"other_rows: [2]\n")
		cbWrite(t, w.dir, "want/cards/root-b.yaml", coCard("202")+"other_rows: [2]\n")
		refusedFind(t, w, "this bundle adopted this card", "take out other_rows")
	})
	t.Run("a sealed file that is not the adopted one", func(t *testing.T) {
		w := coNew(t)
		sealed := w.both()
		data, err := os.ReadFile(filepath.Join(w.dir, sealed[0]))
		if err != nil {
			t.Fatal(err)
		}
		data[len(data)-1] ^= 1
		cbWrite(t, w.dir, sealed[0], string(data))
		// the check of the history holds every sealed file to its record
		refusedFind(t, w, "fails its own check")
	})
	t.Run("a wrong passphrase of a sealed file", func(t *testing.T) {
		w := coNew(t)
		sealed := w.both()
		w.hand[sealed[0]] = "some other passphrase of another file"
		_, err := w.birth()
		if err == nil || !strings.Contains(err.Error(), "did not open") {
			t.Fatalf("%v", err)
		}
		if held := w.held(); len(held) != 0 {
			t.Errorf("keys were made: %v", held)
		}
	})
}

func TestCompanyOwnCardsAfterAStoppedAdoption(t *testing.T) {
	w := coNew(t)
	w.cards["101"].PullAfter(rootcardtest.Point{Command: rootcardtest.ChangeReference, N: 1})
	p, _, err := w.adopt(101, rrSomeone())
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || !stop.Attempt {
		t.Fatalf("%v", err)
	}
	w.cards["101"].Insert()
	writer, err := fsx.Open(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Second)
	env := w.env()
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	raw, err := os.ReadFile(filepath.Join(w.dir, "history", p.Name, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = ceremony.Close(context.Background(), ceremony.CloseIn{Writer: writer, Env: env, Ceremony: p.Name, Reason: "the run stopped",
		Confirm: ceremony.Confirm{Flag: true, Digest: files.Digest(raw)}})
	_ = writer.Close()
	if err != nil {
		t.Fatalf("close: %v", err)
	}
	again, done, err := w.adopt(101, rrSomeone())
	if err != nil || again.CardAdoption.Finishes == nil {
		t.Fatalf("the second run: %v", err)
	}
	w.hand[done.Artifacts[0].Path] = rrPass
	if _, done2, err := w.adopt(202, rrSomeone()); err != nil {
		t.Fatal(err)
	} else {
		w.hand[done2.Artifacts[0].Path] = rrPass
	}
	if _, err := w.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, w.console.String())
	}
	w.history(4)
}

// A certificate root on its own cards signs an intermediate, a renewal stops for the missing new request of its service, and the renewal of the
// intermediate over the same key goes through.
func TestCompanyOwnCardsSignAndRenewAnIntermediate(t *testing.T) {
	co := coNew(t)
	co.both()
	if _, err := co.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, co.console.String())
	}
	co.born = co.now
	co.plugged = map[string]bool{"101": true, "202": true}
	w := &ciW{cwW: co.cwW, request: requesttest.New(t, ciStem, ciName), now: co.now.AddDate(0, 3, 0)}
	w.edit("ritueel.yaml", "stores: [piv,", "stores: [software, piv,")
	w.request.Write(t, w.dir, "x509", ciName)
	if _, err := w.sign(w.now, nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.clean(4)

	later := w.now.AddDate(0, 10, 0)
	if _, _, err := w.without(later); !slices.Equal(ciReasons(err), []string{ceremony.ReasonRequestMissing}) {
		t.Fatalf("a renewal without the request: %v", err)
	}
	w.again(ciNext, w.request)
	plan, found, err := w.try(later)
	if err != nil {
		t.Fatal(err)
	}
	done, err := w.runPlan(plan, found, later, false, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.clean(5)
	// the card of the later year is the other one, so the CRL is that of the key that signed
	if issuer := w.certAt(ciNextCert).Issuer.CommonName; !strings.Contains(issuer, "Root B") {
		t.Errorf("signed by %s, want the key of the other card", issuer)
	}
	err = w.request.OpenSSLTakesLeaf(t, "a."+ciName, w.read(ciNextCert), w.read(done.TrustSet+"/ca-bundle.pem"), w.read(done.TrustSet+"/crl-B.pem"), later.Add(time.Hour))
	if err != nil {
		t.Errorf("a leaf of the renewed intermediate: %v", err)
	}
	ceNoGPG(t, w.cwW)
}
