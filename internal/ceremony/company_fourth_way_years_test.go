//go:build linux || darwin

package ceremony_test

import (
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
)

// The years before a theft: which root key signs the intermediates, and how the other one stays alive. The names start with
// fw, as those of company_fourth_way_test.go.

const fwReason = "one root key signs all boards"

// signs plans and runs one ceremony that signs an intermediate, with these --with and --reason. It returns the label of the
// key that signed and the plan in words.
func (f *fwW) signs(with, reason string) (label, words string, err error) {
	f.t.Helper()
	found, err := f.find(f.at, with, reason)
	if err != nil {
		return "", "", err
	}
	if !found.SignsIntermediate() {
		f.t.Fatalf("no intermediate is planned: %v", found.Notes)
	}
	plan, err := ceremony.MakeCompanyIntermediatePlan(f.t.Context(), found, ceremony.ChangeInputs{}, cwEnv(f.at))
	if err != nil {
		return "", "", err
	}
	done, err := f.runPlan(plan, found, f.at, false, nil)
	if err != nil {
		return "", "", err
	}
	return f.record(done.Ceremony).Root.Label, strings.Join(plan.Words(), "\n"), nil
}

// rootEnd is the end of the certificate of a root key in the newest CA bundle.
func (f *fwW) rootEnd(label string) time.Time {
	f.t.Helper()
	rest := f.read(newestSetFile(f.t, f.dir, "ca-bundle.pem"))
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			f.t.Fatalf("no certificate of %s in the bundle", label)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			f.t.Fatal(err)
		}
		if strings.Contains(c.Subject.String(), " "+label) {
			return c.NotAfter
		}
	}
}

func TestFwTheTrapOfTheYears(t *testing.T) {
	for kind, born := range map[string]func(*testing.T) *ciW{"with a GPG half": ciBorn, "a certificate root": cjBorn} {
		t.Run(kind, func(t *testing.T) {
			f := fwBoards(t, born(t), "board1")
			b := f.boards[0]
			if first, _, err := f.signs("", ""); err != nil || first != "A" {
				t.Fatalf("year 1: %s %v", first, err)
			}
			old := f.certAt("requests/board1/board1.cert.pem")

			f.at = f.at.AddDate(0, 9, 0)
			f.again("board1-y2", b.request)
			second, _, err := f.signs("", "")
			if err != nil || second != "B" {
				t.Fatalf("year 2, with nothing typed: %s %v", second, err)
			}
			now := f.certAt("requests/board1-y2/board1-y2.cert.pem")
			if !old.NotAfter.After(f.at) {
				t.Fatal("the first certificate ended before the second was made")
			}

			f.later()
			if _, err := f.revoke(cvIn{label: "A", reason: openpgp.Compromised, at: f.at}); err != nil {
				t.Fatalf("%v\n%s", err, f.console.String())
			}
			f.later()
			bundle := f.read(newestSetFile(t, f.dir, "ca-bundle.pem"))
			if err := fwPath(t, old, bundle, f.at); err == nil {
				t.Error("the certificate from A holds")
			}
			// the trap: what the thief signs with the key of the board still holds
			if err := fwPath(t, fwLeaf(t, b, now, f.at), bundle, f.at, now); err != nil {
				t.Errorf("the certificate from B: %v", err)
			}
			if got := f.findings(); !slices.Equal(got, []string{"alert root-set A roots/A"}) {
				t.Errorf("status: %q", got)
			}
			saNotSaid(t, f.notes(), "board1")
			f.clean(4)
		})
	}
}

func TestFwOneRootKeySignsEveryYear(t *testing.T) {
	for kind, born := range map[string]func(*testing.T) *ciW{"with a GPG half": ciBorn, "a certificate root": cjBorn} {
		t.Run(kind, func(t *testing.T) {
			f := fwBoards(t, born(t), "board1")
			b := f.boards[0]
			if first, _, err := f.signs("", ""); err != nil || first != "A" {
				t.Fatalf("year 1: %s %v", first, err)
			}
			records := 2
			for year, folder := range []string{"board1-y2", "board1-y3", "board1-y4"} {
				f.at = f.at.AddDate(0, 10, 0)
				f.again(folder, b.request)
				if y := ceState(t, f.cwW, f.at).Year; y != "B" {
					t.Errorf("year %d: the card of the year is %s", year+2, y)
				}
				found, err := f.find(f.at, "", "")
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("year %d, the notes of a plain apply: %q", year+2, found.Notes)
				if year == 0 {
					// on a copy: a plan that is only made keeps its folder, and its name is the second
					out := qwCLI(t, qwCall{now: f.at}, "--dir", f.copyOf(t).dir, "apply", "--plan-only", "--with", "root-a", "--reason", fwReason)
					t.Logf("apply --plan-only --with root-a (exit %d):\n%s%s", out.code, out.stdout, out.stderr)
					out = qwCLI(t, qwCall{now: f.at}, "--dir", f.copyOf(t).dir, "apply", "--plan-only")
					t.Logf("plain apply --plan-only (exit %d):\n%s%s", out.code, out.stdout, out.stderr)
					_, err := f.find(f.at, "root-a", "")
					t.Logf("--with without --reason: %v", err)
				}
				label, words, err := f.signs("root-a", fwReason)
				if err != nil || label != "A" || !strings.Contains(words, fwReason) {
					t.Fatalf("year %d: %s %v\n%s", year+2, label, err, f.console.String())
				}
				records++
				f.clean(records)
				t.Logf("year %d at %s: A ends %s, B ends %s", year+2, f.at.Format(time.DateOnly), f.rootEnd("A").Format(time.DateOnly), f.rootEnd("B").Format(time.DateOnly))
			}

			// the certificate of B has ended, and nobody made B sign
			ended := f.rootEnd("B")
			f.at = ended.AddDate(0, 0, 7)
			c := f.copyOf(t)
			found, err := c.find(c.at, "", "")
			if err != nil || !found.RenewsCompany() {
				t.Errorf("after the end of B, a plain apply: %v", err)
			} else {
				t.Logf("after the end of B: %q", found.Notes)
				if _, err := c.renew(c.at, "", ""); err != nil {
					t.Errorf("B extends itself after its end: %v\n%s", err, c.console.String())
				} else {
					c.clean(records + 1)
					t.Logf("B signed after its end, and ends %s", c.rootEnd("B").Format(time.DateOnly))
				}
			}
			f.newBoard("board2")
			label, _, err := f.signs("root-a", fwReason)
			t.Logf("after the end of B, --with root-a signs a new board: %q %v", label, err)
			if err != nil || label != "A" {
				t.Errorf("A after the end of B: %s %v", label, err)
			} else {
				f.clean(records + 1)
				t.Logf("the certificate of B in the bundle then ends %s", f.rootEnd("B").Format(time.DateOnly))
			}
		})
	}
}

func TestFwTheSpareKeyAlone(t *testing.T) {
	for kind, born := range map[string]func(*testing.T) *ciW{"with a GPG half": ciBorn, "a certificate root": cjBorn} {
		t.Run(kind, func(t *testing.T) {
			f := fwBoards(t, born(t), "board1", "board2")
			for range f.boards {
				if label, _, err := f.signs(fwWith(f, "A")); err != nil || label != "A" {
					t.Fatalf("year 1: %s %v", label, err)
				}
				f.later()
			}

			// nothing is due: no card can be made to sign
			for _, with := range []string{"root-a", "root-b"} {
				_, err := f.find(f.at, with, "the yearly proof of the spare key")
				t.Logf("nothing due, --with %s: %v", with, err)
				if err == nil {
					t.Errorf("--with %s is taken", with)
				}
			}

			// due, with requests in place: the key signs an intermediate with its renewal, never the renewal alone
			f.at = f.at.AddDate(0, 10, 0)
			c := f.copyOf(t)
			for _, b := range c.boards {
				c.again(b.name+"-y2", b.request)
			}
			found, err := c.find(c.at, "root-b", "")
			if err != nil || !found.SignsIntermediate() {
				t.Errorf("--with root-b beside a request: %v", err)
			} else {
				t.Logf("beside a request, --with root-b applies %v", found.Applies)
			}

			// due, and no request in place
			_, _, err = f.without(f.at)
			t.Logf("due, no request, a plain apply: %v", err)
			if !slices.Equal(ciReasons(err), []string{ceremony.ReasonRequestMissing}) {
				t.Errorf("due, no request: %v", err)
			}
			f.allow = []string{"board1", "board2"}
			if _, err := f.renew(f.at, "", ""); err != nil {
				t.Fatalf("%v\n%s", err, f.console.String())
			}
			if !slices.Equal(f.asked, []string{"202"}) {
				t.Errorf("the renewal asked %v", f.asked)
			}
			t.Logf("B alone: %d touches, one PIN, %s", f.touch, f.console.String())
			f.clean(4)
			f.allow = nil

			// after it A is the card of the year, for one ceremony
			f.later()
			for _, b := range f.boards {
				f.again(b.name+"-y2", b.request)
			}
			if label, _, err := f.signs("", ""); err != nil || label != "A" {
				t.Errorf("the first board after B alone: %s %v", label, err)
			}
			f.later()
			c = f.copyOf(t)
			if label, _, err := c.signs("", ""); err != nil || label != "B" {
				t.Errorf("the second board with nothing typed: %s %v", label, err)
			}
			if label, _, err := f.signs("root-a", fwReason); err != nil || label != "A" {
				t.Errorf("the second board with --with: %s %v", label, err)
			}
			f.clean(6)
		})
	}
}

// fwWith is what --with and --reason say so that the key of the label signs: nothing when its card is the card of the year.
func fwWith(f *fwW, label string) (with, reason string) {
	f.t.Helper()
	if ceState(f.t, f.cwW, f.at).Year == label {
		return "", ""
	}
	return "root-" + strings.ToLower(label), fwReason
}
