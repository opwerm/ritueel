//go:build !offline

package cli_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
)

// pubOldCopy is a run in which a server of the person's list has the public key with two day-to-day keys, one of which was
// ended since. It returns the fingerprints of the one that is still valid and of the ended one.
func pubOldCopy(t *testing.T) (p *pubRun, valid, ended string) {
	t.Helper()
	p = pubNew(t)
	p.b.Birth()
	lost := pubTwoCards(p.b)
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("B"))
	p.b.Revoke("B", severaltest.Born.Add(3*time.Hour), lost)
	for _, f := range p.object(cli.ExitOK, "publish", "--find-older", "--key", "B").FoundKeys {
		if f.Group == "on-a-card" {
			valid = f.Fingerprint
		}
	}
	if valid == "" {
		t.Fatal("no key on a card was found")
	}
	return p, valid, lost
}

func TestOlderCopiesAreLookedForAtTheListAndTheServersAreNamedFirst(t *testing.T) {
	p, _, _ := pubOldCopy(t)
	out := p.want(cli.ExitOK, "publish", "--find-older", "--key", "B")
	mkWant(t, out, "ritueel now asks: keys.openpgp.org, keyserver.ubuntu.com.", "Each of them sees which key is looked for", "No key is sent.",
		"Keys on a card you have:", "--unused FINGERPRINT", "--lost FINGERPRINT", "ritueel ends none by itself.")
	if strings.Contains(out, "GitHub") || len(p.w.Sent()) != 0 {
		t.Errorf("GitHub was not asked for, and nothing is sent: %v\n%s", p.w.Sent(), out)
	}
	for _, q := range p.w.Asked() {
		if strings.Contains(q, publish.GitHub) {
			t.Errorf("asked: %s", q)
		}
	}
	// a server that is named besides is asked too, and one that is left out is not
	before := len(p.w.Asked())
	out = p.want(cli.ExitOK, "publish", "--find-older", "--older", "old.example.org", "--leave-out", publish.OpenPGPOrg)
	mkWant(t, out, "ritueel now asks: keyserver.ubuntu.com, old.example.org.", "old.example.org gave no answer. A key that only it has is not in this list.")
	for _, q := range p.w.Asked()[before:] {
		if strings.Contains(q, publish.OpenPGPOrg) {
			t.Errorf("left out, and asked: %s", q)
		}
	}
}

func TestTheAnswersBecomeOnePlanThatIsNotBuiltYet(t *testing.T) {
	p, valid, ended := pubOldCopy(t)
	before := pubTree(t, p.b.Dir)
	out := p.want(cli.ExitFailure, "publish", "--find-older", "--lost", strings.ToUpper(valid))
	mkWant(t, out, "The plan. This is not built yet: ritueel signs nothing, and no key is ended or added.",
		"End the keys of day-a, "+valid+": it is lost or stolen (compromised).", "ritueel revoke --card CARD --reason compromised")
	o := p.object(cli.ExitFailure, "publish", "--older", publish.Ubuntu, "--unused", valid)
	if o.EndPlan == nil || len(o.EndPlan.End) != 1 || o.EndPlan.End[0] != (cli.EndingRef{Fingerprint: valid, Label: "B", Reason: "superseded"}) {
		t.Errorf("%+v", o.EndPlan)
	}
	for _, args := range [][]string{
		{"--find-older", "--lost", ended},
		{"--find-older", "--lost", strings.Repeat("0", 40)},
		{"--find-older", "--lost", valid, "--unused", valid},
		{"--find-older", "--mine", valid},
		{"--find-older", "--lost", "abc"},
		{"--lost", valid},
		{"--look", "--unused", valid},
		{"--find-older", "--look"},
	} {
		p.want(cli.ExitUsage, append([]string{"publish"}, args...)...)
	}
	if after := pubTree(t, p.b.Dir); after != before || len(p.w.Sent()) != 0 {
		t.Errorf("the bundle changed or something was sent: %v", p.w.Sent())
	}
}

// A key that a server has and the own copy lacks leads to the question whether the person made it (record 0021, rule 13).
func TestAKeyThatOnlyAServerHasIsAskedAbout(t *testing.T) {
	p := pubNew(t)
	p.b.Birth()
	// the own copy is that of a bundle from before the key was made
	before := filepath.Join(t.TempDir(), "before")
	if err := os.CopyFS(before, os.DirFS(p.b.Dir)); err != nil {
		t.Fatal(err)
	}
	extra := p.b.BindCard("B", "sign", "daily-2", pubDay, true, severaltest.Born.Add(time.Hour))
	p.w = servertest.New(publish.Ubuntu, publish.OpenPGPOrg)
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("B"))
	look := func(code cli.ExitCode, args ...string) string {
		t.Helper()
		got, stdout, stderr := p.runIn(before, append([]string{"publish", "--find-older", "--key", "B"}, args...)...)
		if got != code {
			t.Fatalf("%v: exit code %d, want %d\n%s%s", args, got, code, stdout, stderr)
		}
		return stderr + stdout
	}
	mkWant(t, look(cli.ExitOK), "Did you make this key?", "--mine "+extra, "--not-mine "+extra)
	mkWant(t, look(cli.ExitFailure, "--not-mine", extra), "Somebody else can use your main key B.", "ritueel revoke B --reason compromised --material FILE")
	mkWant(t, look(cli.ExitFailure, "--mine", extra), "Add to your public key:", "You say that you made it.")
}

// pubTree is every file of a folder with its content, for the proof that a run changed nothing.
func pubTree(t *testing.T, dir string) string {
	t.Helper()
	var out strings.Builder
	err := fs.WalkDir(os.DirFS(dir), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out.WriteString(path + "\n")
		if d.Type().IsRegular() {
			data, err := os.ReadFile(filepath.Join(dir, path))
			out.Write(data)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}
