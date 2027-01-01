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

func TestTheAnswersBecomeOnePlanWithTheNextCommand(t *testing.T) {
	p, valid, ended := pubOldCopy(t)
	before := pubTree(t, p.b.Dir)
	out := p.want(cli.ExitOK, "publish", "--find-older", "--lost", strings.ToUpper(valid))
	mkWant(t, out, "The plan. This command signs nothing, and has ended and added no key.",
		"End the keys of day-a, "+valid+": it is lost or stolen (compromised).", "Next:\n  ritueel revoke --lost "+valid+"\n",
		"It talks to no server.", "ritueel revoke --card CARD --reason compromised")
	o := p.object(cli.ExitOK, "publish", "--older", publish.Ubuntu, "--unused", valid)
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
	mkWant(t, look(cli.ExitOK, "--not-mine", extra), "Somebody else can use your main key B.", "Next:\n  ritueel revoke B --reason compromised --material FILE")
	// without the file there is no command, because revoke asks no server for the key
	without := look(cli.ExitOK, "--mine", extra, "--lost", extra)
	mkWant(t, without, "Add to your public key:", "You say that you made it.", "Give the same command again with --save FILE")
	if strings.Contains(without, "ritueel revoke") {
		t.Errorf("a command that would be refused:\n%s", without)
	}
	file := filepath.Join(t.TempDir(), "found.asc")
	mkWant(t, look(cli.ExitOK, "--mine", extra, "--lost", extra, "--save", file), "Next:\n  ritueel revoke --mine "+extra+" --found "+file+" --lost "+extra+"\n")
	// a main key that somebody else can use gets no key added, and no file is written for it
	stolen := filepath.Join(t.TempDir(), "found.asc")
	out := look(cli.ExitUsage, "--not-mine", extra, "--save", stolen)
	mkWant(t, out, "name each with --mine")
	if _, err := os.Stat(stolen); err == nil {
		t.Error("a file was written")
	}
}

// One run changes the keys of one main key, so the keys of two main keys are two commands. The key that was brought along signs with its key file.
func TestThePlanOfTwoMainKeysHasACommandForEach(t *testing.T) {
	p := pubNew(t)
	old := p.b.BindCard("A", "sign", "old", severaltest.Card{Name: "day-old", Serial: "7000002"}, false, severaltest.Born.Add(-time.Hour))
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("A"))
	// with only the key that was brought along, no ceremony ends a key
	mkWant(t, p.want(cli.ExitFailure, "publish", "--find-older", "--lost", old), "Ending a day-to-day key of the main key A is not built yet")
	p.b.Birth()
	born := p.b.BindCard("B", "sign", "daily", pubDay, true, severaltest.Born.Add(time.Hour))
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("A"))
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("B"))
	out := p.want(cli.ExitOK, "publish", "--find-older", "--unused", old, "--lost", born)
	mkWant(t, out, "  ritueel revoke --unused "+old+" --key-dir DIR\n", "  ritueel revoke --lost "+born+"\n", "Run them one after the other: one run changes the keys of one main key.")
}

// Beside a new pair (record 0035) the keys of a day-to-day card of the replaced key B end with a signature of B on its root card, as those of D do.
func TestThePlanOfAReplacedKeyHasACommand(t *testing.T) {
	p, old := pubPair(t)
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("B"))
	out := p.want(cli.ExitOK, "publish", "--find-older", "--lost", old)
	mkWant(t, out, "  ritueel revoke --lost "+old+"\n")
	if strings.Contains(out, "is not built yet") || strings.Contains(out, "--key-dir") {
		t.Errorf("%s", out)
	}
}

// A test key is never sent, so the plan does not say that publish sends it afterwards.
func TestThePlanOfATestKeySendsNothing(t *testing.T) {
	p := pubNew(t)
	p.b = severaltest.New(t)
	p.b.Test = true
	p.b.FirstBirth(nil)
	p.settings(pubSettings)
	day := p.b.BindCard("B", "sign", "daily", pubDay, true, severaltest.Born.Add(time.Hour))
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("B"))
	out := p.want(cli.ExitOK, "publish", "--find-older", "--lost", day)
	mkWant(t, out, "  ritueel revoke --lost "+day+"\n", "It talks to no server. This is a test key (TEST ONLY): it is never sent.")
	if strings.Contains(out, "sends the new public key") {
		t.Errorf("%s", out)
	}
}

// Somebody else can use the main key that was brought along: the plan names the command that ends it, also in a bundle that holds this key alone.
func TestAStolenKeyThatWasBroughtAlongHasACommand(t *testing.T) {
	p := pubNew(t)
	before := filepath.Join(t.TempDir(), "before")
	if err := os.CopyFS(before, os.DirFS(p.b.Dir)); err != nil {
		t.Fatal(err)
	}
	extra := p.b.BindCard("A", "sign", "old", severaltest.Card{Name: "day-old", Serial: "7000002"}, false, severaltest.Born.Add(-time.Hour))
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("A"))
	got, stdout, stderr := p.runIn(before, "publish", "--find-older", "--not-mine", extra)
	if got != cli.ExitOK {
		t.Errorf("exit code %d", got)
	}
	mkWant(t, stderr+stdout, "Somebody else can use your main key A.", "Next:\n  ritueel revoke A --reason compromised --key-dir DIR\n", "that you brought along", "its revocation is there",
		"Then ritueel keys publish sends the new public key.")
	// with only the key that was brought along, no ceremony adds a key
	got, stdout, _ = p.runIn(before, "publish", "--find-older", "--mine", extra)
	if want := "Adding a day-to-day key of the main key A is not built yet"; got != cli.ExitFailure || !strings.Contains(stdout, want) {
		t.Errorf("exit code %d, want %q:\n%s", got, want, stdout)
	}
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
