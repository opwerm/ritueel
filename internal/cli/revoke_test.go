package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/wanted"
)

// rvName is in the name of every revocation file of the tests, and stands in no output and in no file of the bundle.
const rvName = "SECRETNAME"

// noTerminal fails the test when anything asks for a passphrase or a PIN.
type noTerminal struct{ t *testing.T }

func (n noTerminal) IsTerminal() bool { n.t.Error("a passphrase or a PIN was asked for"); return false }
func (n noTerminal) Write(string) error {
	n.t.Error("a passphrase or a PIN was asked for")
	return nil
}

func (n noTerminal) Hide(context.Context) (prompt.Hidden, error) {
	n.t.Error("a passphrase or a PIN was asked for")
	return nil, errors.New("no")
}

// rvBundle is a bundle of an adoption and a birth, with the switch on.
func rvBundle(t *testing.T) *severaltest.Bundle {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	return b
}

// rvFile writes the content as a revocation file outside the bundle.
func rvFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), rvName+".asc")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// rvRun runs revoke at a terminal where line is typed. A card opener that is called fails the test.
func rvRun(t *testing.T, b *severaltest.Bundle, line string, terminal bool, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	past, err := os.ReadDir(filepath.Join(b.Dir, "history"))
	if err != nil {
		t.Fatal(err)
	}
	code := Run(t.Context(), append([]string{"--dir", b.Dir, "revoke"}, args...), Env{
		Stdin: strings.NewReader(line), Stdout: &stdout, Stderr: &stderr, StdinIsTerminal: terminal, Build: testBuild,
		// a second later for each ceremony of the bundle: each has a folder name of its own
		Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0).Add(time.Duration(len(past)) * time.Second) }, Terminal: noTerminal{t},
		CardPorts: func() ([]string, error) { t.Error("a card was looked for"); return nil, nil },
		CardOpener: func(usbreader.Choice, openpgpapp.Options) (*openpgpapp.Session, error) {
			t.Error("a card was opened")
			return nil, errors.New("no")
		},
	})
	out := result{code: code, stdout: stdout.String(), stderr: stderr.String()}
	for _, s := range []string{out.stdout, out.stderr} {
		if strings.Contains(s, rvName) || strings.Contains(s, "BEGIN PGP") {
			t.Errorf("the file or its name is in the output:\n%s", s)
		}
	}
	return out
}

func rvSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if err == nil {
				out[p+"/"] = ""
			}
			return err
		}
		data, err := os.ReadFile(p)
		out[p] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rvUnchanged(t *testing.T, b *severaltest.Bundle, before map[string]string) {
	t.Helper()
	after := rvSnapshot(t, b.Dir)
	for p, data := range after {
		if was, ok := before[p]; !ok || was != data {
			t.Errorf("%s was written", p)
		}
	}
	if len(after) != len(before) {
		t.Errorf("%d entries, and %d before", len(after), len(before))
	}
}

func rvState(t *testing.T, b *severaltest.Bundle) *personalstate.State {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	rep, err := history.Check(context.Background(), fsys)
	if err != nil || !rep.Clean() {
		t.Fatalf("the history: %v %+v", err, rep.Failing())
	}
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// rvArgs are the arguments for the key of the label with its own file of the birth.
func rvArgs(t *testing.T, b *severaltest.Bundle, label string, reason openpgp.Reason) []string {
	t.Helper()
	return []string{label, "--reason", reason.Text, "--material", rvFile(t, b.RevocationArmour(label, reason))}
}

// rvTyped is the line that confirms the key of the label.
func rvTyped(b *severaltest.Bundle, label string) string { return b.Fingerprint(label)[:8] + "\n" }

func TestRevokeOfThePublishedKeyHandsOverToTheStandby(t *testing.T) {
	b := rvBundle(t)
	b.BindCard("B", "sign", "daily", severaltest.Card{Name: "day", Serial: "7000001"}, false, severaltest.Born.Add(time.Hour))
	args := rvArgs(t, b, "B", openpgp.Compromised)
	res := rvRun(t, b, rvTyped(b, "B"), true, args...)
	if res.code != ExitOK {
		t.Fatalf("exit %d: %s", res.code, res.stderr)
	}
	for _, want := range []string{
		"revoke key B, fingerprint " + b.Fingerprint("B") + ", as compromised", "becomes the published key", "the binding of delegations/daily under key B",
		"every signature that key B", "publishes nothing", "the published key is key C", "due under key C: a live subkey to sign, authenticate, encrypt",
		"due: a new standby key behind key C", b.Fingerprint("B") + ".asc", b.Fingerprint("C") + ".asc", "day-to-day cards of key B are old",
		"delete the working copy",
	} {
		if !strings.Contains(res.stderr, want) {
			t.Errorf("no %q in:\n%s", want, res.stderr)
		}
	}
	if strings.Contains(res.stderr, "WARNING") {
		t.Errorf("a warning for compromised:\n%s", res.stderr)
	}
	st := rvState(t, b)
	p := st.Published()
	if p.Label != "C" || st.Label != "C" || st.MainKeys[1].Role != personalstate.RoleFormer || st.MainKeys[1].Reason != "compromised" || !st.StandbyDue() {
		t.Errorf("state: %s %+v", p.Label, st.MainKeys[1])
	}
	for path, data := range rvSnapshot(t, b.Dir) {
		if strings.Contains(data, rvName) || strings.Contains(path, rvName) {
			t.Errorf("the name of the file is in %s", path)
		}
	}
	// the next steps, in order, and said again by a run for the key that is revoked already
	steps := []string{
		"next steps, in this order:", "1. publish by hand, from " + st.SetDir, b.Fingerprint("B") + ".asc (key B, with its revocation)",
		b.Fingerprint("C") + ".asc (key C, the published key)", "2. run ritueel status", "3. make the daily keys, the delegations and the encryption key under key C",
		"to bind again, under a new name: delegations/daily", "in the root file: take the entry of key B out of keys, give key C role: published with replaces: A",
		"then run ritueel apply until it says nothing to apply", "day-to-day cards of key B are old",
	}
	inOrder := func(out string) {
		at := 0
		for _, want := range steps {
			i := strings.Index(out[at:], want)
			if i < 0 {
				t.Errorf("no %q, or not in its place, in:\n%s", want, out)
				continue
			}
			at += i
		}
	}
	inOrder(res.stderr)
	before := rvSnapshot(t, b.Dir)
	again := rvRun(t, b, rvTyped(b, "B"), true, args...)
	if again.code != ExitRefused || !strings.Contains(again.stderr, "revoked already") {
		t.Errorf("again: exit %d, %s", again.code, again.stderr)
	}
	inOrder(again.stderr)
	rvUnchanged(t, b, before)

	// the second loss, with no standby left
	res = rvRun(t, b, rvTyped(b, "C"), true, rvArgs(t, b, "C", openpgp.Superseded)...)
	if res.code != ExitOK {
		t.Fatalf("the second loss: exit %d: %s", res.code, res.stderr)
	}
	for _, want := range []string{"WARNING", "gpg 2.4.9", "use compromised", "no key that was born on a card is published now",
		"no new standby can be made", "what is left: the adopted key A, fingerprint " + b.Fingerprint("A")} {
		if !strings.Contains(res.stderr, want) {
			t.Errorf("no %q in:\n%s", want, res.stderr)
		}
	}
	if st = rvState(t, b); st.DueUnderPublished(severaltest.Born.AddDate(0, 2, 0)) != nil {
		t.Errorf("something is due under a key: %+v", st.MainKeys)
	}
}

func TestRevokeOfTheStandbyChangesNoRole(t *testing.T) {
	b := rvBundle(t)
	res := rvRun(t, b, rvTyped(b, "C"), true, rvArgs(t, b, "C", openpgp.Compromised)...)
	if res.code != ExitOK || !strings.Contains(res.stderr, "the published key stays key B") {
		t.Fatalf("exit %d: %s", res.code, res.stderr)
	}
	if strings.Contains(res.stderr, "cards of key C are old") || strings.Contains(res.stderr, "takeover") || strings.Contains(res.stderr, "in the root file") {
		t.Errorf("a standby has no cards, and nothing was taken over:\n%s", res.stderr)
	}
	st := rvState(t, b)
	if st.Published().Label != "B" || !st.MainKeys[2].Revoked || st.MainKeys[2].Role != personalstate.RoleStandby || !st.StandbyDue() {
		t.Errorf("state: %+v", st.MainKeys)
	}
}

func TestRevokeRefusalsWriteNothing(t *testing.T) {
	type c struct {
		name, want string
		code       ExitCode
		args       func(*testing.T, *severaltest.Bundle) []string
		before     func(*testing.T, *severaltest.Bundle)
		line       string
		noTerminal bool
	}
	file := func(label, of string, reason openpgp.Reason, content func(*severaltest.Bundle) []byte) func(*testing.T, *severaltest.Bundle) []string {
		return func(t *testing.T, b *severaltest.Bundle) []string {
			var data []byte
			if content != nil {
				data = content(b)
			} else {
				data = b.RevocationArmour(of, reason)
			}
			return []string{label, "--reason", openpgp.Compromised.Text, "--material", rvFile(t, data)}
		}
	}
	good := file("B", "B", openpgp.Compromised, nil)
	for _, tc := range []c{
		{name: "an unknown label", want: "no main key of that label", code: ExitRefused, args: file("Q", "B", openpgp.Compromised, nil)},
		{name: "the adopted key", want: "is the adopted key", code: ExitRefused, args: file("A", "B", openpgp.Compromised, nil)},
		{name: "a file of another key", want: "of another key", code: ExitRefused, args: file("B", "C", openpgp.Compromised, nil)},
		{name: "another reason", want: "holds another reason", code: ExitRefused, args: file("B", "B", openpgp.Superseded, nil)},
		{name: "not a revocation", want: "not a revocation file", code: ExitRefused,
			args: file("B", "", openpgp.Compromised, func(*severaltest.Bundle) []byte { return []byte("hello\n") })},
		{name: "too long", want: "of at most 8192 bytes", code: ExitRefused,
			args: file("B", "", openpgp.Compromised, func(b *severaltest.Bundle) []byte {
				return append(b.RevocationArmour("B", openpgp.Compromised), bytes.Repeat([]byte{'\n'}, openpgp.MaxSignatureFileBytes)...)
			})},
		{name: "not the file of the birth", want: "not the compromised revocation that was made at the birth", code: ExitRefused,
			args: file("B", "", openpgp.Compromised, func(b *severaltest.Bundle) []byte {
				b.RemakeRevocation("B", openpgp.Compromised)
				return b.RevocationArmour("B", openpgp.Compromised)
			})},
		{name: "a signature that does not verify", want: "does not verify", code: ExitRefused,
			args: file("B", "", openpgp.Compromised, func(b *severaltest.Bundle) []byte { return rvSpoil(t, b.RevocationArmour("B", openpgp.Compromised)) })},
		{name: "no such file", want: "cannot be read", code: ExitRefused, args: func(t *testing.T, _ *severaltest.Bundle) []string {
			return []string{"B", "--reason", "compromised", "--material", filepath.Join(t.TempDir(), rvName)}
		}},
		{name: "a folder", want: "cannot be read", code: ExitRefused, args: func(t *testing.T, _ *severaltest.Bundle) []string {
			return []string{"B", "--reason", "compromised", "--material", t.TempDir()}
		}},
		{name: "the file where the label belongs", want: "takes the label of one key", code: ExitUsage, args: func(t *testing.T, b *severaltest.Bundle) []string {
			return append(good(t, b), rvName)
		}},
		{name: "a wrong reason word", want: "needs --reason", code: ExitUsage, args: func(*testing.T, *severaltest.Bundle) []string {
			return []string{"B", "--reason", rvName, "--material", "x"}
		}},
		{name: "no material", want: "needs --material", code: ExitUsage, args: func(*testing.T, *severaltest.Bundle) []string {
			return []string{"B", "--reason", "compromised"}
		}},
		{name: "an open attempt", want: "ritueel close", code: ExitRefused, args: good, before: func(t *testing.T, b *severaltest.Bundle) {
			b.StoppedBind("B", "sign", "daily", severaltest.Card{Name: "day", Serial: "7000001"}, severaltest.Born.Add(time.Hour))
			closed, err := filepath.Glob(filepath.Join(b.Dir, "history", "*-close*"))
			if err != nil || len(closed) != 1 {
				t.Fatalf("the closing folder: %v %v", closed, err)
			}
			if err := os.RemoveAll(closed[0]); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a history that does not hold", want: "does not hold", code: ExitRefused, args: good, before: func(t *testing.T, b *severaltest.Bundle) {
			set := rvState(t, b).SetDir
			if err := os.WriteFile(filepath.Join(b.Dir, set, b.Fingerprint("C")+".asc"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "another line", want: "not confirmed", code: ExitNotConfirmed, args: good, line: "00000000\n"},
		{name: "no terminal", want: "not a terminal", code: ExitNotConfirmed, args: good, noTerminal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := rvBundle(t)
			if tc.before != nil {
				tc.before(t, b)
			}
			args := tc.args(t, b)
			line := tc.line
			if line == "" {
				line = rvTyped(b, "B")
			}
			before := rvSnapshot(t, b.Dir)
			res := rvRun(t, b, line, !tc.noTerminal, args...)
			if res.code != tc.code || !strings.Contains(res.stderr, tc.want) {
				t.Errorf("exit %d, no %q in: %s", res.code, tc.want, res.stderr)
			}
			rvUnchanged(t, b, before)
		})
	}
}

func TestRevokeOfABundleWithNoBornKeyRefusesAndWritesNothing(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.Adopt()
	args := rvArgs(t, b, "B", openpgp.Compromised)
	before := rvSnapshot(t, b.Dir)
	res := rvRun(t, b, rvTyped(b, "B"), true, args...)
	if res.code != ExitRefused || !strings.Contains(res.stderr, "holds no key that was born on a card") {
		t.Errorf("exit %d: %s", res.code, res.stderr)
	}
	rvUnchanged(t, b, before)
}

func TestRevokeRefusesACompanyBundleAndKeysThatCannotBeJudged(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	material := rvFile(t, []byte("x"))
	refusal := func(t *testing.T, dir, reason, words string) {
		t.Helper()
		before := rvSnapshot(t, dir)
		res := run(t, "--dir", dir, "--output", "json", "revoke", "B", "--reason", "compromised", "--material", material)
		if res.code != ExitRefused || !strings.Contains(res.stdout, `"`+reason+`"`) || !strings.Contains(res.stderr, words) {
			t.Errorf("exit %d, %s, %s", res.code, res.stdout, res.stderr)
		}
		rvUnchanged(t, &severaltest.Bundle{Dir: dir}, before)
	}
	t.Run("a company bundle", func(t *testing.T) {
		dir, keys := arBundle(t)
		path, digest := arPlan(t, apClock, dir, "--key-dir", keys)
		if r := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, "--dir", dir, "apply", path, "--key-dir", keys, "--confirm", digest); r.code != ExitOK {
			t.Fatalf("the apply: %d %s", r.code, r.stderr)
		}
		refusal(t, dir, ceremony.ReasonNotPersonal, "personal bundle only")
	})
	t.Run("a file under roots that no record lists", func(t *testing.T) {
		b := rvBundle(t)
		if err := os.WriteFile(filepath.Join(b.Dir, "roots", "stray"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		refusal(t, b.Dir, ceremony.ReasonKeyState, "cannot be judged")
	})
}

// The file of --material is a regular file, or a link to one. Nothing else is opened, so nothing waits for a writer,
// and no more than the limit is read.
func TestRevokeRefusesAMaterialThatIsNoRevocationFile(t *testing.T) {
	b := rvBundle(t)
	tmp := t.TempDir()
	fifo := filepath.Join(tmp, rvName+"-fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	link := func(to string) string {
		path := filepath.Join(t.TempDir(), rvName+"-link")
		if err := os.Symlink(to, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	huge := rvFile(t, nil)
	if err := os.Truncate(huge, 1<<40); err != nil {
		t.Fatal(err)
	}
	before := rvSnapshot(t, b.Dir)
	for name, c := range map[string]struct{ path, want string }{
		"a FIFO":            {fifo, "cannot be read"},
		"a folder":          {tmp, "cannot be read"},
		"a link to a FIFO":  {link(fifo), "cannot be read"},
		"a link to nothing": {link(filepath.Join(tmp, "nothing")), "cannot be read"},
		"a device":          {"/dev/zero", "cannot be read"},
		"too large":         {huge, "of at most 8192 bytes"},
	} {
		done := make(chan result, 1)
		go func() {
			done <- rvRun(t, b, rvTyped(b, "B"), true, "B", "--reason", "compromised", "--material", c.path)
		}()
		select {
		case res := <-done:
			if res.code != ExitRefused || !strings.Contains(res.stderr, c.want) {
				t.Errorf("%s: exit %d: %s", name, res.code, res.stderr)
			}
		case <-time.After(time.Minute):
			t.Fatalf("%s: the command waits", name)
		}
	}
	rvUnchanged(t, b, before)
	// a link to the file itself is followed
	res := rvRun(t, b, rvTyped(b, "B"), true, "B", "--reason", "compromised", "--material", link(rvFile(t, b.RevocationArmour("B", openpgp.Compromised))))
	if res.code != ExitOK {
		t.Errorf("a link to the file: exit %d: %s", res.code, res.stderr)
	}
}

// rvSpoil changes the last byte of the signature in an armoured revocation.
func rvSpoil(t *testing.T, armoured []byte) []byte {
	t.Helper()
	block, err := armor.Decode(bytes.NewReader(armoured))
	if err != nil {
		t.Fatal(err)
	}
	var pkt bytes.Buffer
	if _, err := pkt.ReadFrom(block.Body); err != nil {
		t.Fatal(err)
	}
	data := pkt.Bytes()
	data[len(data)-1] ^= 1
	var out bytes.Buffer
	w, err := armor.Encode(&out, openpgp.RevocationArmourType, nil)
	if err == nil {
		_, err = w.Write(data)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return append(out.Bytes(), '\n')
}

// With the switch off the word is not one of the program, and the answer is that of any unknown word.
func TestRevokeIsNoCommandWithTheSwitchOff(t *testing.T) {
	for _, args := range [][]string{{"revoke"}, {"revoke", "B"}, {"revoke", "B", "--reason", "compromised", "--material", "x"}, {"revoke", "--help"}} {
		got := run(t, args...)
		other := append([]string{"nosuch"}, args[1:]...)
		want := run(t, other...)
		if got.code != want.code || got.stdout != strings.ReplaceAll(want.stdout, "nosuch", "revoke") ||
			got.stderr != strings.ReplaceAll(want.stderr, "nosuch", "revoke") {
			t.Errorf("%v: %d %q %q, and an unknown word: %d %q %q", args, got.code, got.stdout, got.stderr, want.code, want.stdout, want.stderr)
		}
	}
}
