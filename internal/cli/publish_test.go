//go:build !offline

package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
)

const pubSettings = `version: 1
kind: personal
person: {name: Quokka Tester, address: quokka@example.org}
policy:
  stores: [openpgp-card, software]
  min_firmware: 5.7.0
  pin_policy: [once]
  require_name_constraints: true
  validity_months: 13
`

var pubDay = severaltest.Card{Name: "day-a", Serial: "7000001"}

// pubRun is a bundle, a world of servers and a folder of the person.
type pubRun struct {
	t      *testing.T
	b      *severaltest.Bundle
	w      *servertest.World
	config string
	// typed is what the person types; a run has a terminal unless noTerminal is set.
	typed      string
	noTerminal bool
	noNetwork  bool
	// later moves the clock of the runs, a month after the birth of the first keys.
	later time.Duration
}

// pubNew is a bundle with one adopted key and the two built-in servers, which are empty.
func pubNew(t *testing.T) *pubRun {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	p := &pubRun{t: t, b: b, w: servertest.New(publish.OpenPGPOrg, publish.Ubuntu), config: filepath.Join(t.TempDir(), "ritueel"), typed: "yes\n"}
	p.settings(pubSettings)
	return p
}

func (p *pubRun) settings(text string) {
	p.t.Helper()
	if err := os.WriteFile(filepath.Join(p.b.Dir, "ritueel.yaml"), []byte(text), 0o600); err != nil {
		p.t.Fatal(err)
	}
}

func (p *pubRun) run(args ...string) (cli.ExitCode, string, string) {
	p.t.Helper()
	return p.runIn(p.b.Dir, args...)
}

func (p *pubRun) runIn(dir string, args ...string) (cli.ExitCode, string, string) {
	p.t.Helper()
	var stdout, stderr bytes.Buffer
	env := cli.Env{
		Stdin: strings.NewReader(p.typed), Stdout: &stdout, Stderr: &stderr, StdinIsTerminal: !p.noTerminal,
		Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"}, Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0).Add(p.later) },
		Network: p.w, ConfigDir: p.config,
	}
	if p.noNetwork {
		env.Network = nil
	}
	if len(args) > 0 && args[0] == "publish" {
		args = append([]string{"keys"}, args...) // the word is below keys
	}
	if dir != "" {
		args = append([]string{"--dir", dir}, args...)
	}
	code := cli.Run(p.t.Context(), args, env)
	return code, stdout.String(), stderr.String()
}

// want runs and holds the code, and returns both outputs as one text.
func (p *pubRun) want(code cli.ExitCode, args ...string) string {
	p.t.Helper()
	got, stdout, stderr := p.run(args...)
	if got != code {
		p.t.Fatalf("%v: exit code %d, want %d\n%s%s", args, got, code, stdout, stderr)
	}
	return stderr + stdout
}

// pubObject is the JSON object of a run.
type pubObject struct {
	Outcome    string
	Reasons    []string
	Warnings   []string
	Error      string
	Servers    []cli.ServerRef
	GitHub     *cli.GitHubRef     `json:"github"`
	FoundKeys  []cli.FoundKeyRef  `json:"found_keys"`
	EndPlan    *cli.EndPlanRef    `json:"end_plan"`
	Keyservers *cli.KeyserversRef `json:"keyservers"`
	Saved      *cli.CheckedFile
}

func (p *pubRun) object(code cli.ExitCode, args ...string) pubObject {
	p.t.Helper()
	got, stdout, stderr := p.run(append(args, "--output", "json")...)
	if got != code {
		p.t.Fatalf("%v: exit code %d, want %d\n%s%s", args, got, code, stdout, stderr)
	}
	for _, personal := range []string{"Quokka", "quokka@example.org", "a-token-of-the-test"} {
		if strings.Contains(stdout, personal) {
			p.t.Errorf("%q is in the object: %s", personal, stdout)
		}
	}
	var out pubObject
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		p.t.Fatalf("%v: %s", err, stdout)
	}
	return out
}

func states(ks []cli.ServerKeyRef) string {
	var out []string
	for _, k := range ks {
		s := k.Label + " " + k.State
		if k.Sent != "" {
			s += " " + k.Sent
		}
		if k.Mailed {
			s += " mailed"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func TestPublishSendsAfterOneYesAndReadsBack(t *testing.T) {
	p := pubNew(t)
	fp := p.b.Fingerprint("A")
	out := p.want(cli.ExitOK, "publish")
	mkWant(t, out,
		"keys.openpgp.org\n  It has no copy of your key.\n", "keyserver.ubuntu.com\n  It has no copy of your key.\n",
		"the public part of your key, fingerprint "+fp, "everybody can then read: Quokka Tester <quokka@example.org>",
		"It mails each address in your key.", "What is sent can never be taken back.",
		"Send your public key to keys.openpgp.org and keyserver.ubuntu.com? Type yes, and press Enter:",
		"keys.openpgp.org\n  It took your key.\n  It said that it mails", "waits for your click in its mail for: Quokka Tester <quokka@example.org>",
		"keyserver.ubuntu.com\n  It took your key.\n  Read back:\n    It has the newest copy of your key.\n",
	)
	if strings.Contains(out, "a-token-of-the-test") {
		t.Errorf("the token of the server is shown:\n%s", out)
	}
	if got := p.w.At(publish.Ubuntu).Keys[fp]; !bytes.Equal(got, p.b.Certificate("A")) {
		t.Error("the server did not get the public key of the newest trust set")
	}
	if m := p.w.At(publish.OpenPGPOrg).Mails; !slices.Equal(m, []string{"quokka@example.org"}) {
		t.Errorf("mails %v", m)
	}

	// a second run has nothing to send and asks nothing
	n := len(p.w.Sent())
	p.typed = ""
	if out := p.want(cli.ExitOK, "publish"); !strings.Contains(out, "There is nothing to send.") || strings.Contains(out, "Type yes") || len(p.w.Sent()) != n {
		t.Errorf("%s\n%v", out, p.w.Sent())
	}
	// a new mail is asked for only with the flag, and only where a click is waited for
	p.typed = "yes\n"
	p.want(cli.ExitOK, "publish", "--new-mail")
	if sent := p.w.Sent()[n:]; !slices.Equal(sent, []string{"POST keys.openpgp.org/vks/v1/upload", "POST keys.openpgp.org/vks/v1/request-verify"}) {
		t.Errorf("%v", sent)
	}
}

func TestPublishShowsWhatIsNewerInTheOwnCopy(t *testing.T) {
	p := pubNew(t)
	p.b.Birth()
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("B"))
	old := pubTwoCards(p.b)
	out := p.want(cli.ExitOK, "publish", "--look", "--key", "B", "--leave-out", publish.OpenPGPOrg)
	mkWant(t, out, "The copy of your key there is older:", "New here: the keys of day-a\n", "New here: the keys of day-old\n")
	p.want(cli.ExitOK, "publish", "--key", "B", "--leave-out", publish.OpenPGPOrg)

	p.b.Revoke("B", severaltest.Born.Add(3*time.Hour), old)
	o := p.object(cli.ExitOK, "publish", "--look", "--key", "B", "--leave-out", "https://KEYS.openpgp.org/")
	if len(o.Servers) != 1 || states(o.Servers[0].Keys) != "B older" ||
		!slices.Equal(o.Servers[0].Keys[0].Lacks, []cli.DifferenceRef{{Object: "subkey", Change: "ended", Fingerprint: old}}) {
		t.Errorf("%+v", o.Servers)
	}
	if out := p.want(cli.ExitOK, "publish", "--look"); !strings.Contains(out, "The copy of your key B there is older:\n    Ended: the keys of day-old\n") {
		t.Errorf("%s", out)
	}
	for _, q := range p.w.Asked() {
		if strings.HasPrefix(q, "POST "+publish.OpenPGPOrg) {
			t.Errorf("a server that was left out got something: %s", q)
		}
	}
}

func TestPublishSendsEveryPublishedKeyAndMailsForTheActiveOne(t *testing.T) {
	p := pubNew(t)
	p.b.Birth()
	o := p.object(cli.ExitOK, "publish")
	if len(o.Servers) != 2 || states(o.Servers[0].Keys) != "A same taken, B waits-for-mail taken mailed, C not-there" ||
		states(o.Servers[1].Keys) != "A same taken, B same taken, C not-there" {
		t.Errorf("%+v", o.Servers)
	}
	for i, k := range o.Servers[0].Keys {
		if k.Standby != (i == 2) {
			t.Errorf("standby of %s: %v", k.Label, k.Standby)
		}
	}
	q := pubNew(t)
	q.b.Birth()
	q.want(cli.ExitOK, "publish", "--key", "B")
	if n := len(q.w.At(publish.Ubuntu).Keys); n != 1 {
		t.Errorf("%d keys were sent with --key", n)
	}
}

// withheldWords is what a look says of a standby key that a server does not have.
func withheldWords(label string) string {
	return "Your standby key " + label + " is not there, as it should be. ritueel sends a standby key only when you name it: --key " + label + "."
}

// A standby key is not published (record 0008, rule 21). Without --key nothing of it is sent, and no run calls its absence a difference. With --key a
// person sends it on purpose, and the question says what it is. A copy that a server has is named in every look.
func TestPublishSendsAStandbyKeyOnlyWhenItIsNamed(t *testing.T) {
	p := pubNew(t)
	p.b.Birth()
	out := p.want(cli.ExitOK, "publish")
	mkWant(t, out, withheldWords("C"), "the public part of your key A, ", "the public part of your key B, ", "Send your public key to ", "It took your key B.")
	question, _, _ := strings.Cut(out, "Type yes")
	_, question, _ = strings.Cut(question, "This will be sent:")
	for _, not := range []string{"standby", "key C", p.b.Fingerprint("C")} {
		if strings.Contains(question, not) {
			t.Errorf("the question names the standby key (%q):\n%s", not, question)
		}
	}
	p.typed = ""
	if out := p.want(cli.ExitOK, "publish"); !strings.Contains(out, "There is nothing to send.") || strings.Contains(out, "no copy of") {
		t.Errorf("a second run:\n%s", out)
	}
	for _, server := range []string{publish.OpenPGPOrg, publish.Ubuntu} {
		if p.w.At(server).Keys[p.b.Fingerprint("C")] != nil {
			t.Errorf("%s has the standby key", server)
		}
	}
	// a person who names it is told what it is, before the yes
	p.typed = "no\n"
	n := len(p.w.Sent())
	out = p.want(cli.ExitNotConfirmed, "publish", "--key", "C")
	mkWant(t, out, "It has no copy of your standby key C.", "the public part of your standby key C, fingerprint "+p.b.Fingerprint("C"), "This is a standby key.",
		"Send the public part of your standby key C to keys.openpgp.org and keyserver.ubuntu.com? Type yes, and press Enter:")
	if strings.Contains(out, "as it should be") || len(p.w.Sent()) != n {
		t.Errorf("%v\n%s", p.w.Sent(), out)
	}
	p.typed = "yes\n"
	if o := p.object(cli.ExitOK, "publish", "--key", "C"); states(o.Servers[0].Keys) != "C same taken" || states(o.Servers[1].Keys) != "C same taken" {
		t.Errorf("%+v", o.Servers)
	}
	// and then it is seen where it is
	mkWant(t, p.want(cli.ExitOK, "publish", "--look"), "It has the newest copy of your standby key C.")
}

// A copy of a standby key that is older, or that has more, is shown: a person must know what is there. No run without --key sends to it.
func TestACopyOfAStandbyKeyOnAServerIsNamed(t *testing.T) {
	p := pubNew(t)
	p.b.Birth()
	was := p.b.Certificate("C")
	p.want(cli.ExitOK, "publish")
	n := len(p.w.Sent())
	p.w.At(publish.Ubuntu).Put(was)
	p.b.Renew(severaltest.Renewal{By: "C", At: severaltest.Born.Add(24 * time.Hour), Self: true})
	p.typed = ""
	out := p.want(cli.ExitOK, "publish", "--key", "B", "--look")
	if strings.Contains(out, "standby") {
		t.Errorf("a look for B alone names the standby key:\n%s", out)
	}
	look := p.want(cli.ExitOK, "publish", "--look")
	mkWant(t, look, "The copy of your standby key C there is older:", "ritueel sends a standby key only when you name it: --key C.")
	o := p.object(cli.ExitOK, "publish", "--find-older")
	if i := slices.IndexFunc(o.Servers, func(s cli.ServerRef) bool { return s.Server == publish.Ubuntu }); i < 0 || !strings.Contains(states(o.Servers[i].Keys), "C older") {
		t.Errorf("%+v", o.Servers)
	}
	mkWant(t, p.want(cli.ExitOK, "publish", "--find-older"), withheldWords("C"), "The copy of your standby key C there is older:")
	if len(p.w.Sent()) != n {
		t.Errorf("sent: %v", p.w.Sent()[n:])
	}
}

// A standby key that took over is the published key and is sent without --key. The next standby is not.
func TestPublishSendsAStandbyKeyThatTookOver(t *testing.T) {
	p := pubNew(t)
	p.b.Birth()
	p.want(cli.ExitOK, "publish")
	p.b.RevokeKey("B", openpgp.Compromised)
	o := p.object(cli.ExitOK, "publish")
	if states(o.Servers[1].Keys) != "A same, B same taken, C same taken" || o.Servers[1].Keys[2].Standby {
		t.Errorf("%+v", o.Servers)
	}
	p.b.NewStandby(severaltest.Standby{Label: "D", By: "C"})
	p.later = 70 * 24 * time.Hour
	o = p.object(cli.ExitOK, "publish")
	if got := states(o.Servers[1].Keys); !strings.HasSuffix(got, "D not-there") || !o.Servers[1].Keys[3].Standby {
		t.Errorf("%+v", o.Servers)
	}
}

// pubPair is a bundle whose published key B is replaced by the new pair D and E, and the signing key that B has on the day-to-day card day-old. The runs
// are some weeks after that birth.
func pubPair(t *testing.T) (p *pubRun, old string) {
	t.Helper()
	p = pubNew(t)
	p.b, p.later = severaltest.New(t), 70*24*time.Hour
	p.b.FirstBirth(nil)
	p.settings(pubSettings)
	old = p.b.BindCard("B", "sign", "old", severaltest.Card{Name: "day-old", Serial: "7000002"}, true, severaltest.Born.Add(time.Hour))
	p.b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "B"})
	return p, old
}

// During the overlap of a new pair (record 0035) the replaced key B and the new published key D are both sent, and the mail of the address
// is asked for D only. The old and the new standby are not sent. Once B is ended, its ended public key is sent.
func TestPublishSendsBothPublishedKeysOfANewPair(t *testing.T) {
	p, _ := pubPair(t)
	mkWant(t, p.want(cli.ExitOK, "publish", "--look"), withheldWords("C"), withheldWords("E"))
	o := p.object(cli.ExitOK, "publish")
	if len(o.Servers) != 2 || states(o.Servers[0].Keys) != "B same taken, C not-there, D waits-for-mail taken mailed, E not-there" {
		t.Errorf("%+v", o.Servers)
	}
	p.b.RevokeKey("B", openpgp.Superseded)
	if o := p.object(cli.ExitOK, "publish", "--look", "--key", "B", "--leave-out", publish.OpenPGPOrg); len(o.Servers) != 1 || states(o.Servers[0].Keys) != "B older" {
		t.Errorf("before the send: %+v", o.Servers)
	}
	p.want(cli.ExitOK, "publish", "--key", "B", "--leave-out", publish.OpenPGPOrg)
	if o := p.object(cli.ExitOK, "publish", "--look", "--key", "B", "--leave-out", publish.OpenPGPOrg); len(o.Servers) != 1 || states(o.Servers[0].Keys) != "B same" {
		t.Errorf("after the send: %+v", o.Servers)
	}
}

// After the end of the main key that was brought along, publish sends its ended public key: beside a born key, and as the only key of the bundle.
func TestPublishSendsTheEndedKeyThatWasBroughtAlong(t *testing.T) {
	for name, birth := range map[string]bool{"with born keys": true, "the only key": false} {
		t.Run(name, func(t *testing.T) {
			p := pubNew(t)
			if birth {
				p.b.Birth()
			}
			fp := p.b.Fingerprint("A")
			p.want(cli.ExitOK, "publish")
			n := len(p.w.Sent())
			p.b.RevokeKey("A", openpgp.Compromised)
			o := p.object(cli.ExitOK, "publish", "--look", "--key", "A", "--leave-out", publish.OpenPGPOrg)
			if len(o.Servers) != 1 || states(o.Servers[0].Keys) != "A older" {
				t.Errorf("before the send: %+v", o.Servers)
			}
			if len(p.w.Sent()) != n {
				t.Error("the look sent something")
			}
			p.want(cli.ExitOK, "publish")
			ended, err := os.ReadFile(filepath.Join(p.b.Dir, p.b.Set(), fp+".pgp"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(p.w.At(publish.Ubuntu).Keys[fp], ended) || bytes.Equal(ended, p.b.Certificate("A")) {
				t.Error("the server does not have the ended key")
			}
		})
	}
}

func TestOnlyTheWordYesSends(t *testing.T) {
	for _, typed := range []string{"", "yes", "y\n", "Yes\n", "YES\n", " yes\n", "yes \n", "no\n", "\n", "yes" + strings.Repeat(" ", 70) + "\n"} {
		p := pubNew(t)
		p.typed = typed
		if out := p.want(cli.ExitNotConfirmed, "publish"); !strings.Contains(out, "Nothing was sent.") || len(p.w.Sent()) != 0 {
			t.Errorf("%q: %v\n%s", typed, p.w.Sent(), out)
		}
	}
	p := pubNew(t)
	p.noTerminal = true
	if out := p.want(cli.ExitUsage, "publish"); !strings.Contains(out, "--look") || len(p.w.Asked()) != 0 {
		t.Errorf("a script: %v\n%s", p.w.Asked(), out)
	}
	p.want(cli.ExitOK, "publish", "--look")
}

func TestAFailureAtOneServerDoesNotStopTheOthers(t *testing.T) {
	p := pubNew(t)
	p.w.At(publish.OpenPGPOrg).Answer = func(r publish.Request) (*publish.Response, error) {
		if r.Body == nil {
			return nil, nil
		}
		return servertest.JSON(400, map[string]string{"error": "no \x1b[31mthank you"}), nil
	}
	o := p.object(cli.ExitFailure, "publish")
	if o.Error == "" || states(o.Servers[0].Keys) != "A not-there refused" || states(o.Servers[1].Keys) != "A same taken" {
		t.Errorf("%+v", o)
	}
	q := pubNew(t)
	q.w.At(publish.OpenPGPOrg).Answer = p.w.At(publish.OpenPGPOrg).Answer
	out := q.want(cli.ExitFailure, "publish")
	mkWant(t, out, `It did not take your key. It said: "no \u001b[31mthank you"`, "It took your key.", "not every server has your newest public key now")
	if strings.Contains(out, "\x1b") {
		t.Error("an escape of the server reaches the terminal")
	}
}

func TestNoAnswerIsSaidAndNothingIsSentThere(t *testing.T) {
	p := pubNew(t)
	p.w.Down(publish.OpenPGPOrg)
	out := p.want(cli.ExitFailure, "publish")
	mkWant(t, out, "keys.openpgp.org\n  No answer: servertest: the server is down.\n", "ritueel does not know whether your key is there, and sends nothing to it.",
		"Send your public key to keyserver.ubuntu.com?", "warning: no-answer")
	if sent := p.w.Sent(); !slices.Equal(sent, []string{"POST keyserver.ubuntu.com/pks/add"}) {
		t.Errorf("%v", sent)
	}
	// all that answer are up to date: it is still not known what the silent one has
	if out := p.want(cli.ExitFailure, "publish"); !strings.Contains(out, "nothing was sent") {
		t.Errorf("%s", out)
	}
	if o := p.object(cli.ExitOK, "publish", "--look"); states(o.Servers[0].Keys) != "A no-answer" || !slices.Equal(o.Warnings, []string{cli.WarnNoAnswer}) {
		t.Errorf("%+v", o)
	}
	p.w.Down(publish.Ubuntu)
	if o := p.object(cli.ExitFailure, "publish", "--look"); len(o.Servers) != 2 || !slices.Equal(o.Warnings, []string{cli.WarnNoAnswer}) {
		t.Errorf("%+v", o)
	}
}

func TestADayToDayKeyThatOnlyTheServerHasIsAWarning(t *testing.T) {
	p := pubNew(t)
	before := filepath.Join(t.TempDir(), "before") // the bundle as it was before the key was added
	if err := os.CopyFS(before, os.DirFS(p.b.Dir)); err != nil {
		t.Fatal(err)
	}
	p.b.Bind("A", "sign", "strange", severaltest.Adopted.Add(time.Hour))
	p.w.At(publish.Ubuntu).Put(p.b.Certificate("A"))
	p.b.Dir = before
	args := []string{"publish", "--look", "--leave-out", publish.OpenPGPOrg}
	mkWant(t, p.want(cli.ExitOK, args...), "The copy of your key there has something that your copy does not have:\n    Only there: the key to sign ",
		"Did you make this key? If you did not, somebody else can use your main key.", "warning: "+cli.WarnKeyNotYours)
	if o := p.object(cli.ExitOK, args...); states(o.Servers[0].Keys) != "A has-more" || len(o.Servers[0].Keys[0].OnlyThere) != 1 || !slices.Equal(o.Warnings, []string{cli.WarnKeyNotYours}) {
		t.Errorf("%+v", o)
	}
}

func TestPublishRefusesBeforeItAsksAServer(t *testing.T) {
	reason := func(t *testing.T, p *pubRun, want string, args ...string) {
		t.Helper()
		if o := p.object(cli.ExitRefused, args...); !slices.Equal(o.Reasons, []string{want}) {
			t.Errorf("%v: %v, want %s", args, o.Reasons, want)
		}
		if len(p.w.Asked()) != 0 {
			t.Errorf("%v: a server was asked: %v", args, p.w.Asked())
		}
	}
	t.Run("a new company", func(t *testing.T) {
		p := pubNew(t)
		p.b.Dir = filepath.Join(t.TempDir(), "acme")
		if code, _, stderr := p.runIn("", "new", "--test-root", p.b.Dir); code != cli.ExitOK {
			t.Fatal(stderr)
		}
		// a bundle counts as a company's from its first root list on; before that it has no public key
		reason(t, p, cli.ReasonNoPublicKey, "publish", "--look")
	})
	t.Run("no key yet", func(t *testing.T) {
		p := pubNew(t)
		p.b = severaltest.New(t)
		p.settings(pubSettings)
		reason(t, p, cli.ReasonNoPublicKey, "publish")
	})
	t.Run("a history that does not hold", func(t *testing.T) {
		p := pubNew(t)
		files, err := filepath.Glob(filepath.Join(p.b.Dir, "trust", "*", "*.pgp"))
		if err != nil || len(files) == 0 {
			t.Fatal("no certificate", err)
		}
		if err := os.WriteFile(files[0], []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		reason(t, p, cli.ReasonBundleState, "publish")
	})
	t.Run("an open ceremony", func(t *testing.T) {
		p := pubNew(t)
		pubOpenAttempt(t, p.b.Dir)
		reason(t, p, cli.ReasonOpenCeremony, "publish")
		p.want(cli.ExitOK, "publish", "--look")
	})
	t.Run("servers of the bundle that are not read yet", func(t *testing.T) {
		p := pubNew(t)
		p.settings(pubSettings + "keyservers: [keys.example.org]\n")
		reason(t, p, cli.ReasonBundleSettings, "publish")
		reason(t, p, cli.ReasonBundleSettings, "publish", "--look")
	})
	t.Run("no settings", func(t *testing.T) {
		p := pubNew(t)
		if err := os.Remove(filepath.Join(p.b.Dir, "ritueel.yaml")); err != nil {
			t.Fatal(err)
		}
		reason(t, p, cli.ReasonBundleSettings, "publish")
	})
	t.Run("a damaged own list", func(t *testing.T) {
		p := pubNew(t)
		p.config = t.TempDir()
		if err := os.WriteFile(filepath.Join(p.config, publish.ListFile), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		reason(t, p, cli.ReasonServerList, "publish")
		reason(t, p, cli.ReasonServerList, "publish", "--servers")
		reason(t, p, cli.ReasonServerList, "publish", "--take-off", publish.Ubuntu)
		reason(t, p, cli.ReasonServerList, "publish", "--add-server", "keys.example.org")
		p.config = ""
		reason(t, p, cli.ReasonServerList, "publish")
	})
}

func TestPublishTakesNoWrongFlags(t *testing.T) {
	p := pubNew(t)
	for _, args := range [][]string{
		{"x"}, {"--look", "--servers"}, {"--save", "f", "--look"}, {"--look", "--new-mail"}, {"--github", "ada", "--new-mail"}, {"--github", "ada", "--leave-out", publish.Ubuntu},
		{"--older", publish.Ubuntu, "--leave-out", publish.Ubuntu}, {"--servers", "--key", "A"}, {"--key", "A", "--key", "A"}, {"--key", ""}, {"--key", "Z"},
		{"--github", "a/b"}, {"--github", ""}, {"--older", "http://"}, {"--add-server", "localhost"}, {"--take-off", "a b"}, {"--take-off", "keys.example.org"},
		{"--add-server", publish.Ubuntu}, {"--leave-out", "keys.example.org"}, {"--leave-out", "x"},
		{"--find-older", "--save", "f"}, {"--older", publish.Ubuntu, "--save", "f", "--lost", strings.Repeat("1", 40)}, {"--save", "f", "--mine", strings.Repeat("1", 40)},
	} {
		if out := p.want(cli.ExitUsage, append([]string{"publish"}, args...)...); strings.Contains(out, "internal error") {
			t.Errorf("%v: %s", args, out)
		}
	}
	if len(p.w.Asked()) != 0 {
		t.Errorf("%v", p.w.Asked())
	}
	p.noNetwork = true
	if out := p.want(cli.ExitFailure, "publish", "--look"); !strings.Contains(out, "cannot reach the network") {
		t.Errorf("%s", out)
	}
}

func TestTheOwnListOfServers(t *testing.T) {
	p := pubNew(t)
	if o := p.object(cli.ExitOK, "publish", "--servers"); o.Keyservers.Own || !slices.Equal(o.Keyservers.Servers, publish.BuiltIn()) {
		t.Errorf("%+v", o.Keyservers)
	}
	// a server goes on the list only after it answered as a key server
	const mine, page, down = "keys.example.org", "page.example.org", "down.example.org"
	p.w = servertest.New(mine, page, publish.Ubuntu)
	p.w.At(page).Answer = func(publish.Request) (*publish.Response, error) { return servertest.Text(200, "<html>"), nil }
	for server, reason := range map[string]string{page: cli.ReasonNoKeyServer, down: cli.ReasonServerSilent} {
		if o := p.object(cli.ExitRefused, "publish", "--add-server", server); !slices.Equal(o.Reasons, []string{reason}) {
			t.Errorf("%s: %v", server, o.Reasons)
		}
	}
	if o := p.object(cli.ExitOK, "publish", "--servers"); o.Keyservers.Own {
		t.Errorf("a server that was not added changed the list: %+v", o.Keyservers)
	}
	out := p.want(cli.ExitOK, "publish", "--add-server", "https://"+mine+"/")
	mkWant(t, out, "keys.example.org answered, and is on your list now. Nothing was sent to it.", "It said that it does not have your key.", "Your own list of key servers:")
	if len(p.w.Sent()) != 0 {
		t.Errorf("%v", p.w.Sent())
	}
	// taking off needs no bundle and no network, and an empty list sends nothing
	p.noNetwork = true
	for _, s := range []string{publish.OpenPGPOrg, publish.Ubuntu} {
		code, stdout, stderr := p.runIn("", "publish", "--take-off", s)
		if code != cli.ExitOK || !strings.Contains(stdout, "Keys that were sent stay there: nobody can take them back.") {
			t.Fatalf("%d %s%s", code, stdout, stderr)
		}
	}
	p.noNetwork = false
	p.want(cli.ExitOK, "publish")
	if sent := p.w.Sent(); !slices.Equal(sent, []string{"POST keys.example.org/pks/add"}) {
		t.Errorf("%v", sent)
	}
	p.want(cli.ExitOK, "publish", "--take-off", mine)
	n := len(p.w.Asked())
	if out := p.want(cli.ExitOK, "publish"); !strings.Contains(out, "No key server is on your list. Nothing is sent.") || len(p.w.Asked()) != n {
		t.Errorf("%s", out)
	}
	if out := p.want(cli.ExitOK, "publish", "--look"); !strings.Contains(out, "No key server is on your list.") {
		t.Errorf("%s", out)
	}
}

func TestSaveWritesTheNewestPublicKeyIntoANewFile(t *testing.T) {
	p := pubNew(t)
	p.b.Bind("A", "sign", "daily", severaltest.Adopted.Add(time.Hour))
	p.noTerminal, p.noNetwork = true, true
	path := filepath.Join(t.TempDir(), "key.asc")
	o := p.object(cli.ExitOK, "publish", "--save", path)
	got, err := os.ReadFile(path)
	want, werr := openpgp.ArmourPublicKey(p.b.Certificate("A"))
	if err != nil || werr != nil || !bytes.Equal(got, want) {
		t.Errorf("the file is not the newest public key: %v %v", err, werr)
	}
	if o.Saved == nil || o.Saved.Name != "key.asc" || len(o.Saved.SHA256) != 64 {
		t.Errorf("%+v", o.Saved)
	}
	refused := func(path, reason string) {
		t.Helper()
		if o := p.object(cli.ExitRefused, "publish", "--save", path); !slices.Equal(o.Reasons, []string{reason}) {
			t.Errorf("%s: %v", path, o.Reasons)
		}
	}
	refused(path, cli.ReasonFileExists)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p.b.Dir, link); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{filepath.Join(p.b.Dir, "key.asc"), filepath.Join(p.b.Dir, "trust", "key.asc"), filepath.Join(link, "key.asc")} {
		refused(in, cli.ReasonInBundle)
		if _, err := os.Stat(in); err == nil {
			t.Errorf("%s was written", in)
		}
	}
	dangling := filepath.Join(t.TempDir(), "dangling")
	if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), dangling); err != nil {
		t.Fatal(err)
	}
	refused(dangling, cli.ReasonFileExists)
	p.want(cli.ExitFailure, "publish", "--save", filepath.Join(t.TempDir(), "no-folder", "key.asc"))
}

func TestGitHubIsReadOnlyWhenAskedAndTheRestIsByHand(t *testing.T) {
	p := pubNew(t)
	p.w = servertest.New(publish.GitHub)
	hub := p.w.At(publish.GitHub)
	fp := p.b.Fingerprint("A")
	id := strings.ToUpper(fp[24:])
	hub.Lists["ada"] = nil
	mkWant(t, p.want(cli.ExitOK, "publish", "--github", "ada"), "Your key is not in the list.", "https://github.com/settings/gpg/new", "publish --save FILE",
		"ritueel cannot see whose account that is, and never signs in to GitHub.")
	other := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "Ada Example", Email: "ada@example.com"}}, PublicOnly: true})
	hub.Lists["ada"] = [][]byte{p.b.Certificate("A"), other.File}
	out := p.want(cli.ExitOK, "publish", "--github", "ada")
	mkWant(t, out, "The list has the newest copy of your key.", "Other keys in the list: 1.")
	if strings.Contains(out, publish.GitHubNewKeyPage) {
		t.Errorf("there is nothing to do:\n%s", out)
	}
	p.b.BindCard("A", "sign", "daily", pubDay, false, severaltest.Adopted.Add(time.Hour))
	mkWant(t, p.want(cli.ExitOK, "publish", "--github", "ada"), "The copy of your key in the list is older:", "New here: the keys of day-a",
		"delete the entry with the key ID "+id, publish.GitHubKeysPage, publish.GitHubNewKeyPage)
	if o := p.object(cli.ExitOK, "publish", "--github", "ada"); o.GitHub == nil || o.GitHub.List != "read" || o.GitHub.OtherKeys != 1 || states(o.GitHub.Keys) != "A older" {
		t.Errorf("%+v", o.GitHub)
	}
	mkWant(t, p.want(cli.ExitOK, "publish", "--github", "nobody"), "GitHub has no public list for this name.")
	if asked := p.w.Asked(); slices.ContainsFunc(asked, func(q string) bool { return !strings.HasPrefix(q, "GET github.com/") }) {
		t.Errorf("%v", asked)
	}
	p.w.Down(publish.GitHub)
	if o := p.object(cli.ExitFailure, "publish", "--github", "ada"); o.GitHub == nil || o.GitHub.List != "no-answer" {
		t.Errorf("%+v", o)
	}
}

// On GitHub too a standby key that is not in the list is as it should be: there is nothing to add by hand. One that is there is named.
func TestGitHubNeedsNoStandbyKey(t *testing.T) {
	p := pubNew(t)
	p.b.Birth()
	p.w = servertest.New(publish.GitHub)
	hub := p.w.At(publish.GitHub)
	hub.Lists["ada"] = [][]byte{p.b.Certificate("A"), p.b.Certificate("B")}
	out := p.want(cli.ExitOK, "publish", "--github", "ada")
	mkWant(t, out, "The list has the newest copy of your key B.", "Your standby key C is not in the list, as it should be.")
	if strings.Contains(out, publish.GitHubNewKeyPage) {
		t.Errorf("there is nothing to do:\n%s", out)
	}
	was := p.b.Certificate("C")
	hub.Lists["ada"] = append(hub.Lists["ada"], was)
	off := "Others do not need a standby key. To take it off the list, delete the entry with the key ID " + strings.ToUpper(p.b.Fingerprint("C")[24:])
	seen := func(words string) {
		t.Helper()
		out := p.want(cli.ExitOK, "publish", "--github", "ada")
		mkWant(t, out, words, off, publish.GitHubKeysPage)
		if strings.Contains(out, publish.GitHubNewKeyPage) || strings.Count(out, "To take it off the list") != 1 {
			t.Errorf("what is to be done for the standby key:\n%s", out)
		}
	}
	seen("The list has the newest copy of your standby key C.")
	before := filepath.Join(t.TempDir(), "before")
	if err := os.CopyFS(before, os.DirFS(p.b.Dir)); err != nil {
		t.Fatal(err)
	}
	p.b.Renew(severaltest.Renewal{By: "C", At: severaltest.Born.Add(24 * time.Hour), Self: true})
	seen("The copy of your standby key C in the list is older:")
	// an older bundle sees more in the list than it has
	hub.Lists["ada"][2], p.b.Dir = p.b.Certificate("C"), before
	seen("The copy of your standby key C in the list has something that your copy does not have:")
}

// When both new keys are lost, the published key is the ended one, and --save writes that. It writes the standby key A, which an earlier pair left
// behind and which is the first label, only when the person names it.
func TestWithBothNewKeysLostNoStandbyKeyIsSaved(t *testing.T) {
	p := pubNew(t)
	p.b, p.later = severaltest.New(t), 70*24*time.Hour
	p.b.FirstBirth(nil)
	p.settings(pubSettings)
	p.b.NewPair(severaltest.Pair{First: "D", Second: "A", By: "B"})
	p.b.RevokeKey("B", openpgp.Superseded)
	p.b.NewPair(severaltest.Pair{First: "F", Second: "G", By: "D"})
	p.b.RevokeKey("G", openpgp.Compromised)
	p.b.RevokeKey("F", openpgp.Compromised)
	for label, args := range map[string][]string{"F": nil, "A": {"--key", "A"}} {
		path := filepath.Join(t.TempDir(), "key.asc")
		mkWant(t, p.want(cli.ExitOK, append([]string{"publish", "--save", path}, args...)...), "Saved the public key "+label+" in ")
		got, err := os.ReadFile(path)
		sets, gerr := filepath.Glob(filepath.Join(p.b.Dir, "trust", "*", p.b.Fingerprint(label)+".asc")) // the folders are numbered
		if err != nil || gerr != nil || len(sets) == 0 {
			t.Fatalf("%v %v %q", err, gerr, sets)
		}
		if want, err := os.ReadFile(sets[len(sets)-1]); err != nil || !bytes.Equal(got, want) {
			t.Errorf("the file is not the public key %s of the newest trust set: %v", label, err)
		}
	}
}

func TestOlderCopiesAreLookedForWhereThePersonSays(t *testing.T) {
	p := pubNew(t)
	const far, down = "old.example.org", "down.example.org"
	p.w = servertest.New(far, publish.GitHub)
	p.b.Birth()
	lost := pubTwoCards(p.b)
	p.w.At(far).Put(p.b.Certificate("B"))
	p.w.At(publish.GitHub).Lists["ada"] = [][]byte{p.b.Certificate("B")}
	p.b.Revoke("B", severaltest.Born.Add(3*time.Hour), lost)
	out := p.want(cli.ExitOK, "publish", "--older", far, "--older", down, "--github", "ada", "--key", "B")
	mkWant(t, out, "ritueel now asks: old.example.org, down.example.org, GitHub.", "Each of them sees which key is looked for", "No key is sent.", "GitHub sees the user name in place of the fingerprint.",
		"Keys on a card you have:\n  the keys of day-a, ", "found at old.example.org, github.com",
		"Already ended:\n  the keys of day-old, "+lost, "still shown as valid at old.example.org, github.com")
	if strings.Index(out, "ritueel now asks") > strings.Index(out, "The copy of your key") {
		t.Errorf("the servers are not named first:\n%s", out)
	}
	o := p.object(cli.ExitOK, "publish", "--older", far)
	var groups []string
	for _, f := range o.FoundKeys {
		groups = append(groups, f.Group)
	}
	if !slices.Contains(groups, "on-a-card") || !slices.Contains(groups, "ended") || len(p.w.Sent()) != 0 {
		t.Errorf("%+v %v", o.FoundKeys, p.w.Sent())
	}
	p.want(cli.ExitFailure, "publish", "--older", down)
}

// pubTwoCards gives the published key a day-to-day key on each of two cards, and returns the one of day-old.
func pubTwoCards(b *severaltest.Bundle) string {
	b.BindCard("B", "sign", "daily-2", pubDay, true, severaltest.Born.Add(time.Hour))
	return b.BindCard("B", "authenticate", "ssh-2", severaltest.Card{Name: "day-old", Serial: "7000002"}, true, severaltest.Born.Add(2*time.Hour))
}

// pubOpenAttempt leaves the folder of a ceremony with an attempt that nothing settles.
func pubOpenAttempt(t *testing.T, dir string) {
	t.Helper()
	all, err := filepath.Glob(filepath.Join(dir, "history", "*"))
	if err != nil || len(all) == 0 {
		t.Fatal("no ceremony", err)
	}
	attempt, err := os.ReadFile(filepath.Join(all[0], "attempt.json"))
	if err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "history", "20261121T000000Z-apply")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(open, "attempt.json"), attempt, 0o600); err != nil {
		t.Fatal(err)
	}
}
