//go:build linux

package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// The Publish page. No key server is asked: every question goes to the made-up servers of servertest.

const pageSettings = `version: 1
kind: personal
person: {name: Quokka Tester, address: quokka@example.org}
policy:
  stores: [openpgp-card, software]
  min_firmware: 5.7.0
  pin_policy: [once]
  require_name_constraints: true
  validity_months: 13
`

const pageID = "owner-1/main"

// published is a rig whose one owner has an adopted key that is no test key.
func published(t *testing.T, prepare ...func(*severaltest.Bundle)) (*rig, *severaltest.Bundle) {
	t.Helper()
	r := newRig(t)
	b := severaltest.New(t)
	b.Adopt()
	for _, p := range prepare {
		p(b)
	}
	if err := os.WriteFile(filepath.Join(b.Dir, "ritueel.yaml"), []byte(pageSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	r.keeper.book = Book{Owners: []BookOwner{{ID: "owner-1", Name: "Quokka Tester", Bundles: []string{b.Dir}}}}
	return r, b
}

// page is the Publish page in a state.
func page(t *testing.T, v View) PublishFacts {
	t.Helper()
	for _, p := range v.Publish {
		if p.ID == pageID {
			return p
		}
	}
	t.Fatalf("no page is there: %s; %+v", asJSON(t, v), v.Publish)
	return PublishFacts{}
}

// until waits for a state whose page is the wanted one. Nothing is pressed.
func (r *rig) until(is func(PublishFacts) bool) PublishFacts {
	r.t.Helper()
	var n int64
	for {
		var v View
		n, v = r.view(n)
		for _, p := range v.Publish {
			if p.ID == pageID && is(p) {
				return p
			}
		}
	}
}

// rows are the servers of a page with what each one has, and a + for a tick.
func rows(p PublishFacts) string {
	var out []string
	for _, s := range p.Servers {
		row := s.Name + " " + s.Which
		if s.Ticked != nil && *s.Ticked {
			row += " +"
		}
		out = append(out, row)
	}
	return strings.Join(out, ", ")
}

func pageShows(want string) func(PublishFacts) bool {
	return func(p PublishFacts) bool { return rows(p) == want }
}

func (r *rig) must(text string) {
	r.t.Helper()
	if err := r.do(text); err != nil {
		r.t.Fatalf("%s: %v", text, err)
	}
}

const (
	onPGP, ubuntu = publish.OpenPGPOrg, publish.Ubuntu
	openPage      = `{"do":"publish-open","id":"owner-1/main"}`
	sayYes        = `{"do":"ask","kind":"send","id":"owner-1/main"}`
	bothNone      = onPGP + " none +, " + ubuntu + " none +"
)

func tick(server string, on bool) string {
	s := "false"
	if on {
		s = "true"
	}
	return `{"do":"publish-tick","id":"owner-1/main","server":"` + server + `","on":` + s + `}`
}

func TestNothingIsSentWithoutTheYesOnTheQuestionPage(t *testing.T) {
	t.Parallel()
	r, b := published(t)
	r.person.instead = func(title string) (string, error, bool) { return "", question.ErrNo, title == publishTitle }
	r.start()
	_, first := r.view(0)
	if p := page(t, first); len(r.world.Asked()) != 0 || p.Ask != nil {
		t.Errorf("a server was asked before the page was opened: %v %+v", r.world.Asked(), p)
	}
	r.must(openPage)
	p := r.until(func(p PublishFacts) bool { return rows(p) == bothNone && p.Ask != nil })
	if !slices.Equal(p.Ask.Servers, []string{onPGP, ubuntu}) || p.Fingerprint != spaced(b.Fingerprint("A")) || p.Older == nil || !p.NoCopy {
		t.Errorf("the page: %s", asJSON(t, p))
	}
	if _, v := r.view(0); !slices.Equal(v.Left, []Left{{Kind: leftPublish, Key: pageID, Why: "nowhere"}}) {
		t.Errorf("left to do: %+v", v.Left)
	}
	r.must(tick(ubuntu, false))
	p = r.until(func(p PublishFacts) bool { return p.Ask != nil && len(p.Ask.Servers) == 1 })
	r.must(sayYes)
	r.s.work.Wait()
	if len(r.world.Sent()) != 0 {
		t.Errorf("after a no: %v", r.world.Sent())
	}
	if len(r.person.yes) != 1 {
		t.Fatalf("the yes was asked %d times", len(r.person.yes))
	}
	said := strings.Join(r.person.yes[0].Lines, "\n")
	for _, want := range []string{"ritueel sends your public key to " + onPGP + ".", b.Fingerprint("A"), "can never be taken back"} {
		if !strings.Contains(said, want) {
			t.Errorf("the question does not say %q:\n%s", want, said)
		}
	}
	if strings.Contains(said, ubuntu) {
		t.Errorf("a server without a tick is in the question:\n%s", said)
	}
	for _, task := range r.tasks {
		for _, private := range []string{b.Dir, r.lists, r.documents, r.computer.home, "history", "PRIVATE KEY"} {
			if strings.Contains(task, private) {
				t.Errorf("%q went to the publish process", private)
			}
		}
	}
	r.clean()
}

func TestAYesSendsToTheTickedServers(t *testing.T) {
	t.Parallel()
	r, _ := published(t)
	r.start()
	r.must(openPage)
	r.until(pageShows(bothNone))
	_, asked := r.view(0)
	holdView(t, "publish-page", asked)
	r.must(tick(ubuntu, false))
	r.until(pageShows(onPGP + " none +, " + ubuntu + " none"))
	r.must(sayYes)
	p := r.until(func(p PublishFacts) bool { return p.Sent != nil })
	if !slices.Equal(p.Sent.To, []string{onPGP}) || len(p.Sent.Refused) != 0 || rows(p) != onPGP+" mail, "+ubuntu+" none" || !p.Servers[0].Read {
		t.Errorf("after the send: %s", asJSON(t, p))
	}
	r.s.work.Wait()
	_, after := r.view(0)
	holdView(t, "publish-sent", after)
	for _, q := range r.world.Sent() {
		if !strings.HasPrefix(q, "POST "+onPGP) {
			t.Errorf("sent: %s", q)
		}
	}
	r.must(tick(ubuntu, true))
	r.until(func(p PublishFacts) bool { return p.Ask != nil && slices.Equal(p.Ask.Servers, []string{ubuntu}) })
	r.must(sayYes)
	r.until(func(p PublishFacts) bool { return rows(p) == onPGP+" mail, "+ubuntu+" ok" })
	if len(r.faults) != 0 {
		t.Errorf("faults: %v", r.faults)
	}
}

// The page sends no standby key (record 0008, rule 21), and a server without it lacks nothing.
func TestThePageSendsNoStandbyKey(t *testing.T) {
	t.Parallel()
	r, b := published(t, (*severaltest.Bundle).Birth)
	r.start()
	r.must(openPage)
	r.until(pageShows(bothNone))
	r.must(sayYes)
	p := r.until(func(p PublishFacts) bool { return p.Sent != nil && len(p.Sent.To) == 2 })
	if rows(p) != onPGP+" mail, "+ubuntu+" ok" {
		t.Errorf("after the send: %s", asJSON(t, p))
	}
	said := strings.Join(r.person.yes[0].Lines, "\n")
	for _, label := range []string{"A", "B"} {
		if !strings.Contains(said, b.Fingerprint(label)) || r.world.At(ubuntu).Keys[b.Fingerprint(label)] == nil {
			t.Errorf("key %s was not named and sent:\n%s", label, said)
		}
	}
	if strings.Contains(said, b.Fingerprint("C")) || strings.Contains(said, "standby") || r.world.At(ubuntu).Keys[b.Fingerprint("C")] != nil {
		t.Errorf("the standby key was named or sent:\n%s", said)
	}
	for _, s := range p.Servers {
		if len(s.Standby) != 0 {
			t.Errorf("%s: %q", s.Name, s.Standby)
		}
	}
}

// A standby key that is on a server or in the list on GitHub is named, whatever else they have. Nothing is to be done for it.
func TestThePageNamesAStandbyKeyThatIsPublished(t *testing.T) {
	t.Parallel()
	r, b := published(t, (*severaltest.Bundle).Birth)
	old := b.Certificate("C")
	b.Renew(severaltest.Renewal{By: "C", At: severaltest.Born.Add(24 * time.Hour), Self: true})
	r.world = servertest.New(onPGP, ubuntu, publish.GitHub)
	r.world.At(onPGP).Put(b.Certificate("C"))
	for _, one := range [][]byte{b.Certificate("A"), b.Certificate("B"), old} {
		r.world.At(ubuntu).Put(one)
	}
	r.world.At(publish.GitHub).Lists["quokka"] = [][]byte{b.Certificate("B"), b.Certificate("C")}
	r.start()
	r.must(openPage)
	p := r.until(pageShows(onPGP + " none +, " + ubuntu + " ok"))
	for i, want := range []string{"Your standby key C is there.", "An older copy of your standby key C is there."} {
		if s := p.Servers[i]; len(s.Lines) != 0 || len(s.Standby) != 2 || s.Standby[0] != want || s.Standby[1] != "Others do not need it before it takes over, and this page does not send it." {
			t.Errorf("%s: %q %q", s.Name, s.Lines, s.Standby)
		}
	}
	r.must(`{"do":"publish-github","id":"owner-1/main","name":"quokka"}`)
	p = r.until(func(p PublishFacts) bool { return p.GitHub.GPG.Which == hasOK })
	id := strings.ToUpper(b.Fingerprint("C")[24:])
	if s := p.GitHub.GPG.Standby; len(s) != 2 || s[0] != "Your standby key C is in the list." || !strings.Contains(s[1], "delete the entry with the key ID "+id) {
		t.Errorf("GitHub: %q", s)
	}
}

// When both new keys are lost, the file and the question to a new server are of the published key F, which is ended, and not of the standby key A, which
// has the first label.
func TestThePageTakesNoStandbyKeyInPlaceOfTheKeyInUse(t *testing.T) {
	t.Parallel()
	r, b := published(t, func(b *severaltest.Bundle) {
		lost := severaltest.New(t)
		lost.FirstBirth(nil)
		lost.NewPair(severaltest.Pair{First: "D", Second: "A", By: "B"}) // A is the standby key that the next pair leaves behind
		lost.RevokeKey("B", openpgp.Superseded)
		lost.NewPair(severaltest.Pair{First: "F", Second: "G", By: "D"})
		lost.RevokeKey("G", openpgp.Compromised)
		lost.RevokeKey("F", openpgp.Compromised)
		*b = *lost
		card := filepath.Join(b.Dir, "want", "cards", "root-a.yaml")
		if err := errors.Join(os.MkdirAll(filepath.Dir(card), 0o700),
			os.WriteFile(card, []byte("version: 1\nserial: \""+severaltest.Serial+"\"\nkind: root\napplications: [piv]\n"), 0o600)); err != nil {
			t.Fatal(err)
		}
	})
	r.world = servertest.New(onPGP, ubuntu, "keys.example.org")
	r.start()
	r.must(openPage)
	r.until(pageShows(bothNone))
	r.must(`{"do":"publish-take","id":"owner-1/main","kind":"file"}`)
	p := r.until(func(p PublishFacts) bool { return p.Took != nil })
	got, err := os.ReadFile(filepath.Join(r.documents, p.File))
	sets, gerr := filepath.Glob(filepath.Join(b.Dir, "trust", "*", b.Fingerprint("F")+".asc")) // the folders are numbered
	if err != nil || gerr != nil || len(sets) == 0 {
		t.Fatalf("%v %v %q", err, gerr, sets)
	}
	if want, err := os.ReadFile(sets[len(sets)-1]); err != nil || !bytes.Equal(got, want) || p.Fingerprint != spaced(b.Fingerprint("F")) {
		t.Errorf("the file is not the public key F: %v, %s", err, p.Fingerprint)
	}
	r.must(`{"do":"publish-add","id":"owner-1/main","address":"keys.example.org"}`)
	r.until(pageShows(bothNone + ", keys.example.org none +"))
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.IndexFunc(r.tasks, func(s string) bool { return strings.Contains(s, `"do":"ask"`) })
	if i < 0 || strings.Count(r.tasks[i], `"label":`) != 1 || !strings.Contains(r.tasks[i], `"label":"F"`) {
		t.Errorf("the question to the new server is not about F alone: %d", i)
	}
}

// When a standby key is the only main key left, the page says so, and there is nothing to send or to save.
func TestAStandbyKeyAloneIsNotForThePage(t *testing.T) {
	t.Parallel()
	var b publicBundle
	if b.take([]*publish.Key{{Label: "C", Standby: true}}); len(b.keys) != 0 || b.refusal != refusalStandby {
		t.Errorf("%+v", b)
	}
	if said := saveFault(noPublicKey(b.refusal)); said != refusalStandby {
		t.Errorf("%q", said)
	}
	b = publicBundle{}
	if b.take([]*publish.Key{{Label: "B", Own: &openpgp.ServedKey{}}, {Label: "C", Standby: true}}); len(b.keys) != 2 || b.refusal != "" {
		t.Errorf("%+v", b)
	}
	if b.take(nil); len(b.keys) != 0 || b.refusal != refusalHistory {
		t.Errorf("%+v", b)
	}
}

func TestAServerThatIsDownOrRefuses(t *testing.T) {
	t.Parallel()
	r, _ := published(t)
	r.world.At(onPGP).Answer = func(q publish.Request) (*publish.Response, error) {
		if q.Body != nil {
			return servertest.Text(403, "not today"), nil
		}
		return nil, nil
	}
	saved := r.world.At(ubuntu)
	saved.Answer = func(publish.Request) (*publish.Response, error) { return nil, servertest.ErrDown }
	r.start()
	r.must(openPage)
	p := r.until(pageShows(onPGP + " none +, " + ubuntu + " silent"))
	if p.Ask == nil || !slices.Equal(p.Ask.Servers, []string{onPGP}) {
		t.Fatalf("the yes: %+v", p.Ask)
	}
	r.must(sayYes)
	// What was sent is there before the send has ended. Until then the page says to wait, and a press is refused.
	p = r.until(func(p PublishFacts) bool { return p.Sent != nil && p.NoYes != waitSend })
	if !slices.Equal(p.Sent.Refused, []string{onPGP}) || len(p.Sent.To) != 0 || p.Servers[0].Which != hasRefused || p.Servers[0].Says == "" || p.Ask != nil {
		t.Errorf("after a refusal: %s", asJSON(t, p))
	}
	saved.Answer = nil
	r.must(`{"do":"publish-look","id":"owner-1/main","at":"` + ubuntu + `"}`)
	r.until(func(p PublishFacts) bool { return len(p.Servers) == 2 && p.Servers[1].Which == hasNone })
}

// A stop in the middle of a send: the end of the program here. After the start the page says what each server has, and only what is
// missing is sent.
func TestAStopInTheMiddleAndSendingAgain(t *testing.T) {
	t.Parallel()
	r, _ := published(t)
	reached := make(chan struct{})
	r.process = func(ctx context.Context, task []byte) error {
		if bytes.Contains(task, []byte(`"do":"send"`)) && bytes.Contains(task, []byte(ubuntu)) {
			close(reached)
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	r.start()
	r.must(openPage)
	r.until(pageShows(bothNone))
	r.must(sayYes)
	<-reached
	r.stop()
	sent := len(r.world.Sent())
	r.process = nil
	r.start()
	r.must(openPage)
	p := r.until(pageShows(onPGP + " mail, " + ubuntu + " none +"))
	if p.Sent != nil {
		t.Errorf("after a start something is said to be sent: %+v", p.Sent)
	}
	r.must(sayYes)
	r.until(func(p PublishFacts) bool { return rows(p) == onPGP+" mail, "+ubuntu+" ok" })
	for _, q := range r.world.Sent()[sent:] {
		if !strings.HasPrefix(q, "POST "+ubuntu) {
			t.Errorf("sent again: %s", q)
		}
	}
	if len(r.faults) != 0 {
		t.Errorf("faults: %v", r.faults)
	}
}

func TestAPublishProcessThatFails(t *testing.T) {
	t.Parallel()
	r, _ := published(t)
	r.process = func(_ context.Context, task []byte) error {
		if bytes.Contains(task, []byte(`"do":"send"`)) {
			return errors.New("the process ended")
		}
		return nil
	}
	r.start()
	r.must(openPage)
	r.until(pageShows(bothNone))
	r.must(sayYes)
	p := r.until(func(p PublishFacts) bool { return p.Sent != nil && len(p.Sent.Unsure) == 2 })
	if len(p.Sent.To) != 0 || rows(p) != onPGP+" silent, "+ubuntu+" silent" {
		t.Errorf("after a process that failed: %s", asJSON(t, p))
	}
}

func TestTheListThePublicKeyFileAndGitHub(t *testing.T) {
	t.Parallel()
	r, _ := published(t)
	r.world = servertest.New(onPGP, ubuntu, "keys.example.org", publish.GitHub)
	r.start()
	r.must(openPage)
	r.until(pageShows(bothNone))

	add := func(address string) string {
		return `{"do":"publish-add","id":"owner-1/main","address":"` + address + `"}`
	}
	for address, why := range map[string]string{"not a name!": "form", onPGP: "there", "silent.example.org": "silent"} {
		r.must(add(address))
		if p := r.until(func(p PublishFacts) bool { return p.NotAdded != nil && p.NotAdded.Why == why }); len(p.Servers) != 2 {
			t.Errorf("%s: %s", address, rows(p))
		}
	}
	r.must(add("hkps://keys.example.org"))
	r.until(pageShows(bothNone + ", keys.example.org none +"))
	if l, err := publish.LoadList(r.lists); err != nil || !slices.Contains(l.Servers, "keys.example.org") {
		t.Errorf("the list: %v %v", l, err)
	}
	r.must(`{"do":"publish-off","id":"owner-1/main","server":"keys.example.org"}`)
	r.until(pageShows(bothNone))

	take := `{"do":"publish-take","id":"owner-1/main","kind":"file"}`
	r.must(take)
	p := r.until(func(p PublishFacts) bool { return p.Took != nil })
	data, err := os.ReadFile(filepath.Join(r.documents, p.File))
	if p.File != "quokka-tester-public-key.asc" || err != nil || !bytes.Contains(data, []byte("BEGIN PGP PUBLIC KEY BLOCK")) {
		t.Errorf("the file %s: %v", p.File, err)
	}
	if err := os.WriteFile(filepath.Join(r.documents, p.File), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.must(take)
	if p = r.until(func(p PublishFacts) bool { return p.Took != nil && p.File == "quokka-tester-public-key-2.asc" }); p.File == "" {
		t.Error("no second file")
	}
	if err := r.do(`{"do":"publish-take","id":"owner-1/main","kind":"key"}`); !errors.Is(err, window.ErrNotNow) {
		t.Errorf("a copy: %v", err)
	}

	name := func(n string) string { return `{"do":"publish-github","id":"owner-1/main","name":"` + n + `"}` }
	if err := r.do(name("a name with spaces")); !errors.Is(err, window.ErrNotNow) {
		t.Errorf("a bad name: %v", err)
	}
	r.must(name("quokka"))
	r.until(func(p PublishFacts) bool { return p.GitHub.Name == "quokka" && p.GitHub.GPG.Which == hasNone })
	r.must(`{"do":"publish-github-use","id":"owner-1/main","used":false}`)
	r.until(func(p PublishFacts) bool { return p.GitHub.Unused && p.GitHub.Name == "" })

	for _, q := range r.world.Sent() {
		t.Errorf("something was sent: %s", q)
	}
}

func TestKeysWeFoundAndTheAnswers(t *testing.T) {
	t.Parallel()
	var other []byte
	var before string
	r, b := published(t, func(b *severaltest.Bundle) {
		// the bundle as it was before a key was added, and the server with that key
		before = filepath.Join(t.TempDir(), "before")
		if err := os.CopyFS(before, os.DirFS(b.Dir)); err != nil {
			t.Fatal(err)
		}
		b.Bind("A", "sign", "strange", severaltest.Adopted.Add(1e9))
		other = b.Certificate("A")
		b.Dir = before
	})
	_ = b
	r.world.At(ubuntu).Put(other)
	r.start()
	r.must(openPage)
	r.until(func(p PublishFacts) bool { return len(p.Servers) == 2 && p.Servers[1].Which == hasMore })
	r.must(`{"do":"publish-older","id":"owner-1/main"}`)
	p := r.until(func(p PublishFacts) bool { return p.Older != nil && p.Older.Found != nil })
	i := slices.IndexFunc(p.Older.Found.Keys, func(k FoundKey) bool { return !k.Own })
	if i < 0 {
		t.Fatalf("the key that only the server has is not found: %s", asJSON(t, p.Older))
	}
	key := p.Older.Found.Keys[i].Key
	say := `{"do":"publish-say","id":"owner-1/main","key":"` + key + `","why":"lost"}`
	if err := r.do(say); !errors.Is(err, window.ErrNotNow) {
		t.Errorf("why, before it was said that the person made it: %v", err)
	}
	r.must(`{"do":"publish-made","id":"owner-1/main","key":"` + key + `","made":true}`)
	r.must(say)
	p = r.until(func(p PublishFacts) bool { return p.Older.Found.Keys[i].Why == "lost" })
	if made := p.Older.Found.Keys[i].Made; made == nil || !*made {
		t.Errorf("the answer: %v", made)
	}
}

func TestATestKeyIsNeverSent(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	v := r.walk(at("publish", PhaseForm))
	// the standby key of root-b is not among what the page names as sent
	if step, ok := v.Goal.Steps[v.Goal.At].(*PublishStep); !ok || !slices.Equal(step.Names, []string{"root-a", "day-a"}) {
		t.Errorf("the step: %s", asJSON(t, v.Goal.Steps[v.Goal.At]))
	}
	p := r.until(pageShows(onPGP + " none, " + ubuntu + " none"))
	if p.Ask != nil || p.NoYes != neverTest {
		t.Errorf("the page of a test key: %s", asJSON(t, p))
	}
	if err := r.do(`{"do":"ask","kind":"send","id":"` + p.ID + `"}`); err != nil && !errors.Is(err, window.ErrNotNow) {
		t.Errorf("a press: %v", err)
	}
	r.walk(finished)
	if len(r.world.Sent()) != 0 || len(r.person.yes) != 0 {
		t.Errorf("a test key: sent %v, asked %d", r.world.Sent(), len(r.person.yes))
	}
	r.clean()
}

func TestWithoutTheNetworkThereIsNoStep(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.noNetwork = true
	s := r.start()
	wish, err := window.NewMessage(oneDay)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := s.Preview(context.Background(), wish)
	if err != nil {
		t.Fatal(err)
	}
	if text := asJSON(t, preview); !strings.Contains(text, "does not publish your keys in this window yet") || strings.Contains(text, `"Publish"`) {
		t.Errorf("the preview: %s", text)
	}
}

// kindsSince are the kinds of the steps that a goal showed since a state, each once in a row.
func (r *rig) kindsSince(from int) (kinds []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range r.states[from:] {
		if g := v.Goal; g != nil && g.Open {
			if kind := g.Steps[g.At].base().Kind; len(kinds) == 0 || kinds[len(kinds)-1] != kind {
				kinds = append(kinds, kind)
			}
		}
	}
	return kinds
}

// publishesBeforeTheCardGoesBack holds a goal that changed a public key to its step "Publish".
func (r *rig) publishesBeforeTheCardGoesBack(from int) {
	r.t.Helper()
	kinds := r.kindsSince(from)
	at := slices.Index(kinds, "publish")
	if use := slices.Index(kinds, stepUseCard); use >= 0 && use == at+1 {
		at = use // the step of this computer stands between them
	}
	if at < 0 || slices.Index(kinds, "card-back") != at+1 {
		r.t.Errorf("the steps %q", kinds)
	}
}

// A step that is shown again, after a stop, says that the key was sent when a server shows it as it is now.
func TestAPageKnowsThatItsKeyIsPublished(t *testing.T) {
	t.Parallel()
	key := &publish.Key{}
	with := func(state publish.State) *pubPage {
		return &pubPage{list: publish.List{Servers: []string{onPGP}}, askingAt: map[string]bool{},
			seen: map[string]publish.ServerSeen{onPGP: {Server: onPGP, Keys: []publish.Seen{{Key: key, State: state}}}}}
	}
	for state, want := range map[publish.State]bool{publish.StateSame: true, publish.StateWaitsForMail: true, publish.StateNotThere: false,
		publish.StateOlder: false, publish.StateNoAnswer: false} {
		if got := with(state).published(); got != want {
			t.Errorf("%s: %v", state, got)
		}
	}
	p := with(publish.StateSame)
	p.askingAt[onPGP] = true
	if p.published() {
		t.Error("published while the server is still asked")
	}
}

// others are the lines of "Left to do" of no kind of these.
func others(left []Left, kinds ...string) []Left {
	return slices.DeleteFunc(slices.Clone(left), func(l Left) bool { return slices.Contains(kinds, l.Kind) })
}
