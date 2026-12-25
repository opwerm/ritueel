package ceremony_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// A test key of a person (record 0005, rule 26): the mark is in the root file at birth, and every step carries it.

// tkMark adds the test mark to the OpenPGP root file among the wanted files.
func tkMark(text string) string {
	return strings.Replace(text, "kind: openpgp\n", "kind: openpgp\ntest: true\n", 1)
}

// tkFlip is the plan with the test mark of its root added, or taken away when it has one.
func tkFlip(t *testing.T, p *ceremony.PlanOut) *ceremony.PlanOut {
	t.Helper()
	root := regexp.MustCompile(`"root":\{[^}]*\}`)
	out := root.ReplaceAllStringFunc(string(p.JSON), func(s string) string {
		if strings.Contains(s, `,"test":true`) {
			return strings.Replace(s, `,"test":true`, "", 1)
		}
		return strings.TrimSuffix(s, "}") + `,"test":true}`
	})
	got, err := ceremony.ReadPlanOut([]byte(out))
	if err != nil || out == string(p.JSON) {
		t.Fatalf("the plan with another mark: %v", err)
	}
	return got
}

// tkCard writes the card of the delegation of the name with the kind.
func tkCard(w *cgW, name, kind string) {
	w.card("day-" + name)
	path := "want/cards/day-" + name + ".yaml"
	w.write(path, strings.Replace(string(w.read(path)), "kind: day-to-day", "kind: "+kind, 1))
}

// tkRoot writes the root file of the bundle with the test mark, or without it.
func tkRoot(w *cgW, test bool) {
	const path = "want/roots/openpgp.yaml"
	text := strings.Replace(string(w.read(path)), "test: true\n", "", 1)
	if test {
		text = tkMark(text)
	}
	w.write(path, text)
}

const (
	tkName    = aoPersonName + " (TEST ONLY)"
	tkRefused = "does not end \" (TEST ONLY)\""
	tkMarked  = "marks none"
)

// tkNames gives the person of the settings the name of a test key.
func tkNames(settings string) string {
	return strings.Replace(settings, "name: "+aoPersonName+"\n", "name: "+tkName+"\n", 1)
}

// tkKey makes a key with the two identities, and the wanted files of its adoption, without a plan.
func tkKey(t *testing.T, person, other, users string, test, protect bool) (map[string]string, *exporttest.Key) {
	t.Helper()
	// The mark is the comment of the user ID, as gpg writes it.
	identity := func(name, address string) exporttest.Identity {
		if cut, comment, has := strings.Cut(strings.TrimSuffix(name, ")"), " ("); has {
			return exporttest.Identity{Name: cut, Comment: comment, Email: address}
		}
		return exporttest.Identity{Name: name, Email: address}
	}
	spec := aoSpec(identity(person, aoPersonAddr), identity(other, "old@example.org"))
	if protect {
		spec.Passphrase = mgExportPass
	}
	k := exporttest.Make(t, spec)
	files := aoFiles(k.Fingerprint)
	if users != "" {
		files = aoWithUsers(k.Fingerprint, users)
	}
	if test {
		files["ritueel.yaml"] = tkNames(files["ritueel.yaml"])
		files["want/roots/openpgp.yaml"] = tkMark(files["want/roots/openpgp.yaml"])
	}
	return files, k
}

// tkSetup is the adoption of a test key: its person's user ID is marked, a marked one is added, and another is
// retired.
func tkSetup(t *testing.T) *arSetup {
	t.Helper()
	users := "  - {name: Newer Name (TEST ONLY), address: newer@example.org}\n  - {name: Old Name (TEST ONLY), address: old@example.org, retire: true}\n"
	files, k := tkKey(t, tkName, "Old Name (TEST ONLY)", users, true, true)
	return arNewOf(t, &mgFix{key: k, files: files, export: k.File, plan: aoPlan(t, files, k.File)}, true)
}

// An adoption holds every user ID that the certificate keeps to the mark of the key, in both directions.
func TestAnAdoptionIsRefusedWhenAUserIDDoesNotCarryTheMarkOfTheKey(t *testing.T) {
	t.Parallel()
	retireOld := "  - {name: Old Name, address: old@example.org, retire: true}\n"
	retireMarked := "  - {name: Old Name (TEST ONLY), address: old@example.org, retire: true}\n"
	for name, c := range map[string]struct {
		person, other, users string
		test                 bool
		want                 string
	}{
		"test: the person's own has no mark":   {aoPersonName, "Old Name (TEST ONLY)", "", true, tkRefused},
		"test: a kept one has no mark":         {tkName, "Old Name", "", true, tkRefused},
		"test: an added one has no mark":       {tkName, "Old Name (TEST ONLY)", retireMarked + "  - {name: Newer Name, address: newer@example.org}\n", true, tkRefused},
		"test: a retired one has no mark":      {tkName, "Old Name", retireOld, true, tkRefused},
		"real: a retired one has the mark":     {aoPersonName, "Old Name (TEST ONLY)", retireMarked, false, tkMarked},
		"real: a kept one in another spelling": {aoPersonName, "Old Name (test only)", "", false, tkMarked},
		"real: a kept one has the mark":        {aoPersonName, "Old Name (TEST ONLY)", "", false, tkMarked},
		"real: an added one has the mark":      {aoPersonName, "Old Name", "  - {name: Newer Name (TEST ONLY), address: newer@example.org}\n", false, tkMarked},
	} {
		files, k := tkKey(t, c.person, c.other, c.users, c.test, false)
		if c.test && c.person != tkName {
			files["ritueel.yaml"] = aoSettings
		}
		_, err := ceremony.MakeAdoptionPlan(aoMustFind(t, files), k.File, aoClockEnv())
		cgRefused(t, name, err, ceremony.ReasonTestMarkUserID)
		if err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func tkWords(t *testing.T, p *ceremony.PlanOut, test bool) {
	t.Helper()
	words := p.Words()
	limit := []string{ceremony.AcceptedAdoptionLimit, ceremony.AcceptedChangeLimit}
	if test {
		limit = []string{ceremony.AcceptedTestAdoptionLimit, ceremony.AcceptedTestChangeLimit}
	}
	if !slices.ContainsFunc(words, func(l string) bool { return l == "limit: "+limit[0] || l == "limit: "+limit[1] }) {
		t.Errorf("the limit of the plan of a test key %v:\n%s", test, strings.Join(words, "\n"))
	}
	if got := strings.Contains(strings.Join(words, "\n"), "offline system"); got == test {
		t.Errorf("the words name the offline system: %v, for a test key %v", got, test)
	}
	if got := len(words) > 1 && words[1] == ceremony.TestKeyWords; got != test || slices.Contains(words, ceremony.TestKeyWords) != test {
		t.Errorf("the words say a test key: %v, want %v:\n%s", got, test, strings.Join(words, "\n"))
	}
}

func TestATestKeyIsAdoptedAndBoundWithItsMarkAndOnARehearsalCardOnly(t *testing.T) {
	t.Parallel()
	setup := tkSetup(t)
	a := qsWOf(t, setup, true, true, true)
	p := setup.f.plan
	tkWords(t, p, true)
	if p.Plan.Root == nil || !p.Plan.Root.Test {
		t.Fatalf("the root of the plan: %+v", p.Plan.Root)
	}
	done, err := a.run()
	if err != nil {
		t.Fatalf("the adoption: %v", err)
	}
	if !done.Roots[0].Test {
		t.Error("the result of the adoption does not say a test key")
	}
	codes := make([]string, 0, len(done.NextSteps))
	for _, s := range done.NextSteps {
		codes = append(codes, s.Code)
	}
	if slices.Contains(codes, ceremony.NextPublishOptional) || !strings.Contains(done.NextSteps[0].Text, "This is a TEST key") {
		t.Errorf("the next steps of a test key: %v, %q", codes, done.NextSteps[0].Text)
	}

	w := cgAt(t, a.root)
	w.write("ritueel.yaml", tkNames(string(w.read("ritueel.yaml"))))
	rootJSON, err := files.ReadRootJSON(w.read("roots/A/root.json"))
	if err != nil || !rootJSON.Test || !rootJSON.Adopted {
		t.Errorf("root.json: %+v, %v", rootJSON, err)
	}
	if rec := w.record(done.Ceremony); rec.Root == nil || !rec.Root.Test {
		t.Errorf("the record: %+v", rec.Root)
	}
	if st := w.state(); !st.Test {
		t.Error("the state does not say a test key")
	}
	w.clean("after the adoption of a test key")
	if got := w.cli("", "status"); !strings.Contains(got.stdout, "this is a TEST key") {
		t.Errorf("status: %q %q", got.stdout, got.stderr)
	}

	// a day-to-day card is refused under a test key
	r := w.request("daily", "sign")
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "rehearsal card only") {
		t.Errorf("a day-to-day card under a test key: %v", err)
	}
	tkCard(w, "daily", "rehearsal")

	// the mark that is taken away is refused, and no card kind makes it pass
	tkRoot(w, false)
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "only for a test root") {
		t.Errorf("the mark taken away, with a rehearsal card: %v", err)
	}
	tkCard(w, "daily", "day-to-day")
	_, err = w.find()
	cgRefused(t, "the mark taken away", err, ceremony.ReasonTestMarkChanged)
	tkCard(w, "daily", "rehearsal")
	tkRoot(w, true)

	// a later change holds the user IDs of the wanted files to the mark too
	settings := string(w.read("ritueel.yaml"))
	w.write("ritueel.yaml", strings.Replace(settings, " (TEST ONLY)", "", 1))
	_, err = w.find()
	cgRefused(t, "a later change: the person's name without the mark", err, ceremony.ReasonTestMarkUserID)
	w.write("ritueel.yaml", settings)
	users := string(w.read("want/openpgp.yaml"))
	w.write("want/openpgp.yaml", users+"  - {name: Third Name, address: third@example.org}\n")
	_, err = w.find()
	cgRefused(t, "a later change: a new user ID without the mark", err, ceremony.ReasonTestMarkUserID)
	w.write("want/openpgp.yaml", users)

	bound, found := w.mustPlan()
	tkWords(t, bound, true)
	if !bound.Plan.Root.Test {
		t.Errorf("the root of the plan of the subkey: %+v", bound.Plan.Root)
	}
	_, err = w.run(tkFlip(t, bound), found)
	if err == nil {
		t.Fatal("a plan of a test key without the mark ran")
	}
	before := cgSubkeysOf(t, w.state().Certificate)
	second, err := w.run(bound, found)
	if err != nil {
		t.Fatalf("the binding: %v", err)
	}
	if !second.Roots[0].Test || slices.ContainsFunc(second.NextSteps, func(s ceremony.NextStep) bool { return s.Code == ceremony.NextPublishOptional }) {
		t.Errorf("the result of the binding: %+v, %+v", second.Roots, second.NextSteps)
	}
	if rec := w.record(second.Ceremony); rec.Root == nil || !rec.Root.Test {
		t.Errorf("the record of the binding: %+v", rec.Root)
	}
	after := cgSubkeysOf(t, w.state().Certificate)
	if len(after) != len(before)+1 || after[len(before)].Fingerprint != r.Fingerprint {
		t.Fatalf("after the binding the certificate holds %d subkeys, and before it %d", len(after), len(before))
	}
	for i, s := range before {
		if after[i].Fingerprint != s.Fingerprint {
			t.Errorf("the subkey %d changed", i+1)
		}
	}
	w.clean("after the binding")

	// the rehearsal card may also make a key itself, in a later ceremony
	w.now = w.now.Add(time.Hour)
	w.write("want/delegations/ssh.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: authenticate\ncard: day-daily\ntouch: off\n")
	born, _ := w.mustPlan()
	tkWords(t, born, true)
	if len(born.CardBirths) != 1 || born.CardBirths[0].Purpose != "openpgp-authenticate" || !born.Plan.Root.Test {
		t.Errorf("the plan of a key that the rehearsal card makes: births %+v, root %+v", born.CardBirths, born.Plan.Root)
	}
	tkCard(w, "daily", "day-to-day")
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "rehearsal card only") {
		t.Errorf("a key that a day-to-day card makes, under a test key: %v", err)
	}
}

func TestAKeyThatIsNoTestKeyNeverBecomesOne(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.request("daily", "sign")
	p, _ := w.mustPlan()
	tkWords(t, p, false)
	users := "version: 1\nuser_ids:\n  - {name: Third Name (TEST ONLY), address: third@example.org}\n"
	w.write("want/openpgp.yaml", users)
	_, err := w.find()
	cgRefused(t, "a later change: a marked user ID for a real key", err, ceremony.ReasonTestMarkUserID)
	w.write("want/openpgp.yaml", "version: 1\n")
	settings := string(w.read("ritueel.yaml"))
	w.write("ritueel.yaml", tkNames(settings))
	_, err = w.find()
	cgRefused(t, "a later change: a marked name for a real key", err, ceremony.ReasonTestMarkUserID)
	w.write("ritueel.yaml", settings)
	tkRoot(w, true)
	tkCard(w, "daily", "rehearsal")
	_, err = w.find()
	cgRefused(t, "the mark added", err, ceremony.ReasonTestMarkChanged)
}

// The reader of a plan does not know the mark of the wanted file; the check of the plan against that file does.
func TestAPlanOfAnAdoptionWithAnotherTestMarkThanTheRootFileIsRefused(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(*testing.T) *arSetup{
		"a key":      func(t *testing.T) *arSetup { return arNewEdited(t, true, nil) },
		"a test key": tkSetup,
	} {
		s := setup(t)
		verify := func(p *ceremony.PlanOut) error {
			v, err := ceremony.VerifyAdoptionPlan(p, s.f.export, s.f.copies(), p.LeavesOut, aoClockEnv())
			if v != nil {
				v.Wipe()
			}
			return err
		}
		if err := verify(s.f.plan); err != nil {
			t.Fatalf("%s: the plan as it was made: %v", name, err)
		}
		cgRefused(t, name+": the other mark", verify(tkFlip(t, s.f.plan)), ceremony.ReasonPlanDiffers)
	}
}

// The files of the starter carry the mark, so a rehearsal can be run from them.
func TestTheStarterOfATestKeyIsReadAsATestKey(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "me")
	if got := qwCLI(t, qwCall{}, "new", "--template", "personal", "--test-root", dir); got.code != cgOK {
		t.Fatalf("new: %q", got.stderr)
	}
	data, err := os.ReadFile(filepath.Join(dir, "want", "roots", "openpgp.yaml"))
	if err != nil || !strings.Contains(string(data), "\ntest: true") {
		t.Errorf("%v:\n%s", err, data)
	}
}
