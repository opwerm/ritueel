//go:build linux || darwin

package ceremony_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The tests of a root key that is added to a certificate root on an empty card that this bundle adopts itself (record 0019,
// rule 3). The names start with az, as those of the other added keys.

// azCertificate is a certificate root after its birth, whose root_keys asks for the key C on a card as it leaves the factory.
func azCertificate(t *testing.T) (*azW, *coW) {
	t.Helper()
	co := coNew(t)
	co.both()
	if _, err := co.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, co.console.String())
	}
	co.cards["303"] = rootcardtest.New(t, rootcardtest.Options{Serial: 303, Row: 2, PIN: azPIN})
	co.pins["303"], co.pass["root-c"] = azPIN, azPass
	cbWrite(t, co.dir, "want/cards/root-c.yaml", coCard("303"))
	w := &azW{crunW: co.crunW, first: co.out, puk: rrPass}
	w.asks("C")
	w.fresh()
	return w, co
}

// asks writes the entry of the new key into the ritueel.yaml of a certificate root.
func (w *azW) asks(label string) {
	w.t.Helper()
	cbWrite(w.t, w.dir, "ritueel.yaml", strings.NewReplacer("release_address: release@example.org\n", "certificate_only: true\n",
		"  - {label: A, card: root-a}\n", "  - {label: A, card: root-a}\n  - {label: "+label+", card: root-c}\n").Replace(cbSettings))
}

func TestAzACertificateRootGetsAnotherKey(t *testing.T) {
	w, co := azCertificate(t)
	// the empty card is adopted first, and that alone
	_, done, err := co.adopt(303, rrSomeone())
	if err != nil || len(done.Artifacts) != 1 {
		t.Fatalf("the adoption of the new card: %v", err)
	}
	sealed := done.Artifacts[0].Path
	w.hand[sealed] = rrPass
	w.cleanHistory(4)
	w.fresh()

	before, keys := w.files(), w.keys("101", "202")
	done, err = w.add(co.now.AddDate(0, 3, 0), nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.lostNothing(before, keys)
	w.noSecrets(nil)
	if want := []string{"pin 101", "pin 202", "pin 303", "fingerprints"}; len(w.order) < 4 || !slices.Equal(w.order[:4], want) {
		t.Errorf("the order: %q", w.order)
	}
	k := w.plan.Plan.CompanyAdd.Key
	if !w.plan.Plan.CompanyAdd.CertificateOnly || k.Sealed == nil || k.Sealed.Path != sealed || k.Request != nil || k.Answer != nil || k.Row != 2 {
		t.Errorf("the key of the plan: %+v", k)
	}
	words := strings.Join(w.plan.Words(), "\n")
	saSays(t, words, sealed)
	saNotSaid(t, words, "answer", "OpenPGP", "revocation signature")
	for _, s := range w.shown {
		if s.Label != "C" || strings.Contains(s.Purpose, "openpgp") {
			t.Errorf("shown: %+v", s)
		}
	}

	w.cleanHistory(5)
	if v := w.host("2"); !v.Accepted {
		t.Errorf("a host with the old list refuses the new one: check %d, %s", v.Check, v.Reason)
	}
	ceNoGPG(t, &cwW{crunW: w.crunW})
	set := crunNames(t, w.dir, done.TrustSet)
	if !slices.Contains(set, done.TrustSet+"/vouches/x509-C-by-A.pem") || slices.ContainsFunc(set, func(p string) bool { return strings.Contains(p, "openpgp") }) {
		t.Errorf("the set: %q", set)
	}
	outside := slices.DeleteFunc(crunNames(t, w.out, "."), func(p string) bool { return !strings.HasSuffix(p, ".removal.jws") })
	if len(outside) != 1 {
		t.Errorf("outside the bundle: %q", crunNames(t, w.out, "."))
	}
	if found, err := co.find(); err != nil || len(found.Applies) != 0 {
		t.Errorf("after the adding: %v, %+v", err, found)
	}
}

// A stop leaves the old keys as they were, and the next adding takes the same adopted card.
func TestAzACertificateRootAfterAStoppedAdding(t *testing.T) {
	w, co := azCertificate(t)
	_, done, err := co.adopt(303, rrSomeone())
	if err != nil {
		t.Fatal(err)
	}
	w.hand[done.Artifacts[0].Path] = rrPass
	w.fresh()
	before, keys := w.files(), w.keys("101", "202")
	now := co.now.AddDate(0, 3, 0)
	w.noTouch = 3
	_, err = w.add(now, nil)
	saSays(t, w.stopped(err, before), "stopped at sign", "the root keys A and B lost nothing", "a label is never used again", "of the card root-c")
	w.lostNothing(before, keys)
	w.noSecrets(err)
	now = now.Add(time.Hour)
	if out := qwCLI(t, qwCall{now: now}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256); out.code != 0 {
		t.Fatalf("close: %d %q %q", out.code, out.stdout, out.stderr)
	}
	w.cleanHistory(5)

	before = w.files()
	w.fresh()
	w.noTouch = 0
	w.asks("D")
	done, err = w.add(now.Add(time.Hour), nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if len(w.asked) == 0 {
		t.Error("nobody was asked for the delete of the keys that the stopped run left")
	}
	w.lostNothing(before, keys)
	w.cleanHistory(6)
	// the stopped run wrote no trust set, so its number is taken again
	if !strings.HasPrefix(done.TrustSet, "trust/2-") {
		t.Errorf("the set is %s", done.TrustSet)
	}
	if v := w.host("2"); !v.Accepted {
		t.Errorf("a host with the old list refuses the new one: check %d, %s", v.Check, v.Reason)
	}
}

// The first two cards of a certificate root may come from the bundle of a person, and the new card may be an empty one all the
// same. Each card is judged by its own file.
func TestAzACertificateRootWithSharedCardsTakesAnEmptyCard(t *testing.T) {
	co := &coW{cwW: ceNew(t, ckOptions{}), now: aoClock}
	if _, err := co.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, co.console.String())
	}
	co.cards["303"] = rootcardtest.New(t, rootcardtest.Options{Serial: 303, Row: 2, PIN: azPIN})
	co.pins["303"], co.pass["root-c"], co.rows = azPIN, azPass, map[string]int{"303": 2}
	cbWrite(t, co.dir, "want/cards/root-c.yaml", coCard("303"))
	w := &azW{crunW: co.crunW, first: co.out, puk: rrPass}
	w.asks("C")
	_, done, err := co.adopt(303, rrSomeone())
	if err != nil {
		t.Fatalf("the adoption of the new card: %v", err)
	}
	w.hand[done.Artifacts[0].Path] = rrPass
	w.fresh()
	before, keys := w.files(), w.keys("101", "202")
	if _, err = w.add(co.now.AddDate(0, 3, 0), nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.lostNothing(before, keys)
	if row := w.plan.Plan.CompanyAdd.Key.Row; row != 2 {
		t.Errorf("the new key is in row %d", row)
	}
	w.cleanHistory(3)
	if v := w.host("2"); !v.Accepted {
		t.Errorf("a host with the old list refuses the new one: check %d, %s", v.Check, v.Reason)
	}
}

// Only a certificate root prepares its own cards: a company with a GPG release key takes the secrets from the bundle that
// adopted the card.
func TestAzACompanyWithAGPGKeyDoesNotAdoptTheNewCard(t *testing.T) {
	w := azNew(t)
	before := w.files()
	cbWrite(t, w.dir, "want/cards/root-c.yaml", coCard("303"))
	_, _, err := ceremony.FindCompanyAdd(ceremony.FindInput{FS: pfOpen(t, w.dir), Now: cwEnv(azAt).Now})
	if err == nil || !strings.Contains(err.Error(), "other_rows") || !strings.Contains(err.Error(), "want/cards/root-c.yaml") {
		t.Errorf("%v", err)
	}
	if after := w.files(); len(after) != len(before) {
		t.Errorf("%d files, before %d", len(after), len(before))
	}
}

// A card whose secrets are not here yet gives words, a request and no plan.
func TestAzTheWordsOfARequestForTheNewCard(t *testing.T) {
	ask := []ceremony.CardSecretsAsk{{Card: "root-c", NewKey: "C", Path: azRequest, AnswerPath: azAnswer}}
	words := strings.Join(ceremony.CardSecretsWords(ask, true), "\n")
	saSays(t, words, "no plan yet: the new root key C needs the secrets of its root card", "the root keys of the company stay as they are", azRequest+", written")
	saNotSaid(t, words, "birth")
	ask[0].NewKey = ""
	saSays(t, strings.Join(ceremony.CardSecretsWords(ask, false), "\n"), "the birth of the company's root", azRequest+", would be written")
}
