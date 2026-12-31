package ceremony_test

// The end of the main key itself makes a renewal due (record 0007, rule 18), also when nothing below the key is due:
// for a software key and for a key that was brought along in a key file, and not for the key of a person on cards. The
// helpers start with ke.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

const keReplaces = "ritueel does not know changes that you made to this key in another program since you brought it in, such as a later end or a revoked name. This signature is newer and replaces them."

// kePersonNew is a person's published key and its standby on their cards, with no subkey.
func kePersonNew(t *testing.T) *rnW {
	t.Helper()
	k := rkNew(t)
	for _, name := range []string{"ssh", "work"} {
		if err := os.Remove(filepath.Join(k.dir(), "want", "delegations", name+".yaml")); err != nil {
			t.Fatal(err)
		}
	}
	w := &rnW{rkW: k, bound: k.now}
	w.tree0 = qwSnapshot(t, w.root)
	w.opens0, w.asks0 = w.day.opens, w.day.asks
	w.reset()
	return w
}

// keOnly reports whether the plan renews the key itself and nothing else.
func keOnly(p *ceremony.PlanOut) bool {
	return len(p.Plan.Renewal.Items) == 1 && p.Plan.Renewal.Items[0].Object == "roots/"+p.Plan.Root.Label
}

// keYears lives with the bundle for seven years: every three months the renewal that is due, and never a visit of the
// standby. The published key never ends. It returns the number of renewals of the key alone; the first of them is
// stopped at its touch, closed and run again.
func keYears(w *rnW) (alone int) {
	t := w.t
	t.Helper()
	for month := 3; month <= 84; month += 3 {
		w.now = w.now.AddDate(0, 3, 0)
		if end := w.state().Published().End; !end.After(w.now) {
			t.Fatalf("month %d: the published key ended %s", month, end)
		}
		if !w.due() {
			continue
		}
		what := fmt.Sprintf("month %d", month)
		w.reset()
		p, found := w.plan()
		words := strings.Join(p.Words(), "\n")
		if keOnly(p) {
			alone++
			if strings.Contains(words, "extends your standby key") || !strings.Contains(words, "under your published key") {
				t.Errorf("%s: the words are not those of the published key:\n%s", what, words)
			}
			if alone == 1 {
				w.onSign = func(int) { w.cards[0].NoTouch() }
				_, err := w.renew(p, found)
				var stop *ceremony.StoppedError
				if !errors.As(err, &stop) {
					t.Fatalf("%s: no stop: %v", what, err)
				}
				if strings.Contains(err.Error(), "--with") || strings.Contains(err.Error(), "standby") {
					t.Errorf("%s: the stop speaks of the standby: %v", what, err)
				}
				w.stopAndRunAgain(p, err)
				continue
			}
		}
		if _, err := w.renew(p, found); err != nil {
			t.Fatalf("%s: %v\n%s", what, err, w.console)
		}
		w.clean(what)
		if strings.Contains(w.console.String(), "only that of the standby key") {
			t.Errorf("%s: the run speaks of a visit of the standby:\n%s", what, w.console)
		}
		if out := w.cli("", "check", "history"); out.code != 0 {
			t.Fatalf("%s, check history: %d %s %s", what, out.code, out.stdout, out.stderr)
		}
	}
	return alone
}

func TestASoftwareKeyWithNoSigningKeyAndAnAbsentStandbyLasts(t *testing.T) {
	w := srNew(t, 0, false)
	if n := keYears(w); n < 1 {
		t.Errorf("%d renewals of the key alone", n)
	}
	w.dayUntouched()
}

// A person's published key on a card is extended only when a new subkey needs it (record 0007, rule 15; record 0008,
// rule 30): no renewal signs it, also near its end, and status warns of that end.
func TestAPersonsKeyWithNoSubkeyIsNotRenewedByItself(t *testing.T) {
	w := kePersonNew(t)
	end := w.state().Published().End
	for month := 0; w.now.Before(end.AddDate(0, -3, 0)); month += 3 {
		if month > 84 {
			t.Fatal("the end of the key did not come near")
		}
		if w.due() {
			p, found := w.plan()
			for _, item := range p.Plan.Renewal.Items {
				if strings.HasPrefix(item.Object, "roots/") {
					t.Fatalf("month %d: a renewal signs the key itself: %+v", month, p.Plan.Renewal.Items)
				}
			}
			w.reset()
			if _, err := w.renew(p, found); err != nil {
				t.Fatalf("month %d: %v\n%s", month, err, w.console)
			}
		}
		w.now = w.now.AddDate(0, 3, 0)
	}
	w.now = end.AddDate(0, 0, -21)
	if w.due() {
		t.Error("a renewal is offered three weeks before the end of the key")
	}
	if got := w.state().Published().End; !got.Equal(end) {
		t.Errorf("the key ends %s, not %s", got, end)
	}
	if out := w.cli("", "--output", "json", "status"); !strings.Contains(out.stdout, `"key-ends"`) {
		t.Errorf("status does not warn of the end of the key: %d %s %s", out.code, out.stdout, out.stderr)
	}
}

// A card step that stays open does not hide the end of a key that only its key file extends: in the last month, and
// once the key has ended, the renewal goes first.
func TestTheEndOfAKeyAloneGoesBeforeACardStepInTheLastMonth(t *testing.T) {
	w := cgNew(t)
	end := w.state().End
	w.suCard("day-new", "1000009", "")
	w.now = end.AddDate(0, -2, 0)
	found, err := w.find()
	if err != nil {
		t.Fatal(err)
	}
	if found.Renews() || !found.RenewalDue() || len(found.Applies) == 0 || !strings.Contains(strings.Join(found.Notes, "\n"), "waits for this step") {
		t.Errorf("two months before the end: renews %v, applies %v, %q", found.Renews(), found.Applies, found.Notes)
	}
	if out := w.cli("", "status"); !strings.Contains(out.stdout, "a card step that needs no root card goes first") {
		t.Errorf("status: %d %s %s", out.code, out.stdout, out.stderr)
	}
	for _, now := range []time.Time{end.AddDate(0, 0, -21), end.AddDate(0, 0, 1)} {
		w.now = now
		if !w.kfDue() {
			t.Errorf("at %s the card step still goes first", now)
		}
	}
}

// A stop at every write of a renewal of the published key alone: closed, and run again.
func TestARenewalOfAKeyAloneStopsAtEveryWrite(t *testing.T) {
	w := srNew(t, 0, false)
	for month := 0; !w.due() || w.now.Before(w.bound.AddDate(0, 36, 0)); month += 3 {
		if month > 84 {
			t.Fatal("no renewal of the key alone came in 7 years")
		}
		if w.due() {
			p, found := w.plan()
			w.reset()
			if _, err := w.renew(p, found); err != nil {
				t.Fatalf("on the way: %v\n%s", err, w.console)
			}
		}
		w.now = w.now.AddDate(0, 3, 0)
	}
	w.reset()
	now, tree := w.now, qwSnapshot(t, w.root)
	p, found := w.plan()
	if !keOnly(p) {
		t.Fatalf("the plan renews more than the key: %+v", p.Plan.Renewal.Items)
	}
	if _, err := w.renew(p, found); err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	writes := w.fsst.writes
	full := errors.New("the disk is full")
	for at := 1; at <= writes; at++ {
		w.root, w.now = qwRestore(t, tree), now
		w.reset()
		p, found := w.plan()
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, full
		_, err := w.renew(p, found)
		if err == nil {
			w.fsst.at = 0
			w.clean(fmt.Sprintf("write %d of %d failed and the run went on", at, writes))
			continue
		}
		w.stopAndRunAgain(p, fmt.Errorf("write %d of %d: %w", at, writes, err))
		if t.Failed() {
			t.FailNow()
		}
	}
}

// A brought-along key that has no subkey of ritueel is extended with its key file, and its own subkeys keep their ends.
func TestAKeyFileWithNoSubkeyOfRitueelIsExtended(t *testing.T) {
	w := cgNew(t)
	start, end := w.now, w.state().End
	w.now = end.AddDate(0, -5, 0)
	if w.kfDue() {
		t.Error("a renewal is due five months before the end")
	}
	w.now = end.AddDate(0, -3, 0)
	out := w.cli("", "status")
	if !strings.Contains(out.stdout, "a renewal is due: the first to end is roots/A") || !strings.Contains(out.stdout, "--key-dir") {
		t.Errorf("status: %d %s %s", out.code, out.stdout, out.stderr)
	}
	before := kfShape(t, w)
	if !w.kfYear("the key alone", 0) {
		t.Error("the key was not extended")
	}
	kfSameShape(t, before, kfShape(t, w))
	if got := w.state().End; !got.After(end) || !got.After(start) {
		t.Errorf("the key ends %s", got)
	}
}

// A later day in the root file, which no other ceremony takes: the renewal gives it.
func TestALaterDayOfTheRootFileReachesAKeyFileWithNoSubkey(t *testing.T) {
	w := cgNew(t)
	w.now = w.state().End.AddDate(0, -3, 0)
	w.validUntil("2031-06-01")
	p, found := w.kfPlan()
	if !strings.Contains(strings.Join(p.Words(), "\n"), keReplaces) {
		t.Errorf("the plan does not say what the signature replaces:\n%s", strings.Join(p.Words(), "\n"))
	}
	if _, err := w.kfRun(p, found); err != nil {
		t.Fatalf("%v\n%s", err, w.console)
	}
	if got := w.state().End; !got.Equal(time.Date(2031, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("the key ends %s", got)
	}
}

// The words of what the signature replaces stand only where the key itself is signed.
func TestAKeyFileRenewalSaysWhatItReplacesOnlyForTheKey(t *testing.T) {
	w, _ := kfNew(t)
	w.now = w.now.AddDate(0, 10, 0)
	p, _ := w.kfPlan()
	if words := strings.Join(p.Words(), "\n"); strings.Contains(words, keReplaces) {
		t.Errorf("a plan that does not sign the key:\n%s", words)
	}
	w.now = w.now.AddDate(0, 16, 0)
	p, _ = w.kfPlan()
	if words := strings.Join(p.Words(), "\n"); !strings.Contains(words, keReplaces) {
		t.Errorf("a plan that signs the key:\n%s", words)
	}
}

// kfShape is what a renewal of the key leaves as it was: for every user ID the preferences and key flags of its
// self-signature, and for every subkey that ritueel did not make its key flags and lifetime.
func kfShape(t *testing.T, w *cgW) map[string]string {
	t.Helper()
	ents, err := pgp.ReadKeyRing(bytes.NewReader(w.state().Certificate))
	if err != nil || len(ents) != 1 {
		t.Fatalf("the certificate: %d, %v", len(ents), err)
	}
	old := map[string]bool{}
	for _, e := range cgKept.tree {
		if strings.HasPrefix(e.rel, "ca/trust/1-") && strings.HasSuffix(e.rel, ".pgp") {
			for _, s := range cgSubkeysOf(t, e.data) {
				old[strings.ToLower(s.Fingerprint)] = true
			}
		}
	}
	out := map[string]string{}
	for name, id := range ents[0].Identities {
		s := id.SelfSignature
		out["user ID "+name] = fmt.Sprintf("symmetric %v hash %v compression %v suites %v certify %v sign %v storage %v mail %v authenticate %v seipdv2 %v",
			s.PreferredSymmetric, s.PreferredHash, s.PreferredCompression, s.PreferredCipherSuites, s.FlagCertify, s.FlagSign,
			s.FlagEncryptStorage, s.FlagEncryptCommunications, s.FlagAuthenticate, s.SEIPDv2)
	}
	for _, sub := range ents[0].Subkeys {
		fp := fmt.Sprintf("%x", sub.PublicKey.Fingerprint)
		if !old[fp] {
			continue
		}
		s := sub.Sig
		lifetime := uint32(0)
		if s.KeyLifetimeSecs != nil {
			lifetime = *s.KeyLifetimeSecs
		}
		out["subkey "+fp] = fmt.Sprintf("made %s lifetime %d sign %v storage %v mail %v authenticate %v",
			s.CreationTime.UTC(), lifetime, s.FlagSign, s.FlagEncryptStorage, s.FlagEncryptCommunications, s.FlagAuthenticate)
	}
	return out
}

func kfSameShape(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) == 0 || len(before) != len(after) {
		t.Errorf("%d before, %d after", len(before), len(after))
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s:\nbefore %s\nafter  %s", k, v, after[k])
		}
	}
}

// The subkeys that came with the key keep their ends, and the key flags and preferences stay.
func TestARenewalBelowAKeyFileLeavesWhatCameWithTheKey(t *testing.T) {
	w, _ := kfNew(t)
	w.now = w.now.AddDate(0, 26, 0)
	before := kfShape(t, w)
	if !slices.ContainsFunc(slices.Collect(keysOf(before)), func(k string) bool { return strings.HasPrefix(k, "subkey ") }) {
		t.Fatalf("the key came with no subkey: %v", before)
	}
	if !w.kfYear("a renewal that extends the key", 2) {
		t.Fatal("the key was not extended")
	}
	kfSameShape(t, before, kfShape(t, w))
}

func keysOf(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// A bundle that changed between the plan and the yes is refused, and nothing is signed.
func TestARenewalBelowAKeyFileRefusesAChangedBundle(t *testing.T) {
	w, _ := kfNew(t)
	w.now = w.now.AddDate(0, 26, 0)
	now, tree := w.now, qwSnapshot(t, w.root)
	for name, change := range map[string]func(){
		"the root file": func() { w.validUntil("2031-06-01") },
		"a delegation": func() {
			if err := os.Remove(filepath.Join(w.dir(), "want", "delegations", "daily.yaml")); err != nil {
				t.Fatal(err)
			}
		},
		"another renewal": func() {
			// A minute later, so that its plan has a folder of its own.
			w.now = w.now.Add(time.Minute)
			p, found := w.kfPlan()
			if _, err := w.kfRun(p, found); err != nil {
				t.Fatalf("the other renewal: %v\n%s", err, w.console)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w.root, w.now = qwRestore(t, tree), now
			p, found := w.kfPlan()
			found.Wanted = found.RenewalWanted()
			w.save(p, found)
			change()
			sets := w.sets()
			_, err := w.kfRun(p, nil)
			var refusal *ceremony.RefusedError
			if !errors.As(err, &refusal) || w.asks != 0 {
				t.Fatalf("the run of the old plan: %v, %d questions", err, w.asks)
			}
			if w.exists("history/"+p.Name+"/"+files.AttemptFile) || !slices.Equal(sets, w.sets()) {
				t.Error("the refused run wrote")
			}
		})
	}
}

// A due renewal whose key file is not there holds back the load of a card: the refusal says what a person can do.
func TestARenewalThatCannotRunSaysWhatToDo(t *testing.T) {
	w, _ := kfNew(t)
	w.now = w.now.AddDate(0, 14, 0)
	empty := t.TempDir()
	for name, args := range map[string][]string{"no key directory": {"apply"}, "a key directory with no key file": {"apply", "--key-dir", empty}} {
		out := w.cli("", args...)
		for _, want := range []string{"bring the key directory", "want/delegations/daily.yaml", "want/delegations/ssh.yaml"} {
			if !strings.Contains(out.stderr, want) {
				t.Errorf("%s: %d, no %q in: %s", name, out.code, want, out.stderr)
			}
		}
		if out.code == 0 {
			t.Errorf("%s: it ran: %s", name, out.stdout)
		}
	}
}
