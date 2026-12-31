//go:build linux || darwin

package ceremony_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/status"
)

// The way back to two good root keys after a root card was lost, on simulated cards, for a company with an OpenPGP half and
// for a certificate root. The names start with lo.

// loW is a company whose key A signed the intermediate of the service mesh and whose key B signed that of the service gate.
type loW struct {
	*ciW
	az *azW
	at time.Time
}

func loNew(t *testing.T, w *ciW) *loW {
	t.Helper()
	l := &loW{ciW: w, az: &azW{crunW: w.crunW, first: w.out}, at: w.now}
	if _, err := w.sign(l.at, nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.ask("gate", "gate.example.org")
	l.later()
	if _, err := w.sign(l.at, nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	return l
}

func (l *loW) later() { l.at = l.at.AddDate(0, 0, 7) }

// loses revokes the key of the label, whose card is away.
func (l *loW) loses(label, serial string) {
	l.t.Helper()
	l.later()
	delete(l.plugged, serial)
	if _, err := l.revoke(cvIn{label: label, at: l.at}); err != nil {
		l.t.Fatalf("%v\n%s", err, l.console.String())
	}
	l.later()
}

// plug puts the cards of the serials in, and takes the others out.
func (l *loW) plug(serials ...string) {
	clear(l.plugged)
	for _, s := range serials {
		l.plugged[s] = true
		l.cards[s].Touch()
	}
}

// adds makes the root key that root_keys asks for, and keeps the files of all ceremonies in one place. serials are the cards
// that are left.
func (l *loW) adds(noTouch int, serials ...string) error {
	l.t.Helper()
	old := l.out
	l.az.fresh()
	l.plug(serials...)
	l.az.noTouch = noTouch
	_, err := l.az.add(l.at, nil)
	if err := os.CopyFS(l.out, os.DirFS(old)); err != nil {
		l.t.Fatal(err)
	}
	l.plug(serials...)
	return err
}

func (l *loW) notes() string {
	l.t.Helper()
	found, err := l.find(l.at, "", "")
	if err != nil {
		l.t.Fatal(err)
	}
	return strings.Join(found.Notes, "\n")
}

// findings are those of status, each with its key and its object.
func (l *loW) findings() (out []string) {
	l.t.Helper()
	res, _, _ := csRun(l.t, l.dir, l.at)
	for _, f := range res.Findings {
		out = append(out, strings.Join([]string{string(f.Level), f.Name, f.Key, f.Object}, " "))
	}
	return out
}

// hostTakes holds that a host with the list of the set numbered held takes the newest list.
func (l *loW) hostTakes(held string) {
	l.t.Helper()
	sets, err := filepath.Glob(filepath.Join(l.dir, "trust", held+"-*", "root-list.json"))
	if err != nil || len(sets) != 1 {
		l.t.Fatalf("%s: %q %v", held, sets, err)
	}
	data, err := os.ReadFile(sets[0])
	if err != nil {
		l.t.Fatal(err)
	}
	h, err := rootlist.ParseHeld(data)
	if err != nil {
		l.t.Fatal(err)
	}
	newest := newestSetFile(l.t, l.dir, "root-list.json")
	signed := rootlist.Signed{JSON: l.read(newest), JWS: l.read(strings.TrimSuffix(newest, "json") + "jws")}
	if v := rootlist.Verify(signed, rootlist.HeldTrust(h), l.at); !v.Accepted {
		l.t.Errorf("a host with the list %s refuses %s: check %d, %s", held, newest, v.Check, v.Reason)
	}
}

const (
	loAlone = "root key A is revoked and no key is in its place. The root keys that are left: B on the card root-b. Losing that card too ends this root."
	loMesh  = "only a root key that signs no more signed the intermediate of the service mesh"
	loGate  = "the intermediate of the service gate"
)

func TestLoTheWayBackAfterALostRootCard(t *testing.T) {
	for name, born := range map[string]func(*testing.T) *ciW{"with a GPG half": ciBorn, "a certificate root": cjBorn} {
		t.Run(name, func(t *testing.T) {
			l := loNew(t, born(t))
			l.loses("A", "101")
			l.hostTakes("1")

			// what apply and status say of the hole and of what only A signed
			said := l.notes()
			saSays(t, said, loAlone, "write a new label with a new card in the place of A", loMesh, "ask the service for a new request for the same key")
			saNotSaid(t, said, loGate)
			if got := l.findings(); !slices.Equal(got, []string{"critical intermediate-root-revoked  delegations/mesh", "alert root-set A roots/A"}) {
				t.Errorf("status: %q", got)
			}

			// a key in the place of A has no overlap with it, and the lost card gets no key, also when it is there again
			l.edit("ritueel.yaml", "  - {label: A, card: root-a}\n", "  - {label: C, card: root-c, replaces: A, overlap_until: \"2030-01-31\"}\n")
			l.az.third()
			if _, err := l.find(l.at, "", ""); err == nil || !strings.Contains(err.Error(), "replaces A, and that key signs no more for this company") ||
				!strings.Contains(err.Error(), "remove replaces and overlap_until") {
				t.Errorf("replaces a revoked key: %v", err)
			}
			l.edit("ritueel.yaml", "card: root-c, replaces: A, overlap_until: \"2030-01-31\"}", "card: root-a}")
			if _, err := l.find(l.at, "", ""); !slices.Equal(ciReasons(err), []string{ceremony.ReasonCardUnknown}) ||
				!strings.Contains(err.Error(), "the card root-a, serial 101, held the root key A, which is revoked") {
				t.Errorf("a new key on the lost card: %v", err)
			}
			l.edit("ritueel.yaml", "card: root-a}", "card: root-c}")
			if err := os.Remove(filepath.Join(l.dir, "want/cards/root-a.yaml")); err != nil {
				t.Fatal(err)
			}

			// the new key alone is planned, and apply says that mesh waits
			found, err := l.find(l.at, "", "")
			if err != nil || !found.AddsCompanyKey() {
				t.Fatalf("no adding is planned: %v", err)
			}
			said = strings.Join(found.Notes, "\n")
			saSays(t, said, loMesh)
			saNotSaid(t, said, "no key is in its place")

			// a request comes first; B signs mesh again over the same key
			l.again(ciNext, l.request)
			saNotSaid(t, l.notes(), loMesh)
			if _, err := l.sign(l.at, nil); err != nil {
				t.Fatalf("%v\n%s", err, l.console.String())
			}
			if got := l.findings(); !slices.Equal(got, []string{"alert root-set A roots/A"}) {
				t.Errorf("status after the new certificate: %q", got)
			}
			l.later()

			// the adding stops at a touch, is closed, and the next one has another label
			l.pin["303"] = azPIN
			err = l.adds(3, "202", "303")
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) {
				t.Fatalf("no touch: %v", err)
			}
			if out := qwCLI(t, qwCall{now: l.at.Add(time.Hour)}, "--dir", l.dir, "close", stop.Ceremony, "--reason", "a test stop", "--confirm", l.az.plan.SHA256); out.code != 0 {
				t.Fatalf("close: %d %q %q", out.code, out.stdout, out.stderr)
			}
			l.later()
			saSays(t, strings.Join(l.findings(), "\n"), "alert root-set A roots/A")
			l.edit("ritueel.yaml", "{label: C,", "{label: D,")
			if err := l.adds(0, "202", "303"); err != nil {
				t.Fatalf("%v\n%s", err, l.console.String())
			}
			l.later()

			// two good keys, and nothing is left to say
			if got := l.findings(); len(got) != 0 {
				t.Errorf("status with two keys: %q", got)
			}
			saNotSaid(t, l.notes(), "is revoked", "signs no more")
			l.hostTakes("4") // the list of the revocation, after those of the birth and the two intermediates
			l.clean(7)

			// the yearly renewal is done, and the lost key leaves no trace in the newest set
			l.allow = []string{"gate", "mesh"}
			l.at = l.at.AddDate(0, 10, 0)
			if _, err := l.renew(l.at, "", ""); err != nil {
				t.Fatalf("%v\n%s", err, l.console.String())
			}
			l.clean(8)
			if st := ceState(t, l.cwW, l.at); len(st.Keys) != 2 || st.Keys[0].Label != "B" || st.Keys[1].Label != "D" || len(st.EmptyPlaces()) != 0 {
				t.Errorf("the state: %+v", st)
			}
			for _, f := range l.setOf(filepath.Dir(newestSetFile(t, l.dir, "root-list.json"))) {
				if strings.Contains(f, "A") {
					t.Errorf("a file of the lost key is in the newest set: %s", f)
				}
			}
		})
	}
}

// Losses while a third key stands beside the first two: the place of A is taken already, that of B is not, and then a fourth
// key is made by the one that is left.
func TestLoLossesDuringAnOverlapAndAFourthKey(t *testing.T) {
	l := loNew(t, ciBorn(t))
	l.az.third()
	l.pin["303"], l.pin["404"] = azPIN, azPIN
	last := l.at.AddDate(1, 0, 0).Format(time.DateOnly)
	l.edit("ritueel.yaml", "  - {label: A, card: root-a}\n", "  - {label: A, card: root-a}\n  - {label: C, card: root-c, replaces: A, overlap_until: \""+last+"\"}\n")
	l.later()
	if err := l.adds(0, "101", "202", "303"); err != nil {
		t.Fatalf("%v\n%s", err, l.console.String())
	}
	l.loses("A", "101")
	said := l.notes()
	saSays(t, said, loMesh)
	saNotSaid(t, said, "no key is in its place", loGate)
	if got := l.findings(); !slices.Equal(got, []string{"critical intermediate-root-revoked  delegations/mesh"}) {
		t.Errorf("status after the loss of A: %q", got)
	}
	l.loses("B", "202")
	said = l.notes()
	saSays(t, said, "root key B is revoked and no key is in its place. The root keys that are left: C on the card root-c", loMesh, loGate)
	saNotSaid(t, said, "root key A is revoked")
	if got := l.findings(); !slices.Equal(got, []string{"critical intermediate-root-revoked  delegations/gate", "critical intermediate-root-revoked  delegations/mesh", "alert root-set B roots/B"}) {
		t.Errorf("status after the loss of B: %q", got)
	}
	l.az.newCard("root-d", 404)
	l.edit("ritueel.yaml", "  - {label: B, card: root-b}\n", "  - {label: D, card: root-d}\n")
	if err := l.adds(0, "303", "404"); err != nil {
		t.Fatalf("%v\n%s", err, l.console.String())
	}
	l.later()
	if got := l.findings(); slices.ContainsFunc(got, func(f string) bool { return strings.Contains(f, status.NameRootSet) }) {
		t.Errorf("status with C and D: %q", got)
	}
	if st := ceState(t, l.cwW, l.at); len(st.Keys) != 2 || st.Keys[0].Label != "C" || st.Keys[1].Label != "D" {
		t.Errorf("the state: %+v", st)
	}
	saNotSaid(t, l.notes(), "no key is in its place")
	l.clean(7)
}
