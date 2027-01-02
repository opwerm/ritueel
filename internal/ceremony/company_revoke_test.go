//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootlist"
)

// The tests of revoke for a company's root key, on the simulated cards after a real birth. The names start with cv. Key A is on the card root-a,
// serial 101, and key B on the card root-b, serial 202.

// cvIn is one run of revoke. Its zero members are filled in by [cwW.revoke]: the right material, the right typed line and the clock two months after
// the birth.
type cvIn struct {
	label               string
	reason              openpgp.Reason
	revocation, removal []byte
	typed               string
	noTerminal          bool
	window              ceremony.Window
	at                  time.Time
	fsys                func(fsx.FS) fsx.FS
	in                  io.Reader
	swap                bool // the person can be asked to change the card
}

func (w *cwW) root(label string) *files.RootJSON {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.dir, "roots", label, files.RootJSONFile))
	if err != nil {
		w.t.Fatal(err)
	}
	r, err := files.ReadRootJSON(data)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *cwW) stored(name string) []byte {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.out, name))
	if err != nil {
		w.t.Fatal(err)
	}
	return data
}

func (w *cwW) revocationOf(label string, reason openpgp.Reason) []byte {
	return w.stored(w.root(label).OpenPGPFingerprint + "." + reason.Text + ".asc")
}

func (w *cwW) removalOf(label string) []byte {
	return w.stored(w.root(label).X509SPKISHA256 + ".removal.jws")
}

func (w *cwW) revoke(x cvIn) (*ceremony.RevokeDone, error) {
	w.t.Helper()
	if x.reason.Text == "" {
		x.reason = openpgp.Compromised
	}
	if x.revocation == nil && w.root(x.label).OpenPGPFingerprint != "" { // a certificate root has no revocation file
		x.revocation = w.revocationOf(x.label, x.reason)
	}
	if x.removal == nil {
		x.removal = w.removalOf(x.label)
	}
	if x.typed == "" {
		x.typed = "00000000"
		if _, err := os.Stat(filepath.Join(w.dir, "roots", x.label)); err == nil {
			x.typed = w.root(x.label).X509SPKISHA256[:8]
		}
	}
	if x.at.IsZero() {
		x.at = w.born.AddDate(0, 2, 0)
	}
	if x.in == nil {
		x.in = strings.NewReader(x.typed + "\n")
	}
	w.console.Reset()
	w.stdout.Reset()
	w.touch, w.asked, w.opens = 0, nil, nil
	bundle := pfOpen(w.t, w.dir)
	if x.fsys != nil {
		bundle = x.fsys(bundle)
	}
	writer := &fsx.Writer{FS: bundle}
	defer func() { _ = writer.Close() }()
	env := cwEnv(x.at)
	env.In, env.InIsTerminal, env.Out = x.in, !x.noTerminal, ceremony.NewConsole(&w.console, &w.stdout)
	in := ceremony.CompanyRevokeIn{Writer: writer, Env: env, Label: x.label, Reason: x.reason, Revocation: x.revocation, Removal: x.removal, Prompts: w, Open: w.open, Window: x.window}
	if x.swap {
		in.Swap = w.SwapCard
	}
	return ceremony.RevokeCompany(context.Background(), in)
}

// cvCode is the reason code of a refusal, or the text of another error.
func cvCode(err error) string {
	var refusal *ceremony.RefusedError
	var backend *ceremony.BackendError
	switch {
	case errors.As(err, &refusal):
		return strings.Join(refusal.Reasons, ",")
	case errors.As(err, &backend):
		return strings.Join(backend.Reasons, ",")
	case err == nil:
		return ""
	}
	return err.Error()
}

// refusedWithNoTrace runs revoke, which must refuse with the code and leave the bundle as it was, byte for byte.
func (w *cwW) refusedWithNoTrace(x cvIn, code string) string {
	w.t.Helper()
	before := rvkFiles(w.t, w.dir)
	done, err := w.revoke(x)
	if got := cvCode(err); done != nil || got != code {
		w.t.Errorf("refused with %q, want %q: %v", got, code, err)
	}
	if !maps.Equal(before, rvkFiles(w.t, w.dir)) {
		w.t.Errorf("%s: the bundle changed", code)
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

func (w *cwW) list(set string) *rootlist.List {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.dir, set, "root-list.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	l, err := rootlist.ParseList(data)
	if err != nil {
		w.t.Fatal(err)
	}
	return l
}

// cvKit is one birth on the simulated cards for all these tests, since a birth is slow and revoke changes nothing on a card. Each test has its own
// copy of the bundle.
type cvKit struct {
	w    *cwW
	born string
}

func (k *cvKit) bundle(t *testing.T) *cwW {
	t.Helper()
	w := *k.w
	w.crunW = &crunW{}
	*w.crunW = *k.w.crunW
	w.ckW = &ckW{}
	*w.ckW = *k.w.ckW
	w.cpW = &cpW{}
	*w.cpW = *k.w.cpW
	w.t, w.dir = t, t.TempDir()
	w.plugged = map[string]bool{"101": true, "202": true}
	w.pin = map[string]string{"101": cpPINA, "202": cpPINB}
	for _, c := range w.cards {
		c.Touch()
	}
	if err := os.CopyFS(w.dir, os.DirFS(k.born)); err != nil {
		t.Fatal(err)
	}
	return &w
}

func TestCvRevokeOfACompanysRootKey(t *testing.T) {
	w := cwBorn(t)
	k := &cvKit{w: w, born: w.dir}
	for _, x := range []struct {
		name string
		run  func(*testing.T, *cvKit)
	}{
		{"the other card signs the list without the key", cvTheOtherCardSigns},
		{"confirmed in the window", cvInTheWindow},
		{"both cards lost", cvBothCardsLost},
		{"a file that is not of the birth", cvNotOfTheBirth},
		{"another digest in the root.json", cvAnotherDigest},
		{"a refusal of the card or the person", cvRefusals},
		{"a bundle that changes meanwhile", cvChangesMeanwhile},
		{"a stop at each write", cvStops},
		{"another set that stands", cvAnotherSetStands},
		{"an open attempt", cvOpenAttempt},
		{"superseded", cvSuperseded},
		{"a wrong PIN", cvWrongPIN}, // the last one: a try of the PIN is gone after it
	} {
		t.Run(x.name, func(t *testing.T) { x.run(t, k) })
	}
}

// In the window the person types the name of the root in place of the first characters of the pin.
func cvInTheWindow(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	delete(w.plugged, "101")
	if _, err := w.revoke(cvIn{label: "A", noTerminal: true, window: &wyWindow{err: ceremony.ErrNotConfirmed}}); !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Fatalf("a person who says no: %v", err)
	}
	yes := &wyWindow{again: true}
	done, err := w.revoke(cvIn{label: "A", noTerminal: true, window: yes})
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if len(yes.asked) != 1 || !yes.signed[0] || yes.asked[0].Signatures != 1 || len(yes.asked[0].Cards) != 1 || yes.asked[0].Name == "" {
		t.Errorf("the question: %+v", yes.asked)
	}
	data, err := os.ReadFile(filepath.Join(w.dir, filepath.FromSlash(done.RecordPath)))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := files.ReadRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Confirmation.By != files.ConfirmedName {
		t.Errorf("confirmed by %s", rec.Confirmation.By)
	}
}

func cvTheOtherCardSigns(t *testing.T, k *cvKit) {
	for _, x := range []struct{ gone, lost, stays, serial string }{{"A", "101", "B", "202"}, {"B", "202", "A", "101"}} {
		t.Run(x.gone, func(t *testing.T) {
			w := k.bundle(t)
			delete(w.plugged, x.lost) // the lost card is not needed
			before := rvkFiles(t, w.dir)
			gone, stays := w.root(x.gone), w.root(x.stays)
			done, err := w.revoke(cvIn{label: x.gone})
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			if !slices.Equal(w.asked, []string{x.serial}) || w.touch != 1 || done.TrustSequence != 2 {
				t.Errorf("asked %v, %d touches, set %d", w.asked, w.touch, done.TrustSequence)
			}
			for _, o := range w.opens {
				if o != x.serial+" x509-root" {
					t.Errorf("opened %s", o)
				}
			}
			set := filepath.ToSlash(filepath.Dir(done.Artifacts[0].Path))
			l := w.list(set)
			if len(l.Roots) != 1 || l.Roots[0].X509SPKISHA256 != stays.X509SPKISHA256 || l.Sequence != 2 ||
				len(l.Removals) != 1 || l.Removals[0].X509SPKISHA256 != gone.X509SPKISHA256 || l.Removals[0].Authorisation != string(w.removalOf(x.gone)) {
				t.Errorf("the list: %+v", l)
			}
			// nothing that stood changed, and the new files are the set and the record
			after := rvkFiles(t, w.dir)
			for name, data := range before {
				if after[name] != data {
					t.Errorf("%s changed", name)
				}
				delete(after, name)
			}
			want := []string{done.RecordPath, "history/" + done.Ceremony + "/transcript.txt", set + "/ca-bundle.pem", set + "/keyring.gpg", set + "/root-list.json", set + "/root-list.jws"}
			slices.Sort(want)
			if got := slices.Sorted(maps.Keys(after)); !slices.Equal(got, want) {
				t.Errorf("wrote %v, want %v", got, want)
			}
			for _, name := range []string{set + "/ca-bundle.pem", set + "/keyring.gpg"} {
				if bytes.Contains([]byte(after[name]), w.revocationOf(x.gone, openpgp.Compromised)) {
					t.Errorf("%s holds the revocation", name)
				}
			}
			out := w.console.String()
			for _, s := range []string{"touch 1 of 1", "one root key is left, " + x.stays, "root key " + x.gone + " is revoked (compromised)", "publish by hand, now",
				"beside the keyring", set + "/root-list.jws", "if the lost card holds keys of another bundle too"} {
				if !strings.Contains(out, s) {
					t.Errorf("no %q in\n%s", s, out)
				}
			}
			w.noSecretAnywhere(nil)
			w.clean(2)
			if n := listSubjects(t, w.dir); n != 2 {
				t.Errorf("%d root lists in the records of the birth and the revocation", n)
			}

			// the key that is left renews, the other card is not named any more, and the same revoke again changes nothing
			var usage *ceremony.UsageError
			if _, err := w.find(w.born.AddDate(0, 12, 0), map[string]string{"A": "root-a", "B": "root-b"}[x.gone], "why"); !errors.As(err, &usage) ||
				!strings.Contains(err.Error(), "one is left: root-"+strings.ToLower(x.stays)) {
				t.Errorf("--with the lost card: %v", err)
			}
			w.refusedWithNoTrace(cvIn{label: x.gone, at: w.born.AddDate(0, 3, 0)}, ceremony.ReasonKeyRevoked)
			if !strings.Contains(w.console.String(), "next steps, in this order:") {
				t.Errorf("a second run does not say the next steps:\n%s", w.console.String())
			}
			if _, err := w.renew(w.born.AddDate(0, 13, 0), "", ""); err != nil {
				t.Fatalf("the renewal: %v", err)
			}
			if !slices.Equal(w.asked, []string{x.serial}) {
				t.Errorf("the renewal asked %v", w.asked)
			}
			w.clean(3)
		})
	}
}

func cvBothCardsLost(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	left := []string{"with no root card left", "publish the compromised revocation file of each lost key", "take out the CA bundle, the root list, the pins and the keyring",
		"make a new root in a new bundle", "keep this bundle"}
	says := func() {
		t.Helper()
		for _, s := range left {
			if !strings.Contains(w.console.String(), s) {
				t.Errorf("no %q in\n%s", s, w.console.String())
			}
		}
	}
	// neither card is there: the other one cannot sign
	delete(w.plugged, "101")
	delete(w.plugged, "202")
	if msg := w.refusedWithNoTrace(cvIn{label: "A"}, ceremony.ReasonRootAbsent); !strings.Contains(msg, "the root card root-b") {
		t.Error(msg)
	}
	says()
	if len(w.asked) != 0 {
		t.Errorf("a PIN was asked: %v", w.asked)
	}
	// one is revoked already, and the last one is lost after it
	w.plugged["202"] = true
	if _, err := w.revoke(cvIn{label: "A"}); err != nil {
		t.Fatal(err)
	}
	if msg := w.refusedWithNoTrace(cvIn{label: "B", at: w.born.AddDate(0, 3, 0)}, ceremony.ReasonLastRoot); !strings.Contains(msg, "revoke does nothing") {
		t.Error(msg)
	}
	says()
	if len(w.opens) != 0 {
		t.Errorf("a card was opened: %v", w.opens)
	}
}

// Nothing is written, no card is opened and no PIN is asked when a stored file is not the one that the birth of the key made.
func cvNotOfTheBirth(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	other := companytest.New(t) // another company with the same labels
	other.Birth("A", "B")
	good, removal := w.revocationOf("A", openpgp.Compromised), w.removalOf("A")
	flip := func(data []byte, at int) []byte {
		out := bytes.Clone(data)
		if out[at] == 'A' {
			out[at] = 'B'
		} else {
			out[at] = 'A'
		}
		return out
	}
	for name, x := range map[string]struct {
		in   cvIn
		code string
	}{
		"no revocation":                          {cvIn{revocation: []byte("x")}, ceremony.ReasonRevocationInvalid},
		"the removal in place of it":             {cvIn{revocation: removal}, ceremony.ReasonRevocationInvalid},
		"a changed revocation":                   {cvIn{revocation: flip(good, len(good)/2)}, ceremony.ReasonRevocationInvalid},
		"the revocation of the other key":        {cvIn{revocation: w.revocationOf("B", openpgp.Compromised)}, ceremony.ReasonRevocationMismatch},
		"the revocation of another company":      {cvIn{revocation: other.Outside(other.Root("A").OpenPGPFingerprint + ".compromised.asc")}, ceremony.ReasonRevocationMismatch},
		"the other reason":                       {cvIn{revocation: w.revocationOf("A", openpgp.Superseded)}, ceremony.ReasonRevocationMismatch},
		"no removal":                             {cvIn{removal: []byte("x")}, ceremony.ReasonRevocationInvalid},
		"the revocation in place of it":          {cvIn{removal: good}, ceremony.ReasonRevocationInvalid},
		"a changed removal":                      {cvIn{removal: flip(removal, len(removal)-10)}, ceremony.ReasonRevocationInvalid},
		"a removal with a line feed":             {cvIn{removal: append(bytes.Clone(removal), '\n')}, ceremony.ReasonRevocationInvalid},
		"the removal of the key that stays":      {cvIn{removal: w.removalOf("B")}, ceremony.ReasonRevocationMismatch},
		"the removal of another company":         {cvIn{removal: other.Outside(other.Root("A").X509SPKISHA256 + ".removal.jws")}, ceremony.ReasonRevocationInvalid},
		"a label that the company does not have": {cvIn{label: "C", revocation: good, removal: removal}, ceremony.ReasonNoBornKey},
	} {
		t.Run(name, func(t *testing.T) {
			if x.in.label == "" {
				x.in.label = "A"
			}
			w.t = t
			w.refusedWithNoTrace(x.in, x.code)
			if len(w.opens) != 0 || len(w.asked) != 0 {
				t.Errorf("opened %v, asked %v", w.opens, w.asked)
			}
		})
	}
}

// A root.json with another digest does not make another file pass: the history does not hold then.
func cvAnotherDigest(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	good, removal := w.revocationOf("A", openpgp.Compromised), w.removalOf("A")
	path := filepath.Join(w.dir, "roots", "A", files.RootJSONFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r := w.root("A")
	for _, digest := range []string{r.Revocations["compromised"], r.RemovalSHA256} {
		if err := os.WriteFile(path, bytes.Replace(data, []byte(digest), []byte(strings.Repeat("a", 64)), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		w.refusedWithNoTrace(cvIn{label: "A", revocation: good, removal: removal}, ceremony.ReasonHistory)
	}
}

func cvWrongPIN(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	w.pin["202"] = cpPINA
	w.refusedWithNoTrace(cvIn{label: "A"}, ceremony.ReasonWrongPIN)
	if len(w.asked) != 1 || w.touch != 0 {
		t.Errorf("asked %v, %d touches", w.asked, w.touch)
	}
	// two tries are left: the PIN is not asked for again
	w.pin["202"] = cpPINB
	w.refusedWithNoTrace(cvIn{label: "A"}, ceremony.ReasonPINTriesLow)
	if len(w.asked) != 0 {
		t.Errorf("asked %v", w.asked)
	}
}

func cvRefusals(t *testing.T, k *cvKit) {
	for name, x := range map[string]struct {
		set   func(w *cwW)
		in    cvIn
		code  string
		asked int
	}{
		"the other card is not there": {func(w *cwW) { delete(w.plugged, "202") }, cvIn{}, ceremony.ReasonRootAbsent, 0},
		"another pin is typed":        {nil, cvIn{typed: "00000000"}, ceremony.ErrNotConfirmed.Error(), 0},
		"nothing is typed":            {nil, cvIn{in: strings.NewReader("")}, ceremony.ErrNotConfirmed.Error(), 0},
		"no terminal":                 {nil, cvIn{noTerminal: true}, ceremony.ErrNotConfirmed.Error(), 0},
		"a clock before the list":     {nil, cvIn{at: aoClock.Add(-time.Hour)}, ceremony.ReasonClockBehind, 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := k.bundle(t)
			if x.set != nil {
				x.set(w)
			}
			x.in.label = "A"
			w.refusedWithNoTrace(x.in, x.code)
			if len(w.asked) != x.asked || w.touch != 0 {
				t.Errorf("asked %v, %d touches", w.asked, w.touch)
			}
			w.clean(1)
		})
	}
	t.Run("nobody touches", func(t *testing.T) {
		w := k.bundle(t)
		w.noTouch = 1
		before := rvkFiles(t, w.dir)
		_, err := w.revoke(cvIn{label: "A"})
		if err == nil || !strings.Contains(err.Error(), "did not sign the new root list") || !strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("%v", err)
		}
		if !maps.Equal(before, rvkFiles(t, w.dir)) {
			t.Error("the bundle changed")
		}
		w.noTouch = 0
		w.cards["202"].Touch()
		if _, err := w.revoke(cvIn{label: "A"}); err != nil {
			t.Fatalf("again: %v", err)
		}
		w.clean(2)
	})
}

// cvReader gives its line only after it did something: the bundle changes while revoke waits for the person.
type cvReader struct {
	line io.Reader
	do   func()
}

func (r *cvReader) Read(p []byte) (int, error) {
	if r.do != nil {
		r.do()
		r.do = nil
	}
	return r.line.Read(p)
}

func cvChangesMeanwhile(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	copied := filepath.Join(w.dir, "roots", "A", files.RootJSONFile)
	data, err := os.ReadFile(copied)
	if err != nil {
		t.Fatal(err)
	}
	in := &cvReader{line: strings.NewReader(w.root("A").X509SPKISHA256[:8] + "\n"), do: func() { _ = os.WriteFile(copied, append(data, ' '), 0o600) }}
	if _, err := w.revoke(cvIn{label: "A", in: in}); cvCode(err) != ceremony.ReasonHistory {
		t.Errorf("%v", err)
	}
	if got := crunNames(t, w.dir, "trust"); len(got) != 4 || w.touch != 0 {
		t.Errorf("%v, %d touches", got, w.touch)
	}
}

// leftByRevoke is the end of a key that stopped in the bundle, as a caller that only reads finds it. It changes no file.
func (w *cwW) leftByRevoke() *ceremony.StoppedRevoke {
	w.t.Helper()
	before := rvkFiles(w.t, w.dir)
	bundle := pfOpen(w.t, w.dir)
	defer func() { _ = (&fsx.Writer{FS: bundle}).Close() }()
	_, _, left := ceremony.LeftByRevoke(context.Background(), bundle)
	if !maps.Equal(before, rvkFiles(w.t, w.dir)) {
		w.t.Error("a look at the bundle changed it")
	}
	return left
}

// After a stop at any write the same command ends the revocation, and a set that stands is not signed a second time.
func cvStops(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	gone := errors.New("test: the disk is gone")
	dry := &qsFSState{kind: "write", err: gone}
	if _, err := w.revoke(cvIn{label: "A", fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }}); err != nil {
		t.Fatal(err)
	}
	writes := 0
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes++
		}
	}
	seen := map[string]int{}
	for i := range writes {
		t.Run(strconv.Itoa(i+1), func(t *testing.T) {
			w := k.bundle(t)
			st := &qsFSState{kind: "write", at: i + 1, err: gone}
			_, err := w.revoke(cvIn{label: "A", fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }})
			if err == nil {
				t.Fatal("the write failed and the run did not say so")
			}
			names := strings.Join(crunNames(t, w.dir, "history", "trust"), " ")
			set, record := strings.Contains(names, "trust/2-"), strings.Contains(names, "-revoke/record.json")
			if record && !set {
				t.Fatalf("a record with no set: %s", names)
			}
			// the set of a key without a CRL is the same for both reasons, and nothing in it says which one it was
			both := []openpgp.Reason{openpgp.Compromised, openpgp.Superseded}
			if left := w.leftByRevoke(); (left != nil) != (set && !record) || left != nil && (left.Label != "A" || !slices.Equal(left.Reasons, both)) {
				t.Errorf("read as %+v, with a set %v and a record %v", left, set, record)
			}
			at := w.born.AddDate(0, 2, 1)
			_, err = w.revoke(cvIn{label: "A", at: at})
			switch {
			case record:
				seen["the record stands"]++
				if cvCode(err) != ceremony.ReasonKeyRevoked {
					t.Errorf("after a record: %v", err)
				}
			case err != nil:
				t.Fatalf("the second run: %v", err)
			case set:
				seen["the set stands"]++
				if len(w.opens) != 0 || w.touch != 0 || !strings.Contains(w.console.String(), "a run of this command stopped before its record") {
					t.Errorf("the set stood: opened %v, %d touches\n%s", w.opens, w.touch, w.console.String())
				}
			default:
				seen["nothing stands"]++
				if w.touch != 1 {
					t.Errorf("%d touches", w.touch)
				}
			}
			w.clean(2)
		})
	}
	if len(seen) != 3 {
		t.Errorf("the stops of the sweep: %v", seen)
	}
}

// A set that stands with no record is taken only when this revocation makes it.
func cvAnotherSetStands(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	gone := errors.New("test: the disk is gone")
	dry := &qsFSState{kind: "write", err: gone}
	// a revoke of B that stopped right after its set
	stop := 0
	if _, err := w.revoke(cvIn{label: "B", fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }}); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			n++
			if strings.HasPrefix(op, "write rename trust/2-") {
				stop = n + 1
			}
		}
	}
	w = k.bundle(t)
	st := &qsFSState{kind: "write", at: stop + 1, err: gone}
	if _, err := w.revoke(cvIn{label: "B", fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }}); err == nil {
		t.Fatal("no stop")
	}
	// the revoke of the other key does not take it
	if msg := w.refusedWithNoTrace(cvIn{label: "A", at: w.born.AddDate(0, 2, 1)}, ceremony.ReasonSetStands); !strings.Contains(msg, "trust/2-") {
		t.Error(msg)
	}
	if left := w.leftByRevoke(); left == nil || left.Label != "B" {
		t.Errorf("read as %+v", left)
	}
	// a changed file in it is not taken either
	names := crunNames(t, w.dir, "trust")
	i := slices.IndexFunc(names, func(n string) bool { return strings.HasPrefix(n, "trust/2-") && strings.HasSuffix(n, "/keyring.gpg") })
	if i < 0 {
		t.Fatalf("the set does not stand: %v", names)
	}
	path := filepath.Join(w.dir, names[i])
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(bytes.Clone(data), 0), 0o600); err != nil {
		t.Fatal(err)
	}
	w.refusedWithNoTrace(cvIn{label: "B", at: w.born.AddDate(0, 2, 1)}, ceremony.ReasonSetStands)
	if left := w.leftByRevoke(); left != nil {
		t.Errorf("a changed set is read as %+v", left)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.revoke(cvIn{label: "B", at: w.born.AddDate(0, 2, 1)}); err != nil {
		t.Fatal(err)
	}
	w.clean(2)
}

func cvOpenAttempt(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	w.noTouch = 1
	if _, err := w.renew(w.born.AddDate(0, 10, 0), "", ""); err == nil {
		t.Fatal("no stop")
	}
	w.noTouch = 0
	w.refusedWithNoTrace(cvIn{label: "A", at: w.born.AddDate(0, 10, 1)}, ceremony.ReasonAttemptOpen)
}

func cvSuperseded(t *testing.T, k *cvKit) {
	w := k.bundle(t)
	done, err := w.revoke(cvIn{label: "A", reason: openpgp.Superseded})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ceremony.SupersededWarning {
		if !strings.Contains(w.console.String(), s) {
			t.Errorf("no %q in\n%s", s, w.console.String())
		}
	}
	data, err := os.ReadFile(filepath.Join(w.dir, done.RecordPath))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := files.ReadRecord(data)
	if err != nil || rec.Revokes.Reason != "superseded" || !rec.RevokesCompanyKey() {
		t.Errorf("%v %+v", err, rec)
	}
}

func TestCvWhichBundleHasACompanysRoot(t *testing.T) {
	b := companytest.New(t)
	b.Write()
	if is, only, err := ceremony.IsCompanyRoot(pfOpen(t, b.Dir)); err != nil || is || only {
		t.Errorf("before the birth: %v %v %v", is, only, err)
	}
	b.Birth("A", "B")
	if is, only, err := ceremony.IsCompanyRoot(pfOpen(t, b.Dir)); err != nil || !is || only {
		t.Errorf("after the birth: %v %v %v", is, only, err)
	}
	c := companytest.New(t)
	c.CertificateOnly = true
	c.Birth("A", "B")
	if is, only, err := ceremony.IsCompanyRoot(pfOpen(t, c.Dir)); err != nil || !is || !only {
		t.Errorf("a certificate root: %v %v %v", is, only, err)
	}
}
