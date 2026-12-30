package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/status"
)

// The commands that read the bundle of a person who had no key before (record 0027).

func neRun(t *testing.T, b *severaltest.Bundle, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), append([]string{"--dir", b.Dir}, args...), Env{
		Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr, Build: testBuild,
		Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0) }, Terminal: noTerminal{t},
	})
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// neWords fails the test when a text speaks to a person who had no key before of an adopted or an old key, or of a key file.
func neWords(t testing.TB, what, text string) {
	t.Helper()
	for _, s := range []string{"adopted key", "adoption of a key", "adoption of the key", "adopts a key", "old key", "key directory", "key file", "--key-dir"} {
		if strings.Contains(text, s) {
			t.Errorf("%s: the words say %q:\n%s", what, s, text)
		}
	}
}

// The words of status that no simulated card brings about.
func TestTheWordsOfStatusForAPersonWithNoKeyBefore(t *testing.T) {
	r := &status.Result{NoEarlierKey: true, Closed: []status.Closed{{Ceremony: "x", Reason: "y", Set: "1-abc", Birth: true}},
		Findings: []status.Finding{{Level: status.Critical, Kind: status.KindRoot, Name: status.NameKeyUnverified}, {Level: status.Critical, Kind: status.KindRoot, Name: status.NameClockBefore}},
		Info:     []status.Info{{Code: status.InfoNoAdoption}}}
	text := statusText(r)
	neWords(t, "status", text)
	for _, want := range []string{"the files of the main keys could not be read", "before the birth of the main keys", "holds no main key yet"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	// every other person reads what they read before
	r.NoEarlierKey = false
	text = statusText(r)
	for _, want := range []string{"also not a certificate of the adopted key", "the files of the adopted key could not be read", "before the adoption of the key", "no completed adoption of a key yet"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
}

func TestABundleWithNoEarlierKeyIsReadAndItsKeysAreRevoked(t *testing.T) {
	b := severaltest.New(t)
	b.FirstBirth(nil)
	before := rvSnapshot(t, b.Dir)
	if res := neRun(t, b, "check", "history"); res.code != ExitOK {
		t.Errorf("check history: exit %d: %s%s", res.code, res.stdout, res.stderr)
	}
	res := neRun(t, b, "status")
	if res.code != ExitOK {
		t.Errorf("status: exit %d: %s", res.code, res.stderr)
	}
	for _, want := range []string{
		"key B: published, the active key, key on the root card " + severaltest.Serial, "key C: standby, key on the root card",
		"due under key B: a subkey to sign", "due under key B: an encryption key\n",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("status: no %q in:\n%s", want, res.stdout)
		}
	}
	for _, not := range []string{"adopt", "retirement", "restore", "earlier key"} {
		if strings.Contains(res.stdout, not) {
			t.Errorf("status says %q:\n%s", not, res.stdout)
		}
	}
	rvUnchanged(t, b, before)

	// the published key is lost: the standby takes over, and the words name no adopted key
	res = rvRun(t, b, rvTyped(b, "B"), true, rvArgs(t, b, "B", openpgp.Compromised)...)
	if res.code != ExitOK || !strings.Contains(res.stderr, "the published key is key C") ||
		!strings.Contains(res.stderr, "give key C role: published with replaces: none, keep its card and user_ids") ||
		strings.Contains(res.stderr, "overlap_until") || strings.Contains(res.stderr, "adopted key") {
		t.Fatalf("revoke B: exit %d:\n%s", res.code, res.stderr)
	}
	if st := rvState(t, b); st.Label != "C" || !st.NoEarlierKey || !st.StandbyDue() {
		t.Errorf("after the revoke of B: %+v", st.MainKeys)
	}
	res = rvRun(t, b, rvTyped(b, "C"), true, rvArgs(t, b, "C", openpgp.Compromised)...)
	if res.code != ExitOK || !strings.Contains(res.stderr, "there is no other main key: this bundle started with no earlier key") {
		t.Fatalf("revoke C: exit %d:\n%s", res.code, res.stderr)
	}
	if res = neRun(t, b, "check", "history"); res.code != ExitOK {
		t.Errorf("check history at the end: exit %d: %s%s", res.code, res.stdout, res.stderr)
	}
}
