//go:build !offline

package cli

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/publish"
)

// The command is keys publish. The word alone was never released and answers with the right name; keys alone lists keys.
func TestTheWordPublishIsBelowKeys(t *testing.T) {
	for _, args := range []string{"publish", "publish --look", "--dir /nowhere publish", "publish --save x"} {
		r := run(t, strings.Fields(args)...)
		if r.code != ExitUsage || !strings.Contains(r.stderr, "it is ritueel keys publish") {
			t.Errorf("%q: (%d, %q)", args, int(r.code), r.stderr)
		}
	}
	if r := run(t, "keys", "publish", "--help"); r.code != ExitOK || !strings.Contains(r.stdout, "--add-server") {
		t.Errorf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	if r := run(t, "keys", "--help"); !strings.Contains(r.stdout, "publish") {
		t.Errorf("%q", r.stdout)
	}
}

// What stands before the yes is all that goes out: a photograph and the signatures of other main keys too.
func TestTheQuestionNamesPhotographsAndSignaturesOfOtherKeys(t *testing.T) {
	k := &publish.Key{Label: "A", Fingerprint: strings.Repeat("a", 40), Own: &openpgp.ServedKey{Photos: 2}, Vouched: true}
	w := publishWords{keys: []*publish.Key{k}}
	got := w.question([]publish.Order{{Server: "keys.example.org", Keys: []*publish.Key{k}}})
	for _, want := range []string{"    with 2 photographs\n", "    with the signatures of your other main keys on it\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in:\n%s", want, got)
		}
	}
	k.Own.Photos, k.Vouched = 0, false
	if got := w.question([]publish.Order{{Server: "keys.example.org", Keys: []*publish.Key{k}}}); strings.Contains(got, "photograph") || strings.Contains(got, "other main keys") {
		t.Errorf("there is neither:\n%s", got)
	}
}

// Anybody can put a signature that nobody can read onto a copy, so it must not send a person to end their key.
func TestASignatureThatCannotBeReadRaisesNoAlarm(t *testing.T) {
	k := &publish.Key{Label: "A", Fingerprint: strings.Repeat("a", 40)}
	var b strings.Builder
	w := publishWords{keys: []*publish.Key{k}}
	w.differences(&b, publish.Seen{Key: k, Comparison: publish.Comparison{There: []publish.Difference{{Object: publish.MainKey, Change: publish.Unread}}}})
	if got := b.String(); strings.Contains(got, "somebody else can use your main key") || !strings.Contains(got, "Anybody can add such a part to a copy") {
		t.Errorf("%s", got)
	}
}
