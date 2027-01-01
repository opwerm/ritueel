//go:build !offline

package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/publish"
)

// The refusals that no bundle of the other tests reaches.
func TestPublishRefusesACompanyAndATestKey(t *testing.T) {
	fault := errors.New("the disk is gone")
	for name, tc := range map[string]struct {
		err    error
		reason string
	}{
		"a company":              {bundleRefusal(fmt.Errorf("x: %w", personalstate.ErrNotPersonal)), ReasonNotPersonal},
		"no key":                 {bundleRefusal(fmt.Errorf("x: %w", personalstate.ErrNoAdoption)), ReasonNoPublicKey},
		"a history":              {bundleRefusal(&personalstate.Error{Reason: "the history is not clean"}), ReasonBundleState},
		"a test key":             {refuseToSend(&personalstate.State{Test: true}), ReasonTestKey},
		"a test key, open":       {refuseToSend(&personalstate.State{Test: true, AttemptOpen: true}), ReasonTestKey},
		"an open ceremony":       {refuseToSend(&personalstate.State{AttemptOpen: true}), ReasonOpenCeremony},
		"a fault of the disk":    {bundleRefusal(fault), ""},
		"a fault while it reads": {bundleRefusal(&personalstate.Error{Reason: "x", ReadFault: true}), ""},
	} {
		var r Refusal
		if refused := errors.As(tc.err, &r); refused != (tc.reason != "") || refused && !slices.Equal(r.Reasons, []string{tc.reason}) {
			t.Errorf("%s: %v", name, tc.err)
		}
	}
	if err := refuseToSend(&personalstate.State{}); err != nil {
		t.Errorf("a settled bundle: %v", err)
	}
}

// When a standby key is the only main key left, no file is written and no server is asked, and the words say why.
func TestAStandbyKeyAloneIsNoPublicKeyForOthers(t *testing.T) {
	p := &publishing{keys: []*publish.Key{{Label: "C", Standby: true}}}
	_, saved := p.save()
	_, added := p.addServer(t.Context())
	for what, err := range map[string]error{"--save": saved, "--add-server": added} {
		var r Refusal
		if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ReasonNoPublicKey}) {
			t.Fatalf("%s: %v", what, err)
		}
		for _, want := range []string{"is a standby key", "others do not need it before it takes over", "No file was written, and no server was asked", "ritueel keys publish --key LABEL --save FILE"} {
			if !strings.Contains(r.Msg, want) {
				t.Errorf("%s: no %q in: %s", what, want, r.Msg)
			}
		}
	}
}

func TestTheYesIsReadFromOneShortLine(t *testing.T) {
	for typed, want := range map[string]bool{
		"yes\n": true, "yes\r\n": true, "yes\nno\n": true, "yes": false, "no\nyes\n": false, "\nyes\n": false, "yes\x00\n": false,
		strings.Repeat("y", 100) + "\n": false,
	} {
		if got := readYes(strings.NewReader(typed)); got != want {
			t.Errorf("%q: %v", typed, got)
		}
	}
}
