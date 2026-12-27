package cli

import (
	"context"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/status"
	"ritueel.id/ritueel/internal/wanted"
)

func TestTheWordsAndMembersOfStatusWithANewStandby(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.RevokeKey("C", openpgp.Compromised)
	t.Cleanup(wanted.SetCardBornKeys(true))
	b.NewStandby(severaltest.Standby{Label: "D", By: "B"})
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	r, err := status.Run(context.Background(), fsys, severaltest.Reborn.AddDate(0, 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	text := statusText(r)
	for _, want := range []string{"key D: standby, key on the root card " + severaltest.Serial + ", row 2, as the bundle says, fingerprint " + b.Fingerprint("D")} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	for _, no := range []string{"a new standby is due", "a new standby key\n"} {
		if strings.Contains(text, no) {
			t.Errorf("%q stands in:\n%s", no, text)
		}
	}
	var res Result
	mainKeyRefs(r, &res)
	if len(res.Roots) != 4 || res.Roots[3].Label != "D" || res.Roots[3].Role != "standby" || res.Roots[3].Active || res.Roots[3].Card == nil ||
		(res.DueUnderPublished != nil && res.DueUnderPublished.Standby) {
		t.Errorf("%+v %+v", res.Roots, res.DueUnderPublished)
	}
}
