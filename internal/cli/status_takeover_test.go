package cli

import (
	"context"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/status"
)

func TestTheWordsAndMembersOfStatusAfterATakeover(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.RevokeKey("B", openpgp.Compromised)
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	r, err := status.Run(context.Background(), fsys, severaltest.Born.AddDate(0, 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	text := statusText(r)
	for _, want := range []string{
		"key B: former, ", "  revoked: compromised\n", "key C: published, the active key, ", "due under key C: a new standby key\n",
		"a new standby is due", "the certificate of the former key B, which was published, is revoked",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	var res Result
	mainKeyRefs(r, &res)
	if len(res.Roots) != 3 || res.Roots[1].Role != "former" || res.Roots[1].Revoked != "compromised" || !res.Roots[2].Active ||
		res.DueUnderPublished == nil || !res.DueUnderPublished.Standby {
		t.Errorf("%+v %+v", res.Roots, res.DueUnderPublished)
	}

	// The standby that took over is revoked too: status says that nothing can be bound, and asks for no binding.
	b.RevokeKey("C", openpgp.Compromised)
	if r, err = status.Run(context.Background(), fsys, severaltest.Born.AddDate(0, 1, 0)); err != nil {
		t.Fatal(err)
	}
	text = statusText(r)
	for _, want := range []string{
		"the published key B is revoked: nothing can be bound under it\n",
		"key B: published, revoked, so no key is active, ",
		"  it was the published key after a takeover, before it was revoked\n",
		"retirement of key A: the overlap ends 2026-09-01T10:00:00Z; key B is revoked, so it has no live binding; key A may not retire\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	for _, no := range []string{"due under key", "the active key", " yet for:", "not retire yet"} {
		if strings.Contains(text, no) {
			t.Errorf("%q stands in:\n%s", no, text)
		}
	}
	res = Result{}
	mainKeyRefs(r, &res)
	if r.Due != nil || slices.ContainsFunc(res.Roots, func(k RootRef) bool { return k.Active }) {
		t.Errorf("after both keys are revoked: %+v %+v", r.Due, res.Roots)
	}
	// The words of a former key hold also when the published key is revoked itself, and nothing can change that.
	if words := findingWords(status.Finding{Name: status.NameFormerKeyRevoked}); words != "the certificate of a former key, which was published, is revoked, and not everything is bound under the published key" {
		t.Errorf("the words of a former key: %s", words)
	}
}
