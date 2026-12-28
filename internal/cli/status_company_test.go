//go:build linux

package cli

import (
	"fmt"
	"strings"
	"testing"
)

// status of a company's bundle through the command: before the birth, after it, when the root list is near its end, as
// a JSON object, and after the renewal.
func TestStatusOfACompanyRootThroughTheCommand(t *testing.T) {
	k := coNew(t)
	show := func(code ExitCode, want ...string) string {
		t.Helper()
		r := k.do(nil, "status")
		out := r.stdout + r.stderr
		if r.code != code {
			t.Errorf("(%d, want %d, %q)", int(r.code), int(code), out)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("no %q in %q", w, out)
			}
		}
		return out
	}
	object := func() map[string]any {
		t.Helper()
		return apObject(t, k.do(nil, "--output", "json", "status").stdout)
	}

	path, digest := k.plan()
	before := show(ExitOK, "no root of this company is made yet", "ritueel: warning: company-root-not-made")
	if strings.Contains(before, "nothing is due") {
		t.Error("a root that is not made has nothing due")
	}
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	born := k.m.k.c.now
	k.m.k.c.now = born.AddDate(0, 1, 0)
	show(ExitOK, "root key A, on the card root-a: X.509 pin ", "root key B, on the card root-b", "root list: sequence 1, trust set trust/1-",
		"card of the year: root-a (key A)", "the next renewal is due from ", "history: 1 ceremony records", nothingDueLine)
	obj := object()
	roots, _ := obj["roots"].([]any)
	if obj["outcome"] != "done" || len(roots) != 2 || fmt.Sprint(obj["findings"]) != "[]" || fmt.Sprint(obj["warnings"]) != "[]" {
		t.Fatalf("%v", obj)
	}
	if a := roots[0].(map[string]any); a["label"] != "A" || a["store"] != "piv" || a["x509_spki_sha256"] == "" || a["openpgp_fingerprint"] == "" || a["not_after"] == "" {
		t.Errorf("%v", a)
	}

	// 10 months after the birth the renewal is due, and no finding says so yet
	k.m.k.c.now = born.AddDate(0, 10, 0)
	if out := show(ExitOK, "a renewal is due from ", "the root list", "ritueel apply --plan-only", "ritueel: warning: renewal-due"); strings.Contains(out, nothingDueLine) {
		t.Error("nothing is due, and a renewal is")
	}

	// about 45 days before the list ends
	k.m.k.c.now = born.AddDate(0, 11, 15)
	show(ExitNotice, "notice: root-list root-list-ends: the root list ends on ", "ritueel apply --plan-only shows what the renewal takes")
	obj = object()
	list, _ := obj["findings"].([]any)
	if len(list) != 1 || obj["outcome"] != "notice" {
		t.Fatalf("%v", obj)
	}
	if f := list[0].(map[string]any); f["kind"] != "root-list" || f["name"] != "root-list-ends" || f["object"] != "root-list" || f["expires_at"] == nil || f["days_left"] == nil {
		t.Errorf("%v", f)
	}

	renewal, sum := k.plan()
	if r := k.do(crTerm(rcaPIN), "apply", renewal, "--confirm", sum); r.code != ExitOK {
		t.Fatalf("the renewal: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	k.m.k.c.now = k.m.k.c.now.Add(1e9)
	show(ExitOK, "root list: sequence 2, trust set trust/2-", "card of the year: root-b (key B)", nothingDueLine)
}
