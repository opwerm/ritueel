package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

func mkStatus(t *testing.T, b *severaltest.Bundle, now time.Time, args ...string) (cli.ExitCode, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), append([]string{"status", "--dir", b.Dir}, args...), cli.Env{
		Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr,
		Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"}, Now: func() time.Time { return now },
	})
	return code, stdout.String() + stderr.String()
}

func mkWant(t *testing.T, out string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Errorf("no %q in:\n%s", p, out)
		}
	}
}

func TestStatusListsTheMainKeysWhatIsDueAndTheRetirement(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Bind("A", "sign", "signing", severaltest.Adopted.Add(time.Hour))
	b.Birth()
	now := severaltest.Born.AddDate(0, 1, 0)
	code, out := mkStatus(t, b, now)
	if code != cli.ExitOK {
		t.Errorf("exit %d", code)
	}
	mkWant(t, out,
		"key A: adopted, software key in a key file, fingerprint "+b.Fingerprint("A"),
		"key B: published, the active key, key on a root card without a name, row 2, as the bundle says, fingerprint "+b.Fingerprint("B"),
		"key C: standby, key on a root card without a name",
		"due under key B: a subkey to sign; no live one is bound under it\n",
		"due under key B: a subkey to authenticate; no live one is bound under it\n",
		"due under key B: a new encryption key; the one under an earlier key is not taken over\n",
		"retirement of key A: the overlap ends 2026-09-01T10:00:00Z; no live binding under key B yet for: sign, authenticate, encrypt; it may not retire yet\n",
		"the birth of new main keys",
	)
	if strings.Contains(out, "nothing is due") {
		t.Errorf("something is due:\n%s", out)
	}

	_, out = mkStatus(t, b, now, "--output", "json")
	var got struct {
		Roots []cli.RootRef      `json:"roots"`
		Due   *cli.DueRef        `json:"due_under_published"`
		Ret   *cli.RetirementRef `json:"retirement"`
	}
	if err := json.Unmarshal([]byte(out[:strings.LastIndex(out, "}")+1]), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	if len(got.Roots) != 3 || got.Roots[0].Role != "adopted" || got.Roots[0].Active || got.Roots[0].Store != "software" || got.Roots[0].Card != nil ||
		got.Roots[1].Role != "published" || !got.Roots[1].Active || got.Roots[1].Store != "piv" || got.Roots[1].Card == nil || got.Roots[1].Card.Row != 2 || got.Roots[1].NotAfter == "" ||
		got.Roots[2].Role != "standby" || got.Due == nil || got.Due.Label != "B" || len(got.Due.Capabilities) != 3 || !got.Due.Encryption || got.Ret == nil || got.Ret.OverlapOver || len(got.Ret.Missing) != 3 {
		t.Errorf("%+v %+v %+v", got.Roots, got.Due, got.Ret)
	}

	b.Bind("B", "sign", "signing", now.Add(-3*time.Hour))
	b.Bind("B", "authenticate", "ssh", now.Add(-2*time.Hour))
	b.Bind("B", "encrypt", "", now.Add(-time.Hour))
	_, out = mkStatus(t, b, severaltest.Born.AddDate(0, 7, 0))
	mkWant(t, out, "retirement of key A: the overlap ended 2026-09-01T10:00:00Z; sign, authenticate and encrypt each have a live binding under key B; it may retire\n"+
		"  ritueel revoke A --reason superseded --key-dir DIR ends it; DIR is the key directory of its adoption\n")
	if strings.Contains(out, "due under key") {
		t.Errorf("nothing is due under B:\n%s", out)
	}
}

func TestStatusNamesTheEndOfThePublishedKeyAsSuch(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	_, out := mkStatus(t, b, severaltest.Adopted.AddDate(2, 11, 20))
	mkWant(t, out, "root key-ends: the published key ends on 2029-01-02T10:00:00Z")
}
