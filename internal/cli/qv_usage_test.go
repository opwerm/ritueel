//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// qvAdoptWith is rcAdopt for a key of the given user IDs.
func qvAdoptWith(t *testing.T, variant int, ids []exporttest.Identity) *rcFixture {
	t.Helper()
	return sharedAdopted(t, fmt.Sprintf("qv:%d:%v", variant, ids), func(t *testing.T) *rcFixture { return qvAdoptWithReal(t, variant, ids) })
}

// qvAdoptWithReal is qvAdoptWith made in the folders of the test.
func qvAdoptWithReal(t *testing.T, variant int, ids []exporttest.Identity) *rcFixture {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{Variant: variant, Identities: ids, Subkeys: exporttest.EncryptionAndSigning})
	dir := qtBundle(t, k.Fingerprint)
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	keys := apKeys(t)
	r := adRun(t, nil, "--dir", dir, "apply", plan, "--import", file, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
	if r.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q)", int(r.code), r.stderr)
	}
	return &rcFixture{bundle: dir, keys: keys, fingerprint: k.Fingerprint, secret: qtSecret(t, k.File)}
}

// The user IDs that an adoption accepts and that are still not plain text: letters beyond ASCII, quotes and a backslash, and one that is long.
func qvHostileKey(t *testing.T, fx *rcFixture) {
	hx := qvAdoptWith(t, 11, []exporttest.Identity{
		{Name: "Quokk\u00e1 \u0422\u0435\u0441\u0442 \"quoted\" back\\slash \u00e9\u4e2d\u6587", Email: "quokka@example.org"},
		{Name: strings.Repeat("Long ", 380), Email: "long@example.org"},
	})
	c := qvNew(t, hx)
	s := c.status(qvAdopted.Add(24 * time.Hour))
	if s.Code != 0 {
		t.Fatalf("(%d) %v", s.Code, s.names())
	}
	for _, want := range []string{`user ID: Quokk\u00e1 \u0422\u0435\u0441\u0442 "quoted" back\slash \u00e9\u4e2d\u6587 <quokka@example.org>` + "\n"} {
		if !strings.Contains(s.text.stdout, want) {
			t.Errorf("the text lacks %q:\n%.600s", want, s.text.stdout)
		}
	}
	if strings.Count(s.text.stdout, "  user ID: ") < 2 || strings.Contains(s.json.stdout, "Long") || strings.Contains(s.json.stdout, "Quokk") {
		t.Errorf("user IDs in the object or missing in the text")
	}
	// the facts of the object are the facts of the verified state and nothing else
	if len(s.Roots) != 1 || s.Roots[0]["openpgp_fingerprint"] != hx.fingerprint {
		t.Errorf("%v", s.Roots)
	}
}

// Usage: every form of the arguments, the flags before and after the word, twice, missing and unopenable.
func qvUsage(t *testing.T, fx *rcFixture) {
	c := qvNew(t, fx)
	b := c.bundle
	for _, a := range []string{"cards", "keys", "certs", "ceremonies"} {
		for _, args := range [][]string{{"--dir", b, "status", a}, {"status", a, "--dir", b}, {"status", "--dir", b, "--", a}, {"status", "--dir", "/nonexistent", a}, {"--output", "json", "status", a, "--dir", b}} {
			r := c.run(qvLate, args...)
			if r.code != ExitUsage || !strings.Contains(r.stderr, "status "+a+" is proposed and not built; status takes no argument now") || r.stdout != "" && !strings.Contains(r.stdout, `"outcome":"usage"`) {
				t.Errorf("%q: (%d) %q %q", args, int(r.code), r.stderr, r.stdout)
			}
		}
	}
	for _, a := range [][]string{{"other"}, {"Cards"}, {"cards "}, {""}, {"cards", "keys"}, {"x", "cards"}, {"-"}, {"../.."}, {"status"}} {
		r := c.run(qvLate, append([]string{"--dir", b, "status"}, a...)...)
		want := "status takes no argument; the bundle folder is given with --dir"
		if a[0] == "cards" {
			want = "status cards is proposed and not built"
		}
		if r.code != ExitUsage || !strings.Contains(r.stderr, want) || r.stdout != "" {
			t.Errorf("%q: (%d) %q", a, int(r.code), r.stderr)
		}
	}
	// the object of a usage error: an error, no findings, no roots, the word usage
	r := c.run(qvLate, "--dir", b, "--output", "json", "status", "cards")
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.stdout), &obj); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"findings", "roots", "reasons"} {
		if _, has := obj[m]; has {
			t.Errorf("a usage error has %s", m)
		}
	}
	if string(obj["outcome"]) != `"usage"` || string(obj["exit_code"]) != "2" || obj["error"] == nil {
		t.Errorf("%s", r.stdout)
	}
	// no flag of the key directory or of a passphrase: status reads the bundle only
	for _, args := range [][]string{{"--key-dir", "/x"}, {"--passphrase-fd", "3"}, {"--confirm", "x"}, {"--import", "x"}, {"--accept-not-run", "3"}, {"--expect-last", "x"}} {
		r := c.run(qvLate, append([]string{"--dir", b, "status"}, args...)...)
		if r.code != ExitUsage || r.stdout != "" {
			t.Errorf("%q: (%d) %q", args, int(r.code), r.stderr)
		}
	}
	// the flags: before the word, after it, twice (the last one stands), with an equals sign
	want := c.status(qvLate)
	for _, args := range [][]string{
		{"status", "--dir", b, "--output", "json"}, {"--dir", b, "status", "--output", "json"}, {"--output=json", "--dir=" + b, "status"},
		{"--dir", "/nonexistent", "--dir", b, "--output", "text", "--output", "json", "status"}, {"status", "--dir", "/nonexistent", "--dir", b, "--output", "json"},
	} {
		r := c.run(qvLate, args...)
		if r.stdout != want.json.stdout || r.code != ExitNotice {
			t.Errorf("%q: (%d) %q", args, int(r.code), r.stdout)
		}
	}
	if r := c.run(qvLate, "--dir", b, "--dir", "/nonexistent", "status"); r.code != ExitFailure {
		t.Errorf("the last --dir stands: (%d)", int(r.code))
	}
	for _, v := range []string{"xml", "JSON", "", "yaml"} {
		if r := c.run(qvLate, "--dir", b, "--output", v, "status"); r.code != ExitUsage && v != "" {
			t.Errorf("--output %q: (%d)", v, int(r.code))
		}
	}
	// a folder that cannot be opened is a failure, with a message and no findings; a file, a missing folder, a folder with no right to enter
	for name, dir := range map[string]string{"missing": c.path("nowhere"), "a file": c.path("ritueel.yaml")} {
		r := c.run(qvLate, "--dir", dir, "--output", "json", "status")
		var o map[string]json.RawMessage
		if err := json.Unmarshal([]byte(r.stdout), &o); err != nil {
			t.Fatal(err)
		}
		if r.code != ExitFailure || o["findings"] != nil || o["error"] == nil || string(o["outcome"]) != `"failed"` {
			t.Errorf("%s: (%d) %s %s", name, int(r.code), r.stdout, r.stderr)
		}
	}
	// with no --dir: the current folder when it holds ritueel.yaml, else a usage error that names --dir
	r = c.run(qvLate, "--output", "json", "status")
	if r.code != ExitUsage || !strings.Contains(r.stderr, "--dir") {
		t.Errorf("no --dir, no manifest: (%d) %q", int(r.code), r.stderr)
	}
	t.Chdir(c.bundle)
	r = c.runPlain(qvLate, "--output", "json", "status")
	if r.stdout != want.json.stdout {
		t.Errorf("the current folder is not read as the bundle:\n%s\n%s", r.stdout, want.json.stdout)
	}
	if err := os.Remove("ritueel.yaml"); err != nil {
		t.Fatal(err)
	}
	if r := c.runPlain(qvLate, "status"); r.code != ExitUsage {
		t.Errorf("a current folder with no manifest: (%d)", int(r.code))
	}
	// help writes nothing and reads no bundle
	if r := c.runPlain(qvLate, "--dir", "/nonexistent", "status", "--help"); r.code != ExitOK || !strings.Contains(r.stdout, "ritueel status") {
		t.Errorf("help: (%d) %q", int(r.code), r.stdout)
	}
}
