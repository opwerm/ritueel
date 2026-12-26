package history_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// rvBorn is a bundle of an adoption and a birth, with the switch on.
func rvBorn(t *testing.T) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	return b
}

// rvFindings are the findings of the bundle that fail it, as one text.
func rvFindings(t *testing.T, b *severaltest.Bundle) string {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	rep, err := history.Check(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	if f := rep.Failing(); len(f) > 0 {
		return fmt.Sprintf("%+v", f)
	}
	return ""
}

func TestARecordOfRevokeIsReadAndASecondOne(t *testing.T) {
	b := rvBorn(t)
	b.RevokeKey("B", openpgp.Compromised)
	if got := rvFindings(t, b); got != "" {
		t.Fatalf("a takeover: %s", got)
	}
	b.RevokeKey("C", openpgp.Superseded)
	if got := rvFindings(t, b); got != "" {
		t.Errorf("a second loss: %s", got)
	}
}

func TestAForgedRecordOfRevokeIsRefused(t *testing.T) {
	const (
		notOne  = "exactly one revocation"
		notMade = "not the one that the root.json of the key names"
		other   = "another key than the one that revokes names"
	)
	at := severaltest.Born.Add(time.Hour)
	for _, c := range []struct {
		name string
		// before changes the bundle, and edit the record.
		before func(*severaltest.Bundle)
		revoke string
		edit   func(*severaltest.Bundle, *files.Record)
		want   string
	}{
		{name: "an extra subkey beside the revocation", before: func(b *severaltest.Bundle) { b.AddSubkey("B", at) }, want: notOne},
		{name: "a change of another certificate", before: func(b *severaltest.Bundle) { b.AddSubkey("C", at) }, want: other},
		{name: "two revocations at once", before: func(b *severaltest.Bundle) { b.SetRevocation("C", openpgp.Compromised) }, want: other},
		{name: "a revocation that is not the one of the birth", before: func(b *severaltest.Bundle) {
			b.RemakeRevocation("B", openpgp.Compromised)
		}, want: notMade},
		{name: "another digest in the record", edit: func(_ *severaltest.Bundle, r *files.Record) {
			r.Revokes.RevocationSHA256 = files.Digest([]byte("x"))
		}, want: notMade},
		{name: "a part of the set", edit: func(_ *severaltest.Bundle, r *files.Record) { r.Artifacts = r.Artifacts[1:] }, want: "is not listed by the record"},
		{name: "the revocation of another key", edit: func(b *severaltest.Bundle, r *files.Record) {
			r.Revokes.Label, r.Revokes.Fingerprint = "C", b.Fingerprint("C")
			r.Applied = []any{map[string]any{"change": files.ChangeRevokeMainKey, "object": "openpgp/C"}}
		}, want: other},
		{name: "another reason", edit: func(_ *severaltest.Bundle, r *files.Record) { r.Revokes.Reason = files.ReasonSuperseded },
			want: "does not hold the reason"},
		{name: "the standby as the root while the published key stands", revoke: "C", edit: func(b *severaltest.Bundle, r *files.Record) {
			r.Root.Label, r.Root.OpenPGP = "C", b.Fingerprint("C")
		}, want: "not that of the published key"},
		{name: "a root label of another key", edit: func(_ *severaltest.Bundle, r *files.Record) { r.Root.Label = "B" },
			want: "root is not the label and the fingerprint"},
		{name: "the adopted key", edit: func(b *severaltest.Bundle, r *files.Record) {
			r.Revokes.Label, r.Revokes.Fingerprint = "A", b.Fingerprint("A")
			r.Applied = []any{map[string]any{"change": files.ChangeRevokeMainKey, "object": "openpgp/A"}}
		}, want: "born on a card"},
		{name: "another set before", edit: func(_ *severaltest.Bundle, r *files.Record) {
			r.Revokes.BaseSet = "trust/1-00000000"
		}, want: "base_set is not"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := rvBorn(t)
			if c.before != nil {
				c.before(b)
			}
			label := c.revoke
			if label == "" {
				label = "B"
			}
			var edit func(*files.Record)
			if c.edit != nil {
				edit = func(r *files.Record) { c.edit(b, r) }
			}
			b.RevokeRecord(label, openpgp.Compromised, edit)
			if got := rvFindings(t, b); !strings.Contains(got, c.want) {
				t.Errorf("no %q in the findings: %s", c.want, got)
			}
		})
	}
}

// One byte of one file of the set is changed, for each file of it.
func TestAChangedByteOfTheSetOfARevokeIsRefused(t *testing.T) {
	b := rvBorn(t)
	var listed []string
	b.RevokeRecord("B", openpgp.Compromised, func(r *files.Record) {
		for _, a := range r.Artifacts {
			listed = append(listed, a.Path)
		}
	})
	if got := rvFindings(t, b); got != "" || !slices.ContainsFunc(listed, func(p string) bool { return strings.Contains(p, "/vouches/") }) {
		t.Fatalf("before: %d files, %s", len(listed), got)
	}
	for _, p := range listed {
		path := filepath.Join(b.Dir, filepath.FromSlash(p))
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		changed := slices.Clone(data)
		changed[len(changed)/2] ^= 1
		if err := os.WriteFile(path, changed, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := rvFindings(t, b); !strings.Contains(got, p) {
			t.Errorf("%s changed: %q", p, got)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The revocation of a born key comes into a set by a record of revoke and by no other. That of the adopted key comes
// by another way, and every later set carries a revocation on.
func TestARevocationThatNoRecordOfRevokeBrings(t *testing.T) {
	const words = "only a record of revoke adds"
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	later := severaltest.Born.Add(time.Hour)
	ordinary := func(b *severaltest.Bundle, under string) { b.Bind(under, "sign", "daily", later) }
	closed := func(b *severaltest.Bundle, under string) { b.StoppedBind(under, "sign", "daily", day, later) }
	for _, c := range []struct {
		name, revoked, under string
		bring                func(*severaltest.Bundle, string)
	}{
		{"an ordinary apply brings it", "B", "C", ordinary},
		{"a closed set brings it", "B", "C", closed},
		{"the standby's, by an ordinary apply", "C", "B", ordinary},
		{"the first set holds it", "B", "", nil},
		{"the adopted key's, by an ordinary apply", "A", "B", ordinary},
		{"the adopted key's, in a closed set", "A", "B", closed},
		{"the adopted key's, in the first set", "A", "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := severaltest.New(t)
			b.Adopt()
			if c.bring == nil {
				b.SetRevocation(c.revoked, openpgp.Superseded)
				b.Birth()
			} else {
				b.Birth()
				b.SetRevocation(c.revoked, openpgp.Superseded)
				c.bring(b, c.under)
			}
			got := rvFindings(t, b)
			at := b.Fingerprint(c.revoked) + ".pgp Detail:"
			switch {
			case c.revoked != "A":
				if !strings.Contains(got, at) || !strings.Contains(got, words) {
					t.Errorf("not refused at the certificate of %s: %q", c.revoked, got)
				}
			case c.bring != nil && got != "":
				t.Errorf("findings: %s", got)
			case strings.Contains(got, words):
				t.Errorf("the adopted key is held to it: %s", got)
			}
		})
	}
}

func TestARecordOfRevokeAddsOnlyItsOwnKeyInItsOwnSet(t *testing.T) {
	later := severaltest.Born.Add(time.Hour)
	for name, then := range map[string]struct {
		key string
		do  func(*severaltest.Bundle)
	}{
		"a revoke of another key": {"C", func(b *severaltest.Bundle) {
			b.RevokeKey("B", openpgp.Compromised)
			b.SetRevocation("C", openpgp.Superseded)
			b.Bind("C", "sign", "daily", later)
		}},
		"a later revoke of the same key": {"B", func(b *severaltest.Bundle) {
			b.SetRevocation("B", openpgp.Superseded)
			b.Bind("C", "sign", "daily", later)
			b.RevokeKey("B", openpgp.Superseded)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			b := rvBorn(t)
			then.do(b)
			got := rvFindings(t, b)
			if !strings.Contains(got, b.Fingerprint(then.key)+".pgp Detail:holds a revocation of the key that the set before does not hold") {
				t.Errorf("not refused: %s", got)
			}
		})
	}
}

func TestLaterSetsCarryARevocationOn(t *testing.T) {
	b := rvBorn(t)
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	later := severaltest.Born.Add(time.Hour)
	b.StoppedBind("B", "sign", "daily", day, later)
	b.RevokeKey("B", openpgp.Compromised)
	if got := rvFindings(t, b); got != "" {
		t.Fatalf("a revoke after a closed set: %s", got)
	}
	b.Bind("C", "sign", "daily-2", later)
	b.StoppedBind("C", "sign", "daily-3", day, later.Add(time.Hour))
	if got := rvFindings(t, b); got != "" {
		t.Fatalf("later sets: %s", got)
	}
	b.RevokeKey("B", openpgp.Compromised)
	if got := rvFindings(t, b); !strings.Contains(got, "exactly one revocation") {
		t.Errorf("a second revoke of one key: %q", got)
	}
}

func TestARecordOfRevokeBeforeTheBirthIsRefused(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.RevokeKey("B", openpgp.Compromised)
	b.Birth()
	if got := rvFindings(t, b); !strings.Contains(got, "-revoke/record.json Detail:the trust set that it lists is not judged") {
		t.Errorf("findings: %q", got)
	}
}

// A record of revoke whose set is not judged says nothing that was held.
func TestARecordOfRevokeWhoseSetIsNotHeldIsRefused(t *testing.T) {
	b := rvBorn(t)
	b.RevokeRecord("B", openpgp.Compromised, func(r *files.Record) { r.PrevRecordSHA256 = files.Digest([]byte("no record")) })
	if got := rvFindings(t, b); !strings.Contains(got, "cannot be known") {
		t.Errorf("findings: %s", got)
	}
}
