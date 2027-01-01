package calendar_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/calendar"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/status"
)

func days(t *testing.T, dates []calendar.Date) []string {
	t.Helper()
	var out []string
	for _, d := range dates {
		kind := "end"
		if d.Kind == calendar.Renewal {
			kind = "renewal"
		}
		s := kind + " " + d.At.UTC().Format(time.DateOnly)
		if !d.Files.IsZero() {
			s += " files " + d.Files.UTC().Format(time.DateOnly)
		}
		out = append(out, s)
	}
	return out
}

func person(t *testing.T) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.BindCard("B", "sign", "day-a-sign", severaltest.Card{Name: "day-a", Serial: "12345678"}, true, severaltest.Born.Add(time.Hour))
	return b
}

func company(t *testing.T) string {
	t.Helper()
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Write()
	return b.Dir
}

func state(t *testing.T, dir string, now time.Time) *status.Result {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	res, err := status.Run(context.Background(), fsys, now)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestReadTakesTheDatesOfStatus(t *testing.T) {
	now := severaltest.Born.Add(48 * time.Hour)
	gpg, co := person(t).Dir, company(t)

	dates, unread, err := calendar.Read(context.Background(), []string{gpg, co}, now)
	if err != nil || len(unread) != 0 {
		t.Fatalf("Read: %v, not read %+v", err, unread)
	}
	got := days(t, dates)
	want := func(s string) {
		t.Helper()
		if !slices.Contains(got, s) {
			t.Errorf("no %q in %q", s, got)
		}
	}
	// a company: the end of the root list and of each key, and the renewal as status has it
	st := state(t, co, now).Company.State
	want("end " + st.ListEnd.UTC().Format(time.DateOnly))
	for _, k := range st.Keys {
		want("end " + k.CertificateEnd.UTC().Format(time.DateOnly))
	}
	want("renewal " + st.RenewalFrom.UTC().Format(time.DateOnly) + " files " + st.First.UTC().Format(time.DateOnly))
	// a person: the main keys and the day-to-day key. The day of the renewal of a whole bundle of a person is held
	// by the tests of package app, which make one.
	res := state(t, gpg, now)
	for _, k := range res.MainKeys {
		if !k.Revoked && k.HasEnd && !k.End.Before(now) {
			want("end " + k.End.UTC().Format(time.DateOnly))
		}
		for _, s := range k.Subkeys {
			if !s.Revoked && s.HasEnd {
				want("end " + s.End.UTC().Format(time.DateOnly))
			}
		}
	}
	// each day once
	if n := len(slices.Compact(slices.Sorted(slices.Values(got)))); n != len(got) {
		t.Errorf("a day stands twice: %q", got)
	}
}

// The first day on which a replaced root key can end is in the file, the day after the one that ritueel.yaml names, until
// it has passed: from then on status says it.
func TestTheDayOnWhichARootKeyEndsIsInTheFile(t *testing.T) {
	b := companytest.New(t)
	b.Files["ritueel.yaml"] = []byte("version: 1\nname: Example Co\nrelease_address: release@example.com\npolicy:\n  stores: [piv]\n  min_firmware: 5.7.0\n" +
		"  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\nroot_keys:\n  - {label: A, card: root-1}\n  - {label: B, card: root-2}\n" +
		"  - {label: C, card: added-c, replaces: A, overlap_until: \"2027-12-01\"}\n")
	b.Birth("A", "B")
	b.Add("C", "A", companytest.Addition{Replaces: "A", Until: "2027-12-01"})
	for at, want := range map[string]bool{"2027-11-01": true, "2027-12-02": true, "2027-12-03": false} {
		now, err := time.Parse(time.DateOnly, at)
		if err != nil {
			t.Fatal(err)
		}
		dates, unread, err := calendar.Read(context.Background(), []string{b.Dir}, now)
		if err != nil || len(unread) != 0 {
			t.Fatalf("Read: %v, not read %+v", err, unread)
		}
		if got := days(t, dates); slices.Contains(got, "end 2027-12-02") != want || slices.Contains(got, "end 2027-12-01") {
			t.Errorf("on %s: %q", at, got)
		}
	}
}

// A person's new pair of main keys (record 0035): the day after the overlap stands beside the ends of both published keys, until it has
// passed. Once the replaced key is ended, its day is gone.
func TestTheDayOnWhichAReplacedMainKeyEndsIsInTheFile(t *testing.T) {
	b := severaltest.New(t)
	b.FirstBirth(nil)
	b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "B"})
	b.BindCard("D", "sign", "day-a-sign", severaltest.Card{Name: "day-a", Serial: "12345678"}, true, severaltest.Reborn.Add(time.Hour))
	const first = "end 2026-09-01" // the day after severaltest.Until
	read := func(at time.Time) []string {
		t.Helper()
		dates, unread, err := calendar.Read(context.Background(), []string{b.Dir}, at)
		if err != nil || len(unread) != 0 {
			t.Fatalf("Read: %v, not read %+v", err, unread)
		}
		return days(t, dates)
	}
	at := severaltest.Reborn.AddDate(0, 0, 2)
	got := read(at)
	if !slices.Contains(got, first) {
		t.Errorf("no day of the overlap: %q", got)
	}
	for _, k := range state(t, b.Dir, at).MainKeys {
		if s := "end " + k.End.UTC().Format(time.DateOnly); !slices.Contains(got, s) {
			t.Errorf("no end of key %s, %q, in %q", k.Label, s, got)
		}
	}
	if got := read(time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC)); slices.Contains(got, first) {
		t.Errorf("after the day: %q", got)
	}
	b.RevokeKey("B", openpgp.Compromised)
	if got := read(at); slices.Contains(got, first) {
		t.Errorf("after the end of the key: %q", got)
	}
}

func TestReadNamesAFolderThatCannotBeRead(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "gone")
	damaged := person(t).Dir
	if err := os.RemoveAll(filepath.Join(damaged, "history")); err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()
	co := company(t)

	dates, unread, err := calendar.Read(context.Background(), []string{gone, damaged, empty, co}, severaltest.Born)
	if err != nil || len(dates) == 0 {
		t.Fatalf("Read: %d dates, %v", len(dates), err)
	}
	var named []string
	for _, u := range unread {
		if u.Why == "" {
			t.Errorf("no words for %s", u.Path)
		}
		named = append(named, u.Path)
	}
	if !slices.Equal(named, []string{gone, damaged}) {
		t.Errorf("named %q", named)
	}
}

// Record 0020, rule 16: no owner, no card and no address, and no key identifier.
func TestTheFileNamesNobody(t *testing.T) {
	b := person(t)
	co := company(t)
	now := severaltest.Born.Add(48 * time.Hour)
	dates, _, err := calendar.Read(context.Background(), []string{b.Dir, co}, now)
	if err != nil {
		t.Fatal(err)
	}
	data, err := calendar.File(now, dates)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(strings.ReplaceAll(string(data), "\r\n ", ""))
	res, cres := state(t, b.Dir, now), state(t, co, now)
	secret := []string{"root-a", "root-b", "day-a", "12345678", severaltest.Serial, cres.Company.State.Name, "example", "sign", "roots/"}
	for _, k := range res.MainKeys {
		secret = append(secret, k.Fingerprint, k.Fingerprint[len(k.Fingerprint)-16:], k.CardSerial)
		secret = append(secret, k.UserIDs...)
		for _, s := range k.Subkeys {
			secret = append(secret, s.Fingerprint, s.Fingerprint[len(s.Fingerprint)-16:])
		}
	}
	for _, k := range cres.Company.State.Keys {
		secret = append(secret, k.Fingerprint, k.Pin, k.Card)
	}
	for _, s := range secret {
		if s != "" && strings.Contains(text, strings.ToLower(s)) {
			t.Errorf("the file holds %q:\n%s", s, data)
		}
	}
	if !strings.Contains(text, "your machines need the new files by ") {
		t.Errorf("no sentence of the company's machines:\n%s", data)
	}
}

func TestSaveKeepsAFileThatItDidNotWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, calendar.Name)
	first, err := calendar.File(severaltest.Born, []calendar.Date{{Kind: calendar.End, At: severaltest.Born}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := calendar.File(severaltest.Born.Add(time.Hour), []calendar.Date{{Kind: calendar.End, At: severaltest.Born}})
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{first, second} {
		if err := calendar.Save(path, data); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != string(data) {
			t.Fatalf("not saved: %v", err)
		}
	}
	for name, make := range map[string]func(string) error{
		"another calendar": func(p string) error {
			return os.WriteFile(p, []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//other//EN\r\n"), 0o600)
		},
		"a note":   func(p string) error { return os.WriteFile(p, []byte("mine"), 0o600) },
		"empty":    func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"a link":   func(p string) error { return os.Symlink(path, p) },
		"a folder": func(p string) error { return os.Mkdir(p, 0o700) },
	} {
		p := filepath.Join(dir, name)
		if err := make(p); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(p)
		if err := calendar.Save(p, first); !errors.Is(err, calendar.ErrNotOurs) {
			t.Errorf("%s: %v", name, err)
		}
		if after, _ := os.ReadFile(p); string(after) != string(before) {
			t.Errorf("%s was changed", name)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 6 {
		t.Errorf("something is left over: %v %v", entries, err)
	}
}
