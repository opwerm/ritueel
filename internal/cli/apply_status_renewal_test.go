//go:build linux

package cli

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/status"
)

// What status says of the ends under the published key, in the life of the main keys. The names start with sr.

// srJudge is status of the bundle at a time.
func srJudge(t *testing.T, c *acCase, at time.Time) *status.Result {
	t.Helper()
	fsys, err := fsx.OpenFS(c.bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	r, err := status.Run(c.t.Context(), fsys, at)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// srFound are the findings of what ends under the published key, as "object name level".
func srFound(r *status.Result) map[string]bool {
	out := map[string]bool{}
	for _, f := range r.Findings {
		if f.Object != "" {
			out[f.Object+" "+f.Name+" "+string(f.Level)] = true
		}
	}
	return out
}

func srDue(r *status.Result) (object string) {
	for _, i := range r.Info {
		if i.Code == status.InfoRenewalDue {
			return i.Object
		}
	}
	return ""
}

// srEnds are the ends of the four things, read from the findings of a time after all of them, by object, and the name
// of the finding of each before it ends.
func srEnds(t *testing.T, c *acCase) (ends map[string]time.Time, names map[string]string) {
	t.Helper()
	ends, names = map[string]time.Time{}, map[string]string{}
	for _, f := range srJudge(t, c, c.now.AddDate(0, 14, 0)).Findings {
		if f.Object == "" {
			continue
		}
		end, err := time.Parse(time.RFC3339, f.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		ends[f.Object], names[f.Object] = end, strings.TrimSuffix(f.Name, "-ended")
	}
	return ends, names
}

// srWant is what rule 18 says at a time: notice within 60 days, alert within 30, critical within 14 and past.
func srWant(at time.Time, ends map[string]time.Time, names map[string]string) map[string]bool {
	out := map[string]bool{}
	for object, end := range ends {
		left, name, level := end.Sub(at), names[object]+"-ends", ""
		switch {
		case left <= 0:
			name, level = names[object]+"-ended", "critical"
		case left <= 14*24*time.Hour:
			level = "critical"
		case left <= 30*24*time.Hour:
			level = "alert"
		case left <= 60*24*time.Hour:
			level = "notice"
		default:
			continue
		}
		out[object+" "+name+" "+level] = true
	}
	return out
}

// srLife is the birth, the daily keys three days later and the encryption key three days after them, so that the
// certification of the standby, the subkeys and the encryption key end on three days.
func srLife(t *testing.T) *leRig {
	t.Helper()
	l := leNew(t)
	l.born()
	l.c.now = l.c.now.AddDate(0, 0, 3)
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	l.c.now = l.c.now.AddDate(0, 0, 3)
	toReplace(l.c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	l.after("encryption: true", "enc", "makes the encryption key of generation 1")
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")
	return l
}

// Each threshold of each thing, the day before, on and after it, and the four months from which a renewal is due.
func TestStatusWarnsOfTheEndsUnderThePublishedKeyAtEachThreshold(t *testing.T) {
	l := srLife(t)
	c := l.c
	ends, names := srEnds(t, c)
	if len(ends) != 4 {
		t.Fatalf("%v", ends)
	}
	first := "vouches/openpgp-C-by-B.pgp"
	for _, end := range ends {
		if end.Before(ends[first]) {
			t.Fatalf("the certification does not end first: %v", ends)
		}
	}
	for object, end := range ends {
		for _, days := range []int{61, 60, 59, 31, 30, 29, 15, 14, 13, 1, 0, -1} {
			at := end.Add(-time.Duration(days) * 24 * time.Hour)
			r := srJudge(t, c, at)
			if got, want := srFound(r), srWant(at, ends, names); !maps.Equal(got, want) {
				t.Errorf("%d days before the end of %s:\n got %v\nwant %v", days, object, got, want)
			}
		}
	}
	due, err := pki.AddMonths(ends[first], -4)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []struct {
		at   time.Time
		want string
	}{{due.AddDate(0, 0, -2), ""}, {due.AddDate(0, 0, 2), first}} {
		r := srJudge(t, c, d.at)
		if got := srDue(r); got != d.want || len(srFound(r)) != 0 || r.Highest() == status.Critical {
			t.Errorf("at %s: due %q, findings %v", d.at, got, r.Findings)
		}
	}
}

// The command: what it prints and returns when nothing ends soon, when a renewal is due, when an end is near, and after
// the renewal.
func TestStatusThroughTheCommandSaysWhatEndsUnderThePublishedKey(t *testing.T) {
	l := srLife(t)
	c := l.c
	ends, _ := srEnds(t, c)
	first := ends["vouches/openpgp-C-by-B.pgp"]
	run := func() result { return l.m.k.do(nil, nil, "status") }

	calm := run()
	if calm.code != ExitOK || !strings.Contains(calm.stdout, nothingDueLine) || strings.Contains(calm.stdout, "renewal") {
		t.Errorf("nothing ends soon: (%d, %q)", int(calm.code), calm.stdout)
	}
	c.now = first.AddDate(0, -3, 0)
	due := run()
	for _, words := range []string{"a renewal is due: the first to end is vouches/openpgp-C-by-B.pgp on " + first.Format(time.RFC3339),
		"run ritueel apply with the root card of the published key"} {
		if !strings.Contains(due.stdout, words) {
			t.Errorf("due: %q lacks %q", due.stdout, words)
		}
	}
	if due.code != ExitOK || strings.Contains(due.stdout, nothingDueLine) {
		t.Errorf("due: (%d, %q)", int(due.code), due.stdout)
	}
	for _, e := range []struct {
		days int
		code ExitCode
	}{{45, ExitNotice}, {20, ExitAlert}, {10, ExitCritical}} {
		c.now = first.AddDate(0, 0, -e.days)
		r := run()
		if r.code != e.code || !strings.Contains(r.stdout, "the certification of the standby key (vouches/openpgp-C-by-B.pgp) ends on "+first.Format(time.RFC3339)) {
			t.Errorf("%d days: (%d, %q)", e.days, int(r.code), r.stdout)
		}
	}
	c.now = ends["delegations/sign-b"].Add(time.Hour)
	r := run()
	for _, words := range []string{"the subkey of delegations/sign-b ended on ", "the subkey of delegations/auth-b ended on ",
		"ritueel apply renews it, with the root card of the published key"} {
		if !strings.Contains(r.stdout, words) {
			t.Errorf("ended: %q lacks %q", r.stdout, words)
		}
	}
	j := l.m.k.do(nil, nil, "--output", "json", "status")
	if j.code != ExitCritical || !strings.Contains(j.stdout, `"object":"delegations/sign-b"`) || !strings.Contains(j.stdout, `"name":"subkey-ended"`) || !strings.Contains(j.stdout, `"renewal-due"`) {
		t.Errorf("json: (%d, %q)", int(j.code), j.stdout)
	}
	// the renewal
	c.now = c.now.Add(time.Second)
	toRun(c, l.day, l.root, false, rcaPIN)
	c.now = c.now.Add(time.Second)
	// a year has passed, so the restore check is due: nothing else is left to say
	after := run()
	if r := srJudge(t, c, c.now); after.code != ExitNotice || len(r.Findings) != 1 || r.Findings[0].Kind != status.KindDrill || srDue(r) != "" || strings.Contains(after.stdout, "renewal is due") {
		t.Errorf("after the renewal: (%d) %v %s", int(after.code), r.Findings, after.stdout)
	}
}

// A delegation that the wanted files hold no more, the subkeys of a lost card and an encryption key that is not wanted
// are not warned about.
func TestStatusDoesNotWarnOfWhatIsNotWantedOrLost(t *testing.T) {
	l := srLife(t)
	c := l.c
	ends, _ := srEnds(t, c)
	at := ends["delegations/sign-b"].AddDate(0, 0, -10)
	had := func(step string, objects ...string) {
		t.Helper()
		got := map[string]bool{}
		for k := range srFound(srJudge(t, c, at)) {
			object, _, _ := strings.Cut(k, " ")
			got[object] = true
		}
		want := map[string]bool{}
		for _, o := range objects {
			want[o] = true
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", step, got, want)
		}
	}
	const vouch, enc = "vouches/openpgp-C-by-B.pgp", "openpgp/encryption"
	// the encryption key ends three days after the subkeys, so it is within 60 days too
	had("all", "delegations/sign-b", "delegations/auth-b", enc, vouch)

	toReplace(c, leRoot, "encryption: true\nencryption_generation: 1", "encryption: false")
	had("encryption not wanted", "delegations/sign-b", "delegations/auth-b", vouch)

	auth := filepath.Join(c.bundle, "want", "delegations", "auth-b.yaml")
	kept, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(auth); err != nil {
		t.Fatal(err)
	}
	had("a delegation not wanted", "delegations/sign-b", vouch)
	c.put("want/delegations/auth-b.yaml", string(kept))

	c.now = c.now.Add(time.Minute)
	r := lcPty(c, l.root, []lcAnswer{lcConfirm, lcSay("The PIN of the root card", rcaPIN)}, "revoke", "--card", "day", "--reason", "compromised")
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}
	had("the card is lost", vouch)
}

// With a wanted file that cannot be used, every subkey is still warned about, and status says that it could not judge;
// a standby key that ends is said with who can extend it.
func TestStatusWarnsWhenTheWantedFilesCannotBeJudgedAndOfTheStandby(t *testing.T) {
	l := srLife(t)
	c := l.c
	ends, _ := srEnds(t, c)
	c.put("want/delegations/broken.yaml", "version: 9\n")
	r := srJudge(t, c, ends["delegations/sign-b"].AddDate(0, 0, -20))
	alerts := 0
	for _, f := range r.Findings {
		if f.Name == status.NameSubkeyEnds && f.Level == status.Alert && len(f.Object) == 40 {
			alerts++
		}
	}
	if alerts != 3 || !slices.ContainsFunc(r.Info, func(i status.Info) bool { return i.Code == status.InfoRenewalNotJudged }) || srDue(r) != "" {
		t.Errorf("%d alerts: %v, %v", alerts, r.Findings, r.Info)
	}
	if err := os.Remove(filepath.Join(c.bundle, "want", "delegations", "broken.yaml")); err != nil {
		t.Fatal(err)
	}
	standby := toState(t, c.bundle).MainKeys
	i := slices.IndexFunc(standby, func(k personalstate.MainKey) bool { return k.Label == "C" })
	c.now = standby[i].End.AddDate(0, 0, -20)
	if s := l.m.k.do(nil, nil, "status"); s.code != ExitCritical || !strings.Contains(s.stdout, "a standby key ends on ") || !strings.Contains(s.stdout, "only its own card can extend it: bring the standby's card home once and run ritueel apply --with CARD (record 0008, rule 39)") {
		t.Errorf("(%d) %s", int(s.code), s.stdout)
	}
}

// The words of a subkey that apply does not renew.
func TestStatusSaysWhyASubkeyIsNotRenewed(t *testing.T) {
	for code, words := range map[string]string{
		"":                       "ritueel apply renews it, with the root card of the published key",
		status.NotRenewedRequest: "its maker has to send a new request",
		"subkey-not-recorded":    "no ceremony record says for which delegation it was bound",
	} {
		got := findingWords(status.Finding{Kind: status.KindIntermediate, Name: status.NameSubkeyEnds, Object: "delegations/x", NotRenewed: code, ExpiresAt: "2028-01-01T00:00:00Z", Published: true})
		if !strings.Contains(got, "the subkey of delegations/x ends on 2028-01-01T00:00:00Z") || !strings.Contains(got, words) {
			t.Errorf("%q: %q", code, got)
		}
	}
	got := findingWords(status.Finding{Kind: status.KindIntermediate, Name: status.NameSubkeyEnds, Object: "delegations/x", ExpiresAt: "2028-01-01T00:00:00Z"})
	if !strings.Contains(got, "ritueel apply --key-dir DIR renews it, with the key file of the adopted key") {
		t.Errorf("below the adopted key: %q", got)
	}
}

// A former key is not warned about: after a takeover only the finding that it is revoked stands.
func TestStatusDoesNotWarnOfTheSubkeysOfAFormerKey(t *testing.T) {
	l := srLife(t)
	c := l.c
	ends, _ := srEnds(t, c)
	l.revoke("B", 202, "sign auth enc standby former standby-due", "encryption_generation is 1, and the published key has no live encryption key")
	if got := srFound(srJudge(t, c, ends["delegations/sign-b"].AddDate(0, 0, -10))); len(got) != 0 {
		t.Errorf("%v", got)
	}
}
