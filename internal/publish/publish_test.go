package publish_test

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
)

const (
	older   = "keys.example.org" // a server of the older kind
	year    = 365 * 24 * time.Hour
	address = "ada@example.com"
)

var later = exporttest.Epoch.Add(year)

// made is a public key: by default one with a user ID and two subkeys that ends after two years.
func made(t *testing.T, change func(*exporttest.Spec)) []byte {
	t.Helper()
	s := exporttest.Spec{
		Identities: []exporttest.Identity{{Name: "Ada Example", Email: address}},
		Subkeys:    exporttest.EncryptionAndSigning, PublicOnly: true, EndsAfter: 2 * year,
	}
	if change != nil {
		change(&s)
	}
	return exporttest.Make(t, s).File
}

func keyOf(t *testing.T, label string, active bool, cert []byte) *publish.Key {
	t.Helper()
	k, err := publish.NewKey(label, active, cert, cert)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func look(t *testing.T, w *servertest.World, server string, keys ...*publish.Key) publish.ServerSeen {
	t.Helper()
	seen := publish.Look(t.Context(), w, []string{server}, keys)
	if len(seen) != 1 || seen[0].Server != server || len(seen[0].Keys) != len(keys) {
		t.Fatalf("%+v", seen)
	}
	return seen[0]
}

func changes(ds []publish.Difference) string {
	var out []string
	for _, d := range ds {
		out = append(out, string(d.Object)+" "+string(d.Change))
	}
	return strings.Join(out, ", ")
}

func TestWhatACopyLacksIsNamed(t *testing.T) {
	now := func(s *exporttest.Spec) { s.SignedAt = later }
	for name, tc := range map[string]struct {
		here, there func(*exporttest.Spec)
		state       publish.State
		want, extra string
	}{
		"the same": {nil, nil, publish.StateSame, "", ""},
		"new day-to-day keys": {nil, func(s *exporttest.Spec) { s.Subkeys = exporttest.NoSubkey },
			publish.StateOlder, "subkey new, subkey new", ""},
		"a later end": {func(s *exporttest.Spec) { now(s); s.EndsAfter = 3 * year }, nil,
			publish.StateOlder, "main-key longer", ""},
		"no end any more": {func(s *exporttest.Spec) { now(s); s.EndsAfter = 0 }, nil,
			publish.StateOlder, "main-key longer", ""},
		"an earlier end": {func(s *exporttest.Spec) { now(s); s.EndsAfter = year + time.Hour }, nil,
			publish.StateOlder, "main-key shorter", ""},
		"a newer signature": {now, nil, publish.StateOlder, "main-key newer", ""},
		"the main key ended": {func(s *exporttest.Spec) { s.Revoked = true }, nil,
			publish.StateOlder, "main-key ended", ""},
		"a new user ID": {func(s *exporttest.Spec) {
			s.Identities = append(s.Identities, exporttest.Identity{Name: "Ada Example", Email: "ada@example.org"})
		}, nil, publish.StateOlder, "user-id new", ""},
		"a user ID that ended": {func(s *exporttest.Spec) {
			s.Identities = append(s.Identities, exporttest.Identity{Name: "Ada Example", Email: "ada@example.org", Revoke: true, RevokeOffset: time.Hour})
		}, func(s *exporttest.Spec) {
			s.Identities = append(s.Identities, exporttest.Identity{Name: "Ada Example", Email: "ada@example.org"})
		}, publish.StateOlder, "user-id ended", ""},
		"keys that the own copy lacks": {func(s *exporttest.Spec) { s.Subkeys = exporttest.Encryption }, nil,
			publish.StateHasMore, "", "subkey new"},
		"an end that the own copy lacks": {nil, func(s *exporttest.Spec) { s.Revoked = true },
			publish.StateHasMore, "", "main-key ended"},
	} {
		t.Run(name, func(t *testing.T) {
			w := servertest.New(older)
			w.At(older).Put(made(t, tc.there))
			s := look(t, w, older, keyOf(t, "A", true, made(t, tc.here))).Keys[0]
			if s.State != tc.state || changes(s.Here) != tc.want || changes(s.There) != tc.extra {
				t.Errorf("%s: here %q, there %q; want %s, %q, %q", s.State, changes(s.Here), changes(s.There), tc.state, tc.want, tc.extra)
			}
		})
	}
}

func TestNoAnswerIsNeverNotThere(t *testing.T) {
	cert := made(t, nil)
	other := made(t, func(s *exporttest.Spec) { s.Variant = 1 })
	for name, tc := range map[string]struct {
		answer func(publish.Request) (*publish.Response, error)
		state  publish.State
	}{
		"not there":          {func(publish.Request) (*publish.Response, error) { return servertest.Text(404, "no"), nil }, publish.StateNotThere},
		"down":               {func(publish.Request) (*publish.Response, error) { return nil, servertest.ErrDown }, publish.StateNoAnswer},
		"an error":           {func(publish.Request) (*publish.Response, error) { return servertest.Text(500, "no"), nil }, publish.StateNoAnswer},
		"too many questions": {func(publish.Request) (*publish.Response, error) { return servertest.Text(429, "wait"), nil }, publish.StateNoAnswer},
		"a redirection":      {func(publish.Request) (*publish.Response, error) { return servertest.Text(302, ""), nil }, publish.StateNoAnswer},
		"a web page":         {func(publish.Request) (*publish.Response, error) { return servertest.Text(200, "<html>"), nil }, publish.StateNotRead},
		"nothing":            {func(publish.Request) (*publish.Response, error) { return servertest.Text(200, ""), nil }, publish.StateNotRead},
		"another key": {func(publish.Request) (*publish.Response, error) {
			return &publish.Response{Status: 200, Body: servertest.Armour(other)}, nil
		}, publish.StateNotRead},
	} {
		t.Run(name, func(t *testing.T) {
			for _, server := range []string{older, publish.OpenPGPOrg} {
				w := servertest.New(server)
				w.At(server).Answer = tc.answer
				seen := look(t, w, server, keyOf(t, "A", true, cert))
				if s := seen.Keys[0]; s.State != tc.state || s.Copy != nil || (s.Cause == nil) != tc.state.Known() {
					t.Errorf("%s: %+v", server, s)
				}
				if known := tc.state == publish.StateNotThere; seen.Known() != known || (len(seen.ToSend()) == 1) != known {
					t.Errorf("%s: known %v, to send %d", server, seen.Known(), len(seen.ToSend()))
				}
			}
		})
	}
}

func TestAServerThatDoesNotAnswerIsAskedOnce(t *testing.T) {
	w := servertest.New()
	keys := []*publish.Key{keyOf(t, "A", true, made(t, nil)), keyOf(t, "B", false, made(t, func(s *exporttest.Spec) { s.Variant = 1 }))}
	seen := look(t, w, older, keys...)
	if len(w.Asked()) != 1 || seen.Keys[1].State != publish.StateNoAnswer || seen.Keys[1].Cause == nil || seen.ToSend() != nil {
		t.Errorf("%v, %+v", w.Asked(), seen)
	}
}

func TestAServerThatMailsHidesAnAddressUntilTheClick(t *testing.T) {
	cert := made(t, func(s *exporttest.Spec) { s.Identities = append(s.Identities, exporttest.Identity{Name: "Ada"}) })
	w := servertest.New(publish.OpenPGPOrg)
	s := w.At(publish.OpenPGPOrg)
	s.Put(cert)
	seen := look(t, w, publish.OpenPGPOrg, keyOf(t, "A", true, cert))
	if k := seen.Keys[0]; k.State != publish.StateWaitsForMail || len(k.Hidden) != 1 || !strings.Contains(k.Hidden[0], address) || !seen.WaitsForMail() {
		t.Errorf("%+v", k)
	}
	// another main key is never shown by an address there, so nothing is waited for
	if k := look(t, w, publish.OpenPGPOrg, keyOf(t, "A", false, cert)).Keys[0]; k.State != publish.StateSame {
		t.Errorf("%+v", k)
	}
	s.Confirmed[address] = true
	if k := look(t, w, publish.OpenPGPOrg, keyOf(t, "A", true, cert)).Keys[0]; k.State != publish.StateSame {
		t.Errorf("after the click: %+v", k)
	}
}

// A server that mails shows no address of a key that ended, so no click is waited for and no mail is asked for.
func TestAnEndedKeyWaitsForNoMail(t *testing.T) {
	k := keyOf(t, "A", true, made(t, func(s *exporttest.Spec) { s.Revoked = true }))
	w := servertest.New(publish.OpenPGPOrg)
	sent := publish.Send(t.Context(), w, []publish.Order{{Server: publish.OpenPGPOrg, Keys: []*publish.Key{k}}}, []*publish.Key{k})
	if !sent[0].Good() || sent[0].Outcomes[0].Mailed || sent[0].After.Keys[0].State != publish.StateSame || len(w.At(publish.OpenPGPOrg).Mails) != 0 {
		t.Errorf("%+v", sent[0])
	}
}

func TestASendReachesEveryServerAndIsReadBack(t *testing.T) {
	a, b := keyOf(t, "A", true, made(t, nil)), keyOf(t, "B", false, made(t, func(s *exporttest.Spec) { s.Variant = 1 }))
	keys := []*publish.Key{a, b}
	const no, forgets = "no.example.org", "forgets.example.org"
	w := servertest.New(publish.OpenPGPOrg, older, no, forgets)
	w.At(no).Answer = func(r publish.Request) (*publish.Response, error) {
		if r.Body == nil {
			return nil, nil
		}
		return servertest.Text(403, "go away\x1b[31m\nnow "+strings.Repeat("x", 9000)), nil
	}
	w.At(forgets).Forgets = true
	order := func(s string) publish.Order { return publish.Order{Server: s, Keys: keys} }
	sent := publish.Send(t.Context(), w, []publish.Order{order(no), order("down.example.org"), order(forgets), order(publish.OpenPGPOrg), order(older)}, keys)
	if len(sent) != 5 {
		t.Fatalf("%+v", sent)
	}
	if o := sent[0].Outcomes[0]; !o.Refused || o.Taken || !strings.HasPrefix(o.Words, `go away\u001b[31m now xxx`) || len(o.Words) > 210 || sent[0].Good() {
		t.Errorf("a refusal: %+v", o)
	}
	if o := sent[1].Outcomes[0]; o.Refused || o.Taken || o.Cause == nil || sent[1].Good() || sent[1].After.Known() {
		t.Errorf("no answer: %+v", sent[1])
	}
	if s := sent[2]; !s.Outcomes[0].Taken || s.Good() || s.After.Keys[0].State != publish.StateNotThere {
		t.Errorf("a server that forgets: %+v", s)
	}
	if s := sent[3]; !s.Good() || !s.Outcomes[0].Mailed || s.Outcomes[1].Mailed || s.After.Keys[0].State != publish.StateWaitsForMail || s.After.Keys[1].State != publish.StateSame {
		t.Errorf("a server that mails: %+v", s)
	}
	if m := w.At(publish.OpenPGPOrg).Mails; !slices.Equal(m, []string{address}) {
		t.Errorf("mails to %v", m)
	}
	if s := sent[4]; !s.Good() || s.Outcomes[0].Mailed || s.After.Keys[0].State != publish.StateSame {
		t.Errorf("a server of the older kind: %+v", s)
	}
}

// A standby key is not published (record 0008, rule 21): a server that lacks it, or has an older copy of it, lacks nothing. What the server has of it
// is still said, and a person who names the key sends it.
func TestAStandbyKeyIsSentOnlyWhenItIsNamed(t *testing.T) {
	variant := func(s *exporttest.Spec) { s.Variant = 1 }
	bare := func(s *exporttest.Spec) { variant(s); s.Subkeys = exporttest.NoSubkey }
	a, c := keyOf(t, "A", true, made(t, nil)), keyOf(t, "C", false, made(t, variant))
	c.Standby = true
	labels := func(keys []*publish.Key) string {
		var out []string
		for _, k := range keys {
			out = append(out, k.Label)
		}
		return strings.Join(out, " ")
	}
	keys := []*publish.Key{a, c}
	w := servertest.New(older)
	if s := look(t, w, older, keys...); labels(s.ToSend()) != "A" || s.Keys[1].State != publish.StateNotThere {
		t.Errorf("a server with nothing gets %q: %+v", labels(s.ToSend()), s)
	}
	if s := publish.Send(t.Context(), w, []publish.Order{{Server: older, Keys: []*publish.Key{a}}}, keys)[0]; !s.Good() || s.After.Keys[1].State != publish.StateNotThere {
		t.Errorf("a server that has all but the standby key is not good: %+v", s)
	}
	w.At(older).Put(made(t, bare))
	if s := look(t, w, older, keys...); len(s.ToSend()) != 0 || s.Keys[1].State != publish.StateOlder {
		t.Errorf("a server with an older copy of the standby key gets %q: %+v", labels(s.ToSend()), s)
	}
	c.Named = true
	if s := look(t, w, older, c); labels(s.ToSend()) != "C" {
		t.Errorf("a standby key that is named is not sent: %+v", s)
	}
	if s := (publish.Sent{Outcomes: []publish.Outcome{{Key: c, Taken: true}}, After: publish.ServerSeen{Keys: []publish.Seen{{Key: c, State: publish.StateNotThere}}}}); s.Good() {
		t.Error("a standby key that was sent and is not there is good")
	}
	said := strings.Join(publish.Offer([]publish.Order{{Server: older, Keys: []*publish.Key{c}}}, func(k *publish.Key) string { return "your standby key " + k.Label }), "\n")
	if !strings.Contains(said, "This is a standby key.") {
		t.Errorf("the offer does not say that it is a standby key:\n%s", said)
	}
}

// What a server answers to an upload cannot make the program mail an address that is not in the key.
func TestAServerCannotNameTheAddressesOrAnotherKey(t *testing.T) {
	k := keyOf(t, "A", true, made(t, nil))
	upload := func(fp string) func(publish.Request) (*publish.Response, error) {
		return func(r publish.Request) (*publish.Response, error) {
			if r.Path != "/vks/v1/upload" {
				return nil, nil
			}
			return servertest.JSON(200, map[string]any{"token": "x", "key_fpr": fp, "status": map[string]string{"else@example.com": "unpublished"}}), nil
		}
	}
	w := servertest.New(publish.OpenPGPOrg)
	w.At(publish.OpenPGPOrg).Answer = upload(strings.ToUpper(k.Fingerprint))
	orders := []publish.Order{{Server: publish.OpenPGPOrg, Keys: []*publish.Key{k}}}
	s := publish.Send(t.Context(), w, orders, []*publish.Key{k})[0]
	if !s.Outcomes[0].Taken || s.Outcomes[0].Mailed || len(w.At(publish.OpenPGPOrg).Mails) != 0 {
		t.Errorf("%+v", s.Outcomes[0])
	}
	w.At(publish.OpenPGPOrg).Answer = upload(strings.Repeat("0", 40))
	if s := publish.Send(t.Context(), w, orders, []*publish.Key{k})[0]; s.Outcomes[0].Taken || s.Outcomes[0].Cause == nil {
		t.Errorf("%+v", s.Outcomes[0])
	}
}

func TestASendThatIsCancelledSendsNothingMore(t *testing.T) {
	k := keyOf(t, "A", true, made(t, nil))
	w := servertest.New(older)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s := publish.Send(ctx, w, []publish.Order{{Server: older, Keys: []*publish.Key{k}}}, []*publish.Key{k})
	if len(w.Sent()) != 0 || len(s) != 1 || !errors.Is(s[0].Outcomes[0].Cause, context.Canceled) || s[0].Good() {
		t.Errorf("%v %+v", w.Sent(), s)
	}
}

func TestThePublicListOfAName(t *testing.T) {
	cert, other := made(t, nil), made(t, func(s *exporttest.Spec) { s.Variant = 1 })
	k := keyOf(t, "A", true, cert)
	w := servertest.New(publish.GitHub)
	g := w.At(publish.GitHub)
	g.Lists["ada"], g.Lists["none"], g.Lists["else"] = [][]byte{other, cert}, nil, [][]byte{other}
	for name, tc := range map[string]struct {
		whole  publish.State
		key    publish.State
		others int
	}{
		"ada": {"", publish.StateSame, 1}, "none": {"", publish.StateNotThere, 0}, "else": {"", publish.StateNotThere, 1},
		"nobody": {publish.StateNotThere, "", 0},
	} {
		s := publish.LookAtGitHub(t.Context(), w, name, []*publish.Key{k})
		if s.State != tc.whole || s.Others != tc.others || (tc.whole == "") != (len(s.Keys) == 1) || tc.whole == "" && s.Keys[0].State != tc.key {
			t.Errorf("%s: %+v", name, s)
		}
	}
	g.Answer = func(publish.Request) (*publish.Response, error) { return servertest.Text(200, "<html>"), nil }
	if s := publish.LookAtGitHub(t.Context(), w, "ada", []*publish.Key{k}); s.State != publish.StateNotRead || s.Cause == nil {
		t.Errorf("%+v", s)
	}
	w.Down(publish.GitHub)
	if s := publish.LookAtGitHub(t.Context(), w, "ada", []*publish.Key{k}); s.State != publish.StateNoAnswer || s.Cause == nil {
		t.Errorf("%+v", s)
	}
	if len(w.Sent()) != 0 {
		t.Errorf("something was sent: %v", w.Sent())
	}
}

// With no active key, a file and a question to a server are of a main key that others may have, never of a standby key that nobody named.
func TestTheKeyInUseIsNeverAStandbyKeyThatNobodyNamed(t *testing.T) {
	standby := func(label string) *publish.Key { return &publish.Key{Label: label, Standby: true} }
	other, active := &publish.Key{Label: "B"}, &publish.Key{Label: "F", Active: true}
	named := standby("C")
	named.Named = true
	for name, tc := range map[string]struct {
		keys []*publish.Key
		want *publish.Key
	}{
		"the active one":          {[]*publish.Key{standby("A"), other, active}, active},
		"the first that is sent":  {[]*publish.Key{standby("A"), other}, other},
		"a standby that is named": {[]*publish.Key{named}, named},
		"standby keys alone":      {[]*publish.Key{standby("A"), standby("C")}, nil},
		"no key":                  {nil, nil},
	} {
		if got := publish.ActiveOf(tc.keys); got != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The publish process is not told which key is a standby key, so the app gives it the one key that the question is about.
func TestTheProcessAsksAboutNoStandbyKey(t *testing.T) {
	standby, main := keyOf(t, "A", false, made(t, nil)), keyOf(t, "B", false, made(t, func(s *exporttest.Spec) { s.Variant = 1 }))
	standby.Standby = true
	w, queries := servertest.New(older), ""
	w.At(older).Answer = func(r publish.Request) (*publish.Response, error) {
		queries += strings.ToLower(r.Query)
		return servertest.Text(404, "No results found"), nil
	}
	run := publish.Run(func(ctx context.Context, task []byte) ([]byte, error) {
		var out bytes.Buffer
		err := publish.Serve(ctx, w, bytes.NewReader(task), &out)
		return out.Bytes(), err
	})
	if probe, err := run.Ask(t.Context(), older, []*publish.Key{standby, main}); probe != publish.ProbeNotThere || err != nil {
		t.Errorf("%q, %v", probe, err)
	}
	if !strings.Contains(queries, main.Fingerprint) || strings.Contains(queries, standby.Fingerprint) {
		t.Errorf("asked %s", queries)
	}
	before := len(w.Asked())
	if probe, err := run.Ask(t.Context(), older, []*publish.Key{standby}); probe != "" || err == nil || len(w.Asked()) != before {
		t.Errorf("with a standby key alone: %q, %v, asked %v", probe, err, w.Asked())
	}
}

func TestAServerIsAskedBeforeItGoesOnTheList(t *testing.T) {
	k := keyOf(t, "A", true, made(t, nil))
	w := servertest.New("has.example.org", "lacks.example.org", "page.example.org")
	w.At("has.example.org").Put(made(t, nil))
	w.At("page.example.org").Answer = func(publish.Request) (*publish.Response, error) { return servertest.Text(200, "<html>hello"), nil }
	for server, want := range map[string]publish.Probe{
		"has.example.org": publish.ProbeShows, "lacks.example.org": publish.ProbeNotThere,
		"page.example.org": publish.ProbeOther, "down.example.org": publish.ProbeSilent,
	} {
		if got, err := publish.Ask(t.Context(), w, server, k); got != want || (err == nil) != (want == publish.ProbeShows || want == publish.ProbeNotThere) {
			t.Errorf("%s: %s, %v", server, got, err)
		}
	}
}

func TestFoundKeysAreSorted(t *testing.T) {
	now := exporttest.Epoch.Add(time.Hour)
	bare := made(t, func(s *exporttest.Spec) { s.Subkeys = exporttest.NoSubkey })
	full := made(t, nil)
	view, err := openpgp.ReadPublicCopy(full)
	if err != nil {
		t.Fatal(err)
	}
	enc, sign := view.Subkeys[0].Fingerprint, view.Subkeys[1].Fingerprint
	groups := func(fs []publish.Found) string {
		var out []string
		for _, f := range fs {
			name := map[string]string{enc: "enc", sign: "sign"}[f.Fingerprint]
			out = append(out, name+" "+string(f.Group)+" "+strings.Join(f.ValidAt, "+"))
		}
		return strings.Join(out, ", ")
	}
	onCard := func(fp string) bool { return fp == sign }
	at := func(own, server, hub []byte) string {
		w := servertest.New(older, publish.GitHub)
		if server != nil {
			w.At(older).Put(server)
		}
		w.At(publish.GitHub).Lists["ada"] = nil
		if hub != nil {
			w.At(publish.GitHub).Lists["ada"] = [][]byte{hub}
		}
		keys := []*publish.Key{keyOf(t, "A", true, own)}
		g := publish.LookAtGitHub(t.Context(), w, "ada", keys)
		return groups(publish.Sort(publish.Look(t.Context(), w, []string{older}, keys), &g, onCard, now))
	}
	ended := made(t, func(s *exporttest.Spec) { s.Revoked = true })
	for name, tc := range map[string]struct {
		own, server, hub []byte
		want             string
	}{
		"one on a card":          {full, full, full, "sign on-a-card keys.example.org+github.com, enc place-unknown keys.example.org+github.com"},
		"the own copy lacks one": {bare, full, nil, "enc place-unknown keys.example.org, sign place-unknown keys.example.org"},
		"only on GitHub":         {bare, bare, full, "enc only-on-github github.com, sign only-on-github github.com"},
		"ended in one copy":      {full, ended, full, "enc ended github.com, sign ended github.com"},
		"ended in the own copy":  {ended, full, nil, "enc ended keys.example.org, sign ended keys.example.org"},
		"nothing found":          {full, nil, nil, ""},
	} {
		if got := at(tc.own, tc.server, tc.hub); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// The process that reads from servers opens no card, no key file and no terminal, and the client is not in this package.
func TestThePackageLinksNoCardKeyStoreOrClient(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", "ritueel.id/ritueel/internal/publish").Output()
	if err != nil {
		t.Skipf("go list does not run here: %v", err)
	}
	for _, p := range strings.Fields(string(out)) {
		for _, no := range []string{"smartcard", "/keystore", "/prompt", "/rootcard", "/daycard", "/keydir", "net/http", "/ceremony"} {
			if strings.HasPrefix(p, "ritueel.id/") && strings.Contains(p, no) || p == no {
				t.Errorf("it links %s", p)
			}
		}
	}
}
