//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	rootbundle "ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/rootlist"
)

// The tests of close for a stopped adding of a root key, and of what works again after it: the root of before. The names
// start with sa.

const saSettings = "version: 1\nname: Example Co\nrelease_address: release@example.com\npolicy:\n  stores: [piv]\n  min_firmware: 5.7.0\n" +
	"  pin_policy: [once, always]\n  require_name_constraints: true\n  validity_months: 13\n" +
	"root_keys:\n  - {label: A, card: root-1}\n  - {label: B, card: root-2}\nbackup_recovery: true\n"

// saBundle is a company with the root keys A and B, and the wanted files that they were made from.
func saBundle(t *testing.T) *companytest.Bundle {
	t.Helper()
	b := companytest.New(t)
	card := func(serial string) []byte {
		return []byte("version: 1\nserial: \"" + serial + "\"\nkind: rehearsal\napplications: [piv]\nother_rows: [2]\n")
	}
	maps.Copy(b.Files, map[string][]byte{
		"ritueel.yaml":            []byte(saSettings),
		"want/roots/x509.yaml":    []byte("version: 1\nkind: x509\ntest: true\n"),
		"want/roots/openpgp.yaml": []byte("version: 1\nkind: openpgp\ntest: true\nrevocation_reasons: [retired]\n"),
		"want/cards/root-1.yaml":  card("1234567"),
		"want/cards/root-2.yaml":  card("7654321"),
	})
	b.Birth("A", "B")
	return b
}

// saAt is the time of every close here: after the adding, and before a renewal is due.
var saAt = companytest.Born.AddDate(0, 5, 0)

// saClose closes the attempt. in is the input of a person who types; nil gives the digest as a script does.
func saClose(t *testing.T, b *companytest.Bundle, c *companytest.Ceremony, in *ccChange) (*ceremony.CloseDone, string, error) {
	t.Helper()
	var stderr, stdout bytes.Buffer
	digest := files.Digest(b.Files[c.Path(files.PlanFile)])
	env := ceremony.Env{Now: func() time.Time { return saAt }, Out: ceremony.NewConsole(&stderr, &stdout)}
	confirm := ceremony.Confirm{Flag: true, Digest: digest}
	if in != nil {
		in.line = strings.NewReader(digest[:8] + "\n")
		env.In, env.InIsTerminal, confirm = in, true, ceremony.Confirm{}
	}
	w, err := fsx.Open(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	done, err := ceremony.Close(context.Background(), ceremony.CloseIn{Writer: w, Env: env, Ceremony: c.Folder, Reason: "the run stopped", Confirm: confirm})
	return done, stderr.String(), err
}

// saRootOfBefore holds that the bundle gives the two roots of the set of the number, and that the state of the company
// is that of this set.
func saRootOfBefore(t *testing.T, b *companytest.Bundle, set int64) {
	t.Helper()
	held, err := rootbundle.Open(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if roots, from, err := held.Roots(); err != nil || len(roots) != 2 || from.Number != set {
		t.Errorf("%d roots of the set %d, %v; want 2 of %d", len(roots), from.Number, err, set)
	}
	if primaries, _, err := held.Primaries(); err != nil || len(primaries) != 2 {
		t.Errorf("%d primaries, %v", len(primaries), err)
	}
	fsys, st := caHistory(t, b)
	if len(st.Unfinished) != 0 {
		t.Errorf("open attempts: %q", st.Unfinished)
	}
	s, err := ceremony.ReadCompanyState(fsys, st, saAt)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Made || s.Sequence != set || len(s.Keys) != 2 || s.Keys[0].Label != "A" || s.Keys[1].Label != "B" {
		t.Errorf("the state of the company: %+v", s)
	}
}

func saSays(t *testing.T, shown string, words ...string) {
	t.Helper()
	for _, w := range words {
		if !strings.Contains(shown, w) {
			t.Errorf("not said: %q in\n%s", w, shown)
		}
	}
}

func saNotSaid(t *testing.T, shown string, words ...string) {
	t.Helper()
	for _, w := range words {
		if strings.Contains(shown, w) {
			t.Errorf("said: %q in\n%s", w, shown)
		}
	}
}

// saLines keeps the first n lines of a journal, and cuts the next one in its middle when cut is true.
func saLines(b *companytest.Bundle, c *companytest.Ceremony, file string, n int, cut bool) {
	lines := bytes.SplitAfter(b.Files[c.Path(file)], []byte("\n"))
	out := bytes.Join(lines[:n], nil)
	if cut {
		out = append(out, lines[n][:len(lines[n])/2]...)
	}
	b.Files[c.Path(file)] = out
}

// The run may stop before and after each file. Whatever stands, close lists it, the history is clean after it, and the
// root of before works.
func TestCloseAStoppedAddingOfARootKey(t *testing.T) {
	under := func(prefixes ...string) func(string) bool {
		return func(p string) bool {
			return slices.ContainsFunc(prefixes, func(x string) bool { return strings.HasPrefix(p, x) })
		}
	}
	all := func(string) bool { return true }
	const noKey, mayExist = "so no key was made unless that file was taken away since", "may exist in slot"
	const hostWords = "to a host: a host that takes it holds the key C as a root key"
	const crlWords = "/vouches/x509-C-by-A.pem is a signed certificate for the key C, which never became a root key: the next CRL of the key A lists it as revoked, until the certificate ends"
	const vouchWords = "/vouches/openpgp-C-by-A.pgp is an OpenPGP vouch of the key A for the key C. No CRL can name it and ritueel cannot revoke it"
	none := []string{"no revocation file and no removal authorisation of this run is there to be kept"}
	for name, c := range map[string]struct {
		keep func(string) bool
		// births and signs are the whole lines that the journals hold; -1 is all of them.
		births, signs int
		cut           bool
		says, not     []string
	}{
		"nothing stands": {keep: under(), says: append([]string{noKey, "lists 0 of the", "no finished file of the stopped run stands"}, none...),
			not: []string{mayExist, hostWords, "may hold keys of this run"}},
		"the sealed file": {keep: under("sealed/"), says: append([]string{mayExist, "the closing record lists sealed/cards/added-c-", "may hold keys of this run"}, none...),
			not: []string{noKey, hostWords}},
		"one key":              {keep: under("sealed/"), births: 1, says: []string{"exists in slot", mayExist, "lists 0 of the"}, not: []string{noKey}},
		"a cut line of a key":  {keep: under("sealed/"), births: 1, cut: true, says: []string{"the last line of a journal was cut and is not counted"}},
		"in the signatures":    {keep: under("sealed/"), births: -1, signs: 6, says: []string{"proven to agree", "lists 6 of the", "after the last line may have been made too"}, not: []string{hostWords}},
		"every signature":      {keep: under("sealed/"), births: -1, signs: -1, says: []string{".removal.jws", ".compromised.asc", ".superseded.asc", "keep them while this key is on its card"}, not: none},
		"the attestations":     {keep: under("sealed/", "roots/C/attestation/"), births: -1, signs: -1, says: []string{"roots/C/attestation/card.pem"}},
		"everything of roots/": {keep: under("sealed/", "roots/"), births: -1, signs: -1, says: []string{"roots/C/root.json"}, not: []string{hostWords, crlWords, vouchWords}},
		"the vouches alone": {keep: func(p string) bool { return strings.HasPrefix(p, "sealed/") || strings.Contains(p, "/vouches/") }, births: -1, signs: -1,
			says: []string{vouchWords, hostWords, crlWords}},
		"the OpenPGP vouch alone": {keep: func(p string) bool {
			return strings.HasPrefix(p, "sealed/") || strings.Contains(p, "/vouches/openpgp-")
		}, births: -1, signs: -1,
			says: []string{vouchWords, hostWords}, not: []string{crlWords}},
		"the set without its list":  {keep: func(p string) bool { return !strings.Contains(p, "root-list") }, births: -1, signs: -1, says: []string{"keyring.gpg"}},
		"everything but the record": {keep: all, births: -1, signs: -1, says: []string{"root-list.jws", hostWords, crlWords, vouchWords, "publish trust/1-"}},
		"the sealed file is gone":   {keep: under("roots/", "trust/"), births: -1, signs: -1, says: []string{"no sealed file of this run for this card stands", "exists in slot"}},
	} {
		t.Run(name, func(t *testing.T) {
			b := saBundle(t)
			add := b.Add("C", "A", companytest.Addition{})
			if c.births >= 0 {
				saLines(b, add, files.BirthsFile, c.births, c.cut)
			}
			if c.signs >= 0 {
				saLines(b, add, files.SignaturesFile, c.signs, false)
			}
			stand := b.Stop(add, c.keep)

			done, shown, err := saClose(t, b, add, nil)
			if err != nil {
				t.Fatalf("%v\n%s", err, shown)
			}
			var listed []string
			for _, a := range done.Artifacts {
				listed = append(listed, a.Path)
				if a.SHA256 != files.Digest(b.Files[a.Path]) {
					t.Errorf("%s is listed with another digest", a.Path)
				}
			}
			if !slices.Equal(listed, stand) {
				t.Errorf("listed %q, and these stand: %q", listed, stand)
			}
			if inSet := slices.ContainsFunc(stand, func(p string) bool { return strings.HasPrefix(p, "trust/") }); inSet != (done.Set != "") {
				t.Errorf("the set of the closing record is %q", done.Set)
			}
			saSays(t, shown, append([]string{"the attempt is of the adding of a root key: the key C, in row 3 of the card added-c, beside the root keys A and B; the key A was to vouch for it",
				"the root keys A and B lost nothing", "is read from trust/1-", "the root that the company had before this run works again", "destroy the sheets of this run: they open nothing",
				"needs another label than C", "do not delete anything by hand"}, c.says...)...)
			saNotSaid(t, shown, append([]string{"birth ", "birth;", "--revocation-dir", "recovery-software", "not built"}, c.not...)...)
			for p, want := range b.Files {
				if got, err := os.ReadFile(filepath.Join(b.Dir, filepath.FromSlash(p))); err != nil || !bytes.Equal(got, want) {
					t.Errorf("%s changed: %v", p, err)
				}
			}
			saRootOfBefore(t, b, 1)

			var refusal *ceremony.RefusedError
			if _, _, err := saClose(t, b, add, nil); !errors.As(err, &refusal) || !slices.Equal(refusal.Reasons, []string{ceremony.ReasonAlreadyResolved}) {
				t.Errorf("a second close: %v", err)
			}
		})
	}
}

// A cross-certificate that was damaged after the stop is on no CRL, so close promises none and says what follows.
func TestCloseOfAStoppedAddingSaysADamagedCertificate(t *testing.T) {
	flipLast := func(t *testing.T, data []byte) []byte {
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal("no certificate")
		}
		block.Bytes[len(block.Bytes)-1] ^= 1
		return pem.EncodeToMemory(block)
	}
	for name, damage := range map[string]func(b *companytest.Bundle, data []byte) []byte{
		"no certificate":    func(*companytest.Bundle, []byte) []byte { return []byte("damaged\n") },
		"another signature": func(_ *companytest.Bundle, data []byte) []byte { return flipLast(t, data) },
		"one by the other key": func(b *companytest.Bundle, _ []byte) []byte {
			return b.Files[b.SetDir(b.Ceremonies[0])+"/ca-bundle.pem"]
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := saBundle(t)
			by := map[bool]string{true: "B", false: "A"}[name == "one by the other key"] // the bundle starts with the certificate of A
			add := b.Add("C", by, companytest.Addition{Reason: "a test"})
			path := b.SetDir(add) + "/vouches/x509-C-by-" + by + ".pem"
			b.Files[path] = damage(b, b.Files[path])
			b.Stop(add, func(string) bool { return true })
			done, shown, err := saClose(t, b, add, nil)
			if err != nil {
				t.Fatalf("%v\n%s", err, shown)
			}
			if !slices.ContainsFunc(done.Artifacts, func(a files.FileRef) bool { return a.Path == path }) {
				t.Error("the damaged file is not listed")
			}
			saSays(t, shown, path+" is damaged: it is not a certificate that the key "+by+" signed", "no CRL can list", "put that file back and close again")
			saNotSaid(t, shown, "which never became a root key", "a system that checks no CRL accepts it")
			saRootOfBefore(t, b, 1)
		})
	}
}

// A stop before the first journal and the first file: no journal stands, and the folder of the set may stand empty.
func TestCloseAStoppedAddingWithNoJournalAndAnEmptyFolder(t *testing.T) {
	b := saBundle(t)
	add := b.Add("C", "A", companytest.Addition{})
	set := b.SetDir(add)
	delete(b.Files, add.Path(files.BirthsFile))
	delete(b.Files, add.Path(files.SignaturesFile))
	b.Stop(add, func(string) bool { return false })
	if err := os.MkdirAll(filepath.Join(b.Dir, filepath.FromSlash(set), "vouches"), 0o700); err != nil {
		t.Fatal(err)
	}
	done, shown, err := saClose(t, b, add, nil)
	if err != nil || done.Set != "" || len(done.Artifacts) != 0 {
		t.Fatalf("%+v %v\n%s", done, err, shown)
	}
	saSays(t, shown, "births.jsonl is not there", "signatures.jsonl is not there")
	saRootOfBefore(t, b, 1)
}

// What no run of the plan writes is refused, and nothing is written.
func TestCloseOfAStoppedAddingRefusesWhatItCannotList(t *testing.T) {
	const set = "SET"
	for name, c := range map[string]struct {
		path   string
		words  string
		reason string
	}{
		"a file under the label":       {"roots/C/notes.txt", "", ""},
		"a pair in software":           {"roots/C/recovery-software-pair.json", "", ""},
		"a CRL of another key":         {set + "/crl-B.pem", "crl-B.pem is not a file of a trust set of that adding", ceremony.ReasonSetStands},
		"a vouch by another key":       {set + "/vouches/x509-C-by-B.pem", "is not a file of a trust set of that adding", ceremony.ReasonSetStands},
		"a set of another number":      {"trust/7-0123abcd/keyring.gpg", "", ceremony.ReasonHistory},
		"a second set of the number":   {"trust/2-0123abcd/keyring.gpg", "two folders have the number 2", ceremony.ReasonSetStands},
		"a sealed file that is no fit": {"sealed/cards/added-c-0123abcd.age", "", ""},
		"a revocation in the bundle":   {"REVOCATION", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			b := saBundle(t)
			add := b.Add("C", "A", companytest.Addition{})
			path := strings.Replace(c.path, set, b.SetDir(add), 1)
			if path == "REVOCATION" {
				path = b.Root("C").OpenPGPFingerprint + ".compromised.asc"
			}
			b.Files[path] = []byte("x")
			b.Stop(add, func(string) bool { return true })
			before := tree(t, b.Dir)
			done, _, err := saClose(t, b, add, nil)
			var refusal *ceremony.RefusedError
			if done != nil || !errors.As(err, &refusal) || c.reason != "" && !slices.Equal(refusal.Reasons, []string{c.reason}) || !strings.Contains(fmt.Sprint(err), c.words) {
				t.Errorf("%+v %v", done, err)
			}
			sameTree(t, name, before, tree(t, b.Dir))
		})
	}
}

// What close showed is looked at again after the confirmation.
func TestCloseOfAStoppedAddingLooksAgainAfterTheConfirmation(t *testing.T) {
	b := saBundle(t)
	add := b.Add("C", "A", companytest.Addition{})
	set := b.SetDir(add)
	b.Stop(add, func(string) bool { return true })
	var changed map[string]string
	_, _, err := saClose(t, b, add, &ccChange{change: func() {
		cbWrite(t, b.Dir, set+"/crl-A.pem", "another file")
		changed = tree(t, b.Dir)
	}})
	if err == nil || changed == nil || !strings.Contains(err.Error(), "changed while") {
		t.Fatalf("%v", err)
	}
	sameTree(t, "changed", changed, tree(t, b.Dir))
}

// While the attempt is open, apply says that close settles it, whatever the run left.
func TestApplyLeadsToTheCloseOfAStoppedAdding(t *testing.T) {
	b := saBundle(t)
	add := b.Add("C", "A", companytest.Addition{})
	b.Stop(add, func(string) bool { return true })
	_, err := saFind(t, b, saAt)
	var refusal *ceremony.RefusedError
	if !errors.As(err, &refusal) || !slices.Equal(refusal.Reasons, []string{ceremony.ReasonUnfinishedCeremony}) ||
		!strings.Contains(err.Error(), "the closing record lists what the stopped run left") || strings.Contains(err.Error(), "not built") {
		t.Errorf("%v", err)
	}
}

func saFind(t *testing.T, b *companytest.Bundle, at time.Time) (*ceremony.Found, error) {
	t.Helper()
	return ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, b.Dir), Now: func() time.Time { return at }})
}

// After a closed adding the company renews its root as if it had not been, and adds a root key again.
func TestAfterAClosedAddingTheRootOfBeforeIsRenewed(t *testing.T) {
	all := func(string) bool { return true }
	b := saBundle(t)
	before := b.Files[b.SetDir(b.Ceremonies[0])+"/root-list.json"]
	b.Close(b.Add("C", "A", companytest.Addition{}), all)
	saRootOfBefore(t, b, 1)

	if found, err := saFind(t, b, saAt); err != nil || found.RenewsCompany() || !found.CompanyRootMade() {
		t.Errorf("no renewal is due: %v", err)
	}
	due := companytest.Born.AddDate(0, 11, 0)
	found, err := saFind(t, b, due)
	if err != nil || !found.RenewsCompany() {
		t.Fatalf("the renewal is not found: %v", err)
	}
	env := aoClockEnv()
	env.Now = func() time.Time { return due }
	plan, err := ceremony.MakeCompanyRenewalPlan(context.Background(), found, env)
	if err != nil {
		t.Fatal(err)
	}
	// the number of the dead set stays used, and the card of the year is the one that it was
	if p := plan.Plan; p.TrustSequence == nil || *p.TrustSequence != 3 || !strings.HasPrefix(p.Renewal.PreviousSet, "trust/1-") || p.Root.Label != "A" || p.Renewal.Card != "root-1" {
		t.Errorf("the plan of the renewal: %+v %+v", p, p.Renewal)
	}
	// A signs a CRL too: the first one, which revokes the certificate for C
	if n := len(plan.Plan.Signatures); n != 4 {
		t.Errorf("the plan of the renewal has %d signatures", n)
	}

	renewal := b.Renew("A", companytest.Renewal{})
	if renewal.Sequence != 3 {
		t.Errorf("the renewal has the number %d", renewal.Sequence)
	}
	saRootOfBefore(t, b, 3)
	set := b.SetDir(renewal)
	list, jws := b.Files[set+"/root-list.json"], b.Files[set+"/root-list.jws"]
	if v := saHost(t, before, list, jws, companytest.Born.AddDate(1, 0, 0)); !v.Accepted {
		t.Errorf("a host that holds the list before refuses that of the renewal: %+v", v)
	}
}

// A second adding works after a closed one, on the set of before, with the next number and a new label. A host that took
// the list of the stopped run refuses it: that is why close says to give that list to no host.
func TestAfterAClosedAddingAnotherRootKeyIsAdded(t *testing.T) {
	b := saBundle(t)
	before := b.Files[b.SetDir(b.Ceremonies[0])+"/root-list.json"]
	first := b.Add("C", "A", companytest.Addition{})
	stopped := b.Files[b.SetDir(first)+"/root-list.json"]
	b.Close(first, func(string) bool { return true })
	second := b.Add("D", "A", companytest.Addition{After: 200 * 24 * time.Hour})
	if second.Sequence != 3 {
		t.Errorf("the second adding has the number %d", second.Sequence)
	}
	caHistory(t, b)
	set := b.SetDir(second)
	list, jws := b.Files[set+"/root-list.json"], b.Files[set+"/root-list.jws"]
	at := companytest.Born.AddDate(0, 8, 0)
	if v := saHost(t, before, list, jws, at); !v.Accepted {
		t.Errorf("a host that holds the list before: %+v", v)
	}
	if v := saHost(t, stopped, list, jws, at); v.Accepted {
		t.Error("a host that took the list of the stopped run takes a list that its key did not sign")
	}
	held, err := rootbundle.Open(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if roots, from, err := held.Roots(); err != nil || len(roots) != 3 || from.Number != 3 {
		t.Errorf("%d roots of the set %d, %v", len(roots), from.Number, err)
	}
}

// saHost is what a host that holds only the list says of the next one.
func saHost(t *testing.T, held, list, jws []byte, at time.Time) rootlist.Verdict {
	t.Helper()
	h, err := rootlist.ParseHeld(held)
	if err != nil {
		t.Fatal(err)
	}
	return rootlist.Verify(rootlist.Signed{JSON: list, JWS: jws}, rootlist.HeldTrust(h), at)
}
