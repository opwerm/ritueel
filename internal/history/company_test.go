//go:build linux || darwin

package history_test

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/wanted"
)

// coNew is an empty company bundle, with the switch of the keys on root cards on until the test ends.
func coNew(t *testing.T) *companytest.Bundle {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	return companytest.New(t)
}

// coReport is every finding of the bundle, notices included, one a line.
func coReport(t *testing.T, b *companytest.Bundle) string {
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
	var out []string
	for _, f := range rep.Findings {
		out = append(out, fmt.Sprintf("%s %s: %s", f.Code, f.Path, f.Detail))
	}
	return strings.Join(out, "\n")
}

func coClean(t *testing.T, b *companytest.Bundle) {
	t.Helper()
	if got := coReport(t, b); got != "" {
		t.Fatalf("findings:\n%s", got)
	}
}

// coWant writes the bundle and requires a finding that holds each of the words.
func coWant(t *testing.T, b *companytest.Bundle, want ...string) {
	t.Helper()
	b.Write()
	got := coReport(t, b)
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("no finding with %q:\n%s", w, got)
		}
	}
}

func coPrefix(prefixes ...string) func(string) bool {
	return func(p string) bool {
		return slices.ContainsFunc(prefixes, func(x string) bool { return strings.HasPrefix(p, x) })
	}
}

func coEdit(b *companytest.Bundle, path, old, with string) {
	b.Files[path] = []byte(strings.Replace(string(b.Files[path]), old, with, 1))
}

// coDrop takes the artifacts with this end of the path out of the record and the bundle.
func coDrop(b *companytest.Bundle, c *companytest.Ceremony, suffix string) {
	c.Record.Artifacts = slices.DeleteFunc(c.Record.Artifacts, func(a files.FileRef) bool {
		if !strings.HasSuffix(a.Path, suffix) {
			return false
		}
		delete(b.Files, a.Path)
		return true
	})
}

// coLines keeps the lines of the journal of births that keep takes.
func coLines(b *companytest.Bundle, c *companytest.Ceremony, keep func(line string) bool) {
	path := c.Path(files.BirthsFile)
	var out strings.Builder
	for l := range strings.Lines(string(b.Files[path])) {
		if keep(l) {
			out.WriteString(l)
		}
	}
	b.Files[path] = []byte(out.String())
}

func TestACompanyBirthIsClean(t *testing.T) {
	for _, noRecovery := range []bool{false, true} {
		b := coNew(t)
		b.NoRecovery = noRecovery
		b.Birth("A", "B")
		coClean(t, b)
	}
}

// A stopped birth that was closed leaves files that are not trust, and the birth after it reads as clean: with its
// trust set, with a part of it, and without it.
func TestABirthAfterAClosedOneIsClean(t *testing.T) {
	all := coPrefix("trust/", "roots/", "sealed/")
	for name, c := range map[string]struct {
		keep   func(string) bool
		number int64
	}{
		"nothing stands":  {coPrefix(), 1},
		"the sealed only": {coPrefix("sealed/"), 1},
		"with a dead set": {all, 2},
		"a part of a set": {func(p string) bool { return all(p) && !strings.Contains(p, "root-list") }, 2},
		"no sealed files": {coPrefix("trust/", "roots/"), 2},
	} {
		t.Run(name, func(t *testing.T) {
			b := coNew(t)
			b.Close(b.Birth("A", "B"), c.keep)
			coClean(t, b)
			next := b.Birth("C", "D")
			if next.Sequence != c.number {
				t.Fatalf("number %d, want %d", next.Sequence, c.number)
			}
			coClean(t, b)
		})
	}
}

// What a stopped birth can leave that no record lists, a temporary name in its set or an empty folder for its set, is
// a notice and no failure.
func TestTheLeftoversOfAClosedCompanyBirthAreNotices(t *testing.T) {
	b := coNew(t)
	closing := b.Close(b.Birth("A", "B"), coPrefix("trust/", "roots/", "sealed/"))
	b.Files[b.SetDir(closing)+"/"+fsx.TempPrefix+"x"] = []byte("x")
	b.Write()
	if got := coReport(t, b); !strings.HasPrefix(got, "unexpected-file "+b.SetDir(closing)) || strings.Contains(got, "\n") {
		t.Errorf("a temporary name:\n%s", got)
	}
	empty := coNew(t)
	empty.Close(empty.Birth("A", "B"), coPrefix())
	if err := os.MkdirAll(filepath.Join(empty.Dir, "trust", "1-00000000"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := coReport(t, empty); !strings.HasPrefix(got, "unexpected-file trust/1-00000000") || !strings.Contains(got, "was stopped and closed") {
		t.Errorf("an empty folder:\n%s", got)
	}
}

func TestOneKeyUnderTheLabelsOfTwoBirthsIsFound(t *testing.T) {
	b := coNew(t)
	b.Birth("A", "B")
	b.Birth("C", "D")
	pin := b.Root("A").X509SPKISHA256
	b.EditRoot("C", func(r *files.RootJSON) { r.X509SPKISHA256 = pin })
	coWant(t, b, "one key is named by two labels: A and C")
}

// A bundle of a person holds no key of a company.
func TestACompanyRootInAPersonsBundleIsFound(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.EditRoot = func(r *files.RootJSON) {
		if r.Label == "B" {
			r.VouchedBy, r.Vouches, r.StoreRef.Row = "", nil, 3
			r.X509SPKISHA256, r.RemovalSHA256 = strings.Repeat("1", 64), strings.Repeat("2", 64)
		}
	}
	b.Adopt()
	b.Birth()
	if got := rvFindings(t, b); !strings.Contains(got, "applied does not say make-company-key") {
		t.Errorf("findings:\n%s", got)
	}
}

func TestAnOpenCompanyBirthIsUnfinished(t *testing.T) {
	b := coNew(t)
	b.Birth("A", "B").Record = nil
	b.Write()
	got := coReport(t, b)
	if !strings.Contains(got, "unfinished-ceremony sealed/cards/root-1-") || !strings.Contains(got, "unfinished-ceremony sealed/cards/root-2-") ||
		strings.Contains(got, "sealed-unlisted") {
		t.Errorf("findings:\n%s", got)
	}
}

func TestWhatAClosedCompanyBirthMayNotList(t *testing.T) {
	all := coPrefix("trust/", "roots/", "sealed/")
	for name, c := range map[string]struct {
		change func(b *companytest.Bundle, birth, closing *companytest.Ceremony)
		want   string
	}{
		"an attempt that names a root": {func(b *companytest.Bundle, birth, _ *companytest.Ceremony) {
			coEdit(b, birth.Path(files.AttemptFile), `"version"`, `"root":"A","version"`)
		}, "it closes a company's birth, and its attempt names a root"},
		"an attempt that names a root, nothing listed": {func(b *companytest.Bundle, birth, closing *companytest.Ceremony) {
			closing.Record.Artifacts = []files.FileRef{}
			coEdit(b, birth.Path(files.AttemptFile), `"version"`, `"root":"A","version"`)
		}, "it closes a company's birth, and its attempt names a root"},
		"two sealed files of one card": {func(b *companytest.Bundle, _, closing *companytest.Ceremony) {
			data := []byte("x")
			path := files.SealedCardPath("root-1", files.Digest(data))
			b.Files[path] = data
			closing.Record.Artifacts = append(closing.Record.Artifacts, files.FileRef{Path: path})
		}, "not the one of a card of the birth"},
		"a sealed file of another card": {func(b *companytest.Bundle, _, closing *companytest.Ceremony) {
			data := []byte("x")
			path := files.SealedCardPath("root-3", files.Digest(data))
			b.Files[path] = data
			closing.Record.Artifacts = append(closing.Record.Artifacts, files.FileRef{Path: path})
		}, "not the one of a card of the birth"},
		"a file of the set that no birth writes": {func(b *companytest.Bundle, _, closing *companytest.Ceremony) {
			path := b.SetDir(closing) + "/other"
			b.Files[path] = []byte("x")
			closing.Record.Artifacts = append(closing.Record.Artifacts, files.FileRef{Path: path})
		}, "writes no file of this name"},
		"a set of another number": {func(b *companytest.Bundle, _, closing *companytest.Ceremony) {
			path := "trust/7-00000000/ca-bundle.pem"
			b.Files[path] = []byte("x")
			closing.Record.Artifacts = append(closing.Record.Artifacts, files.FileRef{Path: path})
		}, "its trust number is not the one"},
	} {
		t.Run(name, func(t *testing.T) {
			b := coNew(t)
			birth := b.Birth("A", "B")
			c.change(b, birth, b.Close(birth, all))
			coWant(t, b, c.want)
		})
	}
}

func TestAChangedCompanyBirthIsFound(t *testing.T) {
	type change func(b *companytest.Bundle, c *companytest.Ceremony)
	root := func(label string, edit func(*files.RootJSON)) change {
		return func(b *companytest.Bundle, _ *companytest.Ceremony) { b.EditRoot(label, edit) }
	}
	plan := func(old, with string) change {
		return func(b *companytest.Bundle, c *companytest.Ceremony) { coEdit(b, c.Path(files.PlanFile), old, with) }
	}
	drop := func(suffix string) change {
		return func(b *companytest.Bundle, c *companytest.Ceremony) { coDrop(b, c, suffix) }
	}
	births := func(keep func(string) bool) change {
		return func(b *companytest.Bundle, c *companytest.Ceremony) { coLines(b, c, keep) }
	}
	without := func(word, label string) func(string) bool {
		return func(l string) bool { return !strings.Contains(l, `"label":"`+label+`"`) || !strings.Contains(l, word) }
	}
	journal := func(old func(b *companytest.Bundle) string, with func(b *companytest.Bundle) string) change {
		return func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, c.Path(files.SignaturesFile), old(b), with(b))
		}
	}
	zero := strings.Repeat("0", 64)
	for name, c := range map[string]struct {
		change change
		want   string
	}{
		"another pin in root.json": {root("A", func(r *files.RootJSON) { r.X509SPKISHA256 = zero }), "root list does not hold the pin"},
		"another fingerprint":      {root("B", func(r *files.RootJSON) { r.OpenPGPFingerprint = zero[:40] }), "root list does not hold the pin"},
		"another card":             {root("A", func(r *files.RootJSON) { r.StoreRef.Serial = "9" }), "names another card or row than the plan"},
		"another row":              {root("B", func(r *files.RootJSON) { r.StoreRef.Row = 4 }), "names another card or row than the plan"},
		"one card for both":        {root("B", func(r *files.RootJSON) { r.StoreRef.Serial = "1234567" }), "the two root.json files name one card"},
		"one key in both": {func(b *companytest.Bundle, _ *companytest.Ceremony) {
			pin := b.Root("A").X509SPKISHA256
			b.EditRoot("B", func(r *files.RootJSON) { r.X509SPKISHA256 = pin })
		}, "one key is named by two labels"},
		"a software root": {root("A", func(r *files.RootJSON) {
			r.StoreRef, r.Store = nil, files.StoreSoftware
		}), "is not that of a company's key"},
		"another revocation in root.json": {root("A", func(r *files.RootJSON) { r.Revocations["superseded"] = zero }), "removal authorisation, as its root.json"},
		"another removal in root.json":    {root("A", func(r *files.RootJSON) { r.RemovalSHA256 = zero }), "removal authorisation, as its root.json"},
		"a revocation less": {func(_ *companytest.Bundle, c *companytest.Ceremony) {
			c.Record.Revocations = c.Record.Revocations[1:]
		}, "removal authorisation"},

		"no attestation of a key": {drop("roots/A/attestation/slot-86.pem"), "slot-86.pem, an attestation file"},
		"no card certificate":     {drop("roots/B/attestation/card.pem"), "card.pem, an attestation file"},
		"no result of the card":   {drop("roots/B/attestation/result.json"), "result.json, an attestation file"},
		"no attestation, no key":  {drop("roots/A/attestation/slot-87.pem"), "which was not made or adopted"},
		"no recovery files of one key": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coDrop(b, c, "roots/A/recovery.pub.pem")
			coDrop(b, c, "roots/A/recovery-pair.json")
		}, "the recovery file of one label"},
		"pairs without their public files": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coDrop(b, c, "recovery.pub.pem")
		}, "without the other"},
		"a public file without its pair": {drop("roots/A/recovery-pair.json"), "without the other"},
		"the pair of another key": {func(b *companytest.Bundle, _ *companytest.Ceremony) {
			b.Files["roots/A/recovery-pair.json"] = b.Files["roots/B/recovery-pair.json"]
		}, "the recovery-pair.json of A does not hold the key of its recovery.pub.pem"},
		"a pair of another version": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, "roots/A/recovery-pair.json", `"version":1`, `"version":2`)
		}, "the recovery-pair.json of A cannot be read"},
		"no pair in software": {drop("roots/A/recovery-software-pair.json"), "the pair in software"},
		"a pair in software that does not read": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, "roots/A/recovery-software-pair.json", `"version":1`, `"version":2`)
		}, "roots/A/recovery-software-pair.json cannot be read"},
		"the attestation of another key": {func(b *companytest.Bundle, _ *companytest.Ceremony) {
			b.Files["roots/A/attestation/slot-89.pem"] = b.Files["roots/B/attestation/slot-89.pem"]
		}, "the attestation of the recovery key of A is not of the key of its pair"},
		"no recovery files though planned": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coDrop(b, c, "recovery.pub.pem")
			coDrop(b, c, "recovery-pair.json")
			coDrop(b, c, "recovery-software-pair.json")
			coDrop(b, c, "slot-89.pem")
			coLines(b, c, func(l string) bool { return !strings.Contains(l, "recovery") })
		}, "does not say that the recovery key of A was made and then proven"},
		"an attestation that is gone": {func(b *companytest.Bundle, _ *companytest.Ceremony) {
			delete(b.Files, "roots/A/attestation/slot-86.pem")
		}, "file-missing roots/A/attestation/slot-86.pem"},
		"another recovery key": {func(b *companytest.Bundle, _ *companytest.Ceremony) {
			b.Files["roots/A/recovery.pub.pem"] = b.Files["roots/B/recovery.pub.pem"]
		}, "is not the key that the journal of births names"},

		"no proof line":      {births(without("recovery-proven", "B")), "made and then proven"},
		"no X.509 line":      {births(without("x509-root", "A")), "has not the X.509 key"},
		"no OpenPGP line":    {births(without("openpgp-primary", "B")), "no OpenPGP primary"},
		"no lines of births": {births(func(string) bool { return false }), "cannot be read"},
		"a line twice": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			path := c.Path(files.BirthsFile)
			first, _, _ := strings.Cut(string(b.Files[path]), "\n")
			b.Files[path] = append(b.Files[path], first+"\n"...)
		}, "a second time"},
		"a line of another label": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			path := c.Path(files.BirthsFile)
			first, _, _ := strings.Cut(string(b.Files[path]), "\n")
			b.Files[path] = append(b.Files[path], strings.Replace(first, `"label":"A"`, `"label":"C"`, 1)+"\n"...)
		}, "exactly the lines"},

		"no sealed file": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			c.Record.Artifacts = slices.DeleteFunc(c.Record.Artifacts, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, "sealed/cards/root-2") })
		}, "sealed file of each of the two cards"},
		"a sealed file of a third card": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			data := []byte("x")
			path := files.SealedCardPath("root-3", files.Digest(data))
			b.Files[path] = data
			c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: path})
		}, "not the one of a card of the birth"},

		"another number in the plan": {plan(`"trust_sequence":1`, `"last_record_sha256":"`+zero+`","trust_sequence":2`),
			"trust_sequence is not that of its plan"},
		"another sequence in the list": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, b.SetDir(c)+"/root-list.json", `"sequence":1`, `"sequence":3`)
		}, "sequence of its root list"},
		"a third key in the list": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, b.SetDir(c)+"/root-list.json", `"roots":[`, `"roots":[{"label":"C","openpgp_fingerprint":"`+zero[:40]+`"},`)
		}, "another number of keys"},
		"an anchor": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, b.SetDir(c)+"/root-list.json", `{`, `{"last_record_sha256":"`+zero+`",`)
		}, "anchor-unknown"},

		"a signature less": {func(_ *companytest.Bundle, c *companytest.Ceremony) {
			c.Record.Signatures = c.Record.Signatures[:10]
		}, `"root-list" is missing`},
		"a signature by an unknown label": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, c.Path(files.PlanFile), `"key":"A"`, `"key":"Z"`)
			c.Record.Signatures[0].(map[string]any)["key"] = "Z"
		}, "by the key Z, which was not made"},
		"a signature of an unknown kind": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, c.Path(files.PlanFile), `"kind":"root-removal"`, `"kind":"other"`)
			c.Record.Signatures[4].(map[string]any)["kind"] = "other"
		}, `"A other" is missing, extra`},
		"the X.509 pin of another label in the journal": {journal(
			func(b *companytest.Bundle) string { return b.Root("A").X509SPKISHA256 },
			func(b *companytest.Bundle) string { return b.Root("B").X509SPKISHA256 }), "and the plan does not name that key there"},
		"a fingerprint on an X.509 kind": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, c.Path(files.SignaturesFile), `"key":"`+b.Root("A").X509SPKISHA256, `"key":"`+b.Root("A").OpenPGPFingerprint)
		}, "and the plan does not name that key there"},
		"another revocation signature": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			c.Record.Signatures[1].(map[string]any)["signature_sha256"] = zero
		}, "the revocation signature compromised of A"},

		"a root.json that cannot be read": {func(b *companytest.Bundle, _ *companytest.Ceremony) {
			b.Files["roots/A/root.json"] = []byte("{}")
		}, "the root.json of A cannot be read"},

		"applied does not say the birth": {func(_ *companytest.Bundle, c *companytest.Ceremony) {
			c.Record.Applied, c.Record.Signatures = nil, nil
		}, "applied does not say make-company-key"},
		"the plan of another birth": {plan(`"object":"A"`, `"object":"C"`), "the plan cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			b := coNew(t)
			c.change(b, b.Birth("A", "B"))
			coWant(t, b, c.want)
		})
	}
}

func TestRevocationMaterialInTheBundleIsFound(t *testing.T) {
	b := coNew(t)
	c := b.Birth("A", "B")
	var want []string
	for name, data := range c.Outside {
		label := "A"
		if strings.Contains(name, b.Root("B").X509SPKISHA256) || strings.Contains(name, b.Root("B").OpenPGPFingerprint) {
			label = "B"
		}
		path := "roots/" + label + "/" + name
		if strings.Contains(name, "compromised") {
			path = name
		}
		b.Files[path] = data
		want = append(want, "file-unlisted "+path+": it is revocation material")
	}
	if len(want) != 6 {
		t.Fatalf("%d files apart", len(want))
	}
	coWant(t, b, want...)
}

// halfBornBirth is a birth that first deletes three keys for the label A: two that the plan names by digest, and one
// that it does not.
func halfBornBirth(b *companytest.Bundle) *companytest.Ceremony {
	key := func(digest string) *files.HalfBornKey {
		return &files.HalfBornKey{Ceremony: "20261101T100000Z-apply", Label: "C", PublicKeySHA256: digest}
	}
	b.HalfBorn = map[string]*files.CompanyHalfBorn{"A": {
		X509Root: key(files.Digest([]byte("x"))), OpenPGPPrimary: key(files.Digest([]byte("o"))), BackupRecovery: key(""),
	}}
	return b.Birth("A", "B")
}

// The lines of the deletes are not keys that the birth made: each is held to half_born of the plan.
func TestTheDeletesOfACompanyBirthAreHeldToItsPlan(t *testing.T) {
	b := coNew(t)
	halfBornBirth(b)
	coClean(t, b)

	const unlisted = "a line of a delete that the plan does not list"
	const gone = "no line for the delete of a key of A that the plan lists"
	edit := func(change func(line string) string) func(*companytest.Bundle, *companytest.Ceremony) {
		return func(b *companytest.Bundle, c *companytest.Ceremony) {
			path, first := c.Path(files.BirthsFile), true
			var out strings.Builder
			for l := range strings.Lines(string(b.Files[path])) {
				if first {
					l, first = change(l), false
				}
				out.WriteString(l)
			}
			b.Files[path] = []byte(out.String())
		}
	}
	replace := func(old, with string) func(*companytest.Bundle, *companytest.Ceremony) {
		return edit(func(l string) string { return strings.Replace(l, old, with, 1) })
	}
	for name, c := range map[string]struct {
		change func(*companytest.Bundle, *companytest.Ceremony)
		want   []string
	}{
		"a line twice":        {edit(func(l string) string { return l + l }), []string{unlisted}},
		"a line is not there": {edit(func(string) string { return "" }), []string{gone}},
		"another digest":      {replace(files.Digest([]byte("x")), files.Digest([]byte("y"))), []string{unlisted, gone}},
		"another slot":        {replace("1234567/"+files.RootCardSlots(companytest.Row)[0], "1234567/"+files.RootCardSlots(companytest.Row)[2]), []string{unlisted, gone}},
		"another label":       {replace(`"label":"A"`, `"label":"B"`), []string{unlisted, gone}},
		"another store":       {replace(`"store":"piv"`, `"store":"openpgp"`), []string{unlisted, gone}},
	} {
		t.Run(name, func(t *testing.T) {
			b := coNew(t)
			c.change(b, halfBornBirth(b))
			coWant(t, b, c.want...)
		})
	}
}

// coRenew adds a completed apply that lists a root list of the keys of the birth, of the trust number given.
func coRenew(b *companytest.Bundle, birth *companytest.Ceremony, number int) {
	last := b.Write()
	c := &companytest.Ceremony{Folder: "20261201T100000Z-apply"}
	sequence := int64(number)
	c.Record = &files.Record{Version: 1, Ceremony: c.Folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted,
		TrustSequence: sequence, Wanted: []files.FileRef{{Path: "ritueel.yaml"}}}
	for _, n := range []string{"root-list.json", "root-list.jws", "ca-bundle.pem", "keyring.gpg"} {
		data := string(b.Files[b.SetDir(birth)+"/"+n])
		if n == "root-list.json" {
			data = strings.Replace(data, fmt.Sprintf(`"sequence":%d`, birth.Sequence), fmt.Sprintf(`"sequence":%d`, number), 1)
			data = strings.Replace(data, "{", `{"last_record_sha256":"`+last+`",`, 1)
		}
		p := fmt.Sprintf("trust/%d-aaaaaaaa/%s", number, n)
		b.Files[p] = []byte(data)
		c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: p})
	}
	plan, err := canonjson.Marshal(&files.Plan{Version: 1, Ceremony: c.Folder, Command: files.CommandApply, TrustSequence: &sequence, LastRecordSHA256: last})
	if err != nil {
		panic(err)
	}
	b.Files[c.Path(files.PlanFile)] = plan
	b.Files[c.Path(files.TranscriptFile)] = []byte("t")
	b.Files[c.Path("wanted/ritueel.yaml")] = b.Files["ritueel.yaml"]
	b.Ceremonies = append(b.Ceremonies, c)
	b.Write()
}

// coState is the State of the bundle, whose report must be clean.
func coState(t *testing.T, b *companytest.Bundle) *history.State {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	in, err := history.Inspect(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	if in.State == nil {
		t.Fatalf("no state: %v\n%s", in.OrderErr, coReport(t, b))
	}
	return in.State
}

// The set of a closed birth is not trust: its keys are no returns and it is not the last trusted list. Its number
// stays taken.
func TestTheSetOfAClosedCompanyBirthIsNotTrust(t *testing.T) {
	bundle := func(t *testing.T) (*companytest.Bundle, *companytest.Ceremony) {
		b := coNew(t)
		good := b.Birth("A", "B")
		b.Close(b.Birth("C", "D"), coPrefix("trust/", "roots/", "sealed/"))
		return b, good
	}
	state := func(t *testing.T, b *companytest.Bundle, lists int, last string) {
		t.Helper()
		st := coState(t, b)
		if len(st.Lists) != lists || st.Newest == nil || st.NewestListed == nil || st.Newest.Name != last || st.NewestListed.Name != last {
			t.Fatalf("lists %d, newest %+v, newest listed %+v, want %d and %s", len(st.Lists), st.Newest, st.NewestListed, lists, last)
		}
	}
	b, good := bundle(t)
	state(t, b, 1, strings.TrimPrefix(b.SetDir(good), "trust/"))
	coRenew(b, good, 3)
	coClean(t, b)
	state(t, b, 2, "3-aaaaaaaa")

	taken, first := bundle(t)
	coRenew(taken, first, 2)
	coWant(t, taken, "trust-sequence trust/2-aaaaaaaa: the number in its name, 2, is not higher than 2")
}

// The set of a closed birth takes its place in the chain from the record that closed the birth, not from the start
// of the chain: a closed birth after a renewal is sound.
func TestTheSetOfAClosedCompanyBirthStandsAtItsClosingRecord(t *testing.T) {
	b := coNew(t)
	coRenew(b, b.Birth("A", "B"), 2)
	b.Close(b.Birth("C", "D"), coPrefix("trust/", "roots/", "sealed/"))
	coClean(t, b)
}

// A closed birth whose number is not higher than the number of the set before it in the chain is found.
func TestTheSetOfAClosedCompanyBirthWithALowNumberIsFound(t *testing.T) {
	b := coNew(t)
	coRenew(b, b.Birth("A", "B"), 5)
	// The next birth takes the number after the highest folder, so the renewed set is put aside while it is made.
	aside := map[string][]byte{}
	for path, data := range b.Files {
		if strings.HasPrefix(path, "trust/5-") {
			aside[path] = data
			delete(b.Files, path)
		}
	}
	birth := b.Birth("C", "D")
	dead := b.SetDir(birth)
	maps.Copy(b.Files, aside)
	b.Close(birth, coPrefix("trust/", "roots/", "sealed/"))
	coWant(t, b, "trust-sequence "+dead+": the number in its name, 2, is not higher than 5")
}

// The names of a closed birth are known from its root.json, and every folder of a label is looked in.
func TestRevocationMaterialOfAClosedCompanyBirthIsFound(t *testing.T) {
	b := coNew(t)
	good := b.Birth("A", "B")
	closed := b.Birth("C", "D")
	b.Close(closed, coPrefix("trust/", "roots/", "sealed/"))
	var want []string
	put := func(dir string, outside map[string][]byte, pin string) {
		name := pin + ".removal.jws"
		b.Files[dir+name] = outside[name]
		want = append(want, "file-unlisted "+dir+name+": it is revocation material")
	}
	put("roots/C/attestation/", closed.Outside, b.Root("C").X509SPKISHA256)
	put("roots/D/", good.Outside, b.Root("A").X509SPKISHA256)
	put("roots/B/attestation/", good.Outside, b.Root("B").X509SPKISHA256)
	coWant(t, b, want...)
}

// With the switch off the bundle is judged as before: nothing of a company's birth is read.
func TestACompanyBundleWithTheSwitchOff(t *testing.T) {
	b := coNew(t)
	b.Birth("A", "B")
	restore := wanted.SetCardBornKeys(false)
	defer restore()
	got := coReport(t, b)
	if !strings.Contains(got, "record-invalid") || !strings.Contains(got, "unknown member") && !strings.Contains(got, "not written by this version") {
		t.Errorf("findings:\n%s", got)
	}
}
