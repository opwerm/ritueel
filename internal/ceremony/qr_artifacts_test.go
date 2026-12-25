package ceremony_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/strictjson"
)

// The artifacts of an adoption over adoptions of the three kinds of key, with user IDs kept, added and retired, with and
// without a direct-key signature, with two and four reasons of revocation.

// qrCodeWords are words that are names in the code, which no text that a person reads holds.
var qrCodeWords = []string{"ReadRootJSON", "ArtifactError", "files.", "ceremony.", "nil", "%!", "panic", "Err", "struct", "map[", "0x", "goroutine", "runtime", "interface", "()", "openpgp:", "fsx:", "trustset:", "strictjson:", "canonjson:", "jsonset:", "software:", "keystore:", "history:", "personalset:", "ceremony:", "fs.", "os.", "errors.", "context."}

// qrIdentifier matches a name in the code that is spelled in capitals inside a word (ReadRootJSON, ErrNotExist), once the words
// of the page that are spelled so (OpenPGP, X.509) are taken out.
var qrIdentifier = regexp.MustCompile(`[a-z][A-Z]|[A-Z][a-z]+[A-Z]|\b[a-z]+_[a-z_]+\(`)

// qrReadable is qrRefusal for a caller that has no use for the error.
func qrReadable(t testing.TB, what string, err error) {
	t.Helper()
	_ = qrRefusal(t, what, err)
}

// qrRefusal fails unless err is an artifact error whose text a person can read: printable ASCII, no name of the code
// and a reason that says something. It returns the error.
func qrRefusal(t testing.TB, what string, err error) *ceremony.ArtifactError {
	t.Helper()
	var ae *ceremony.ArtifactError
	if !errors.As(err, &ae) {
		t.Errorf("%s: err = %v, want an artifact error", what, err)
		return nil
	}
	text := err.Error()
	if !pfPrintable(text) || len(ae.Reason) < 8 || ae.Member == "" || ae.Artifact == "" {
		t.Errorf("%s: the refusal does not read as a sentence: %q", what, text)
	}
	for _, w := range qrCodeWords {
		if strings.Contains(text, w) {
			t.Errorf("%s: the refusal holds %q, a name in the code: %s", what, w, text)
		}
	}
	if m := qrIdentifier.FindString(strings.ReplaceAll(text, "OpenPGP", "Openpgp")); m != "" {
		t.Errorf("%s: the refusal holds %q, which is spelled as a name in the code: %s", what, m, text)
	}
	return ae
}

func TestTheArtifactsOfEveryKindOfAdoptionAreBuiltAndAccepted(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		arts, err := ceremony.BuildAdoptedArtifacts(q.plan, q.made)
		if err != nil {
			t.Fatalf("BuildAdoptedArtifacts: %v", err)
		}
		if err := ceremony.CheckAdoptedRootJSON(arts.RootJSON, q.plan, q.made); err != nil {
			t.Errorf("CheckAdoptedRootJSON: %v", err)
		}
		r, err := files.ReadRootJSON(arts.RootJSON)
		if err != nil || !r.Adopted {
			t.Fatalf("root.json: %+v, %v", r, err)
		}
		// one digest for each reason of the plan, and the entries of the record in the order of the plan
		if len(r.Revocations) != len(q.plan.Adoption.Reasons) || len(arts.Revocations) != len(q.plan.Adoption.Reasons) {
			t.Fatalf("%d reasons in root.json, %d entries, the plan has %d", len(r.Revocations), len(arts.Revocations), len(q.plan.Adoption.Reasons))
		}
		for i, e := range arts.Revocations {
			if e.Reason != q.plan.Adoption.Reasons[i] || e.Label != "A" || e.SHA256 != q.made.Revocations[i].SHA256 || r.Revocations[e.Reason] != e.SHA256 {
				t.Errorf("entry %d: %+v", i+1, e)
			}
		}
		// the direct-key signature is a plan entry of the subject A, and only a key that has one has it
		var direct bool
		for _, s := range q.plan.AdoptSignatures {
			direct = direct || (s.Kind == "primary-self-signature" && s.Subject == "A")
		}
		if direct != q.cfg.direct || q.plan.Adoption.DirectKey != q.cfg.direct {
			t.Errorf("a direct-key signature in the plan: %t, plan member %t, configuration %t", direct, q.plan.Adoption.DirectKey, q.cfg.direct)
		}
		// the set is written whole and passes its check
		run := qrStart(t, q)
		run.journals()
		run.artifacts()
		if err := ceremony.CheckAdoptedSet(run.b.raw, run.arts.SetDir, q.plan.Adoption.Fingerprint, q.made.CertificateSHA256); err != nil {
			t.Errorf("CheckAdoptedSet: %v", err)
		}
		// the artifacts of one adoption do not pass the checks of another
		for j := range qrCfgs {
			o := qrMade(t, j)
			if o.plan.Adoption.Fingerprint == q.plan.Adoption.Fingerprint {
				continue
			}
			if err := ceremony.CheckAdoptedRootJSON(arts.RootJSON, o.plan, o.made); err == nil {
				t.Errorf("the root.json of this adoption passes the check against %q", o.cfg.name)
			}
			if err := ceremony.CheckAdoptedSet(run.b.raw, run.arts.SetDir, o.plan.Adoption.Fingerprint, o.made.CertificateSHA256); err == nil {
				t.Errorf("the set of this adoption passes the check against %q", o.cfg.name)
			}
		}
	})
}

// qrRootJSONVariants are root.json texts made from the good one with one member changed, written by hand with the
// standard encoder: some are not what the reader reads, which is the point.
func qrRootJSONVariants(t testing.TB, good []byte, otherFP, otherDigest string) map[string]struct {
	b      []byte
	member string // the member that the refusal names, or "" when any is named
} {
	t.Helper()
	var base map[string]any
	if err := json.Unmarshal(good, &base); err != nil {
		t.Fatal(err)
	}
	revs := func(m map[string]any) map[string]any { return m["revocations"].(map[string]any) }
	edits := map[string]struct {
		edit   func(m map[string]any)
		member string
	}{
		"another label":                         {func(m map[string]any) { m["label"] = "B" }, "label"},
		"the store piv":                         {func(m map[string]any) { m["store"] = "piv" }, "file"},
		"the store aws-kms":                     {func(m map[string]any) { m["store"] = "aws-kms" }, "file"},
		"another ceremony time":                 {func(m map[string]any) { m["created_at"] = "2026-11-26T12:00:01Z" }, "created_at"},
		"the ceremony time a day later":         {func(m map[string]any) { m["created_at"] = "2026-11-27T12:00:00Z" }, "created_at"},
		"the fingerprint of another key":        {func(m map[string]any) { m["openpgp_fingerprint"] = otherFP }, "openpgp_fingerprint"},
		"the fingerprint in capitals":           {func(m map[string]any) { m["openpgp_fingerprint"] = strings.ToUpper(m["openpgp_fingerprint"].(string)) }, "file"},
		"another creation time of the key":      {func(m map[string]any) { m["openpgp_created"] = "2020-01-01T00:00:00Z" }, "openpgp_created"},
		"the creation time a second later":      {func(m map[string]any) { m["openpgp_created"] = "2023-11-14T22:13:21Z" }, "openpgp_created"},
		"no revocations":                        {func(m map[string]any) { delete(m, "revocations") }, "file"},
		"revocations as an empty object":        {func(m map[string]any) { m["revocations"] = map[string]any{} }, "file"},
		"a reason that is not a reason":         {func(m map[string]any) { revs(m)["lost"] = otherDigest }, "file"},
		"not adopted":                           {func(m map[string]any) { m["adopted"] = false }, "file"},
		"no member adopted":                     {func(m map[string]any) { delete(m, "adopted") }, "adopted"},
		"adopted as a text":                     {func(m map[string]any) { m["adopted"] = "true" }, "file"},
		"another version":                       {func(m map[string]any) { m["version"] = 2 }, "file"},
		"a test member":                         {func(m map[string]any) { m["test"] = true }, "test"},
		"an X.509 pin":                          {func(m map[string]any) { m["x509_spki_sha256"] = otherDigest }, "file"},
		"a removal digest":                      {func(m map[string]any) { m["removal_sha256"] = otherDigest }, "file"},
		"a member that nobody writes":           {func(m map[string]any) { m["note"] = "x" }, "file"},
		"a pin and the test member of a root":   {func(m map[string]any) { m["x509_spki_sha256"], m["test"] = otherDigest, true }, "file"},
		"a number for the label":                {func(m map[string]any) { m["label"] = 1 }, "file"},
		"a null for the creation time of a key": {func(m map[string]any) { m["openpgp_created"] = nil }, "file"},
	}
	out := map[string]struct {
		b      []byte
		member string
	}{}
	for name, e := range edits {
		m := maps.Clone(base)
		rv := map[string]any{}
		for k, v := range base["revocations"].(map[string]any) {
			rv[k] = v
		}
		m["revocations"] = rv
		e.edit(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = struct {
			b      []byte
			member string
		}{b, e.member}
	}
	// each member removed in turn
	for k := range base {
		m := maps.Clone(base)
		delete(m, k)
		b, _ := json.Marshal(m)
		member := "file"
		if k == "adopted" {
			member = "adopted"
		}
		out["no member "+k] = struct {
			b      []byte
			member string
		}{b, member}
	}
	// each digest of a reason changed in turn, one reason added or removed, and two reasons that trade their digests
	reasons := slices.Sorted(maps.Keys(base["revocations"].(map[string]any)))
	for _, w := range reasons {
		m := maps.Clone(base)
		rv := map[string]any{}
		for k, v := range base["revocations"].(map[string]any) {
			rv[k] = v
		}
		rv[w] = otherDigest
		m["revocations"] = rv
		b, _ := json.Marshal(m)
		out["another digest for "+w] = struct {
			b      []byte
			member string
		}{b, "revocations"}
		if len(rv) > 2 || (w != "compromised" && w != "superseded") {
			m2 := maps.Clone(base)
			rv2 := map[string]any{}
			for k, v := range base["revocations"].(map[string]any) {
				rv2[k] = v
			}
			delete(rv2, w)
			m2["revocations"] = rv2
			b2, _ := json.Marshal(m2)
			member := "revocations"
			if w == "compromised" || w == "superseded" {
				member = "file" // the reader refuses the two that are always made
			}
			out["no reason "+w] = struct {
				b      []byte
				member string
			}{b2, member}
		}
	}
	if len(reasons) >= 2 {
		m := maps.Clone(base)
		rv := map[string]any{}
		for k, v := range base["revocations"].(map[string]any) {
			rv[k] = v
		}
		rv[reasons[0]], rv[reasons[1]] = rv[reasons[1]], rv[reasons[0]]
		m["revocations"] = rv
		b, _ := json.Marshal(m)
		out["two reasons trade their digests"] = struct {
			b      []byte
			member string
		}{b, "revocations"}
	}
	for _, w := range []string{"retired", "no-reason"} {
		if _, has := base["revocations"].(map[string]any)[w]; !has {
			m := maps.Clone(base)
			rv := map[string]any{}
			for k, v := range base["revocations"].(map[string]any) {
				rv[k] = v
			}
			rv[w] = otherDigest
			m["revocations"] = rv
			b, _ := json.Marshal(m)
			out["a reason added: "+w] = struct {
				b      []byte
				member string
			}{b, "revocations"}
		}
	}
	// the same members in the forms that are not the canonical one
	indented, _ := json.MarshalIndent(base, "", "  ")
	out["indented"] = struct {
		b      []byte
		member string
	}{indented, "file"}
	for name, b := range map[string][]byte{
		"a line feed at the end": append(slices.Clone(good), '\n'),
		"a space at the start":   append([]byte(" "), good...),
		"a byte order mark":      append([]byte("\xef\xbb\xbf"), good...),
		"the file twice":         slices.Concat(good, good),
		"adopted twice":          bytes.Replace(good, []byte(`"adopted":true`), []byte(`"adopted":true,"adopted":true`), 1),
		"nothing":                nil,
		"null":                   []byte("null"),
		"a list":                 []byte("[]"),
		"an empty object":        []byte("{}"),
	} {
		out[name] = struct {
			b      []byte
			member string
		}{b, "file"}
	}
	return out
}

func TestTheCheckOfRootJSONRefusesEveryMemberChangedInEveryKindOfAdoption(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		arts, err := ceremony.BuildAdoptedArtifacts(q.plan, q.made)
		if err != nil {
			t.Fatal(err)
		}
		other := qrOtherKey(t, q)
		variants := qrRootJSONVariants(t, arts.RootJSON, other.plan.Adoption.Fingerprint, other.made.Revocations[0].SHA256)
		if len(variants) < 40 {
			t.Fatalf("only %d variants", len(variants))
		}
		for name, v := range variants {
			if bytes.Equal(v.b, arts.RootJSON) {
				t.Errorf("%s: the variant is the good file", name)
				continue
			}
			err := ceremony.CheckAdoptedRootJSON(v.b, q.plan, q.made)
			ae := qrRefusal(t, name, err)
			if ae != nil && v.member != "" && ae.Member != v.member {
				t.Errorf("%s: the refusal names the member %q, want %q: %v", name, ae.Member, v.member, err)
			}
		}
	})
}

// A root.json whose members all stand but whose digests are of the revocations of another key of the same shape is
// refused for the digests, and the words say which member.
func TestTheCheckOfRootJSONNamesTheRevocationsWhenTheDigestsAreAnotherKeys(t *testing.T) {
	a, b := qrMade(t, 0), qrMade(t, 2) // two keys of P-384 that are one key: the digests differ because the signatures do
	if a.plan.Adoption.Fingerprint != b.plan.Adoption.Fingerprint {
		t.Skip("two keys")
	}
	arts, err := ceremony.BuildAdoptedArtifacts(b.plan, b.made)
	if err != nil {
		t.Fatal(err)
	}
	err = ceremony.CheckAdoptedRootJSON(arts.RootJSON, a.plan, a.made)
	if err == nil {
		t.Fatal("the root.json of another adoption of the same key passes the check")
	}
	if ae := qrRefusal(t, "another adoption of the same key", err); ae != nil && ae.Member != "revocations" {
		t.Errorf("the refusal names %q: %v", ae.Member, err)
	}
}

// qrOtherKey is an adoption of the kit that is of another key than q.
func qrOtherKey(t testing.TB, q *qrAdoption) *qrAdoption {
	t.Helper()
	for i := range qrCfgs {
		if o := qrMade(t, i); o.plan.Adoption.Fingerprint != q.plan.Adoption.Fingerprint {
			return o
		}
	}
	t.Fatal("the kit holds one key")
	return nil
}

// ceremonyBuild is the root.json that the builder makes for an adoption of the kit.
func ceremonyBuild(q *qrAdoption) ([]byte, error) {
	arts, err := ceremony.BuildAdoptedArtifacts(q.plan, q.made)
	if err != nil {
		return nil, err
	}
	return arts.RootJSON, nil
}

// qrPlanWith is a copy of the plan of an adoption of the kit with its own copies of what a test edits.
func qrPlanWith(q *qrAdoption, edit func(p *ceremony.PlanOut)) *ceremony.PlanOut {
	p := *q.plan
	a := *q.plan.Adoption
	a.Reasons = slices.Clone(a.Reasons)
	p.Adoption = &a
	p.AdoptSignatures = slices.Clone(q.plan.AdoptSignatures)
	edit(&p)
	return &p
}

// qrMadeWith is a copy of what was made for an adoption of the kit with its own copies of what a test edits.
func qrMadeWith(q *qrAdoption, edit func(m *ceremony.AdoptionMade)) *ceremony.AdoptionMade {
	m := *q.made
	m.Signatures = slices.Clone(m.Signatures)
	m.Revocations = slices.Clone(m.Revocations)
	edit(&m)
	return &m
}

// The plan and what was made agree on the revocations, one for one: the builder and the check of root.json refuse every
// way in which they do not, also when the two lists have the same length.
func TestTheBuilderAndTheCheckRefusePlanAndMadeThatDisagreeOnTheRevocations(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		var at []int
		for i, s := range q.plan.AdoptSignatures {
			if s.Kind == "primary-revocation" {
				at = append(at, i)
			}
		}
		type c struct {
			plan *ceremony.PlanOut
			made *ceremony.AdoptionMade
		}
		cases := map[string]c{
			"a signature too many at the end": {q.plan, qrMadeWith(q, func(m *ceremony.AdoptionMade) { m.Signatures = append(m.Signatures, m.Signatures[len(m.Signatures)-1]) })},
			"a signature too many at the start": {q.plan, qrMadeWith(q, func(m *ceremony.AdoptionMade) {
				m.Signatures = append([]ceremony.MadeAdoptSignature{m.Signatures[0]}, m.Signatures...)
			})},
			"a reason of the plan that no signature makes": {qrPlanWith(q, func(p *ceremony.PlanOut) { p.Adoption.Reasons = append(p.Adoption.Reasons, "retired") }), q.made},
			"a reason of the plan lost":                    {qrPlanWith(q, func(p *ceremony.PlanOut) { p.Adoption.Reasons = p.Adoption.Reasons[:len(p.Adoption.Reasons)-1] }), q.made},
			"the reasons of the plan swapped": {qrPlanWith(q, func(p *ceremony.PlanOut) {
				r := p.Adoption.Reasons
				r[0], r[1] = r[1], r[0]
			}), q.made},
			"the reason of an entry of the plan changed": {qrPlanWith(q, func(p *ceremony.PlanOut) { p.AdoptSignatures[at[0]].Reason = "no-reason" }), q.made},
			"the reason of a made revocation changed":    {q.plan, qrMadeWith(q, func(m *ceremony.AdoptionMade) { m.Revocations[0].Reason = "no-reason" })},
			"a digest that is not a digest, made twice": {q.plan, qrMadeWith(q, func(m *ceremony.AdoptionMade) {
				m.Revocations[0].SHA256 = "abc"
				m.Signatures[at[0]].SignatureSHA256 = "abc"
			})},
			"a digest in capitals, made twice": {q.plan, qrMadeWith(q, func(m *ceremony.AdoptionMade) {
				m.Revocations[0].SHA256 = strings.ToUpper(m.Revocations[0].SHA256)
				m.Signatures[at[0]].SignatureSHA256 = m.Revocations[0].SHA256
			})},
			"the last reason the same as the first": {qrPlanWith(q, func(p *ceremony.PlanOut) {
				last := len(p.Adoption.Reasons) - 1
				p.Adoption.Reasons[last] = p.Adoption.Reasons[0]
				p.AdoptSignatures[at[last]].Reason = p.Adoption.Reasons[0]
			}), qrMadeWith(q, func(m *ceremony.AdoptionMade) { m.Revocations[len(m.Revocations)-1].Reason = m.Revocations[0].Reason })},
		}
		arts, err := ceremony.BuildAdoptedArtifacts(q.plan, q.made)
		if err != nil {
			t.Fatal(err)
		}
		for name, k := range cases {
			_, err := ceremony.BuildAdoptedArtifacts(k.plan, k.made)
			qrReadable(t, "the builder, "+name, err)
			qrReadable(t, "the check of root.json, "+name, ceremony.CheckAdoptedRootJSON(arts.RootJSON, k.plan, k.made))
		}
	})
}

// The cause of a refusal is kept for a caller and is not part of the text: the refusals of the checks of an adoption say
// their fault in plain words, and errors.Is and errors.As still reach what failed underneath.
func TestTheRefusalsOfTheChecksOfAnAdoptionKeepTheirCauseOutOfTheirWords(t *testing.T) {
	q := qrMade(t, 1)
	arts, err := ceremony.BuildAdoptedArtifacts(q.plan, q.made)
	if err != nil {
		t.Fatal(err)
	}
	var fe *files.FormatError
	var ve *files.VersionError
	// root.json that the reader refuses: a form, a version, a text that is no JSON
	version2 := bytes.Replace(arts.RootJSON, []byte(`"version":1`), []byte(`"version":2`), 1)
	for name, c := range map[string]struct {
		b     []byte
		check func(err error) bool
	}{
		"a member that is missing":     {bytes.Replace(arts.RootJSON, []byte(`"label":"A",`), nil, 1), func(err error) bool { return errors.As(err, &fe) }},
		"another version":              {version2, func(err error) bool { return errors.As(err, &ve) }},
		"no JSON":                      {[]byte("not json"), func(err error) bool { return errors.Is(err, strictjson.ErrMalformed) }},
		"a form that is not canonical": {append(slices.Clone(arts.RootJSON), '\n'), func(err error) bool { return errors.As(err, &fe) }},
	} {
		err := ceremony.CheckAdoptedRootJSON(c.b, q.plan, q.made)
		qrReadable(t, "root.json, "+name, err)
		if !c.check(err) {
			t.Errorf("root.json, %s: the cause is not reachable: %v", name, err)
		}
		err = ceremony.CheckStoredRevocations(context.Background(), &qrRevReader{packets: q.revs}, "A", c.b)
		qrReadable(t, "stored revocations, "+name, err)
		if !c.check(err) {
			t.Errorf("stored revocations, %s: the cause is not reachable: %v", name, err)
		}
	}
	// a plan whose key creation time is no time: the root.json cannot be written, and the writer's refusal is the cause
	bad := qrPlanWith(q, func(p *ceremony.PlanOut) { p.Adoption.Created = "yesterday" })
	_, err = ceremony.BuildAdoptedArtifacts(bad, q.made)
	qrReadable(t, "a creation time that is no time", err)
	if !errors.As(err, &fe) {
		t.Errorf("a creation time that is no time: the cause is not reachable: %v", err)
	}
	// a journal line that is not a line of the form
	r := qrStart(t, q)
	births, sigs := r.journals()
	sigs.Lines[0] = append(slices.Clone(sigs.Lines[0]), '\n')
	err = ceremony.CheckAdoptionJournals(q.plan, q.made, births, sigs)
	qrReadable(t, "a journal line with a line feed", err)
	if !errors.As(err, &fe) && !errors.Is(err, strictjson.ErrMalformed) {
		t.Errorf("a journal line with a line feed: the cause is not reachable: %v", err)
	}
	// the set: a folder that is gone, a link in place of the folder, a digest that is not the certificate's
	run := qrSetStart(t, q)
	ok := func(dir, sha string) error { return ceremony.CheckAdoptedSet(run.b.raw, dir, run.fp, sha) }
	err = ok(run.dir, strings.Repeat("1", 64))
	qrReadable(t, "a wrong digest", err)
	err = ok("trust/1-"+q.made.CertificateSHA256[:8]+"x", q.made.CertificateSHA256)
	qrReadable(t, "a folder name that is no name", err)
	qrOK(t, os.RemoveAll(run.setDir()))
	err = ok(run.dir, q.made.CertificateSHA256)
	qrReadable(t, "a set that is gone", err)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a set that is gone: the cause is not reachable: %v", err)
	}
	run = qrSetStart(t, q)
	target := filepath.Join(run.b.dir, "elsewhere")
	qrOK(t, os.Rename(run.setDir(), target))
	qrOK(t, os.Symlink(target, run.setDir()))
	err = ok(run.dir, q.made.CertificateSHA256)
	qrReadable(t, "a link in place of the set", err)
	if !errors.Is(err, fsx.ErrLink) {
		t.Errorf("a link in place of the set: the cause is not reachable: %v", err)
	}
	run = qrSetStart(t, q)
	other := qrOtherKey(t, q)
	aaWrite(t, run.pgp(), other.made.Certificate)
	err = ok(run.dir, q.made.CertificateSHA256)
	qrReadable(t, "the certificate of another key", err)
	if !errors.Is(err, openpgp.ErrAdoptedCertificate) {
		t.Errorf("the certificate of another key: the cause is not reachable: %v", err)
	}
}
