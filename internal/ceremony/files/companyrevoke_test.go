package files_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// companyRevokeDoc is the record of the revocation of a company's root key.
func companyRevokeDoc() map[string]any {
	const set = "trust/3-3fa9c1d2/"
	return map[string]any{
		"version":            2,
		"ceremony":           "20261114T100000Z-revoke",
		"command":            "revoke",
		"outcome":            "completed",
		"prev_record_sha256": dg('2'),
		"transcript_sha256":  dg('3'),
		"trust_sequence":     3,
		"confirmation":       map[string]any{"by": "typed", "at": "2026-11-14T10:00:00Z"},
		"root":               map[string]any{"label": "B", "store": "piv", "x509": dg('b'), "openpgp": strings.Repeat("b", 40)},
		"applied":            []any{map[string]any{"change": "revoke-company-key", "object": "roots/A"}},
		"signatures":         []any{map[string]any{"n": 1, "kind": "root-list", "subject": "root-list", "signature_sha256": dg('9')}},
		"artifacts": []any{ref(set+"ca-bundle.pem", '5'), ref(set+"keyring.gpg", '6'), ref(set+"root-list.json", '7'),
			ref(set+"root-list.jws", '8')},
		"revokes": map[string]any{
			"label": "A", "fingerprint": strings.Repeat("a", 40), "x509_spki_sha256": dg('a'), "reason": "compromised",
			"revocation_sha256": dg('c'), "removal_sha256": dg('d'), "base_set": "trust/2-3fa9c1d2", "trust_set": "trust/3-3fa9c1d2",
		},
	}
}

func TestTheRecordOfARevokedCompanyKeyIsRead(t *testing.T) {
	in := encode(t, companyRevokeDoc(), nil)
	r, err := files.ReadRecord(in)
	if err != nil {
		t.Fatal(err)
	}
	if !r.RevokesCompanyKey() || r.Revokes.X509SPKISHA256 != dg('a') || r.Revokes.RemovalSHA256 != dg('d') ||
		!slices.Equal(r.RootListSignatures(), []files.ListSignature{{Label: "B", SHA256: dg('9')}}) {
		t.Errorf("%+v, %v", r.Revokes, r.RootListSignatures())
	}
	out, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if want, err := canonjson.Canonicalize(in); err != nil || !bytes.Equal(out, want) {
		t.Errorf("it is written again as %s (%v)", out, err)
	}
	if p, err := files.ReadRecord(encode(t, revokeDoc(), nil)); err != nil || p.RevokesCompanyKey() || p.RootListSignatures() != nil {
		t.Errorf("the record of a person's key: %v", err)
	}
}

func TestTheRecordOfARevokedCompanyKeyIsStrict(t *testing.T) {
	in := setIn
	drop := func(outer, name string) func(map[string]any) {
		return func(m map[string]any) { delete(m[outer].(map[string]any), name) }
	}
	sign := func(name string, v any) func(map[string]any) {
		return func(m map[string]any) { m["signatures"].([]any)[0].(map[string]any)[name] = v }
	}
	for name, c := range map[string]struct {
		change func(map[string]any)
		member string
	}{
		"version 1":                   {set("version", 1), "version"},
		"no confirmation":             {without("confirmation"), "confirmation"},
		"a button":                    {in("confirmation", "by", "button"), "confirmation.by"},
		"a plan":                      {set("plan_sha256", dg('1')), "plan_sha256"},
		"wanted files":                {set("wanted", []any{ref("ritueel.yaml", '4')}), "wanted"},
		"another outcome":             {set("outcome", "closed"), "outcome"},
		"no record before":            {without("prev_record_sha256"), "prev_record_sha256"},
		"no root":                     {without("root"), "root"},
		"a root with no X.509":        {drop("root", "x509"), "root"},
		"a root with no OpenPGP":      {drop("root", "openpgp"), "root"},
		"a software root":             {in("root", "store", "software"), "root"},
		"signed by the revoked label": {in("root", "label", "A"), "root"},
		"signed by the revoked pin":   {in("root", "x509", dg('a')), "root"},
		"signed by the revoked print": {in("root", "openpgp", strings.Repeat("a", 40)), "root"},
		"no signature":                {without("signatures"), "signatures"},
		"two signatures": {func(m map[string]any) {
			m["signatures"] = append(m["signatures"].([]any), m["signatures"].([]any)[0])
		}, "signatures"},
		"another kind":          {sign("kind", "root-certificate"), "signatures"},
		"another number":        {sign("n", 2), "signatures"},
		"another subject":       {sign("subject", "B"), "signatures"},
		"an unknown member":     {sign("key", "B"), "signatures"},
		"no signature digest":   {sign("signature_sha256", "x"), "signatures"},
		"another reason":        {in("revokes", "reason", "retired"), "revokes.reason"},
		"no pin":                {drop("revokes", "x509_spki_sha256"), "revokes.x509_spki_sha256"},
		"an empty pin":          {in("revokes", "x509_spki_sha256", ""), "revokes.x509_spki_sha256"},
		"no removal":            {drop("revokes", "removal_sha256"), "revokes.removal_sha256"},
		"an empty removal":      {in("revokes", "removal_sha256", ""), "revokes.removal_sha256"},
		"no revocation digest":  {drop("revokes", "revocation_sha256"), "revokes.revocation_sha256"},
		"a short fingerprint":   {in("revokes", "fingerprint", "ab"), "revokes.fingerprint"},
		"the same set":          {in("revokes", "base_set", "trust/3-3fa9c1d2"), "revokes"},
		"another number of set": {set("trust_sequence", 4), "revokes"},
		"another object":        {set("applied", []any{map[string]any{"change": "revoke-company-key", "object": "roots/B"}}), "applied"},
		"a second change": {set("applied", []any{map[string]any{"change": "revoke-company-key", "object": "roots/A"},
			map[string]any{"change": "revoke-main-key", "object": "openpgp/A"}}), "applied"},
		"three files": {func(m map[string]any) { m["artifacts"] = m["artifacts"].([]any)[1:] }, "artifacts"},
		"a file beside the set": {func(m map[string]any) {
			m["artifacts"] = append([]any{ref("roots/A/root.json", '1')}, m["artifacts"].([]any)...)
		}, "artifacts"},
	} {
		_, err := files.ReadRecord(encode(t, companyRevokeDoc(), c.change))
		if err == nil {
			t.Errorf("%s: read", name)
			continue
		}
		t.Run(name, func(t *testing.T) { fault(t, err, c.member) })
	}
}

// certificateRevokeDoc is the record of the revocation of a key of a certificate root.
func certificateRevokeDoc() map[string]any {
	m := companyRevokeDoc()
	m["certificate_only"] = true
	delete(m["root"].(map[string]any), "openpgp")
	delete(m["revokes"].(map[string]any), "fingerprint")
	delete(m["revokes"].(map[string]any), "revocation_sha256")
	arts := m["artifacts"].([]any)
	m["artifacts"] = append(append([]any{}, arts[0]), arts[2:]...)
	return m
}

func TestTheRecordOfARevokedKeyOfACertificateRoot(t *testing.T) {
	in := encode(t, certificateRevokeDoc(), nil)
	r, err := files.ReadRecord(in)
	if err != nil {
		t.Fatal(err)
	}
	if !r.RevokesCompanyKey() || !r.CertificateOnly || r.Revokes.Fingerprint != "" || r.LowestVersion() != files.ExtendedVersion {
		t.Errorf("%+v", r)
	}
	out, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if want, err := canonjson.Canonicalize(in); err != nil || !bytes.Equal(out, want) {
		t.Errorf("it is written again as %s (%v)", out, err)
	}
	keyring := func(m map[string]any) {
		arts := m["artifacts"].([]any)
		m["artifacts"] = append([]any{arts[0], ref("trust/3-3fa9c1d2/keyring.gpg", '6')}, arts[1:]...)
	}
	for name, c := range map[string]struct {
		change func(map[string]any)
		member string
	}{
		"version 1":              {set("version", 1), "version"},
		"a false marker":         {set("certificate_only", false), "revokes.fingerprint"},
		"no marker":              {without("certificate_only"), "revokes.fingerprint"},
		"a fingerprint":          {setIn("revokes", "fingerprint", strings.Repeat("a", 40)), "revokes.fingerprint"},
		"an empty fingerprint":   {setIn("revokes", "fingerprint", ""), "revokes.fingerprint"},
		"a revocation":           {setIn("revokes", "revocation_sha256", dg('c')), "revokes.revocation_sha256"},
		"an empty revocation":    {setIn("revokes", "revocation_sha256", ""), "revokes.revocation_sha256"},
		"a root with OpenPGP":    {setIn("root", "openpgp", strings.Repeat("b", 40)), "root.openpgp"},
		"an empty OpenPGP":       {setIn("root", "openpgp", ""), "root.openpgp"},
		"no pin":                 {setIn("revokes", "x509_spki_sha256", ""), "revokes.x509_spki_sha256"},
		"a keyring":              {keyring, "artifacts"},
		"the marker of a person": {nil, "certificate_only"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := certificateRevokeDoc()
			if name == "the marker of a person" {
				doc = revokeDoc()
				confirmedBy(2, "typed")(doc)
				doc["certificate_only"] = true
			}
			_, err := files.ReadRecord(encode(t, doc, c.change))
			fault(t, err, c.member)
		})
	}
}

// revokeLists adds files to the new trust set of the record, in the order of the paths.
func revokeLists(names ...string) func(map[string]any) {
	return func(m map[string]any) {
		for _, name := range names {
			m["artifacts"] = append(m["artifacts"].([]any), ref("trust/3-3fa9c1d2/"+name, '4'))
		}
		slices.SortFunc(m["artifacts"].([]any), func(a, b any) int {
			return strings.Compare(a.(map[string]any)["path"].(string), b.(map[string]any)["path"].(string))
		})
	}
}

func revokeSigns(made ...files.ListSignature) func(map[string]any) {
	return func(m map[string]any) { m["signatures"] = files.CompanyRevokeSignatures(made...) }
}

// A key that has a CRL signs the next one before the root list, for both kinds of a root: the signature and the file stand together, and the CRL of the
// revoked key has no place there.
func TestTheRecordOfARevokedCompanyKeyHoldsTheCRLOfTheOther(t *testing.T) {
	signed := revokeSigns(files.ListSignature{Label: "B", SHA256: dg('9'), CRL: dg('8')})
	entry := func(i int, name string, v any) func(map[string]any) {
		return func(m map[string]any) { m["signatures"].([]any)[i].(map[string]any)[name] = v }
	}
	for kind, doc := range map[string]func() map[string]any{"a GPG half": companyRevokeDoc, "a certificate root": certificateRevokeDoc} {
		in := encode(t, doc(), both(signed, revokeLists("crl-B.pem")))
		if want := `"signatures":[{"kind":"crl","n":1,"signature_sha256":"` + dg('8') + `","subject":"B"},{"kind":"root-list","n":2,"signature_sha256":"` +
			dg('9') + `","subject":"root-list"}]`; !strings.Contains(string(in), want) {
			t.Errorf("%s: no %s in %s", kind, want, in)
		}
		r, err := files.ReadRecord(in)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if got := r.RootListSignatures(); !slices.Equal(got, []files.ListSignature{{Label: "B", SHA256: dg('9'), CRL: dg('8')}}) {
			t.Errorf("%s: %v", kind, got)
		}
		for name, c := range map[string]struct {
			change func(map[string]any)
			member string
		}{
			"a CRL that nobody signed":      {revokeLists("crl-B.pem"), "artifacts"},
			"a signature without its CRL":   {signed, "artifacts"},
			"the CRL of the revoked key":    {both(signed, revokeLists("crl-A.pem", "crl-B.pem")), "artifacts"},
			"only that of the revoked key":  {both(signed, revokeLists("crl-A.pem")), "artifacts"},
			"a vouch":                       {revokeLists("vouches/openpgp-B-by-A.pgp", "vouches/x509-B-by-A.pem"), "artifacts"},
			"the CRL after the list":        {both(signed, func(m map[string]any) { slices.Reverse(m["signatures"].([]any)) }), "signatures"},
			"the CRL after it, in its turn": {both(signed, both(entry(0, "kind", "root-list"), entry(1, "kind", "crl"))), "signatures"},
			"the CRL alone":                 {both(signed, func(m map[string]any) { m["signatures"] = m["signatures"].([]any)[:1] }), "signatures"},
			"the CRL twice": {both(signed, func(m map[string]any) {
				all := m["signatures"].([]any)
				m["signatures"] = []any{all[0], all[0], all[1]}
			}), "signatures"},
			"the CRL of another subject": {both(signed, entry(0, "subject", "A")), "signatures"},
			"no digest of the CRL":       {both(signed, entry(0, "signature_sha256", "")), "signatures"},
		} {
			_, err := files.ReadRecord(encode(t, doc(), c.change))
			if err == nil {
				t.Errorf("%s, %s: read", kind, name)
				continue
			}
			t.Run(kind+", "+name, func(t *testing.T) { fault(t, err, c.member) })
		}
	}
}

// The vouches of the keys that stay for one another are carried on, always the two of a pair. A vouch by or for the revoked key is not.
func TestTheRecordOfARevokedCompanyKeyThatTwoKeysSignListsTheirVouches(t *testing.T) {
	two := func(m map[string]any) {
		delete(m, "root")
		revokeSigns(files.ListSignature{Label: "B", SHA256: dg('8'), CRL: dg('7')}, files.ListSignature{Label: "C", SHA256: dg('9')})(m)
	}
	in := encode(t, companyRevokeDoc(), both(two, revokeLists("crl-B.pem", "vouches/openpgp-C-by-B.pgp", "vouches/x509-C-by-B.pem")))
	if want := `{"key":"B","kind":"crl","n":1,"signature_sha256":"` + dg('7') + `","subject":"B"}`; !strings.Contains(string(in), want) {
		t.Errorf("no %s in %s", want, in)
	}
	r, err := files.ReadRecord(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.RootListSignatures(); !slices.Equal(got, []files.ListSignature{{Label: "B", SHA256: dg('8'), CRL: dg('7')}, {Label: "C", SHA256: dg('9')}}) {
		t.Errorf("the signatures are %v", got)
	}
	for name, more := range map[string][]string{
		"half a pair":                  {"crl-B.pem", "vouches/x509-C-by-B.pem"},
		"the other half":               {"crl-B.pem", "vouches/openpgp-C-by-B.pgp"},
		"a vouch by the revoked key":   {"crl-B.pem", "vouches/openpgp-C-by-A.pgp", "vouches/x509-C-by-A.pem"},
		"a vouch for the revoked key":  {"crl-B.pem", "vouches/openpgp-A-by-B.pgp", "vouches/x509-A-by-B.pem"},
		"a vouch of a key for itself":  {"crl-B.pem", "vouches/openpgp-B-by-B.pgp", "vouches/x509-B-by-B.pem"},
		"the CRL of the key with none": {"crl-B.pem", "crl-C.pem"},
	} {
		_, err := files.ReadRecord(encode(t, companyRevokeDoc(), both(two, revokeLists(more...))))
		if err == nil {
			t.Errorf("%s: read", name)
			continue
		}
		t.Run(name, func(t *testing.T) { fault(t, err, "artifacts") })
	}
	// One key that signed a CRL and the list has the form with a root only.
	_, err = files.ReadRecord(encode(t, companyRevokeDoc(), func(m map[string]any) {
		two(m)
		m["signatures"] = m["signatures"].([]any)[:2]
	}))
	fault(t, err, "signatures")
}

// With an added key two keys stay: each signs the root list, and the record names each by its label in place of a root.
func TestTheRecordOfARevokedCompanyKeyThatTwoKeysSign(t *testing.T) {
	two := func(m map[string]any) {
		delete(m, "root")
		revokeSigns(files.ListSignature{Label: "B", SHA256: dg('8')}, files.ListSignature{Label: "C", SHA256: dg('9')})(m)
	}
	in := encode(t, companyRevokeDoc(), two)
	if !bytes.Contains(in, []byte(`"key":"C"`)) || !bytes.Contains(in, []byte(`"n":2`)) {
		t.Errorf("the signatures do not name their keys: %s", in)
	}
	r, err := files.ReadRecord(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.RootListSignatures(); len(got) != 2 || got[0] != (files.ListSignature{Label: "B", SHA256: dg('8')}) || got[1].Label != "C" {
		t.Errorf("the signatures are %v", got)
	}
	sign := func(i int, name string, v any) func(map[string]any) {
		return func(m map[string]any) { m["signatures"].([]any)[i].(map[string]any)[name] = v }
	}
	for name, change := range map[string]func(map[string]any){
		"the revoked key signs": sign(0, "key", "A"),
		"one key twice":         sign(0, "key", "C"),
		"not in label order":    both(sign(0, "key", "C"), sign(1, "key", "B")),
		"no key at one":         func(m map[string]any) { delete(m["signatures"].([]any)[1].(map[string]any), "key") },
		"a pin for a label":     sign(1, "key", dg('c')),
		"another number":        sign(1, "n", 3),
		"another kind":          sign(1, "kind", "crl"),
		"no digest":             sign(1, "signature_sha256", ""),
		"beside a root":         func(m map[string]any) { m["root"] = companyRevokeDoc()["root"] },
	} {
		_, err := files.ReadRecord(encode(t, companyRevokeDoc(), both(two, change)))
		if err == nil {
			t.Errorf("%s: read", name)
			continue
		}
		t.Run(name, func(t *testing.T) { fault(t, err, "signatures") })
	}
	// The keys of a certificate root sign in the same way, and the one vouch among them is the cross-certificate.
	for name, change := range map[string]func(map[string]any){
		"no vouch": two, "a vouch": both(two, revokeLists("vouches/x509-C-by-B.pem")),
	} {
		if r, err := files.ReadRecord(encode(t, certificateRevokeDoc(), change)); err != nil || !r.CertificateOnly || len(r.RootListSignatures()) != 2 {
			t.Errorf("a certificate root with %s: %v", name, err)
		}
	}
	for member, change := range map[string]func(map[string]any){
		"artifacts":                 revokeLists("vouches/openpgp-C-by-B.pgp", "vouches/x509-C-by-B.pem"),
		"revokes.fingerprint":       setIn("revokes", "fingerprint", strings.Repeat("a", 40)),
		"revokes.revocation_sha256": setIn("revokes", "revocation_sha256", dg('a')),
	} {
		_, err := files.ReadRecord(encode(t, certificateRevokeDoc(), both(two, change)))
		t.Run("a certificate root with "+member, func(t *testing.T) { fault(t, err, member) })
	}
	// One key that stays has one form: with root, and no key in its signature.
	_, err = files.ReadRecord(encode(t, companyRevokeDoc(), both(two, func(m map[string]any) { m["signatures"] = m["signatures"].([]any)[:1] })))
	fault(t, err, "root")
}

// What version 1 can hold stays in version 1, and a person's record takes no member of a company's.
func TestTheRecordOfAPersonsRevokedKeyTakesNothingOfACompanys(t *testing.T) {
	_, err := files.ReadRecord(encode(t, revokeDoc(), setIn("revokes", "x509_spki_sha256", dg('a'))))
	fault(t, err, "revokes.x509_spki_sha256")
	_, err = files.ReadRecord(encode(t, revokeDoc(), setIn("revokes", "removal_sha256", dg('a'))))
	fault(t, err, "revokes.removal_sha256")
	for _, by := range []string{"typed", "flag"} {
		_, err = files.ReadRecord(encode(t, revokeDoc(), confirmedBy(2, by)))
		fault(t, err, "confirmation.by")
	}
	// The change alone, in the record of an apply, does not open version 2 to a typed yes.
	_, err = files.ReadRecord(encode(t, applyDoc(), func(m map[string]any) {
		confirmedBy(2, "typed")(m)
		m["applied"] = []any{map[string]any{"change": "revoke-company-key", "object": "roots/A"}}
	}))
	fault(t, err, "confirmation.by")
}
