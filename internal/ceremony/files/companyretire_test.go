package files_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// retireDoc is the plan of the ceremony that ends the key A of three, which C replaces.
func retireDoc() map[string]any {
	signer := func(label, card, serial string, c byte) map[string]any {
		return map[string]any{"label": label, "x509": strings.Repeat(string(c), 64), "openpgp": strings.Repeat(string(c), 40),
			"store": "piv", "card": card, "card_serial": serial, "row": 3}
	}
	return map[string]any{
		"version": 2, "ceremony": "20280229T100000Z-apply", "command": "apply", "ceremony_time": "2028-02-29T10:00:00Z",
		"last_record_sha256": dg('d'), "trust_sequence": 3,
		"applies": []any{map[string]any{"change": "retire-company-key", "object": "A"}},
		"signatures": []any{
			map[string]any{"n": 1, "kind": "root-list", "subject": "A", "key": "A"},
			map[string]any{"n": 2, "kind": "crl", "subject": "B", "key": "B"},
			map[string]any{"n": 3, "kind": "root-list", "subject": "B", "key": "B"},
			map[string]any{"n": 4, "kind": "root-list", "subject": "C", "key": "C"},
		},
		"company_retire": map[string]any{
			"name": "Example Co", "release_address": "release@example.com", "test": true, "previous_set": "trust/2-3fa9c1d2",
			"label": "A", "signers": []any{signer("A", "root-1", "1234567", 'a'), signer("B", "root-2", "7654321", 'b'), signer("C", "root-3", "1111111", 'c')},
			"list_ends": "2029-03-29T10:00:00Z", "crl_ends": "2030-03-29T10:00:00Z",
			"revoked_certificates": []any{map[string]any{"by": "B", "certificate_serial": "1a", "until": "2028-09-29T10:00:00Z"}},
			"replaced_by":          "C", "overlap_until": "2028-02-20",
			"carried": []any{map[string]any{"object": "delegations/services", "type": "x509-intermediate", "by": "B", "certificate_serial": "2f",
				"until": "2028-11-29T10:00:00Z"}},
			"not_seen": []any{"machine-trust"}, "writes": []any{"trust/3-*/crl-B.pem", "trust/3-*/root-list.json", "trust/3-*/vouches/x509-C-by-B.pem"},
		},
	}
}

// certificateRetire makes the plan that of a certificate root, whose keys have no GPG half.
func certificateRetire(_, r map[string]any) {
	r["certificate_only"] = true
	delete(r, "release_address")
	for _, s := range r["signers"].([]any) {
		delete(s.(map[string]any), "openpgp")
	}
}

func retireRecordDoc() map[string]any {
	m := applyDoc()
	m["version"], m["trust_sequence"] = 2, 3
	m["confirmation"] = map[string]any{"by": "typed", "at": "2028-02-29T10:00:00Z"}
	m["applied"] = retireDoc()["applies"]
	m["signatures_sha256"] = dg('6')
	set := "trust/3-3fa9c1d2/"
	m["artifacts"] = []any{ref(set+"ca-bundle.pem", '1'), ref(set+"crl-B.pem", '2'), ref(set+"keyring.gpg", '3'), ref(set+"root-list.json", '4'), ref(set+"root-list.jws", '5')}
	return m
}

func TestAPlanThatEndsARootKeyIsHeldToItsShape(t *testing.T) {
	read := func(change func(doc, r map[string]any)) (*files.Plan, error) {
		t.Helper()
		doc := retireDoc()
		if change != nil {
			change(doc, doc["company_retire"].(map[string]any))
		}
		return files.ReadPlan(canonicalDoc(t, doc, nil))
	}
	p, err := read(nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	back, err := files.ReadPlan(first)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := back.Canonical(); err != nil || !bytes.Equal(first, second) || len(back.CompanyRetire.Signers) != 3 {
		t.Fatalf("the plan changes in a round trip: %v\n%s\n%s", err, first, second)
	}
	for name, change := range map[string]func(doc, r map[string]any){
		"an earlier day with a reason": func(_, r map[string]any) {
			r["overlap_until"], r["retire_on"], r["retire_reason"] = "2028-09-01", "2028-02-20", "the old card is worn"
		},
		"a smaller set": func(_, r map[string]any) {
			delete(r, "replaced_by")
			delete(r, "overlap_until")
			r["retire_on"], r["retire_reason"] = "2028-02-20", "two cards are enough"
		},
		"no CRL and nothing carried": func(_, r map[string]any) {
			delete(r, "crl_ends")
			delete(r, "carried")
			delete(r, "revoked_certificates")
			r["writes"] = []any{"trust/3-*/root-list.json"}
		},
		"nothing revoked": func(_, r map[string]any) { delete(r, "revoked_certificates") },
		"one certificate that carries two things": func(_, r map[string]any) {
			more := maps.Clone(r["carried"].([]any)[0].(map[string]any))
			more["object"] = "delegations/mesh"
			r["carried"] = append(r["carried"].([]any), more)
		},
		"a code that this version does not know": func(_, r map[string]any) { r["not_seen"] = []any{"machine-trust", "another"} },
		"a certificate root":                     certificateRetire,
		"a certificate root on the row of an adoption": func(doc, r map[string]any) {
			certificateRetire(doc, r)
			r["signers"].([]any)[0].(map[string]any)["row"] = 2
		},
	} {
		if _, err := read(change); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	signers := func(r map[string]any) []any { return r["signers"].([]any) }
	member := func(name string, value any) func(doc, r map[string]any) {
		return func(_, r map[string]any) { r[name] = value }
	}
	without := func(name string) func(doc, r map[string]any) { return func(_, r map[string]any) { delete(r, name) } }
	top := func(name string, value any) func(doc, r map[string]any) {
		return func(doc, _ map[string]any) { doc[name] = value }
	}
	carried := func(name string, value any) func(doc, r map[string]any) {
		return func(_, r map[string]any) { r["carried"].([]any)[0].(map[string]any)[name] = value }
	}
	revoked := func(name string, value any) func(doc, r map[string]any) {
		return func(_, r map[string]any) {
			r["revoked_certificates"].([]any)[0].(map[string]any)[name] = value
		}
	}
	twice := func(name string) func(doc, r map[string]any) {
		return func(_, r map[string]any) { r[name] = append(r[name].([]any), r[name].([]any)[0]) }
	}
	for name, c := range map[string]struct {
		change func(doc, r map[string]any)
		member string
	}{
		"version 1":           {top("version", 1), "version"},
		"no member":           {func(doc, _ map[string]any) { delete(doc, "company_retire"); doc["version"] = 1 }, "company_retire"},
		"another kind beside": {top("renewal", map[string]any{}), "renewal"},
		"births":              {top("births", []any{}), "births"},
		"another label":       {member("label", "B"), "applies"},
		"a change more": {func(doc, _ map[string]any) {
			doc["applies"] = append(doc["applies"].([]any), doc["applies"].([]any)[0])
		}, "applies"},
		"no trust sequence":               {func(doc, _ map[string]any) { delete(doc, "trust_sequence") }, "trust_sequence"},
		"no last record":                  {func(doc, _ map[string]any) { delete(doc, "last_record_sha256") }, "last_record_sha256"},
		"no ceremony time":                {func(doc, _ map[string]any) { delete(doc, "ceremony_time") }, "ceremony_time"},
		"a previous set that is later":    {member("previous_set", "trust/3-3fa9c1d2"), "company_retire.previous_set"},
		"no name":                         {without("name"), "company_retire.name"},
		"no release address":              {without("release_address"), "company_retire.release_address"},
		"no end of the list":              {without("list_ends"), "company_retire.list_ends"},
		"no writes":                       {without("writes"), "company_retire.writes"},
		"no word about what is not seen":  {without("not_seen"), "company_retire.not_seen"},
		"the last key":                    {func(_, r map[string]any) { r["signers"] = signers(r)[:1] }, "company_retire.signers"},
		"signers without the key":         {func(_, r map[string]any) { r["signers"] = signers(r)[1:] }, "company_retire.signers"},
		"signers in another order":        {func(_, r map[string]any) { s := signers(r); s[0], s[1] = s[1], s[0] }, "company_retire.signers"},
		"one card for two keys":           {func(_, r map[string]any) { signers(r)[1].(map[string]any)["card"] = "root-1" }, "company_retire.signers"},
		"a pin that is none":              {func(_, r map[string]any) { signers(r)[1].(map[string]any)["x509"] = "x" }, "company_retire.signers.x509"},
		"a fingerprint that is none":      {func(_, r map[string]any) { signers(r)[1].(map[string]any)["openpgp"] = "x" }, "company_retire.signers.openpgp"},
		"another store":                   {func(_, r map[string]any) { signers(r)[1].(map[string]any)["store"] = "x" }, "company_retire.signers.store"},
		"a card name that is none":        {func(_, r map[string]any) { signers(r)[1].(map[string]any)["card"] = "A B" }, "company_retire.signers.card"},
		"a card serial that is none":      {func(_, r map[string]any) { signers(r)[1].(map[string]any)["card_serial"] = "01" }, "company_retire.signers.card_serial"},
		"a row that is none":              {func(_, r map[string]any) { signers(r)[1].(map[string]any)["row"] = 1 }, "company_retire.signers.row"},
		"a CRL of the key that ends":      {member("writes", []any{"trust/3-*/crl-A.pem", "trust/3-*/crl-B.pem"}), "company_retire.writes"},
		"a CRL of a key that is not here": {member("writes", []any{"trust/3-*/crl-B.pem", "trust/3-*/crl-D.pem"}), "company_retire.writes"},
		"CRLs with no end":                {without("crl_ends"), "company_retire.crl_ends"},
		"an end and no CRL":               {member("writes", []any{"trust/3-*/root-list.json"}), "company_retire.crl_ends"},
		"a replacement that is not here":  {member("replaced_by", "D"), "company_retire.replaced_by"},
		"a key that replaces itself":      {member("replaced_by", "A"), "company_retire.replaced_by"},
		"a replacement and no day":        {without("overlap_until"), "company_retire.overlap_until"},
		"a day and no replacement":        {without("replaced_by"), "company_retire.overlap_until"},
		"a day that is none":              {member("overlap_until", "soon"), "company_retire.overlap_until"},
		"the day of the ceremony":         {member("overlap_until", "2028-02-29"), "company_retire.overlap_until"},
		"an earlier day and no reason":    {member("retire_on", "2028-02-20"), "company_retire.retire_reason"},
		"a reason and no day":             {member("retire_reason", "x"), "company_retire.retire_reason"},
		"a reason of spaces":              {func(_, r map[string]any) { r["retire_on"], r["retire_reason"] = "2028-02-20", " " }, "company_retire.retire_reason"},
		"a moved day that is not over":    {func(_, r map[string]any) { r["retire_on"], r["retire_reason"] = "2028-02-29", "x" }, "company_retire.retire_on"},
		"no replacement and no reason":    {func(_, r map[string]any) { delete(r, "replaced_by"); delete(r, "overlap_until") }, "company_retire.replaced_by"},
		"carried by the key that ends":    {carried("by", "A"), "company_retire.carried.by"},
		"carried by nobody":               {carried("by", "D"), "company_retire.carried.by"},
		"carried for 29 days":             {carried("until", "2028-03-29T09:59:59Z"), "company_retire.carried.until"},
		"carried with no object":          {carried("object", ""), "company_retire.carried.object"},
		"carried of no type":              {carried("type", ""), "company_retire.carried.type"},
		"carried with no serial":          {carried("certificate_serial", ""), "company_retire.carried.certificate_serial"},
		"carried with a serial of zeros":  {carried("certificate_serial", "02f"), "company_retire.carried.certificate_serial"},
		"carried twice":                   {twice("carried"), "company_retire.carried"},
		"a reason that is not ASCII":      {func(_, r map[string]any) { r["retire_on"], r["retire_reason"] = "2028-02-20", "verschlei\u00df" }, "company_retire.retire_reason"},
		"a sentence that is not seen":     {member("not_seen", []any{"machines that trust A"}), "company_retire.not_seen"},
		"a code twice":                    {member("not_seen", []any{"machine-trust", "machine-trust"}), "company_retire.not_seen"},
		"revoked by the key that ends":    {revoked("by", "A"), "company_retire.revoked_certificates.by"},
		"revoked with no CRL":             {revoked("by", "C"), "company_retire.revoked_certificates.by"},
		"revoked with no serial":          {revoked("certificate_serial", ""), "company_retire.revoked_certificates.certificate_serial"},
		"revoked after its end":           {revoked("until", "2028-02-29T09:59:59Z"), "company_retire.revoked_certificates.until"},
		"revoked twice":                   {twice("revoked_certificates"), "company_retire.revoked_certificates"},
		"it writes a vouch of the key that ends": {member("writes", []any{"trust/3-*/crl-B.pem", "trust/3-*/vouches/x509-C-by-A.pem"}),
			"company_retire.writes"},
		"a certificate root with an address": {func(doc, r map[string]any) {
			certificateRetire(doc, r)
			r["release_address"] = "release@example.com"
		}, "company_retire.release_address"},
		"a certificate root with a fingerprint": {func(doc, r map[string]any) {
			certificateRetire(doc, r)
			signers(r)[0].(map[string]any)["openpgp"] = strings.Repeat("a", 40)
		}, "company_retire.signers.openpgp"},
		"a certificate root with a certification": {func(doc, r map[string]any) {
			certificateRetire(doc, r)
			r["writes"] = []any{"trust/3-*/crl-B.pem", "trust/3-*/vouches/openpgp-C-by-B.pgp"}
		}, "company_retire.writes"},
		"certificate_only of false": {member("certificate_only", false), "file"},
	} {
		if _, err := read(c.change); err == nil {
			t.Errorf("%s: the plan was read", name)
		} else {
			wantMember(t, err, c.member)
		}
	}
	// A plan with no such member stays of version 1.
	other := planDoc()
	other["version"] = 2
	data, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.ReadPlan(data); err == nil {
		t.Error("another plan of version 2 was read")
	}
}

func TestARecordThatEndsARootKeyIsHeldToItsShape(t *testing.T) {
	read := func(change func(m map[string]any)) (*files.Record, error) {
		t.Helper()
		doc := retireRecordDoc()
		if change != nil {
			change(doc)
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return files.ReadRecord(data)
	}
	artifacts := func(m map[string]any) []any { return m["artifacts"].([]any) }
	for name, change := range map[string]func(m map[string]any){
		"typed":              nil,
		"a flag":             func(m map[string]any) { m["confirmation"] = map[string]any{"by": "flag"} },
		"a name in a window": func(m map[string]any) { m["confirmation"] = map[string]any{"by": "name"} },
		"no CRL":             func(m map[string]any) { m["artifacts"] = append(artifacts(m)[:1:1], artifacts(m)[2:]...) },
		"a vouch that stays": func(m map[string]any) {
			m["artifacts"] = append(artifacts(m), ref("trust/3-3fa9c1d2/vouches/x509-C-by-B.pem", '7'), ref("trust/3-3fa9c1d2/vouches/openpgp-C-by-B.pgp", '8'))
		},
		"an empty journal of births": func(m map[string]any) { m["births_sha256"] = files.Digest(nil) },
		"a certificate root": func(m map[string]any) {
			m["certificate_only"], m["artifacts"] = true, append(artifacts(m)[:2:2], artifacts(m)[3:]...)
		},
	} {
		if _, err := read(change); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	set := func(name string, value any) func(m map[string]any) {
		return func(m map[string]any) { m[name] = value }
	}
	more := func(path string) func(m map[string]any) {
		return func(m map[string]any) { m["artifacts"] = append(artifacts(m), ref(path, '9')) }
	}
	for name, c := range map[string]struct {
		change func(m map[string]any)
		member string
	}{
		"version 1":                     {set("version", 1), "version"},
		"no confirmation":               {func(m map[string]any) { delete(m, "confirmation") }, "confirmation"},
		"a change more":                 {func(m map[string]any) { m["applied"] = append(m["applied"].([]any), m["applied"].([]any)[0]) }, "applied"},
		"a label that is none":          {set("applied", []any{map[string]any{"change": "retire-company-key", "object": "a"}}), "applied"},
		"another outcome":               {func(m map[string]any) { m["outcome"] = "declined"; delete(m, "signatures_sha256") }, "applied"},
		"the first trust sequence":      {set("trust_sequence", 1), "trust_sequence"},
		"no journal of signatures":      {func(m map[string]any) { delete(m, "signatures_sha256") }, "signatures_sha256"},
		"a key that was made":           {set("births_sha256", dg('7')), "births_sha256"},
		"a removal authorisation":       {set("revocations", []any{map[string]any{"label": "A", "reason": "root-removal", "sha256": dg('7')}}), "revocations"},
		"a root":                        {set("root", map[string]any{"label": "A"}), "root"},
		"a day":                         {set("overlap_until", "2028-02-20"), "overlap_until"},
		"a root.json":                   {more("roots/A/root.json"), "artifacts"},
		"the CRL of the key that ends":  {more("trust/3-3fa9c1d2/crl-A.pem"), "artifacts"},
		"a vouch by the key that ends":  {more("trust/3-3fa9c1d2/vouches/x509-C-by-A.pem"), "artifacts"},
		"a vouch for the key that ends": {more("trust/3-3fa9c1d2/vouches/openpgp-A-by-C.pgp"), "artifacts"},
		"another file of the set":       {more("trust/3-3fa9c1d2/x"), "artifacts"},
		"a file of another set":         {more("trust/2-3fa9c1d2/crl-C.pem"), "artifacts"},
		"a file short":                  {func(m map[string]any) { m["artifacts"] = artifacts(m)[1:] }, "artifacts"},
		"a set of another number":       {set("trust_sequence", 4), "artifacts"},
		"a certificate root's keyring":  {set("certificate_only", true), "artifacts"},
		"no keyring and no word of it":  {func(m map[string]any) { m["artifacts"] = append(artifacts(m)[:2:2], artifacts(m)[3:]...) }, "artifacts"},
	} {
		if _, err := read(c.change); err == nil {
			t.Errorf("%s: the record was read", name)
		} else {
			wantMember(t, err, c.member)
		}
	}
}
