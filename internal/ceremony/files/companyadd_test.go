package files_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
)

const addSet = "trust/2-aaaaaaaa/"

func addSignerDoc(label, card, serial string, c byte) map[string]any {
	return map[string]any{"label": label, "x509": dg(c), "openpgp": strings.Repeat(string(c), 40), "store": "piv",
		"card": card, "card_serial": serial, "row": 3}
}

func addPlanDoc() map[string]any {
	return map[string]any{
		"version": 2, "ceremony": "20270614T100000Z-apply", "command": "apply", "trust_sequence": 2,
		"ceremony_time": "2027-06-14T10:00:00Z", "last_record_sha256": dg('a'),
		"applies": []any{map[string]any{"change": "add-company-key", "object": "C"}},
		"company_add": map[string]any{
			"name": "Example", "release_address": "release@example.org", "test": false, "store": "piv", "ends": "2030-06-14T10:00:00Z",
			"previous_set": "trust/1-bbbbbbbb", "key": companyKeyDoc("C", "root-3", "3333333", "3c"),
			"signers":    []any{addSignerDoc("A", "root-1", "1234567", 'a'), addSignerDoc("B", "root-2", "7654321", 'b')},
			"vouched_by": "A", "cross_serial": "4d", "vouch_ends": "2028-07-14T10:00:00Z", "crl_ends": "2029-07-14T10:00:00Z",
			"replaces": "B", "overlap_until": "2027-12-31",
			"reasons": []any{"compromised", "superseded"}, "writes": []any{"roots/C/root.json"}, "outside_files": []any{"*.removal.jws"},
		},
	}
}

func inAdd(member string, v any) func(map[string]any) { return setIn("company_add", member, v) }

// inSigner changes what the plan says of the signer at i.
func inSigner(i int, member string, v any) func(map[string]any) {
	return func(m map[string]any) {
		m["company_add"].(map[string]any)["signers"].([]any)[i].(map[string]any)[member] = v
	}
}

func both(edits ...func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		for _, e := range edits {
			e(m)
		}
	}
}

func TestThePlanOfAnAddedRootKey(t *testing.T) {
	p, err := files.ReadPlan(encode(t, addPlanDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	a := p.CompanyAdd
	if a.Key.Label != "C" || len(a.Signers) != 2 || a.Signers[1].CardSerial != "7654321" || a.VouchedBy != "A" || a.OverlapUntil != "2027-12-31" {
		t.Errorf("read %+v", a)
	}
	again, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := files.ReadPlan(again); err != nil || !reflect.DeepEqual(back, p) {
		t.Errorf("read back: %v", err)
	}
	// A key that replaces none has no end of an overlap, and the reason for another card is taken.
	for name, edit := range map[string]func(map[string]any){
		"a set that grows": both(delIn("company_add", "replaces"), delIn("company_add", "overlap_until")),
		"another card":     set("root_reason", "the card of the year is at the bank"),
	} {
		if _, err := files.ReadPlan(encode(t, addPlanDoc(), edit)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	want := []string{"ca-bundle.pem", "keyring.gpg", "root-list.json", "root-list.jws", "vouches/openpgp-C-by-A.pgp", "vouches/x509-C-by-A.pem", "crl-A.pem"}
	if got := a.SetFiles(); !slices.Equal(got, want) {
		t.Errorf("the files of the set are %v", got)
	}
	if files.CheckBirthAttempt(&files.Attempt{Root: "A"}, p) == nil || files.CheckBirthAttempt(&files.Attempt{}, p) != nil {
		t.Error("the attempt of an added key names a root, or is refused without one")
	}
}

// What the run writes under roots/ and in its trust set, for the close of a stopped one: of the new key only, no pair in
// software, and no vouch by another key.
func TestTheFilesThatTheRunOfAnAddedRootKeyWrites(t *testing.T) {
	p, err := files.ReadPlan(encode(t, addPlanDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	a := p.CompanyAdd
	for name, want := range map[string]bool{
		"roots/C/root.json": true, "roots/C/recovery.pub.pem": true, "roots/C/recovery-pair.json": true,
		"roots/C/attestation/card.pem": true, "roots/C/attestation/result.json": true,
		"roots/C/recovery-software-pair.json": false, "roots/C/attestation/slot-9a.pem": false, "roots/C/x": false,
		"roots/A/root.json": false, "roots/A/recovery-software-pair.json": false, "C/root.json": false,
	} {
		if a.RootFile(name) != want {
			t.Errorf("%s: written is %v", name, !want)
		}
	}
	for _, slot := range []string{a.Key.Slots.X509Root, a.Key.Slots.OpenPGPPrimary, a.Key.Slots.BackupRecovery} {
		if slot == "" || !a.RootFile("roots/C/attestation/slot-"+slot+".pem") {
			t.Errorf("the attestation of the slot %q is not written", slot)
		}
	}
	for _, name := range a.SetFiles() {
		if !a.SetFile(name) {
			t.Errorf("%s is not written", name)
		}
	}
	for _, name := range []string{"", "vouches", "crl-B.pem", "crl-C.pem", "vouches/openpgp-C-by-B.pgp", "vouches/x509-A-by-C.pem", "root.json"} {
		if a.SetFile(name) {
			t.Errorf("%s is written", name)
		}
	}
}

func TestThePlanOfAnAddedRootKeyIsRefused(t *testing.T) {
	change := func(word, object string) map[string]any { return map[string]any{"change": word, "object": object} }
	in := func(member string, v any) func(map[string]any) {
		return func(m map[string]any) {
			m["company_add"].(map[string]any)["key"].(map[string]any)[member] = v
		}
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"version 1":                      {set("version", 1), "version"},
		"two changes":                    {set("applies", []any{change("add-company-key", "C"), change("add-company-key", "D")}), "applies"},
		"a change of another kind too":   {set("applies", []any{change("add-company-key", "C"), change("renew", "root-list")}), "applies"},
		"another label":                  {set("applies", []any{change("add-company-key", "D")}), "applies"},
		"a label that is none":           {set("applies", []any{change("add-company-key", "CC")}), "applies"},
		"no trust sequence":              {without("trust_sequence"), "trust_sequence"},
		"no last record":                 {without("last_record_sha256"), "last_record_sha256"},
		"no ceremony time":               {without("ceremony_time"), "ceremony_time"},
		"no name":                        {inAdd("name", ""), "company_add.name"},
		"no address":                     {inAdd("release_address", ""), "company_add.release_address"},
		"a key in software":              {inAdd("store", "software"), "company_add.store"},
		"no end":                         {inAdd("ends", ""), "company_add.ends"},
		"no end of the vouches":          {inAdd("vouch_ends", ""), "company_add.vouch_ends"},
		"no end of the CRL":              {inAdd("crl_ends", ""), "company_add.crl_ends"},
		"a set before of this number":    {inAdd("previous_set", "trust/2-bbbbbbbb"), "company_add.previous_set"},
		"a set before that is a path":    {inAdd("previous_set", "trust/1"), "company_add.previous_set"},
		"no signers":                     {inAdd("signers", []any{}), "company_add.signers"},
		"the new key signs as an old":    {inSigner(1, "label", "C"), "company_add.signers"},
		"a signer twice":                 {inSigner(1, "label", "A"), "company_add.signers"},
		"signers out of order":           {both(inSigner(0, "label", "B"), inSigner(1, "label", "A")), "company_add.signers"},
		"a signer with no pin":           {inSigner(0, "x509", ""), "company_add.signers.x509"},
		"a signer with a long print":     {inSigner(0, "openpgp", dg('a')), "company_add.signers.openpgp"},
		"a signer in software":           {inSigner(0, "store", "software"), "company_add.signers.store"},
		"a signer on no card":            {inSigner(0, "card", ""), "company_add.signers.card"},
		"a signer with a word as serial": {inSigner(0, "card_serial", "x"), "company_add.signers.card_serial"},
		"a signer in row 2":              {inSigner(0, "row", 2), "company_add.signers.row"},
		"two signers on one card":        {inSigner(1, "card_serial", "1234567"), "company_add.signers"},
		"the new key on an old card":     {inSigner(1, "card_serial", "3333333"), "company_add.signers"},
		"the new key on an old card file": {both(in("card", "root-1"), in("answer", companyKeyDoc("C", "root-1", "3333333", "3c")["answer"]),
			in("request", companyKeyDoc("C", "root-1", "3333333", "3c")["request"])), "company_add.signers"},
		"vouched by itself":               {inAdd("vouched_by", "C"), "company_add.vouched_by"},
		"vouched by no signer":            {inAdd("vouched_by", "D"), "company_add.vouched_by"},
		"no serial of the vouch":          {inAdd("cross_serial", ""), "company_add.cross_serial"},
		"one serial for two certificates": {inAdd("cross_serial", "3c"), "company_add.cross_serial"},
		"replaces no signer":              {inAdd("replaces", "D"), "company_add.replaces"},
		"replaces and no day":             {delIn("company_add", "overlap_until"), "company_add.overlap_until"},
		"a day and nothing replaced":      {delIn("company_add", "replaces"), "company_add.overlap_until"},
		"an empty day":                    {inAdd("overlap_until", ""), "company_add.overlap_until"},
		"a day that is a time":            {inAdd("overlap_until", "2027-12-31T10:00:00Z"), "company_add.overlap_until"},
		"the day of the ceremony":         {inAdd("overlap_until", "2027-06-14"), "company_add.overlap_until"},
		"other reasons":                   {inAdd("reasons", []any{"compromised"}), "company_add.reasons"},
		"no writes":                       {inAdd("writes", []any{}), "company_add.writes"},
		"no files apart":                  {inAdd("outside_files", []any{}), "company_add.outside_files"},
		"the new key in row 2":            {in("row", 2), "company_add.key.row"},
		"the new key with a touch rule": {in("rules", map[string]any{"x509_root": always(), "openpgp_primary": map[string]any{"pin_policy": "always",
			"touch_policy": "never"}, "backup_recovery": always()}), "company_add.key.rules"},
	} {
		var fe *files.FormatError
		if _, err := files.ReadPlan(encode(t, addPlanDoc(), c.edit)); !errors.As(err, &fe) || fe.Member != c.member {
			t.Errorf("%s: err = %v, want a fault of %s", name, err, c.member)
		}
	}
	for _, member := range []string{"root", "requests", "adoption", "bindings", "card_setup", "encryption_key", "card_load", "card_adoption",
		"card_secrets_answer", "main_key_birth", "company_birth", "card_revocation", "renewal"} {
		var v any = map[string]any{}
		if member == "requests" {
			v = []any{}
		}
		// Most of these are refused for their form already, because an empty member is not in the form that is written.
		if _, err := files.ReadPlan(encode(t, addPlanDoc(), set(member, v))); err == nil {
			t.Errorf("%s is read beside company_add", member)
		}
	}
	if _, err := files.ReadPlan(encode(t, addPlanDoc(), set("requests", []any{"one"}))); err == nil || !strings.Contains(err.Error(), "member requests") {
		t.Errorf("a request: %v", err)
	}
	// Each plan has one version: the lowest that can hold it.
	var fe *files.FormatError
	if _, err := files.ReadPlan(encode(t, companyPlanDoc(), set("version", 2))); !errors.As(err, &fe) || fe.Member != "version" {
		t.Errorf("a birth of version 2: %v", err)
	}
	var ve *files.VersionError
	if _, err := files.ReadPlan(encode(t, addPlanDoc(), set("version", 3))); !errors.As(err, &ve) {
		t.Errorf("an added key of version 3: %v", err)
	}
	if _, err := files.ReadPlan(append(encode(t, addPlanDoc(), nil), '\n')); !errors.As(err, &fe) || fe.Member != "file" {
		t.Errorf("a plan of version 2 that ritueel does not write: %v", err)
	}
	if _, err := files.ReadPlan(encode(t, addPlanDoc(), both(set("version", 1), without("company_add")))); err == nil || !strings.Contains(err.Error(), "company_add") {
		t.Errorf("no member: %v", err)
	}
}

func addRecordDoc() map[string]any {
	m := applyDoc()
	m["version"], m["trust_sequence"], m["overlap_until"] = 2, 2, "2027-12-31"
	m["confirmation"] = map[string]any{"by": "typed", "at": "2027-06-14T10:00:00Z"}
	m["births_sha256"], m["signatures_sha256"] = dg('6'), dg('7')
	m["applied"] = []any{map[string]any{"change": "add-company-key", "object": "C"}}
	delete(m, "root")
	delete(m, "signatures")
	var list []any
	for _, p := range []string{"roots/C/root.json", "roots/C/recovery.pub.pem", "roots/C/recovery-pair.json", addSet + "ca-bundle.pem", addSet + "crl-A.pem",
		addSet + "keyring.gpg", addSet + "root-list.json", addSet + "root-list.jws", addSet + "vouches/openpgp-C-by-A.pgp", addSet + "vouches/x509-C-by-A.pem"} {
		list = append(list, ref(p, '5'))
	}
	m["artifacts"] = list
	m["revocations"] = []any{
		map[string]any{"label": "C", "reason": "compromised", "sha256": dg('1')},
		map[string]any{"label": "C", "reason": "root-removal", "sha256": dg('2')},
		map[string]any{"label": "C", "reason": "superseded", "sha256": dg('3')},
	}
	return m
}

// dropFile takes the files that end in one of the names out of the list, and addFile adds one.
func dropFile(names ...string) func(map[string]any) {
	return func(m map[string]any) {
		var kept []any
	next:
		for _, a := range m["artifacts"].([]any) {
			for _, n := range names {
				if strings.HasSuffix(a.(map[string]any)["path"].(string), n) {
					continue next
				}
			}
			kept = append(kept, a)
		}
		m["artifacts"] = kept
	}
}

func addFile(p string) func(map[string]any) {
	return func(m map[string]any) { m["artifacts"] = append(m["artifacts"].([]any), ref(p, '5')) }
}

func TestTheRecordOfAnAddedRootKey(t *testing.T) {
	r, err := files.ReadRecord(encode(t, addRecordDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	if by, ok := files.AddedKeyVoucher(r, "C"); !ok || by != "A" {
		t.Errorf("vouched by %q, %v", by, ok)
	}
	if _, ok := files.AddedKeyVoucher(r, "B"); ok {
		t.Error("a voucher of a key that was not added")
	}
	for name, edit := range map[string]func(map[string]any){
		"confirmed with a flag":     set("confirmation", map[string]any{"by": "flag"}),
		"confirmed in the window":   set("confirmation", map[string]any{"by": "name"}),
		"no recovery key":           dropFile("recovery.pub.pem", "recovery-pair.json"),
		"no end of an overlap":      without("overlap_until"),
		"a reason for another card": set("root_reason", "the card of the year is at the bank"),
		"a CRL carried on":          addFile(addSet + "crl-B.pem"),
		"a vouch carried on":        both(addFile(addSet+"vouches/openpgp-B-by-A.pgp"), addFile(addSet+"vouches/x509-B-by-A.pem")),
	} {
		if _, err := files.ReadRecord(encode(t, addRecordDoc(), edit)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	change := func(object string) map[string]any {
		return map[string]any{"change": "add-company-key", "object": object}
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"version 1":                   {set("version", 1), "version"},
		"no confirmation":             {without("confirmation"), "confirmation"},
		"two keys":                    {set("applied", []any{change("C"), change("D")}), "applied"},
		"no label":                    {set("applied", []any{change("root-c")}), "applied"},
		"no root.json":                {dropFile("root.json"), "artifacts"},
		"the root.json of an old key": {addFile("roots/A/root.json"), "artifacts"},
		"half a recovery key":         {dropFile("recovery-pair.json"), "artifacts"},
		"a pair in software":          {addFile("roots/C/recovery-software-pair.json"), "artifacts"},
		"no CRL":                      {dropFile("crl-A.pem"), "artifacts"},
		"no cross-certificate":        {dropFile("x509-C-by-A.pem"), "artifacts"},
		"no vouch":                    {dropFile("openpgp-C-by-A.pgp"), "artifacts"},
		"no root list":                {dropFile("root-list.jws"), "artifacts"},
		"a vouch by itself":           {both(dropFile("openpgp-C-by-A.pgp"), addFile(addSet+"vouches/openpgp-C-by-C.pgp")), "artifacts"},
		"the vouches of two keys":     {both(dropFile("openpgp-C-by-A.pgp"), addFile(addSet+"vouches/openpgp-C-by-B.pgp")), "artifacts"},
		"a CRL of the new key":        {addFile(addSet + "crl-C.pem"), "artifacts"},
		"a vouch by the new key":      {both(addFile(addSet+"vouches/openpgp-B-by-C.pgp"), addFile(addSet+"vouches/x509-B-by-C.pem")), "artifacts"},
		"vouches for it by two keys":  {both(addFile(addSet+"vouches/openpgp-C-by-B.pgp"), addFile(addSet+"vouches/x509-C-by-B.pem"), addFile(addSet+"crl-B.pem")), "artifacts"},
		"a file more in the set":      {addFile(addSet + "notes.txt"), "artifacts"},
		"a file of another set":       {addFile("trust/1-bbbbbbbb/root-list.json"), "artifacts"},
		"a set of another number":     {set("trust_sequence", 3), "artifacts"},
		"number 1":                    {set("trust_sequence", 1), "trust_sequence"},
		"no births":                   {without("births_sha256"), "births_sha256"},
		"no signatures":               {without("signatures_sha256"), "signatures_sha256"},
		"no revocations":              {without("revocations"), "revocations"},
		"a removal of an old key":     {func(m map[string]any) { m["revocations"].([]any)[1].(map[string]any)["label"] = "A" }, "revocations"},
		"a day that is none":          {set("overlap_until", "2027-13-01"), "overlap_until"},
		"a root":                      {set("root", map[string]any{"label": "A"}), "root"},
	} {
		var fe *files.FormatError
		if _, err := files.ReadRecord(encode(t, addRecordDoc(), c.edit)); !errors.As(err, &fe) || fe.Member != c.member {
			t.Errorf("%s: err = %v, want a fault of %s", name, err, c.member)
		}
	}
	// The words of the command line in version 2 are of this change only.
	for _, by := range []string{"typed", "flag"} {
		var fe *files.FormatError
		_, err := files.ReadRecord(encode(t, applyDoc(), both(set("version", 2), set("confirmation", map[string]any{"by": by}))))
		if !errors.As(err, &fe) || fe.Member != "confirmation.by" {
			t.Errorf("%s: %v", by, err)
		}
	}
}

func TestTheRootFileOfAnAddedKey(t *testing.T) {
	added := func() *files.RootJSON {
		r := companyRoot()
		r.Version, r.Label, r.VouchedBy, r.Vouches = 2, "C", "A", &files.Vouches{OpenPGPSHA256: dg('c'), X509SHA256: dg('f')}
		return r
	}
	b, err := added().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	r, err := files.ReadRootJSON(b)
	if err != nil || !reflect.DeepEqual(r, added()) || !r.Added() || !r.CompanyOnCard() || r.Born() {
		t.Fatalf("read back %+v, %v", r, err)
	}
	if files.BornAttestationPaths(r) != nil || len(files.CompanyAttestationPaths(r, true)) != 5 {
		t.Error("an added key has the attestation files of a person's key")
	}
	if companyRoot().Added() || (*files.RootJSON)(nil).Added() {
		t.Error("a key of the birth is an added one")
	}
	for name, c := range map[string]struct {
		change func(r *files.RootJSON)
		member string
	}{
		"no vouched_by":       {func(r *files.RootJSON) { r.VouchedBy = "" }, "vouched_by"},
		"two letters":         {func(r *files.RootJSON) { r.VouchedBy = "AB" }, "vouched_by"},
		"vouched by itself":   {func(r *files.RootJSON) { r.VouchedBy = "C" }, "vouched_by"},
		"no OpenPGP vouch":    {func(r *files.RootJSON) { r.Vouches.OpenPGPSHA256 = "" }, "vouches.openpgp_sha256"},
		"a short digest":      {func(r *files.RootJSON) { r.Vouches.X509SHA256 = "ab" }, "vouches.x509_sha256"},
		"no card":             {func(r *files.RootJSON) { r.StoreRef = nil }, "store_ref"},
		"no pin":              {func(r *files.RootJSON) { r.X509SPKISHA256 = "" }, "x509_spki_sha256"},
		"no removal":          {func(r *files.RootJSON) { r.RemovalSHA256 = "" }, "removal_sha256"},
		"version 1":           {func(r *files.RootJSON) { r.Version = 1 }, "version"},
		"no X.509 vouch":      {func(r *files.RootJSON) { r.Vouches.X509SHA256 = "" }, "version"},
		"a person's vouch":    {func(r *files.RootJSON) { r.Version, r.Vouches.X509SHA256 = 1, "" }, "x509_spki_sha256"},
		"no vouch at all":     {func(r *files.RootJSON) { r.VouchedBy, r.Vouches = "", nil }, "version"},
		"the row of a person": {func(r *files.RootJSON) { r.StoreRef.Row = 2 }, "store_ref.row"},
		"a first key":         {func(r *files.RootJSON) { r.NoEarlierKey = true }, "no_earlier_key"},
	} {
		r := added()
		c.change(r)
		var fe *files.FormatError
		if b, err := r.Canonical(); b != nil || !errors.As(err, &fe) || fe.Member != c.member {
			t.Errorf("%s: err = %v, want a fault of %s", name, err, c.member)
		}
	}
	empty := strings.Replace(string(b), dg('f'), "", 1)
	if _, err := files.ReadRootJSON([]byte(empty)); err == nil {
		t.Error("an empty digest is read")
	}
}

// A key that is added to a certificate root has no GPG half: its plan, its record and its root.json say so with
// certificate_only, and each refuses every part of the half that is missing or too much.

// certificateAddPlanDoc is the plan of an added key of a certificate root whose cards came with an answer.
func certificateAddPlanDoc() map[string]any {
	m := addPlanDoc()
	a := m["company_add"].(map[string]any)
	a["certificate_only"] = true
	without("release_address", "reasons")(a)
	loseGPG(a["key"].(map[string]any))
	for _, s := range a["signers"].([]any) {
		delete(s.(map[string]any), "openpgp")
	}
	return m
}

func certificateAddRecordDoc() map[string]any {
	m := addRecordDoc()
	m["certificate_only"] = true
	loseRecordGPG(m)
	dropFile("openpgp-C-by-A.pgp")(m)
	return m
}

func TestThePlanOfAKeyThatIsAddedToACertificateRoot(t *testing.T) {
	inNew := func(member string, v any) func(map[string]any) {
		return func(m map[string]any) {
			m["company_add"].(map[string]any)["key"].(map[string]any)[member] = v
		}
	}
	p, err := files.ReadPlan(encode(t, certificateAddPlanDoc(), nil))
	if err != nil || !p.CompanyAdd.CertificateOnly {
		t.Fatalf("%v", err)
	}
	again, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := files.ReadPlan(again); err != nil || !reflect.DeepEqual(back, p) {
		t.Errorf("read back: %v", err)
	}
	want := []string{"ca-bundle.pem", "root-list.json", "root-list.jws", "vouches/x509-C-by-A.pem", "crl-A.pem"}
	if got := p.CompanyAdd.SetFiles(); !slices.Equal(got, want) {
		t.Errorf("the files of the set are %v", got)
	}
	// Its cards may be those that the bundle prepared itself: they are in row 2, and the sealed file holds their secrets.
	own := both(inSigner(0, "row", 2), inSigner(1, "row", 2), func(m map[string]any) {
		k := ownPlanDoc()["company_birth"].(map[string]any)["keys"].([]any)[1].(map[string]any)
		k["label"], k["card"], k["serial"], k["certificate_serial"] = "C", "root-3", "3333333", "3c"
		k["sealed"] = ref("sealed/cards/root-3-55555555.age", '5')
		m["company_add"].(map[string]any)["key"] = k
	})
	if p, err := files.ReadPlan(encode(t, certificateAddPlanDoc(), own)); err != nil || p.CompanyAdd.Key.Sealed == nil {
		t.Errorf("a card of the bundle: %v", err)
	}
	for name, c := range map[string]struct {
		edit  func(map[string]any)
		words string
	}{
		"the marker says false":     {inAdd("certificate_only", false), "company_add.release_address"},
		"no marker":                 {func(m map[string]any) { delete(m["company_add"].(map[string]any), "certificate_only") }, "company_add.release_address"},
		"a release address":         {inAdd("release_address", "release@example.org"), "company_add.release_address: is absent"},
		"an empty release address":  {inAdd("release_address", ""), "canonical form"},
		"reasons":                   {inAdd("reasons", []any{"compromised", "superseded"}), "company_add.reasons: is absent"},
		"no reasons, as a list":     {inAdd("reasons", []any{}), "company_add.reasons: is absent"},
		"a user ID":                 {inNew("user_id", "Example"), "company_add.key.user_id: is absent"},
		"a slot of a primary":       {inNew("slots", map[string]any{"x509_root": "86", "openpgp_primary": "87", "backup_recovery": "89"}), "company_add.key.slots"},
		"the print of a signer":     {inSigner(1, "openpgp", strings.Repeat("b", 40)), "company_add.signers.openpgp: is absent"},
		"a signer in row 1":         {inSigner(1, "row", 1), "company_add.signers.row: is not a row from 2"},
		"the new key in row 2":      {inNew("row", 2), "company_add.key.row"},
		"a sealed file of another":  {both(own, inNew("sealed", ref("sealed/cards/root-1-55555555.age", '5'))), "company_add.key.sealed"},
		"an answer beside the file": {both(own, inNew("answer", ref("requests/card-secrets-root-3/card-secrets-root-3.card-secrets.age", '5'))), "company_add.key.sealed"},
	} {
		_, err := files.ReadPlan(encode(t, certificateAddPlanDoc(), c.edit))
		wantWords(t, name, err, c.words)
	}
	// The plan of a company's root does not say that it is a certificate root, and takes no card of the bundle.
	_, err = files.ReadPlan(encode(t, addPlanDoc(), inAdd("certificate_only", true)))
	wantWords(t, "a GPG half with the marker", err, "company_add.release_address: is absent")
	_, err = files.ReadPlan(encode(t, addPlanDoc(), both(inNew("sealed", ref("sealed/cards/root-3-55555555.age", '5')), func(m map[string]any) {
		without("answer", "request")(m["company_add"].(map[string]any)["key"].(map[string]any))
	})))
	wantWords(t, "a sealed file with a GPG key", err, "company_add.key.sealed: is in the plan of a certificate root only")
}

func TestTheRecordOfAKeyThatIsAddedToACertificateRoot(t *testing.T) {
	r, err := files.ReadRecord(encode(t, certificateAddRecordDoc(), nil))
	if err != nil || !r.CertificateOnly {
		t.Fatal(err)
	}
	if by, ok := files.AddedKeyVoucher(r, "C"); !ok || by != "A" {
		t.Errorf("vouched by %q, %v", by, ok)
	}
	if _, err := files.ReadRecord(encode(t, certificateAddRecordDoc(), both(addFile(addSet+"crl-B.pem"), addFile(addSet+"vouches/x509-B-by-A.pem")))); err != nil {
		t.Errorf("a vouch carried on: %v", err)
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"the marker says false":           {set("certificate_only", false), "certificate_only"},
		"no marker":                       {without("certificate_only"), "artifacts"},
		"a keyring":                       {addFile(addSet + "keyring.gpg"), "artifacts"},
		"a certification of a primary":    {addFile(addSet + "vouches/openpgp-C-by-A.pgp"), "artifacts"},
		"a certification that is carried": {both(addFile(addSet+"vouches/openpgp-B-by-A.pgp"), addFile(addSet+"vouches/x509-B-by-A.pem")), "artifacts"},
		"no cross-certificate":            {dropFile("x509-C-by-A.pem"), "artifacts"},
		"no CRL":                          {dropFile("crl-A.pem"), "artifacts"},
		"the revocations of a primary":    {set("revocations", addRecordDoc()["revocations"]), "revocations"},
		"no removal":                      {without("revocations"), "revocations"},
	} {
		var fe *files.FormatError
		if _, err := files.ReadRecord(encode(t, certificateAddRecordDoc(), c.edit)); !errors.As(err, &fe) || fe.Member != c.member {
			t.Errorf("%s: err = %v, want a fault of %s", name, err, c.member)
		}
	}
	// A company's root whose set lost its keyring is not taken for a certificate root.
	_, err = files.ReadRecord(encode(t, addRecordDoc(), dropFile("keyring.gpg")))
	wantWords(t, "a set without a keyring", err, "artifacts")
	_, err = files.ReadRecord(encode(t, addRecordDoc(), set("certificate_only", true)))
	wantWords(t, "a GPG half with the marker", err, "artifacts")
}

func TestTheRootFileOfAKeyThatIsAddedToACertificateRoot(t *testing.T) {
	added := func() *files.RootJSON {
		r := certificateRoot()
		r.Label, r.VouchedBy, r.Vouches = "C", "A", &files.Vouches{X509SHA256: dg('f')}
		return r
	}
	b, err := added().Canonical()
	if err != nil || strings.Contains(string(b), "openpgp") {
		t.Fatalf("Canonical = %s, %v", b, err)
	}
	r, err := files.ReadRootJSON(b)
	if err != nil || !reflect.DeepEqual(r, added()) || !r.Added() || !r.CompanyOnCard() || r.Born() {
		t.Fatalf("read back %+v, %v", r, err)
	}
	_, err = files.ReadRootJSON([]byte(strings.Replace(string(b), `"vouches":{`, `"vouches":{"openpgp_sha256":"",`, 1)))
	wantWords(t, "an empty digest", err, "vouches.openpgp_sha256: is an empty text")
	for name, c := range map[string]struct {
		change func(r *files.RootJSON)
		words  string
	}{
		"no marker":              {func(r *files.RootJSON) { r.CertificateOnly = false }, "openpgp"},
		"an OpenPGP vouch":       {func(r *files.RootJSON) { r.Vouches.OpenPGPSHA256 = dg('c') }, "vouches.openpgp_sha256: is absent"},
		"no vouch":               {func(r *files.RootJSON) { r.Vouches = &files.Vouches{} }, "is only in the file of a company's key on a card"},
		"no key that vouched":    {func(r *files.RootJSON) { r.VouchedBy = "" }, "vouched_by"},
		"a short digest":         {func(r *files.RootJSON) { r.Vouches.X509SHA256 = "ab" }, "vouches.x509_sha256"},
		"the print of a primary": {func(r *files.RootJSON) { r.OpenPGPFingerprint = strings.Repeat("c", 40) }, "openpgp_fingerprint"},
	} {
		r := added()
		c.change(r)
		_, err := r.Canonical()
		wantWords(t, name, err, c.words)
	}
}

func TestTheRecoveryKeyOfAnAddedKeyIsProven(t *testing.T) {
	p, err := files.ReadPlan(encode(t, addPlanDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	r, err := files.ReadRecord(encode(t, addRecordDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	line := func(label, purpose string) *files.BirthLine {
		return &files.BirthLine{Label: label, Purpose: purpose, Place: "slot 89", PublicKeySHA256: dg('9')}
	}
	proven := []*files.BirthLine{line("C", port.PurposeBackupRecovery), line("C", files.PurposeRecoveryProven)}
	if err := files.CheckCompanyProven(p, r, proven); err != nil {
		t.Error(err)
	}
	if files.CheckCompanyProven(p, r, proven[:1]) == nil {
		t.Error("a recovery key that was not proven is taken")
	}
	if files.CheckCompanyProven(p, r, []*files.BirthLine{line("A", port.PurposeBackupRecovery), line("A", files.PurposeRecoveryProven)}) == nil {
		t.Error("the recovery key of another label is taken")
	}
	if files.CheckCompanyProven(&files.Plan{}, r, proven) == nil || files.CheckCompanyProven(nil, r, proven) == nil {
		t.Error("the plan of another kind is taken")
	}
	p.CompanyAdd.Key.Label = "D"
	if files.CheckCompanyProven(p, r, proven) == nil {
		t.Error("a plan of another label is taken")
	}
}
