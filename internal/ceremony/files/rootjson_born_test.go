package files_test

import (
	"reflect"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func bornValue() *files.RootJSON {
	return &files.RootJSON{
		Version: 1, Label: "B", Store: files.StorePIV, CreatedAt: "2026-11-14T10:00:00Z",
		OpenPGPFingerprint: strings.Repeat("ab", 20), OpenPGPCreated: "2026-11-14T09:00:00Z",
		Revocations: map[string]string{"compromised": dg('a'), "superseded": dg('b')},
		StoreRef:    &files.StoreRef{Serial: "1234567", Row: 2}, VouchedBy: "A",
		Vouches: &files.Vouches{OpenPGPSHA256: dg('c')},
	}
}

const bornText = `{"created_at":"2026-11-14T10:00:00Z","label":"B","openpgp_created":"2026-11-14T09:00:00Z","openpgp_fingerprint":"abababababababababababababababababababab",` +
	`"revocations":{"compromised":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","superseded":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},` +
	`"store":"piv","store_ref":{"row":2,"serial":"1234567"},"version":1,"vouched_by":"A","vouches":{"openpgp_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}`

func TestTheRootFileOfABornKeyIsWrittenAndRead(t *testing.T) {
	files.BornCardKeysForTest(t)
	in := bornValue()
	b, err := in.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != bornText {
		t.Errorf("Canonical = %s\nwant %s", b, bornText)
	}
	back, err := files.ReadRootJSON(b)
	if err != nil || !reflect.DeepEqual(back, in) || !back.Born() {
		t.Errorf("read back %+v, %v", back, err)
	}
}

func TestTheRootFileOfABornKeyIsRefusedWithTheSwitchOff(t *testing.T) {
	_, err := files.ReadRootJSON([]byte(bornText))
	if err == nil || !strings.Contains(err.Error(), "unknown member") {
		t.Errorf("read: %v, want an unknown member", err)
	}
	if b, err := bornValue().Canonical(); err == nil || b != nil {
		t.Errorf("written: %s", b)
	}
	if bornValue().Born() || files.BornAttestationPaths(bornValue()) != nil {
		t.Error("a born key with the switch off")
	}
}

// A piv root with neither store_ref nor vouched_by is not a born key, and is judged as with the switch off.
func TestAPIVRootFileWithoutTheBornMembersIsNotABornKey(t *testing.T) {
	r := bornValue()
	r.StoreRef, r.VouchedBy, r.Vouches = nil, "", nil
	off, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	files.BornCardKeysForTest(t)
	back, err := files.ReadRootJSON(off)
	if err != nil || back.Born() || files.BornAttestationPaths(back) != nil {
		t.Errorf("read %+v, %v", back, err)
	}
}

func TestARootFileOfABornKeyThatIsNotWhole(t *testing.T) {
	files.BornCardKeysForTest(t)
	for name, c := range map[string]struct {
		change func(r *files.RootJSON)
		member string
	}{
		"another store":           {func(r *files.RootJSON) { r.Store = files.StoreSoftware }, "store"},
		"an X.509 key":            {func(r *files.RootJSON) { r.X509SPKISHA256 = dg('d') }, "x509_spki_sha256"},
		"a removal authorisation": {func(r *files.RootJSON) { r.RemovalSHA256 = dg('d') }, "removal_sha256"},
		"adopted":                 {func(r *files.RootJSON) { r.Adopted = true }, "adopted"},
		"no store_ref":            {func(r *files.RootJSON) { r.StoreRef = nil }, "store_ref"},
		"no serial":               {func(r *files.RootJSON) { r.StoreRef.Serial = "" }, "store_ref.serial"},
		"a serial that is a word": {func(r *files.RootJSON) { r.StoreRef.Serial = "abc" }, "store_ref.serial"},
		"row 1":                   {func(r *files.RootJSON) { r.StoreRef.Row = 1 }, "store_ref.row"},
		"row 7":                   {func(r *files.RootJSON) { r.StoreRef.Row = 7 }, "store_ref.row"},
		"no vouched_by":           {func(r *files.RootJSON) { r.VouchedBy = "" }, "vouched_by"},
		"vouched_by two letters":  {func(r *files.RootJSON) { r.VouchedBy = "AA" }, "vouched_by"},
		"vouched by itself":       {func(r *files.RootJSON) { r.VouchedBy = "B" }, "vouched_by"},
		"no vouches":              {func(r *files.RootJSON) { r.Vouches = nil }, "vouches"},
		"no digest of the vouch":  {func(r *files.RootJSON) { r.Vouches.OpenPGPSHA256 = "" }, "vouches.openpgp_sha256"},
		"only the vouches":        {func(r *files.RootJSON) { r.StoreRef, r.VouchedBy = nil, "" }, "store_ref"},
	} {
		t.Run(name, func(t *testing.T) {
			r := bornValue()
			c.change(r)
			b, err := r.Canonical()
			if err == nil || b != nil || !strings.Contains(err.Error(), c.member) {
				t.Errorf("err = %v, want a fault of %s", err, c.member)
			}
		})
	}
}

func TestAnEmptyTextOfABornMemberIsRefused(t *testing.T) {
	files.BornCardKeysForTest(t)
	for _, bad := range []string{
		strings.Replace(bornText, `"vouched_by":"A"`, `"vouched_by":""`, 1),
		strings.Replace(bornText, `"serial":"1234567"`, `"serial":""`, 1),
		strings.Replace(bornText, `"row":2`, `"row":2,"slot":1`, 1),
	} {
		if _, err := files.ReadRootJSON([]byte(bad)); err == nil {
			t.Errorf("read %s", bad)
		}
	}
}

func TestTheAttestationFilesOfABornKeyMustBeListed(t *testing.T) {
	files.BornCardKeysForTest(t)
	for row, slot := range map[int64]string{2: "83", 3: "87", 4: "8b", 6: "93"} {
		r := bornValue()
		r.StoreRef.Row = row
		want := []string{"roots/B/attestation/slot-" + slot + ".pem", "roots/B/attestation/card.pem", "roots/B/attestation/result.json"}
		if got := files.BornAttestationPaths(r); !reflect.DeepEqual(got, want) {
			t.Errorf("row %d: %v", row, got)
		}
		var refs []files.FileRef
		for _, p := range want {
			refs = append(refs, files.FileRef{Path: p})
		}
		if err := files.CheckBornArtifacts(r, refs); err != nil {
			t.Errorf("all listed: %v", err)
		}
		for i := range refs {
			less := append(append([]files.FileRef{}, refs[:i]...), refs[i+1:]...)
			if err := files.CheckBornArtifacts(r, less); err == nil {
				t.Errorf("without %s", refs[i].Path)
			}
		}
	}
}
