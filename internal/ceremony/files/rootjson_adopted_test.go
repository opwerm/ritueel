package files_test

import (
	"errors"
	"reflect"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The root.json of an adopted key (record 0008, rule 5): a software key that has an OpenPGP fingerprint, its creation
// time and its revocations, and the member adopted; no test member, no X.509 pin, no removal authorisation.

// rjAdoptedDoc is the root.json that an adoption writes.
func rjAdoptedDoc() map[string]any {
	return map[string]any{
		"version": 1, "label": "A", "store": "software", "created_at": "2026-11-20T10:00:00Z",
		"openpgp_fingerprint": pgpFpr, "openpgp_created": pgpCreated,
		"revocations": map[string]any{"compromised": dg('1'), "superseded": dg('2')},
		"adopted":     true,
	}
}

func rjAdoptedRead(t *testing.T, edit func(map[string]any)) (*files.RootJSON, error) {
	t.Helper()
	return files.ReadRootJSON(encode(t, rjAdoptedDoc(), edit))
}

func TestARootJSONOfAnAdoptedKeyIsReadAndWrittenInTheCanonicalOrder(t *testing.T) {
	r, err := rjAdoptedRead(t, nil)
	if err != nil {
		t.Fatalf("ReadRootJSON: %v", err)
	}
	want := files.RootJSON{
		Version: 1, Label: "A", Store: "software", CreatedAt: "2026-11-20T10:00:00Z", OpenPGPFingerprint: pgpFpr,
		OpenPGPCreated: pgpCreated, Revocations: map[string]string{"compromised": dg('1'), "superseded": dg('2')}, Adopted: true,
	}
	if !reflect.DeepEqual(*r, want) {
		t.Errorf("got %+v, want %+v", *r, want)
	}
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	text := `{"adopted":true,"created_at":"2026-11-20T10:00:00Z","label":"A","openpgp_created":"` + pgpCreated +
		`","openpgp_fingerprint":"` + pgpFpr + `","revocations":{"compromised":"` + dg('1') + `","superseded":"` + dg('2') +
		`"},"store":"software","version":1}`
	if string(b) != text {
		t.Errorf("Canonical:\n%s\nwant\n%s", b, text)
	}
}

func TestAnAdoptedRootJSONWithTheOptionalReasonsIsRead(t *testing.T) {
	_, err := rjAdoptedRead(t, func(m map[string]any) {
		revsOf(m)["retired"], revsOf(m)["no-reason"] = dg('3'), dg('4')
	})
	if err != nil {
		t.Errorf("an adopted root.json with four reasons: %v", err)
	}
}

func TestAMixedOrHalfShapeOfAnAdoptedRootJSONIsRefused(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"an X.509 pin":            func(m map[string]any) { m["x509_spki_sha256"] = dg('a') },
		"a removal digest":        func(m map[string]any) { m["removal_sha256"] = dg('c') },
		"the test member false":   func(m map[string]any) { m["test"] = false },
		"the store piv":           func(m map[string]any) { m["store"] = "piv" },
		"the store aws-kms":       func(m map[string]any) { m["store"] = "aws-kms" },
		"no fingerprint":          without("openpgp_fingerprint", "openpgp_created", "revocations"),
		"no creation time":        without("openpgp_created"),
		"no revocations":          without("revocations"),
		"empty revocations":       func(m map[string]any) { m["revocations"] = map[string]any{} },
		"a missing reason":        func(m map[string]any) { delete(revsOf(m), "superseded") },
		"adopted false":           func(m map[string]any) { m["adopted"] = false },
		"adopted null":            func(m map[string]any) { m["adopted"] = nil },
		"adopted as a text":       func(m map[string]any) { m["adopted"] = "true" },
		"adopted as a number":     func(m map[string]any) { m["adopted"] = 1 },
		"no label":                without("label"),
		"no creation of the root": without("created_at"),
	} {
		if _, err := rjAdoptedRead(t, edit); err == nil {
			t.Errorf("an adopted root.json with %s was read", name)
		}
	}
	// a test key is adopted as any other: the test member stands
	if r, err := rjAdoptedRead(t, func(m map[string]any) { m["test"] = true }); err != nil || !r.Test || !r.Adopted {
		t.Errorf("an adopted test key: %v", err)
	}
	// the member of an adopted key on a root.json that has no OpenPGP key, or a pin
	_, err := files.ReadRootJSON(encode(t, rjDoc(), func(m map[string]any) { m["adopted"] = true }))
	var fe *files.FormatError
	if !errors.As(err, &fe) {
		t.Errorf("adopted on the root.json of a test root: %v", err)
	}
	if _, err := files.ReadRootJSON(encode(t, rjPrimaryDoc(), func(m map[string]any) { m["adopted"] = true })); err == nil {
		t.Error("adopted on a root.json that has a pin and a removal digest was read")
	}
}

func TestAnAdoptedRootJSONThatIsNotCanonicalIsRefused(t *testing.T) {
	r, err := rjAdoptedRead(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"a line feed":       append(append([]byte(nil), b...), '\n'),
		"a space":           []byte(string(b[:1]) + " " + string(b[1:])),
		"a member of false": []byte(`{"adopted":false,` + string(b[1:])),
	} {
		if _, err := files.ReadRootJSON(bad); err == nil {
			t.Errorf("%s: the file was read", name)
		}
	}
}

// The canonical form of the root.json of a key that is not adopted does not change: the member is left out, and the
// bytes are those that were written before it, spelled out here by hand.
func TestTheCanonicalFormOfARootJSONThatIsNotAdoptedIsUnchanged(t *testing.T) {
	for name, c := range map[string]struct {
		doc  map[string]any
		want string
	}{
		"a test root":                {rjDoc(), `{"created_at":"2026-11-20T10:00:00Z","label":"A","removal_sha256":"` + dg('c') + `","store":"software","test":true,"version":1,"x509_spki_sha256":"` + dg('a') + `"}`},
		"a test root with a primary": {rjPrimaryDoc(), rjPrimaryText(`{"compromised":"` + dg('1') + `","superseded":"` + dg('2') + `"}`)},
	} {
		r, err := files.ReadRootJSON(encode(t, c.doc, nil))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.Adopted {
			t.Errorf("%s: read as adopted", name)
		}
		if b, err := r.Canonical(); err != nil || string(b) != c.want {
			t.Errorf("%s: Canonical = %s, %v\nwant %s", name, b, err, c.want)
		}
	}
}
