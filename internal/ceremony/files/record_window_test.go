package files_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// confirmedBy makes a record of the version with the confirmation word by.
func confirmedBy(version int, by string) func(map[string]any) {
	return func(m map[string]any) {
		m["version"] = version
		m["confirmation"] = map[string]any{"by": by, "at": "2026-11-14T10:00:00Z"}
	}
}

func TestEachWayToSayYesHasOneVersionOfTheRecord(t *testing.T) {
	for by, version := range map[string]int{"typed": 1, "flag": 1, "name": 2, "email": 2, "button": 2} {
		if got := files.RecordVersion(by); got != int64(version) {
			t.Errorf("RecordVersion(%q) = %d, want %d", by, got, version)
		}
		for kind, doc := range map[string]func() map[string]any{"apply": applyDoc, "close": closeDoc, "declined": declineDoc} {
			in := encode(t, doc(), confirmedBy(version, by))
			r, err := files.ReadRecord(in)
			if err != nil {
				t.Errorf("%s, %s in version %d: %v", kind, by, version, err)
				continue
			}
			if r.Version != int64(version) || r.Confirmation == nil || r.Confirmation.By != by {
				t.Errorf("%s, %s is read as version %d, %+v", kind, by, r.Version, r.Confirmation)
			}
			out, err := r.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			if want, err := canonjson.Canonicalize(in); err != nil || !bytes.Equal(out, want) {
				t.Errorf("%s, %s is written again as %s (%v)", kind, by, out, err)
			}
			_, err = files.ReadRecord(encode(t, doc(), confirmedBy(3-version, by)))
			fault(t, err, "confirmation.by")
		}
	}
}

func fault(t *testing.T, err error, member string) {
	t.Helper()
	var fe *files.FormatError
	if !errors.As(err, &fe) || fe.Member != member {
		t.Errorf("err = %v, want a *FormatError of %s", err, member)
	}
}

func TestARecordOfTheWindowSaysHowTheYesWasGiven(t *testing.T) {
	for _, by := range []string{"", "click", "Name", "e-mail"} {
		for _, version := range []int{1, 2} {
			_, err := files.ReadRecord(encode(t, applyDoc(), confirmedBy(version, by)))
			fault(t, err, "confirmation.by")
		}
	}
	_, err := files.ReadRecord(encode(t, applyDoc(), set("version", 2)))
	fault(t, err, "confirmation")
	if _, err := files.ReadRecord(encode(t, applyDoc(), nil)); err != nil {
		t.Errorf("a version 1 record without a confirmation: %v", err)
	}
}

func TestAButtonIsNeverTheYesToARecordThatSigned(t *testing.T) {
	signed := func(by string) error {
		m := applyDoc()
		confirmedBy(2, by)(m)
		m["root"] = map[string]any{"label": "ca", "store": "software"}
		m["signatures"] = []any{map[string]any{"kind": "x"}}
		_, err := files.ReadRecord(encode(t, m, nil))
		return err
	}
	fault(t, signed("button"), "confirmation.by")
	for _, by := range []string{"name", "email"} {
		var fe *files.FormatError
		if err := signed(by); errors.As(err, &fe) && fe.Member == "confirmation.by" {
			t.Errorf("%s: %v", by, err)
		}
	}
}

func TestTheRefusalOfAVersionNamesTheVersionsThatAreRead(t *testing.T) {
	_, err := files.ReadRecord([]byte(`{"version":3}`))
	if err == nil || !strings.Contains(err.Error(), "version 3 is not known; this release reads versions 1 and 2") {
		t.Errorf("a record: %v", err)
	}
	_, err = files.ReadPlan([]byte(`{"version":3}`))
	if err == nil || !strings.HasSuffix(err.Error(), "version 3 is not known; this release reads versions 1 and 2") {
		t.Errorf("a plan: %v", err)
	}
	_, err = files.ReadAttempt([]byte(`{"version":2}`))
	if err == nil || !strings.HasSuffix(err.Error(), "version 2 is not known; this release reads version 1") {
		t.Errorf("an attempt: %v", err)
	}
}
