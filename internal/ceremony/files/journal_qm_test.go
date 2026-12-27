package files_test

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The kinds of the journal of signatures: every kind that the page lists is accepted, with the new kind among them,
// and anything else is refused.

// qmKinds are the kinds that the journal of signatures takes.
var qmKinds = []string{
	files.KindIntermediateCertificate, files.KindSubkeyBinding, files.KindSubkeyRevocation, files.KindSubkeyBackSignature, files.KindRootCertificate, files.KindPrimarySelfSignature,
	files.KindPrimaryRevocation, files.KindUserIDRevocation, files.KindRootRemoval, files.KindCrossCertificate,
	files.KindOpenPGPVouch, files.KindRootList, files.KindCRL, files.KindSSHCAKeyList,
}

func qmSigLine(kind string) map[string]any {
	m := sigMap()
	m["kind"] = kind
	return m
}

func TestQmEveryKindOfTheJournalIsReadAndWrittenAndNoOtherIsTaken(t *testing.T) {
	if len(qmKinds) != 14 || len(slices.Compact(slices.Sorted(slices.Values(qmKinds)))) != 14 {
		t.Fatal("the list of kinds is not fourteen different words")
	}
	for _, k := range qmKinds {
		raw := canon(t, qmSigLine(k))
		l, err := files.ReadSignatureLine(raw)
		if err != nil || l.Kind != k {
			t.Errorf("the kind %q is refused: %v", k, err)
			continue
		}
		back, err := l.Canonical()
		if err != nil || string(back) != string(raw) {
			t.Errorf("the kind %q does not read and write back to the same line: %v", k, err)
		}
		if _, err := (&files.SignatureLine{At: l.At, N: 1, Kind: k, Key: strings.Repeat("ab", 20), SignatureSHA256: l.SignatureSHA256}).Canonical(); err != nil {
			t.Errorf("the writer refuses the kind %q with a key of 40 digits: %v", k, err)
		}
	}
	for _, k := range []string{
		"", " ", "user-id-revocations", "User-ID-Revocation", "user-id-revocation ", " user-id-revocation", "user_id_revocation",
		"userid-revocation", "user-id-revocatio", "primary-revocations", "subkey-revocations", "user-id-revocation\n", "primary", "x509",
		"user-id-revocation\u200b", "ｕser-id-revocation",
	} {
		if _, err := files.ReadSignatureLine(canon(t, qmSigLine(k))); err == nil {
			t.Errorf("the kind %q was accepted", k)
		}
		if _, err := (&files.SignatureLine{At: "2026-11-14T10:00:05Z", N: 1, Kind: k, Key: strings.Repeat("ab", 20), SignatureSHA256: strings.Repeat("b", 64)}).Canonical(); err == nil {
			t.Errorf("the writer takes the kind %q", k)
		}
	}
	// a birth line has no kind
	m := birthMap()
	m["kind"] = files.KindUserIDRevocation
	if _, err := files.ReadBirthLine(canon(t, m)); err == nil {
		t.Error("a birth line with a kind was accepted")
	}
}

// A line with the new kind is held to the rest of the rules of a line of the journal of signatures.
func TestQmALineOfTheNewKindIsHeldToTheRulesOfALine(t *testing.T) {
	good := qmSigLine(files.KindUserIDRevocation)
	good["key"] = strings.Repeat("ab", 20)
	if _, err := files.ReadSignatureLine(canon(t, good)); err != nil {
		t.Fatalf("the good line: %v", err)
	}
	for name, edit := range map[string]func(m map[string]any){
		"no key":                func(m map[string]any) { delete(m, "key") },
		"a key in capitals":     func(m map[string]any) { m["key"] = strings.Repeat("AB", 20) },
		"a key of 41 digits":    func(m map[string]any) { m["key"] = strings.Repeat("ab", 20) + "a" },
		"no digest":             func(m map[string]any) { delete(m, "signature_sha256") },
		"a place of 0":          func(m map[string]any) { m["n"] = 0 },
		"a member that is not":  func(m map[string]any) { m["reason"] = "no-longer-valid" },
		"a time that is not":    func(m map[string]any) { m["at"] = "yesterday" },
		"a kind that is a list": func(m map[string]any) { m["kind"] = []any{files.KindUserIDRevocation} },
	} {
		m := qmSigLine(files.KindUserIDRevocation)
		m["key"] = strings.Repeat("ab", 20)
		edit(m)
		if _, err := files.ReadSignatureLine(canon(t, m)); err == nil {
			t.Errorf("%s: the line was accepted", name)
		}
	}
	// a line that is not in the canonical form is refused, as for every kind
	raw := strings.Replace(string(canon(t, good)), `"kind":`, `"kind": `, 1)
	if _, err := files.ReadSignatureLine([]byte(raw)); err == nil {
		t.Error("a line that is not canonical was accepted")
	}
}

func FuzzQmSignatureKind(f *testing.F) {
	for _, k := range append(slices.Clone(qmKinds), "", "user-id-revocations", "user-id-revocation\x00") {
		f.Add(k)
	}
	f.Fuzz(func(t *testing.T, kind string) {
		l, err := (&files.SignatureLine{At: "2026-11-14T10:00:05Z", N: 1, Kind: kind, Key: strings.Repeat("ab", 20), SignatureSHA256: strings.Repeat("b", 64)}).Canonical()
		known := slices.Contains(qmKinds, kind)
		if (err == nil) != known {
			t.Fatalf("the writer takes the kind %q: %v, and the list of kinds has it: %v", kind, err, known)
		}
		if err != nil {
			return
		}
		back, rerr := files.ReadSignatureLine(l)
		if rerr != nil || back.Kind != kind {
			t.Fatalf("the line that the writer made is not read back: %v", rerr)
		}
	})
}
