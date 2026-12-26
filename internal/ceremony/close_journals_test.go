package ceremony_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
)

// The closing record holds the journals of the attempt that it closes. The names have CloseJournal.

// cjRecord is the path and the content of the one closing record of the bundle.
func (w *cgW) cjRecord() (string, *files.Record) {
	w.t.Helper()
	found, err := filepath.Glob(filepath.Join(w.dir(), "history", "*-close-*", "record.json"))
	if err != nil || len(found) != 1 {
		w.t.Fatalf("closing records: %v %v", found, err)
	}
	path := "history/" + filepath.Base(filepath.Dir(found[0])) + "/record.json"
	rec, err := files.ReadRecord(w.read(path))
	if err != nil {
		w.t.Fatal(err)
	}
	return path, rec
}

// cjOldRecord rewrites the closing record in the form that was written before the journal members. It is the end of the
// chain, so no other record names its digest.
func (w *cgW) cjOldRecord() {
	w.t.Helper()
	path, rec := w.cjRecord()
	rec.Closes.BirthsSHA256, rec.Closes.SignaturesSHA256 = "", ""
	data, err := rec.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write(path, string(data))
}

// cjRefusedByHistory holds the plan to the refusal of a history that does not pass its check.
func (w *cgW) cjRefusedByHistory() {
	w.t.Helper()
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "fails its own check") {
		w.t.Errorf("a journal that was changed after the close: %v", err)
	}
}

// cjFindings are the findings of check history, each as one line.
func (w *cgW) cjFindings() []string {
	w.t.Helper()
	rep, err := history.Check(context.Background(), w.fs())
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, f := range rep.Findings {
		if f.Code == history.FileDigest || f.Code == history.FileMissing || f.Code == history.FileUnlisted {
			out = append(out, f.Line())
		}
	}
	return out
}

// cjFound holds check history to one finding about the journal at path, with the words.
func (w *cgW) cjFound(what, path string, words ...string) {
	w.t.Helper()
	got := w.cjFindings()
	ok := len(got) == 1 && strings.Contains(got[0], path)
	for _, s := range words {
		ok = ok && strings.Contains(got[0], s)
	}
	if !ok {
		w.t.Errorf("%s: want one finding about %s with %q, got %q", what, path, words, got)
	}
}

func (w *cgW) cjRemove(path string) {
	w.t.Helper()
	if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(path))); err != nil {
		w.t.Fatal(err)
	}
}

// cjWithoutLastLine is the journal with its last whole line taken out.
func cjWithoutLastLine(t *testing.T, data []byte) string {
	t.Helper()
	lines := bytes.SplitAfter(data, []byte("\n"))
	if len(lines) < 2 {
		t.Fatalf("the journal has no line: %q", data)
	}
	return string(bytes.Join(slices.Delete(lines, len(lines)-2, len(lines)-1), nil))
}

func TestACloseJournalOfAStoppedBirthIsHeldAfterTheClose(t *testing.T) {
	m := mrNew(t, 1)
	m.mbFull("vouches/")
	p := m.mbStop()
	births := "history/" + p.Name + "/births.jsonl"
	signs := "history/" + p.Name + "/signatures.jsonl"
	was, wasSigns := m.read(births), m.read(signs)
	words, rec := m.mbClosed(p)
	if rec.Closes.BirthsSHA256 != files.Digest(was) || rec.Closes.SignaturesSHA256 != files.Digest(wasSigns) {
		t.Fatalf("the closing record holds %q and %q", rec.Closes.BirthsSHA256, rec.Closes.SignaturesSHA256)
	}
	for _, s := range []string{"the digest of births.jsonl as it stands: " + files.Digest(was), "the digest of signatures.jsonl as it stands: " + files.Digest(wasSigns)} {
		if !strings.Contains(words, s) {
			t.Errorf("close does not show %q:\n%s", s, words)
		}
	}

	m.write(births, cjWithoutLastLine(t, was))
	m.cjFound("a line removed", births, "file-digest", "as it stood at the close")
	m.write(births, string(was))
	m.write(signs, string(wasSigns)+"x")
	m.cjFound("bytes added", signs, "file-digest", "journal of signatures")
	m.cjRemove(signs)
	m.cjFound("a journal removed", signs, "file-missing")
	m.write(signs, string(wasSigns))

	// a record that was written before the members holds nothing about the journals
	m.write(births, cjWithoutLastLine(t, was))
	m.mbForge(func(rec *files.Record) { rec.Closes.BirthsSHA256, rec.Closes.SignaturesSHA256 = "", "" })
	m.clean("an old closing record")
}

func TestACloseJournalOfAStoppedMakeKeyKeepsACutLineAndAnAbsentJournal(t *testing.T) {
	w := mkNew(t)
	p := w.mkStoppedRun()
	births := "history/" + p.Name + "/births.jsonl"
	signs := "history/" + p.Name + "/signatures.jsonl"
	// a kill in the middle of a write leaves a half line, and a kill before the second create leaves one journal
	cut := string(w.read(signs)) + `{"at":"2026-`
	w.write(signs, cut)
	w.cjRemove(births)
	said, _ := w.mkClose(p.Name)
	_, rec := w.cjRecord()
	if rec.Closes.BirthsSHA256 != files.JournalAbsent || rec.Closes.SignaturesSHA256 != files.Digest([]byte(cut)) {
		t.Fatalf("the closing record holds %q and %q", rec.Closes.BirthsSHA256, rec.Closes.SignaturesSHA256)
	}
	if !strings.Contains(said, "the closing record says that births.jsonl is not there") {
		t.Errorf("close does not say that the journal is absent:\n%s", said)
	}
	w.clean("after the close")

	w.write(births, "")
	w.cjFound("a journal added", births, "file-unlisted", "added after the close")
	w.cjRemove(births)
	w.write(signs, cut+"2")
	w.cjFound("the half line changed", signs, "file-digest")
}
