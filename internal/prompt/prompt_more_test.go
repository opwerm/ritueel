package prompt

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/keystore/software"
)

// More tests of the terminal source, with a scripted terminal that keeps every slice that it handed
// over, so that a test reads them after the call. Every name starts with pm.

// pmTerm is a Terminal that logs every call in order ("H" for Hide, "X" for Restore, "W<text>" for
// a write, "R" for a read) and keeps the slices that it returned. It is its own Hidden.
type pmTerm struct {
	mu       sync.Mutex
	terminal bool
	entries  []string
	log      []string
	handed   [][]byte
	reads    int
	writes   int
	hides    int
	restores int

	readErr     map[int]error // by the index of the read
	writeErr    map[int]error // by the index of the write
	hideErr     error
	restoreErr  error
	interrupted bool // what Interrupted says after Restore
	// duringRead runs inside the read of that index, before it answers (a cancel, for instance).
	duringRead map[int]func()
}

func newPM(entries ...string) *pmTerm { return &pmTerm{terminal: true, entries: entries} }

func (p *pmTerm) IsTerminal() bool { return p.terminal }

func (p *pmTerm) Hide(context.Context) (Hidden, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log = append(p.log, "H")
	if p.hideErr != nil {
		return nil, p.hideErr
	}
	p.hides++
	return p, nil
}

func (p *pmTerm) ReadLine() ([]byte, error) {
	p.mu.Lock()
	i := p.reads
	p.reads++
	p.log = append(p.log, "R")
	p.mu.Unlock()
	if f := p.duringRead[i]; f != nil {
		f()
	}
	if err := p.readErr[i]; err != nil {
		return nil, err
	}
	if i >= len(p.entries) {
		return nil, fmt.Errorf("%w: %w", ErrRead, io.EOF)
	}
	b := []byte(p.entries[i])
	p.mu.Lock()
	p.handed = append(p.handed, b)
	p.mu.Unlock()
	return b, nil
}

func (p *pmTerm) Restore() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log = append(p.log, "X")
	p.restores++
	return p.restoreErr
}

func (p *pmTerm) Interrupted() bool { return p.interrupted }

func (p *pmTerm) Write(text string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	i := p.writes
	p.writes++
	p.log = append(p.log, "W"+text)
	return p.writeErr[i]
}

// written is everything that was written, one text after another.
func (p *pmTerm) written() []string {
	var out []string
	for _, e := range p.log {
		if strings.HasPrefix(e, "W") {
			out = append(out, e[1:])
		}
	}
	return out
}

func pmSource(t *testing.T, tm Terminal) *Source {
	t.Helper()
	src, err := NewSource(tm)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// pmZero says whether every slice of a list is cleared (an empty one counts as cleared).
func pmZero(list [][]byte) bool {
	for _, b := range list {
		for _, c := range b {
			if c != 0 {
				return false
			}
		}
	}
	return true
}

// pmLeaks lists the forms of an entry that must never reach an error or the person.
func pmForms(entry string) []string {
	raw := []byte(entry)
	return []string{
		entry, hex.EncodeToString(raw), strings.ToUpper(hex.EncodeToString(raw)),
		base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw),
	}
}

func pmNoLeak(t *testing.T, what string, err error, tm *pmTerm, entries ...string) {
	t.Helper()
	texts := tm.written()
	if err != nil {
		texts = append(texts, err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err), fmt.Sprintf("%q", err))
	}
	for _, e := range entries {
		if e == "" {
			continue
		}
		for _, form := range pmForms(e) {
			for _, text := range texts {
				if strings.Contains(text, form) {
					t.Errorf("%s: a form of an entry (%d bytes) reached an error or the person", what, len(e))
				}
			}
		}
	}
}

const (
	pmGood  = "zq-new-passphrase-0001"
	pmOther = "zq-new-passphrase-0002"
)

func TestPmWhatIsWrittenAndReadForEachRoleInOrder(t *testing.T) {
	notice := notice + "\n"
	cases := []struct {
		name    string
		role    software.Role
		label   string
		entries []string
		want    []string
	}{
		{"choose with a label", software.Choose, "A", []string{pmGood, pmGood}, []string{
			"H", "W" + notice,
			"WA new passphrase for the key file A, for this file only (at least 15 characters).\nWrite it on paper first: without it this file cannot be opened.\nType it (it is not shown): ", "R", "W\n",
			"WAgain: ", "R", "W\n", "X"}},
		{"choose with no label", software.Choose, "", []string{pmGood, pmGood}, []string{
			"H", "W" + notice,
			"WA new passphrase for the key file, for this file only (at least 15 characters).\nWrite it on paper first: without it this file cannot be opened.\nType it (it is not shown): ", "R", "W\n",
			"WAgain: ", "R", "W\n", "X"}},
		{"import", software.Import, "B", []string{"x"}, []string{"H", "WPassphrase of the exported key file B: ", "R", "W\n", "X"}},
		{"the zero role", software.KeyFile, "C", []string{pmGood}, []string{"H", "WPassphrase of the key file C: ", "R", "W\n", "X"}},
		{"the zero role with no label", software.KeyFile, "", []string{pmGood}, []string{"H", "WPassphrase of the key file: ", "R", "W\n", "X"}},
	}
	for _, tc := range cases {
		tm := newPM(tc.entries...)
		got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Label: tc.label, Role: tc.role})
		if err != nil || string(got) != tc.entries[0] {
			t.Fatalf("%s: %q, %v", tc.name, got, err)
		}
		if strings.Join(tm.log, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: the calls were\n  %q\nwant\n  %q", tc.name, tm.log, tc.want)
		}
	}
}

func TestPmTheReturnedEntryIsTheFirstSliceAndTheSecondIsCleared(t *testing.T) {
	tm := newPM(pmGood, pmGood)
	got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Role: software.Choose})
	if err != nil {
		t.Fatal(err)
	}
	if len(tm.handed) != 2 || &got[0] != &tm.handed[0][0] {
		t.Fatalf("the answer is not the first slice that the terminal handed over")
	}
	if !pmZero(tm.handed[1:]) {
		t.Error("the second entry was not cleared")
	}
	if string(got) != pmGood {
		t.Errorf("the answer was changed: %q", got)
	}
}

func TestPmTwoEntriesThatDifferAreAMismatchAndBothAreCleared(t *testing.T) {
	cases := map[string][2]string{
		"the last byte":      {pmGood, pmOther},
		"a prefix":           {pmGood, pmGood[:len(pmGood)-1]},
		"a longer second":    {pmGood, pmGood + "x"},
		"the case":           {pmGood, strings.ToUpper(pmGood)},
		"a trailing space":   {pmGood, pmGood + " "},
		"two long, one byte": {strings.Repeat("a", 1024), strings.Repeat("a", 1023) + "b"},
	}
	for name, e := range cases {
		tm := newPM(e[0], e[1])
		got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Label: "A", Role: software.Choose})
		if !errors.Is(err, ErrMismatch) || got != nil {
			t.Errorf("%s: %q, %v", name, got, err)
			continue
		}
		if tm.reads != 2 || len(tm.handed) != 2 || !pmZero(tm.handed) {
			t.Errorf("%s: %d reads, entries not cleared", name, tm.reads)
		}
		pmNoLeak(t, name, err, tm, e[0], e[1])
		if errors.Is(err, software.ErrPassphrase) {
			t.Errorf("%s: a mismatch is no rule error", name)
		}
	}
}

// The second entry is judged too: a second entry that breaks a rule is that rule's refusal, not a
// mismatch, and the first entry is cleared.
func TestPmTheSecondEntryIsJudgedByTheRulesToo(t *testing.T) {
	const bad = "zqxw7"
	tm := newPM(pmGood, bad)
	got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Role: software.Choose})
	if !errors.Is(err, software.ErrPassphrase) || errors.Is(err, ErrMismatch) || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
	if !pmZero(tm.handed) || len(tm.handed) != 2 {
		t.Error("an entry was not cleared")
	}
	pmNoLeak(t, "second entry", err, tm, pmGood, bad)
}

func TestPmTheRulesOfEachRoleAtTheirEdges(t *testing.T) {
	two := func(s string) []string { return []string{s, s} }
	chars14 := strings.Repeat("a", 14)
	chars15 := strings.Repeat("a", 15)
	wide14 := strings.Repeat("é", 14) // 28 bytes, 14 characters
	wide15 := strings.Repeat("é", 15) // 30 bytes, 15 characters
	cases := []struct {
		name  string
		role  software.Role
		entry string
		ok    bool
	}{
		{"choose 14 characters", software.Choose, chars14, false},
		{"choose 15 characters", software.Choose, chars15, true},
		{"choose 14 wide characters", software.Choose, wide14, false},
		{"choose 15 wide characters", software.Choose, wide15, true},
		{"choose 1024 bytes", software.Choose, strings.Repeat("a", 1024), true},
		{"choose 1025 bytes", software.Choose, strings.Repeat("a", 1025), false},
		{"choose empty", software.Choose, "", false},
		{"choose a tab", software.Choose, chars15 + "\t", false},
		{"choose a C1 control", software.Choose, chars15 + "\u0085", false},
		{"choose a right-to-left override", software.Choose, chars15 + "\u202e", false},
		{"choose a zero-width joiner", software.Choose, chars15 + "\u200d", false},
		{"choose invalid UTF-8", software.Choose, chars15 + "\xff", false},
		{"choose spaces are kept", software.Choose, strings.Repeat(" ", 15), true},
		{"zero role 14 characters", software.KeyFile, chars14, false},
		{"zero role 15 characters", software.KeyFile, chars15, true},
		{"zero role 1025 bytes", software.KeyFile, strings.Repeat("a", 1025), false},
		{"zero role a tab", software.KeyFile, chars15 + "\t", false},
		{"import 1 byte", software.Import, "x", true},
		{"import 14 characters", software.Import, chars14, true},
		{"import empty", software.Import, "", false},
		{"import 1025 bytes", software.Import, strings.Repeat("a", 1025), true},
		{"import 4096 bytes", software.Import, strings.Repeat("a", 4096), true},
		{"import 4097 bytes", software.Import, strings.Repeat("a", 4097), false},
		{"import a tab", software.Import, "a\tb", true},
		{"import invalid UTF-8", software.Import, "a\xffb", true},
	}
	for _, tc := range cases {
		tm := newPM(two(tc.entry)...)
		got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Label: "A", Role: tc.role})
		if tc.ok {
			if err != nil || string(got) != tc.entry {
				t.Errorf("%s: refused: %v", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, software.ErrPassphrase) || got != nil {
			t.Errorf("%s: %q, %v", tc.name, got, err)
			continue
		}
		if !pmZero(tm.handed) {
			t.Errorf("%s: a refused entry was not cleared", tc.name)
		}
		wantReads := 1 // judged before the second entry is asked
		if tm.reads != wantReads {
			t.Errorf("%s: %d reads after a refusal of the first entry, want %d", tc.name, tm.reads, wantReads)
		}
		pmNoLeak(t, tc.name, err, tm, tc.entry)
	}
}

func TestPmALineBreakOrANulInsideAnEntryIsRefusedForEveryRole(t *testing.T) {
	for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
		for name, sep := range map[string]string{"line feed": "\n", "carriage return": "\r", "NUL": "\x00"} {
			for _, place := range []string{"inside", "at the start", "at the end"} {
				entry := pmGood[:8] + sep + pmGood[8:]
				switch place {
				case "at the start":
					entry = sep + pmGood
				case "at the end":
					entry = pmGood + sep
				}
				tm := newPM(entry, entry)
				got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Role: role})
				if !errors.Is(err, software.ErrPassphrase) || got != nil {
					t.Errorf("role %d, %s %s: %q, %v", role, name, place, got, err)
					continue
				}
				if tm.reads != 1 || !pmZero(tm.handed) {
					t.Errorf("role %d, %s %s: %d reads, cleared %v", role, name, place, tm.reads, pmZero(tm.handed))
				}
				pmNoLeak(t, name, err, tm, entry, pmGood)
			}
		}
	}
}

func TestPmNotATerminalIsRefusedBeforeAnythingIsReadOrWritten(t *testing.T) {
	for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
		tm := &pmTerm{terminal: false, entries: []string{pmGood, pmGood}}
		got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Label: "A", Role: role})
		if !errors.Is(err, ErrNotTerminal) || got != nil || tm.reads != 0 || tm.writes != 0 || len(tm.log) != 0 {
			t.Errorf("role %d: %q, %v, %d reads, %d writes", role, got, err, tm.reads, tm.writes)
		}
		if errors.Is(err, software.ErrPassphrase) {
			t.Errorf("role %d: a missing terminal is no rule of a passphrase", role)
		}
	}
}

func TestPmAReadErrorAtEachIndexIsNamedAndEveryEntryIsCleared(t *testing.T) {
	disk := errors.New("input/output error")
	for _, tc := range []struct {
		role  software.Role
		index int
	}{{software.KeyFile, 0}, {software.Import, 0}, {software.Choose, 0}, {software.Choose, 1}} {
		tm := newPM(pmGood, pmGood)
		tm.readErr = map[int]error{tc.index: disk}
		got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Role: tc.role})
		if !errors.Is(err, ErrRead) || !errors.Is(err, disk) || got != nil {
			t.Errorf("role %d read %d: %q, %v", tc.role, tc.index, got, err)
		}
		if !pmZero(tm.handed) {
			t.Errorf("role %d read %d: an entry was not cleared", tc.role, tc.index)
		}
		pmNoLeak(t, "read error", err, tm, pmGood)
		// After a failed read nothing more is written but the restore: the last calls are the read
		// and the restore.
		if n := len(tm.log); n < 2 || tm.log[n-2] != "R" || tm.log[n-1] != "X" {
			t.Errorf("role %d read %d: the calls end with %q", tc.role, tc.index, tm.log)
		}
	}
}

func TestPmAWriteErrorAtEachIndexStopsTheAskOrIsIgnoredForTheLineBreak(t *testing.T) {
	brokenPipe := errors.New("broken pipe")
	type want struct {
		ok    bool
		reads int
	}
	// The writes of a Choose are: 0 the notice, 1 the question, 2 the line break, 3 "Again", 4 the
	// line break. Those of the other roles: 0 the question, 1 the line break. A failed question is an
	// ErrWrite and nothing more is read; a failed line break is ignored.
	cases := []struct {
		role  software.Role
		index int
		want  want
	}{
		{software.Choose, 0, want{false, 0}},
		{software.Choose, 1, want{false, 0}},
		{software.Choose, 2, want{true, 2}},
		{software.Choose, 3, want{false, 1}},
		{software.Choose, 4, want{true, 2}},
		{software.KeyFile, 0, want{false, 0}},
		{software.KeyFile, 1, want{true, 1}},
		{software.Import, 0, want{false, 0}},
		{software.Import, 1, want{true, 1}},
	}
	for _, tc := range cases {
		tm := newPM(pmGood, pmGood)
		tm.writeErr = map[int]error{tc.index: brokenPipe}
		got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Role: tc.role})
		if tc.want.ok {
			if err != nil || string(got) != pmGood {
				t.Errorf("role %d write %d: %q, %v, want it to pass", tc.role, tc.index, got, err)
			}
		} else if !errors.Is(err, ErrWrite) || !errors.Is(err, brokenPipe) || got != nil {
			t.Errorf("role %d write %d: %q, %v, want ErrWrite", tc.role, tc.index, got, err)
		}
		if tm.reads != tc.want.reads {
			t.Errorf("role %d write %d: %d reads, want %d", tc.role, tc.index, tm.reads, tc.want.reads)
		}
		if !tc.want.ok && !pmZero(tm.handed) {
			t.Errorf("role %d write %d: an entry was not cleared", tc.role, tc.index)
		}
		pmNoLeak(t, "write error", err, tm, pmGood)
	}
}

func TestPmAContextThatEndedBeforeIsRefusedWithNoReadAndNoWrite(t *testing.T) {
	for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
		tm := newPM(pmGood, pmGood)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := pmSource(t, tm).Passphrase(ctx, software.Purpose{Role: role})
		if !errors.Is(err, context.Canceled) || len(tm.log) != 0 {
			t.Errorf("role %d: %v, %v", role, err, tm.log)
		}
		dctx, dcancel := context.WithTimeout(context.Background(), 0)
		_, err = pmSource(t, newPM(pmGood)).Passphrase(dctx, software.Purpose{Role: role})
		dcancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("role %d: a deadline that passed: %v", role, err)
		}
	}
}

func TestPmAnInterruptDuringAReadEndsTheAskAndTheSourceForGood(t *testing.T) {
	// The real terminal reports the end of the context as ErrInterrupted from ReadLine. The call ends
	// with ErrInterrupted (not ErrRead), every entry is cleared, no further question is written, the
	// terminal is put back once, and the source answers ErrInterrupted from then on, at once.
	for _, tc := range []struct {
		role  software.Role
		index int
	}{{software.KeyFile, 0}, {software.Import, 0}, {software.Choose, 0}, {software.Choose, 1}} {
		ctx, cancel := context.WithCancel(context.Background())
		tm := newPM(pmGood, pmGood)
		tm.readErr = map[int]error{tc.index: fmt.Errorf("%w: %w", ErrInterrupted, context.Canceled)}
		tm.duringRead = map[int]func(){tc.index: cancel}
		src := pmSource(t, tm)
		got, err := src.Passphrase(ctx, software.Purpose{Role: tc.role})
		cancel()
		if !errors.Is(err, ErrInterrupted) || errors.Is(err, ErrRead) || got != nil {
			t.Errorf("role %d read %d: %q, %v", tc.role, tc.index, got, err)
		}
		if tm.reads != tc.index+1 || !pmZero(tm.handed) || tm.hides != 1 || tm.restores != 1 {
			t.Errorf("role %d read %d: %d reads, %d hides, %d restores, cleared %v", tc.role, tc.index, tm.reads, tm.hides, tm.restores, pmZero(tm.handed))
		}
		// From now on: the same error at once, with nothing read, written, hidden or restored.
		before := append([]string(nil), tm.log...)
		for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
			got, err := src.Passphrase(context.Background(), software.Purpose{Label: "A", Role: role})
			if !errors.Is(err, ErrInterrupted) || got != nil {
				t.Errorf("role %d read %d: a later ask of role %d: %q, %v", tc.role, tc.index, role, got, err)
			}
		}
		if strings.Join(tm.log, "|") != strings.Join(before, "|") {
			t.Errorf("role %d read %d: a later ask touched the terminal: %q", tc.role, tc.index, tm.log[len(before):])
		}
	}
}

// A signal or the end of the context that comes after the last entry was read but before the
// terminal was put back throws the entry away, clears it and ends the source.
func TestPmAnInterruptAfterTheLastReadThrowsTheEntryAwayAndEndsTheSource(t *testing.T) {
	for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
		tm := newPM(pmGood, pmGood)
		tm.interrupted = true
		src := pmSource(t, tm)
		got, err := src.Passphrase(context.Background(), software.Purpose{Role: role})
		if !errors.Is(err, ErrInterrupted) || got != nil || !pmZero(tm.handed) {
			t.Errorf("role %d: %q, %v, cleared %v", role, got, err, pmZero(tm.handed))
		}
		if _, err := src.Passphrase(context.Background(), software.Purpose{Role: role}); !errors.Is(err, ErrInterrupted) || tm.hides != 1 {
			t.Errorf("role %d: the source went on: %v, %d hides", role, err, tm.hides)
		}
	}
}

// A failed ask that is no interrupt does not end the source: the next call asks again.
func TestPmOtherFailuresDoNotEndTheSource(t *testing.T) {
	tm := newPM(pmGood, "zqxw7", pmGood, pmGood)
	tm.readErr = map[int]error{0: errors.New("input/output error")}
	src := pmSource(t, tm)
	if _, err := src.Passphrase(context.Background(), software.Purpose{Role: software.KeyFile}); !errors.Is(err, ErrRead) {
		t.Fatal(err)
	}
	if _, err := src.Passphrase(context.Background(), software.Purpose{Role: software.KeyFile}); !errors.Is(err, software.ErrPassphrase) {
		t.Fatal(err)
	}
	got, err := src.Passphrase(context.Background(), software.Purpose{Role: software.KeyFile})
	if err != nil || string(got) != pmGood {
		t.Fatalf("%q, %v", got, err)
	}
	if tm.hides != 3 || tm.restores != 3 {
		t.Fatalf("%d hides, %d restores", tm.hides, tm.restores)
	}
}

// The terminal is hidden before the first write and put back after the last, exactly once, on every
// path, and the echo is hidden once for both entries of a new passphrase.
func TestPmTheTerminalIsHiddenOnceAndPutBackOnceOnEveryPath(t *testing.T) {
	boom := errors.New("scripted failure")
	mk := map[string]func() (*pmTerm, software.Role){
		"success of a new passphrase":  func() (*pmTerm, software.Role) { return newPM(pmGood, pmGood), software.Choose },
		"success of an export":         func() (*pmTerm, software.Role) { return newPM("x"), software.Import },
		"mismatch":                     func() (*pmTerm, software.Role) { return newPM(pmGood, pmOther), software.Choose },
		"a rule refusal":               func() (*pmTerm, software.Role) { return newPM("zqxw7"), software.KeyFile },
		"a rule refusal of the second": func() (*pmTerm, software.Role) { return newPM(pmGood, "zqxw7"), software.Choose },
		"a read error of the first": func() (*pmTerm, software.Role) {
			tm := newPM(pmGood, pmGood)
			tm.readErr = map[int]error{0: boom}
			return tm, software.Choose
		},
		"a read error of the second": func() (*pmTerm, software.Role) {
			tm := newPM(pmGood, pmGood)
			tm.readErr = map[int]error{1: boom}
			return tm, software.Choose
		},
		"a write error of the notice": func() (*pmTerm, software.Role) {
			tm := newPM(pmGood, pmGood)
			tm.writeErr = map[int]error{0: boom}
			return tm, software.Choose
		},
		"a write error of the second question": func() (*pmTerm, software.Role) {
			tm := newPM(pmGood, pmGood)
			tm.writeErr = map[int]error{3: boom}
			return tm, software.Choose
		},
		"an interrupt": func() (*pmTerm, software.Role) {
			tm := newPM(pmGood, pmGood)
			tm.readErr = map[int]error{1: ErrInterrupted}
			return tm, software.Choose
		},
	}
	for name, f := range mk {
		tm, role := f()
		_, _ = pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Role: role})
		count := func(kind string) int {
			n := 0
			for _, e := range tm.log {
				if e == kind {
					n++
				}
			}
			return n
		}
		if count("H") != 1 || count("X") != 1 || tm.log[0] != "H" || tm.log[len(tm.log)-1] != "X" {
			t.Errorf("%s: the calls are %q", name, tm.log)
		}
		// Both entries of a new passphrase are read between the one Hide and the one Restore.
		if name == "success of a new passphrase" {
			var kinds string
			for _, e := range tm.log {
				if e == "H" || e == "X" || e == "R" {
					kinds += e
				}
			}
			if kinds != "HRRX" {
				t.Errorf("%s: %q", name, kinds)
			}
		}
	}
}

func TestPmATerminalThatCannotBeHiddenOrPutBackIsNamed(t *testing.T) {
	tm := newPM(pmGood)
	tm.hideErr = ErrNotTerminal
	got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Role: software.KeyFile})
	if !errors.Is(err, ErrNotTerminal) || errors.Is(err, ErrRead) || got != nil || tm.reads != 0 || tm.restores != 0 {
		t.Fatalf("%q, %v, %d reads, %d restores", got, err, tm.reads, tm.restores)
	}
	for _, w := range tm.written() {
		t.Errorf("something was written to a terminal that could not be hidden: %q", w)
	}
	back := newPM(pmGood, pmGood)
	back.restoreErr = ErrRestore
	for _, role := range []software.Role{software.KeyFile, software.Choose} {
		back.log, back.reads, back.handed = nil, 0, nil
		got, err = pmSource(t, back).Passphrase(context.Background(), software.Purpose{Role: role})
		if !errors.Is(err, ErrRestore) || got != nil || !pmZero(back.handed) {
			t.Errorf("role %d: %q, %v", role, got, err)
		}
	}
}

func TestPmNothingOfAnEntryReachesAnErrorOrThePersonOnAnyPath(t *testing.T) {
	// Entries made of one distinctive token each, which fail in different ways.
	cases := []struct {
		name    string
		role    software.Role
		entries []string
	}{
		{"short", software.Choose, []string{"qj7-short"}},
		{"mismatch", software.Choose, []string{"qj7-first-new-passphrase", "qj7-other-new-passphrase"}},
		{"too long", software.KeyFile, []string{"qj7" + strings.Repeat("z", 1100)}},
		{"control", software.KeyFile, []string{"qj7-a-passphrase-with-\x01-control"}},
		{"line break", software.Import, []string{"qj7-with-a-\n-line-break"}},
		{"nul", software.Import, []string{"qj7-with-a-\x00-nul-byte"}},
		{"empty import", software.Import, []string{""}},
		{"success", software.Choose, []string{"qj7-a-good-new-passphrase", "qj7-a-good-new-passphrase"}},
	}
	for _, tc := range cases {
		tm := newPM(tc.entries...)
		got, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Label: "A", Role: tc.role})
		if tc.name == "success" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
		// The prompts and the errors, not the returned value, must hold no entry.
		pmNoLeak(t, tc.name, err, tm, tc.entries...)
		_ = got
	}
}

// What reaches the terminal of a label that a caller gave. The code writes a label only when it is
// one upper-case ASCII letter; anything else is left out. No byte below 0x20 or 0x7f may reach the
// terminal in a question: the only control byte written is the line break that ends a line.
func TestPmNoControlByteOfALabelReachesTheTerminal(t *testing.T) {
	labels := map[string]string{
		"an escape sequence":     "\x1b[2J",
		"an OSC title":           "\x1b]0;a title\x07",
		"a newline":              "A\nB",
		"a newline alone":        "\n",
		"a letter and a newline": "A\n",
		"a carriage return":      "A\r",
		"a NUL":                  "A\x00",
		"a DEL":                  "\x7f",
		"a bell":                 "\a",
		"a lower-case letter":    "a",
		"two letters":            "AB",
		"a wide letter":          "É",
		"a bidi override":        "\u202eA",
		"a long label":           strings.Repeat("A", 500) + "\x1b[2J",
		"a space":                " ",
		"a good one":             "Z",
	}
	for name, label := range labels {
		for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
			tm := newPM(pmGood, pmGood)
			if role == software.Import {
				tm.entries = []string{"x"}
			}
			if _, err := pmSource(t, tm).Passphrase(context.Background(), software.Purpose{Label: label, Role: role}); err != nil {
				t.Errorf("%s, role %d: %v", name, role, err)
				continue
			}
			for _, text := range tm.written() {
				body := strings.TrimSuffix(text, "\n")
				// the line breaks of the question for a new passphrase are its own, fixed words
				body = strings.Replace(body, ").\nWrite it on paper first: without it this file cannot be opened.\nType it", ")", 1)
				for i := 0; i < len(body); i++ {
					if body[i] < 0x20 || body[i] == 0x7f || body[i] >= 0x80 {
						t.Errorf("%s, role %d: the byte %#x reached the terminal in %q", name, role, body[i], text)
						break
					}
				}
			}
			joined := strings.Join(tm.written(), "")
			wantLabel := label == "Z"
			if got := strings.Contains(joined, "key file Z"); got != wantLabel {
				t.Errorf("%s, role %d: the label shown is %v, want %v: %q", name, role, got, wantLabel, joined)
			}
		}
	}
}

func TestPmCallsRunOneAtATime(t *testing.T) {
	tm := newPM(pmGood, pmGood, pmGood, pmGood)
	src := pmSource(t, tm)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := src.Passphrase(context.Background(), software.Purpose{Role: software.Choose}); err != nil {
				t.Errorf("%v", err)
			}
		}()
	}
	wg.Wait()
	// Each Choose is its notice, then Q R nl, Again R nl: two reads in a row of one call; the log of
	// two calls does not interleave.
	var kinds []string
	for _, e := range tm.log {
		switch {
		case e == "R":
			kinds = append(kinds, "R")
		case strings.HasPrefix(e, "WAgain"):
			kinds = append(kinds, "G")
		case strings.HasPrefix(e, "WA new"):
			kinds = append(kinds, "Q")
		}
	}
	if got := strings.Join(kinds, ""); got != "QRGRQRGR" {
		t.Fatalf("the calls interleaved: %s", got)
	}
}

// A terminal that could not be put back ends the source for good: the error is the restore failure
// alone, whatever the entry's own outcome was (that outcome is named in the text only), it matches
// none of the outcomes that a loop over tries would take for a try, and every later call returns it
// with no hide, no write and no read.
func TestPmARestoreFailureEndsTheSourceWhateverTheEarlierOutcomeWas(t *testing.T) {
	cases := []struct {
		name  string
		role  software.Role
		build func() *pmTerm
		named bool // the earlier outcome is named in the text
	}{
		{"a good entry", software.KeyFile, func() *pmTerm { return newPM(pmGood) }, false},
		{"a good new passphrase", software.Choose, func() *pmTerm { return newPM(pmGood, pmGood) }, false},
		{"a mismatch", software.Choose, func() *pmTerm { return newPM(pmGood, pmOther) }, true},
		{"a rule refusal", software.KeyFile, func() *pmTerm { return newPM("zqxw7") }, true},
		{"an interrupt", software.KeyFile, func() *pmTerm {
			tm := newPM(pmGood)
			tm.readErr = map[int]error{0: ErrInterrupted}
			return tm
		}, true},
		{"an interrupt after the last read", software.KeyFile, func() *pmTerm {
			tm := newPM(pmGood)
			tm.interrupted = true
			return tm
		}, true},
		{"a read error", software.Import, func() *pmTerm {
			tm := newPM(pmGood)
			tm.readErr = map[int]error{0: errors.New("input/output error")}
			return tm
		}, true},
		{"no entry", software.KeyFile, func() *pmTerm {
			tm := newPM(pmGood)
			tm.readErr = map[int]error{0: ErrNoEntry}
			return tm
		}, true},
	}
	for _, tc := range cases {
		tm := tc.build()
		tm.restoreErr = fmt.Errorf("%w: input/output error", ErrRestore)
		src := pmSource(t, tm)
		got, err := src.Passphrase(context.Background(), software.Purpose{Role: tc.role})
		if !errors.Is(err, ErrRestore) || got != nil {
			t.Errorf("%s: %q, %v", tc.name, got, err)
			continue
		}
		for _, other := range []error{ErrMismatch, software.ErrPassphrase, ErrInterrupted, ErrRead, ErrNoEntry, ErrWrite} {
			if errors.Is(err, other) {
				t.Errorf("%s: the restore failure also matches %v", tc.name, other)
			}
		}
		if named := strings.Contains(err.Error(), "also failed"); named != tc.named {
			t.Errorf("%s: the earlier outcome is named in the text: %v, want %v (%v)", tc.name, named, tc.named, err)
		}
		pmNoLeak(t, tc.name, err, tm, pmGood, pmOther, "zqxw7")
		if !pmZero(tm.handed) {
			t.Errorf("%s: an entry was not cleared", tc.name)
		}
		before := strings.Join(tm.log, "|")
		for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
			g, err2 := src.Passphrase(context.Background(), software.Purpose{Label: "A", Role: role})
			if g != nil || err2 == nil || err2.Error() != err.Error() || !errors.Is(err2, ErrRestore) {
				t.Errorf("%s: a later ask of role %d: %q, %v", tc.name, role, g, err2)
			}
		}
		if strings.Join(tm.log, "|") != before || tm.hides != 1 {
			t.Errorf("%s: a later ask touched the terminal: %q", tc.name, tm.log)
		}
	}
}

// No entry (the end of input at the prompt, a line with no Enter) is its own outcome: not a read
// error, not a rule; entries are cleared, the terminal is put back, and the source asks again.
func TestPmNoEntryIsItsOwnOutcomeAndDoesNotEndTheSource(t *testing.T) {
	for _, idx := range []int{0, 1} {
		tm := newPM(pmGood, pmGood, pmGood, pmGood)
		tm.readErr = map[int]error{idx: ErrNoEntry}
		src := pmSource(t, tm)
		got, err := src.Passphrase(context.Background(), software.Purpose{Role: software.Choose})
		if !errors.Is(err, ErrNoEntry) || errors.Is(err, ErrRead) || errors.Is(err, software.ErrPassphrase) || got != nil {
			t.Fatalf("read %d: %q, %v", idx, got, err)
		}
		if tm.restores != 1 || !pmZero(tm.handed) {
			t.Fatalf("read %d: %d restores, entries cleared %v", idx, tm.restores, pmZero(tm.handed))
		}
		got, err = src.Passphrase(context.Background(), software.Purpose{Role: software.Choose})
		if err != nil || string(got) != pmGood {
			t.Fatalf("read %d: the next call: %q, %v", idx, got, err)
		}
	}
}
