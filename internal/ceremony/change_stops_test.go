package ceremony_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// A change that stops anywhere is settled: by its own record, by ritueel close and a new apply, or by a new apply alone when no attempt was opened.

// cgCalls are the changing calls and the reads after the attempt of a whole direct run, the readings of the clock after it and the lines of the console.
type cgCalls struct {
	writes, reads []string
	clock, lines  int
}

func cgBaseline(t *testing.T) cgCalls {
	t.Helper()
	return cgBaselineAt(t, time.Time{})
}

// cgBaselineAt is cgBaseline at another clock than the one of the kit, when now is not the zero time.
func cgBaselineAt(t *testing.T, now time.Time) cgCalls {
	t.Helper()
	w := cgNew(t)
	if !now.IsZero() {
		w.now = now
	}
	w.request("daily", "sign")
	var c cgCalls
	w.clockHook = func() *time.Time {
		if w.fsst.isArmed() {
			c.clock++
		}
		return nil
	}
	w.lineHook = func() error {
		if w.fsst.isArmed() {
			c.lines++
		}
		return nil
	}
	p, found := w.mustPlan()
	if _, err := w.run(p, found); err != nil {
		t.Fatal(err)
	}
	for _, o := range w.fsst.ops() {
		if desc, ok := strings.CutPrefix(o, "write "); ok {
			c.writes = append(c.writes, desc)
		} else {
			c.reads = append(c.reads, strings.TrimPrefix(o, "read "))
		}
	}
	return c
}

// stopped checks what a stopped run said against the disk, settles the bundle as the words say, and runs the ceremony to its end.
func (w *cgW) stopped(p *ceremony.PlanOut, r *exporttest.SubkeyRequest, runErr error) {
	t := w.t
	t.Helper()
	w.clockHook, w.lineHook, w.fsst.at, w.fsst.onOp = nil, nil, 0, nil
	w.ctx = t.Context()
	h := "history/" + p.Name + "/"
	attempt, record, set := w.exists(h+"attempt.json"), w.exists(h+"record.json"), w.newSet("2-")
	var stop *ceremony.StoppedError
	if !errors.As(runErr, &stop) {
		t.Fatalf("the run gave %v, want a stop", runErr)
	}
	text := runErr.Error()
	if !pfPrintable(text) || strings.Contains(text, w.root) || strings.Contains(text, mgNewPass) {
		t.Errorf("the stop says %q", text)
	}
	if stop.Attempt != (attempt && !record) {
		t.Errorf("the stop says that an attempt is open: %v; the attempt stands: %v, the record: %v", stop.Attempt, attempt, record)
	}
	lines, partial := 0, false
	if b, err := os.ReadFile(filepath.Join(w.dir(), h+"signatures.jsonl")); err == nil {
		lines, partial = bytes.Count(b, []byte{'\n'}), len(b) > 0 && b[len(b)-1] != '\n'
	}
	for words, is := range map[string]bool{
		"no attempt was written":                 !attempt,
		"holds an attempt that is open":          attempt && !record,
		"no trust set and no record was written": set == "" && !record,
		"stands, and no record lists it":         set != "" && !record,
		"holds the whole ceremony":               record && set != "",
		"the key signed nothing":                 lines == 0 && !partial,
		"signed nothing":                         lines == 0 && !partial,
		"nothing needs closing":                  !attempt,
	} {
		if strings.Contains(text, words) && !is {
			t.Errorf("the stop says %q, and that is not so (attempt %v, record %v, set %q, %d lines): %s", words, attempt, record, set, lines, text)
		}
	}
	if m := cgJournalled.FindStringSubmatch(text); m != nil && !record {
		if said, _ := strconv.Atoi(m[1]); said != lines && !strings.Contains(text, "the line of one more may stand") {
			t.Errorf("the stop says %s signatures, and the journal holds %d: %s", m[1], lines, text)
		}
	}

	w.now = w.now.Add(time.Hour)
	sequence := int64(2)
	switch {
	case record:
		w.clean("a run that stopped after its record")
		if found, err := w.find(); err != nil || !found.Nothing() {
			t.Fatalf("a run that stopped after its record: Find gives %+v, %v", found, err)
		}
		w.wantSubkeys("a run that stopped after its record", r)
		return
	case attempt:
		_, err := w.find()
		cgRefused(t, "an apply while the attempt is open", err, "unfinished-ceremony")
		out := w.close(p.Name)
		if out.code != cgOK {
			t.Fatalf("close: (%d) %s%s", int(out.code), out.stdout, out.stderr)
		}
		if !strings.Contains(out.stderr, "run ritueel apply again in this bundle with the same key directory") {
			t.Errorf("close does not say the way on: %s", out.stderr)
		}
		if set != "" {
			sequence = 3
			if !strings.Contains(out.stderr, "trust/"+set) || !strings.Contains(out.stderr, "it is not trust") {
				t.Errorf("close does not name the set %s: %s", set, out.stderr)
			}
		}
		w.clean("after the close")
		w.wantSubkeys("after the close")
		if got := w.state(); len(got.Closed) != 1 || got.Closed[0].Set != set {
			t.Errorf("after the close the state holds the closed attempts %+v, want the set %q", got.Closed, set)
		}
		if again := w.close(p.Name); again.code == cgOK {
			t.Error("the attempt was closed twice")
		}
		w.now = w.now.Add(time.Hour)
	default:
		if set != "" {
			t.Fatalf("the set %s stands with no attempt", set)
		}
	}
	p2, done := w.mustRun()
	if done.TrustSequence != sequence || p2.Name == p.Name {
		t.Errorf("the next ceremony %s has the trust sequence %d, want %d", p2.Name, done.TrustSequence, sequence)
	}
	w.clean("after the next ceremony")
	w.wantSubkeys("after the next ceremony", r)
}

func TestAChangeThatStopsAtAnyWriteIsSettled(t *testing.T) {
	t.Parallel()
	base := cgBaseline(t)
	if len(base.writes) < 30 {
		t.Fatalf("the run has %d changing calls: %v", len(base.writes), base.writes)
	}
	for at, desc := range base.writes {
		t.Run(fmt.Sprintf("%02d", at+1), func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			r := w.request("daily", "sign")
			p, found := w.mustPlan()
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at+1, errors.New("test: the write was cut")
			_, err := w.run(p, found)
			if w.fsst.fired == "" || err == nil {
				t.Fatalf("the cut at %s did not happen, or a failed write was taken for a good one: %v", desc, err)
			}
			w.stopped(p, r, err)
			if t.Failed() {
				t.Logf("the cut was at %s", desc)
			}
		})
	}
}

func TestAChangeWithAReadThatFailsAfterTheAttemptIsSettled(t *testing.T) {
	t.Parallel()
	base := cgBaseline(t)
	for _, at := range qsPickFirst(base.reads, 16) {
		t.Run(fmt.Sprintf("%03d", at), func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			r := w.request("daily", "sign")
			p, found := w.mustPlan()
			w.fsst.kind, w.fsst.at, w.fsst.err = "read", at, errors.New("test: the read failed")
			_, err := w.run(p, found)
			if w.fsst.fired == "" || err == nil {
				t.Fatalf("the read %s did not fail, or a failed read was taken for a good one: %v", base.reads[at-1], err)
			}
			w.stopped(p, r, err)
			if t.Failed() {
				t.Logf("the fault was at %s", base.reads[at-1])
			}
		})
	}
}

// The clock, the console and the context can each fail after the attempt, at every place where they are used.
func TestAChangeWhoseClockConsoleOrContextFailsAfterTheAttemptIsSettled(t *testing.T) {
	t.Parallel()
	base := cgBaseline(t)
	if base.clock == 0 || base.lines == 0 {
		t.Fatalf("%d readings of the clock and %d lines after the attempt", base.clock, base.lines)
	}
	run := func(name string, set func(w *cgW)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			r := w.request("daily", "sign")
			p, found := w.mustPlan()
			set(w)
			_, err := w.run(p, found)
			if err == nil {
				if w.exists("history/" + p.Name + "/record.json") {
					return // a line after the record is not part of the ceremony: the command says that it could not be shown
				}
				t.Fatal("the fault was not seen")
			}
			w.stopped(p, r, err)
		})
	}
	for k := 1; k <= base.clock; k++ {
		run(fmt.Sprintf("clock %d", k), func(w *cgW) {
			n := 0
			w.clockHook = func() *time.Time {
				if w.fsst.isArmed() {
					if n++; n == k {
						return &qsNowBad
					}
				}
				return nil
			}
		})
	}
	for k := 1; k <= min(base.lines, 4); k++ {
		run(fmt.Sprintf("line %d", k), func(w *cgW) {
			n := 0
			w.lineHook = func() error {
				if w.fsst.isArmed() {
					if n++; n == k {
						return errors.New("test: the console failed")
					}
				}
				return nil
			}
		})
	}
	for _, desc := range []string{"signatures.jsonl", "transcript.txt", "/trust"} {
		run("context at "+strings.Trim(desc, "/"), func(w *cgW) {
			w.fsst.onOp = func(kind, op string, _ int) {
				if kind == "write" && strings.Contains(op, strings.Trim(desc, "/")) && w.fsst.isArmed() {
					w.cancel()
				}
			}
		})
	}
}

// Two stops in a row, each with a set that stands, leave two closed sets, and the numbers go on.
func TestTwoClosedSetsKeepTheirNumbersOutOfUse(t *testing.T) {
	t.Parallel()
	base := cgBaseline(t)
	// the first call that writes the record comes right after the trust set
	at := 0
	for i, d := range base.writes {
		if at == 0 && strings.Contains(d, "record.json") {
			at = i + 1
		}
	}
	for i, d := range base.writes {
		if at == 0 && strings.HasPrefix(d, "rename trust/") {
			at = i + 3
		}
	}
	w := cgNew(t)
	r := w.request("daily", "sign")
	for n := range 2 {
		p, found := w.mustPlan()
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
		_, err := w.run(p, found)
		if err == nil || w.newSet(strconv.Itoa(n+2)+"-") == "" {
			t.Fatalf("the run %d: %v, the sets %v", n+1, err, w.sets())
		}
		w.now = w.now.Add(time.Hour)
		if out := w.close(p.Name); out.code != cgOK {
			t.Fatalf("close: %s", out.stderr)
		}
		w.now = w.now.Add(time.Hour)
	}
	w.fsst.at = 0
	_, done := w.mustRun()
	if done.TrustSequence != 4 || done.Records != 5 { // the set-up of the card is one of them
		t.Errorf("sequence %d, %d records", done.TrustSequence, done.Records)
	}
	w.clean("after two closed sets")
	w.wantSubkeys("after two closed sets", r)
	w.now = w.now.Add(time.Hour)
	s := w.request("ssh", "authenticate")
	if _, done = w.mustRun(); done.TrustSequence != 5 {
		t.Errorf("sequence %d", done.TrustSequence)
	}
	w.wantSubkeys("after one more ceremony", r, s)
}

// Close lists a set only when a run of the plan could have written it; anything else is refused and nothing is written.
func TestCloseRefusesASetThatTheStoppedRunCouldNotHaveWritten(t *testing.T) {
	t.Parallel()
	base := cgBaseline(t)
	at := 0
	for i, d := range base.writes {
		if at == 0 && strings.Contains(d, "record.json") {
			at = i + 1
		}
	}
	for name, change := range map[string]func(w *cgW, h, set string){
		"a file more": func(w *cgW, _, set string) { w.write("trust/"+set+"/more.txt", "x") },
		"a file less": func(w *cgW, _, set string) {
			if err := os.Remove(filepath.Join(w.dir(), "trust", set, w.state0()+".asc")); err != nil {
				w.t.Fatal(err)
			}
		},
		"another name": func(w *cgW, _, set string) {
			w.rename("trust/"+set, "trust/2-00000000")
		},
		"another number": func(w *cgW, _, set string) { w.rename("trust/"+set, "trust/7"+set[1:]) },
		"another certificate": func(w *cgW, _, set string) {
			b := w.read("trust/" + set + "/" + w.state0() + ".pgp")
			b[len(b)-1] ^= 1
			w.write("trust/"+set+"/"+w.state0()+".pgp", string(b))
		},
		"a journal with no signature": func(w *cgW, h, _ string) { w.write(h+"signatures.jsonl", "") },
		"a second set":                func(w *cgW, _, _ string) { w.write("trust/2-11111111/x.pgp", "x") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			w.request("daily", "sign")
			p, found := w.mustPlan()
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
			_, err := w.run(p, found)
			set := w.newSet("2-")
			if err == nil || set == "" {
				t.Fatalf("the run: %v, the sets %v", err, w.sets())
			}
			change(w, "history/"+p.Name+"/", set)
			w.now = w.now.Add(time.Hour)
			before := qsList(t, w.root)
			out := w.close(p.Name)
			if out.code == cgOK {
				t.Errorf("the close went on: %s", out.stderr)
			}
			if d := cgListDiff(before, qsList(t, w.root)); d != "" {
				t.Errorf("the refused close changed %s", d)
			}
			t.Logf("%s", out.stderr)
		})
	}
}

// state0 is the fingerprint of the adopted key, from the names of its first trust set.
func (w *cgW) state0() string {
	w.t.Helper()
	m, err := filepath.Glob(filepath.Join(w.dir(), "trust", "1-*", "*.pgp"))
	if err != nil || len(m) != 1 {
		w.t.Fatalf("the first trust set: %v, %v", m, err)
	}
	return strings.TrimSuffix(filepath.Base(m[0]), ".pgp")
}

func (w *cgW) rename(from, to string) {
	w.t.Helper()
	if err := os.Rename(filepath.Join(w.dir(), from), filepath.Join(w.dir(), to)); err != nil {
		w.t.Fatal(err)
	}
}
