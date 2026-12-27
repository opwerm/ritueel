package ceremony_test

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
)

// B: a fault at every write, read, store call, clock reading, console line and end of the context of the run after its attempt.

// qsBaseline is what a whole run does, from a run of its own: its calls in order, the readings of the clock after the attempt, the
// lines of the console after it and the calls of the store.
type qsBaseline struct {
	writes, reads []string
	clock, lines  int
	store         map[string]int
}

func qsBaselineOf(t *testing.T, saved bool) qsBaseline {
	t.Helper()
	w := qsWNew(t, saved, true, false)
	var mu sync.Mutex
	b := qsBaseline{}
	w.clockHook = func(int) *time.Time {
		if w.fsst.isArmed() {
			mu.Lock()
			b.clock++
			mu.Unlock()
		}
		return nil
	}
	w.edit = func(in *ceremony.RunIn) {
		in.Env.Out = ceremony.NewConsole(&qsTickWriter{out: w.console, tick: func() error {
			if w.fsst.isArmed() {
				mu.Lock()
				b.lines++
				mu.Unlock()
			}
			return nil
		}}, &bytes.Buffer{})
	}
	w.qsTrace()
	if _, err := w.run(); err != nil {
		t.Fatal(err)
	}
	for _, o := range w.fsst.ops() {
		if strings.HasPrefix(o, "write ") {
			b.writes = append(b.writes, strings.TrimPrefix(o, "write "))
		} else {
			b.reads = append(b.reads, strings.TrimPrefix(o, "read "))
		}
	}
	b.store = map[string]int{}
	for _, m := range []string{"SaveAdopted", "OpenAdopted", "SaveRevocation", "ReadRevocation", "CheckAdopted"} {
		b.store[m] = w.fq.count(m)
	}
	return b
}

var (
	qsRxTmp  = regexp.MustCompile(`\.rt-[a-z0-9]+`)
	qsRxSet  = regexp.MustCompile(`1-[0-9a-f]{8}`)
	qsRxName = regexp.MustCompile(`[0-9a-f]{40}`)
)

// qsPick gives the places (from 1) to cut at: of each kind of call, the first, the last and, with three, the middle one, so that
// every step of the run is cut at in each way that it makes a call.
func qsPick(descs []string, per int) []int {
	groups := map[string][]int{}
	var order []string
	for i, d := range descs {
		k := qsRxName.ReplaceAllString(qsRxSet.ReplaceAllString(qsRxTmp.ReplaceAllString(d, ".rt-*"), "1-*"), "fp")
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i+1)
	}
	var out []int
	for _, k := range order {
		g := groups[k]
		out = append(out, g[0])
		if len(g) > 1 {
			out = append(out, g[len(g)-1])
		}
		if per >= 3 && len(g) > 2 {
			out = append(out, g[len(g)/2])
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// qsPickFirst gives the first place of each kind of call, and of those at most limit, evenly spread, always with the last.
func qsPickFirst(descs []string, limit int) []int {
	all := qsPick(descs, 0)
	var first []int
	seen := map[string]bool{}
	for _, p := range all {
		k := qsRxName.ReplaceAllString(qsRxSet.ReplaceAllString(qsRxTmp.ReplaceAllString(descs[p-1], ".rt-*"), "1-*"), "fp")
		if !seen[k] {
			seen[k] = true
			first = append(first, p)
		}
	}
	if len(first) <= limit {
		return first
	}
	var out []int
	for i := 0; i < limit; i++ {
		out = append(out, first[i*len(first)/limit])
	}
	out = append(out, first[len(first)-1])
	return slices.Compact(out)
}

// qsStepIndex is the place of a step in the order of the steps.
func qsStepIndex(step string) int { return slices.Index(qsStepOrder, step) }

// qsMonotone fails when the steps of a sweep, taken in the order of the cuts, ever go back.
func qsMonotone(t *testing.T, what string, at []int, steps []string) {
	t.Helper()
	// a run looks twice: after its attempt, and again between the artifacts and the record
	late := false
	index := func(step string) int {
		late = late || step == ceremony.StepArtifacts
		if late && step == ceremony.StepLookAgain {
			return qsStepIndex(ceremony.StepArtifacts)
		}
		return qsStepIndex(step)
	}
	last, before := -1, 0
	for i, step := range steps {
		if step == "" {
			continue
		}
		n := index(step)
		if last >= 0 && n < before {
			t.Errorf("%s: a cut at %d stops at %s, and an earlier cut at %d stops at %s", what, at[i], step, at[last], steps[last])
		}
		last, before = i, n
	}
}

// The expected step of a changing call of the folder, from where it stands in a whole run: the attempt and its two journals, the
// lines of the make step, the transcript, the artifacts, the record.
func qsWriteStep(writes []string, i int, name string) []string {
	first := func(part string, from int) int {
		for j := from; j < len(writes); j++ {
			if strings.Contains(writes[j], part) {
				return j
			}
		}
		return len(writes)
	}
	sigLine := first("write history/"+name+"/signatures.jsonl", 0)
	tmp1 := first("create history/"+name+"/.rt-", sigLine)
	roots := first("mkdir roots", tmp1)
	rec := first("create history/"+name+"/.rt-", roots)
	switch {
	case i < attemptStart(writes, name):
		return []string{ceremony.StepWritePlan}
	case i < sigLine:
		return []string{ceremony.StepAttempt}
	case i < tmp1:
		return []string{ceremony.StepAdoptSign, ceremony.StepAdoptRevoke, ceremony.StepAdoptCertificate}
	case i < roots:
		return []string{ceremony.StepTranscript}
	case i < rec:
		return []string{ceremony.StepArtifacts}
	}
	return []string{ceremony.StepRecord}
}

// attemptStart is the place of the first call of the attempt in the list of changing calls: the temporary file that becomes
// attempt.json is made just before its rename.
func attemptStart(writes []string, name string) int {
	for j, w := range writes {
		if w == "rename history/"+name+"/attempt.json" {
			// the three calls before it: create, write and sync of the temporary file
			return max(j-3, 0)
		}
	}
	return 0
}

// A cut of every kind of changing call of the whole run, in both forms: the run stops at the step that the call belongs to, in the order of the
// run, with sentences that are true of what stands, and a failed write is never taken for a good one.
func TestQsAFaultAtEveryKindOfWriteIsAStopWithTrueWords(t *testing.T) {
	for _, saved := range []bool{true, false} {
		t.Run(fmt.Sprintf("saved %v", saved), func(t *testing.T) {
			base := qsBaselineOf(t, saved)
			name := qsNew(t, true, true).f.plan.Name
			places := qsPick(base.writes, 1)
			if !saved {
				// the plan folder of a direct apply is written first, and the run is cut at the first call of each kind of it only
				start := attemptStart(base.writes, name)
				var kept []int
				for _, p := range places {
					if p <= start || p > start+3 && p <= start+14 || p == len(base.writes) {
						kept = append(kept, p)
					}
				}
				places = kept
			}
			var steps []string
			for _, at := range places {
				w := qsWNew(t, saved, true, false)
				w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
				_, err := w.run()
				what := fmt.Sprintf("a cut at write %d of %d (%s)", at, len(base.writes), base.writes[at-1])
				if w.fsst.fired == "" {
					t.Errorf("%s: the cut did not happen", what)
					steps = append(steps, "")
					continue
				}
				if err == nil {
					t.Errorf("%s: a failed write was taken for a good one", what)
					steps = append(steps, "")
					continue
				}
				step := w.checkStop(what, err)
				steps = append(steps, step)
				if want := qsWriteStep(base.writes, at-1, name); !slices.Contains(want, step) {
					t.Errorf("%s: the step is %s, want one of %v", what, step, want)
				}
			}
			qsMonotone(t, "the writes", places, steps)
		})
	}
}

// The same for every kind of read after the attempt: a read that fails is a stop, never a good read.
func TestQsAFaultAtEveryKindOfReadAfterTheAttemptIsAStopWithTrueWords(t *testing.T) {
	base := qsBaselineOf(t, true)
	places := qsPickFirst(base.reads, 14)
	var steps []string
	for _, at := range places {
		w := qsWNew(t, true, true, false)
		w.fsst.kind, w.fsst.at, w.fsst.err = "read", at, errors.New("test: the read failed")
		_, err := w.run()
		what := fmt.Sprintf("a read that fails at read %d of %d (%s)", at, len(base.reads), base.reads[at-1])
		if w.fsst.fired == "" {
			t.Errorf("%s: the fault did not happen", what)
			steps = append(steps, "")
			continue
		}
		if err == nil {
			t.Errorf("%s: a failed read was taken for a good one", what)
			steps = append(steps, "")
			continue
		}
		steps = append(steps, w.checkStop(what, err))
	}
	qsMonotone(t, "the reads", places, steps)
}

// A fault of the key store at every call of it: the step of the call, a stop, and the words true of the key directory.
func TestQsAFaultOfTheKeyStoreAtEachCallIsAStopWithTrueWords(t *testing.T) {
	base := qsBaselineOf(t, true)
	steps := map[string][]string{
		"SaveAdopted":    {ceremony.StepAdoptKeyFile},
		"OpenAdopted":    {ceremony.StepAdoptOpenKey},
		"SaveRevocation": {ceremony.StepAdoptRevoke},
		"CheckAdopted":   {ceremony.StepArtifacts},
	}
	for _, m := range []string{"SaveAdopted", "OpenAdopted", "SaveRevocation", "ReadRevocation", "CheckAdopted"} {
		for n := 1; n <= base.store[m]; n++ {
			w := qsWNew(t, true, true, false)
			w.storeFault(m, n, errors.New("test: the store failed"))
			_, err := w.run()
			what := fmt.Sprintf("a fault of the store at call %d of %s", n, m)
			if err == nil {
				t.Errorf("%s: the run went on", what)
				continue
			}
			step := w.checkStop(what, err)
			want := steps[m]
			if m == "ReadRevocation" {
				want = []string{ceremony.StepAdoptRevoke}
				if n > 2 {
					want = []string{ceremony.StepArtifacts}
				}
			}
			if !slices.Contains(want, step) {
				t.Errorf("%s: the step is %s, want %v", what, step, want)
			}
		}
	}
}

// A clock that cannot be read at any of its readings after the attempt, and a console that breaks at any line after it, is a stop, or
// the run goes on to the end when the line comes after the record: a record is never missing for a line that was not needed.
func TestQsAClockOrAConsoleThatFailsAfterTheAttemptIsAStopWithTrueWords(t *testing.T) {
	base := qsBaselineOf(t, true)
	for k := 1; k <= base.clock; k++ {
		w := qsWNew(t, true, true, false)
		n := 0
		w.clockHook = func(int) *time.Time {
			if w.fsst.isArmed() {
				if n++; n == k {
					return &qsNowBad
				}
			}
			return nil
		}
		_, err := w.run()
		what := fmt.Sprintf("a clock that fails at its reading %d of %d after the attempt", k, base.clock)
		if err == nil {
			t.Errorf("%s: the run went on", what)
			continue
		}
		w.checkStop(what, err)
	}
	for k := 1; k <= base.lines; k++ {
		w := qsWNew(t, true, true, false)
		n := 0
		w.edit = func(in *ceremony.RunIn) {
			in.Env.Out = ceremony.NewConsole(&qsTickWriter{out: w.console, tick: func() error {
				if w.fsst.isArmed() {
					if n++; n == k {
						return errors.New("test: the console failed")
					}
				}
				return nil
			}}, &bytes.Buffer{})
		}
		_, err := w.run()
		what := fmt.Sprintf("a console that fails at its line %d of %d after the attempt", k, base.lines)
		if err == nil {
			// the lines after the record are told and nothing depends on them
			d := w.disk()
			if !d.record || k <= 2 {
				t.Errorf("%s: the run went on without a record, or the lines of the transcript were not needed", what)
			}
			continue
		}
		w.checkStop(what, err)
	}
}

// A context that ends at any call of the run after its attempt: a stop with true words, or the end of the run when no look at the context
// is left.
func TestQsAContextThatEndsAfterTheAttemptIsAStopWithTrueWords(t *testing.T) {
	base := qsBaselineOf(t, true)
	all := slices.Concat(base.writes, base.reads)
	_ = all
	kinds := []struct {
		name  string
		total int
		pick  []int
		hook  func(w *qsW, n int)
	}{
		{"write", len(base.writes), qsPickFirst(base.writes, 9), func(w *qsW, n int) {
			w.fsst.onOp = func(kind, _ string, i int) {
				if kind == "write" && i == n {
					w.cancel()
				}
			}
		}},
		{"read", len(base.reads), qsPickFirst(base.reads, 5), func(w *qsW, n int) {
			w.fsst.onOp = func(kind, _ string, i int) {
				if kind == "read" && i == n {
					w.cancel()
				}
			}
		}},
	}
	for _, k := range kinds {
		var steps []string
		for _, n := range k.pick {
			w := qsWNew(t, true, true, false)
			k.hook(w, n)
			_, err := w.run()
			what := fmt.Sprintf("a context that ends at %s %d of %d", k.name, n, k.total)
			if err == nil {
				if d := w.disk(); !d.record {
					t.Errorf("%s: the run went on without a record", what)
				}
				steps = append(steps, "")
				continue
			}
			steps = append(steps, w.checkStop(what, err))
		}
		qsMonotone(t, "the context at "+k.name, k.pick, steps)
	}
	for _, m := range []string{"SaveAdopted", "OpenAdopted", "SaveRevocation", "ReadRevocation", "CheckAdopted"} {
		for _, n := range slices.Compact([]int{1, base.store[m]}) {
			w := qsWNew(t, true, true, false)
			w.fq = &qsFaultStore{onCall: func(method string, i int) {
				if method == m && i == n {
					w.cancel()
				}
			}}
			_, err := w.run()
			what := fmt.Sprintf("a context that ends at call %d of %s", n, m)
			if err == nil {
				if d := w.disk(); !d.record {
					t.Errorf("%s: the run went on without a record", what)
				}
				continue
			}
			w.checkStop(what, err)
		}
	}
}
