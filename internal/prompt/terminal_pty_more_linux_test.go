//go:build linux

package prompt

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/keystore/software"
)

// Tests of the real terminal on a pseudo-terminal that the test makes (openPty of the other test
// file). Names start with pm. Nothing here touches the terminal of the session or a device of the
// machine. A wait polls for a condition and fails only after a generous watchdog.

const pmWatchdog = 20 * time.Second

func pmUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(pmWatchdog)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s and it did not come", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func pmEchoIs(t *testing.T, f *os.File, on bool) bool {
	t.Helper()
	return (settings(t, f).Lflag&unix.ECHO != 0) == on
}

// pmQueued is the number of bytes that wait to be read at one end of the pseudo-terminal: at the
// master what the terminal echoed back, at the slave the complete lines that nobody has read.
func pmQueued(t *testing.T, f *os.File) int {
	t.Helper()
	n, err := unix.IoctlGetInt(int(f.Fd()), unix.TIOCINQ)
	if err != nil {
		t.Skipf("TIOCINQ: %v", err)
	}
	return n
}

type pmAnswer struct {
	pass []byte
	err  error
}

func pmAsk(src *Source, ctx context.Context, p software.Purpose) <-chan pmAnswer {
	ch := make(chan pmAnswer, 1)
	go func() {
		pass, err := src.Passphrase(ctx, p)
		ch <- pmAnswer{pass, err}
	}()
	return ch
}

func pmWait(t *testing.T, ch <-chan pmAnswer) pmAnswer {
	t.Helper()
	select {
	case a := <-ch:
		return a
	case <-time.After(pmWatchdog):
		t.Fatal("the ask did not end")
		return pmAnswer{}
	}
}

func TestPmRealTerminalSettingsAreBackOnEveryPathOfTheSource(t *testing.T) {
	long := strings.Repeat("a", 10000)
	cases := []struct {
		name  string
		role  software.Role
		input string // written to the master once the echo is off
		check func(t *testing.T, a pmAnswer)
	}{
		{"success", software.Choose, "a new typed passphrase\na new typed passphrase\n", func(t *testing.T, a pmAnswer) {
			if a.err != nil || string(a.pass) != "a new typed passphrase" {
				t.Fatalf("%q, %v", a.pass, a.err)
			}
		}},
		{"a mismatch", software.Choose, "a new typed passphrase\nanother typed passphrase\n", func(t *testing.T, a pmAnswer) {
			if !errors.Is(a.err, ErrMismatch) || a.pass != nil {
				t.Fatalf("%q, %v", a.pass, a.err)
			}
		}},
		{"a rule of the role", software.KeyFile, "tooshort\n", func(t *testing.T, a pmAnswer) {
			if !errors.Is(a.err, software.ErrPassphrase) || a.pass != nil {
				t.Fatalf("%q, %v", a.pass, a.err)
			}
		}},
		{"the end of the input at once", software.KeyFile, "\x04", func(t *testing.T, a pmAnswer) {
			if !errors.Is(a.err, ErrNoEntry) || a.pass != nil {
				t.Fatalf("%q, %v", a.pass, a.err)
			}
		}},
		{"typing and then the end of the input", software.KeyFile, "typed-and-then-eof\x04", func(t *testing.T, a pmAnswer) {
			if !errors.Is(a.err, ErrNoEntry) || a.pass != nil || strings.Contains(a.err.Error(), "typed-and") {
				t.Fatalf("%q, %v", a.pass, a.err)
			}
		}},
		{"a NUL inside the entry", software.KeyFile, "a-long-enough-entry\x00with-nul\n", func(t *testing.T, a pmAnswer) {
			if !errors.Is(a.err, software.ErrPassphrase) || a.pass != nil || strings.Contains(a.err.Error(), "with-nul") {
				t.Fatalf("%q, %v", a.pass, a.err)
			}
		}},
		// The terminal turns a carriage return into a line end (ICRNL): a person's Enter on a keyboard
		// that sends one, and a paste with carriage returns, end the entry there. What follows is
		// thrown away at the restore, so it is neither read by a later ask nor echoed.
		{"a carriage return ends the entry", software.KeyFile, "the-first-entry-is-fine\rthe-rest-is-dropped\n", func(t *testing.T, a pmAnswer) {
			if a.err != nil || string(a.pass) != "the-first-entry-is-fine" {
				t.Fatalf("%q, %v", a.pass, a.err)
			}
		}},
		{"an entry longer than the line of the terminal", software.KeyFile, long + "\n", func(t *testing.T, a pmAnswer) {
			if a.err == nil || a.pass != nil || strings.Contains(a.err.Error(), "aaaaaaaa") {
				t.Fatalf("%q, %v", a.pass, a.err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			master, slave := openPty(t)
			var out bytes.Buffer
			src, err := NewSource(NewTerminal(slave, &out))
			if err != nil {
				t.Fatal(err)
			}
			before := settings(t, slave)
			ch := pmAsk(src, context.Background(), software.Purpose{Label: "A", Role: tc.role})
			pmUntil(t, "the echo to go off", func() bool { return pmEchoIs(t, slave, false) })
			if _, err := master.WriteString(tc.input); err != nil {
				t.Fatal(err)
			}
			a := pmWait(t, ch)
			tc.check(t, a)
			if after := settings(t, slave); after != before {
				t.Fatalf("the settings of the terminal changed:\n before %+v\n after  %+v", before, after)
			}
			if n := pmQueued(t, master); n != 0 {
				t.Fatalf("%d bytes were echoed to the person's screen", n)
			}
			for _, typed := range []string{"a new typed", "another typed", "tooshort", "typed-and", "with-nul", "the-first-entry", "the-rest"} {
				if strings.Contains(out.String(), typed) {
					t.Fatalf("an entry reached the stream for the person: %q", out.String())
				}
			}
			if !strings.Contains(out.String(), "key file A") {
				t.Fatalf("the question is not on the stream: %q", out.String())
			}
		})
	}
}

// The context ends before the wait, or during it.
func TestPmRealTerminalEndOfTheContextBeforeAndDuringTheWait(t *testing.T) {
	t.Run("before", func(t *testing.T) {
		_, slave := openPty(t)
		src, _ := NewSource(NewTerminal(slave, new(bytes.Buffer)))
		before := settings(t, slave)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		pass, err := src.Passphrase(ctx, software.Purpose{Role: software.KeyFile})
		if !errors.Is(err, context.Canceled) || pass != nil || settings(t, slave) != before {
			t.Fatalf("%q, %v", pass, err)
		}
		// A context that had ended before is no interrupt of a read: the source lives on.
		if src.dead {
			t.Fatal("the source is dead after a context that ended before any read")
		}
	})
	t.Run("during", func(t *testing.T) {
		master, slave := openPty(t)
		src, _ := NewSource(NewTerminal(slave, new(bytes.Buffer)))
		before := settings(t, slave)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ch := pmAsk(src, ctx, software.Purpose{Role: software.Choose})
		pmUntil(t, "the echo to go off", func() bool { return pmEchoIs(t, slave, false) })
		cancel()
		a := pmWait(t, ch)
		if !errors.Is(a.err, ErrInterrupted) || a.pass != nil {
			t.Fatalf("%q, %v", a.pass, a.err)
		}
		if settings(t, slave) != before {
			t.Fatal("the settings were not put back")
		}
		// Dead: a later call returns at once and reads nothing.
		if _, err := master.WriteString("typed after the interrupt\n"); err != nil {
			t.Fatal(err)
		}
		pmUntil(t, "the line to reach the terminal", func() bool { return pmQueued(t, slave) > 0 })
		queued := pmQueued(t, slave)
		b := pmWait(t, pmAsk(src, context.Background(), software.Purpose{Role: software.KeyFile}))
		if !errors.Is(b.err, ErrInterrupted) || b.pass != nil {
			t.Fatalf("a call after the interrupt: %q, %v", b.pass, b.err)
		}
		if pmQueued(t, slave) != queued {
			t.Fatal("a call of the dead source read from the terminal")
		}
		// A source that is made afresh on the same terminal throws the line that was typed before its
		// prompt away (it was typed to nobody) and reads what is typed after its prompt.
		fresh, _ := NewSource(NewTerminal(slave, new(bytes.Buffer)))
		ch2 := pmAsk(fresh, context.Background(), software.Purpose{Role: software.Import})
		pmUntil(t, "the echo to go off", func() bool { return pmEchoIs(t, slave, false) })
		if n := pmQueued(t, slave); n != 0 {
			t.Fatalf("%d bytes typed before the prompt are still queued", n)
		}
		if _, err := master.WriteString("typed after the prompt\n"); err != nil {
			t.Fatal(err)
		}
		c := pmWait(t, ch2)
		if c.err != nil || string(c.pass) != "typed after the prompt" {
			t.Fatalf("a fresh source got %q, %v", c.pass, c.err)
		}
		if settings(t, slave) != before {
			t.Fatal("the settings are not as they were after the fresh source")
		}
	})
}

// The echo stays off between the two entries of a new passphrase: characters written into the
// terminal between the reads are not echoed back.
func TestPmRealTerminalEchoStaysOffBetweenTheEntries(t *testing.T) {
	master, slave := openPty(t)
	before := settings(t, slave)
	h := hide(t, context.Background(), slave)
	t.Cleanup(func() { _ = h.Restore() })
	if _, err := master.WriteString("first typed entry\n"); err != nil {
		t.Fatal(err)
	}
	line, err := h.ReadLine()
	if err != nil || string(line) != "first typed entry" {
		t.Fatalf("%q, %v", line, err)
	}
	// Between the reads: the echo is off and what is typed now is not shown.
	if !pmEchoIs(t, slave, false) {
		t.Fatal("the echo is on between the two entries")
	}
	if _, err := master.WriteString("typed between the entries\n"); err != nil {
		t.Fatal(err)
	}
	line, err = h.ReadLine() // returns once the line was processed, and so was any echo
	if err != nil || string(line) != "typed between the entries" {
		t.Fatalf("%q, %v", line, err)
	}
	if n := pmQueued(t, master); n != 0 {
		t.Fatalf("%d bytes were echoed between the entries", n)
	}
	if !pmEchoIs(t, slave, false) {
		t.Fatal("the echo is on after the second entry, before the restore")
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if settings(t, slave) != before {
		t.Fatal("the settings were not put back")
	}
}

// What an interrupt does to the input: what was typed before the restore and not read is thrown
// away, and what is typed after the restore stays for the next reader, which gets it whole.
func TestPmRealTerminalAfterAWakeNothingReadsAndTheTypedInputIsDiscardedAtTheRestore(t *testing.T) {
	master, slave := openPty(t)
	before := settings(t, slave)
	h := hide(t, context.Background(), slave)
	t.Cleanup(func() { _ = h.Restore() })
	h.wake()
	if _, err := master.WriteString("typed before the restore\n"); err != nil {
		t.Fatal(err)
	}
	pmUntil(t, "the line to reach the terminal", func() bool { return pmQueued(t, slave) > 0 })
	if line, err := h.ReadLine(); !errors.Is(err, ErrInterrupted) || line != nil {
		t.Fatalf("a read after the wake: %q, %v", line, err)
	}
	if n := pmQueued(t, slave); n == 0 {
		t.Fatal("the line was read although the terminal was woken")
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if n := pmQueued(t, slave); n != 0 {
		t.Fatalf("%d bytes of unread input survived the restore", n)
	}
	if settings(t, slave) != before || !h.Interrupted() {
		t.Fatal("the settings were not put back, or the interrupt was not counted")
	}
	if n := pmQueued(t, master); n != 0 {
		t.Fatalf("%d bytes were echoed", n)
	}
	// A line typed after the restore is not kept for a later prompt: the next Hide throws it away, and
	// the entry of that prompt is what is typed after it.
	if _, err := master.WriteString("typed after the restore\n"); err != nil {
		t.Fatal(err)
	}
	pmUntil(t, "the line to reach the terminal", func() bool { return pmQueued(t, slave) > 0 })
	h2 := hide(t, context.Background(), slave)
	t.Cleanup(func() { _ = h2.Restore() })
	if n := pmQueued(t, slave); n != 0 {
		t.Fatalf("%d bytes typed before the second prompt survived its Hide", n)
	}
	if _, err := master.WriteString("typed at the second prompt\n"); err != nil {
		t.Fatal(err)
	}
	line, err := h2.ReadLine()
	if err != nil || string(line) != "typed at the second prompt" {
		t.Fatalf("%q, %v", line, err)
	}
}

// The restore is the same on every path of the real hidden terminal, and a second Restore is the
// first one's result.
func TestPmRealTerminalRestoreIsIdempotentAndAContextThatEndedAfterTheLastReadCounts(t *testing.T) {
	master, slave := openPty(t)
	before := settings(t, slave)
	ctx, cancel := context.WithCancel(context.Background())
	h := hide(t, ctx, slave)
	t.Cleanup(func() { _ = h.Restore() })
	if _, err := master.WriteString("the only entry\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := h.ReadLine(); err != nil || string(line) != "the only entry" {
		t.Fatalf("%q, %v", line, err)
	}
	cancel() // after the last read, before the restore
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if !h.Interrupted() {
		t.Fatal("a context that ended before the restore is not counted")
	}
	if settings(t, slave) != before {
		t.Fatal("the settings were not put back")
	}
}

// Typed ahead: a line typed before the prompt is not taken as the passphrase, and what is typed at the
// prompt is not echoed. (The line typed before was echoed when it was typed, with the echo on: that
// is before the program had a prompt, and the person's own doing.)
func TestPmRealTerminalTypedAheadIsNotTheEntryAndTheEntryIsNotEchoed(t *testing.T) {
	master, slave := openPty(t)
	before := settings(t, slave)
	const ahead = "typed ahead of the prompt"
	if _, err := master.WriteString(ahead + "\n"); err != nil {
		t.Fatal(err)
	}
	pmUntil(t, "the line to reach the terminal", func() bool { return pmQueued(t, slave) > 0 })
	// The echo of that line reaches the screen on its own time, with a carriage return and a line feed.
	const echoedAhead = len(ahead) + 2
	pmUntil(t, "the echo of the line to reach the screen", func() bool { return pmQueued(t, master) == echoedAhead })
	var out bytes.Buffer
	src, _ := NewSource(NewTerminal(slave, &out))
	ch := pmAsk(src, context.Background(), software.Purpose{Role: software.KeyFile})
	pmUntil(t, "the echo to go off", func() bool { return pmEchoIs(t, slave, false) })
	if _, err := master.WriteString("the entry at the prompt\n"); err != nil {
		t.Fatal(err)
	}
	a := pmWait(t, ch)
	if a.err != nil || string(a.pass) != "the entry at the prompt" {
		t.Fatalf("%q, %v", a.pass, a.err)
	}
	// An echo of the entry could still be on its way. A last line, typed with the echo on again, comes after it.
	const last = "end"
	if _, err := master.WriteString(last + "\n"); err != nil {
		t.Fatal(err)
	}
	const echoed = echoedAhead + len(last) + 2
	pmUntil(t, "the echo of the last line to reach the screen", func() bool { return pmQueued(t, master) >= echoed })
	if n := pmQueued(t, master); n != echoed {
		t.Fatalf("the screen got %d bytes, %d of them outside the prompt: the entry was echoed", n, echoed)
	}
	if settings(t, slave) != before {
		t.Fatal("the settings were not put back")
	}
	if strings.Contains(out.String(), "typed ahead") || strings.Contains(out.String(), "the entry") {
		t.Fatalf("an entry reached the stream for the person: %q", out.String())
	}
}

// In the gap of Restore, between the settings and the handlers, the settings are back and the input
// that was typed and not read is already thrown away.
func TestPmRealTerminalRestoreFlushesBeforeTheGap(t *testing.T) {
	master, slave := openPty(t)
	h := hide(t, context.Background(), slave)
	t.Cleanup(func() { _ = h.Restore() })
	if _, err := master.WriteString("typed and never read\n"); err != nil {
		t.Fatal(err)
	}
	pmUntil(t, "the line to reach the terminal", func() bool { return pmQueued(t, slave) > 0 })
	var queuedInGap int
	var echoInGap bool
	h.afterSettings = func() {
		queuedInGap = pmQueued(t, slave)
		echoInGap = pmEchoIs(t, slave, true)
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if queuedInGap != 0 || !echoInGap {
		t.Fatalf("in the gap %d bytes were queued and the echo on was %v", queuedInGap, echoInGap)
	}
}

// The other end of the terminal goes away during the wait: a hang-up is an ErrRead at once, nothing
// is read after it, the restore then fails because the terminal is gone, and that failure ends the
// source for good (it is the error that is returned, with the read failure in its text only).
func TestPmRealTerminalAHangUpDuringTheWaitIsAReadErrorAndTheRestoreFailureEndsTheSource(t *testing.T) {
	master, slave := openPty(t)
	src, _ := NewSource(NewTerminal(slave, new(bytes.Buffer)))
	ch := pmAsk(src, context.Background(), software.Purpose{Role: software.KeyFile})
	pmUntil(t, "the echo to go off", func() bool { return pmEchoIs(t, slave, false) })
	_ = master.Close()
	a := pmWait(t, ch)
	if !errors.Is(a.err, ErrRestore) || errors.Is(a.err, ErrRead) || a.pass != nil {
		t.Fatalf("%q, %v", a.pass, a.err)
	}
	if !strings.Contains(a.err.Error(), "could not be read") {
		t.Fatalf("the text does not mention the read failure: %v", a.err)
	}
	b := pmWait(t, pmAsk(src, context.Background(), software.Purpose{Role: software.Choose}))
	if b.err == nil || b.err.Error() != a.err.Error() {
		t.Fatalf("a later call: %v", b.err)
	}
	if !hideMu.TryLock() {
		t.Fatal("the lock of the hidden prompt is still held")
	}
	hideMu.Unlock()
}

// A hang-up at the hidden level is an ErrRead, not an interrupt, and the read does not wait.
func TestPmRealTerminalHideLevelHangUpIsAReadError(t *testing.T) {
	master, slave := openPty(t)
	h := hide(t, context.Background(), slave)
	t.Cleanup(func() { _ = h.Restore() })
	_ = master.Close()
	line, err := h.ReadLine()
	if !errors.Is(err, ErrRead) || errors.Is(err, ErrInterrupted) || line != nil {
		t.Fatalf("%q, %v", line, err)
	}
}

// Two sources on one terminal: the second waits for the first to put the terminal back, so that it
// cannot save the quiet settings as the ones to restore.
func TestPmRealTerminalTwoSourcesOnOneTerminalTakeTurns(t *testing.T) {
	master, slave := openPty(t)
	before := settings(t, slave)
	var outA bytes.Buffer
	outB := &pmSafeBuf{}
	a, _ := NewSource(NewTerminal(slave, &outA))
	entered := make(chan struct{})
	bTerm := &pmProbe{Terminal: NewTerminal(slave, outB), entered: entered}
	b, _ := NewSource(bTerm)
	chA := pmAsk(a, context.Background(), software.Purpose{Role: software.KeyFile})
	pmUntil(t, "the echo to go off for A", func() bool { return pmEchoIs(t, slave, false) })
	chB := pmAsk(b, context.Background(), software.Purpose{Role: software.Import})
	select {
	case <-entered:
	case <-time.After(pmWatchdog):
		t.Fatal("B did not start")
	}
	// A still holds the terminal and has not been given its line: B has asked nothing yet, whatever
	// the speed of the machine, because its question is written after its Hide.
	select {
	case <-chB:
		t.Fatal("B answered while A held the terminal")
	default:
	}
	if outB.Len() != 0 {
		t.Fatalf("B wrote %q while A held the terminal", outB.String())
	}
	if _, err := master.WriteString("the entry of the first source\n"); err != nil {
		t.Fatal(err)
	}
	ra := pmWait(t, chA)
	if ra.err != nil || string(ra.pass) != "the entry of the first source" {
		t.Fatalf("%q, %v", ra.pass, ra.err)
	}
	// B now hides the terminal, and the echo goes off again: it was saved as it was, with the echo on.
	pmUntil(t, "B to have the terminal", func() bool { return outB.Len() > 0 && pmEchoIs(t, slave, false) })
	if _, err := master.WriteString("x\n"); err != nil {
		t.Fatal(err)
	}
	rb := pmWait(t, chB)
	if rb.err != nil || string(rb.pass) != "x" {
		t.Fatalf("%q, %v", rb.pass, rb.err)
	}
	if settings(t, slave) != before {
		t.Fatal("the settings are not as they were: the second source saved the quiet settings")
	}
}

// pmProbe tells when the source has started: its IsTerminal is the first call of a Passphrase that
// gets as far as the terminal.
type pmProbe struct {
	Terminal
	entered chan struct{}
}

func (p *pmProbe) IsTerminal() bool {
	select {
	case <-p.entered:
	default:
		close(p.entered)
	}
	return p.Terminal.IsTerminal()
}

// pmSafeBuf is a buffer that a test reads while a source writes to it.
type pmSafeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *pmSafeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *pmSafeBuf) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

func (s *pmSafeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Ctrl-Z is one of the signals that end the read: the list that Hide installs handlers for.
func TestPmTheStopSignalIsOneOfTheSignalsThatEndTheRead(t *testing.T) {
	found := false
	for _, s := range endingSignals {
		if s == syscall.SIGTSTP {
			found = true
		}
	}
	if !found {
		t.Fatal("SIGTSTP is not caught while the echo is off")
	}
}

// A signal that arrives in the gap of Restore, between the settings being put back and the handlers
// being removed, is still taken by the source: the test registers for the signal itself first, so the
// process cannot take its default action whatever the order of the calls in Restore, and waits until
// the runtime has delivered the signal to that channel (and so, in the same pass, to the source's).
// If the handlers were removed before the gap, the source would not see it.
func TestPmRealTerminalASignalInTheGapOfRestoreIsCounted(t *testing.T) {
	_, slave := openPty(t)
	own := make(chan os.Signal, 1)
	signal.Notify(own, unix.SIGINT)
	defer signal.Stop(own)
	h := hide(t, context.Background(), slave)
	t.Cleanup(func() { _ = h.Restore() })
	h.afterSettings = func() {
		if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
			t.Error(err)
			return
		}
		<-own
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if !h.Interrupted() {
		t.Fatal("a signal in the gap between the settings and the handlers was not counted")
	}
}

// The end of the context right before Restore is counted whichever way the goroutine of the wake
// happens to be scheduled: many rounds, with the context ended at once.
func TestPmRealTerminalAContextThatEndedBeforeRestoreIsAlwaysCounted(t *testing.T) {
	_, slave := openPty(t)
	for i := 0; i < 300; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		h := hide(t, ctx, slave)
		cancel()
		if err := h.Restore(); err != nil {
			t.Fatal(err)
		}
		if !h.Interrupted() {
			t.Fatalf("round %d: a context that ended before Restore was not counted", i)
		}
	}
}
