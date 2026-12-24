package ceremony_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// E. The confirmation of a close, typed at a terminal or given as a flag.

// qwErrReader is a standard input that fails, as a terminal does when the person interrupts.
type qwErrReader struct{}

func (qwErrReader) Read([]byte) (int, error) { return 0, errors.New("test: interrupted") }

func TestQwCloseIsConfirmedByTheFirstEightCharactersOfThePlanTypedOrByTheWholeDigestAndByNothingElse(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	plan := s.plan
	probe := qwNewWorld(t, s.tree)
	attempt := qwDigestOf(qwRead(t, filepath.Join(probe.bundle(), "history", s.name, "attempt.json")))
	if attempt == plan || attempt[:8] == plan[:8] {
		t.Fatal("the digest of the attempt is the digest of the plan")
	}
	const typedOK = "confirmed by typing the first 8 characters of the plan digest"
	const typedNo = "not confirmed: what was typed is not the first 8 characters of the plan digest"
	const noLine = "not confirmed: no line of at most 64 bytes was read"
	const notTerminal = "not confirmed: standard input is not a terminal: a script passes --confirm DIGEST, the digest of the plan of the attempt"
	const flagOK = "confirmed with --confirm, the whole plan digest"
	const flagNo = "not confirmed: --confirm is not the digest of the plan of this attempt"
	cases := []struct {
		what  string
		call  qwCall
		flags []string
		code  cli.ExitCode
		says  string
		by    string
	}{
		{"the right eight characters", qwCall{stdin: plan[:8] + "\n", terminal: true}, nil, cli.ExitOK, typedOK, ceremony.ConfirmedTyped},
		{"the right eight characters in upper case", qwCall{stdin: strings.ToUpper(plan[:8]) + "\n", terminal: true}, nil, cli.ExitOK, typedOK, ceremony.ConfirmedTyped},
		{"eight wrong characters", qwCall{stdin: "00000000\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"seven characters", qwCall{stdin: plan[:7] + "\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"nine characters", qwCall{stdin: plan[:9] + "\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the whole digest", qwCall{stdin: plan + "\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the whole digest and a carriage return", qwCall{stdin: plan + "\r\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the whole digest and no line feed", qwCall{stdin: plan, terminal: true}, nil, cli.ExitNotConfirmed, noLine, ""},
		{"a line of 65 characters", qwCall{stdin: plan + "a\n", terminal: true}, nil, cli.ExitNotConfirmed, noLine, ""},
		{"a line of 65 characters and a carriage return", qwCall{stdin: plan + "a\r\n", terminal: true}, nil, cli.ExitNotConfirmed, noLine, ""},
		{"a line of 66 characters", qwCall{stdin: plan + "ab\n", terminal: true}, nil, cli.ExitNotConfirmed, noLine, ""},
		{"the first eight characters of the attempt", qwCall{stdin: attempt[:8] + "\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the right characters and a null byte", qwCall{stdin: plan[:8] + "\x00\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the right characters and a second line", qwCall{stdin: plan[:8] + "\nyes\n", terminal: true}, nil, cli.ExitOK, typedOK, ceremony.ConfirmedTyped},
		{"a wrong line, then the right one", qwCall{stdin: "x\n" + plan[:8] + "\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"an empty line, then the right one", qwCall{stdin: "\n" + plan[:8] + "\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the right characters between blanks", qwCall{stdin: " " + plan[:8] + " \n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the right characters after a tab", qwCall{stdin: "\t" + plan[:8] + "\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the right characters with a space in the middle", qwCall{stdin: plan[:4] + " " + plan[4:8] + "\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the right characters and a word after them", qwCall{stdin: plan[:8] + " yes\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"the right characters and a carriage return", qwCall{stdin: plan[:8] + "\r\n", terminal: true}, nil, cli.ExitOK, typedOK, ceremony.ConfirmedTyped},
		{"the right characters and the end of input with no line feed", qwCall{stdin: plan[:8], terminal: true}, nil, cli.ExitNotConfirmed, noLine, ""},
		{"an interrupt typed", qwCall{stdin: "\x03\n", terminal: true}, nil, cli.ExitNotConfirmed, typedNo, ""},
		{"an input that fails", qwCall{reader: qwErrReader{}, terminal: true}, nil, cli.ExitNotConfirmed, noLine, ""},
		{"the end of input at once", qwCall{stdin: "", terminal: true}, nil, cli.ExitNotConfirmed, noLine, ""},
		{"a line that is never ended", qwCall{reader: strings.NewReader(strings.Repeat("a", 100000)), terminal: true}, nil, cli.ExitNotConfirmed, noLine, ""},
		{"no terminal and the right characters", qwCall{stdin: plan[:8] + "\n"}, nil, cli.ExitNotConfirmed, notTerminal, ""},
		{"no terminal and no flag", qwCall{}, nil, cli.ExitNotConfirmed, notTerminal, ""},
		{"the whole digest as a flag", qwCall{}, []string{"--confirm", plan}, cli.ExitOK, flagOK, ceremony.ConfirmedFlag},
		{"the whole digest as a flag, at a terminal", qwCall{terminal: true}, []string{"--confirm", plan}, cli.ExitOK, flagOK, ceremony.ConfirmedFlag},
		{"eight characters as a flag", qwCall{}, []string{"--confirm", plan[:8]}, cli.ExitNotConfirmed, flagNo, ""},
		{"a wrong digest as a flag", qwCall{}, []string{"--confirm", strings.Repeat("0", 64)}, cli.ExitNotConfirmed, flagNo, ""},
		{"the digest of the attempt as a flag", qwCall{}, []string{"--confirm", attempt}, cli.ExitNotConfirmed, flagNo, ""},
		{"the digest in upper case as a flag", qwCall{}, []string{"--confirm", strings.ToUpper(plan)}, cli.ExitNotConfirmed, flagNo, ""},
		{"the digest and a space as a flag", qwCall{}, []string{"--confirm", plan + " "}, cli.ExitNotConfirmed, flagNo, ""},
		{"an empty flag", qwCall{}, []string{"--confirm", ""}, cli.ExitNotConfirmed, flagNo, ""},
		{"a wrong flag and the right characters typed", qwCall{stdin: plan[:8] + "\n", terminal: true}, []string{"--confirm", "0"}, cli.ExitNotConfirmed, flagNo, ""},
		{"the flag given twice", qwCall{}, []string{"--confirm", plan, "--confirm", plan}, cli.ExitUsage, "--confirm is given once", ""},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			before := w.list()
			args := append([]string{"--dir", w.bundle(), "close", s.name, "--reason", "the stick was lost"}, c.flags...)
			res := qwCLI(t, c.call, args...)
			if res.code != c.code || !strings.Contains(res.stderr, c.says) {
				t.Fatalf("(%d) want (%d) with %q\n%s", res.code, c.code, c.says, res.stderr)
			}
			if c.code != cli.ExitOK {
				qwSame(t, "a close that was not confirmed", before, w.list())
				// what the closing record would hold is shown before the confirmation is asked or checked, so a close that was not confirmed shows it, and
				// says nothing of a closing record that was written
				if strings.Contains(res.stderr, "the closing record is") || strings.Contains(res.stderr, "the plan of this ceremony is never run again") {
					t.Errorf("the text of a close that did not happen says so as if it did: %s", res.stderr)
				}
				if c.code == cli.ExitNotConfirmed && !strings.HasPrefix(res.stderr, "closing the attempt of the ceremony history/"+s.name+": ") {
					t.Errorf("a close that was not confirmed did not show what it would record first: %s", res.stderr)
				}
				return
			}
			rec := qwRead(t, filepath.Join(w.bundle(), "history", qwClosingName(s.name, attempt), "record.json"))
			r, err := files.ReadRecord(rec)
			if err != nil || r.Confirmation == nil || r.Confirmation.By != c.by {
				t.Errorf("the record: %v %+v", err, r)
			}
		})
	}
}

// The prompt of a terminal says what to type, and what the person is asked is what is checked.
func TestQwTheTerminalIsToldWhichDigestAndHowManyCharactersAndTheReasonIsShownBeforeTheQuestion(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	w := qwNewWorld(t, s.tree)
	res := qwCLI(t, qwCall{stdin: s.plan[:8] + "\n", terminal: true}, "--dir", w.bundle(), "close", s.name, "--reason", "the stick was lost")
	if res.code != cli.ExitOK {
		t.Fatalf("(%d) %s", res.code, res.stderr)
	}
	lines := strings.Split(res.stderr, "\n")
	idx := func(prefix string) int {
		for i, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		return -1
	}
	reason, stored := idx("the reason given: "), idx("the reason is stored in the ceremony record of the bundle")
	digest, typed := idx("the plan digest of the attempt is "+s.plan), idx("type the first 8 characters of that digest, and nothing more, and press Enter:")
	journals := idx("the journal of signatures lists ")
	if reason < 0 || stored < 0 || digest < 0 || typed < 0 || journals < 0 || stored >= digest || digest >= typed || typed >= idx("confirmed by typing") || idx("closing the attempt of the ceremony") != 0 || reason < idx("closing the attempt of the ceremony") || journals >= stored {
		t.Errorf("the order of the lines: reason %d, stored %d, digest %d, typed %d:\n%s", reason, stored, digest, typed, res.stderr)
	}
}

// apply shares the reading of the typed line with close: a whole digest typed is a line that is judged, with the words of any other wrong line, and not a
// failure to read a line; a line of 65 characters is still too long. Everything else that apply asks is as it was.
func TestQwTheTypedConfirmationOfApplyIsAsItWasButForTheLimitOfALineWithItsEnding(t *testing.T) {
	p0, _ := rtNew(t).plan()
	d := p0.SHA256
	const (
		typedOK = "confirmed by typing the first 8 characters of the plan digest"
		typedNo = "not confirmed: what was typed is not the first 8 characters of the plan digest"
		noLine  = "not confirmed: no line of at most 64 bytes was read"
	)
	cases := []struct {
		what, in, says string
		ok             bool
	}{
		{"the first eight characters", d[:8] + "\n", typedOK, true},
		{"the first eight characters in upper case and a carriage return", strings.ToUpper(d[:8]) + "\r\n", typedOK, true},
		{"seven characters", d[:7] + "\n", typedNo, false},
		{"nine characters", d[:9] + "\n", typedNo, false},
		{"the whole digest", d + "\n", typedNo, false},
		{"the whole digest and a carriage return", d + "\r\n", typedNo, false},
		{"the whole digest and no line feed", d, noLine, false},
		{"a line of 65 characters", d + "a\n", noLine, false},
		{"a line of 64 blanks", strings.Repeat(" ", 64) + "\n", typedNo, false},
		{"no line", "", noLine, false},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			r := rtNew(t).typed(c.in)
			p, f := r.plan()
			before := qwList(t, r.root)
			done, err := ceremony.Run(context.Background(), r.in(p, f, ceremony.Confirm{}))
			if !strings.Contains(r.stderr.String(), c.says) {
				t.Errorf("the lines lack %q:\n%s", c.says, r.stderr.String())
			}
			if c.ok {
				if err != nil || done == nil {
					t.Fatalf("Run = %v, %v", done, err)
				}
				return
			}
			if !errors.Is(err, ceremony.ErrNotConfirmed) || done != nil {
				t.Errorf("Run = %v, %v, want not confirmed", done, err)
			}
			qwSame(t, "a line that is not a confirmation", before, qwList(t, r.root))
		})
	}
}
