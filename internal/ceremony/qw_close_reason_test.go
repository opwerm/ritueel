package ceremony_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// F. The reason of a close: held to its rules, stored trimmed and exactly, printed escaped in close and in status.

// qwU is a string of the code points given, written with their numbers so that the source of the test holds no invisible character.
func qwU(points ...rune) string { return string(points) }

// qwShown is the text that close and status print of a reason: printable ASCII stays, a code point outside it is \uXXXX (two of them for a code
// point above U+FFFF), and a backslash is not changed.
func qwShown(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func TestQwTheReasonIsHeldToItsRulesStoredTrimmedAndPrintedEscapedInCloseAndInStatus(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	rep := func(n int, p ...rune) string { return strings.Repeat(qwU(p...), n) }
	e, euro, grin := rune(0xe9), rune(0x20ac), rune(0x1f600)
	type c struct {
		what   string
		reason string
		stored string // what the record holds; empty when the reason is refused
		usage  bool
	}
	ok := func(what, reason string) c { return c{what, reason, strings.TrimSpace(reason), false} }
	no := func(what, reason string) c { return c{what, reason, "", true} }
	cases := []c{
		ok("a few words", "the stick was lost"),
		ok("padded with blanks and a tab", "  \tthe stick was lost \t "),
		ok("quotes and backslashes", `say "hi" \u0041 and \n and \\ done`),
		ok("200 bytes of ASCII", strings.Repeat("a", 200)),
		no("201 bytes of ASCII", strings.Repeat("a", 201)),
		ok("200 bytes of two-byte characters", rep(100, e)),
		no("201 bytes ending in a two-byte character", rep(99, e)+"aaa"),
		no("202 bytes of two-byte characters", rep(101, e)),
		ok("200 bytes ending in a three-byte character", rep(66, euro)+qwU(e)),
		no("201 bytes of three-byte characters", rep(67, euro)),
		ok("200 bytes of four-byte characters", rep(50, grin)),
		no("204 bytes of four-byte characters", rep(51, grin)),
		ok("200 bytes between blanks (the blanks are not counted)", "   "+strings.Repeat("a", 200)+"   "),
		no("empty", ""),
		no("blanks", "   "),
		no("a tab and a line feed", "\t\n"),
		no("a no-break space and an ideographic space", qwU(0xa0, 0x3000)),
		no("a byte that is not UTF-8", "a\xffb"),
		no("an overlong encoding", "a\xc0\x80b"),
		no("a truncated sequence at the end", "ab\xe2\x82"),
		no("a line feed", "a\nb"),
		no("a carriage return", "a\rb"),
		no("a tab inside", "a\tb"),
		no("an escape sequence", "\x1b[31mred"),
		no("a null byte", "a\x00b"),
		no("a bell", "a\x07b"),
		no("a delete character", "a\x7fb"),
		no("a next-line character inside", "a"+qwU(0x85)+"b"),
		no("a right-to-left override", "a"+qwU(0x202e)+"b"),
		no("a left-to-right mark", "a"+qwU(0x200e)+"b"),
		no("an isolate", "a"+qwU(0x2066)+"b"),
		no("a zero-width space", "a"+qwU(0x200b)+"b"),
		no("a zero-width joiner", "a"+qwU(0x200d)+"b"),
		no("a word joiner", "a"+qwU(0x2060)+"b"),
		no("a byte order mark inside", "a"+qwU(0xfeff)+"b"),
		no("a soft hyphen", "a"+qwU(0xad)+"b"),
		no("a line separator", "a"+qwU(0x2028)+"b"),
		no("a paragraph separator", "a"+qwU(0x2029)+"b"),
		no("a tag character", "a"+qwU(0xe0041)+"b"),
		// allowed, and shown escaped: nothing of them reaches a terminal raw
		ok("a no-break space inside", "a"+qwU(0xa0)+"b"),
		ok("a combining accent", "e"+qwU(0x301)),
		ok("a Hangul filler, which draws nothing", "a"+qwU(0x3164)+"b"),
		ok("a braille blank", "a"+qwU(0x2800)+"b"),
		ok("a private use character", "a"+qwU(0xe000)+"b"),
		ok("a character that is not assigned", "a"+qwU(0xfffe)+"b"),
		ok("an emoji", "a "+qwU(grin)),
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			before := w.list()
			res := qwClose(t, w.root, s.name, s.plan, c.reason)
			if c.usage {
				if res.code != cli.ExitUsage {
					t.Fatalf("(%d) %s", res.code, res.stderr)
				}
				qwSame(t, "a reason that is refused", before, w.list())
				if !qwPrintable(res.stderr) {
					t.Errorf("the refusal is not printable ASCII: %q", res.stderr)
				}
				return
			}
			if res.code != cli.ExitOK {
				t.Fatalf("(%d) %s", res.code, res.stderr)
			}
			folder := qwClosings(t, w.bundle())[0]
			rec, err := files.ReadRecord(qwRead(t, filepath.Join(w.bundle(), "history", folder, "record.json")))
			if err != nil || rec.Closes.Reason != c.stored {
				t.Errorf("the record holds %q (%v), want %q", rec.Closes.Reason, err, c.stored)
			}
			want := "the reason given: " + qwShown(c.stored) + "\n"
			if !strings.Contains(res.stderr, want) || !qwPrintable(res.stderr) {
				t.Errorf("close does not print %q:\n%s", want, res.stderr)
			}
			st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
			if line := "closed attempt: " + s.name + ", reason: " + qwShown(c.stored) + "\n"; !strings.Contains(st.stdout, line) || !qwPrintable(st.stdout) {
				t.Errorf("status does not print %q:\n%s", line, st.stdout)
			}
			if tr := qwRead(t, filepath.Join(w.bundle(), "history", folder, "transcript.txt")); !qwPrintable(string(tr)) || !strings.Contains(string(tr), want) {
				t.Errorf("the transcript does not hold %q", want)
			}
		})
	}
	t.Run("the reason given twice, missing or without a value", func(t *testing.T) {
		w := qwNewWorld(t, s.tree)
		before := w.list()
		for what, args := range map[string][]string{
			"twice":            {"--reason", "a", "--reason", "b"},
			"missing":          {},
			"without a value":  {"--reason"},
			"as a flag of its": {"--reason=a", "--reason=b"},
		} {
			res := qwCLI(t, qwCall{}, append([]string{"--dir", w.bundle(), "close", s.name, "--confirm", s.plan}, args...)...)
			if res.code != cli.ExitUsage {
				t.Errorf("%s: (%d) %s", what, res.code, res.stderr)
			}
		}
		qwSame(t, "usage errors", before, w.list())
	})
}
