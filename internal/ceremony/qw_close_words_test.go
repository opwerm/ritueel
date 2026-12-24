package ceremony_test

import (
	"regexp"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cli"
)

// H. What the text of a stop advises, and what close then does, agree: for every stop that the kits reach (a cut of a write, a failure of the key
// store, of the clock or of the console, in the run of an adoption, and a cut of a write in the first apply of a bundle that is not personal).

var qwRxCloseCmd = regexp.MustCompile(`ritueel close (\S+) --reason "<why>"`)

const (
	qwWordsRefuses  = "closing an open attempt after which one stands is not built yet, so ritueel close refuses it if one stands"
	qwWordsRefuses2 = "closing an attempt after which one stands is not built yet, so ritueel close refuses it if one stands"
	qwWordsOpenRefu = "unless a root file or a trust set stands from the stopped run: closing that case is not built yet, and ritueel close refuses it; nothing was written"
)

func TestQwWhatEveryStopSaysAboutClosingIsTrueOfWhatCloseDoesThere(t *testing.T) {
	stops := append(append([]*qwStop{}, qwAllStops(t)...), qwMakeStops(t)...)
	named, refusing, plain := 0, 0, 0
	for i, s := range stops {
		if s.text == "" {
			continue
		}
		t.Run(s.what, func(t *testing.T) {
			_ = i
			text := s.text
			cmd := qwRxCloseCmd.FindStringSubmatch(text)
			says := strings.Contains(text, qwWordsRefuses) || strings.Contains(text, qwWordsRefuses2)
			stands := s.disk.rootJSON || s.disk.setDir
			if cmd != nil && says {
				t.Errorf("the text names the command and says that close refuses: %s", text)
			}
			if cmd != nil && cmd[1] != s.name {
				t.Errorf("the command names %q, the ceremony is %q", cmd[1], s.name)
			}
			w := qwNewWorld(t, s.tree)
			// the command as printed, with a reason in the place of <why>, confirmed at a terminal by the first eight characters
			run := func() (string, qwOut) {
				name := s.name
				if cmd != nil {
					name = cmd[1]
				}
				res := qwCLI(t, qwCall{stdin: s.plan[:8] + "\n", terminal: true}, "--dir", w.bundle(), "--output", "json", "close", name, "--reason", "the test")
				if res.code == cli.ExitOK {
					return "ok", res
				}
				return qwDecodeReasons(t, res), res
			}
			got, res := run()
			switch {
			case s.disk.record:
				if got != "[already-resolved]" || (cmd != nil && !strings.Contains(text, "if record.json stands")) {
					t.Errorf("a record stands: close %s, command named %v\n%s", got, cmd != nil, text)
				}
			case !s.disk.attempt:
				if got != "[no-attempt]" {
					t.Errorf("no attempt stands: close %s", got)
				}
				if cmd != nil && !strings.Contains(text, "if attempt.json stands") && !strings.Contains(text, "attempt.json may or may not have been written, so treat an attempt as open") {
					t.Errorf("no attempt stands, and the text names close with no condition: %s", text)
				}
			case cmd != nil:
				named++
				if got != "ok" || stands {
					t.Errorf("the text names close: it gave %s (a root file or a trust set stands: %v)\n%s\n%s", got, stands, text, res.stderr)
				}
			case says:
				refusing++
				switch {
				case stands && got != "[set-stands]":
					t.Errorf("a root file or a trust set stands, and close gave %s\n%s", got, text)
				case !stands && got != "ok":
					t.Errorf("nothing stands, and close gave %s\n%s", got, res.stderr)
				}
			default:
				plain++
				t.Errorf("an open attempt, and the text neither names close nor says that it refuses: %s", text)
			}
			// the words of a text that names close and the words that say it refuses are never both, and the words never tell to delete
			for _, bad := range []string{"delete it", "delete the", "by hand, ", "is not built yet; the same"} {
				if strings.Contains(text, bad) && bad != "by hand, " {
					t.Errorf("the text says %q: %s", bad, text)
				}
			}
			// the refusal of a new plan while the attempt is open says what holds of this bundle: a personal bundle is applied to again after the close,
			// unless a root file or a trust set stands from the stopped run (then nothing can be applied), and any other bundle keeps the old words
			if s.attempt {
				w2 := qwNewWorld(t, s.tree)
				plan := qwPlanOnly(t, w2)
				const head = "ritueel: an attempt is open in history/"
				var want string
				switch {
				case s.export == nil:
					want = head + s.name + ": the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder, " + qwWordsOpenRefu + "\n"
				case stands:
					want = head + s.name + ": the folder holds an attempt and no ceremony record, and a root file or a trust set stands from the stopped run of history/" + s.name + ", so ritueel close cannot settle it yet and nothing can be applied to this bundle; nothing was written\n"
				default:
					want = head + s.name + ": the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder; after the close, apply can be run again in this bundle; nothing was written\n"
				}
				if plan.code != cli.ExitRefused || plan.stderr != want {
					t.Errorf("a new plan while the attempt is open: (%d) %q\nwant %q", plan.code, plan.stderr, want)
				}
			}
		})
	}
	if named == 0 || refusing == 0 {
		t.Errorf("the stops did not reach both kinds of text: %d name close, %d say that it refuses, %d say neither", named, refusing, plain)
	}
}

func qwDecodeReasons(t testing.TB, res qwOut) string {
	t.Helper()
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(qwReasons(t, res)), "\n", ""), " ", ""), "\t", ""))
}

func qwReasons(t testing.TB, res qwOut) string {
	t.Helper()
	o := qwDecode(t, res.stdout)
	if r, ok := o["reasons"]; ok {
		return fmtSprint(r)
	}
	return "exit " + fmtSprint(res.code)
}
