//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/recoverypair"
)

// The tests of the papers of a company's birth. The names start with TestCompanyPaper.

const crunSheets = "destroy the sheets of this run: they open nothing, and the next birth makes new ones"

// cpaper is the person at the screen of the papers, who types what stands on the sheets.
type cpaper struct {
	// sheets are the lines of the last paper shown of each label, and all those of every paper.
	sheets map[string][]string
	all    [][]string
	shown  int
	// screen is every text that the screen got, and open is true while the screen is up.
	screen strings.Builder
	open   bool
	// label, copy and line say which line is asked for; line 0 is a question that takes Enter.
	label      string
	copy, line int
	reads      int
	// types gives what is typed in the place of the right line, when it is not nil.
	types func(label string, copy, line int, right string) string
	// fails is the error of the read of the number, from 1.
	fails func(read int) error
	// given are the slices that ReadLine returned.
	given [][]byte
	none  error
}

var (
	cpaperCopy  = regexp.MustCompile(`Recovery key (\S+), copy (\d): type the 8 lines`)
	cpaperSheet = regexp.MustCompile(`(?m)^key: (\S+)$`)
	cpaperLine  = regexp.MustCompile(`(?m)^[1-8]  (.+)$`)
)

func (w *crunW) CheckPaperScreen() error { return w.paper.none }

func (w *crunW) PaperScreen(context.Context) (ceremony.PaperScreen, error) {
	w.paper.open = true
	return w.paper, nil
}

func (p *cpaper) Page(text []byte) error {
	s := string(text)
	p.screen.WriteString(s)
	p.line = 0
	if m := cpaperSheet.FindStringSubmatch(s); m != nil {
		var lines []string
		for _, l := range cpaperLine.FindAllStringSubmatch(s, -1) {
			lines = append(lines, l[1])
		}
		p.sheets[m[1]], p.all, p.shown = lines, append(p.all, lines), p.shown+1
	}
	if m := cpaperCopy.FindStringSubmatch(s); m != nil {
		p.label = m[1]
		p.copy, _ = strconv.Atoi(m[2])
	}
	return nil
}

func (p *cpaper) Say(text []byte) error {
	p.screen.Write(text)
	if n, ok := strings.CutPrefix(string(text), "line "); ok {
		p.line, _ = strconv.Atoi(strings.TrimSuffix(n, ": "))
	}
	return nil
}

func (p *cpaper) ReadLine() ([]byte, error) {
	p.reads++
	if p.fails != nil {
		if err := p.fails(p.reads); err != nil {
			return nil, err
		}
	}
	var typed []byte
	if p.line != 0 {
		right := p.sheets[p.label][p.line-1]
		if p.types != nil {
			right = p.types(p.label, p.copy, p.line, right)
		}
		typed = []byte(right)
	}
	p.given = append(p.given, typed)
	return typed, nil
}

func (p *cpaper) Close() error {
	p.open = false
	return nil
}

// cpaperSeed is the seed of the lines of a sheet.
func cpaperSeed(t *testing.T, lines []string) []byte {
	t.Helper()
	typed := make([][]byte, len(lines))
	for i, l := range lines {
		typed[i] = []byte(l)
	}
	seed, err := recoverypair.Read(typed)
	if err != nil {
		t.Fatal("the shown paper does not read")
	}
	return seed
}

// noPaper holds that no seed and no line of a paper is in a file of the bundle or of the folder outside, on the
// console, on standard output or in the error, and that what was typed is wiped and the screen left.
// cpaperSoftwareSecrets are the two private halves of the file of the pair in software, in the forms that a leak would take.
func cpaperSoftwareSecrets(t *testing.T, file []byte) (out []string) {
	t.Helper()
	data, err := software.OpenRecoveryFile([]byte(cpPassS), file)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Seed   []byte `json:"mlkem1024_seed"`
		Scalar []byte `json:"p384_private"`
	}
	if err := json.Unmarshal(data, &c); err != nil || len(c.Seed) != 64 || len(c.Scalar) != 48 {
		t.Fatalf("the content of the file of the pair in software: %v", err)
	}
	out = append(out, cpPassS)
	for _, half := range [][]byte{c.Seed, c.Scalar} {
		out = append(out, string(half), hex.EncodeToString(half), strings.ToUpper(hex.EncodeToString(half)),
			base64.RawStdEncoding.EncodeToString(half), base64.RawURLEncoding.EncodeToString(half))
	}
	return out
}

func (w *crunW) noPaper(err error) {
	w.t.Helper()
	places := map[string]string{"the console": w.console.String(), "standard output": w.stdout.String()}
	if err != nil {
		places["the error"] = err.Error()
	}
	for _, root := range []string{w.dir, w.out} {
		_ = filepath.WalkDir(root, func(path string, e fs.DirEntry, walk error) error {
			if walk == nil && !e.IsDir() {
				data, readErr := os.ReadFile(path)
				if readErr != nil {
					w.t.Fatal(readErr)
				}
				places[path] = string(data)
			}
			return nil
		})
	}
	var needles []string
	for _, lines := range w.paper.all {
		seed := cpaperSeed(w.t, lines)
		needles = append(needles, string(seed), hex.EncodeToString(seed), strings.ToUpper(hex.EncodeToString(seed)))
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			needles = append(needles, enc.EncodeToString(seed))
		}
		for _, l := range lines {
			joined := strings.ReplaceAll(l, " ", "")
			needles = append(needles, l, joined, strings.ToLower(l), strings.ToLower(joined))
		}
	}
	// the file of the pair in software holds its halves closed: they stand nowhere open
	if file, ferr := os.ReadFile(filepath.Join(w.out, files.SoftwarePairFile)); ferr == nil {
		needles = append(needles, cpaperSoftwareSecrets(w.t, file)...)
	}
	for name, text := range places {
		if slices.ContainsFunc(needles, func(n string) bool { return strings.Contains(text, n) }) {
			// the text is not printed: it holds what must not be anywhere
			w.t.Errorf("a seed or a line of a paper is in %s", name)
		}
	}
	for _, g := range w.paper.given {
		if len(bytes.Trim(g, "\x00")) != 0 {
			w.t.Error("a typed line is not wiped")
			break
		}
	}
	if w.paper.open {
		w.t.Error("the screen of the paper is not left")
	}
}

// pair reads the pair of the label and holds it to the public file.
func (w *crunW) pair(label string) recoverypair.Pair {
	w.t.Helper()
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(w.dir, "roots", label, name))
		if err != nil {
			w.t.Fatal(err)
		}
		return data
	}
	p, err := recoverypair.ParsePair(read("recovery-pair.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	block, _ := pem.Decode(read("recovery.pub.pem"))
	if block == nil || !bytes.HasSuffix(block.Bytes, p.P384) {
		w.t.Error("the pair and the public file hold two keys")
	}
	return p
}

func TestCompanyPaperIsTypedBackAndNowhereElse(t *testing.T) {
	w := crunNew(t, ckOptions{both: true})
	other := func(right string, change int) string {
		seed := make([]byte, recoverypair.SeedSize)
		data, err := recoverypair.ReadLine(7, []byte(right))
		if err != nil {
			t.Fatal(err)
		}
		copy(seed[6*recoverypair.LineSize:], data)
		seed[change] ^= 1
		lines, err := recoverypair.Lines(seed)
		if err != nil {
			t.Fatal(err)
		}
		return string(lines[6])
	}
	tries := map[string]int{}
	w.paper.types = func(label string, copy, line int, right string) string {
		at := label + " " + strconv.Itoa(copy) + " " + strconv.Itoa(line)
		tries[at]++
		first := tries[at] == 1
		switch {
		case at == "A 1 3" && tries[at] == 1: // the last check digit
			last := "0"
			if strings.HasSuffix(right, last) {
				last = "1"
			}
			return right[:len(right)-1] + last
		case at == "A 1 3" && tries[at] == 2:
			return "U" + right[1:]
		case at == "A 1 3" && tries[at] == 3:
			return right[:len(right)-1]
		// another line 7 whose check digits are right
		case at == "A 2 7" && first:
			return other(right, 6*recoverypair.LineSize+3)
		// the sheet of the other label
		case label == "B" && copy == 1 && first:
			return w.paper.sheets["A"][line-1]
		}
		if copy == 1 {
			return strings.ToLower(strings.ReplaceAll(right, " ", "-"))
		}
		return right
	}
	done, err := w.run(aoClock, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.complete(done, 1)
	w.touches(27)
	for _, want := range []string{
		"Line 3 is wrong: its check digits do not fit. Compare it with the other copy",
		"Line 3 is wrong: it has a character that the line cannot have",
		"Line 3 is wrong: it has not 16 characters",
		"Copy 2 is not the paper that was shown: line 7 differs.",
		"Copy 1 is not the paper that was shown: line 1, 2, 3, 4, 5, 6, 7, 8 differs.",
	} {
		if !strings.Contains(w.paper.screen.String(), want) {
			t.Errorf("the screen does not say %q", want)
		}
	}
	for _, label := range []string{"A", "B"} {
		if err := w.pair(label).CheckPaper(cpaperSeed(t, w.paper.sheets[label])); err != nil {
			t.Errorf("%s: %v", label, err)
		}
		result, err := os.ReadFile(filepath.Join(w.dir, "roots", label, "attestation", "result.json"))
		if err != nil || !bytes.Contains(result, []byte("made in software, typed back from paper, and is not attested")) {
			t.Errorf("result.json of %s: %v", label, err)
		}
	}
	if w.paper.shown != 2 {
		t.Errorf("%d papers shown", w.paper.shown)
	}
	w.noPaper(nil)
}

func TestCompanyPaperNewThrowsThePaperAway(t *testing.T) {
	w := crunNew(t, ckOptions{both: true})
	typed := false
	w.paper.types = func(label string, copy, line int, right string) string {
		if !typed && label == "A" && line == 2 {
			typed = true
			return " NEW "
		}
		return right
	}
	done, err := w.run(aoClock, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.complete(done, 1)
	if w.paper.shown != 3 || slices.Equal(w.paper.all[0], w.paper.all[1]) {
		t.Fatalf("%d papers", w.paper.shown)
	}
	if !strings.Contains(w.console.String(), "the paper of the recovery key A is thrown away: destroy both sheets of it") ||
		!strings.Contains(w.paper.screen.String(), "destroy both of its sheets") {
		t.Error("nothing says to destroy the sheets")
	}
	pair := w.pair("A")
	if pair.CheckPaper(cpaperSeed(t, w.paper.all[1])) != nil || pair.CheckPaper(cpaperSeed(t, w.paper.all[0])) == nil {
		t.Error("the pair is not that of the second paper")
	}
	w.noPaper(nil)
}

// The reads of one paper are: ready, shown, 8 lines of copy 1 and 8 of copy 2.
func TestCompanyPaperStopsWithNothingWritten(t *testing.T) {
	stop := func(read int, fault error, shown bool) {
		w := crunNew(t, ckOptions{})
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		w.ctx = ctx
		w.paper.fails = func(n int) error {
			if n != read {
				return nil
			}
			if fault == nil {
				cancel()
				return prompt.ErrInterrupted
			}
			return fault
		}
		done, err := w.run(aoClock, nil)
		var stopped *ceremony.StoppedError
		if done != nil || err == nil || errors.As(err, &stopped) {
			t.Fatalf("read %d: %v", read, err)
		}
		cause := fault
		if fault == nil {
			cause = context.Canceled
		}
		if !errors.Is(err, cause) || strings.Contains(err.Error(), crunSheets) != shown {
			t.Errorf("read %d, shown %v: %v", read, shown, err)
		}
		if got := crunNames(t, w.dir, "history", "roots", "trust", "sealed"); len(got) != 0 || len(w.held()) != 0 ||
			slices.ContainsFunc(w.calls, func(c string) bool { return !strings.HasSuffix(c, " look") }) {
			t.Errorf("read %d: written %q, asked %q", read, got, w.calls)
		}
		w.noPaper(err)
		w.wipedAll()
	}
	stop(1, prompt.ErrInterrupted, false)
	for _, read := range []int{2, 3, 10, 11, 18} {
		stop(read, prompt.ErrInterrupted, true)
	}
	// the paper of the second label
	stop(19, prompt.ErrNoEntry, true)
	stop(36, prompt.ErrNoEntry, true)
	stop(12, nil, true)
}

// A card that agrees with another key than the attested one is not proven.
func TestCompanyPaperRefusesACardThatAnswersForAnotherKey(t *testing.T) {
	w := crunNew(t, ckOptions{})
	another, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w.agrees = func(use func(ecdh.KeyExchanger) error) func(ecdh.KeyExchanger) error {
		return func(card ecdh.KeyExchanger) error { return use(crunOtherKey{card, another}) }
	}
	done, err := w.run(aoClock, nil)
	if done != nil || err == nil {
		t.Fatal("no stop")
	}
	words := w.stoppedWords(err)
	if !strings.Contains(words, "stopped at birth") || !strings.Contains(words, "is not proven to agree") {
		t.Errorf("%s", words)
	}
	if got := crunNames(t, w.dir, "roots"); len(got) != 0 {
		t.Errorf("%q", got)
	}
}

// crunOtherKey has the card's public key and the answer of another key, after it asked the card.
type crunOtherKey struct {
	ecdh.KeyExchanger
	other *ecdh.PrivateKey
}

func (c crunOtherKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	if _, err := c.KeyExchanger.ECDH(peer); err != nil {
		return nil, err
	}
	return c.other.ECDH(peer)
}

func TestCompanyPaperRefusesATerminalWithoutAScreen(t *testing.T) {
	w := crunNew(t, ckOptions{})
	w.paper.none = prompt.ErrNoScreen
	done, err := w.run(aoClock, nil)
	var usage *ceremony.UsageError
	if done != nil || !errors.As(err, &usage) || !strings.Contains(usage.Msg, "alternate screen") {
		t.Fatalf("%v", err)
	}
	if len(w.log) != 0 || w.paper.reads != 0 || w.console.Len() != 0 {
		t.Errorf("asked %q, %d reads, said %q", w.log, w.paper.reads, w.console.String())
	}
	// a birth without recovery keys shows no paper
	w = crunNew(t, ckOptions{noRecovery: true, both: true})
	w.paper.none = prompt.ErrNoScreen
	if _, err := w.run(aoClock, nil); err != nil || w.paper.reads != 0 {
		t.Errorf("%v, %d reads", err, w.paper.reads)
	}
}

func TestCompanyPaperCloseSaysToDestroyTheSheets(t *testing.T) {
	w := crunNew(t, ckOptions{})
	w.signs["101 openpgp-primary"] = "open"
	if _, err := w.run(aoClock, nil); err == nil {
		t.Fatal("no stop")
	}
	out := qwCLI(t, qwCall{now: aoClock.Add(3600e9)}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256)
	if out.code != 0 || !strings.Contains(out.stdout+out.stderr, crunSheets) {
		t.Errorf("%d %q %q", out.code, out.stdout, out.stderr)
	}
}
