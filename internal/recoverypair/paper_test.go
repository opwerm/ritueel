package recoverypair

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/testrepo"
)

// testSeed is a TEST seed: the bytes 0 to 63.
func testSeed() []byte {
	s := make([]byte, SeedSize)
	for i := range s {
		s[i] = byte(i)
	}
	return s
}

func linesOf(t testing.TB, seed []byte) [][]byte {
	t.Helper()
	lines, err := Lines(seed)
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

// The vectors are what another program is written from.
func TestVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(testrepo.Root(t), "testdata", "recovery-paper", "v1", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Papers []struct {
			ID, Seed string
			Public   string `json:"mlkem1024_public_sha256"`
			Lines    []string
		}
		Lines []struct {
			ID, Typed, Expect, Reason, Bytes string
			Number                           int
		}
	}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Papers) == 0 || len(m.Lines) == 0 {
		t.Fatal("no vectors")
	}
	card := newCard(t)
	for _, p := range m.Papers {
		seed, _ := hex.DecodeString(p.Seed)
		var got []string
		for _, l := range linesOf(t, seed) {
			got = append(got, string(l))
		}
		if strings.Join(got, "\n") != strings.Join(p.Lines, "\n") {
			t.Errorf("%s: lines\n%s", p.ID, strings.Join(got, "\n"))
		}
		var typed [][]byte
		for _, l := range p.Lines {
			typed = append(typed, []byte(l))
		}
		if back, err := Read(typed); err != nil || !bytes.Equal(back, seed) {
			t.Errorf("%s: read back: %v", p.ID, err)
		}
		pair, err := NewPair(seed, card.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		if want := "public half: " + p.Public[:8] + "\n"; !strings.Contains(pair.Head("A"), want) || sum(pair.MLKEM1024) != p.Public {
			t.Errorf("%s: the public half is %s", p.ID, sum(pair.MLKEM1024))
		}
	}
	reasons := map[string]error{"length": ErrLength, "character": ErrCharacter, "check-digits": ErrCheck}
	for _, c := range m.Lines {
		data, err := ReadLine(c.Number, []byte(c.Typed))
		switch c.Expect {
		case "accept":
			if err != nil || hex.EncodeToString(data) != c.Bytes {
				t.Errorf("%s: %x, %v", c.ID, data, err)
			}
		default:
			if want := reasons[c.Reason]; want == nil || !errors.Is(err, want) {
				t.Errorf("%s: %v, want the reason %q", c.ID, err, c.Reason)
			}
		}
	}
}

func TestReadLineRefusals(t *testing.T) {
	good := string(linesOf(t, testSeed())[2])
	for _, c := range []struct {
		number int
		typed  string
		want   string
	}{
		{3, good[:len(good)-1], "line 3 has 15 characters, not 16"},
		{3, good + "0", "line 3 has 17 characters, not 16"},
		{3, "", "line 3 has 0 characters, not 16"},
		{3, "0U" + good[2:], "line 3: character 2 is 'U', which the paper never has"},
		{3, good[:6] + "u" + good[7:], "line 3: character 6 is 'u', which the paper never has"},
		{3, good + "!", "line 3: character 17 is '!', which the paper never has"},
		{3, "é" + good[1:], "line 3: character 1 is 'é', which the paper never has"},
		{3, "\t" + good, `line 3: character 1 is '\t', which the paper never has`},
		{3, "G" + good[1:], "line 3: character 1 must be 0 to 9 or A to F"},
		{4, good, "line 4 is wrong: its check digits do not fit"},
		{0, good, "there is no line 0: the paper has 8 lines"},
		{9, good, "there is no line 9: the paper has 8 lines"},
	} {
		data, err := ReadLine(c.number, []byte(c.typed))
		if err == nil || err.Error() != c.want || data != nil {
			t.Errorf("line %d %q: %x, %v; want %q", c.number, c.typed, data, err, c.want)
		}
	}
}

func TestReadTakesWhatAPersonTypes(t *testing.T) {
	seed := testSeed()
	lines := linesOf(t, seed)
	for i, l := range lines {
		s := strings.ToLower(strings.ReplaceAll(string(l), " ", "-"))
		lines[i] = []byte(" " + strings.NewReplacer("0", "o", "1", []string{"I", "l"}[i%2]).Replace(s) + " - ")
	}
	got, err := Read(lines)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("%x, %v", got, err)
	}
}

func TestReadAndLinesRefuse(t *testing.T) {
	lines := linesOf(t, testSeed())
	if _, err := Read(lines[:7]); err == nil || err.Error() != "the paper has 8 lines, not 7" {
		t.Errorf("seven lines: %v", err)
	}
	lines[4], lines[5] = lines[5], lines[4]
	if seed, err := Read(lines); err == nil || err.Error() != "line 5 is wrong: its check digits do not fit" || seed != nil {
		t.Errorf("swapped lines: %v", err)
	}
	for _, n := range []int{0, 63, 65} {
		if _, err := Lines(make([]byte, n)); err == nil {
			t.Errorf("a seed of %d bytes", n)
		}
	}
}

func TestWipe(t *testing.T) {
	a, b := testSeed(), []byte("line")
	Wipe(a, b)
	if !bytes.Equal(a, make([]byte, SeedSize)) || !bytes.Equal(b, make([]byte, 4)) {
		t.Fatal("not wiped")
	}
}

// What gets through the check digits, counted over 200 seeds that are the same in
// every run. About one in 32,768 of the errors that the check digits alone must
// find is expected to pass.
func TestHowManyErrorsPassTheCheckDigits(t *testing.T) {
	random := sha3.NewSHAKE256()
	_, _ = random.Write([]byte("recovery paper error count"))
	var single, neighbour, swapped struct{ tried, passed int }
	count := func(c *struct{ tried, passed int }, number int, typed []byte) {
		c.tried++
		if _, err := ReadLine(number, typed); err == nil {
			c.passed++
		}
	}
	seed := make([]byte, SeedSize)
	for range 200 {
		_, _ = random.Read(seed)
		lines := linesOf(t, seed)
		for i, line := range lines {
			s := bytes.ReplaceAll(line, []byte(" "), nil)
			for place := range s {
				for _, c := range []byte(alphabet) {
					if c == s[place] {
						continue
					}
					wrong := bytes.Clone(s)
					wrong[place] = c
					before := single.passed
					count(&single, i+1, wrong)
					if place >= dataChars && single.passed != before {
						t.Fatalf("a wrong check digit passed: %s", wrong)
					}
				}
				if place+1 < len(s) && s[place] != s[place+1] {
					wrong := bytes.Clone(s)
					wrong[place], wrong[place+1] = wrong[place+1], wrong[place]
					count(&neighbour, i+1, wrong)
				}
			}
			for j := range lines {
				if i != j && !bytes.Equal(lines[i], lines[j]) {
					count(&swapped, j+1, line)
				}
			}
		}
	}
	t.Logf("one wrong character: %d of %d passed", single.passed, single.tried)
	t.Logf("two neighbours swapped: %d of %d passed", neighbour.passed, neighbour.tried)
	t.Logf("a line in the place of another: %d of %d passed", swapped.passed, swapped.tried)
	for _, c := range []struct{ tried, passed int }{single, neighbour, swapped} {
		// Twice the expected number and a little more: far more is a broken check.
		if c.tried == 0 || c.passed > 2*c.tried/32768+4 {
			t.Errorf("%d of %d passed", c.passed, c.tried)
		}
	}
}

func FuzzReadLine(f *testing.F) {
	for i, l := range linesOf(f, testSeed()) {
		f.Add(i+1, l)
	}
	f.Add(1, []byte("oOiIlL-u \xff"))
	f.Fuzz(func(t *testing.T, number int, typed []byte) {
		data, err := ReadLine(number, typed)
		if err != nil {
			if data != nil {
				t.Fatal("a refused line has bytes")
			}
			return
		}
		again, err := ReadLine(number, writeLine(number, data))
		if err != nil || !bytes.Equal(again, data) || len(data) != LineSize {
			t.Fatalf("%x, %x, %v", data, again, err)
		}
	})
}
