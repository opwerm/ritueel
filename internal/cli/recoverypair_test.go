package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/testrepo"
)

const (
	rpPass  = "pair test passphrase, not a secret"
	rpOther = "another passphrase of the pair test"
)

// rpRun runs a command with a person who types the lines at a terminal.
func rpRun(t *testing.T, lines []string, args ...string) (result, *rcTerm) {
	t.Helper()
	term := &rcTerm{}
	for _, l := range lines {
		term.lines = append(term.lines, []byte(l))
	}
	var stdout, stderr bytes.Buffer
	env, p := guarded(t, Env{Harden: hardenOK, Stdout: &stdout, Stderr: &stderr, Terminal: term, Build: testBuild})
	code := Run(t.Context(), args, env)
	p.ran(args, code)
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}, term
}

func rpRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func rpWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func rpNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// rpMake makes a pair in a new folder and returns the folder, the closed file and the public file.
func rpMake(t *testing.T) (dir, closed, public string) {
	t.Helper()
	dir = t.TempDir()
	r, _ := rpRun(t, []string{rpPass, rpPass}, "new", "recovery-pair", "--out", dir)
	if r.code != ExitOK {
		t.Fatalf("new recovery-pair: %d %q", r.code, r.stderr)
	}
	return dir, filepath.Join(dir, "recovery-software.age"), filepath.Join(dir, "recovery-software-pair.json")
}

// rpSecrets are the passphrase and both private halves of the closed file, in the forms in which they could be printed.
func rpSecrets(t *testing.T, closed []byte) []string {
	t.Helper()
	content, err := software.OpenRecoveryFile([]byte(rpPass), closed)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Seed   []byte `json:"mlkem1024_seed"`
		Scalar []byte `json:"p384_private"`
	}
	if err := json.Unmarshal(content, &c); err != nil || len(c.Seed) != 64 || len(c.Scalar) != 48 {
		t.Fatal("the content", err)
	}
	return []string{rpPass, base64.StdEncoding.EncodeToString(c.Seed)[:24], base64.StdEncoding.EncodeToString(c.Scalar)[:24], string(c.Seed), string(c.Scalar)}
}

func TestARecoveryPairIsMadeAndChecked(t *testing.T) {
	dir := t.TempDir()
	made, term := rpRun(t, []string{rpPass, rpPass}, "new", "recovery-pair", "--out", dir)
	if made.code != ExitOK || !term.restored || term.asked != 2 {
		t.Fatalf("(%d, %q), %d entries", made.code, made.stderr, term.asked)
	}
	closed, public := filepath.Join(dir, "recovery-software.age"), filepath.Join(dir, "recovery-software-pair.json")
	if got := rpNames(t, dir); len(got) != 2 {
		t.Errorf("the folder holds %v", got)
	}
	if fi, err := os.Stat(closed); err != nil || fi.Mode().Perm() != 0o600 {
		t.Error("the closed file:", fi.Mode(), err)
	}
	record := rpRead(t, public)
	pair, err := recoverypair.ParsePair(record)
	if err != nil {
		t.Fatal(err)
	}
	if canonical, err := canonjson.Marshal(pair); err != nil || !bytes.Equal(canonical, record) {
		t.Error("the public file is not canonical JSON of the pair", err)
	}
	if _, err := recoverypair.OpenSoftware([]byte(rpPass), rpRead(t, closed), pair); err != nil {
		t.Fatal(err)
	}
	digests := []string{digest(rpRead(t, closed)) + "  recovery-software.age", digest(record) + "  recovery-software-pair.json"}
	for _, want := range append(digests, "label: "+pair.Label(), "stays on paper, never beside the file", "for the program that closes the backups",
		"ritueel check recovery-pair FILE --public recovery-software-pair.json") {
		if !strings.Contains(made.stdout, want) {
			t.Errorf("standard output lacks %q: %q", want, made.stdout)
		}
	}
	t.Logf("new, standard error and the questions:\n%s%s\nstandard output:\n%s", term.written, made.stderr, made.stdout)

	before := rpNames(t, dir)
	checked, cterm := rpRun(t, []string{rpPass}, "check", "recovery-pair", closed, "--public", public)
	if checked.code != ExitOK || cterm.asked != 1 || !cterm.restored {
		t.Fatalf("(%d, %q)", checked.code, checked.stderr)
	}
	for _, want := range append(digests, "recovery-software.age opens, and is the pair of recovery-software-pair.json", "label: "+pair.Label()) {
		if !strings.Contains(checked.stdout, want) {
			t.Errorf("standard output lacks %q: %q", want, checked.stdout)
		}
	}
	t.Logf("check, the questions:\n%s\nstandard output:\n%s", cterm.written, checked.stdout)
	if got := rpNames(t, dir); len(got) != len(before) {
		t.Errorf("check wrote: %v", got)
	}

	object, _ := rpRun(t, []string{rpPass}, "check", "recovery-pair", closed, "--public", public, "--output", "json")
	other := t.TempDir()
	madeObject, _ := rpRun(t, []string{rpPass, rpPass}, "--output", "json", "new", "recovery-pair", "--out", other)
	for command, r := range map[string]result{"check": object, "new": madeObject} {
		var o struct {
			Command string        `json:"command"`
			Label   string        `json:"pair_label"`
			Checked []CheckedFile `json:"checked"`
		}
		if err := json.Unmarshal([]byte(r.stdout), &o); err != nil || r.code != ExitOK {
			t.Fatal(r.code, r.stdout, err)
		}
		if o.Command != command || len(o.Label) != 52 || len(o.Checked) != 2 || o.Checked[0].Name != "recovery-software.age" {
			t.Errorf("%s: %s", command, r.stdout)
		}
	}

	for _, secret := range rpSecrets(t, rpRead(t, closed)) {
		for _, text := range []string{made.stdout, made.stderr, term.written, checked.stdout, checked.stderr, cterm.written, object.stdout, string(record)} {
			if strings.Contains(text, secret) {
				t.Fatal("a secret is printed")
			}
		}
	}
}

func TestAPassphraseOfARecoveryPairThatIsNotTaken(t *testing.T) {
	short := "short"
	for name, tc := range map[string]struct {
		lines []string
		code  ExitCode
		want  string
	}{
		"other the second time":         {[]string{rpPass, rpOther, rpPass, rpPass}, ExitOK, "the two entries are not the same; 2 tries left"},
		"other three times":             {[]string{rpPass, rpOther, rpPass, rpOther, rpPass, rpOther}, ExitFailure, "no passphrase was taken for the pair in software, so nothing was written"},
		"short three times":             {[]string{short, short, short}, ExitFailure, "that passphrase is not accepted: the passphrase is shorter than 15 characters"},
		"no entry":                      {nil, ExitFailure, "could not be read from its source"},
		"short once, then a good one":   {[]string{short, rpPass, rpPass}, ExitOK, "2 tries left"},
		"end of input after one entry":  {[]string{rpPass}, ExitFailure, "nothing was written"},
		"a control character, 3 times ": {[]string{rpPass + "\x07", rpPass + "\x07", rpPass + "\x07"}, ExitFailure, "control or a format character"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			r, _ := rpRun(t, tc.lines, "new", "recovery-pair", "--out", dir)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("(%d, %q)", r.code, r.stderr)
			}
			if got := rpNames(t, dir); (tc.code == ExitOK) != (len(got) == 2) || tc.code != ExitOK && len(got) != 0 {
				t.Errorf("the folder holds %v", got)
			}
			if strings.Contains(r.stderr+r.stdout, rpPass) || strings.Contains(r.stderr+r.stdout, rpOther) {
				t.Error("a passphrase is printed")
			}
		})
	}
}

// A refusal of the folder comes before the passphrase is asked, and changes nothing.
func TestNewRecoveryPairRefusesAFolder(t *testing.T) {
	standing := func(name string) func(t *testing.T) string {
		return func(t *testing.T) string {
			dir := t.TempDir()
			rpWrite(t, filepath.Join(dir, name), []byte("kept"))
			return dir
		}
	}
	bundle := func(t *testing.T) string {
		dir := t.TempDir()
		rpWrite(t, filepath.Join(dir, "ritueel.yaml"), []byte("version: 1\n"))
		if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for name, tc := range map[string]struct {
		dir  func(t *testing.T) string
		want string
	}{
		"the closed file stands": {standing("recovery-software.age"), "holds recovery-software.age already"},
		"the public file stands": {standing("recovery-software-pair.json"), "holds recovery-software-pair.json already"},
		"a name in capitals":     {standing("Recovery-Software.AGE"), "holds recovery-software.age already"},
		"a link of the name": {func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "recovery-software.age")); err != nil {
				t.Fatal(err)
			}
			return dir
		}, "holds recovery-software.age already"},
		"a folder of the name": {func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "recovery-software-pair.json"), 0o700); err != nil {
				t.Fatal(err)
			}
			return dir
		}, "holds recovery-software-pair.json already"},
		"no such folder":  {func(t *testing.T) string { return filepath.Join(t.TempDir(), "none") }, "does not exist: make it first"},
		"a file":          {func(t *testing.T) string { return filepath.Join(standing("x")(t), "x") }, "is not a folder"},
		"a bundle":        {bundle, "is a bundle folder or inside it"},
		"inside a bundle": {func(t *testing.T) string { return filepath.Join(bundle(t), "a", "b") }, "is a bundle folder or inside it"},
		"a link to a bundle": {func(t *testing.T) string {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(filepath.Join(bundle(t), "a"), link); err != nil {
				t.Fatal(err)
			}
			return link
		}, "is a bundle folder or inside it"},
		"not writable": {func(t *testing.T) string {
			if os.Geteuid() == 0 {
				t.Skip("root writes anyway")
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			return dir
		}, "the folder of --out cannot be written"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := tc.dir(t)
			var before []string
			if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
				before = rpNames(t, dir)
			}
			r, term := rpRun(t, []string{rpPass, rpPass}, "new", "recovery-pair", "--out", dir)
			if r.code != ExitRefused || !strings.Contains(r.stderr, tc.want) || !strings.Contains(r.stderr, "nothing was written") {
				t.Errorf("(%d, %q)", r.code, r.stderr)
			}
			if term.asked != 0 || term.written != "" {
				t.Error("a question was asked")
			}
			if before != nil {
				if got := rpNames(t, dir); strings.Join(got, " ") != strings.Join(before, " ") {
					t.Errorf("the folder changed from %v to %v", before, got)
				}
			}
		})
	}
}

func TestRecoveryPairUsage(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"no --out":            {"new", "recovery-pair"},
		"empty --out":         {"new", "recovery-pair", "--out", ""},
		"--out twice":         {"new", "recovery-pair", "--out", dir, "--out", dir},
		"--out for a bundle":  {"new", "--out", dir, filepath.Join(dir, "b")},
		"--dir":               {"--dir", dir, "new", "recovery-pair", "--out", dir},
		"--test-root":         {"new", "recovery-pair", "--out", dir, "--test-root"},
		"--template":          {"new", "recovery-pair", "--out", dir, "--template", "personal"},
		"a second argument":   {"new", "recovery-pair", "x", "--out", dir},
		"a descriptor":        {"new", "recovery-pair", "--out", dir, "--passphrase-fd", "0"},
		"no FILE":             {"check", "recovery-pair", "--public", "p"},
		"no --public":         {"check", "recovery-pair", "f"},
		"--public twice":      {"check", "recovery-pair", "f", "--public", "p", "--public", "p"},
		"a check, descriptor": {"check", "recovery-pair", "f", "--public", "p", "--passphrase-fd", "0"},
	} {
		r, term := rpRun(t, []string{rpPass, rpPass}, args...)
		if r.code != ExitUsage || term.asked != 0 {
			t.Errorf("%s: (%d, %q)", name, r.code, r.stderr)
		}
	}
	for _, args := range [][]string{{"new", "recovery-pair", "--out", dir}, {"check", "recovery-pair", "f", "--public", "p"}} {
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), args, Env{Harden: hardenOK, Stdin: strings.NewReader(rpPass + "\n"), Stdout: &stdout, Stderr: &stderr})
		if code != ExitUsage || !strings.Contains(stderr.String(), "not a terminal") {
			t.Errorf("%v: (%d, %q)", args, code, stderr.String())
		}
	}
	if got := rpNames(t, dir); len(got) != 0 {
		t.Errorf("written: %v", got)
	}
}

func TestCheckRecoveryPairFindings(t *testing.T) {
	_, closed, public := rpMake(t)
	_, _, otherPublic := rpMake(t)
	dir := t.TempDir()
	put := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		rpWrite(t, path, data)
		return path
	}
	file, record := rpRead(t, closed), rpRead(t, public)
	changed := bytes.Clone(file)
	changed[len(changed)-1] ^= 1
	v2, err := software.SealRecoveryFile([]byte(rpPass), []byte(`{"version":2}`))
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.age")
	if err := os.Symlink(closed, link); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		file, public, pass, reason, want string
		code                             ExitCode
		asked                            int
	}{
		"wrong passphrase":     {closed, public, rpOther, "passphrase-wrong", "did not open with this passphrase", ExitRefused, 1},
		"short passphrase":     {closed, public, "short", "passphrase-wrong", "shorter than 15 characters", ExitRefused, 1},
		"another pair":         {closed, otherPublic, rpPass, "pair-other", "opens, and is not the pair of", ExitRefused, 1},
		"a cut file":           {put("cut.age", file[:len(file)-7]), public, rpPass, "pair-file", "is damaged or is not the file", ExitRefused, 1},
		"a changed byte":       {put("changed.age", changed), public, rpPass, "pair-file", "is damaged or is not the file", ExitRefused, 1},
		"another file":         {put("text.age", []byte("hello")), public, rpPass, "pair-file", "is damaged or is not the file", ExitRefused, 1},
		"a long file":          {put("long.age", make([]byte, 20000)), public, rpPass, "pair-file", "is damaged or is not the file", ExitRefused, 1},
		"a link":               {link, public, rpPass, "pair-file", "is a symbolic link", ExitRefused, 0},
		"a file of version 2":  {put("v2.age", v2), public, rpPass, "pair-version", "is a file of another version", ExitRefused, 1},
		"public of version 2":  {closed, put("v2.json", bytes.Replace(record, []byte(`"version":1`), []byte(`"version":2`), 1)), rpPass, "pair-version", "is a public file of another version", ExitRefused, 0},
		"a cut public file":    {closed, put("cut.json", record[:100]), rpPass, "pair-public", "is not a public file of a recovery pair", ExitRefused, 0},
		"the files swapped":    {public, closed, rpPass, "pair-public", "is not a public file of a recovery pair", ExitRefused, 0},
		"no closed file":       {filepath.Join(dir, "none.age"), public, rpPass, "", "a file of the pair cannot be read", ExitFailure, 0},
		"no public file":       {closed, filepath.Join(dir, "none.json"), rpPass, "", "a file of the pair cannot be read", ExitFailure, 0},
		"no entry at the line": {closed, public, "", "", "could not be read", ExitFailure, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var lines []string
			if name != "no entry at the line" {
				lines = []string{tc.pass}
			}
			r, term := rpRun(t, lines, "check", "recovery-pair", tc.file, "--public", tc.public, "--output", "json")
			var o struct {
				Reasons []string `json:"reasons"`
				Label   string   `json:"pair_label"`
			}
			if err := json.Unmarshal([]byte(r.stdout), &o); err != nil {
				t.Fatal(r.stdout, err)
			}
			if r.code != tc.code || !strings.Contains(r.stderr, tc.want) || strings.Join(o.Reasons, ",") != tc.reason || o.Label != "" || term.asked != tc.asked {
				t.Errorf("(%d, %q, %v), %d entries", r.code, r.stderr, o.Reasons, term.asked)
			}
			if strings.Contains(r.stderr+r.stdout, rpPass) || strings.Contains(r.stderr+r.stdout, rpOther) {
				t.Error("a passphrase is printed")
			}
		})
	}
}

// The test vectors open with check recovery-pair and have the labels of the page.
func TestCheckRecoveryPairOpensTheVectors(t *testing.T) {
	for set, label := range map[string]string{
		"recovery-software":              "626lhujid6ifnlktpt45fy5zuii2y52hy4h4c576ziqj47gmtana",
		"recovery-software-leading-zero": "inj37mvqd4v3kgk77litic5ctqxkn4quhucqxtslvuwg3tkcefma",
	} {
		from := filepath.Join(testrepo.Root(t), "testdata", set, "v1")
		var manifest struct{ Passphrase string }
		if err := json.Unmarshal(rpRead(t, filepath.Join(from, "manifest.json")), &manifest); err != nil {
			t.Fatal(err)
		}
		file, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(rpRead(t, filepath.Join(from, "pair.age.b64")))))
		if err != nil {
			t.Fatal(err)
		}
		closed := filepath.Join(t.TempDir(), "pair.age")
		rpWrite(t, closed, file)
		r, _ := rpRun(t, []string{manifest.Passphrase}, "check", "recovery-pair", closed, "--public", filepath.Join(from, "record.json"))
		if r.code != ExitOK || !strings.Contains(r.stdout, "label: "+label+"\n") {
			t.Errorf("%s: (%d, %q, %q)", set, r.code, r.stdout, r.stderr)
		}
	}
}
