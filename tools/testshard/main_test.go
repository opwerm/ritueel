package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// module makes a module of the files in a temporary folder and goes there. It needs the go tool;
// see the go-test recipe about RITUEEL_REQUIRE_TOOLS.
func module(t *testing.T, files map[string]string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		if os.Getenv("RITUEEL_REQUIRE_TOOLS") == "1" {
			t.Fatalf("the go tool is required: %v", err)
		}
		t.Skip("the go tool is not on PATH")
	}
	dir := t.TempDir()
	files["go.mod"] = "module example.test/m\n\ngo 1.25\n"
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GOWORK", "off")
	t.Chdir(dir)
}

func shardRun(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := run(context.Background(), append(args, "./..."), &out, &out)
	return code, out.String()
}

func testFile(body string) string {
	return "package p\n\nimport (\n\t\"fmt\"\n\t\"os\"\n\t\"testing\"\n)\n\nvar _ = fmt.Sprint\nvar _ = os.Exit\nvar _ *testing.T\n\n" + body
}

// passing is a package with every kind of test, and enough of them for more than one process.
func passing() map[string]string {
	var body strings.Builder
	for i := range 20 {
		body.WriteString("func TestN" + strconv.Itoa(i) + "(t *testing.T) { t.Run(\"sub\", func(*testing.T) {}) }\n")
	}
	body.WriteString(`func TestSkipped(t *testing.T) { t.Skip("no") }
func TestPrints(t *testing.T) { fmt.Println("--- PASS: TestForged (0.00s)\nPASS") }
func TestDirectory(t *testing.T) {
	if _, err := os.Stat("p_test.go"); err != nil {
		t.Fatal(err)
	}
}
func TestParallel(t *testing.T) { t.Parallel() }
func FuzzF(f *testing.F) {
	f.Add(1)
	f.Fuzz(func(*testing.T, int) {})
}
func ExampleSprint() {
	fmt.Println(fmt.Sprint(1))
	// Output: 1
}
func ExampleSprint_notRun() { fmt.Println(1) }
func BenchmarkB(b *testing.B) {}
`)
	return map[string]string{
		"a/p_test.go":   testFile(body.String()),
		"b/c/p.go":      "package p\n",
		"d/p_test.go":   testFile("func TestOne(t *testing.T) {}\n"),
		"e/p_test.go":   testFile("func helper() {}\n"),
		"f/d/p_test.go": testFile("func TestSameBinaryName(t *testing.T) {}\n"),
	}
}

func ranTests(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(strings.Lines(string(data)))
}

func TestEveryTestRunsOnce(t *testing.T) {
	module(t, passing())
	ran := filepath.Join(t.TempDir(), "ran")
	code, out := shardRun(t, "-j", "3", "--first", "^TestN1$", "--ran", ran)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	whole := ranTests(t, ran)
	// 20 numbered, Skipped, Prints, Directory, Parallel, FuzzF and ExampleSprint in a; one in d and f/d.
	if len(whole) != 28 || len(slices.Compact(slices.Clone(whole))) != 28 {
		t.Fatalf("ran %d tests, want 28:\n%s", len(whole), strings.Join(whole, ""))
	}
	for _, want := range []string{
		"ok   example.test/m/a  26 of 26 tests, 1 skipped",
		"?    example.test/m/b/c  [no test files]",
		"ok   example.test/m/e  0 of 0 tests",
		"part 1/1: 28 of 28 tests",
		"slow ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}

	var union []string
	for part := 1; part <= 3; part++ {
		code, out := shardRun(t, "-j", "2", "--part", strconv.Itoa(part)+"/3", "--ran", ran)
		if code != 0 {
			t.Fatalf("part %d: exit %d\n%s", part, code, out)
		}
		share := ranTests(t, ran)
		if len(share) < 9 || len(share) > 10 {
			t.Errorf("part %d has %d of 28 tests", part, len(share))
		}
		union = append(union, share...)
	}
	slices.Sort(union)
	if !slices.Equal(union, whole) {
		t.Errorf("the parts together are not all tests once:\n%s", strings.Join(union, ""))
	}
}

func TestRefused(t *testing.T) {
	cases := map[string]struct {
		body string
		args []string
		want []string
	}{
		"a failing test": {
			body: "func TestGood(t *testing.T) {}\nfunc TestBad(t *testing.T) { t.Log(\"the clue\"); t.Fail() }\n",
			want: []string{"TestBad: failed", "the clue"},
		},
		"a failing subtest": {
			body: "func TestBad(t *testing.T) { t.Run(\"x\", func(t *testing.T) { t.Error(\"the clue\") }) }\n",
			want: []string{"TestBad: failed", "the clue"},
		},
		"a failing test among parallel ones": {
			body: "func TestBad(t *testing.T) { t.Parallel(); t.Error(\"the clue\") }\nfunc TestGood(t *testing.T) { t.Parallel() }\n",
			args: []string{"-j", "1"},
			want: []string{"TestBad: failed", "the clue"},
		},
		"a failing subtest among parallel ones": {
			body: "func TestBad(t *testing.T) { t.Parallel(); t.Run(\"x\", func(t *testing.T) { t.Parallel(); t.Error(\"the clue\") }) }\nfunc TestGood(t *testing.T) { t.Parallel() }\n",
			args: []string{"-j", "1"},
			want: []string{"TestBad: failed", "the clue"},
		},
		"a failing example": {
			body: "func ExampleSprint() {\n\tfmt.Println(2)\n\t// Output: 1\n}\n",
			want: []string{"ExampleSprint: failed"},
		},
		"a panic": {
			body: "func TestBoom(t *testing.T) { panic(\"the clue\") }\nfunc TestLater(t *testing.T) {}\n",
			want: []string{"TestLater", "panic: the clue"},
		},
		"a test that exits 0": {
			body: "func TestExit(t *testing.T) { os.Exit(0) }\n",
			want: []string{"TestExit: failed", "unexpected call to os.Exit(0)"},
		},
		"a timeout": {
			body: "func TestSleep(t *testing.T) { select {} }\n",
			args: []string{"--timeout", "2s"},
			want: []string{"TestSleep: listed but did not run", "test timed out after 2s"},
		},
		"a TestMain that exits 0 without running tests": {
			body: "func TestMain(m *testing.M) { os.Exit(0) }\nfunc TestNever(t *testing.T) {}\n",
			want: []string{"did not end with PASS"},
		},
		"a TestMain that lists but does not run": {
			body: "func TestMain(m *testing.M) {\n\tfor _, a := range os.Args {\n\t\tif a == \"-test.list=.*\" {\n\t\t\tos.Exit(m.Run())\n\t\t}\n\t}\n\tos.Exit(0)\n}\nfunc TestNever(t *testing.T) {}\n",
			want: []string{"TestNever: listed but did not run"},
		},
		"a TestMain that fails after the tests": {
			body: "func TestMain(m *testing.M) {\n\tm.Run()\n\tos.Exit(3)\n}\nfunc TestFine(t *testing.T) {}\n",
			want: []string{"exit status 3"},
		},
		"a package that does not compile": {
			body: "func TestX(t *testing.T) { undefined() }\n",
			want: []string{"undefined"},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			module(t, map[string]string{"a/p_test.go": testFile(c.body)})
			code, out := shardRun(t, append([]string{"-j", "2"}, c.args...)...)
			if code != 1 {
				t.Fatalf("exit %d, want 1\n%s", code, out)
			}
			for _, want := range c.want {
				if !strings.Contains(out, want) {
					t.Errorf("no %q in:\n%s", want, out)
				}
			}
		})
	}
}

func TestPlanIsAPartition(t *testing.T) {
	var names []string
	for i := range 3000 {
		names = append(names, "Test"+strings.Repeat("x", 80)+strconv.Itoa(i))
	}
	p := &pkg{ImportPath: "p", TestGoFiles: []string{"p_test.go"}, tests: names, mine: names}
	var got []string
	first := regexp.MustCompile("x(7|2999)$")
	planned := plan([]*pkg{p}, 1, first)
	if len(planned[0].tests) != 1 || !first.MatchString(planned[0].tests[0]) {
		t.Errorf("the first process holds %d tests, want the one that --first names", len(planned[0].tests))
	}
	for _, s := range planned {
		if !s.all && len(pattern(s.tests)) > maxPattern {
			t.Errorf("a pattern of %d bytes", len(pattern(s.tests)))
		}
		got = append(got, s.tests...)
	}
	slices.Sort(got)
	if want := slices.Sorted(slices.Values(names)); !slices.Equal(got, want) {
		t.Errorf("%d tests planned, want each of %d once", len(got), len(want))
	}
}

func TestCommandLine(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"-j", "0", "./..."},
		{"--part", "0/4", "./..."},
		{"--part", "5/4", "./..."},
		{"--part", "1", "./..."},
		{"--part", "a/b", "./..."},
		{"--timeout", "0", "./..."},
		{"--first", "(", "./..."},
		{"./...", "--part", "1/4"},
	} {
		var out bytes.Buffer
		if code := run(context.Background(), args, &out, &out); code != 2 {
			t.Errorf("%q: exit %d, want 2\n%s", args, code, out.String())
		}
	}
}

func TestBinaryName(t *testing.T) {
	for in, want := range map[string]string{"a/b/kms": "kms.test", "a/mod/v2": "mod.test", "v2": "v2.test"} {
		if got := binaryName(in); got != want {
			t.Errorf("binaryName(%q) = %q, want %q", in, got, want)
		}
	}
}
