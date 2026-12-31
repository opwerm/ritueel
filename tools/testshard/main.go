// Command testshard runs the tests of the Go packages it is given in several processes at once, and
// checks that every test ran exactly once. The go-test recipe runs it. `go test` runs one process
// for each package, so a package whose tests are serial and slow takes as long as all of them
// together; testshard deals the tests of each package over several processes of its test binary.
//
// Usage: testshard [-j N] [--part I/N] [--timeout D] [--first REGEXP] [--ran FILE] PACKAGE...
//
// It builds the test binaries (`go test -c`), asks each for its top-level tests (-test.list: tests,
// examples with an output comment and fuzz targets, whose seeds run as tests), deals them into
// processes, runs -j of them at a time (default: the number of CPUs), each in its package's
// directory as `go test` does, and reads the framed output (-test.v=test2json). It exits 1 unless
// every listed test ran exactly once, as a pass or a skip, no other test ran, and every process
// ended with PASS and exit code 0. A package with test files and no test must also end with PASS,
// so that a TestMain that exits early is not mistaken for an empty package.
//
// --part I/N runs one share of the tests: the tests of all packages, in the order of package and
// name, are dealt in turn to N parts, so every package is spread over all of them and the parts
// together are all tests. --first names the tests that take longest: each gets a process of its own,
// which starts before the others, so that it does not start late and end the run alone. It changes
// the order only, never which tests run. --ran writes "package test result" for each test that ran.
//
// The vet checks that `go test` runs are not run here: `go vet` (the go-vet recipe) runs all of
// them. It uses only the standard library.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const usage = "usage: testshard [-j N] [--part I/N] [--timeout D] [--first REGEXP] [--ran FILE] PACKAGE..."

const (
	// testsPerShard is the fewest tests worth a process of their own.
	testsPerShard = 8
	// shardsPerWorker is how many processes a large package is cut into for each worker, so that
	// a slow share does not leave the other workers idle at the end.
	shardsPerWorker = 3
	// maxPattern keeps the -test.run argument below the kernel's limit for one argument.
	maxPattern = 100_000
	// maxFailureOutput is the most output shown for one failed process.
	maxFailureOutput = 200_000
	// framing is the byte that -test.v=test2json puts before each line of the test framework, so
	// that what a test prints is not taken for a result.
	framing = "\x16"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	jobs        int
	part, parts int
	timeout     time.Duration
	first       *regexp.Regexp
	ran         string
	patterns    []string
}

func parse(args []string) (options, error) {
	o := options{part: 1, parts: 1}
	var part, first string
	fs := flag.NewFlagSet("testshard", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.IntVar(&o.jobs, "j", runtime.NumCPU(), "processes at a time")
	fs.StringVar(&part, "part", "", "run share I of N")
	fs.DurationVar(&o.timeout, "timeout", 45*time.Minute, "time limit of one process")
	fs.StringVar(&first, "first", "", "tests to start first, each in its own process")
	fs.StringVar(&o.ran, "ran", "", "write the tests that ran to this file")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if part != "" {
		i, n, ok := strings.Cut(part, "/")
		var err1, err2 error
		o.part, err1 = strconv.Atoi(i)
		o.parts, err2 = strconv.Atoi(n)
		if !ok || err1 != nil || err2 != nil || o.part < 1 || o.part > o.parts {
			return o, fmt.Errorf("--part %q: want I/N with 1 <= I <= N", part)
		}
	}
	if first != "" {
		re, err := regexp.Compile(first)
		if err != nil {
			return o, fmt.Errorf("--first: %w", err)
		}
		o.first = re
	}
	o.patterns = fs.Args()
	switch {
	case o.jobs < 1:
		return o, errors.New("-j must be at least 1")
	case o.timeout <= 0:
		return o, errors.New("--timeout must be positive")
	case len(o.patterns) == 0:
		return o, errors.New("no package given")
	}
	for _, p := range o.patterns {
		if strings.HasPrefix(p, "-") {
			return o, fmt.Errorf("flag %q after a package: flags come first", p)
		}
	}
	return o, nil
}

// pkg is one package and what was learned about it.
type pkg struct {
	ImportPath   string
	Dir          string
	TestGoFiles  []string
	XTestGoFiles []string

	binary string
	tests  []string // every listed test, sorted
	mine   []string // the tests of this part
}

func (p *pkg) hasTestFiles() bool { return len(p.TestGoFiles)+len(p.XTestGoFiles) > 0 }

// shard is one process: some tests of one package.
type shard struct {
	pkg   *pkg
	tests []string
	all   bool // run without -test.run

	output  []byte
	err     error
	elapsed time.Duration
}

// outcome is what the output of a process says about one top-level test.
type outcome struct {
	result  string // PASS, FAIL or SKIP
	seconds float64
	count   int
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o, err := parse(args)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "testshard: %v\n%s\n", err, usage)
		return 2
	}
	if err := test(ctx, o, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "testshard: %v\n", err)
		return 1
	}
	return 0
}

func test(ctx context.Context, o options, stdout io.Writer) error {
	start := time.Now()
	pkgs, err := listPackages(ctx, o.patterns)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "testshard-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if err := build(ctx, tmp, pkgs); err != nil {
		return err
	}
	env, err := testEnv(ctx)
	if err != nil {
		return err
	}
	if err := listTests(ctx, o, env, pkgs); err != nil {
		return err
	}
	deal(pkgs, o.part, o.parts)
	shards := plan(pkgs, o.jobs, o.first)

	parallel(o.jobs, len(shards), func(i int) {
		s := shards[i]
		args := []string{"-test.v=test2json", "-test.count=1", "-test.paniconexit0", "-test.timeout=" + o.timeout.String()}
		if !s.all {
			args = append(args, "-test.run="+pattern(s.tests))
		}
		began := time.Now()
		s.output, s.err = execute(ctx, o.timeout, env, s.pkg, args)
		s.elapsed = time.Since(began)
	})
	return report(o, pkgs, shards, time.Since(start), stdout)
}

func listPackages(ctx context.Context, patterns []string) ([]*pkg, error) {
	cmd := exec.CommandContext(ctx, "go", append([]string{"list", "-json=ImportPath,Dir,TestGoFiles,XTestGoFiles"}, patterns...)...)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w\n%s", err, errOut.String())
	}
	var pkgs []*pkg
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		p := &pkg{}
		if err := dec.Decode(p); err != nil {
			return nil, fmt.Errorf("go list: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("no package matches %s", strings.Join(patterns, " "))
	}
	slices.SortFunc(pkgs, func(a, b *pkg) int { return strings.Compare(a.ImportPath, b.ImportPath) })
	return pkgs, nil
}

// binaryName is the name `go test -c` gives the test binary of a package.
func binaryName(importPath string) string {
	name := path.Base(importPath)
	if regexp.MustCompile(`^v[0-9]+$`).MatchString(name) && path.Dir(importPath) != "." {
		name = path.Base(path.Dir(importPath))
	}
	return name + ".test"
}

// build makes the test binaries. One `go test -c` cannot write two binaries of one name, so the
// packages go in as few groups of distinct names as there can be, and go builds each group at once.
func build(ctx context.Context, tmp string, pkgs []*pkg) error {
	var groups [][]*pkg
	seen := map[string]int{}
	for _, p := range pkgs {
		if !p.hasTestFiles() {
			continue
		}
		g := seen[binaryName(p.ImportPath)]
		seen[binaryName(p.ImportPath)] = g + 1
		if g == len(groups) {
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], p)
	}
	for i, group := range groups {
		dir := filepath.Join(tmp, strconv.Itoa(i))
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		args := []string{"test", "-c", "-o", dir + string(filepath.Separator)}
		for _, p := range group {
			p.binary = filepath.Join(dir, binaryName(p.ImportPath))
			args = append(args, p.ImportPath)
		}
		if out, err := exec.CommandContext(ctx, "go", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("go test -c: %w\n%s", err, out)
		}
		for _, p := range group {
			if _, err := os.Stat(p.binary); err != nil {
				return fmt.Errorf("%s: go test -c made no test binary: %w", p.ImportPath, err)
			}
		}
	}
	return nil
}

// testEnv is the environment of this process with GOROOT/bin first on PATH, as `go test` sets it.
func testEnv(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "go", "env", "GOROOT").Output()
	if err != nil {
		return nil, fmt.Errorf("go env GOROOT: %w", err)
	}
	bin := filepath.Join(strings.TrimSpace(string(out)), "bin")
	return append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH")), nil
}

// execute runs the test binary of p in the package's directory and returns what it printed. The
// binary stops itself at the timeout; it is killed a minute later if it does not.
func execute(ctx context.Context, timeout time.Duration, env []string, p *pkg, args []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout+time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.binary, args...)
	cmd.Dir = p.Dir
	cmd.Env = append(slices.Clip(env), "PWD="+p.Dir)
	cmd.WaitDelay = time.Minute
	return cmd.CombinedOutput()
}

// parallel calls f for 0..n-1, at most jobs at a time, starting them in order.
func parallel(jobs, n int, f func(int)) {
	var wg sync.WaitGroup
	free := make(chan struct{}, jobs)
	for i := range n {
		free <- struct{}{}
		wg.Go(func() {
			defer func() { <-free }()
			f(i)
		})
	}
	wg.Wait()
}

var testName = regexp.MustCompile(`^(Test|Example|Fuzz)[^\s/]*$`)

func listTests(ctx context.Context, o options, env []string, pkgs []*pkg) error {
	errs := make([]error, len(pkgs))
	parallel(o.jobs, len(pkgs), func(i int) {
		p := pkgs[i]
		if !p.hasTestFiles() {
			return
		}
		out, err := execute(ctx, o.timeout, env, p, []string{"-test.list=.*", "-test.paniconexit0"})
		if err != nil {
			errs[i] = fmt.Errorf("%s: listing the tests: %w\n%s", p.ImportPath, err, tail(out))
			return
		}
		for line := range strings.Lines(string(out)) {
			if name := strings.TrimSuffix(line, "\n"); testName.MatchString(name) {
				p.tests = append(p.tests, name)
			}
		}
		slices.Sort(p.tests)
	})
	return errors.Join(errs...)
}

// deal gives each package the tests of part (counted from 1) of parts.
func deal(pkgs []*pkg, part, parts int) {
	n := 0
	for _, p := range pkgs {
		p.mine = nil
		for _, name := range p.tests {
			if n%parts == part-1 {
				p.mine = append(p.mine, name)
			}
			n++
		}
	}
}

// plan cuts the tests into processes: first one for each test that first names, then the ones of the
// packages with the most tests. A package with test files and no test at all gets one process, which
// must end with PASS.
func plan(pkgs []*pkg, jobs int, first *regexp.Regexp) []*shard {
	order := slices.Clone(pkgs)
	slices.SortStableFunc(order, func(a, b *pkg) int { return len(b.mine) - len(a.mine) })
	var head, shards []*shard
	for _, p := range order {
		rest := make([]string, 0, len(p.mine))
		for _, name := range p.mine {
			if first != nil && first.MatchString(name) {
				head = append(head, &shard{pkg: p, tests: []string{name}})
			} else {
				rest = append(rest, name)
			}
		}
		switch {
		case !p.hasTestFiles():
		case len(p.tests) == 0:
			shards = append(shards, &shard{pkg: p, all: true})
		case len(rest) > 0:
			shards = append(shards, cut(p, rest, min((len(rest)+testsPerShard-1)/testsPerShard, shardsPerWorker*jobs))...)
		}
	}
	return append(head, shards...)
}

// cut deals these tests of one package into n processes, or more when a pattern would be too long.
func cut(p *pkg, tests []string, n int) []*shard {
	for ; ; n *= 2 {
		shards := make([]*shard, min(n, len(tests)))
		for i := range shards {
			shards[i] = &shard{pkg: p}
		}
		for i, name := range tests {
			s := shards[i%len(shards)]
			s.tests = append(s.tests, name)
		}
		if len(shards) == 1 && len(tests) == len(p.tests) {
			shards[0].all = true
			return shards
		}
		if !slices.ContainsFunc(shards, func(s *shard) bool { return len(pattern(s.tests)) > maxPattern }) {
			return shards
		}
	}
}

func pattern(tests []string) string {
	quoted := make([]string, len(tests))
	for i, name := range tests {
		quoted[i] = regexp.QuoteMeta(name)
	}
	return "^(" + strings.Join(quoted, "|") + ")$"
}

var resultLine = regexp.MustCompile(`^--- (PASS|FAIL|SKIP): ([^\s/]+) \(([0-9.]+)s\)`)

// testLine says which test the output after it belongs to. The name is empty when it is of no test.
var testLine = regexp.MustCompile(`^=== (RUN|CONT|NAME) +([^\s/]*)(/.*)?$`)

// read returns the results of the top-level tests in the output, and whether the binary printed its
// final PASS.
func read(output []byte) (map[string]*outcome, bool) {
	results := map[string]*outcome{}
	passed := false
	for _, segment := range strings.Split(string(output), framing)[1:] {
		line, _, _ := strings.Cut(segment, "\n")
		if line == "PASS" {
			passed = true
		}
		m := resultLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		r := results[m[2]]
		if r == nil {
			r = &outcome{}
			results[m[2]] = r
		}
		r.result = m[1]
		r.seconds, _ = strconv.ParseFloat(m[3], 64)
		r.count++
	}
	return results, passed
}

// judge returns what is wrong with a finished process, nothing when it is right.
func judge(s *shard, results map[string]*outcome, passed bool) []string {
	var wrong []string
	if s.err != nil {
		wrong = append(wrong, s.err.Error())
	}
	if !passed {
		wrong = append(wrong, "the test binary did not end with PASS (a TestMain that exits early, a panic or a timeout)")
	}
	asked := map[string]bool{}
	for _, name := range s.tests {
		asked[name] = true
		switch r := results[name]; {
		case r == nil:
			wrong = append(wrong, name+": listed but did not run")
		case r.count != 1:
			wrong = append(wrong, fmt.Sprintf("%s: ran %d times", name, r.count))
		}
	}
	for name, r := range results {
		if r.result == "FAIL" {
			wrong = append(wrong, name+": failed")
		}
		if !asked[name] {
			wrong = append(wrong, name+": ran but was not listed for this process")
		}
	}
	slices.Sort(wrong)
	return wrong
}

// failureOutput is the part of the output that explains a failure: the output of each test that
// failed, and, when a test did not finish or there is no failed test, the end of the output.
func failureOutput(output []byte, results map[string]*outcome) string {
	segments := strings.Split(string(output), framing)
	var blocks strings.Builder
	current := ""
	open := map[string]bool{}
	for _, segment := range segments {
		line, _, _ := strings.Cut(segment, "\n")
		if m := testLine.FindStringSubmatch(line); m != nil { // parallel tests take turns, and each turn names its test
			current = m[2]
			if m[1] == "RUN" && m[3] == "" {
				open[current] = true
			}
		}
		if m := resultLine.FindStringSubmatch(line); m != nil {
			delete(open, m[2])
		}
		if r := results[current]; r != nil && r.result == "FAIL" {
			blocks.WriteString(segment)
		}
	}
	text := blocks.String()
	if text == "" || len(open) > 0 {
		text += tail(output)
	}
	if len(text) > maxFailureOutput {
		text = "[...]\n" + text[len(text)-maxFailureOutput:]
	}
	return text
}

// tail is the output from the first panic on, or its last lines.
func tail(output []byte) string {
	text := strings.ReplaceAll(string(output), framing, "")
	if i := strings.Index(text, "\npanic: "); i >= 0 {
		text = text[i+1:]
		if len(text) > maxFailureOutput {
			text = text[:maxFailureOutput] + "\n[...]"
		}
		return text
	}
	lines := strings.SplitAfter(text, "\n")
	return strings.Join(lines[max(0, len(lines)-100):], "")
}

type timed struct {
	name    string
	seconds float64
}

func report(o options, pkgs []*pkg, shards []*shard, elapsed time.Duration, stdout io.Writer) error {
	type sum struct {
		ran, skipped int
		failed       bool
		elapsed      time.Duration
	}
	sums := map[*pkg]*sum{}
	var slowest []timed
	var ran strings.Builder
	failed := 0
	for _, s := range shards {
		total := sums[s.pkg]
		if total == nil {
			total = &sum{}
			sums[s.pkg] = total
		}
		total.elapsed += s.elapsed
		results, passed := read(s.output)
		for name, r := range results {
			total.ran++
			if r.result == "SKIP" {
				total.skipped++
			}
			slowest = append(slowest, timed{s.pkg.ImportPath + "." + name, r.seconds})
			for range r.count {
				fmt.Fprintf(&ran, "%s %s %s\n", s.pkg.ImportPath, name, r.result)
			}
		}
		if wrong := judge(s, results, passed); len(wrong) > 0 {
			failed++
			total.failed = true
			_, _ = fmt.Fprintf(stdout, "=== FAIL %s\n%s\n%s\n", s.pkg.ImportPath, strings.Join(wrong, "\n"), failureOutput(s.output, results))
		}
	}
	listed, asked := 0, 0
	for _, p := range pkgs {
		listed += len(p.tests)
		asked += len(p.mine)
		total := sums[p]
		switch {
		case !p.hasTestFiles():
			_, _ = fmt.Fprintf(stdout, "?    %s  [no test files]\n", p.ImportPath)
		case total == nil:
			_, _ = fmt.Fprintf(stdout, "ok   %s  0 of %d tests in this part\n", p.ImportPath, len(p.tests))
		default:
			word := "ok  "
			if total.failed {
				word = "FAIL"
			}
			_, _ = fmt.Fprintf(stdout, "%s %s  %d of %d tests, %d skipped, %.1fs of process time\n",
				word, p.ImportPath, total.ran, len(p.tests), total.skipped, total.elapsed.Seconds())
		}
	}
	slices.SortFunc(slowest, func(a, b timed) int {
		if a.seconds != b.seconds {
			if a.seconds > b.seconds {
				return -1
			}
			return 1
		}
		return strings.Compare(a.name, b.name)
	})
	for _, t := range slowest[:min(5, len(slowest))] {
		_, _ = fmt.Fprintf(stdout, "slow %8.1fs  %s\n", t.seconds, t.name)
	}
	_, _ = fmt.Fprintf(stdout, "testshard: part %d/%d: %d of %d tests, %d processes, %d at a time, %s\n",
		o.part, o.parts, asked, listed, len(shards), o.jobs, elapsed.Round(time.Second))
	if o.ran != "" {
		if err := os.WriteFile(o.ran, []byte(ran.String()), 0o600); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d test processes failed", failed, len(shards))
	}
	return nil
}
