//go:build linux

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeSystem is a computer whose systemd-run and whose exec are played. It records what the program asked of them.
type fakeSystem struct {
	group    string // the content of the program's own cgroup file
	limit    string // what the probe reads in memory.swap.max
	expands  bool   // systemd-run expands the arguments unless it is told not to
	noOption bool   // systemd-run is older than --expand-environment
	failure  error  // systemd-run fails
	stderr   string

	probes   [][]string
	replaced []string // the command line of the exec
	env      []string
}

func (f *fakeSystem) starter(t *testing.T, args ...string) starter {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"systemd-run", "sh"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	group := filepath.Join(dir, "cgroup")
	if err := os.WriteFile(group, []byte(f.group), 0o600); err != nil {
		t.Fatal(err)
	}
	return starter{
		cgroup:  group,
		pid:     4242,
		folders: []string{filepath.Join(dir, "none"), dir},
		args:    args,
		env:     []string{"HOME=/h", "A=b"},
		run: func(_ context.Context, line []string) ([]byte, []byte, error) {
			f.probes = append(f.probes, line)
			if f.failure != nil {
				return nil, []byte(f.stderr), f.failure
			}
			literal := slices.Contains(line, "--expand-environment=no")
			if literal && f.noOption {
				return nil, []byte("systemd-run: unrecognized option\n"), errors.New("exit status 1")
			}
			word := line[len(line)-1]
			if !literal && f.expands {
				word = "expanded"
			}
			unit := ""
			for _, a := range line {
				if u, ok := strings.CutPrefix(a, "--unit="); ok {
					unit = u
				}
			}
			return []byte("0::/user.slice/app.slice/" + unit + "\n" + f.limit + "\n" + word + "\n"), nil, nil
		},
		replace: func(path string, line, env []string) error {
			f.replaced, f.env = line, env
			if path != line[0] {
				t.Errorf("exec of %q with the line %q", path, line)
			}
			return errors.New("the fake does not exec")
		},
	}
}

const terminalGroup = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-terminal-77.scope\n"

func TestTheProgramStartsAgainInAScopeThatCannotSwap(t *testing.T) {
	// none of these is an option of systemd-run, and none is expanded
	args := []string{"--dir", "/b", "apply", "--unit=x", "-p", "$HOME", "${HOME}", "%h", "--", "a b"}
	f := &fakeSystem{group: terminalGroup, limit: "0", expands: true}
	s := f.starter(t, args...)
	err := s.start()
	if err == nil || !strings.Contains(err.Error(), "the fake does not exec") {
		t.Fatalf("the error of an exec that failed: %v", err)
	}
	dir := s.folders[1]
	if len(f.probes) != 1 || f.probes[0][0] != dir+"/systemd-run" || !slices.Contains(f.probes[0], dir+"/sh") {
		t.Errorf("the probes: %q", f.probes)
	}
	cut := slices.Index(f.replaced, "--")
	if cut < 0 {
		t.Fatalf("no -- before the program: %q", f.replaced)
	}
	head, tail := f.replaced[:cut], f.replaced[cut+1:]
	unit := ""
	for _, a := range head {
		if u, ok := strings.CutPrefix(a, "--unit="); ok {
			unit = u
		}
	}
	if !strings.HasPrefix(unit, "ritueel-noswap-4242-") || !strings.HasSuffix(unit, ".scope") {
		t.Errorf("the unit %q", unit)
	}
	for _, want := range []string{"--user", "--scope", "--quiet", "--collect", "--property=MemorySwapMax=0", "--expand-environment=no"} {
		if !slices.Contains(head, want) {
			t.Errorf("%q is missing in %q", want, head)
		}
	}
	// the program is named by the descriptor of its own file, not by a path that another file could take
	number, ok := strings.CutPrefix(tail[0], "/proc/self/fd/")
	if _, err := strconv.Atoi(number); !ok || err != nil {
		t.Errorf("the program is %q", tail[0])
	}
	if !slices.Equal(tail[1:], args) {
		t.Errorf("the arguments are %q, want %q", tail[1:], args)
	}
	if !slices.Equal(f.env, []string{"HOME=/h", "A=b"}) {
		t.Errorf("the environment: %q", f.env)
	}
}

func TestAnOlderSystemdRunIsAskedWithoutTheOptionOnlyWhenItKeepsTheArguments(t *testing.T) {
	f := &fakeSystem{group: terminalGroup, limit: "0", noOption: true}
	s := f.starter(t, "app")
	_ = s.start()
	if len(f.probes) != 2 || f.replaced == nil || slices.Contains(f.replaced, "--expand-environment=no") {
		t.Errorf("probes %d, line %q", len(f.probes), f.replaced)
	}
	// one that refuses the option and expands is not used
	f = &fakeSystem{group: terminalGroup, limit: "0", noOption: true, expands: true}
	s = f.starter(t, "app")
	if err := s.start(); err == nil || f.replaced != nil {
		t.Errorf("an expanding systemd-run was used: %v, %q", err, f.replaced)
	}
}

func TestTheProgramDoesNotStartAgainWhenThatCannotHelp(t *testing.T) {
	for name, tc := range map[string]struct {
		system fakeSystem
		change func(*starter)
		want   string
	}{
		"started again already": {system: fakeSystem{group: "0::/a/app.slice/ritueel-noswap-4242-17.scope\n", limit: "0"}, want: "it was started again already"},
		"no cgroup 2":           {system: fakeSystem{group: "4:memory:/x\n", limit: "0"}, want: "its control group cannot be told"},
		"no systemd": {
			system: fakeSystem{group: terminalGroup, limit: "0"},
			change: func(s *starter) { s.folders = s.folders[:1] },
			want:   "systemd-run is not on this computer",
		},
		"no user session": {
			system: fakeSystem{group: terminalGroup, failure: errors.New("exit status 1"), stderr: "Failed to connect to bus: none\nmore\n"},
			want:   "systemd gave no scope of your own session (Failed to connect to bus: none)",
		},
		"no memory controller":  {system: fakeSystem{group: terminalGroup, limit: ""}, want: "systemd did not switch swap off for it"},
		"a limit that is not 0": {system: fakeSystem{group: terminalGroup, limit: "max"}, want: "systemd did not switch swap off for it"},
	} {
		t.Run(name, func(t *testing.T) {
			s := tc.system.starter(t, "app")
			if tc.change != nil {
				tc.change(&s)
			}
			err := s.start()
			if err == nil || !strings.Contains(err.Error(), tc.want) || tc.system.replaced != nil {
				t.Errorf("error %v, want %q; line %q", err, tc.want, tc.system.replaced)
			}
		})
	}
}

func TestTheMarkOfAnotherProcessIsNoMark(t *testing.T) {
	// a shell inside a ritueel that was started again, or a mark with another number
	f := &fakeSystem{group: "0::/a/app.slice/ritueel-noswap-42-17.scope\n", limit: "0"}
	s := f.starter(t, "app")
	_ = s.start()
	if f.replaced == nil {
		t.Error("the program did not start again")
	}
}

// TestTheRealProgramStartsAgainOutOfSwap starts the built program in a scope of its own that may swap, up to a hidden
// prompt, and looks at it from outside. It needs a user session of systemd.
func TestTheRealProgramStartsAgainOutOfSwap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may lock its memory")
	}
	if out, err := exec.CommandContext(t.Context(), "/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--collect", "--property=MemorySwapMax=0", "--", "/usr/bin/true").CombinedOutput(); err != nil {
		t.Skipf("no user session of systemd that limits swap: %v, %s", err, out)
	}
	exe := buildForCheck(t)
	master, slave := openPty(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	// a scope that may swap, whatever the scope of the tests is
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--collect", "--", exe, "new", "recovery-pair", "--out", t.TempDir())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var seen strings.Builder
	buf := make([]byte, 4096)
	_ = master.SetReadDeadline(time.Now().Add(50 * time.Second))
	for !strings.Contains(seen.String(), "At least ") {
		n, err := master.Read(buf)
		seen.Write(buf[:n])
		if err != nil {
			t.Fatalf("no prompt: %v, %q", err, seen.String())
		}
	}
	pid := strconv.Itoa(cmd.Process.Pid) // the same process all the way
	group, err := os.ReadFile("/proc/" + pid + "/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the program waits in %s", group)
	switch {
	case strings.Contains(string(group), "/ritueel-noswap-"+pid+"-"):
		if !strings.Contains(string(status), "Name:\tritueel\n") {
			t.Errorf("the name of the process: %s", strings.SplitN(string(status), "\n", 2)[0])
		}
	case procLimit(t, cmd.Process.Pid, "Max locked memory")[0] == "unlimited":
		t.Log("not checked: this process may lock its memory")
	default:
		t.Log("not checked: the program ran where it is, so this computer has no swap")
	}
	if f, err := os.Open("/proc/" + pid + "/mem"); !errors.Is(err, fs.ErrPermission) {
		_ = f.Close()
		t.Errorf("the memory of the program: %v, want no permission", err)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	t.Logf("after Ctrl-C: %v", cmd.ProcessState)
}
