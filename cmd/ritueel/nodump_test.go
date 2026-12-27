//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestProgramClosesItsMemory reads the memory file of the program from another process of the same user, while the
// program waits for the confirmation of a plan at a terminal. With no limit on locked memory, as in CI, its memory is
// locked then. With a limit and swap, the program must refuse instead. With a limit and no swap the memory is not
// locked, and this test cannot see the protection: the test of hardenProcess covers the call.
func TestProgramClosesItsMemory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads the memory of every process")
	}
	p := apProgram{t: t, exe: buildForCheck(t), dir: t.TempDir()}
	ca, keys, planPath, _ := apFirst(t, p)
	_, slave := openPty(t)

	open := func(pid int) error {
		f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
		if err == nil {
			_ = f.Close()
		}
		return err
	}
	start := func(exe string, args ...string) int {
		cmd := exec.CommandContext(t.Context(), exe, args...)
		cmd.Stdin = slave
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd.Process.Pid
	}

	// the control: the file of a program that does not close its memory opens
	if err := open(start("cat")); err != nil {
		t.Skipf("this machine refuses the memory of every other process: %v", err)
	}

	// the program, up to its prompt
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.exe, "--dir", ca, "apply", planPath, "--key-dir", keys)
	cmd.Stdin = slave
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var seen strings.Builder
	buf := make([]byte, 4096)
	for !strings.Contains(seen.String(), "press Enter:") {
		n, err := stderr.Read(buf)
		seen.Write(buf[:n])
		if err != nil {
			if procLimit(t, os.Getpid(), "Max locked memory")[0] != "unlimited" && strings.Contains(seen.String(), "this computer has swap") {
				t.Log("checked: the program refuses, with swap and a limit on locked memory; its memory was not checked")
				return
			}
			t.Fatalf("standard error ended before the prompt: %v, %q", err, seen.String())
		}
	}
	pid := cmd.Process.Pid

	if err := open(pid); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the memory of the program: %v, want no permission", err)
	}
	if f := procLimit(t, pid, "Max core file size"); f[0] != "0" || f[1] != "0" {
		t.Errorf("the limit of a core file: %q", f)
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	locked := ""
	for line := range strings.Lines(string(status)) {
		if rest, ok := strings.CutPrefix(line, "VmLck:"); ok {
			locked = strings.Join(strings.Fields(rest), " ")
		}
	}
	switch {
	case locked != "" && locked != "0 kB":
		t.Log("checked: the memory is locked:", locked)
	case procLimit(t, pid, "Max locked memory")[0] == "unlimited":
		t.Errorf("no limit on locked memory, and the locked memory of the program is %q", locked)
	default:
		t.Log("not checked: there is a limit on locked memory and the program locked none (the path without swap)")
	}
}

// procLimit returns the soft and the hard value of the limit name of the process pid.
func procLimit(t *testing.T, pid int, name string) []string {
	t.Helper()
	limits, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(limits)) {
		if rest, ok := strings.CutPrefix(line, name); ok {
			if f := strings.Fields(rest); len(f) >= 2 {
				return f[:2]
			}
		}
	}
	t.Fatalf("no limit %q", name)
	return nil
}
