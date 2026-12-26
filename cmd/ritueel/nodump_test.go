//go:build linux

package main

import (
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
// program waits for the confirmation of a plan at a terminal.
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
	pid := start(p.exe, "--dir", ca, "apply", planPath, "--key-dir", keys)
	var err error
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if err = open(pid); err != nil {
			break
		}
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the memory of the program: %v, want no permission", err)
	}
	limits, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(limits)) {
		if rest, ok := strings.CutPrefix(line, "Max core file size"); ok {
			if f := strings.Fields(rest); len(f) < 2 || f[0] != "0" || f[1] != "0" {
				t.Errorf("the limit of a core file: %s", line)
			}
			return
		}
	}
	t.Error("no limit of a core file")
}
