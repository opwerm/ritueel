package browser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/jsonset"
)

// The programs of systemd that set the limit of a control group. They come from the system.
const (
	systemctl  = "/usr/bin/systemctl"
	systemdRun = "/usr/bin/systemd-run"
)

// limitWait is the longest time that systemd gets for one limit.
const limitWait = 5 * time.Second

// guard judges whether the memory of a process can reach swap. A test gives it files of its own.
type guard struct {
	memory  string // the folder of the files swaps and meminfo, which is /proc
	proc    string // the folder of the processes, which is /proc too
	cgroups string // where the control groups are mounted
	pattern string // the file in which the kernel says where core dumps go
	// unified checks that cgroups is a cgroup2 file system.
	unified func(path string) error
	// limit forbids swap for a unit of the person's systemd.
	limit func(ctx context.Context, unit string) error
}

func systemGuard(environment []string) guard {
	return guard{
		memory:  "/proc",
		proc:    "/proc",
		cgroups: "/sys/fs/cgroup",
		pattern: "/proc/sys/kernel/core_pattern",
		unified: func(path string) error {
			var st unix.Statfs_t
			if err := unix.Statfs(path, &st); err != nil {
				return err
			}
			if st.Type != unix.CGROUP2_SUPER_MAGIC {
				return errors.New("the control groups are not of version 2")
			}
			return nil
		},
		limit: func(ctx context.Context, unit string) error {
			ctx, cancel := context.WithTimeout(ctx, limitWait)
			defer cancel()
			cmd := exec.CommandContext(ctx, systemctl, "--user", "set-property", "--runtime", "--", unit, "MemorySwapMax=0")
			cmd.Env = environment
			return cmd.Run()
		},
	}
}

// hasSwap reports whether the computer has swap. It says no only when both files of the kernel say so.
func (g guard) hasSwap() bool {
	list, err := os.ReadFile(filepath.Join(g.memory, "swaps"))
	if err != nil || !bytes.HasPrefix(list, []byte("Filename")) || len(bytes.Split(bytes.TrimSpace(list), []byte("\n"))) != 1 {
		return true
	}
	total, err := os.ReadFile(filepath.Join(g.memory, "meminfo"))
	if err != nil {
		return true
	}
	for line := range strings.Lines(string(total)) {
		if value, ok := strings.CutPrefix(line, "SwapTotal:"); ok {
			return strings.Join(strings.Fields(value), " ") != "0 kB"
		}
	}
	return true
}

// protect returns nil when no process can reach swap and none can write a core file. The first process is the browser
// itself: when it is in a group of its own that may swap, the limit is set there first.
func (g guard) protect(ctx context.Context, all []Process) error {
	if len(all) == 0 {
		return errors.New("the browser has ended")
	}
	if err := g.dumpsStop(); err != nil {
		return err
	}
	for _, p := range all {
		if err := g.noCore(p); err != nil {
			return err
		}
	}
	if !g.hasSwap() {
		return nil
	}
	if err := g.unified(g.cgroups); err != nil {
		return fmt.Errorf("this computer has swap, and it cannot be switched off for the browser: %w", err)
	}
	if err := g.limitOwn(ctx, all[0]); err != nil {
		return err
	}
	for _, p := range all {
		group, err := g.group(p)
		if err == nil {
			err = g.cannotSwap(group)
		}
		if err != nil && g.runs(p) {
			return fmt.Errorf("this computer has swap, and a part of the browser may use it: %w", err)
		}
	}
	return nil
}

// runs reports whether the process is still there. What was read of one that ended meanwhile says nothing.
func (g guard) runs(p Process) bool {
	now, err := readProcess(g.proc, p.PID)
	return err == nil && now.started == p.started
}

// limitedDumps are the starts of a core pattern under which a core limit of 0 stops the dump, although the kernel gives the
// dump to a program. Such a program sees the limit only as the word %c, so the words before it are a part of the pattern.
//
// The one program is systemd-coredump. Its manual, systemd-coredump(8), says that a dump "will only be processed when the
// related process resource limits (RLIMIT_CORE) are sufficient". In its source (src/coredump/coredump.c of version 255,
// save_external_coredump) it compares the limit with the size of a page before it reads the dump, and a lower limit ends
// it with "Resource limits disable core dumping". It then logs that the process ended, without its memory.
var limitedDumps = []string{
	"|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c ",
	"|/lib/systemd/systemd-coredump %P %u %g %s %t %c ",
}

// dumpsStop checks that a core limit of 0 stops a core dump. The kernel ignores the limit when it gives the dump to a
// program or to a socket (core(5)), which its file core_pattern says with a "|" or an "@" at the start.
func (g guard) dumpsStop() error {
	text, err := os.ReadFile(g.pattern)
	if err != nil {
		return fmt.Errorf("the kernel does not say where core dumps go: %w", err)
	}
	pattern := strings.TrimSuffix(string(text), "\n")
	if !strings.HasPrefix(pattern, "|") && !strings.HasPrefix(pattern, "@") {
		return nil
	}
	for _, known := range limitedDumps {
		if strings.HasPrefix(pattern+" ", known) {
			return nil
		}
	}
	to, _, _ := strings.Cut(strings.TrimLeft(pattern, "|@"), " ")
	if to == "" {
		to = "something without a name"
	}
	return fmt.Errorf("this computer gives the memory of a program that crashes to %s, and ritueel cannot forbid that for the browser "+
		"(an administrator can, until the computer starts again, with: sysctl kernel.core_pattern=core)", jsonset.Escape(to))
}

// noCore checks that a crash of the process writes no core file.
func (g guard) noCore(p Process) error {
	limits, err := os.ReadFile(filepath.Join(g.proc, strconv.Itoa(p.PID), "limits"))
	if err != nil {
		if !g.runs(p) {
			return nil
		}
		return fmt.Errorf("the limits of a part of the browser cannot be read: %w", err)
	}
	for line := range strings.Lines(string(limits)) {
		if value, ok := strings.CutPrefix(line, "Max core file size"); ok {
			if f := strings.Fields(value); len(f) >= 2 && f[0] == "0" && f[1] == "0" {
				return nil
			}
			break
		}
	}
	if !g.runs(p) {
		return nil
	}
	return errors.New("a crash of the browser could write its memory to a file")
}

// limitOwn sets the limit on the group that the browser made for itself. The name of such a group ends in the number of
// the browser, so the group of a terminal or of another program is never touched.
func (g guard) limitOwn(ctx context.Context, p Process) error {
	group, err := g.group(p)
	if err != nil {
		return fmt.Errorf("the control group of the browser cannot be read: %w", err)
	}
	unit := filepath.Base(group)
	if !strings.HasPrefix(unit, "app-") || !strings.HasSuffix(unit, "-"+strconv.Itoa(p.PID)+".scope") {
		return nil
	}
	if value, err := g.read(group, "memory.swap.max"); err == nil && value == "0" {
		return nil
	}
	if err := g.limit(ctx, unit); err != nil {
		return fmt.Errorf("this computer has swap, and systemd did not switch it off for the browser: %w", err)
	}
	return nil
}

// group is the path of the control group of a process, from its one line "0::/path".
func (g guard) group(p Process) (string, error) {
	text, err := os.ReadFile(filepath.Join(g.proc, strconv.Itoa(p.PID), "cgroup"))
	if err != nil {
		return "", err
	}
	path, ok := strings.CutPrefix(strings.TrimSuffix(string(text), "\n"), "0::")
	if !ok || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path, "\n") {
		return "", errors.New("its control group cannot be told")
	}
	return path, nil
}

// cannotSwap accepts a group that has nothing in swap, when it or a group above it has the limit 0.
func (g guard) cannotSwap(group string) error {
	used, err := g.read(group, "memory.swap.current")
	if err != nil {
		return err
	}
	if used != "0" {
		return errors.New("some of it is in swap already")
	}
	for at := group; ; at = filepath.Dir(at) {
		if value, err := g.read(at, "memory.swap.max"); err == nil && value == "0" {
			return nil
		} else if err != nil && at == group {
			return err
		}
		if at == "/" {
			return errors.New("its control group has no limit")
		}
	}
}

func (g guard) read(group, name string) (string, error) {
	text, err := os.ReadFile(filepath.Join(g.cgroups, group, name))
	return strings.TrimSuffix(string(text), "\n"), err
}
