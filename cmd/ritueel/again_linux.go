//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A command that opens a secret keeps its memory out of swap (record 0017). On a desktop with swap and the usual limit
// of locked memory it cannot do that where it is started. So the program starts itself again, once, in a scope of the
// person's own systemd whose memory cannot swap, and there it makes the same check as if a person had typed the
// command. The check is the same one; this file only gives it a place where it can hold.
//
// The second start knows itself by the name of its control group, which holds its own process number: the exec keeps
// the number. It is a fact that the kernel tells, and no flag and no environment variable. A person who makes such a
// group by hand gets a refusal at worst.

const (
	// scopeAgain starts the name of the scope of the second start, and scopeTry that of the trial before it.
	scopeAgain = "ritueel-noswap-"
	scopeTry   = "ritueel-try-"
	// probeScript is what the trial runs: it says its control group, the swap limit of it, and its argument back.
	probeScript = `read -r g </proc/self/cgroup; read -r m <"/sys/fs/cgroup${g#0::}/memory.swap.max"; printf '%s\n' "$g" "$m" "$0"`
	// probeWord comes back as it is from a systemd-run that expands nothing.
	probeWord = "${HOME}$$%h"
	// probeWait is the longest time that the trial gets.
	probeWait = 10 * time.Second
	// selfDescriptor is the form of the path by which the second start is named.
	selfDescriptor = "/proc/self/fd/"
)

// starter is what starting again needs of the computer. A test plays it.
type starter struct {
	cgroup  string   // the file with the program's own control group
	pid     int      // the program's own number
	folders []string // where systemd-run and sh are looked for; never PATH
	args    []string // the arguments of the program, without its name
	env     []string
	run     func(ctx context.Context, line []string) (stdout, stderr []byte, err error)
	replace func(path string, line, env []string) error
}

// startAgain is [cli.Env.Again]: it does not return when the program could be started again.
func startAgain() error {
	return starter{
		cgroup:  "/proc/self/cgroup",
		pid:     os.Getpid(),
		folders: []string{"/usr/bin", "/bin", "/run/current-system/sw/bin"}, // the last is that of NixOS
		args:    os.Args[1:],
		env:     os.Environ(),
		run: func(ctx context.Context, line []string) ([]byte, []byte, error) {
			var stdout, stderr bytes.Buffer
			cmd := exec.CommandContext(ctx, line[0], line[1:]...)
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			cmd.WaitDelay = time.Second
			err := cmd.Run()
			return stdout.Bytes(), stderr.Bytes(), err
		},
		replace: syscall.Exec,
	}.start()
}

// start replaces the process with systemd-run, which makes the scope, moves itself into it and becomes the program. The
// terminal, the descriptors, the signals and the exit code are so those of one process. It returns only when it could
// not, with why in plain words.
func (s starter) start() error {
	group, err := os.ReadFile(s.cgroup)
	path, unified := strings.CutPrefix(strings.TrimSuffix(string(group), "\n"), "0::/")
	if err != nil || !unified || strings.Contains(path, "\n") {
		return errors.New("its control group cannot be told")
	}
	if strings.HasPrefix(filepath.Base(path), scopeAgain+strconv.Itoa(s.pid)+"-") {
		return errors.New("it was started again already, and the check failed there too")
	}
	systemdRun, sh := s.find("systemd-run"), s.find("sh")
	if systemdRun == "" || sh == "" {
		return errors.New("systemd-run is not on this computer")
	}
	form, err := s.try(systemdRun, sh)
	if err != nil {
		return err
	}
	// The second start runs the very file that runs now, also when another one has taken its path. This descriptor
	// stays open over the exec; the second start closes it ([tidyAfterStartAgain]).
	self, err := unix.Open("/proc/self/exe", unix.O_PATH, 0)
	if err != nil {
		return fmt.Errorf("the file of the program cannot be opened: %w", err)
	}
	defer func() { _ = unix.Close(self) }()
	line := scopeLine(systemdRun, s.unit(scopeAgain), form)
	line = append(append(line, selfDescriptor+strconv.Itoa(self)), s.args...)
	return fmt.Errorf("systemd-run did not start: %w", s.replace(systemdRun, line, s.env))
}

// try makes one scope with a shell in it, to learn before the program gives itself up that systemd makes such a scope,
// that the scope cannot swap, and that the arguments arrive as they are. It gives the options of systemd-run that did.
// The second of the two is for a systemd that does not know the first, and expands nothing in a scope.
func (s starter) try(systemdRun, sh string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), probeWait)
	defer cancel()
	var why error
	for _, form := range [][]string{{"--expand-environment=no"}, nil} {
		unit := s.unit(scopeTry)
		stdout, stderr, err := s.run(ctx, append(scopeLine(systemdRun, unit, form), sh, "-c", probeScript, probeWord))
		if err != nil {
			said, _, _ := strings.Cut(strings.TrimSpace(string(stderr)), "\n")
			if said == "" {
				said = err.Error()
			}
			why = fmt.Errorf("systemd gave no scope of your own session (%s)", said)
			continue
		}
		lines := strings.Split(strings.TrimSuffix(string(stdout), "\n"), "\n")
		if len(lines) == 3 && strings.HasSuffix(lines[0], "/"+unit) && lines[1] == "0" && lines[2] == probeWord {
			return form, nil
		}
		why = errors.New("systemd did not switch swap off for it, or does not pass its arguments as they are")
	}
	return nil, why
}

// scopeLine is the start of a command line of systemd-run; the program and its arguments follow. After "--" nothing is
// an option of systemd-run.
func scopeLine(systemdRun, unit string, form []string) []string {
	line := []string{systemdRun, "--user", "--scope", "--quiet", "--collect", "--unit=" + unit, "--property=MemorySwapMax=0"}
	return slices.Concat(line, form, []string{"--"})
}

// unit is a name that no unit of the person has.
func (s starter) unit(prefix string) string {
	return prefix + strconv.Itoa(s.pid) + "-" + strconv.FormatInt(time.Now().UnixNano(), 10) + ".scope"
}

// find is the program name in the first system folder that has it, or "".
func (s starter) find(name string) string {
	for _, folder := range s.folders {
		path := filepath.Join(folder, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return path
		}
	}
	return ""
}

// tidyAfterStartAgain closes the descriptor by which [starter.start] named the program and gives the process its name
// back, which the exec took from the path. name is the name under which the program was started. It changes nothing of
// the protection, and nothing at all for a descriptor that is not this program's own file.
func tidyAfterStartAgain(name string) {
	number, ok := strings.CutPrefix(name, selfDescriptor)
	if !ok {
		return
	}
	fd, err := strconv.Atoi(number)
	if err != nil || fd < 3 {
		return
	}
	var held, self unix.Stat_t
	if unix.Fstat(fd, &held) != nil || unix.Stat("/proc/self/exe", &self) != nil || held.Dev != self.Dev || held.Ino != self.Ino {
		return
	}
	_ = unix.Close(fd)
	_ = os.WriteFile("/proc/self/comm", []byte(programName), 0)
}

const programName = "ritueel"
