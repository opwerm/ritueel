package browser

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Process is one process of the browser.
type Process struct {
	// PID is its number.
	PID int
	// started is the time of its start in ticks. With the number it names one process for good: a number is given again.
	started uint64
	parent  int
}

// processes lists the processes of a browser from the files of proc: the process first, everything below it, and the crash
// handler, which Chrome starts beside itself. The handler is known by its file, which is in the folder of the browser, and
// by its arguments, which name the folder of this run.
func processes(proc string, first Process, folder, binary string) ([]Process, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, fmt.Errorf("browser: the list of processes: %w", err)
	}
	below := map[int][]Process{}
	var out, beside []Process
	for _, e := range entries {
		number, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p, err := readProcess(proc, number)
		if err != nil {
			continue // It ended in the meantime.
		}
		if p.PID == first.PID && p.started == first.started {
			out = append(out, p)
		}
		below[p.parent] = append(below[p.parent], p)
		if namesFolder(proc, number, folder, binary) {
			beside = append(beside, p)
		}
	}
	seen := map[int]bool{first.PID: true}
	add := func(p Process) {
		if !seen[p.PID] {
			seen[p.PID] = true
			out = append(out, p)
		}
	}
	for _, p := range beside {
		add(p)
	}
	for i := 0; i < len(out); i++ {
		for _, p := range below[out[i].PID] {
			add(p)
		}
	}
	return out, nil
}

// readProcess reads the parent and the start of a process: the fields 4 and 22 of its stat file, counted after the name,
// which can hold anything.
func readProcess(proc string, pid int) (Process, error) {
	text, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "stat"))
	if err != nil {
		return Process{}, err
	}
	fields := strings.Fields(string(text[bytes.LastIndexByte(text, ')')+1:]))
	if len(fields) < 20 {
		return Process{}, errors.New("browser: a stat file has too few fields")
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return Process{}, err
	}
	started, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return Process{}, err
	}
	return Process{PID: pid, started: started, parent: parent}, nil
}

func namesFolder(proc string, pid int, folder, binary string) bool {
	where := filepath.Join(proc, strconv.Itoa(pid))
	arguments, err := os.ReadFile(filepath.Join(where, "cmdline"))
	if err != nil || !bytes.Contains(arguments, []byte(folder+"/")) {
		return false
	}
	file, err := os.Readlink(filepath.Join(where, "exe"))
	return err == nil && strings.HasPrefix(file, filepath.Dir(binary)+"/")
}

// alive reports whether the same process still runs. One that has ended and waits for its parent is not alive.
func (p Process) alive() bool {
	now, err := readProcess("/proc", p.PID)
	if err != nil || now.started != p.started {
		return false
	}
	text, err := os.ReadFile("/proc/" + strconv.Itoa(p.PID) + "/stat")
	if err != nil {
		return false
	}
	state := strings.TrimLeft(string(text[bytes.LastIndexByte(text, ')')+1:]), " ")
	return !strings.HasPrefix(state, "Z") && !strings.HasPrefix(state, "X")
}

// kill ends this process and no other. The descriptor holds the number while the start is compared, so the number cannot
// go to another process in between.
func (p Process) kill() {
	fd, err := unix.PidfdOpen(p.PID, 0)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(fd) }()
	if p.alive() {
		_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
	}
}
