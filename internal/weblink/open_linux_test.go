package weblink

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var help = Link{Page: "help", Code: "touch-late"}

const helpAddress = "https://ritueel.id/help#touch-late"

// madeUp returns an opener that never starts a browser: a script stands in the place of xdg-open. The script can write to
// the file "said" beside it.
func madeUp(t *testing.T, script string) (o *Opener, said func() string) {
	t.Helper()
	folder := t.TempDir()
	program := filepath.Join(folder, "xdg-open")
	if err := os.WriteFile(program, []byte("#!/bin/sh\ncd '"+folder+"' && here=$OLDPWD\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HOME": "/home/person", "PATH": "/usr/bin:/bin", "DISPLAY": ":7", "LANG": "", "AWS_SECRET_ACCESS_KEY": "not for a browser"}
	o = NewOpener(func(name string) string { return env[name] })
	o.programs = []string{filepath.Join(folder, "not-there"), program}
	return o, func() string {
		text, err := os.ReadFile(filepath.Join(folder, "said"))
		if err != nil {
			return ""
		}
		return string(text)
	}
}

func TestTheNormalBrowserGetsTheAddressAndLittleElse(t *testing.T) {
	o, said := madeUp(t, `{ echo "$# $1 in $here"; env; } > said; [ -t 0 ] && echo terminal >> said; exit 0`)
	address, err := o.Open(help)
	if address != helpAddress || err != nil {
		t.Fatalf("the link gave %q, %v", address, err)
	}
	got := said()
	if !strings.HasPrefix(got, "1 "+helpAddress+" in /\n") {
		t.Errorf("the program was started with %q", got)
	}
	for _, want := range []string{"HOME=/home/person\n", "DISPLAY=:7\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("the program did not get %q", want)
		}
	}
	for _, never := range []string{"AWS", "LANG=", "terminal"} {
		if strings.Contains(got, never) {
			t.Errorf("the program got %s: %s", never, got)
		}
	}
}

func TestAnUnknownLinkStartsNothing(t *testing.T) {
	o, said := madeUp(t, `echo started > said`)
	if address, err := o.Open(Link{Page: "help", Code: "x"}); address != "" || !errors.Is(err, ErrUnknown) {
		t.Errorf("an unknown link gave %q, %v", address, err)
	}
	if got := said(); got != "" {
		t.Errorf("the program was %s", got)
	}
}

func TestABrowserThatDoesNotOpenLeavesTheAddress(t *testing.T) {
	fails, _ := madeUp(t, `exit 3`)
	none, _ := madeUp(t, ``)
	none.programs = none.programs[:1]
	system, _ := madeUp(t, ``)
	system.programs = nil // As on a system that is not Linux.
	broken, _ := madeUp(t, ``)
	broken.programs = []string{t.TempDir()}
	for name, o := range map[string]*Opener{"a program that fails": fails, "no program": none, "another system": system, "a folder": broken} {
		if address, err := o.Open(help); address != helpAddress || !errors.Is(err, ErrNotOpened) {
			t.Errorf("%s gave %q, %v", name, address, err)
		}
	}
}

// When no browser runs yet, the program becomes the browser and stays.
func TestABrowserThatStaysIsNotWaitedFor(t *testing.T) {
	o, said := madeUp(t, `echo $$ > pid; read x < pipe; echo went on > said`)
	folder := filepath.Dir(o.programs[1])
	pipe := filepath.Join(folder, "pipe")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	o.wait = 100 * time.Millisecond
	if address, err := o.Open(help); address != helpAddress || err != nil {
		t.Errorf("the link gave %q, %v", address, err)
	}
	pid := 0
	soon(t, "start", func() bool {
		text, _ := os.ReadFile(filepath.Join(folder, "pid"))
		pid, _ = strconv.Atoi(strings.TrimSpace(string(text)))
		return pid != 0
	})
	if session, err := unix.Getsid(pid); err != nil || session != pid {
		t.Errorf("the browser has the session %d, %v, and not one of its own", session, err)
	}
	// It still runs. A word in the pipe ends it.
	if err := os.WriteFile(pipe, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	soon(t, "go on", func() bool { return said() == "went on\n" })
}

func soon(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the program did not %s", what)
		}
	}
}
