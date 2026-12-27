//go:build linux

package prompt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestScreenRefusesWhatHasNoAlternateScreen(t *testing.T) {
	_, slave := openPty(t)
	var buffer bytes.Buffer
	for name, c := range map[string]struct {
		in   io.Reader
		out  io.Writer
		term string
	}{
		"no TERM":                    {slave, slave, ""},
		"a dumb terminal":            {slave, slave, "dumb"},
		"no input":                   {&buffer, slave, "xterm"},
		"output to a file or a pipe": {slave, &buffer, "xterm"},
	} {
		if err := CheckScreen(c.in, c.out, c.term); !errors.Is(err, ErrNoScreen) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if s, err := OpenScreen(context.Background(), &buffer, slave, "xterm"); s != nil || !errors.Is(err, ErrNoScreen) || buffer.Len() != 0 {
		t.Error("a screen was opened:", err)
	}
	if err := CheckScreen(slave, slave, "xterm"); err != nil {
		t.Error(err)
	}
}

func TestScreenShowsAndLeavesTheAlternateScreen(t *testing.T) {
	master, slave := openPty(t)
	before := settings(t, slave)
	// the person's screen
	shown := make(chan string)
	go func() {
		var all strings.Builder
		buf := make([]byte, 256)
		for !strings.Contains(all.String(), leaveScreen) {
			n, err := master.Read(buf)
			all.Write(buf[:n])
			if err != nil {
				break
			}
		}
		shown <- all.String()
	}()
	s, err := OpenScreen(context.Background(), slave, slave, "xterm")
	if err != nil {
		t.Fatal(err)
	}
	if on := settings(t, slave); on.Lflag&unix.ECHO == 0 {
		t.Error("the echo is off")
	}
	if err := s.Page([]byte("a page\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := master.WriteString("typed\n"); err != nil {
		t.Fatal(err)
	}
	line, err := s.ReadLine()
	if err != nil || string(line) != "typed" {
		t.Errorf("%q %v", line, err)
	}
	if err := errors.Join(s.Close(), s.Close()); err != nil {
		t.Error(err)
	}
	text := <-shown
	if !strings.HasPrefix(text, enterScreen) || !strings.Contains(text, "a page") || !strings.HasSuffix(text, clearScreen+leaveScreen) {
		t.Errorf("%q", text)
	}
	if after := settings(t, slave); after != before {
		t.Error("the terminal is not as it was")
	}
	if err := s.Say([]byte("x")); err == nil {
		t.Error("a closed screen writes")
	}
}

func TestScreenEndOfContextIsAnInterrupt(t *testing.T) {
	_, slave := openPty(t)
	ctx, cancel := context.WithCancel(context.Background())
	s, err := OpenScreen(ctx, slave, slave, "xterm")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := s.ReadLine(); !errors.Is(err, ErrInterrupted) {
		t.Error(err)
	}
	if err := s.Close(); !errors.Is(err, ErrInterrupted) {
		t.Error(err)
	}
}
