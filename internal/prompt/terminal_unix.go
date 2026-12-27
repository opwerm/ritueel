//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// endingSignals are the signals that end or stop a process by default and that can arrive while the
// echo is off (SIGTSTP is the Ctrl-Z of a person who suspends the program). The handlers for them are installed by [fileTerminal.Hide] and removed by
// [hidden.Restore].
var endingSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP}

// maxLine is the size of the buffer that one line is read into. A terminal hands over a line of at
// most its own limit (about 4095 bytes on Linux), so a longer line cannot arrive whole.
const maxLine = 8192

// isTerminalFD asks the system, with the call that reads a terminal's settings: a character
// device such as /dev/null does not answer it.
func isTerminalFD(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, ioctlGet)
	return err == nil
}

// IsTerminalFile reports whether f is a terminal, as the system says. A nil file is not.
func IsTerminalFile(f *os.File) bool {
	return f != nil && isTerminalFD(int(f.Fd()))
}

// IsTerminalFD reports whether the descriptor fd is a terminal, as the system says. It does not
// wrap the descriptor in a file, so nothing closes it later.
func IsTerminalFD(fd int) bool { return fd >= 0 && isTerminalFD(fd) }

// fileTerminal is the real [Terminal]: the file that standard input is, and the stream for the
// person.
type fileTerminal struct {
	in  *os.File
	out io.Writer
	// echo leaves the echo on, for the screen of a paper, where the person sees what they type.
	echo bool
}

// newEchoTerminal is [NewTerminal] whose Hide leaves the echo on.
func newEchoTerminal(in io.Reader, out io.Writer) Terminal {
	f, _ := in.(*os.File)
	return &fileTerminal{in: f, out: out, echo: true}
}

// Discard throws away the input that was typed and not read.
func (h *hidden) Discard() { _ = flushInput(h.fd) }

// NewTerminal returns the terminal of in, with out as the stream for the questions. The input must
// be an *os.File that is a terminal for [Terminal.IsTerminal] to say yes: any other reader (a pipe
// in a script, a buffer of a test) is no terminal, and nothing is read from it.
func NewTerminal(in io.Reader, out io.Writer) Terminal {
	f, _ := in.(*os.File)
	return &fileTerminal{in: f, out: out}
}

// IsTerminal asks the system about the file.
func (t *fileTerminal) IsTerminal() bool { return IsTerminalFile(t.in) }

// Write writes the text to the stream for the person.
func (t *fileTerminal) Write(text string) error {
	if t.out == nil {
		return errors.New("there is no stream for the questions")
	}
	_, err := io.WriteString(t.out, text)
	return err
}

// hideMu is held from [fileTerminal.Hide] to [hidden.Restore]: one hidden prompt at a time in the
// process, so that two sources on one terminal cannot save each other's quiet settings and leave the
// echo off.
var hideMu sync.Mutex

// hidden is the real [Hidden]: a terminal with its echo off, a wake pipe and the handlers of the
// signals. Nothing in it blocks in a read of the terminal: the one wait is a poll on the terminal
// and on the read end of the wake pipe, and the terminal is read only when the poll says that it is
// readable, which in canonical mode means that a whole line is there.
type hidden struct {
	fd    int
	saved unix.Termios

	wakeR, wakeW int
	sigs         chan os.Signal
	stop         chan struct{}
	gone         chan struct{} // closed when the goroutine of the wake has ended
	woke         atomic.Bool   // a signal or the end of the context was taken

	restoreOnce sync.Once
	restoreErr  error
	ctx         context.Context
	// afterSettings is a hook for a test: it runs in Restore between the settings being put back and
	// the handlers being removed. It is nil in the program.
	afterSettings func()
}

// Hide takes hideMu, the settings of the terminal once, switches the echo off (canonical mode stays
// on, so the kernel hands over whole lines), throws away the input that was typed before and not
// read, installs the handlers of the signals and starts the one goroutine that turns a signal or the
// end of ctx into a byte in the wake pipe. That goroutine reads nothing from the terminal. It
// returns [ErrNotTerminal] when the input is no terminal. The lock is released by Restore, which the
// caller must call.
func (t *fileTerminal) Hide(ctx context.Context) (Hidden, error) {
	if !t.IsTerminal() {
		return nil, ErrNotTerminal
	}
	hideMu.Lock()
	h, err := t.hide(ctx)
	if err != nil {
		hideMu.Unlock()
		return nil, err
	}
	return h, nil
}

// hide is Hide with the lock held.
func (t *fileTerminal) hide(ctx context.Context) (*hidden, error) {
	fd := int(t.in.Fd())
	saved, err := unix.IoctlGetTermios(fd, ioctlGet)
	if err != nil {
		return nil, ErrNotTerminal
	}
	r, w, err := newWakePipe()
	if err != nil {
		return nil, fmt.Errorf("%w: no wake pipe: %w", ErrRead, err)
	}
	h := &hidden{fd: fd, saved: *saved, wakeR: r, wakeW: w, ctx: ctx,
		sigs: make(chan os.Signal, 1), stop: make(chan struct{}), gone: make(chan struct{})}
	signal.Notify(h.sigs, endingSignals...)
	quiet := *saved
	quiet.Lflag &^= unix.ECHO
	if t.echo {
		quiet.Lflag |= unix.ECHO
	}
	quiet.Lflag |= unix.ICANON | unix.ISIG
	quiet.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlSet, &quiet); err != nil {
		signal.Stop(h.sigs)
		_ = unix.Close(r)
		_ = unix.Close(w)
		return nil, fmt.Errorf("%w: the echo could not be switched off: %w", ErrRead, err)
	}
	// What was typed before the echo went off was echoed by the kernel and must not be read as the
	// entry: throw it away. The settings are set at once and the input flushed with its own call;
	// the form of the settings call that waits for the output to drain is not used, because it can
	// block when output is stopped or the process is in the background.
	_ = flushInput(fd)
	go h.watch()
	return h, nil
}

// watch waits for a signal, the end of the context or Restore, and wakes the poll.
func (h *hidden) watch() {
	defer close(h.gone)
	select {
	case <-h.sigs:
	case <-h.ctx.Done():
	case <-h.stop:
		return
	}
	h.wake()
}

// wake marks the terminal interrupted and writes one byte to the wake pipe. The write end is
// non-blocking, and a full pipe is as good as a byte: the poll wakes either way.
func (h *hidden) wake() {
	h.woke.Store(true)
	_, _ = unix.Write(h.wakeW, []byte{0})
}

// ReadLine waits with poll on the terminal and the wake pipe, and reads once, when the terminal is
// readable. A wake is an [ErrInterrupted], and from then on every call is.
func (h *hidden) ReadLine() ([]byte, error) {
	buf := make([]byte, maxLine)
	defer clear(buf)
	for {
		if h.woke.Load() {
			return nil, ErrInterrupted
		}
		fds := []unix.PollFd{
			{Fd: int32(h.fd), Events: unix.POLLIN},
			{Fd: int32(h.wakeR), Events: unix.POLLIN},
		}
		_, err := unix.Poll(fds, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRead, err)
		}
		if fds[1].Revents != 0 || h.woke.Load() {
			return nil, ErrInterrupted
		}
		readable, err := pollVerdict(fds[0].Revents)
		if err != nil {
			return nil, err
		}
		if !readable {
			continue
		}
		n, err := unix.Read(h.fd, buf)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRead, err)
		}
		return splitLine(buf[:n], n == len(buf))
	}
}

// pollVerdict reads the answer of poll for the terminal: only "readable" leads to a read. An invalid
// descriptor, an error and a hang-up with nothing to read are an [ErrRead] at once: a read after
// them could not be woken by the wake pipe.
func pollVerdict(revents int16) (readable bool, err error) {
	switch {
	case revents&(unix.POLLNVAL|unix.POLLERR) != 0:
		return false, fmt.Errorf("%w: the terminal is not usable", ErrRead)
	case revents&unix.POLLIN != 0:
		return true, nil
	case revents != 0: // a hang-up, with no input left
		return false, fmt.Errorf("%w: the terminal was hung up", ErrRead)
	}
	return false, nil
}

// splitLine turns what one read gave into a line: the bytes before the line feed that must end
// them. No bytes is the end of the input; a line that does not end in a line feed (the end of the
// input after some typing) and a line that fills the buffer are refused. A refusal says nothing of
// the bytes.
func splitLine(got []byte, full bool) ([]byte, error) {
	switch {
	case len(got) == 0:
		return nil, ErrNoEntry
	case got[len(got)-1] != '\n' && full:
		return nil, fmt.Errorf("%w: the line is longer than %d bytes", ErrRead, maxLine)
	case got[len(got)-1] != '\n':
		return nil, ErrNoEntry
	}
	return append([]byte(nil), got[:len(got)-1]...), nil
}

// Restore puts the settings back as they were and throws away the input that was typed and not
// read, and only then removes the handlers of the signals: a signal in the gap is caught, and is
// reported by [hidden.Interrupted]. Then it ends the goroutine, closes the pipe and releases hideMu.
// It is safe to call more than once; the later calls return what the first returned.
func (h *hidden) Restore() error {
	h.restoreOnce.Do(func() {
		defer hideMu.Unlock()
		if err := unix.IoctlSetTermios(h.fd, ioctlSet, &h.saved); err != nil {
			h.restoreErr = fmt.Errorf("%w: %w", ErrRestore, err)
		}
		_ = flushInput(h.fd)
		if h.afterSettings != nil {
			h.afterSettings()
		}
		signal.Stop(h.sigs)
		close(h.stop)
		<-h.gone
		if len(h.sigs) > 0 || h.ctx.Err() != nil {
			h.woke.Store(true)
		}
		_ = unix.Close(h.wakeR)
		_ = unix.Close(h.wakeW)
	})
	return h.restoreErr
}

// Interrupted reports whether a signal or the end of the context was taken while the echo was off.
// After Restore it is exact: a signal that arrived just before Restore is counted.
func (h *hidden) Interrupted() bool { return h.woke.Load() }
