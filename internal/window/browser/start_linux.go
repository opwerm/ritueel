package browser

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/window/devtools"
)

const (
	// askWait is how long the browser may take to end when it is asked to.
	askWait = 2 * time.Second
	// endWait is how long it may take to end when the channel is cut, and again when its processes were killed.
	endWait = 3 * time.Second
)

// Options say how a browser starts.
type Options struct {
	// Binary is the program, from [Find].
	Binary string
	// Address is the page that the window opens with. Nothing answers it until the caller does, over the channel.
	Address string
	// Headless starts the browser without a window, for tests.
	Headless bool
	// Getenv reads the environment of the person, from which a few variables are taken.
	Getenv func(string) string
	// CorePattern is a file that a test plays instead of the one in which the kernel says where core dumps go. The program
	// leaves it empty.
	CorePattern string
	// Flags changes the flags of the browser, so that a test can take a setting away and see that the check of it fails.
	// The program leaves it nil.
	Flags func([]string) []string
	// Handler gets the events of the browser (package devtools).
	Handler func(devtools.Event)
}

// Browser is one browser that runs for one window.
type Browser struct {
	binary string
	folder *folder
	client *devtools.Client
	first  Process // the process that was started
	guard  guard
	gone   chan struct{} // closed when the first process has ended

	mu    sync.Mutex
	known map[int]Process // every process that was ever seen

	stop    sync.Once
	stopErr error
}

// Start starts the browser and returns when the process runs. It deletes the folders of runs that died first. When the
// error is nil, the caller calls Stop. A computer where it cannot run gives a [*Refusal].
func Start(o Options) (*Browser, error) {
	base := runtimeBase()
	if err := checkBase(base); err != nil {
		return nil, err
	}
	environment := environ(o.Getenv, o.Headless)
	g := systemGuard(environment)
	if o.CorePattern != "" {
		g.pattern = o.CorePattern
	}
	return start(o, base, environment, g)
}

func start(o Options, base string, environment []string, g guard) (*Browser, error) {
	if err := g.dumpsStop(); err != nil {
		return nil, &Refusal{Why: err.Error()}
	}
	if err := sweep(base); err != nil {
		return nil, err
	}
	// The browser inherits the limit. It holds for this process too, which holds secrets (record 0017, rule 1).
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return nil, fmt.Errorf("browser: the limit of core files: %w", err)
	}
	f, err := newFolder(base)
	if err != nil {
		return nil, err
	}
	b := &Browser{binary: o.Binary, folder: f, guard: g, gone: make(chan struct{}), known: map[int]Process{}}
	if err := b.launch(o, environment); err != nil {
		return nil, errors.Join(err, f.remove())
	}
	return b, nil
}

func (b *Browser) launch(o Options, environment []string) error {
	send, theirRead, err := socketPair()
	if err != nil {
		return err
	}
	receive, theirWrite, err := socketPair()
	if err != nil {
		_, _ = send.Close(), theirRead.Close()
		return err
	}
	defer func() { _, _ = theirRead.Close(), theirWrite.Close() }()

	line := append([]string{b.binary}, arguments(o, b.folder)...)
	if b.guard.hasSwap() {
		// The crash handler starts before the browser moves to a group of its own, and stays in this one.
		unit := filepath.Base(b.folder.path) + ".scope"
		line = append([]string{systemdRun, "--user", "--scope", "--quiet", "--collect", "--unit=" + unit, "--property=MemorySwapMax=0", "--"}, line...)
	}
	cmd := exec.Command(line[0], line[1:]...)
	cmd.Dir = b.folder.path
	cmd.Env = slices.Concat(environment, []string{"HOME=" + b.folder.home(), "TMPDIR=" + b.folder.temporary()})
	cmd.ExtraFiles = []*os.File{theirRead, theirWrite} // The descriptors 3 and 4.
	// A group of its own: Ctrl-C at the terminal goes to ritueel, which ends the browser itself.
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_, _ = send.Close(), receive.Close()
		return fmt.Errorf("browser: %w", err)
	}
	b.first.PID = cmd.Process.Pid
	// Nobody has waited for the process yet, so the number is still its own, even when it has ended.
	if p, err := readProcess("/proc", cmd.Process.Pid); err == nil {
		b.first = p
	}
	b.client = devtools.New(send, receive, o.Handler)
	go func() {
		_ = cmd.Wait()
		close(b.gone)
		b.client.Close()
	}()
	return nil
}

// socketPair returns two ends of a socket. The first is ritueel's: a read of it ends when it is closed.
func socketPair() (ours, theirs *os.File, err error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("browser: the channel: %w", err)
	}
	if err := unix.SetNonblock(fds[0], true); err != nil {
		_, _ = unix.Close(fds[0]), unix.Close(fds[1])
		return nil, nil, fmt.Errorf("browser: the channel: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "channel"), os.NewFile(uintptr(fds[1]), "channel of the browser"), nil
}

// arguments are the flags of the browser. Nothing in them is secret: every program can read them.
func arguments(o Options, f *folder) []string {
	out := []string{
		"--user-data-dir=" + f.profile(),
		"--remote-debugging-pipe",
		// No first questions, no extension of the person or of a policy, no account.
		"--no-first-run", "--no-default-browser-check", "--disable-default-apps",
		"--disable-extensions", "--disable-sync", "--password-store=basic",
		// No connection to anywhere.
		"--disable-background-networking", "--disable-component-update", "--disable-domain-reliability", "--disable-breakpad",
		"--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
		// Each origin has a process of its own. A page that was left does not live on, and WebRTC asks no name on the
		// local network. No page can open a window that stays above the others.
		"--site-per-process", "--disable-features=BackForwardCache,WebRtcHideLocalIpsWithMdns,DocumentPictureInPictureAPI",
		"--disable-blink-features=DocumentPictureInPictureAPI",
	}
	if o.Headless {
		out = append(out, "--headless=new")
	}
	if o.Flags != nil {
		out = o.Flags(out)
	}
	return append(out, "--app="+o.Address)
}

// passed are the variables of the person that the browser gets, with the form of a value that is taken. Without the first
// two Chrome cannot make its own control group.
var passed = map[string]*regexp.Regexp{
	"XDG_RUNTIME_DIR":          regexp.MustCompile(`^/[!-~]+$`),
	"DBUS_SESSION_BUS_ADDRESS": regexp.MustCompile(`^[!-~]+$`),
	"LANG":                     regexp.MustCompile(`^[A-Za-z0-9_.@-]+$`),
	"LANGUAGE":                 regexp.MustCompile(`^[A-Za-z0-9_.@:-]+$`),
	"LC_ALL":                   regexp.MustCompile(`^[A-Za-z0-9_.@-]+$`),
}

// passedToWindow are those that only a browser with a window gets.
var passedToWindow = map[string]*regexp.Regexp{
	"WAYLAND_DISPLAY":     regexp.MustCompile(`^[!-~]+$`),
	"DISPLAY":             regexp.MustCompile(`^[!-~]+$`),
	"XAUTHORITY":          regexp.MustCompile(`^/[ -~]+$`),
	"XDG_SESSION_TYPE":    regexp.MustCompile(`^[a-z0-9]+$`),
	"XDG_CURRENT_DESKTOP": regexp.MustCompile(`^[A-Za-z0-9:_-]+$`),
}

// environ is the environment of the browser, without its folders.
func environ(getenv func(string) string, headless bool) []string {
	out := []string{"PATH=/usr/bin:/bin"}
	if getenv == nil {
		return out
	}
	take := func(from map[string]*regexp.Regexp) {
		for name, form := range from {
			if value := getenv(name); form.MatchString(value) {
				out = append(out, name+"="+value)
			}
		}
	}
	take(passed)
	if !headless {
		take(passedToWindow)
	}
	return out
}

// Client is the channel to the browser.
func (b *Browser) Client() *devtools.Client { return b.client }

// Gone is closed when the browser has ended.
func (b *Browser) Gone() <-chan struct{} { return b.gone }

// PID is the number of the first process of the browser.
func (b *Browser) PID() int { return b.first.PID }

// Folder is the folder of this run. It is gone after Stop.
func (b *Browser) Folder() string { return b.folder.path }

// Processes lists the processes of the browser that run now. The first is the browser itself, while it runs.
func (b *Browser) Processes() ([]Process, error) {
	all, err := processes("/proc", b.first, b.folder.path, b.binary)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range all {
		b.known[p.PID] = p
	}
	return all, err
}

// Protect returns nil when no process of the browser can reach swap and none can write a core file. On a computer with
// swap it sets the limit on the control group that the browser made for itself. The error is a sentence for a person.
func (b *Browser) Protect(ctx context.Context) error {
	all, err := b.Processes()
	if err != nil {
		return err
	}
	if len(all) == 0 || all[0].PID != b.PID() {
		return errors.New("the browser has ended")
	}
	return b.guard.protect(ctx, all)
}

// Stop ends the browser and deletes its folder. It asks the browser first, then cuts the channel, and then kills what is
// left: only the processes that this run started. It returns when nothing is left, and a second call returns the same.
// It must not be called from the handler of the events. It does nothing for a nil browser, which is what [Start] returns
// with an error.
func (b *Browser) Stop() error {
	if b == nil {
		return nil
	}
	b.stop.Do(func() { b.stopErr = b.end() })
	return b.stopErr
}

func (b *Browser) end() error {
	_, _ = b.Processes()
	ctx, cancel := context.WithTimeout(context.Background(), askWait)
	_ = b.client.Call(ctx, "", "Browser.close", nil, nil)
	cancel()
	b.client.Close()
	if !b.wait(endWait) {
		b.kill()
		if !b.wait(endWait) {
			return errors.Join(errors.New("browser: a process of the browser could not be ended"), b.folder.remove())
		}
	}
	return b.folder.remove()
}

// wait returns true when no process is left.
func (b *Browser) wait(longest time.Duration) bool {
	end := time.Now().Add(longest)
	for {
		if len(b.left()) == 0 {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// left lists the processes that were seen at any time, or are found now, and still run.
func (b *Browser) left() []Process {
	_, _ = b.Processes()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Process
	for _, p := range b.known {
		if p.alive() {
			out = append(out, p)
		}
	}
	return out
}

func (b *Browser) kill() {
	for _, p := range b.left() {
		p.kill()
	}
}
