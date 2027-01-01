//go:build linux

package cli

import (
	"bytes"
	"context"
	"crypto/rsa"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/ecdsa"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/prompt"
)

// The kit of the tests of the command that runs an adoption: one rig for a bundle, an export and a key directory, a
// way to run the command with a clock, a pseudo-terminal and descriptors of its own, and a search for what must never
// be in any output. Every name starts with qt.

const (
	qtExportPass = "qt the passphrase of the exported file"
	qtNewPass    = "qt a new passphrase for the key file"
	qtValidUntil = "2029-11-20T00:00:00Z"
	qtExportName = "qt-private-export.gpg"
)

// qtLocked is a stream that is safe to read while the command writes to it.
type qtLocked struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *qtLocked) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *qtLocked) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// qtCount is a standard input that counts its reads and gives what it was given.
type qtCount struct {
	r     io.Reader
	reads atomic.Int32
}

func (c *qtCount) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.r.Read(p)
}

// qtFakeTerm is a terminal that a test puts into Env.Terminal: it says whether it is one, and counts what is asked of it.
type qtFakeTerm struct {
	is    bool
	calls atomic.Int32
}

func (f *qtFakeTerm) IsTerminal() bool { return f.is }
func (f *qtFakeTerm) Write(string) error {
	f.calls.Add(1)
	return io.ErrClosedPipe
}
func (f *qtFakeTerm) Hide(context.Context) (prompt.Hidden, error) {
	f.calls.Add(1)
	return nil, io.ErrClosedPipe
}

// qtCall is how the command is called.
type qtCall struct {
	Stdin           io.Reader
	StdinIsTerminal bool
	Terminal        prompt.Terminal
	Now             time.Time
	NowFunc         func() time.Time // when set, the clock of the run
	Stderr          *qtLocked
	Stdout          *bytes.Buffer
}

func qtNewCall() *qtCall {
	return &qtCall{Stdin: strings.NewReader(""), Stderr: &qtLocked{}, Stdout: &bytes.Buffer{}}
}

// qtDo runs the command. A run that does not end within three minutes is cancelled, so that a wrong test cannot hang.
func qtDo(t testing.TB, c *qtCall, args ...string) result {
	t.Helper()
	if c == nil {
		c = qtNewCall()
	}
	now := c.Now
	if now.IsZero() {
		now = apClock
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	clock := func() time.Time { return now }
	if c.NowFunc != nil {
		clock = c.NowFunc
	}
	env, p := guarded(t, Env{Harden: hardenOK, Stdin: c.Stdin, StdinIsTerminal: c.StdinIsTerminal, Terminal: c.Terminal, Stdout: c.Stdout, Stderr: c.Stderr, Build: testBuild, Now: clock})
	code := Run(ctx, args, env)
	p.ran(args, code)
	return result{code: code, stdout: c.Stdout.String(), stderr: c.Stderr.String()}
}

// qtBundle makes the bundle that adopts the key with the fingerprint fp.
func qtBundle(t testing.TB, fp string) string {
	t.Helper()
	return apBundle(t, map[string]string{
		"ritueel.yaml":            aiSettings,
		"want/roots/openpgp.yaml": strings.Replace(aiRootFmt, "%q", `"`+fp+`"`, 1),
	})
}

// qtRig is a key that is exported, the bundle that adopts it, an empty key directory, and the digest that the plan of the
// bundle has.
type qtRig struct {
	protected bool
	key       *exporttest.Key // as exported
	plain     *exporttest.Key // the same key, not protected
	bundle    string
	keys      string
	folder    string
	file      string
	digest    string
	screens   []*qtPty
}

func qtNewRig(t testing.TB, protected bool) *qtRig {
	t.Helper()
	spec := exporttest.Spec{Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}, Subkeys: exporttest.EncryptionAndSigning}
	plain := exporttest.Make(t, spec)
	key := plain
	if protected {
		spec.Passphrase = qtExportPass
		key = exporttest.Make(t, spec)
	}
	r := &qtRig{protected: protected, key: key, plain: plain, keys: apKeys(t), folder: t.TempDir()}
	r.file = filepath.Join(r.folder, qtExportName)
	if err := os.WriteFile(r.file, key.File, 0o600); err != nil {
		t.Fatal(err)
	}
	r.bundle = qtBundle(t, plain.Fingerprint)
	// The digest of the plan is a function of the files and the clock: a twin of the bundle gives it, and the bundle is untouched.
	twin := qtBundle(t, plain.Fingerprint)
	_, r.digest = qtPlanOf(t, twin, r.file)
	return r
}

// qtPlanOf makes the plan of the bundle and returns its path in the bundle and its digest.
func qtPlanOf(t testing.TB, bundle, file string) (path, digest string) {
	t.Helper()
	res := qtDo(t, nil, "--dir", bundle, "--output", "json", "apply", "--plan-only", "--import", file)
	if res.code != ExitOK {
		t.Fatalf("the plan: (%d, %q)", int(res.code), res.stderr)
	}
	plan := apObject(t, res.stdout)["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string)
}

// savePlan makes the plan in the bundle of the rig and returns its path.
func (r *qtRig) savePlan(t testing.TB) string {
	t.Helper()
	path, digest := qtPlanOf(t, r.bundle, r.file)
	if digest != r.digest {
		t.Fatalf("the plan digest is %s, the twin's was %s", digest, r.digest)
	}
	return path
}

// run runs the command and then looks for what must be in no output.
func (r *qtRig) run(t testing.TB, c *qtCall, args ...string) result {
	t.Helper()
	res := qtDo(t, c, args...)
	r.scan(t, res)
	return res
}

// scan looks for what must be in no output: the passphrases; the name, the folder and the path of the exported file; the windows of the
// secret scalar of the key in raw, hex and base64 forms (in every file and output); and the windows of the exported file that are not text
// (in every file and output but the certificate of the trust set, which holds the public packets of the export by design). It looks in the
// output of the run, in the screens of the pseudo-terminals of the rig, in every file of the bundle, and in the names and files of the key
// directory.
func (r *qtRig) scan(t testing.TB, res result) {
	t.Helper()
	texts := []string{qtExportPass, qtNewPass, qtExportName, "qt-private-export", r.folder, r.file}
	secretWindows := qyWindows(qtSecret(t, r.plain.File), nil)
	var exportWindows [][]byte
	for i := 0; i+16 <= len(r.key.File); i += 4 {
		if w := r.key.File[i : i+16]; !printable(w) {
			exportWindows = append(exportWindows, w)
		}
	}
	look := func(where string, data []byte, nameOnly, certificate bool) {
		for _, s := range texts {
			if bytes.Contains(data, []byte(s)) {
				t.Errorf("%s holds %q", where, s)
			}
		}
		if nameOnly {
			return
		}
		windows := secretWindows
		if !certificate {
			windows = append(slices.Clone(secretWindows), exportWindows...)
		}
		for _, w := range windows {
			if bytes.Contains(data, w) {
				t.Errorf("%s holds a window of the secret or of the exported file: %x", where, w[:min(len(w), 8)])
				break
			}
		}
	}
	look("standard output", []byte(res.stdout), false, false)
	look("standard error", []byte(res.stderr), false, false)
	for i, s := range r.screens {
		look("the screen "+strconv.Itoa(i), []byte(s.screen.String()), false, false)
	}
	for _, root := range []string{r.bundle, r.keys} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			look("the name "+filepath.Base(root)+"/"+rel, []byte(rel), true, false)
			if d.Type().IsRegular() {
				b, rerr := os.ReadFile(p)
				if rerr != nil {
					return rerr
				}
				cert := strings.HasPrefix(filepath.ToSlash(rel), "trust/")
				look(filepath.Base(root)+"/"+rel, b, false, cert)
			}
			return nil
		})
		if err != nil {
			t.Errorf("the scan of %s: %v", root, err)
		}
	}
}

// qtState is what a run may change: the bundle, the key directory and the folder of the export, and the export itself
// down to its modification time.
type qtState struct {
	bundle, keys, folder []string
	exportMode           fs.FileMode
	exportTime           time.Time
	exportBytes          []byte
}

func (r *qtRig) take(t testing.TB) qtState {
	t.Helper()
	st := qtState{bundle: crqSnapshot(t, r.bundle), keys: crqSnapshot(t, r.keys), folder: crqSnapshot(t, r.folder)}
	fi, err := os.Lstat(r.file)
	if err != nil {
		t.Fatal(err)
	}
	st.exportMode, st.exportTime = fi.Mode(), fi.ModTime()
	if st.exportBytes, err = os.ReadFile(r.file); err != nil {
		t.Fatal(err)
	}
	return st
}

// same fails the test when anything that a run may change is not as it was.
func (r *qtRig) same(t testing.TB, what string, before qtState) {
	t.Helper()
	after := r.take(t)
	crqSame(t, what+": the bundle", before.bundle, after.bundle)
	crqSame(t, what+": the key directory", before.keys, after.keys)
	crqSame(t, what+": the folder of the export", before.folder, after.folder)
	r.exportUntouched(t, what, before)
}

// exportUntouched fails the test when the exported file is not the same bytes, mode and time as before.
func (r *qtRig) exportUntouched(t testing.TB, what string, before qtState) {
	t.Helper()
	after := r.take(t)
	if !bytes.Equal(before.exportBytes, after.exportBytes) || before.exportMode != after.exportMode || !before.exportTime.Equal(after.exportTime) {
		t.Errorf("%s: the exported file was touched", what)
	}
}

// qtFiles lists the regular files under dir, as slash paths, sorted.
func qtFiles(t testing.TB, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// qtCopy copies the tree src into the new folder dst, with the modes of the files.
func qtCopy(t testing.TB, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// ---- descriptors ----

// qtFD is a descriptor that a test gives to the command with --passphrase-fd. The command closes it; the test finds out whether
// it did, by what the descriptor number is now.
type qtFD struct {
	t     testing.TB
	n     int
	dev   uint64
	ino   uint64
	total int // the bytes it holds at the start
	w     *os.File
	file  bool
}

func qtStat(fd int) (unix.Stat_t, bool) {
	var st unix.Stat_t
	return st, unix.Fstat(fd, &st) == nil
}

func qtAdopt(t testing.TB, fd int, total int, w *os.File, file bool) *qtFD {
	t.Helper()
	st, ok := qtStat(fd)
	if !ok {
		t.Fatal("the descriptor of the test is not open")
	}
	f := &qtFD{t: t, n: fd, dev: uint64(st.Dev), ino: st.Ino, total: total, w: w, file: file}
	t.Cleanup(f.release)
	return f
}

// qtPipeFD makes a pipe that holds data and returns a descriptor number that the command may close. With open the writing end stays
// open, so that the pipe gives no end of input.
func qtPipeFD(t testing.TB, open bool, data string) *qtFD {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(data); err != nil {
		t.Fatal(err)
	}
	n, err := unix.FcntlInt(r.Fd(), unix.F_DUPFD_CLOEXEC, 100)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	if !open {
		_ = w.Close()
		w = nil
	}
	return qtAdopt(t, n, len(data), w, false)
}

// qtLines is the text of lines, each ended by a line feed.
func qtLines(lines ...string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// qtFileFD makes a file with the mode that holds data, opens it for reading and returns the descriptor.
func qtFileFD(t testing.TB, mode os.FileMode, data string) *qtFD {
	t.Helper()
	p := filepath.Join(t.TempDir(), "passphrases")
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	n, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 100)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	return qtAdopt(t, n, len(data), nil, true)
}

func (f *qtFD) arg() string { return strconv.Itoa(f.n) }

// open reports whether the descriptor number is still the one that the test made.
func (f *qtFD) open() bool {
	st, ok := qtStat(f.n)
	return ok && uint64(st.Dev) == f.dev && st.Ino == f.ino
}

// consumed is how many bytes of what it held were read.
func (f *qtFD) consumed() int {
	if !f.open() {
		f.t.Fatal("consumed asked of a descriptor that is not open")
	}
	if f.file {
		off, err := unix.Seek(f.n, 0, 1)
		if err != nil {
			f.t.Fatal(err)
		}
		return int(off)
	}
	n, err := unix.IoctlGetInt(f.n, unix.TIOCINQ)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.total - n
}

// release closes what is still open; it is safe to call twice.
func (f *qtFD) release() {
	if f.open() {
		_ = unix.Close(f.n)
	}
	if f.w != nil {
		_ = f.w.Close()
		f.w = nil
	}
}

// qtOpenFDs lists the descriptors of this process by number and target, without the one that the listing itself holds.
func qtOpenFDs(t testing.TB) []string {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc/self/fd: %v", err)
	}
	var out []string
	for _, e := range ents {
		target, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil || strings.HasPrefix(target, "/proc/") && strings.HasSuffix(target, "/fd") {
			continue
		}
		out = append(out, e.Name()+" "+target)
	}
	slices.Sort(out)
	return out
}

// qtLeaks says which descriptors are open now that were not before, and which were open before and are not now.
func qtLeaks(before, after []string) (added, gone []string) {
	for _, a := range after {
		if !slices.Contains(before, a) {
			added = append(added, a)
		}
	}
	for _, b := range before {
		if !slices.Contains(after, b) {
			gone = append(gone, b)
		}
	}
	return added, gone
}

// qtWarm makes the runtime open what it opens on first use, so that the list of descriptors is steady.
var qtWarm sync.Once

func qtWarmUp(t testing.TB) {
	qtWarm.Do(func() {
		d := t.TempDir()
		f, err := os.Create(filepath.Join(d, "x"))
		if err == nil {
			_, _ = f.WriteString("x")
			_ = f.Close()
		}
		r, w, err := os.Pipe()
		if err == nil {
			_ = w.Close()
			_ = r.Close()
		}
		_ = qtDo(t, nil, "--dir", d, "apply", "--plan-only")
	})
}

// ---- the pseudo-terminal ----

// qtPty is a pseudo-terminal: the master is the person's keyboard and screen, the slave is standard input of the command. The screen
// holds everything that the terminal wrote to the master, which is what the person sees, the echo of what was typed included.
type qtPty struct {
	master, slave *os.File
	screen        qtLocked
}

func qtNewPty(t testing.TB) *qtPty {
	t.Helper()
	m, s := qtOpenPty(t)
	p := &qtPty{master: m, slave: s}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := m.Read(buf)
			if n > 0 {
				_, _ = p.screen.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return p
}

// echo reports whether the echo of the terminal is on.
func (p *qtPty) echo(t testing.TB) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(p.slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ECHO != 0
}

// settings are the flags of the terminal, which a prompt must put back as they were.
func (p *qtPty) settings(t testing.TB) unix.Termios {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(p.slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return *tio
}

// qtStep is what the person does when a question is on the screen: types a line, or does something else.
type qtStep struct {
	ask  string // the words that the question holds, the next time they appear on standard error
	send string // typed with a line feed
	raw  string // written as it is, with no line feed
	do   func() // run instead of typing
}

// person plays the person: for each step it waits until stderr holds the question (looking only at what came after the
// previous question) and then types the line. The returned function stops the person and says how many steps were done.
func (p *qtPty) person(t testing.TB, stderr *qtLocked, steps ...qtStep) (finish func() int) {
	t.Helper()
	stop := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		at, n := 0, 0
		defer func() { done <- n }()
		for _, s := range steps {
			for {
				text := stderr.String()
				if i := strings.Index(text[at:], s.ask); i >= 0 {
					at += i + len(s.ask)
					break
				}
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
			if s.do != nil {
				s.do()
			} else if s.raw != "" {
				if _, err := p.master.WriteString(s.raw); err != nil {
					return
				}
			} else if _, err := p.master.WriteString(s.send + "\n"); err != nil {
				return
			}
			n++
		}
	}()
	return func() int {
		close(stop)
		return <-done
	}
}

// ---- small helpers of the checks ----

// qtJSON runs the command with --output json and returns the object.
func qtObject(t testing.TB, res result) map[string]any { return apObject(t, res.stdout) }

// qtAddedFiles lists the files that are in the folder now and were not in the listing before.
func qtAddedFiles(before, after []string) []string {
	var out []string
	for _, a := range after {
		if !slices.Contains(before, a) {
			out = append(out, a)
		}
	}
	return out
}

var _ = syscall.EINVAL

// qtSecret is the secret scalar of the primary of an exported file that is not protected.
func qtSecret(t testing.TB, file []byte) []byte {
	t.Helper()
	pkt, err := packet.Read(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	pk, ok := pkt.(*packet.PrivateKey)
	if !ok || pk.Encrypted {
		t.Fatalf("the first packet is %T", pkt)
	}
	switch d := pk.PrivateKey.(type) {
	case *ecdsa.PrivateKey:
		return d.D.Bytes()
	case *eddsa.PrivateKey:
		return d.D
	case *rsa.PrivateKey:
		return d.D.Bytes()
	}
	t.Fatalf("the secret is %T", pk.PrivateKey)
	return nil
}

// qtOpenPty makes a pseudo-terminal; a system without one skips the test.
func qtOpenPty(t testing.TB) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0)
	}
	if err != nil {
		_ = m.Close()
		t.Skipf("the pseudo-terminal cannot be unlocked: %v", err)
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = m.Close()
		t.Skipf("the slave cannot be opened: %v", err)
	}
	t.Cleanup(func() { _ = s.Close(); _ = m.Close() })
	return m, s
}

// drain waits until everything that the terminal wrote before this call is on the screen: it writes a mark to the slave and waits for it
// on the master, and the order of a terminal is the order of its writes.
func (p *qtPty) drain(t testing.TB) {
	t.Helper()
	const mark = "qt-drained"
	if _, err := p.slave.WriteString(mark); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2000 && !strings.Contains(p.screen.String(), mark); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(p.screen.String(), mark) {
		t.Fatal("the screen was not drained")
	}
}

// renew gives the rig a new bundle and a new key directory for the same export, so that a second run of the same plan can be made.
func (r *qtRig) renew(t testing.TB) {
	t.Helper()
	r.bundle = qtBundle(t, r.plain.Fingerprint)
	r.keys = apKeys(t)
}

// atTerminal runs the direct form at a pseudo-terminal, with a person who does the steps, and returns the result, the terminal and how
// many steps the person did. The screen is searched for the secrets once everything is on it.
func (r *qtRig) atTerminal(t testing.TB, steps []qtStep, args ...string) (result, *qtPty, int) {
	t.Helper()
	p := qtNewPty(t)
	r.screens = append(r.screens, p)
	call := qtNewCall()
	call.Stdin, call.StdinIsTerminal = p.slave, true
	finish := p.person(t, call.Stderr, steps...)
	res := qtDo(t, call, append([]string{"--dir", r.bundle, "apply", "--import", r.file, "--key-dir", r.keys}, args...)...)
	done := finish()
	p.drain(t)
	r.scan(t, res)
	return res, p, done
}

// qtRecorder is a testing.TB that records what the checks of a test report instead of failing: it shows that a check can fail.
type qtRecorder struct {
	testing.TB
	errs []string
}

func (r *qtRecorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}
func (r *qtRecorder) Helper() {}
