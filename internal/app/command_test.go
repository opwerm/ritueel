//go:build linux

package app_test

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/appcmd"
	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/places"
	"ritueel.id/ritueel/internal/window"
)

// The whole goal through the command `ritueel app`, with model cards and a made-up window. No window is opened, no reader is
// listed and no browser is started: the command gets all of them from the test.

// madeWindow is a window that the test closes, with the person of the kit behind its question page.
type madeWindow struct {
	window.Asker
	done  chan struct{}
	close func()
}

func (w *madeWindow) Done() <-chan struct{} { return w.done }
func (w *madeWindow) Close() error          { w.close(); return nil }

// disks are two sticks of the computer.
type disks struct{ sticks []string }

func (disks) Path(string, []string) (string, bool, error) { return "", false, places.ErrGone }

func (d disks) Places() (out []places.Place, err error) {
	for _, path := range d.sticks {
		out = append(out, places.Place{Kind: places.Stick, Name: filepath.Base(path), Path: path})
	}
	return out, nil
}

func (d disks) List(place string, _ []string) (places.Listing, error) {
	entries, err := os.ReadDir(place)
	if err != nil {
		return places.Listing{}, err
	}
	out := places.Listing{}
	for _, e := range entries {
		out.Entries = append(out.Entries, places.Entry{Name: e.Name(), Folder: e.IsDir()})
	}
	return out, nil
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestTheWholeGoalThroughTheCommand(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	r := app.NewCommandRig(t, home)
	var sticks []string
	for _, name := range []string{"Blue stick", "Red stick"} {
		path := filepath.Join(home, "sticks", name)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		sticks = append(sticks, path)
	}
	r.OldKey(sticks[0])

	opened := make(chan *madeWindow)
	programs := make(chan window.Program, 1)
	change := r.Change()
	computer := &appcmd.Computer{
		Page: func() (fs.FS, error) { return fstest.MapFS{"index.html": {Data: []byte("<p>")}}, nil },
		Open: func(_ context.Context, o window.Options) (appcmd.Window, error) {
			done := make(chan struct{})
			w := &madeWindow{Asker: r.Asker(), done: done, close: sync.OnceFunc(func() { close(done) })}
			programs <- o.Program
			opened <- w
			return w, nil
		},
		Readers: r.Readers(),
		Disks:   disks{sticks},
		Change:  &change,
	}
	var stderr buffer
	run := func(walk func()) {
		t.Helper()
		r.Forget()
		code := make(chan cli.ExitCode, 1)
		go func() {
			code <- cli.Run(context.Background(), []string{"app"}, cli.Env{
				Stderr: &stderr, Stdout: io.Discard, Now: r.Now, Home: home, App: computer,
				Harden: func(func(error)) error { return nil },
				Self: func() (buildinfo.Program, error) {
					return buildinfo.Program{Version: "v0.0.0-test", OSArch: "linux/amd64", SHA256: strings.Repeat("ab", 32)}, nil
				},
			})
		}()
		var w *madeWindow
		select {
		case w = <-opened:
		case c := <-code:
			t.Fatalf("the command ended with %d and opened no window: %s", c, stderr.String())
		}
		r.Drive(<-programs)
		walk()
		w.close()
		select {
		case c := <-code:
			if c != cli.ExitOK {
				t.Fatalf("the command ended with %d: %s", c, stderr.String())
			}
		case <-time.After(2 * time.Minute):
			t.Fatal("the command does not end when the window closes")
		}
	}

	// The window is closed after the old key was taken over. The next start finds the plan and goes on.
	run(func() {
		r.Walk(func(v app.View) bool { return v.Goal != nil && v.Goal.At > 3 }) // behind the yes of the adoption
	})
	plans, err := filepath.Glob(filepath.Join(home, ".local/share/ritueel/*/plan.json"))
	if err != nil || len(plans) != 1 {
		t.Fatalf("the unfinished plan is kept in one file: %v %v; %s", plans, err, stderr.String())
	}
	run(func() {
		r.Walk(r.Finished)
		r.Walk(func(v app.View) bool {
			return r.Finished(v) && len(v.Owners) == 1 && len(v.Owners[0].Groups) == 1
		})
	})
	if said := r.Said(); len(said) > 0 {
		t.Errorf("the run said %q", said)
	}
	r.Clean()
	if left, _ := filepath.Glob(filepath.Join(home, ".local/share/ritueel/*/plan.json")); len(left) != 0 {
		t.Error("the plan is finished and its file is still there")
	}
	// The next start knows the owner and the cards by their names.
	run(func() {
		v := r.Walk(func(app.View) bool { return true })
		var names []string
		for _, c := range v.Cards {
			if c.Name != "" { // a card that was not read yet has none
				names = append(names, c.Name)
			}
		}
		if len(v.Owners) != 1 || strings.Join(names, " ") != "root-a root-b day-a" {
			t.Errorf("the list has %d owners and the cards %q", len(v.Owners), names)
		}
	})
	text := stderr.String()
	if !strings.HasPrefix(text, "This version makes test keys on test cards only.") {
		t.Errorf("the first line does not say that it makes test keys only: %q", text)
	}
	list, err := os.ReadFile(filepath.Join(home, ".config/ritueel/list.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range r.Secrets() {
		if bytes.Contains(list, []byte(bad)) || strings.Contains(text, bad) {
			t.Error("a secret stands in the list or on the terminal")
		}
	}
	for _, n := range r.Serials() {
		if strings.Contains(text, strconv.Itoa(int(n))) {
			t.Error("a serial number stands on the terminal")
		}
	}
	if strings.Contains(text, home) {
		t.Errorf("a path stands on the terminal: %s", text)
	}
}
