package browser

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/window/devtools"
)

// put writes a file of a test, with the folders above it.
func put(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func refused(t *testing.T, err error, says string) {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) || !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "command line") {
		t.Errorf("the refusal is %v, and should say %q", err, says)
	}
}

func TestFindTakesOnlyAProgramThatNobodyElseCouldChange(t *testing.T) {
	const place, elf = "/opt/example/browser", "\x7fELF and more"
	for name, c := range map[string]struct {
		do   func(t *testing.T, root string)
		says string
	}{
		"a program":         {func(t *testing.T, root string) { put(t, root+place, elf, 0o755) }, ""},
		"nothing":           {func(*testing.T, string) {}, "neither Google Chrome nor Chromium"},
		"a snap":            {func(t *testing.T, root string) { put(t, root+"/snap/bin/chromium", "", 0o755) }, "as a snap"},
		"a flatpak":         {func(t *testing.T, root string) { put(t, root+"/flatpak/chromium", "", 0o755) }, "as a flatpak"},
		"a script":          {func(t *testing.T, root string) { put(t, root+place, "#!/bin/sh\n", 0o755) }, "script"},
		"no program":        {func(t *testing.T, root string) { put(t, root+place, elf, 0o644) }, "may not be started"},
		"an open file":      {func(t *testing.T, root string) { put(t, root+place, elf, 0o775) }, "written by others"},
		"a file with setid": {func(t *testing.T, root string) { put(t, root+place, elf, 0o755|os.ModeSetgid) }, "rights of its owner"},
		"an open folder": {func(t *testing.T, root string) {
			put(t, root+place, elf, 0o755)
			if err := os.Chmod(root+"/opt/example", 0o777); err != nil {
				t.Fatal(err)
			}
		}, "/opt/example can be written by others"},
		"a link": {func(t *testing.T, root string) {
			put(t, root+"/opt/example/other", elf, 0o755)
			if err := os.Symlink("other", root+place); err != nil {
				t.Fatal(err)
			}
		}, "is a link"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0o755); err != nil {
				t.Fatal(err)
			}
			f := finder{
				root: root, owner: uint32(os.Getuid()), places: []string{"/usr/none", place},
				snaps: []string{"/snap/bin/chromium"}, flatpaks: []string{"/flatpak/chromium"},
			}
			c.do(t, root)
			got, err := f.find()
			if c.says == "" {
				if err != nil || got != root+place {
					t.Errorf("found %q, %v", got, err)
				}
				f.owner++
				_, err = f.find()
				refused(t, err, "does not belong to root")
				return
			}
			refused(t, err, c.says)
		})
	}
}

func TestSweepDeletesOnlyTheFoldersOfRunsThatDied(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	living, err := newFolder(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = living.remove() }()
	dead, err := newFolder(base)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dead.profile(), "Default", "x"), "x", 0o400)
	_ = dead.mark.Close() // The lock goes with the process that held it.

	stranger := func(name string) string {
		path := filepath.Join(base, name)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	noMark := stranger(folderPrefix + "no-mark")
	otherMark := stranger(folderPrefix + "other-mark")
	put(t, filepath.Join(otherMark, markName), "something else", 0o600)
	otherName := stranger("another-program")
	put(t, filepath.Join(otherName, markName), markText, 0o600)
	open := stranger(folderPrefix + "open")
	put(t, filepath.Join(open, markName), markText, 0o600)
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	linked := stranger(folderPrefix + "linked")
	if err := os.Symlink(filepath.Join(otherName, markName), filepath.Join(linked, markName)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, folderPrefix+"link")
	if err := os.Symlink(otherName, link); err != nil {
		t.Fatal(err)
	}

	if err := sweep(base); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dead.path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder of the dead run: %v", err)
	}
	for _, path := range []string{living.path, noMark, otherMark, otherName, open, linked, link} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("a folder that is not of a dead run is gone: %v", err)
		}
	}
}

func TestTheBaseMustBeClosedAndInMemory(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	refused(t, checkBase(base), "others can open it")
	refused(t, checkBase(filepath.Join(base, "none")), "cannot be used")
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(base, &st); err != nil {
		t.Fatal(err)
	}
	if st.Type == unix.TMPFS_MAGIC {
		t.Skip("the temporary folder of this computer is in memory")
	}
	refused(t, checkBase(base), "is not in memory")
}

func TestTheEnvironmentIsSmall(t *testing.T) {
	mine := map[string]string{
		"HOME": "/home/user", "PATH": "/home/user/bin", "LD_PRELOAD": "/tmp/x.so", "SSH_AUTH_SOCK": "/run/x", "GTK_MODULES": "x",
		"LANG": "nl_NL.UTF-8", "LC_ALL": "x y\nz", "XDG_RUNTIME_DIR": "/run/user/1000", "WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0",
	}
	getenv := func(name string) string { return mine[name] }
	got := environ(getenv, true)
	slices.Sort(got)
	if want := []string{"LANG=nl_NL.UTF-8", "PATH=/usr/bin:/bin", "XDG_RUNTIME_DIR=/run/user/1000"}; !slices.Equal(got, want) {
		t.Errorf("without a window: %q", got)
	}
	got = environ(getenv, false)
	slices.Sort(got)
	if want := []string{"DISPLAY=:0", "LANG=nl_NL.UTF-8", "PATH=/usr/bin:/bin", "WAYLAND_DISPLAY=wayland-0", "XDG_RUNTIME_DIR=/run/user/1000"}; !slices.Equal(got, want) {
		t.Errorf("with a window: %q", got)
	}
}

// fakeSystem is a computer of a test: one process, with its files in proc and its control group.
func fakeSystem(t *testing.T, group string) (guard, Process, string) {
	t.Helper()
	root := t.TempDir()
	put(t, root+"/proc/swaps", "Filename\tType\tSize\n/swapfile file 1\n", 0o600)
	put(t, root+"/proc/meminfo", "MemTotal: 1 kB\nSwapTotal:  1024 kB\n", 0o600)
	put(t, root+"/proc/42/stat", "42 (chrome (x) y) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0", 0o600)
	put(t, root+"/proc/42/limits", "Limit Soft Hard Units\nMax core file size        0                    0                    bytes\n", 0o600)
	put(t, root+"/proc/42/cgroup", "0::"+group+"\n", 0o600)
	put(t, root+"/groups"+group+"/memory.swap.max", "max\n", 0o600)
	put(t, root+"/groups"+group+"/memory.swap.current", "0\n", 0o600)
	put(t, root+"/proc/core_pattern", "core\n", 0o600)
	g := guard{
		memory: root + "/proc", proc: root + "/proc", cgroups: root + "/groups", pattern: root + "/proc/core_pattern",
		unified: func(string) error { return nil },
		limit:   func(context.Context, string) error { return errors.New("no systemd") },
	}
	return g, Process{PID: 42, started: 777, parent: 1}, root
}

func TestProtectOnAComputerWithSwap(t *testing.T) {
	const own = "/user.slice/app.slice/app-com.google.Chrome-42.scope"
	check := func(t *testing.T, g guard, p Process, says string) {
		t.Helper()
		err := g.protect(t.Context(), []Process{p})
		if (says == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), says)) {
			t.Errorf("the judgement is %v, and should say %q", err, says)
		}
	}
	t.Run("the limit is set on the group of the browser", func(t *testing.T) {
		g, p, root := fakeSystem(t, own)
		var units []string
		g.limit = func(_ context.Context, unit string) error {
			units = append(units, unit)
			return os.WriteFile(root+"/groups"+own+"/memory.swap.max", []byte("0\n"), 0o600)
		}
		check(t, g, p, "")
		check(t, g, p, "")
		if !slices.Equal(units, []string{"app-com.google.Chrome-42.scope"}) {
			t.Errorf("the limit was set on %q", units)
		}
	})
	t.Run("systemd does not set it", func(t *testing.T) {
		g, p, _ := fakeSystem(t, own)
		check(t, g, p, "systemd did not switch it off")
	})
	t.Run("systemd says yes and nothing changes", func(t *testing.T) {
		g, p, _ := fakeSystem(t, own)
		g.limit = func(context.Context, string) error { return nil }
		check(t, g, p, "has no limit")
	})
	for _, group := range []string{"/user.slice/app.slice/app-org.example.Terminal-41.scope", "/user.slice/session-2.scope"} {
		t.Run("the group of another program is left alone "+filepath.Base(group), func(t *testing.T) {
			g, p, _ := fakeSystem(t, group)
			g.limit = func(_ context.Context, unit string) error {
				t.Errorf("the limit was set on %s", unit)
				return nil
			}
			check(t, g, p, "has no limit")
		})
	}
	t.Run("a group above has the limit", func(t *testing.T) {
		g, p, root := fakeSystem(t, "/user.slice/session-2.scope")
		put(t, root+"/groups/user.slice/memory.swap.max", "0\n", 0o600)
		check(t, g, p, "")
	})
	t.Run("some of it is in swap already", func(t *testing.T) {
		g, p, root := fakeSystem(t, "/session-2.scope")
		put(t, root+"/groups/session-2.scope/memory.swap.max", "0\n", 0o600)
		put(t, root+"/groups/session-2.scope/memory.swap.current", "4096\n", 0o600)
		check(t, g, p, "in swap already")
	})
	t.Run("no group of version 2", func(t *testing.T) {
		g, p, _ := fakeSystem(t, own)
		g.unified = func(string) error { return errors.New("version 1") }
		check(t, g, p, "version 1")
	})
	t.Run("a group that cannot be told", func(t *testing.T) {
		g, p, root := fakeSystem(t, own)
		put(t, root+"/proc/42/cgroup", "3:memory:/x\n0::/y\n", 0o600)
		check(t, g, p, "cannot be told")
	})
	t.Run("a core file", func(t *testing.T) {
		g, p, root := fakeSystem(t, own)
		put(t, root+"/proc/42/limits", "Max core file size        0                    unlimited            bytes\n", 0o600)
		check(t, g, p, "write its memory to a file")
	})
	t.Run("no swap", func(t *testing.T) {
		g, p, root := fakeSystem(t, own)
		put(t, root+"/proc/swaps", "Filename\tType\tSize\n", 0o600)
		check(t, g, p, "this computer has swap") // The two files disagree.
		put(t, root+"/proc/meminfo", "SwapTotal:       0 kB\n", 0o600)
		check(t, g, p, "")
		if err := os.Remove(root + "/proc/swaps"); err != nil {
			t.Fatal(err)
		}
		check(t, g, p, "this computer has swap")
	})
	t.Run("a process that ended", func(t *testing.T) {
		g, p, _ := fakeSystem(t, "/session-2.scope")
		ended := Process{PID: 43, started: 1}
		other := Process{PID: 42, started: 1}
		if !g.runs(p) || g.runs(ended) || g.runs(other) {
			t.Error("the wrong process runs")
		}
	})
}

// A limit of 0 does not stop a kernel that gives the memory of a crashed program to another program.
func TestAKernelThatGivesCoreDumpsAwayIsRefused(t *testing.T) {
	const systemd = "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F"
	for pattern, says := range map[string]string{
		"core":             "",
		"/var/crash/%e.%p": "",
		"":                 "",
		systemd:            "",
		"|/lib/systemd/systemd-coredump %P %u %g %s %t 9223372036854775808 %h": "systemd-coredump",
		"|/lib/systemd/systemd-coredump %P %u %g %s %t %c %h":                  "",
		"|/usr/lib/systemd/systemd-coredump":                                   "systemd-coredump",
		"|/home/user/systemd-coredump %P %u %g %s %t %c %h":                    "/home/user/systemd-coredump",
		"|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E":   "/usr/share/apport/apport",
		"|":                  "sysctl kernel.core_pattern=core",
		"@/run/dumps.socket": "/run/dumps.socket",
	} {
		g, p, root := fakeSystem(t, "/session-2.scope")
		put(t, root+"/proc/swaps", "Filename\tType\tSize\n", 0o600)
		put(t, root+"/proc/meminfo", "SwapTotal:       0 kB\n", 0o600)
		put(t, g.pattern, pattern+"\n", 0o600)
		err := g.protect(t.Context(), []Process{p})
		if says == "" {
			if err != nil {
				t.Errorf("%q: %v", pattern, err)
			}
			continue
		}
		b, startErr := start(Options{Binary: "/usr/bin/true"}, t.TempDir(), nil, g)
		if b != nil {
			_ = b.Stop()
		}
		if err == nil || !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "sysctl kernel.core_pattern=core") {
			t.Errorf("%q: %v", pattern, err)
		}
		refused(t, startErr, says)
	}
	g, p, _ := fakeSystem(t, "/session-2.scope")
	if err := os.Remove(g.pattern); err != nil {
		t.Fatal(err)
	}
	if err := g.protect(t.Context(), []Process{p}); err == nil || !strings.Contains(err.Error(), "core dumps") {
		t.Errorf("a file that cannot be read: %v", err)
	}
}

func TestABrowserThatNeverStartedCanBeStopped(t *testing.T) {
	var b *Browser
	if err := b.Stop(); err != nil {
		t.Error(err)
	}
}

func TestKillEndsOnlyTheSameProcess(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	p, err := readProcess("/proc", cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	Process{PID: p.PID, started: p.started + 1}.kill() // The number was given to another process.
	select {
	case err := <-ended:
		t.Fatalf("another process was killed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	p.kill()
	if err := <-ended; err == nil {
		t.Error("the process ended by itself")
	}
	if p.alive() {
		t.Error("the process is still alive")
	}
}

// cannot skips a test that this computer cannot run. With RITUEEL_REQUIRE_WINDOW=1, which the recipe window-test sets, the
// test fails instead.
func cannot(t *testing.T, why error) {
	t.Helper()
	if os.Getenv("RITUEEL_REQUIRE_WINDOW") == "1" {
		t.Fatalf("RITUEEL_REQUIRE_WINDOW=1, and this computer cannot run the test: %v", why)
	}
	t.Skipf("this computer cannot run the test: %v", why)
}

// TestTheRealBrowserStaysOutOfSwap plays a computer with swap: the files that say so are of the test, and the control
// groups, systemd and the browser are real.
func TestTheRealBrowserStaysOutOfSwap(t *testing.T) {
	binary, err := Find(os.Getenv("HOME"))
	if err != nil {
		cannot(t, err)
	}
	environment := environ(os.Getenv, true)
	probe := exec.Command(systemdRun, "--user", "--scope", "--quiet", "--collect", "--property=MemorySwapMax=0", "--", "/usr/bin/true")
	probe.Env = environment
	if err := probe.Run(); err != nil {
		cannot(t, fmt.Errorf("systemd makes no control group for this user: %w", err))
	}
	played := t.TempDir()
	put(t, played+"/swaps", "Filename\tType\tSize\n/swapfile file 1\n", 0o600)
	put(t, played+"/meminfo", "SwapTotal: 1024 kB\n", 0o600)
	put(t, played+"/core_pattern", "core\n", 0o600)
	g := systemGuard(environment)
	g.memory, g.pattern = played, played+"/core_pattern"

	b, err := start(Options{Binary: binary, Address: "about:blank", Headless: true, Handler: func(devtools.Event) {}}, runtimeBase(), environment, g)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := b.Stop(); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(b.Folder()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the folder is still there: %v", err)
		}
	}()
	var version struct{ Product string }
	if err := b.Client().Call(t.Context(), "", "Browser.getVersion", nil, &version); err != nil {
		t.Fatal(err)
	}
	// The browser moves to its own group while it starts.
	first := Process{PID: b.PID()}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if group, _ := g.group(first); strings.HasSuffix(group, fmt.Sprintf("-%d.scope", b.PID())) {
			break
		}
	}
	if err := b.Protect(t.Context()); err != nil {
		t.Fatal(err)
	}
	all, err := b.Processes()
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string]int{}
	handlers := 0
	for _, p := range all {
		group, err := g.group(p)
		if err != nil {
			continue
		}
		groups[filepath.Base(group)]++
		if value, err := g.read(group, "memory.swap.max"); err != nil || value != "0" {
			t.Errorf("process %d is in %s with the limit %q, %v", p.PID, group, value, err)
		}
		if name, _ := os.ReadFile("/proc/" + strconv.Itoa(p.PID) + "/comm"); strings.HasPrefix(string(name), "chrome_crashpad") {
			handlers++
		}
	}
	t.Logf("%s: processes by group: %v", version.Product, groups)
	if handlers == 0 {
		t.Error("the crash handler was not found, so nobody watched it")
	}
	// A browser that makes no group of its own stays in the limited one, where it cannot swap either.
	if len(groups) == 1 {
		t.Log("the browser made no group of its own here, so the limit of such a group was not tried")
	}
}
