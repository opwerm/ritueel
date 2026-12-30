//go:build unix

package places

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// person is a home folder, and a system with its own list of disks.
type person struct {
	*Finder
	t          *testing.T
	home, root string
	mounts     []string
}

func newPerson(t *testing.T) *person {
	t.Helper()
	home, root := t.TempDir(), t.TempDir()
	env := map[string]string{"HOME": home}
	p := &person{t: t, home: home, root: root, Finder: New(func(name string) string { return env[name] })}
	p.Finder.root = root
	return p
}

func (p *person) folder(parts ...string) string {
	p.t.Helper()
	path := filepath.Join(parts...)
	if err := os.MkdirAll(path, 0o755); err != nil {
		p.t.Fatal(err)
	}
	return path
}

func (p *person) file(path, text string) {
	p.t.Helper()
	p.folder(filepath.Dir(path))
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		p.t.Fatal(err)
	}
}

func (p *person) link(to, path string) {
	p.t.Helper()
	p.folder(filepath.Dir(path))
	if err := os.Symlink(to, path); err != nil {
		p.t.Fatal(err)
	}
}

// disk puts a disk into the made-up system. to is where its folder of the kernel is.
func (p *person) disk(device, name, to string) {
	p.t.Helper()
	p.folder(p.root, "sys/devices", to)
	p.link("../../devices/"+to, filepath.Join(p.root, "sys/dev/block", device))
	p.link("../../devices/"+to, filepath.Join(p.root, "sys/class/block", name))
}

// mount writes one more line in the list of the kernel.
func (p *person) mount(device, at, kind, source string) {
	p.t.Helper()
	at = strings.NewReplacer(`\`, `\134`, " ", `\040`).Replace(at)
	p.mounts = append(p.mounts, fmt.Sprintf("36 35 %s / %s rw,noatime master:1 - %s %s rw\n", device, at, kind, source))
	p.file(filepath.Join(p.root, "proc/self/mountinfo"), strings.Join(p.mounts, ""))
}

func (p *person) kinds() string {
	p.t.Helper()
	all, err := p.Places()
	if err != nil {
		p.t.Fatal(err)
	}
	var out []string
	for _, at := range all {
		out = append(out, string(at.Kind)+" "+at.Name)
	}
	return strings.Join(out, ", ")
}

func (p *person) names(place string, way ...string) string {
	p.t.Helper()
	l, err := p.List(place, way)
	if err != nil {
		p.t.Fatal(err)
	}
	return text(l)
}

func text(l Listing) string {
	var out []string
	for _, e := range l.Entries {
		name := e.Name
		if e.Folder {
			name += "/"
		}
		out = append(out, name)
	}
	return strings.Join(out, " ")
}

const (
	stickInUSB = "pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host6/target6:0:0/6:0:0:0/block/sda/sda1"
	diskInside = "pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sdb/sdb1"
)

func TestTheUsualFoldersAreThoseOfTheDesktop(t *testing.T) {
	p := newPerson(t)
	if got := p.kinds(); got != "home "+filepath.Base(p.home) {
		t.Errorf("an empty home has %s", got)
	}
	p.folder(p.home, "Desktop")
	p.folder(p.home, "Documents")
	p.folder(p.home, "Downloads")
	want := "desktop Desktop, documents Documents, downloads Downloads, home " + filepath.Base(p.home)
	if got := p.kinds(); got != want {
		t.Errorf("the places are %s", got)
	}

	other := p.folder(t.TempDir(), "Papers")
	p.folder(p.home, `Bureau "x"`)
	p.file(filepath.Join(p.home, ".config/user-dirs.dirs"), "# made by the desktop\nXDG_DESKTOP_DIR=\"$HOME/Bureau \\\"x\\\"\"\n"+
		"XDG_DOCUMENTS_DIR=\""+other+"\"\nXDG_DOWNLOAD_DIR=\"$HOME/\"\nXDG_MUSIC_DIR=\"$HOME/Music\"\n")
	if got := p.kinds(); got != `desktop Bureau "x", documents Papers, home `+filepath.Base(p.home) {
		t.Errorf("the places are %s", got)
	}
	p.file(filepath.Join(p.home, ".config/user-dirs.dirs"), "XDG_DESKTOP_DIR=\"$HOMELESS/x\"\nXDG_DOCUMENTS_DIR=\"Documents\"\nXDG_DOWNLOAD_DIR=$(touch x)\n")
	if got := p.kinds(); got != want {
		t.Errorf("with a strange file the places are %s", got)
	}
}

func TestWithoutAHomeThereIsNoUsualFolder(t *testing.T) {
	for _, home := range []string{"", "relative", "/no/such/home"} {
		f := New(func(string) string { return home })
		f.root = t.TempDir()
		if all, err := f.Places(); len(all) != 0 || err != nil {
			t.Errorf("the home %q gives %v, %v", home, all, err)
		}
	}
}

func TestADiskOfThePersonIsAPlace(t *testing.T) {
	p := newPerson(t)
	media := p.t.TempDir() // The folders of a test do not stand in /media.
	byDesktopBefore := byDesktop
	byDesktop = []string{media + "/"}
	t.Cleanup(func() { byDesktop = byDesktopBefore })

	p.disk("8:1", "sda1", stickInUSB)
	p.disk("8:17", "sdb1", diskInside)
	p.disk("252:3", "dm-3", "virtual/block/dm-3")
	p.disk("252:4", "dm-4", "virtual/block/dm-4")
	p.folder(p.root, "sys/devices/virtual/block/dm-3/slaves/sda1")
	p.folder(p.root, "sys/devices/virtual/block/dm-4/slaves/dm-4") // One that stands on itself.
	p.file(filepath.Join(p.root, "dev/sda1"), "")

	p.mount("8:2", p.folder(media, "SYSTEM"), "ext4", "/dev/nowhere")
	p.mount("8:17", p.folder(media, "BACKUP"), "ext4", "/dev/sdb1")
	p.mount("8:1", p.folder(media, "MY STICK"), "vfat", "/dev/sda1")
	p.mount("252:3", p.folder(media, "LOCKED"), "ext4", "/dev/mapper/x")
	p.mount("252:4", p.folder(media, "ROUND"), "ext4", "/dev/mapper/y")
	p.mount("0:52", p.folder(media, "BTRFS"), "btrfs", "/dev/sda1")
	p.mount("0:60", p.folder(media, "SHARE"), "nfs4", "server:/share")
	p.mount("8:1", p.folder(media, "bad\x01name"), "vfat", "/dev/sda1")
	p.mount("8:1", p.folder(media, "gpj.\u202eexe"), "vfat", "/dev/sda1")
	p.mount("8:1", filepath.Join(media, "GONE"), "vfat", "/dev/sda1")
	p.mount("8:1", p.folder(p.home, "elsewhere"), "vfat", "/dev/sda1")
	p.mounts = append(p.mounts, "a line of another form\n", "1 2 3 - 4\n")
	p.mount("8:1", p.folder(media, "MY STICK"), "vfat", "/dev/sda1")

	want := "stick MY STICK, stick LOCKED, stick BTRFS, disk BACKUP, disk ROUND, home " + filepath.Base(p.home)
	if got := p.kinds(); got != want {
		t.Errorf("the places are %s, want %s", got, want)
	}

	// A stick that is gone is no place any more.
	stick := filepath.Join(media, "MY STICK")
	p.file(filepath.Join(stick, "key.asc"), "x")
	if got := p.names(stick); got != "key.asc" {
		t.Errorf("the stick has %q", got)
	}
	p.mounts = nil
	p.mount("8:17", filepath.Join(media, "BACKUP"), "ext4", "/dev/sdb1")
	if _, err := p.List(stick, nil); !errors.Is(err, ErrGone) {
		t.Errorf("the stick that is gone gives %v", err)
	}
	if _, _, err := p.Path(stick, []string{"key.asc"}); !errors.Is(err, ErrGone) {
		t.Errorf("a file of the stick that is gone gives %v", err)
	}
}

func TestAListOfDisksThatCannotBeReadIsSaid(t *testing.T) {
	p := newPerson(t)
	p.folder(p.root, "proc/self/mountinfo") // A folder in its place.
	all, err := p.Places()
	if err == nil || len(all) != 1 || all[0].Kind != Home {
		t.Errorf("the places are %v, %v", all, err)
	}
	if _, err := p.List(p.home, nil); err != nil {
		t.Errorf("the home folder gives %v", err)
	}
}

func TestAListHasNamesOnly(t *testing.T) {
	p := newPerson(t)
	p.file(filepath.Join(p.home, "b.asc"), "the secret of the file")
	p.file(filepath.Join(p.home, "A.asc"), "x")
	p.file(filepath.Join(p.home, "é.txt"), "x")
	p.folder(p.home, "keys", "old")
	p.folder(p.home, "Work")
	p.file(filepath.Join(p.home, ".netrc"), "x")
	p.folder(p.home, ".gnupg")
	p.link("keys", filepath.Join(p.home, "to-keys"))
	p.link("/etc", filepath.Join(p.home, "to-etc"))
	p.file(filepath.Join(p.home, "bad\xffname"), "x")
	p.file(filepath.Join(p.home, "two\nlines"), "x")
	if err := syscall.Mkfifo(filepath.Join(p.home, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := p.List(p.home, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := text(l); got != "keys/ Work/ A.asc b.asc é.txt" || l.NotShown != 5 || l.More {
		t.Errorf("the home folder has %q, %d not shown, more: %v", got, l.NotShown, l.More)
	}
	if got := p.names(p.home, "keys"); got != "old/" {
		t.Errorf("keys has %q", got)
	}
	out, err := json.Marshal(l)
	if err != nil || strings.Contains(string(out), "secret") || !strings.HasPrefix(string(out), `{"entries":[{"name":"keys","folder":true},`) {
		t.Errorf("the list is written as %s, %v", out, err)
	}
	empty, err := p.List(p.home, []string{"keys", "old"})
	if out, _ := json.Marshal(empty); err != nil || string(out) != `{"entries":[],"notShown":0,"more":false}` {
		t.Errorf("an empty folder is written as %s, %v", out, err)
	}
}

func TestNothingOutsideThePlaceIsReached(t *testing.T) {
	p := newPerson(t)
	outside := t.TempDir()
	p.file(filepath.Join(outside, "secret.txt"), "x")
	p.file(filepath.Join(p.home, "keys/a.asc"), "x")
	p.file(filepath.Join(p.home, ".gnupg/x"), "x")
	p.link(outside, filepath.Join(p.home, "out"))
	p.link("keys", filepath.Join(p.home, "in"))
	p.link("../keys/a.asc", filepath.Join(p.home, "keys2/a.asc"))
	if err := syscall.Mkfifo(filepath.Join(p.home, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, way := range [][]string{
		{"out"}, {"in"}, {"in", "a.asc"}, {".gnupg"}, {".gnupg", "x"}, {".."}, {"keys", ".."}, {"."}, {""}, {"keys/a.asc"}, {"/etc"},
		{"../" + filepath.Base(outside)}, {"keys\x00"}, {"pipe"}, {"keys2", "a.asc"}, slices.Repeat([]string{"keys"}, MaxDepth+2),
	} {
		if l, err := p.List(p.home, way); !errors.Is(err, ErrNotAllowed) && !errors.Is(err, ErrGone) {
			t.Errorf("the list of %q is %v, %v", way, l, err)
		}
		if path, _, err := p.Path(p.home, way); !errors.Is(err, ErrNotAllowed) || path != "" {
			t.Errorf("the path of %q is %q, %v", way, path, err)
		}
	}
	for _, place := range []string{outside, "/", "", "/etc", p.home + "/", p.home + "/keys", filepath.Dir(p.home)} {
		if _, err := p.List(place, nil); !errors.Is(err, ErrGone) {
			t.Errorf("the place %q gives %v", place, err)
		}
	}
	if _, err := p.List(p.home, []string{"keys", "a.asc"}); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("the list of a file gives %v", err)
	}
}

func TestTheUsualFolderMayBeALinkItself(t *testing.T) {
	p := newPerson(t)
	other := t.TempDir()
	p.file(filepath.Join(other, "paper.txt"), "x")
	p.link(other, filepath.Join(p.home, "Documents"))
	if got := p.names(filepath.Join(p.home, "Documents")); got != "paper.txt" {
		t.Errorf("Documents has %q", got)
	}
}

func TestThePathOfAChoice(t *testing.T) {
	p := newPerson(t)
	p.file(filepath.Join(p.home, "keys/old/key.asc"), "x")
	for _, c := range []struct {
		way    []string
		folder bool
	}{{nil, true}, {[]string{"keys"}, true}, {[]string{"keys", "old", "key.asc"}, false}} {
		path, folder, err := p.Path(p.home, c.way)
		if want := filepath.Join(append([]string{p.home}, c.way...)...); path != want || folder != c.folder || err != nil {
			t.Errorf("the path of %q is %q, %v, %v", c.way, path, folder, err)
		}
	}
	if _, _, err := p.Path(p.home, []string{"keys", "none"}); !errors.Is(err, ErrGone) {
		t.Errorf("a name that is not there gives %v", err)
	}
}

func TestAnErrorDoesNotSayThePath(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read every folder")
	}
	p := newPerson(t)
	closed := p.folder(p.home, "closed")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	_, err := p.List(p.home, []string{"closed"})
	if err == nil || strings.Contains(err.Error(), "closed") || strings.Contains(err.Error(), p.home) || !errors.Is(err, os.ErrPermission) {
		t.Errorf("a closed folder gives %v", err)
	}
}

func TestALargeFolderIsCut(t *testing.T) {
	p := newPerson(t)
	for i := range MaxEntries + 5 {
		p.file(filepath.Join(p.home, fmt.Sprintf("file-%05d", i)), "")
	}
	l, err := p.List(p.home, nil)
	if err != nil || len(l.Entries) != MaxEntries || !l.More || l.Entries[0].Name != "file-00000" || l.Entries[MaxEntries-1].Name != "file-00999" {
		t.Errorf("%d names, more: %v, %v", len(l.Entries), l.More, err)
	}
}
