package places

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Where a system puts the disks that a person plugs in. The last one is for a disk that was mounted by hand, and only a USB
// disk counts there.
const byHand = "/mnt"

var byDesktop = []string{"/run/media/", "/media/"}

// mount is one line of /proc/self/mountinfo.
type mount struct {
	device string // the two numbers of the device, such as 8:1
	at     string // the folder
	source string // for a disk its file in /dev
}

// disks lists the mounted disks of a person, the sticks first.
func (f *Finder) disks() ([]Place, error) {
	mounts, err := f.mounts()
	var sticks, others []Place
	for _, m := range mounts {
		desktop := slices.ContainsFunc(byDesktop, func(folder string) bool { return strings.HasPrefix(m.at, folder) })
		if !desktop && m.at != byHand && !strings.HasPrefix(m.at, byHand+"/") {
			continue
		}
		p := Place{Kind: Disk, Name: filepath.Base(m.at), Path: m.at}
		switch name := f.block(m); {
		case name == "": // A share of the network or a file system without a disk. It can make ritueel wait for ever.
		case f.onUSB(name, 0):
			p.Kind = Stick
			sticks = append(sticks, p)
		case desktop:
			others = append(others, p)
		}
	}
	return append(sticks, others...), err
}

// mounts reads the list of the kernel. A system without that list has no disks here.
func (f *Finder) mounts() ([]mount, error) {
	file, err := os.Open(f.root + "/proc/self/mountinfo")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("places: the list of disks cannot be read: %w", err)
	}
	defer func() { _ = file.Close() }()
	var all []mount
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		// 36 35 8:1 / /media/me/STICK rw,noatime master:1 - ext4 /dev/sda1 rw
		before, after, found := strings.Cut(lines.Text(), " - ")
		first, last := strings.Fields(before), strings.Fields(after)
		if !found || len(first) < 5 || len(last) < 2 {
			continue
		}
		all = append(all, mount{device: first[2], at: unescape(first[4]), source: unescape(last[1])})
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("places: the list of disks cannot be read: %w", err)
	}
	return all, nil
}

var octal = regexp.MustCompile(`\\[0-3][0-7]{2}`)

// unescape reads a path of mountinfo, where a space is \040.
func unescape(text string) string {
	return octal.ReplaceAllStringFunc(text, func(code string) string {
		n, _ := strconv.ParseUint(code[1:], 8, 8)
		return string([]byte{byte(n)})
	})
}

// block returns the name that the kernel gives to the disk of a mount, such as sda1, or nothing when there is no disk.
func (f *Finder) block(m mount) string {
	if to, err := os.Readlink(f.root + "/sys/dev/block/" + m.device); err == nil {
		return filepath.Base(to)
	}
	// Some file systems, btrfs among them, have a number that belongs to no disk.
	if !strings.HasPrefix(m.source, "/dev/") {
		return ""
	}
	file, err := filepath.EvalSymlinks(f.root + m.source)
	if err != nil {
		return ""
	}
	name := filepath.Base(file)
	if _, err := os.Lstat(f.root + "/sys/class/block/" + name); err != nil {
		return ""
	}
	return name
}

var usbPort = regexp.MustCompile(`/usb[0-9]+/`)

// onUSB reports whether a disk hangs on a USB port. A locked disk that was opened stands on another one, and that one counts.
func (f *Finder) onUSB(name string, depth int) bool {
	folder := f.root + "/sys/class/block/" + name
	if to, err := os.Readlink(folder); err != nil || usbPort.MatchString(to) {
		return err == nil
	}
	under, err := os.ReadDir(folder + "/slaves")
	return err == nil && depth < 4 && slices.ContainsFunc(under, func(e fs.DirEntry) bool { return f.onUSB(e.Name(), depth+1) })
}

// maxUserDirs is the most bytes of the file with the names of the usual folders.
const maxUserDirs = 64 << 10

var (
	userDir = regexp.MustCompile(`(?m)^[ \t]*XDG_(DESKTOP|DOCUMENTS|DOWNLOAD)_DIR[ \t]*=[ \t]*"((?:[^"\\\n]|\\.)*)"`)
	escaped = regexp.MustCompile(`\\(.)`)
)

// usual lists the usual folders of the person. A desktop writes their names, which depend on the language, to a file.
func (f *Finder) usual() []Place {
	home := f.getenv("HOME")
	if !filepath.IsAbs(home) {
		return nil
	}
	home = filepath.Clean(home)
	folders := map[string]string{}
	for name, folder := range map[string]string{"DESKTOP": "Desktop", "DOCUMENTS": "Documents", "DOWNLOAD": "Downloads"} {
		folders[name] = filepath.Join(home, folder)
	}
	config := f.getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(config) {
		config = filepath.Join(home, ".config")
	}
	for _, m := range userDir.FindAllStringSubmatch(readSmall(filepath.Join(config, "user-dirs.dirs")), -1) {
		path := escaped.ReplaceAllString(m[2], "$1")
		if inside, ok := strings.CutPrefix(path+"/", "$HOME/"); ok {
			path = filepath.Join(home, inside)
		}
		if filepath.IsAbs(path) {
			folders[m[1]] = filepath.Clean(path)
		}
	}
	var all []Place
	for _, p := range []Place{
		{Kind: Desktop, Path: folders["DESKTOP"]}, {Kind: Documents, Path: folders["DOCUMENTS"]}, {Kind: Downloads, Path: folders["DOWNLOAD"]},
	} {
		if p.Path != home { // So the file says that there is no such folder.
			all = append(all, p)
		}
	}
	all = append(all, Place{Kind: Home, Path: home})
	for i := range all {
		all[i].Name = filepath.Base(all[i].Path)
	}
	return all
}

// readSmall returns the text of a settings file, or nothing.
func readSmall(path string) string {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	text, err := io.ReadAll(io.LimitReader(file, maxUserDirs))
	if err != nil {
		return ""
	}
	return string(text)
}
