package browser

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/jsonset"
)

// finder looks for the installed browser. A test gives it a tree of its own.
type finder struct {
	// root stands before every path below. It is empty in the program.
	root string
	// owner is the user that every file and folder must belong to.
	owner uint32
	// places are the files where the packages of the system put the program itself, not the script that starts it.
	places []string
	// snaps and flatpaks are the marks of a browser that is installed in a way that cannot be used.
	snaps, flatpaks []string
}

func systemFinder(home string) finder {
	f := finder{
		places: []string{
			"/opt/google/chrome/chrome",
			"/usr/lib/chromium/chromium",
			"/usr/lib64/chromium/chromium",
			"/usr/lib64/chromium-browser/chromium-browser",
			"/usr/lib/chromium-browser/chromium-browser",
		},
		snaps:    []string{"/snap/bin/chromium", "/var/lib/snapd/snap/bin/chromium"},
		flatpaks: []string{"/var/lib/flatpak/app/com.google.Chrome", "/var/lib/flatpak/app/org.chromium.Chromium"},
	}
	if filepath.IsAbs(home) {
		apps := filepath.Join(home, ".local/share/flatpak/app")
		f.flatpaks = append(f.flatpaks, filepath.Join(apps, "com.google.Chrome"), filepath.Join(apps, "org.chromium.Chromium"))
	}
	return f
}

// Find returns the path of the installed browser. home is the home folder of the person, and is only used to say that a
// browser is there as a flatpak. When there is no browser that can be used, or no folder in memory for its files, the
// error is a [*Refusal].
func Find(home string) (string, error) {
	if err := checkBase(runtimeBase()); err != nil {
		return "", err
	}
	return systemFinder(home).find()
}

func (f finder) find() (string, error) {
	var first error
	for _, place := range f.places {
		if _, err := os.Lstat(f.root + place); err != nil {
			continue
		}
		err := f.check(place)
		if err == nil {
			return f.root + place, nil
		}
		if first == nil {
			first = err
		}
	}
	switch {
	case first != nil:
		return "", first
	case f.any(f.snaps):
		return "", &Refusal{Why: "Chromium is installed here as a snap, and a snap cannot use the folder that ritueel gives to the window"}
	case f.any(f.flatpaks):
		return "", &Refusal{Why: "the browser is installed here as a flatpak, and a flatpak cannot use the folder that ritueel gives to the window"}
	}
	return "", &Refusal{Why: "neither Google Chrome nor Chromium is installed here as a package of the system"}
}

func (f finder) any(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Lstat(f.root + p); err == nil {
			return true
		}
	}
	return false
}

// check refuses a file that anyone but its owner could have changed, and one that is not a program.
func (f finder) check(place string) error {
	parts := strings.Split(strings.TrimPrefix(place, "/"), "/")
	for i := range parts {
		folder := "/" + filepath.Join(parts[:i]...)
		if err := f.closed(folder, unix.S_IFDIR); err != nil {
			return err
		}
	}
	if err := f.closed(place, unix.S_IFREG); err != nil {
		return err
	}
	if err := program(f.root + place); err != nil {
		return &Refusal{Why: fmt.Sprintf("the file %s is not a program that can be started: %v", jsonset.Escape(place), err)}
	}
	return nil
}

func (f finder) closed(path string, kind uint32) error {
	var st unix.Stat_t
	if err := unix.Lstat(f.root+path, &st); err != nil {
		return &Refusal{Why: fmt.Sprintf("%s cannot be read: %v", jsonset.Escape(path), err)}
	}
	switch {
	case st.Mode&unix.S_IFMT != kind:
		return &Refusal{Why: fmt.Sprintf("%s is a link, or not what a package puts there", jsonset.Escape(path))}
	case st.Uid != f.owner:
		return &Refusal{Why: fmt.Sprintf("%s does not belong to root, so another program could have changed the browser", jsonset.Escape(path))}
	case st.Mode&0o022 != 0:
		return &Refusal{Why: fmt.Sprintf("%s can be written by others than root, so another program could have changed the browser", jsonset.Escape(path))}
	}
	return nil
}

// program checks that the file is an ELF program that everybody may start and that takes no rights of its owner. A
// script is refused: it would choose the program itself.
func program(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return fmt.Errorf("it runs with the rights of its owner")
	}
	if info.Mode()&0o001 == 0 {
		return fmt.Errorf("it may not be started")
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(file, head); err != nil || !bytes.Equal(head, []byte("\x7fELF")) {
		return fmt.Errorf("it is a script or something else")
	}
	return nil
}
