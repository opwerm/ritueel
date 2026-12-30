package goalterm

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"ritueel.id/ritueel/internal/app"
)

// places are the files and folders that the person named at the terminal. The goal asks for them often and from its own
// goroutine, so nothing is asked here.
type places struct {
	mu      sync.Mutex
	key     []app.Spot
	folders []app.Spot
}

var _ app.Places = (*places)(nil)

// Folders implements [app.Places].
func (p *places) Folders() ([]app.Spot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]app.Spot(nil), p.folders...), nil
}

// OldKeys implements [app.Places].
func (p *places) OldKeys() ([]app.Spot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]app.Spot(nil), p.key...), nil
}

// spot is a path as the person typed it, made whole. "~/" is not read by the program but by a shell, so it is read here.
func spot(path string) (app.Spot, os.FileInfo, bool) {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return app.Spot{}, nil, false
		}
		path = filepath.Join(home, rest)
	}
	whole, err := filepath.Abs(path)
	if err != nil || path == "" {
		return app.Spot{}, nil, false
	}
	info, err := os.Stat(whole)
	if err != nil {
		return app.Spot{}, nil, false
	}
	return app.Spot{Name: whole, Path: whole}, info, true
}

// setKey takes the file of the exported key, "" for none. It reports whether there is such a file.
func (p *places) setKey(path string) bool {
	s, info, ok := spot(path)
	ok = ok && info.Mode().IsRegular()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key = nil
	if ok {
		p.key = []app.Spot{s}
	}
	return ok
}

// setFolders takes the two folders for files. It reports whether both are folders, and not one and the same.
func (p *places) setFolders(first, second string) bool {
	a, infoA, okA := spot(first)
	b, infoB, okB := spot(second)
	if !okA || !okB || !infoA.IsDir() || !infoB.IsDir() || os.SameFile(infoA, infoB) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.folders = []app.Spot{a, b}
	return true
}
