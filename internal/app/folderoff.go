package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is "Take this folder off the list". The page shows what package folderoff says, and the person says yes on the
// question page with the name of the owner: the page of the app gives no yes (record 0018, rule 6).

// The words of the page.
const (
	actFolderOffLook = "folder-off-look"
	actFolderOff     = "folder-off"
)

const (
	folderOffTitle  = "Take this folder off the list"
	folderOffFailed = "ritueel could not change its list. Nothing was changed."
)

// asItIs leaves a name or a path for a page that writes it safely itself.
func asItIs(text string) string { return text }

// FolderError is the error of [New] when the folder of the plan that was not finished cannot be read. The caller can
// then say how that folder is taken off the list.
type FolderError struct {
	Dir string
	Err error
}

// Error says no path.
func (e *FolderError) Error() string {
	return "app: the folder of the plan that was not finished cannot be read"
}

// Unwrap returns what reading the folder said.
func (e *FolderError) Unwrap() error { return e.Err }

// forgetter is a [Keeper] whose list a folder can be taken off.
type forgetter interface {
	LookFolder(ctx context.Context, dir string) (*folderoff.Facts, error)
}

// ListedFolder is a folder of the list. Off says that it can be taken off the list from here.
type ListedFolder struct {
	Owner string `json:"owner"`
	Path  string `json:"path"`
	Off   bool   `json:"off,omitempty"`
}

// FolderOff is the page of one folder that can be taken off the list: what is said before the yes, why it cannot be
// done, and what follows when it is done.
type FolderOff struct {
	Owner string   `json:"owner"`
	Path  string   `json:"path"`
	Lines []string `json:"lines"`
	Why   string   `json:"why,omitempty"`
	Done  []string `json:"done,omitempty"`
}

// listedFolders are the folders of the list, nil when the list cannot be changed here. The caller holds the lock.
func (s *Sitting) listedFolders() (out List[ListedFolder]) {
	if _, ok := s.cfg.Keeper.(forgetter); !ok || s.practising {
		return nil
	}
	for _, o := range s.facts.Book.Owners {
		for _, dir := range o.Bundles {
			out = append(out, ListedFolder{Owner: o.Name, Path: dir, Off: s.job == nil})
		}
	}
	return out
}

// folderNotRead reports whether a folder of the list is not there or was not read. The page of the files must then be
// there also while no key is known, so that the folder can be taken off. read are the folders that were read.
func folderNotRead(book Book, read []string) bool {
	for _, o := range book.Owners {
		for _, dir := range o.Bundles {
			if _, err := os.Stat(filepath.Join(dir, wanted.SettingsPath)); errors.Is(err, fs.ErrNotExist) || !slices.Contains(read, dir) {
				return true
			}
		}
	}
	return false
}

// folderOffAct serves the two acts of the page. handled is false for another act.
func (s *Sitting) folderOffAct(ctx context.Context, a act) (handled bool, err error) {
	if a.word != actFolderOffLook && a.word != actFolderOff {
		return false, nil
	}
	s.mu.Lock()
	keeper, ok := s.cfg.Keeper.(forgetter)
	idle := s.job == nil && s.lead == nil && !s.practising
	facts := s.offFacts
	s.mu.Unlock()
	if !ok || !idle {
		return true, window.ErrNotNow
	}
	if a.word == actFolderOffLook {
		// the page of the folder before goes first, so that no button of it is left when this look fails
		s.update(func() { s.off, s.offFacts = nil, nil })
		found, err := keeper.LookFolder(ctx, a.folder)
		if err != nil {
			s.cfg.Fault(err)
			return true, window.ErrNotNow
		}
		s.update(func() {
			s.offFacts = found
			s.off = &FolderOff{Owner: found.Owner, Path: found.Path, Lines: found.Lines(asItIs), Why: string(found.Refused)}
		})
		return true, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if facts == nil || facts.Path != a.folder || s.off == nil || s.off.Why != "" || s.off.Done != nil || s.job != nil || s.lead != nil {
		return true, window.ErrNotNow
	}
	run, cancel := context.WithCancelCause(s.life)
	s.lead = cancel
	s.goals.Go(func() {
		defer cancel(nil)
		s.folderOff(run, facts)
		s.update(func() { s.lead = nil })
	})
	return true, nil
}

// folderOff asks for the yes, takes the folder off the list and says what follows. A no changes nothing.
func (s *Sitting) folderOff(ctx context.Context, facts *folderoff.Facts) {
	// the question page writes the words safely itself
	words := facts.Lines(asItIs)
	sum := sha256.Sum256([]byte("folder-off\n" + facts.Path + "\n" + strings.Join(words, "\n")))
	digest := hex.EncodeToString(sum[:])
	err := s.cfg.Window.Confirm(ctx, question.Plan{Title: folderOffTitle, Name: facts.Answer(), Words: words, Digest: digest,
		Again: func(context.Context) (string, error) { return digest, nil }})
	switch {
	case ctx.Err() != nil, errors.Is(err, question.ErrNo):
		return
	case err != nil:
		s.cfg.Fault(err)
		return
	}
	err = facts.Forget(ctx, facts.Answer())
	var refused folderoff.Refused
	why := ""
	switch {
	case errors.Is(err, folderoff.ErrHalf):
		s.cfg.Fault(err)
		why = folderoff.ErrHalf.Error()
	case errors.Is(err, folderoff.ErrChanged), errors.As(err, &refused):
		why = err.Error()
	case err != nil:
		s.cfg.Fault(err)
		why = folderOffFailed
	}
	s.update(func() {
		if why == "" && s.dir == facts.Path {
			s.dir = ""
		}
	})
	// the list is read again before the page says that it is done, so that no state shows both
	if err := s.look(ctx); err != nil {
		s.cfg.Fault(err)
	}
	s.update(func() {
		s.offFacts = nil
		next := *s.off // a view that was given out does not change
		if why != "" {
			next.Why = why
		} else {
			next.Done = facts.Done(asItIs)
		}
		s.off = &next
	})
}
