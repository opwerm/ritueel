package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/weblink"
)

// This file is how this computer uses a day-to-day card. ritueel saves the public key and the commands of the guides as
// files, in a folder of its own inside Documents, and names the guides. It changes nothing else: git, SSH and GnuPG are
// the person's to set up.

const (
	stepUseCard   = "use-card"
	leftUseCard   = "use-card"
	saveUseFailed = "The files are not saved"
)

// useCommands are commands of the guides of useGuides, for the public key file with the name. A test holds them to the guides.
func useCommands(file string) []string { return []string{"gpg --import " + file, "gpg --card-status"} }

// useGuides are the guides of a day-to-day card, by the titles that they have.
var useGuides = []struct{ slug, title string }{
	{"openpgp-sign-git", "Sign git commits and tags"},
	{"openpgp-ssh-authentication", "Log in with SSH and a key on a card"},
	{"openpgp-sign-releases", "Sign a release with a key on a card"},
}

// CardUse is what the page "Use it on this computer" needs of a day-to-day card.
type CardUse struct {
	// Address is the mail address in the key, and File the name of the public key file, the same as on the Publish page.
	Address string `json:"address"`
	File    string `json:"file"`
	// Saved are the files that ritueel wrote in this run.
	Saved *UseSaved `json:"saved,omitempty"`
}

// UseSaved are files that were written, in a folder by a name that the person knows. It is no full path.
type UseSaved struct {
	Folder string       `json:"folder"`
	Files  List[string] `json:"files"`
}

// UseCardStep is the last part of making a key: how this computer uses the card. The person can leave it for later.
type UseCardStep struct {
	Base
	Card string `json:"card"`
}

// useOf is the bundle of the card with the keys of a day-to-day card, or nil.
func useOf(bundles []*Facts, k KnownCard) *Facts {
	if k.Role != RoleDay {
		return nil
	}
	for _, f := range bundles {
		if name := f.nameOf(k.Serial); name != "" && f.Cards[name].Keys && len(f.certificate) > 0 {
			return f
		}
	}
	return nil
}

// noPublicKey is why there is no public key to save, in the words of the Publish page.
type noPublicKey string

func (e noPublicKey) Error() string { return "app: " + string(e) }

// saveFault says to the person why the files are not saved.
func saveFault(err error) string {
	var e noPublicKey
	if errors.As(err, &e) {
		return string(e)
	}
	return "ritueel could not write them into your Documents folder. Look whether it is there, and then try again."
}

// saveUse writes the two files for the card with the name. The caller holds the lock.
func (s *Sitting) saveUse(card string) error {
	var of *Facts
	for _, k := range s.facts.Book.Cards {
		if k.Name == card {
			if of = useOf(append([]*Facts{s.facts}, s.bundles...), k); of != nil {
				break
			}
		}
	}
	if of == nil {
		return errors.New("app: no key to save for this card")
	}
	// the same key and the same name as the Publish page saves
	public, err := s.readPublic(context.Background(), of.Dir)
	if err != nil {
		return err
	}
	if len(public.keys) == 0 {
		return noPublicKey(public.refusal)
	}
	armoured, file := publish.ActiveOf(public.keys).Armour, s.keyFile(of.Dir)
	text, err := useText(card, of.Address, file)
	if err != nil {
		return err
	}
	documents, err := s.cfg.Places.Documents()
	if err != nil {
		return err
	}
	folder := "ritueel-" + filepath.Base(of.Dir)
	dir := filepath.Join(documents.Path, folder)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	saved := &UseSaved{Folder: documents.Name + "/" + folder, Files: List[string]{"use-" + card + ".txt", file}}
	for i, data := range [][]byte{[]byte(text), armoured} {
		if err := replaceFile(filepath.Join(dir, saved.Files[i]), data); err != nil {
			return err
		}
	}
	if s.saved == nil {
		s.saved = map[string]*UseSaved{}
	}
	s.saved[card] = saved
	return syncDir(dir)
}

// keyFile is the name of the public key file of the owner of a bundle. The caller holds the lock.
func (s *Sitting) keyFile(dir string) string {
	owner := ""
	for _, o := range s.facts.Book.Owners {
		if slices.Contains(o.Bundles, dir) {
			owner = o.Name
		}
	}
	return fileName(owner)
}

// replaceFile writes a file in the folder of ritueel. It takes the place of an earlier one, which a renewal makes old. A
// link in that place is replaced and not followed.
func replaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// useText is the text file with the commands.
func useText(card, address, file string) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "Use %s on this computer.\n\n", card)
	fmt.Fprintf(&b, "1. Give GnuPG your public key. Run these commands in a terminal, in the folder of this file, with %s plugged in:\n\n", card)
	for _, command := range useCommands(file) {
		fmt.Fprintf(&b, "%s\n", command)
	}
	b.WriteString("\n2. Then follow the guides. Each one ends with a check that it worked.\n\n")
	for _, g := range useGuides {
		address, err := weblink.Address(weblink.Link{Page: "guide", Slug: g.slug})
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%s: %s\n", g.title, address)
	}
	fmt.Fprintf(&b, "\nThe address in your key is %s. Use the same one in git and on GitHub.\n", address)
	return b.String(), nil
}

// noteUseNotSaved writes on the step after [useCard] that the person said "done" and no file was saved, so that its page
// can say where the commands are found again.
func (l *Leader) noteUseNotSaved(note *string, card, answer string) {
	l.s.update(func() {
		if answer == actCardUsed && l.s.saved[card] == nil {
			*note = card
		}
	})
}

// useCard is the step: it ends when the person says that the computer uses the card, or leaves it for later. The job keeps
// the answer, in answer: a goal that was stopped after it does not ask again, and a line for later is added when the goal ends. The
// bundle does not keep it, so after a restart of the program the question comes again.
func useCard(card string, part int, answer *string) Work {
	view := &UseCardStep{Base: Base{Kind: stepUseCard, Part: part, Title: "Use " + card + " on this computer", Needs: "your computer"}, Card: card}
	answered := func(*Facts) bool { return *answer != "" }
	return Work{View: view, Done: answered, Do: func(ctx context.Context, l *Leader) error {
		for {
			a, err := l.Form(ctx, Now{Phase: PhaseForm}, actCardUsed, actCardUseLater, actUseSave)
			if err != nil {
				return err
			}
			switch {
			case a.card != card:
			case a.word == actCardUsed, a.word == actCardUseLater:
				*answer = a.word
				return nil
			default:
				l.s.mu.Lock()
				err := l.s.saveUse(card)
				l.s.mu.Unlock()
				if err == nil {
					l.s.update(func() {}) // the card says now where the files are
					continue
				}
				l.s.cfg.Fault(err)
				if err := l.Say(ctx, saveUseFailed, saveFault(err)); err != nil {
					return err
				}
			}
		}
	}}
}
