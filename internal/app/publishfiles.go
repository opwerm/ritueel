package app

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/statekeys"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window"
)

// This file is what the Publish page reads from the disk and writes to it: the public keys of a bundle, the person's own list
// of key servers, and the public key file.

// publicBundle is what a bundle says for its Publish page.
type publicBundle struct {
	keys    []*publish.Key
	names   publish.Names
	adopted bool
	// refusal is why no server is asked, and never why nothing is sent; "" for neither. The command `ritueel keys publish`
	// refuses the same bundles.
	refusal, never string
}

const (
	refusalHistory  = "ritueel cannot read the public key of these keys from their history, so no server is asked."
	refusalSettings = "It is not known whether the bundle names key servers of its own, because its settings cannot be read. No server is asked."
	neverTest       = "This is a test key (TEST ONLY). A test key is never sent: nobody could take it back."
	neverOpen       = "A ceremony of these keys is not finished, so the public key may change. Nothing is sent before it is finished."
	refusalStandby  = "The only main key that is left here is a standby key. Others do not need it before it takes over, so there is no public key to send or to save."
	refusalPractice = "You are practising. While you practise, ritueel publishes nothing and asks no server."
)

// readPublic reads the public keys from the verified history of a bundle, never from the wanted files. An error is a folder that
// cannot be opened.
func (s *Sitting) readPublic(ctx context.Context, dir string) (publicBundle, error) {
	var b publicBundle
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return b, err
	}
	defer func() { _ = fsys.Close() }()
	st, err := personalstate.Read(ctx, fsys)
	if err != nil {
		s.cfg.Fault(err)
		b.refusal = refusalHistory
		return b, nil
	}
	keys, err := statekeys.KeysOf(st.MainKeys, "")
	if err != nil {
		keys = nil
	}
	if b.take(keys); len(b.keys) == 0 {
		return b, nil
	}
	b.names.Cards = st.SubkeyCards()
	if e := st.Facts.Encryption.Current; e != nil {
		b.names.Encryption = e.Fingerprint
	}
	b.adopted = st.Facts.Adoptions > 0
	if _, err := wanted.LoadSettings(fsys); err != nil {
		b.refusal = refusalSettings
	}
	switch {
	case st.Test:
		b.never = neverTest
	case st.AttemptOpen:
		b.never = neverOpen
	}
	return b, nil
}

// take takes the public keys for the page, and none when there is no key that others may have: then refusal says why.
func (b *publicBundle) take(keys []*publish.Key) {
	switch {
	case len(keys) == 0:
		b.keys, b.refusal = nil, refusalHistory
	case publish.ActiveOf(keys) == nil:
		b.keys, b.refusal = nil, refusalStandby
	default:
		b.keys = keys
	}
}

// mainTile is the tile of the main key, whose page is "publish/<owner>/main".
const mainTile = "main"

// pageOf is the page of a key, with what the disk says now.
func (s *Sitting) pageOf(ctx context.Context, id, dir string) (*pubPage, error) {
	b, err := s.readPublic(ctx, dir)
	if err != nil {
		return nil, err
	}
	list, listErr := publish.LoadList(s.cfg.Lists)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pages[id]
	if p == nil || p.dir != dir {
		p = &pubPage{id: id, dir: dir, ctx: s.life, seen: map[string]publish.ServerSeen{}, refused: map[string]string{}, mailed: map[string]bool{}}
		p.fresh()
		s.pages[id] = p
	}
	if s.practising {
		b.refusal = refusalPractice // so no server is asked and there is nothing to send
	}
	p.publicBundle, p.list, p.listFault = b, list, listErr != nil
	return p, nil
}

// lookPages reads the pages of "Your keys": one for each owner with a GPG key, and returns their ids. No server is asked.
func (s *Sitting) lookPages(ctx context.Context, book Book, bundles []*Facts, dirs []string) (order []string, err error) {
	for _, o := range book.Owners {
		for _, dir := range o.Bundles {
			if i := slices.Index(dirs, dir); i < 0 || !bundles[i].MainKeys() && !bundles[i].Adopted {
				continue
			}
			p, err := s.pageOf(ctx, o.ID+"/"+mainTile, dir)
			if err != nil {
				return nil, err
			}
			if len(p.keys) == 0 && p.refusal == "" {
				continue
			}
			s.mu.Lock()
			p.owner = o.Name
			s.mu.Unlock()
			order = append(order, p.id)
			break
		}
	}
	return order, nil
}

// changeList changes the person's own list of servers. The caller holds the lock.
func (s *Sitting) changeList(p *pubPage, change func(publish.List) (publish.List, error)) error {
	l, err := publish.LoadList(s.cfg.Lists)
	if err == nil {
		if l, err = change(l); err == nil {
			err = publish.SaveList(s.cfg.Lists, l)
		}
	}
	if err != nil {
		if !errors.Is(err, publish.ErrOnList) && !errors.Is(err, publish.ErrNotOnList) && !errors.Is(err, publish.ErrListFull) {
			s.cfg.Fault(err)
		}
		return window.ErrNotNow
	}
	// one list for this computer, for every owner
	for _, other := range s.pages {
		other.list = l
	}
	p.list = l
	return nil
}

// saveList takes a server off the list. What was sent there stays there. The caller holds the lock.
func (s *Sitting) saveList(p *pubPage, server string) error {
	return s.changeList(p, func(l publish.List) (publish.List, error) { return l.Without(server) })
}

/* ---- the public key file ---- */

// fileName is the name of the public key file of a person: letters and digits of the name alone.
func fileName(name string) string {
	var b strings.Builder
	name, _, _ = strings.Cut(name, "(")
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	slug := strings.TrimRight(b.String(), "-")
	if slug == "" {
		slug = "my"
	}
	return slug + "-public-key.asc"
}

// writeNew writes the data into a new file of the folder and returns its name. It writes over nothing: a file with another
// content keeps its name, and the new one gets a number.
func writeNew(folder, name string, data []byte) (string, error) {
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return "", err
	}
	stem := strings.TrimSuffix(name, ".asc")
	for n := 1; n <= 20; n++ {
		if n > 1 {
			name = stem + "-" + strconv.Itoa(n) + ".asc"
		}
		path := filepath.Join(folder, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // a public key: others may read it
		if errors.Is(err, fs.ErrExist) {
			if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, data) {
				return name, nil
			}
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path) // the file that this run made and that is not whole
			return "", err
		}
		return name, nil
	}
	return "", errors.New("app: the folder has too many public key files")
}

// takePublic saves the public key of the main key in use. The window has no right to the clipboard, so nothing is copied.
func (s *Sitting) takePublic(id, kind string) error {
	s.mu.Lock()
	p := s.pages[id]
	if p == nil || kind != takeFile || len(p.keys) == 0 || s.job != nil && s.stepPage != id {
		s.mu.Unlock()
		return window.ErrNotNow
	}
	name, data := fileName(p.owner), publish.ActiveOf(p.keys).Armour
	s.mu.Unlock()
	documents, err := s.cfg.Places.Documents()
	if err == nil {
		name, err = writeNew(documents.Path, name, data)
	}
	if err != nil {
		s.cfg.Fault(err)
		return window.ErrNotNow
	}
	s.update(func() { p.saved = name })
	return nil
}
