package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window/question"
)

// Unlock is how far the unlock of a locked root card is, or how it ended. The page has one page for each end.
type Unlock struct {
	Card string `json:"card"`
	End  string `json:"end"`
	// Why is the sentence of an end that has no page of its own.
	Why   string          `json:"why,omitempty"`
	Lines List[TouchLine] `json:"lines"`
}

// The ends of an unlock. UnlockWorking is none: the person said yes and the card is at work.
const (
	UnlockWorking    = "working"
	UnlockDone       = "done"
	UnlockOneTry     = "one-try"
	UnlockNotLocked  = "not-locked"
	UnlockPUKLow     = "puk-low"
	UnlockPUKLocked  = "puk-locked"
	UnlockOtherKeys  = "other-keys"
	UnlockKeysDiffer = "keys-differ"
	UnlockPassphrase = "passphrase"
	UnlockWrongPUK   = "wrong-puk"
	UnlockUnknown    = "unknown"
	UnlockUnchecked  = "unchecked" // the new PIN is on the card, and its keys were not read again as they were
	UnlockFailed     = "failed"
)

// rootCard is the known root card with the name.
func (b *Book) rootCard(name string) (KnownCard, bool) {
	i := slices.IndexFunc(b.Cards, func(c KnownCard) bool { return c.Name == name && c.Role == RoleRoot })
	if i < 0 {
		return KnownCard{}, false
	}
	return b.Cards[i], true
}

// beginUnlock unlocks a card while no goal is led, and then goes on with the goal that stopped, if there is one. The caller
// holds the lock.
func (s *Sitting) beginUnlock(name string) {
	ctx, cancel := context.WithCancelCause(s.life)
	s.lead, s.just = cancel, nil
	l := &Leader{s: s}
	go func() {
		done, err := l.unlockCard(ctx, name)
		if err != nil && ctx.Err() == nil {
			s.cfg.Fault(err)
		}
		s.mu.Lock()
		goOn := done && s.job != nil
		s.mu.Unlock()
		if !goOn {
			l.wipe()
			cancel(nil)
			s.update(func() { s.lead = nil })
			return
		}
		// The passphrase that opened the file of the card is held for the plan that goes on (record 0026).
		err = l.lead(ctx)
		if err != nil && ctx.Err() == nil && !errors.Is(err, errHalt) && !errors.Is(err, errEnded) {
			_ = l.Say(ctx, haltTitle, sentence(err))
		}
		why := context.Cause(ctx)
		l.wipe()
		cancel(nil)
		s.end(l, err, why)
	}()
}

// unlockCard gives the locked root card a new PIN. The passphrase of its locked file, the new PIN and the name of the card
// are asked on the question page. done is true when the card has the new PIN. A person who says no ends it without a page
// of its own, and every other end is told in the View.
func (l *Leader) unlockCard(ctx context.Context, name string) (done bool, _ error) {
	s := l.s
	tell := func(end, why string, lines []TouchLine) {
		s.update(func() {
			s.just = &Just{Unlock: &Unlock{Card: name, End: end, Why: why, Lines: append(List[TouchLine]{}, lines...)}}
		})
	}
	if err := s.look(ctx); err != nil {
		return false, err
	}
	s.mu.Lock()
	book, first := s.facts.Book, s.dir
	s.mu.Unlock()
	card, ok := book.rootCard(name)
	if !ok {
		tell(UnlockOtherKeys, "", nil)
		return false, nil
	}
	serial := card.Serial.String()

	fsys, err := folderOfCard(ctx, book, first, name, serial)
	if err != nil {
		end, why := l.unlockEnd(ctx, uint32(card.Serial), rootcard.Unchanged, err)
		tell(end, why, nil)
		return false, nil
	}
	defer func() { _ = fsys.Close() }()

	release, err := s.cfg.Window.Hold(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	// from here until the end no card is asked which one it is
	s.cards.use.Lock()
	defer s.cards.use.Unlock()

	var typed []byte // the passphrase that was typed last
	defer func() { clear(typed) }()
	// The words come to the first page that asks: the passphrase, or the new PIN when the passphrase is held already.
	words := ceremony.PINUnlockWords(jsonset.EscapeExact(name), "of this card")
	asked := false
	track := newTrack([]ceremony.Line{{Code: ceremony.LineUnlockPIN, Card: name}, {Code: ceremony.LineReadKeys, Card: name}}, nil)
	out, err := ceremony.UnlockRootPIN(ctx, ceremony.PINUnlockIn{
		FS: fsys, Card: name, Serial: serial, Row: wanted.FirstBundleRow, Open: s.cfg.Readers.RootUnlock,
		Passphrase: func(ctx context.Context, sentences []string, path string, again bool) ([]byte, error) {
			if !again && l.pass != nil {
				return slices.Clone(l.pass), nil
			}
			q := question.Secret{Title: "Unlock " + name, Label: "Passphrase of the locked file of " + name, Lines: ceremony.PINUnlockWords(jsonset.EscapeExact(name), path)}
			if again {
				q.Note = "That passphrase did not open the file. No try of the card is used."
			}
			asked = true
			pass, err := s.cfg.Window.Secret(ctx, q)
			clear(typed)
			typed = slices.Clone(pass)
			return pass, err
		},
		NewPIN: func(ctx context.Context, why string) ([]byte, error) {
			q := question.Choice{What: question.RootCardPIN, Card: name, Title: "Choose the new PIN of " + name, Note: why}
			if !asked {
				q.Lines = words
			}
			return s.cfg.Window.Choose(ctx, q)
		},
		Confirm: func(ctx context.Context, card string) ([]byte, error) {
			lines := []string{"ritueel unlocks " + card + " with the new PIN. The keys stay."}
			sum := sha256.Sum256([]byte("unlock\n" + serial + "\n" + strings.Join(lines, "\n")))
			digest := hex.EncodeToString(sum[:])
			err := s.cfg.Window.Confirm(ctx, question.Plan{Title: "Unlock " + card, Name: card, Words: lines,
				Cards: []question.Card{{Name: card, Serial: serial}}, Digest: digest,
				Again: func(context.Context) (string, error) { return digest, nil }})
			if err != nil {
				return nil, err
			}
			return []byte(card), nil // the page takes no other words than the name
		},
		Events: func(e ceremony.Event) {
			track.told(e, s.cfg.Now())
			tell(UnlockWorking, "", track.shown())
		},
	})
	switch {
	case ctx.Err() != nil:
		return false, ctx.Err()
	case errors.Is(err, question.ErrNo) || errors.Is(err, ceremony.ErrNotConfirmed):
		s.update(func() { s.just = nil })
		return false, nil
	case err != nil:
		// the card is in use here, so its tries are read only after it was closed by the run
		end, why := l.unlockEnd(ctx, uint32(card.Serial), out.Outcome, err)
		tell(end, why, track.shown())
		return false, s.look(ctx)
	}
	if typed != nil {
		clear(l.pass)
		l.pass = slices.Clone(typed)
	}
	tell(UnlockDone, "", track.shown())
	return true, s.look(ctx)
}

// folderOfCard opens the folder of the keys whose ceremony set up the card, the one of the goal first.
func folderOfCard(ctx context.Context, book Book, first, name, serial string) (fsx.FS, error) {
	dirs := []string{}
	if first != "" {
		dirs = append(dirs, first)
	}
	for _, o := range book.Owners {
		dirs = append(dirs, o.Bundles...)
	}
	var not error
	for _, dir := range dirs {
		fsys, err := fsx.OpenFS(dir)
		if err != nil {
			continue
		}
		err = ceremony.SetUpRootCard(ctx, fsys, name, serial)
		if err == nil {
			return fsys, nil
		}
		_ = fsys.Close()
		// a folder that knows nothing of the card says less than one that knows it and cannot be used
		if not == nil || !slices.Contains(reasonsOf(err), ceremony.ReasonCardOfOtherKeys) {
			not = err
		}
	}
	if not == nil {
		not = &ceremony.RefusedError{Reasons: []string{ceremony.ReasonCardOfOtherKeys}}
	}
	return nil, not
}

// unlockEnd is the page for an unlock that did not end well.
func (l *Leader) unlockEnd(ctx context.Context, serial uint32, outcome rootcard.Outcome, err error) (end, why string) {
	reasons := reasonsOf(err)
	has := func(r string) bool { return slices.Contains(reasons, r) }
	switch {
	case outcome == rootcard.Unknown:
		return UnlockUnknown, ""
	case outcome == rootcard.Changed:
		return UnlockUnchecked, ""
	case has(ceremony.ReasonCardOfOtherKeys):
		return UnlockOtherKeys, ""
	case has(ceremony.ReasonCardKeysDiffer):
		return UnlockKeysDiffer, ""
	case has(ceremony.ReasonPINNotLocked):
		return UnlockNotLocked, ""
	case has(ceremony.ReasonPUKLocked):
		return UnlockPUKLocked, ""
	case has(ceremony.ReasonPassphraseWrong), has(ceremony.ReasonWrongPassphrase):
		return UnlockPassphrase, ""
	case has("wrong-pin"):
		return UnlockWrongPUK, ""
	case has(ceremony.ReasonPINTriesLow):
		// the reason is the same for a PIN with one try and for a PUK with too few
		if tries, e := l.rootTries(ctx, serial); e == nil && tries == 1 {
			return UnlockOneTry, ""
		}
		return UnlockPUKLow, ""
	}
	return UnlockFailed, sentence(err)
}
