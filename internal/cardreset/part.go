package cardreset

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// heldPart is one part of one card that is claimed alone and was read. PIV and the passkeys get their own one later.
type heldPart interface {
	// facts fills in what the device information and the part say, and reports whether the card is the one with the
	// serial number.
	facts(c *cardview.Card) bool
	// judge gives the refusals that only the part itself knows. It sends nothing.
	judge() []cardview.Refusal
	// show fills in the state of the part.
	show(p *Page)
	// read is everything that was read, for the digest.
	read() any
	// empty deletes the part, when it is still as it was read, and reads it again.
	empty(ctx context.Context) ended
	close()
}

// ended is how the work with a part ended.
type ended struct {
	outcome Outcome
	words   string
	// refusal is nil when the part was emptied and nothing is wrong with it.
	refusal *cardview.Refusal
}

// built reports whether this version empties the part.
func built(p cardview.Part) bool { return p == cardview.PartOpenPGP }

// hold claims the card for the part of the options and reads it.
func (o Options) hold() (heldPart, *Error) {
	if !built(o.Part) { // nothing else may come here; a part that is added needs its own way
		return nil, refused(refuseNotBuilt)
	}
	open := o.OpenGPG
	if open == nil {
		open = openUSB
	}
	info, s, err := open(o.Port, o.Serial)
	if err != nil {
		switch {
		case errors.Is(err, openpgpapp.ErrWrongSerial):
			return nil, &Error{Refusals: []cardview.Refusal{refuseOtherCard}, judged: true}
		case errors.Is(err, mgmtapp.ErrNoOpenPGP):
			return nil, refused(refuseAppOff)
		}
		return nil, refused(refuseNotRead)
	}
	g := &gpg{work: daycard.NewReset(s, info), info: info}
	if g.seen, err = g.work.Look(); err != nil {
		g.close()
		return nil, refused(refuseNotRead)
	}
	return g, nil
}

// gpg is the GPG part.
type gpg struct {
	work *daycard.Reset
	info mgmtapp.Info
	seen daycard.Part
}

func (g *gpg) close() { _ = g.work.Done() }

func (g *gpg) read() any {
	return struct {
		Info mgmtapp.Info
		Part daycard.Part
	}{g.info, g.seen}
}

// The form factors of a YubiKey 5 (FORM_FACTOR in yubikit/management.py). A card of the Bio series that has a GPG or a PIV
// part shares its PIN among its parts, and they are reset together.
const (
	firstPlainForm = 0x01 // USB-A, with a keyring hole
	lastPlainForm  = 0x05 // USB-C and Lightning
	bioUSBA        = 0x06
	bioUSBC        = 0x07
)

func (g *gpg) facts(c *cardview.Card) bool {
	i := g.info
	c.Firmware = fmt.Sprintf("%d.%d.%d", i.Firmware[0], i.Firmware[1], i.Firmware[2])
	blocked := func(app mgmtapp.Apps) cardview.Tri { return said(i.ResetBlocked&app != 0, i.HasResetBlocked) }
	c.PIVBlocked, c.OpenPGPBlocked, c.PasskeysBlocked = blocked(mgmtapp.AppPIV), blocked(mgmtapp.AppOpenPGP), blocked(mgmtapp.AppFIDO2)
	c.FIPS = said(i.FIPSSeries || i.FIPSCapable != 0 || i.FIPSApproved != 0, i.HasFIPS)
	c.ConfigLocked = said(i.Locked, true)
	c.Passkeys = said(i.USB.Supported&i.USB.Enabled&mgmtapp.AppFIDO2 != 0, true)
	switch f := i.FormFactor; {
	case f == bioUSBA || f == bioUSBC:
		c.BioMultiProtocol = cardview.Yes
	case f >= firstPlainForm && f <= lastPlainForm:
		c.BioMultiProtocol = cardview.No
	}
	c.OpenPGP = g.places()
	return uint32(i.Serial) == c.Serial && uint32(g.seen.Serial) == c.Serial
}

// said is an answer of the card: a yes counts always, and a no only when the card said all that belongs to it.
func said(yes, whole bool) cardview.Tri {
	switch {
	case yes:
		return cardview.Yes
	case whole:
		return cardview.No
	}
	return cardview.Unknown
}

// places are the three key places. A part that said itself that it is switched off holds no key any more: the switching off
// deleted them. One that only answers so gives three keys that it does not show, so that nobody calls them gone.
func (g *gpg) places() []cardview.Place {
	var slots [3]openpgpapp.KeySlot
	publics := map[openpgpapp.Slot]openpgpapp.PublicKey{}
	for i, k := range g.seen.Keys {
		slots[i] = k.KeySlot
		if g.seen.Off {
			slots[i] = openpgpapp.KeySlot{Slot: openpgpapp.SlotSignature + openpgpapp.Slot(i), Origin: openpgpapp.KeyAbsent}
			if g.seen.Unread {
				slots[i].Origin = openpgpapp.KeyGenerated
			}
			continue
		}
		if len(k.Public.Bytes) > 0 {
			publics[k.Slot] = k.Public
		}
	}
	places := cardview.OpenPGPPlaces(slots, publics)
	if g.seen.Off {
		for i := range places {
			places[i].Origin = "" // nobody said it
		}
	}
	return places
}

func (g *gpg) judge() []cardview.Refusal {
	err := g.work.Judge(g.seen)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, daycard.ErrFirmwareOld):
		return []cardview.Refusal{refuseTooOld}
	case errors.Is(err, daycard.ErrResetBlocked), errors.Is(err, daycard.ErrConfigurationLock), errors.Is(err, daycard.ErrFIPSCard):
		return []cardview.Refusal{refuseBlocked}
	}
	return []cardview.Refusal{refuseNotSaid}
}

const (
	deletesGPG = "Everything in the GPG part is deleted for ever: the keys, and every other entry, also those that ritueel does not show. " +
		"The card gives no copy of a key. The PIV part and the passkeys stay."
	switchesOn = "Only the last step is left: the GPG part is switched on again. The PIV part and the passkeys stay."
)

func (g *gpg) show(p *Page) {
	p.State, p.Deletes = sentence(g.seen.Words()), deletesGPG
	if !g.seen.Off {
		return
	}
	// A part that does not answer is not called empty.
	p.Deletes, p.Summary = switchesOn, ""
	if g.seen.Unread {
		for i := range p.Lines {
			p.Lines[i].Answer = cardview.CouldNotSee
			p.Lines[i].Text = "Place " + p.Lines[i].Place + ": ritueel could not read whether a key is there. It counts as a key that ritueel does not know."
		}
	}
}

func (g *gpg) empty(ctx context.Context) ended {
	r, err := g.work.Empty(ctx, g.seen)
	// Only the last reading counts, whatever the error says.
	switch {
	case !r.Sent && errors.Is(err, daycard.ErrPartChanged):
		return ended{OutcomeNothingSent, "Nothing was deleted.", &refuseChanged}
	case !r.Sent:
		return ended{OutcomeNothingSent, "Nothing was deleted.", &refuseNotRead}
	case r.State == daycard.PartEmpty:
		out := ended{outcome: OutcomeEmpty, words: "The GPG part is empty. ritueel read it again: no place holds a key. " +
			"After a reset its PINs are those of the maker; the card itself does not say so. " +
			"The PIV part and the passkeys of this card were not emptied."}
		if r.Factory == daycard.FactoryChanged || !g.seen.Off && !bytes.Equal(g.seen.FactoryCertificate, r.Part.FactoryCertificate) {
			out.refusal = &refuseMakerKey
		}
		return out
	case r.State == daycard.PartUnknown:
		return ended{OutcomeNotKnown, "ritueel does not know how far it came. The keys of the GPG part may be there, and may be gone.", &refuseUnfinished}
	}
	return ended{OutcomeUnfinished, "The GPG part is not emptied to the end. " + sentence(r.Part.Words()), &refuseUnfinished}
}
