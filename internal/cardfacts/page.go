package cardfacts

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/yubico"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the words of the page of one card that the app and the command line both say.

// The fixed words of the page.
const (
	MarkLostWords = "ritueel built your list again, so the marks “Never empty this card” are gone. Set them again."
	WaitingWords  = "A plan that you did not finish may name this card, so nothing is offered here. Go on with the plan, or end it."
	PasskeyWords  = "ritueel does not empty passkeys in this version. A card that holds a key in use keeps all its parts."
	BusyWords     = "Another program may be using this card. GnuPG lets go of it with: gpgconf --kill scdaemon"
	OldWords      = "This card is too old for ritueel (it needs 5.7.4). ritueel does not read its keys and does not empty it. Use Yubico’s tool."
	NoActWords    = "ritueel cannot use it. To set it up, use Yubico’s tool."
	PasskeysOnly  = "This YubiKey holds passkeys only. It has no place for a root key or a GPG key."
	CouldNotDo    = "ritueel could not do it. Nothing was changed."
)

// The words of a name and of the mark "Never empty this card".
const (
	NameTakenWords  = "Another card has that name, or this card got one meanwhile. Nothing was changed."
	MarkStays       = "The mark stays."
	MarkWrongName   = "What you typed is not the name of the card, so the mark stays."
	MarkNoName      = "This card has no name, and nobody knows its role, so the mark stays: give the card a name first."
	MarkTakenAway   = "The mark is taken away."
	MarkNothingMore = "Nothing on the card changes now."
)

// UnmarkWords is what a person reads before they type the name to take the mark away.
func UnmarkWords(name string) []string {
	return []string{"ritueel takes the mark “Never empty this card” away from " + name + ".", MarkNothingMore}
}

// NameProblem says in one sentence why a name cannot be given to a card that has none, or "". taken is true when the list
// or a folder has the name.
func NameProblem(name string, taken bool) string {
	if wanted.ValidName(name) != nil {
		return "A name has 1 to 63 lower-case letters, digits and hyphens, and starts with a letter or a digit. Nothing was changed."
	}
	// these begin the names that ritueel gives, and say the role of a card
	if strings.HasPrefix(name, "root") || strings.HasPrefix(name, "day") || strings.HasPrefix(name, "sign-") {
		return "Names that begin with root, day or sign- are those of the cards that ritueel makes. Nothing was changed."
	}
	if taken {
		return NameTakenWords
	}
	return ""
}

// AboutRow is a row of "What it is".
type AboutRow struct{ Name, Text string }

var modelWords = map[byte]string{1: "USB-A", 2: "USB-A, small", 3: "USB-C", 4: "USB-C, small", 5: "USB-C and Lightning", 6: "USB-A, with a fingerprint reader", 7: "USB-C, with a fingerprint reader"}

// About are the rows of "What it is". number are the last digits of the serial number, for the person's own screen in a
// window, and "" leaves them out. firmware is the version as a person reads it.
func About(i mgmtapp.Info, gpgPart daycard.Part, firmware, number string, now func() time.Time) []AboutRow {
	model := modelWords[i.FormFactor]
	if model != "" {
		model += ". "
	}
	model += "Firmware " + firmware + "."
	if number != "" {
		model += " Number ends " + number + "."
	}
	on := func(app mgmtapp.Apps, name string) string {
		if i.USB.Supported&app == 0 {
			return name + ": not on this card."
		}
		if i.USB.Enabled&app != 0 {
			return name + ": on."
		}
		return name + ": switched off."
	}
	gpg := on(mgmtapp.AppOpenPGP, "GPG")
	if gpgPart.Off {
		gpg = "GPG: switched off."
	}
	return []AboutRow{
		{Name: "Model", Text: model},
		{Name: "Parts", Text: strings.Join([]string{on(mgmtapp.AppPIV, "PIV"), gpg, on(mgmtapp.AppFIDO2, "Passkeys")}, " ")},
		{Name: "Not for ritueel", Text: "One-time codes and the other parts: use Yubico’s tool."},
		{Name: "Factory key, PIV", Text: "ritueel does not read the factory certificate of the PIV part in this version."},
		{Name: "Factory key, GPG", Text: factoryGPG(gpgPart, now)},
	}
}

// factoryGPG says how far the certificate of the maker in the GPG part was checked (plan 3.3). A proof of the key behind
// it needs the PIN, so it is never said.
func factoryGPG(p daycard.Part, now func() time.Time) string {
	switch {
	case p.Off:
		return "ritueel could not read the certificate."
	case len(p.FactoryCertificate) == 0:
		return "This card has no factory certificate. It was deleted or never there."
	}
	bundle, err := yubico.Bundle()
	if err == nil {
		_, err = bundle.VerifyToken(attest.AppletOpenPGP, p.FactoryCertificate, now())
	}
	var refused *handoff.CodeError
	switch {
	case err == nil:
		return "The certificate is Yubico’s. It is not proven that the key behind it is still the one of the factory. That needs a key that was made on this card."
	case errors.As(err, &refused):
		return "This certificate does not lead to Yubico’s root. Somebody replaced it, or ritueel does not know this root. Do not use this card for a root key."
	}
	return "ritueel could not check the certificate."
}

// SummaryOfOff is the sentence of a GPG part that is switched off, from the words of the engine.
func SummaryOfOff(words string) string {
	if words == "" {
		return "."
	}
	return strings.ToUpper(words[:1]) + words[1:] + "."
}

// NumberedCard is a card of a list of plugged cards that has no name, as a person tells it apart without a serial number.
func NumberedCard(n int, what string) string { return strconv.Itoa(n) + ". " + what }
