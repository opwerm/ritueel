package app

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/window"
)

// The words of the acts that this package takes. The page has more: the others belong to goals that do not exist here yet, and get
// window.ErrNotNow.
const (
	actStart    = "start"
	actStop     = "stop"
	actContinue = "continue"
	actAgain    = "again"
	actNext     = "next"
	// actPick picks the card of a new card step from the list, and with an empty card goes back to the list.
	actPick = "pick"
	// The acts of the blinking cards (blink.go): the new cards of the list of a step, one card, all cards, and the end.
	actBlinkPick = "blink-pick"
	actBlinkCard = "blink-card"
	actBlinkAll  = "blink-all"
	actBlinkStop = "blink-stop"
	// actLook says how the card of a new card step looks. With nothing said, the step goes on without it.
	actLook    = "look"
	actEndPlan = "end-plan"
	actUnlock  = "unlock"
	// actStopPractising ends a practice the way actEndPlan ends a plan.
	actStopPractising = "stop-practising"

	actOldKeyFrom   = "old-key-from"
	actOldKeyOther  = "old-key-other"
	actOldKeyNone   = "old-key-none"
	actWho          = "who"
	actPlacesChosen = "places-chosen"
	actSaveFiles    = "save-files"
	actCardPlaced   = "card-placed"
	actRootAway     = "root-away"
	actRootName     = "root-name"
	// actOverlapDay gives the last day on which the old root key signs beside the new one.
	actOverlapDay = "overlap-day"
	actCertPlace  = "root-certificate-place"
	actCertSave   = "root-certificate-save"

	// The acts of the GPG key for software.
	actProject      = "project"
	actKeyringPlace = "keyring-place"
	actKeyringSave  = "keyring-save"

	// The acts of the steps with a key in AWS KMS: see cloud.go.
	actCloudSettings = "aws-settings"
	// actSigningSettings gives the account, the Region and the roles of a signing key: see signing_cloud.go.
	actSigningSettings = "aws-signing-settings"
	actCloudProfiles   = "aws-profiles"
	actCloudYes        = "aws-yes"
	actCloudOther      = "aws-other"

	// The goals for keys that are there, started from the page of a key or of a card: see [ChangesWant].
	actChange   = "change"
	actCardNow  = "card-now"
	actCardBack = "card-is-back"
	// actEndChoose opens the page that chooses the folder with the files that can end a key.
	actEndChoose = "end-choose"

	// How this computer uses a day-to-day card: see use.go.
	actUseSave      = "use-save"
	actCardUsed     = "card-used"
	actCardUseLater = "card-use-later"

	// Choosing a folder or a file: the two words that begin it, and the four of its page.
	actChangePlace  = "change-place"
	actOldKeyFile   = "old-key-file"
	actChoosePlaces = "choose-places"
	actChooseOpen   = "choose-open"
	actChooseUse    = "choose-use"
	actChooseBack   = "choose-back"

	// The acts of "sign an intermediate".
	actSignProgram      = "sign-program"
	actSignOtherProgram = "sign-other-program"
	actSignSaveSteps    = "sign-save-steps"
	actSignHaveFiles    = "sign-have-files"
	actSignChoose       = "sign-choose"
	actSignDrop         = "sign-drop"
	actSignRequestYes   = "sign-request-yes"
	actSignLimits       = "sign-limits"
	actSignCompared     = "sign-compared"
	actSignEnd          = "sign-end"
	actSignAnswerPlace  = "sign-answer-place"
	actSignAnswerSave   = "sign-answer-save"
	actSignInstalled    = "sign-installed"

	// actAsk is the press of the button of a question. A goal waits for asks(kind), so that a late press opens no other question.
	actAsk = "ask"
	// actLink is the wish for a page outside the app: see [Sitting.link].
	actLink = "link"
)

// asks is the word that a goal waits for when it shows an [Ask] of the kind.
func asks(kind string) string { return actAsk + ":" + kind }

// changeOf is the word that a step waits for when the place for files with the number at can be changed.
func changeOf(at int) string { return actChangePlace + ":" + strconv.Itoa(at) }

// notHere are the acts of the page that no goal of this package waits for. A goal that comes to wait for one that chooses a
// folder or a file uses [Leader.choose].
var notHere = []string{
	"cards-marked", "end-day", "card-told",
	"sign-unlocked",
	"account-yes", "account-other", "use-read",
}

// act is one wish of the person, read and checked. Only the members of its word are set.
type act struct {
	word string
	want window.Message
	card string
	// change asks for the page of the look of the picked card, and look is what the person said there.
	change bool
	look   Look
	root   string
	there  []string
	to     Link
	// at is the number of a place for files, from 0. place and way are a folder or a file, as the page got them.
	at    int
	place string
	way   []string
	// id is a program, names, ranges and use are limits, and same says that two keys are one.
	id            guide.RequestID
	names, ranges []string
	use           string
	same          bool
	// name and address are what the person typed for their keys.
	name, address string
	// folder is the folder of the list that is to be taken off it.
	folder string
	// pin is the PIN of a card that is tested or changed on the page of the card.
	pin string
	// yes is the answer of a "card-now" or a "card-is-back".
	yes bool
	// pub is an act of the Publish page.
	pub *publishWish
	// settings are the account and the roles, and profiles the names of the profiles by the key of a role.
	settings cloudkms.Settings
	signing  cloudkms.SigningSettings
	profiles map[string]string
}

// ofCard reports whether the act is about the card that now shows. The look and the PIN of a new card name the card of the
// page on which they were pressed, so a press on an old page does nothing to another card.
func (a act) ofCard(now Now) bool {
	if a.word == actLook || a.word == asks(AskNewPIN) {
		return a.card != "" && a.card == now.Fresh
	}
	return true
}

// readAct reads an act. An unknown word and a member that does not belong to the word are a window.ErrMessage.
func readAct(m window.Message) (act, error) {
	word, err := m.Word("do")
	if err != nil {
		return act{}, err
	}
	a := act{word: word}
	switch word {
	case actSaveCalendar, actStop, actContinue, actEndPlan, actStopPractising, actAgain, actNext, actOldKeyOther, actOldKeyNone, actPlacesChosen, actSaveFiles, actOldKeyFile, actChoosePlaces, actChooseBack, actCertPlace, actCertSave, actEndChoose,
		actSignOtherProgram, actSignSaveSteps, actSignHaveFiles, actSignChoose, actSignRequestYes, actSignEnd, actSignAnswerPlace, actSignAnswerSave, actSignInstalled,
		actOpenFolder, actOpenKeys, actKeyringPlace, actKeyringSave, actCloudYes, actCloudOther,
		actBlinkPick, actBlinkAll, actBlinkStop:
		return a, m.Read(&struct {
			Do string `json:"do"`
		}{})
	case actCardPage, actCardMark, actCardUnmark, actCardEmpty, actCardGPGOn, actCardEmptyYes, actBlinkCard:
		// each names the card, so that a button of an old page does nothing to another card
		var in struct {
			Do   string `json:"do"`
			Card string `json:"card"`
		}
		err := m.Read(&in)
		a.card = in.Card
		return a, err
	case actCardName:
		var in struct {
			Do   string `json:"do"`
			Card string `json:"card"`
			Name string `json:"name"`
		}
		err := m.Read(&in)
		a.card, a.name = in.Card, in.Name
		return a, err
	case actCardPIN:
		var in struct {
			Do     string `json:"do"`
			Card   string `json:"card"`
			PIN    string `json:"pin"`
			Change bool   `json:"change"`
		}
		err := m.Read(&in)
		a.card, a.pin, a.change = in.Card, in.PIN, in.Change
		return a, err
	case actFolderOffLook, actFolderOff:
		// both name the folder, so that a button of an old page asks about no other folder
		var in struct {
			Do   string `json:"do"`
			Path string `json:"path"`
		}
		err := m.Read(&in)
		a.folder = in.Path
		return a, err
	case actCloudSettings:
		var in struct {
			Do             string `json:"do"`
			Account        string `json:"account"`
			Region         string `json:"region"`
			ReplicaRegion  string `json:"replicaRegion"`
			AdminRole      string `json:"adminRole"`
			CeremonyRole   string `json:"ceremonyRole"`
			BreakGlassRole string `json:"breakGlassRole"`
			DeletionRole   string `json:"deletionRole"`
		}
		err := m.Read(&in)
		a.settings = cloudkms.Settings{Account: in.Account, Region: in.Region, ReplicaRegion: in.ReplicaRegion, AdminRole: in.AdminRole,
			CeremonyRole: in.CeremonyRole, BreakGlassRole: in.BreakGlassRole, DeletionRole: in.DeletionRole}
		return a, err
	case actSigningSettings:
		var in struct {
			Do           string `json:"do"`
			Account      string `json:"account"`
			Region       string `json:"region"`
			AdminRole    string `json:"adminRole"`
			SigningRole  string `json:"signingRole"`
			DeletionRole string `json:"deletionRole"`
		}
		err := m.Read(&in)
		a.signing = cloudkms.SigningSettings{Account: in.Account, Region: in.Region, AdminRole: in.AdminRole, SigningRole: in.SigningRole,
			DeletionRole: in.DeletionRole}
		return a, err
	case actCloudProfiles:
		var in struct {
			Do       string `json:"do"`
			Admin    string `json:"admin"`
			Ceremony string `json:"ceremony"`
		}
		err := m.Read(&in)
		a.profiles = map[string]string{cloudAdminKey: in.Admin, cloudCeremonyKey: in.Ceremony}
		return a, err
	case actSignProgram:
		var in struct {
			Do string          `json:"do"`
			ID guide.RequestID `json:"id"`
		}
		err := m.Read(&in)
		a.id = in.ID
		return a, err
	case actSignDrop:
		return a, m.Read(&struct {
			Do    string   `json:"do"`
			Files []string `json:"files"`
		}{}) // names alone, and the person chooses the file
	case actSignLimits:
		var in struct {
			Do     string   `json:"do"`
			Names  []string `json:"names"`
			Ranges []string `json:"ranges"`
			Use    string   `json:"use"`
		}
		err := m.Read(&in)
		a.names, a.ranges, a.use = in.Names, in.Ranges, in.Use
		return a, err
	case actSignCompared:
		var in struct {
			Do   string `json:"do"`
			Same *bool  `json:"same"`
		}
		if err := m.Read(&in); err != nil {
			return a, err
		}
		if in.Same == nil {
			return a, fmt.Errorf("%w: the act does not say whether they are the same", window.ErrMessage)
		}
		a.same = *in.Same
		return a, nil
	case actWho, actProject:
		var in struct {
			Do      string `json:"do"`
			Name    string `json:"name"`
			Address string `json:"address"`
		}
		err := m.Read(&in)
		a.name, a.address = in.Name, in.Address
		return a, err
	case actRootName:
		var in struct {
			Do   string `json:"do"`
			Name string `json:"name"`
		}
		err := m.Read(&in)
		a.name = in.Name
		return a, err
	case actOverlapDay:
		var in struct {
			Do  string       `json:"do"`
			Day *CalendarDay `json:"day"`
		}
		if err := m.Read(&in); err != nil {
			return a, err
		}
		if in.Day == nil {
			return a, fmt.Errorf("%w: the act names no day", window.ErrMessage)
		}
		t := time.Date(in.Day.Year, time.Month(in.Day.Month), in.Day.Day, 0, 0, 0, 0, time.UTC)
		if t.Year() != in.Day.Year || int(t.Month()) != in.Day.Month || t.Day() != in.Day.Day || in.Day.Year > 9999 {
			return a, fmt.Errorf("%w: the act names no day of the calendar", window.ErrMessage)
		}
		a.name = t.Format(time.DateOnly)
		return a, nil
	case actChangePlace:
		var in struct {
			Do string `json:"do"`
			At *int   `json:"at"`
		}
		if err := m.Read(&in); err != nil {
			return a, err
		}
		if in.At == nil {
			return a, fmt.Errorf("%w: the act names no place", window.ErrMessage)
		}
		a.at, a.word = *in.At, changeOf(*in.At) // a step waits for the places that it can change
		return a, nil
	case actChooseOpen, actChooseUse:
		var in struct {
			Do    string    `json:"do"`
			Place *string   `json:"place"`
			Names *[]string `json:"names"`
		}
		if err := m.Read(&in); err != nil {
			return a, err
		}
		if in.Place == nil || in.Names == nil {
			return a, fmt.Errorf("%w: the act names no folder", window.ErrMessage)
		}
		a.place, a.way = *in.Place, *in.Names
		return a, nil
	case actPublishOpen, actPublishLook, actPublishTick, actPublishAdd, actPublishOff, actPublishTake, actPublishOlder, actPublishMade,
		actPublishSay, actPublishGitHub, actPublishGitHubUse, actPublishNext:
		return readPublish(a, m)
	case actStart:
		var in struct {
			Do   string `json:"do"`
			Want Want   `json:"want"`
		}
		if err := m.Read(&in); err != nil {
			return a, err
		}
		a.want, err = messageOf(in.Want)
		return a, err
	case actChange:
		var in struct {
			Do   string      `json:"do"`
			Want ChangesWant `json:"want"`
		}
		if err := m.Read(&in); err != nil {
			return a, err
		}
		a.want, err = messageOf(in.Want)
		return a, err
	case actCardNow, actCardBack:
		var in struct {
			Do     string `json:"do"`
			Now    *bool  `json:"now"`
			Placed *bool  `json:"placed"`
		}
		if err := m.Read(&in); err != nil {
			return a, err
		}
		yes, other := in.Now, in.Placed
		if word == actCardBack {
			yes, other = in.Placed, in.Now
		}
		if yes == nil || other != nil {
			return a, fmt.Errorf("%w: the act has no answer", window.ErrMessage)
		}
		a.yes = *yes
		return a, nil
	case actOldKeyFrom:
		var in struct {
			Do   string `json:"do"`
			From string `json:"from"`
		}
		return a, m.Read(&in) // the old key is always a file, so the word says nothing
	case actLink:
		var in struct {
			Do string `json:"do"`
			To Link   `json:"to"`
		}
		err := m.Read(&in)
		a.to = in.To
		return a, err
	case actPick:
		var in struct {
			Do     string `json:"do"`
			Card   string `json:"card"`
			Change bool   `json:"change"`
		}
		err := m.Read(&in)
		a.card, a.change = in.Card, in.Change
		return a, err
	case actLook:
		var in struct {
			Do   string `json:"do"`
			Card string `json:"card"`
			Look string `json:"look"`
			Note string `json:"note"`
		}
		if err := m.Read(&in); err != nil {
			return a, err
		}
		a.card, a.look = in.Card, Look{Name: in.Look, Note: in.Note}
		return a, errors.Join(owners.CheckWords(in.Look), owners.CheckWords(in.Note))
	case actCardPlaced, actUnlock, actUseSave, actCardUsed, actCardUseLater:
		var in struct {
			Do   string `json:"do"`
			Card string `json:"card"`
		}
		err := m.Read(&in)
		a.card = in.Card
		return a, err
	case actRootInstalled:
		var in struct {
			Do   string `json:"do"`
			Root string `json:"root"`
		}
		err := m.Read(&in)
		a.root = in.Root
		return a, err
	case actRootAway:
		var in struct {
			Do    string   `json:"do"`
			There []string `json:"there"`
		}
		err := m.Read(&in)
		a.there = in.There
		return a, err
	case actAsk:
		var in struct {
			Do   string `json:"do"`
			Kind string `json:"kind"`
			ID   string `json:"id"`
			Card string `json:"card"`
		}
		err := m.Read(&in)
		if in.Card != "" && in.Kind != AskNewPIN {
			err = errors.Join(err, fmt.Errorf("%w: only the question for a new PIN names a card", window.ErrMessage))
		}
		a.card = in.Card
		if a.word = asks(in.Kind); in.ID != "" { // the key of a "send", which no goal of this package asks
			a.word += ":" + in.ID
		}
		return a, err
	}
	if slices.Contains(notHere, word) {
		return a, window.ErrNotNow
	}
	return a, fmt.Errorf("%w: the act is not known", window.ErrMessage)
}
