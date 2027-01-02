package app

import (
	"encoding/json"

	"ritueel.id/ritueel/internal/window"
)

// This file is the JSON of ui/src/app/engine/types.ts and its area files, as far as the goals of this package use it. A member that is not
// set is left out, a list that must be there is never null, and every number is a whole one: the page refuses anything else.

// List is a list that the page always wants: an empty one is [] and never null.
type List[T any] []T

// MarshalJSON writes the list.
func (l List[T]) MarshalJSON() ([]byte, error) {
	if l == nil {
		return []byte("[]"), nil
	}
	return json.Marshal([]T(l))
}

// View is everything that the screens draw. It does not change after it was given out.
type View struct {
	Owners List[Owner] `json:"owners"`
	Cards  List[Card]  `json:"cards"`
	Left   List[Left]  `json:"left"`
	Goal   *GoalView   `json:"goal,omitempty"`
	Just   *Just       `json:"just,omitempty"`
	Choose *ChooseView `json:"choose,omitempty"`
	// Changes are the sheets of the keys and of the cards. It is nil while there is no key on cards.
	Changes *ChangesView `json:"changes,omitempty"`
	// Goals is the list of the first page, while no goal waits.
	Goals List[MenuGoal] `json:"goals,omitempty"`
	// Publish are the Publish pages: of the step of now, or of every GPG key while no goal is started.
	Publish []PublishFacts `json:"publish,omitempty"`
	// Practice is what "Practise with test cards" left. It is nil when nothing of it is there, and while the person practises.
	Practice *PracticeView `json:"practice,omitempty"`
	// CardPage is the page of one card, after the person opened it.
	CardPage *CardPage `json:"cardPage,omitempty"`
	// Blink is there while cards blink for a touch, and after it until the next act.
	Blink *BlinkView `json:"blink,omitempty"`
	// NoBlink is true while no card of "Your cards" can blink: a plan runs, or the person practises. It is told only to a
	// program that names the passkey side of its cards in [Readers.Touch].
	NoBlink bool `json:"noBlink,omitempty"`
}

// Owner is a person or an organisation with its keys.
type Owner struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	Groups List[KeyGroup] `json:"groups"`
}

// KeyGroup are the keys of one kind that an owner has.
type KeyGroup struct {
	Way   string        `json:"way"`
	Name  string        `json:"name"`
	State string        `json:"state"`
	About string        `json:"about"`
	Tiles List[KeyTile] `json:"tiles"`
	// NoSign is a root that this program cannot sign with yet, so the page offers no button for it.
	NoSign bool `json:"noSign,omitempty"`
}

// KeyTile is one key with a picture and a line.
type KeyTile struct {
	ID     string      `json:"id"`
	Title  string      `json:"title"`
	Named  bool        `json:"named"`
	Text   string      `json:"text"`
	Things List[Thing] `json:"things"`
}

// The kinds and roles of a [Thing].
const (
	KindCard = "card"
	KindOld  = "old"

	RoleRoot = "root"
	RoleDay  = "day"
	RoleOld  = "old"
	RoleNew  = "new"
)

// Thing is something that holds a key and can be drawn.
type Thing struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Role     string `json:"role"`
	Colour   string `json:"colour,omitempty"`
	Lost     bool   `json:"lost,omitempty"`
	Unsigned bool   `json:"unsigned,omitempty"`
}

// Card is a card as the page draws it. Its ID is made for the page and is never the serial number.
type Card struct {
	Thing
	ID      string       `json:"id"`
	Plugged bool         `json:"plugged"`
	Holds   List[string] `json:"holds"`
	State   string       `json:"state"`
	Good    bool         `json:"good"`
	// Use is there for a day-to-day card with keys.
	Use *CardUse `json:"use,omitempty"`
	// Number, Firmware and Form are there for a card that is plugged in: the last digits of its serial number, its firmware
	// and its size and plug.
	Number   string `json:"number,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	Form     string `json:"form,omitempty"`
	// Shape says how the card is drawn and touched, and is not there when that is not known.
	Shape string `json:"shape,omitempty"`
	// Look and Note are how the card looks, as the person said it, also for a card that is not plugged in.
	Look string `json:"look,omitempty"`
	Note string `json:"note,omitempty"`
}

// PickCard is a new card of the list "Which card becomes ...?", by its ID. A card with none of InUse, Why and Reading can be
// picked.
type PickCard struct {
	ID string `json:"id"`
	// InUse is the name of a card that is in use.
	InUse string `json:"inUse,omitempty"`
	// Why says why ritueel cannot use the card, and beside Reading why it did not say yet which it is.
	Why string `json:"why,omitempty"`
	// Reading is a card that did not say yet which it is, and Back one that was pulled out and put back last.
	Reading bool `json:"reading,omitempty"`
	Back    bool `json:"back,omitempty"`
	// Failed is a card that gave an error when it was asked which one it is. The page has the words of Why for it.
	Failed bool `json:"-"`
}

// Left is one line of "Left to do": a root card that is not in its place, a key that has no day-to-day card, a day-to-day card
// that this computer does not use yet, a root certificate that is not on the machines, the calendar file that is not saved, a
// public key whose page needs a look, or an end of a key that stopped half way: see [leftEndStopped].
type Left struct {
	Kind      string `json:"kind"`
	Card      string `json:"card,omitempty"`
	ApartFrom string `json:"apartFrom,omitempty"`
	Key       string `json:"key,omitempty"`
	// Day is the day of the next renewal, of the line of the calendar, and Failed is true when its file could not be saved.
	Day    string `json:"day,omitempty"`
	Failed bool   `json:"failed,omitempty"`
	Why    string `json:"why,omitempty"`
	Owner  string `json:"owner,omitempty"`
	Server string `json:"server,omitempty"`
	// Root is the name of a certificate root, and Renewed is true when the line is for the certificate of a renewal.
	Root    string `json:"root,omitempty"`
	Renewed bool   `json:"renewed,omitempty"`
	// Publish is the page of the key, for the line that says its files are still to be published.
	Publish string `json:"publish,omitempty"`
	// On is the ID of the card of a key whose end stopped, and Either is true when its files do not say why it ends.
	On     string `json:"on,omitempty"`
	Either bool   `json:"either,omitempty"`
	// Region and Role are for the line of a signing key in AWS KMS, whose Key is the ARN of the key.
	Region string `json:"region,omitempty"`
	Role   string `json:"role,omitempty"`
	// Account and Name are for the line of a key that is left in AWS KMS, whose Key is "" when its name did not come
	// back, whose Role is the one that deletes it, and whose Why says whether a run can go on with it. A key without a name
	// has Created, the value of the tag that tells it from every other key, and Not, the good keys that it is not.
	Account string `json:"account,omitempty"`
	Name    string `json:"name,omitempty"`
	Created string `json:"created,omitempty"`
	Not     string `json:"not,omitempty"`
}

// Just is what was done last.
type Just struct {
	Made string `json:"made,omitempty"`
	// Calendar is true when the calendar file was saved.
	Calendar bool   `json:"calendar,omitempty"`
	Ended    *Ended `json:"ended,omitempty"`
	// Unlock is the unlock of a locked root card: at work, or how it ended.
	Unlock *Unlock `json:"unlock,omitempty"`
}

// Ended is a plan that the person ended: its title, and the steps that were finished. The page says from them what stays, in
// the words of the page before it.
type Ended struct {
	Title string     `json:"title"`
	Steps List[Step] `json:"steps"`
	// Notes are sentences about what is there now, which the steps cannot say.
	Notes List[string] `json:"notes"`
}

// EndWords is what the page says before a stopped plan is ended: see [ending].
type EndWords struct {
	Stays List[string] `json:"stays"`
	// Later replaces the usual words about a new plan, when it is set.
	Later string `json:"later,omitempty"`
}

// GoalView is the goal that is started and not finished.
type GoalView struct {
	ID    string       `json:"id"`
	Title string       `json:"title"`
	Way   string       `json:"way"`
	Place string       `json:"place"`
	Parts List[string] `json:"parts"`
	Steps List[Step]   `json:"steps"`
	// At is the step of now, from 0.
	At int `json:"at"`
	// Open is true while the steps are on the screen.
	Open bool `json:"open"`
	// Stopped is the day on which the person stopped.
	Stopped string `json:"stopped,omitempty"`
	Now     Now    `json:"now"`
	// End is set while the plan is stopped.
	End *EndWords `json:"end,omitempty"`
	// Practising is true for a goal that is practised: the page offers to stop practising.
	Practising bool `json:"practising,omitempty"`
}

// Step is one step of a goal: one of the types below, which hold a [Base].
type Step interface{ base() *Base }

// Base is what every step has. Kind says which type it is.
type Base struct {
	Kind  string `json:"kind"`
	Part  int    `json:"part"`
	Title string `json:"title"`
	Needs string `json:"needs"`
}

func (b *Base) base() *Base { return b }

// The kinds of steps that have no members of their own.
const (
	StepWho        = "who"
	StepOldKey     = "old-key"
	StepPassphrase = "passphrase"
	StepEndPlaces  = "end-places"
	StepRootName   = "root-name"
	// StepOverlapDay asks the last day on which an old root key signs beside the new one.
	StepOverlapDay = "overlap-day"
	// StepProject asks the name and the release address of a software project, and StepKeyring saves its keyring file.
	StepProject = "project"
	StepKeyring = "keyring"
)

// KeyringNow is the state of the step "keyring": the file that checks the releases of a software project.
type KeyringNow struct {
	Project string `json:"project"`
	Address string `json:"address"`
	// SavedIn is the folder for the file, and File its name.
	SavedIn string                 `json:"savedIn"`
	File    string                 `json:"file"`
	Prints  List[CertificatePrint] `json:"prints"`
}

// CertificateStep is the step that saves the root certificate to give out. Both is true for two root keys in one file.
type CertificateStep struct {
	Base
	Colour string `json:"colour,omitempty"`
	Both   bool   `json:"both"`
}

// RootNow is the state of the root certificate step.
type RootNow struct {
	Certificate *RootCertificate `json:"certificate,omitempty"`
	// Sign is the state of a step of "sign an intermediate".
	Sign *SignNow `json:"sign,omitempty"`
}

// RootCertificate is the file of the root certificate: the name of the root, when it ends and the folder for the file.
type RootCertificate struct {
	// Prints are the SHA-256 fingerprints of the certificates in the file.
	Prints  List[CertificatePrint] `json:"prints"`
	Root    string                 `json:"root"`
	Until   string                 `json:"until"`
	SavedIn string                 `json:"savedIn"`
}

// PlainStep is a step with one of the kinds above.
type PlainStep struct{ Base }

// OverlapDayStep asks the last day of the overlap of the key on Card and its replacement: a root key, or with Gpg the
// published main key of a GPG key.
type OverlapDayStep struct {
	Base
	Card string `json:"card"`
	Gpg  bool   `json:"gpg,omitempty"`
}

// NewCardStep prepares a new card.
type NewCardStep struct {
	Base
	Card   string `json:"card"`
	Role   string `json:"role"`
	Colour string `json:"colour"`
	// Nth counts the new cards of the goal, from 1.
	Nth int `json:"nth"`
}

// EndKeyStep ends a key on a lost root card: the person chooses the folder with the files that can end it, and says yes with a
// typed name. Sure says what ends for ever.
type EndKeyStep struct {
	Base
	Card string       `json:"card"`
	Sure List[string] `json:"sure"`
}

// YesStep is a step that is only the typed yes to a plan that signs.
type YesStep struct {
	Base
	Covers List[string] `json:"covers"`
}

// The runs of a [TouchStep].
const (
	RunMainKeys = "main-keys"
	RunDayKeys  = "day-keys"
	RunRootKeys = "root-keys"
	// RunEndDayKeys ends the keys of a day-to-day card.
	RunEndDayKeys = "end-day-keys"
	// RunChangeKeys adds and ends day-to-day keys that the person named.
	RunChangeKeys = "change-keys"
	// RunRenew gives keys a new end, and RunRenewRoot a certificate root.
	RunRenew     = "renew-dates"
	RunRenewRoot = "renew-root"
	// RunSignKey makes the signing key of a card and has the main key sign for it.
	RunSignKey = "sign-key"
	// RunAddRootKey makes one more root key on a new card, and RunEndRootKey ends one in good order.
	RunAddRootKey = "add-root-key"
	RunEndRootKey = "end-root-key"
)

// NewCardNowStep asks, after the keys of a lost card ended, whether a new card is made now. Here is the root card that signed.
type NewCardNowStep struct {
	Base
	Card string `json:"card"`
	Here string `json:"here,omitempty"`
}

// RootNameStep is the step "name your root".
type RootNameStep struct {
	Base
	Labels List[string] `json:"labels"`
	// Test: the names of the certificates end in " (TEST ONLY)".
	Test bool `json:"test,omitempty"`
}

// CardBackStep puts one root card back in its place. ApartFrom is the other card of the pair. A signature names neither: either
// card can have signed.
type CardBackStep struct {
	Base
	Card      string `json:"card"`
	ApartFrom string `json:"apartFrom,omitempty"`
	// UseNotSaved is the day-to-day card whose page "Use it on this computer" was left as done with no file saved.
	UseNotSaved string `json:"useNotSaved,omitempty"`
}

// TouchStep is a step in which known cards are touched.
type TouchStep struct {
	Base
	Run   string       `json:"run"`
	Card  string       `json:"card,omitempty"`
	Cards List[string] `json:"cards"`
	// Only is true when no other card may be plugged in.
	Only    bool     `json:"only"`
	Touches int      `json:"touches"`
	About   []string `json:"about,omitempty"`
	// Sure says what happens after a typed yes, one sentence each.
	Sure []string `json:"sure,omitempty"`
	// Local is true when ritueel publishes nothing after the step, so that the page must not say it did.
	Local bool `json:"local,omitempty"`
	// PublishNext is true when a later step of the goal publishes what this one did.
	PublishNext bool `json:"publishNext,omitempty"`
}

// FilesStep saves files. Second is true when the first copy is written already.
type FilesStep struct {
	Base
	Second bool `json:"second,omitempty"`
}

// AwayStep puts the root cards away.
type AwayStep struct {
	Base
	Cards List[string] `json:"cards"`
	// UseNotSaved is as in [CardBackStep].
	UseNotSaved string `json:"useNotSaved,omitempty"`
}

// Phase is how far the step of now is.
type Phase string

// The phases.
const (
	PhaseForm Phase = "form"
	PhasePlug Phase = "plug"
	// PhasePick is the list of the new cards that are plugged in, of which the person picks one.
	PhasePick Phase = "pick"
	// PhaseLook asks how the card of the step looks. The person can skip it.
	PhaseLook   Phase = "look"
	PhasePIN    Phase = "pin"
	PhaseTouch  Phase = "touch"
	PhaseCards  Phase = "cards"
	PhaseReady  Phase = "ready"
	PhaseRun    Phase = "run"
	PhaseWork   Phase = "work"
	PhaseMissed Phase = "missed"
	PhaseDone   Phase = "done"
)

// Now is the state of the step of now.
type Now struct {
	Phase Phase `json:"phase"`
	Ask   *Ask  `json:"ask,omitempty"`
	// Missing, Extra and Wrong are names of cards that must come, that must leave, and that do no harm.
	Missing   []string `json:"missing,omitempty"`
	Extra     []string `json:"extra,omitempty"`
	Wrong     []string `json:"wrong,omitempty"`
	Fresh     string   `json:"fresh,omitempty"`
	FreshSeen int      `json:"freshSeen,omitempty"`
	// Pick is the list of the cards in PhasePick, and Gone is true when a card was pulled out while the person chose. Chose
	// is true when the card of the step was one of a list, to which the person can go back.
	Pick    []PickCard  `json:"pick,omitempty"`
	Gone    bool        `json:"gone,omitempty"`
	Chose   bool        `json:"chose,omitempty"`
	Waits   *Waits      `json:"waits,omitempty"`
	Touched int         `json:"touched,omitempty"`
	Lines   []TouchLine `json:"lines,omitempty"`
	Stop    *StopView   `json:"stop,omitempty"`
	OldKey  *OldKeyView `json:"oldKey,omitempty"`
	Places  []string    `json:"places,omitempty"`
	Root    *RootNow    `json:"root,omitempty"`
	Keyring *KeyringNow `json:"keyring,omitempty"`
	Cloud   *CloudNow   `json:"cloud,omitempty"`
	Signing *SigningNow `json:"signing,omitempty"`
	// Answered is true once the person did what this state waited for, until the step says what it wants next. The front at a
	// terminal asks nothing for such a state. The page has no need of it: its buttons do nothing then.
	Answered bool `json:"-"`
}

// Waits is the card that blinks. Until is in milliseconds since 1970.
type Waits struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Until int64  `json:"until"`
}

// The reasons of a stop.
const (
	StopLate      = "late"
	StopStopped   = "stopped"
	StopUnplugged = "unplugged"
	StopLocked    = "locked"
)

// StopView says why a step stopped.
type StopView struct {
	Why  string `json:"why"`
	Card string `json:"card,omitempty"`
}

// OldKeyView is what the page shows of the old key.
type OldKeyView struct {
	From   string   `json:"from"`
	InGPG  KeyName  `json:"inGpg"`
	File   string   `json:"file,omitempty"`
	NoFile bool     `json:"noFile,omitempty"`
	Opened *KeyName `json:"opened,omitempty"`
	// None is true when the person can say that they have no key yet.
	None bool `json:"none,omitempty"`
}

// KeyName is what a person knows a GPG key by.
type KeyName struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	Fingerprint string `json:"fingerprint"`
	Made        string `json:"made"`
}

// TouchLine is one line of the list of a step with touches.
type TouchLine struct {
	Code     string `json:"code"`
	Card     string `json:"card"`
	Key      string `json:"key"`
	Subject  string `json:"subject,omitempty"`
	Touches  int    `json:"touches"`
	Done     int    `json:"done"`
	Finished bool   `json:"finished"`
	// Again is true for a line that was finished before the step stopped, and is done once more.
	Again bool `json:"again,omitempty"`
}

// The kinds of an [Ask].
const (
	AskOpen          = "open"
	AskNewPassphrase = "new-passphrase"
	AskOldKey        = "old-key"
	AskNewPIN        = "new-pin"
	AskBegin         = "begin"
	AskYes           = "yes"
	// AskEnd is the yes that ends a key.
	AskEnd = "end"
)

// Ask is what ritueel asks next. The page draws a button for it, and the question itself is on a page of its own.
type Ask struct {
	Kind string
	// Then is what is done after an AskOpen.
	Then string
	// Shortest is the shortest new passphrase.
	Shortest int
	// PIN is the PIN that a new card gets, and PINs are those of an AskBegin.
	PIN  *PINWanted
	PINs []PINWanted
	// OldKey is true when an AskBegin wants the passphrase of the old key too.
	OldKey bool
	// Name is what the person types for an AskYes.
	Name string
}

// MarshalJSON writes the members that the kind has, and no other.
func (a Ask) MarshalJSON() ([]byte, error) {
	out := map[string]any{"kind": a.Kind}
	switch a.Kind {
	case AskOpen:
		out["then"] = map[string]string{"do": a.Then}
	case AskNewPassphrase:
		out["shortest"] = a.Shortest
	case AskNewPIN:
		out["pin"] = a.PIN
	case AskBegin:
		out["pins"], out["oldKey"] = List[PINWanted](a.PINs), a.OldKey
	case AskYes:
		out["name"] = a.Name
	case AskEnd:
		out["pins"], out["name"] = List[PINWanted](a.PINs), a.Name
	}
	return json.Marshal(out)
}

// The PINs of a [PINWanted].
const (
	PINRootCard = "root-card"
	PINGPG      = "gpg"
)

// PINWanted is a PIN that a question wants.
type PINWanted struct {
	Card      string `json:"card"`
	Which     string `json:"which"`
	Shortest  int    `json:"shortest"`
	Longest   int    `json:"longest"`
	TriesLeft int    `json:"triesLeft"`
}

// Preview is what comes out of a wish, before anything starts.
type Preview struct {
	Have     List[Have] `json:"have"`
	Also     string     `json:"also"`
	Risk     string     `json:"risk,omitempty"`
	NotBuilt []string   `json:"notBuilt,omitempty"`
	Plan     PlanView   `json:"plan"`
	Cards    *CardCount `json:"cards,omitempty"`
	Ask      *Ask       `json:"ask,omitempty"`
	// Pair are the two root cards that the person has already, which a certificate root can be put on.
	Pair []string `json:"pair,omitempty"`
}

// canStart reports whether the goal of the plan can be started.
func (p Preview) canStart() bool { return p.Plan.CanStart }

// CardCount is how many new cards a goal takes now, and how many we advise to have, with spares.
type CardCount struct {
	Now     int `json:"now"`
	Advised int `json:"advised,omitempty"`
}

// Have is one thing that the person will have.
type Have struct {
	Thing Thing  `json:"thing"`
	Text  string `json:"text"`
}

// PlanView is the plan of a [Preview].
type PlanView struct {
	Minutes  int           `json:"minutes"`
	Rows     List[PlanRow] `json:"rows"`
	Ready    string        `json:"ready"`
	Who      string        `json:"who,omitempty"`
	Guide    *Link         `json:"guide,omitempty"`
	CanStart bool          `json:"canStart"`
	Why      string        `json:"why,omitempty"`
}

// PlanRow is one part of a plan.
type PlanRow struct {
	Title string `json:"title"`
	Does  string `json:"does"`
	Needs string `json:"needs"`
}

// Link is a page outside the app, by its name and never by its address. Slug and Place are those of a page "guide", Code that of a page
// "help", and Kind that of a page "github".
type Link struct {
	Page  string `json:"page"`
	Slug  string `json:"slug,omitempty"`
	Place string `json:"place,omitempty"`
	Code  string `json:"code,omitempty"`
	Kind  string `json:"kind,omitempty"`
}

// Want is the wish of the page for a first key.
type Want struct {
	Way   string `json:"way"`
	Place string `json:"place"`
	Days  int    `json:"days"`
	Old   bool   `json:"old"`
	// OldSaid is for the page alone: the person answered the question about an old key there.
	OldSaid       bool   `json:"oldSaid,omitempty"`
	CloudSign     bool   `json:"cloudSign"`
	SignPlace     string `json:"signPlace,omitempty"`
	SharedAccount bool   `json:"sharedAccount,omitempty"`
	NewCards      bool   `json:"newCards,omitempty"`
}

// readWant reads a [Want]. ok is false for another wish.
func readWant(m window.Message) (w Want, ok bool) {
	err := m.Read(&w)
	return w, err == nil && w.Way != ""
}
