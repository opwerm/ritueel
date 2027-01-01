package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "a GPG key for my software": the published main key and its standby on two root cards, the signing key on
// a day-to-day card or in AWS KMS (signing_cloud.go) when the person wants one there, and the keyring file that checks the
// releases. It uses the engine as ritueel apply does, and it publishes nothing.

type softwareGoal struct{}

const softwareID = "first-software"

// The places of the signing key that the page can ask for. A card and AWS KMS are made here.
const (
	signCloud = "cloud"
	signFile  = "file"
)

// ID implements [Goal].
func (softwareGoal) ID() string { return softwareID }

// Listed says which goal of the list this is.
func (softwareGoal) Listed() guide.GoalID { return guide.GoalMakeSoftware }

// Read implements [Goal].
func (softwareGoal) Read(wish window.Message) (Job, error) {
	w, ok := readWant(wish)
	if !ok || w.Way != waySoftware || w.Place != placeCards || w.CloudSign {
		return nil, nil
	}
	switch w.SignPlace {
	case "":
		w.SignPlace = signCloud // the page proposes this
	case signCloud, placeCards, signFile:
	default:
		return nil, fmt.Errorf("%w: the signing key lives on a card, in a cloud key service or in a locked file", window.ErrMessage)
	}
	return &softwareJob{sign: w.SignPlace}, nil
}

// Resume implements [Goal].
func (softwareGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) != 2 || len(p.Days) > 1 {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	j := &softwareJob{roots: p.Roots, sign: signCloud}
	if p.Below != "" {
		j.sign = string(p.Below)
	}
	if len(p.Days) == 1 {
		j.sign, j.card = placeCards, p.Days[0]
	}
	return j, nil
}

// softwareJob is the goal with its answers. The names of the cards are chosen when the goal starts.
type softwareJob struct {
	signingPart
	// sign is where the signing key lives, and card the name of its card, "" when it is on no card.
	sign, card string
	roots      []string
	// taken are the folders that hold the keys of a software project already.
	taken []string
}

// beside takes over what the other folders hold.
func (j *softwareJob) beside(bundles []*Facts) {
	j.taken = nil
	for _, f := range bundles {
		if f.hasSoftwareKeys() {
			j.taken = append(j.taken, f.Dir)
		}
	}
}

// oneProject is why the owner gets no second software project in the app: the two keys could not be told apart.
const oneProject = "This version keeps the key of one software project for each owner, and this owner has one. " +
	"For another project, ritueel new --template software makes one in a folder of its own."

// has reports whether the owner with the name has the key of a software project in another folder than dir.
func (j *softwareJob) has(book Book, owner, dir string) bool {
	return slices.ContainsFunc(book.Owners, func(o BookOwner) bool {
		return o.Name == owner && slices.ContainsFunc(o.Bundles, func(b string) bool { return b != dir && slices.Contains(j.taken, b) })
	})
}

// names are the two root cards, and the signing card when there is one.
func (j *softwareJob) names(f *Facts) (roots []string, card string) {
	if j.roots != nil {
		return j.roots, j.card
	}
	if j.sign == placeCards {
		card = f.Book.free(roleSign, 1)[0]
	}
	return f.Book.free("root", 2), card
}

// testWords is what this version takes for this goal, in place of [testOnly].
func (*softwareJob) testWords() string { return "This version makes test keys on test cards only." }

// The touches of the goal, as the plans of the two ceremonies count them. A test holds them to the plans.
const (
	softwareKeyTouches = 13
	signingTouches     = 2
)

const (
	softwareGuide = "openpgp-sign-releases"
	// The words for the signing key that this goal does not make, as the list of what is built has them.
	signNoFile    = "A signing key in a locked file is not built yet."
	keyringBySelf = "ritueel publishes nothing of a software key yet. You publish the keyring file yourself."
	onlyNewCards  = " This version cannot put these keys on root cards that hold other keys, so it takes two new cards."
)

// Preview implements [Job].
func (j *softwareJob) Preview(f *Facts) (any, error) {
	roots, card := j.names(f)
	answers := guide.Answers{Goal: guide.GoalMakeSoftware, Key: guide.KeySoftware, Place: guide.PlaceCards, Names: guide.Names{Root: roots}}
	if card != "" {
		answers.Below, answers.Names.Signing = guide.PlaceCards, []string{card}
	}
	plan, err := guide.PlanOf(answers)
	if err != nil {
		return nil, err
	}
	p := Preview{
		Also: "Whoever checks your releases needs your public key, which ritueel saves in a keyring file. Every year you renew the keys, in about 10 minutes.",
		Plan: PlanView{Minutes: 25, Ready: readyText(plan.Ready), Who: plan.Who, CanStart: true,
			Guide: &Link{Page: "guide", Slug: softwareGuide, Place: placeCards}},
		Cards:    &CardCount{Now: 2, Advised: 4},
		NotBuilt: []string{keyringBySelf},
	}
	if pairOf(f) != nil {
		p.Also += onlyNewCards
	}
	for i, name := range roots {
		text := "A root card with your published main key, which never leaves it."
		if i == 1 {
			text = "A root card with your standby main key. It goes to another place."
		}
		p.Have = append(p.Have, Have{Thing: Thing{Name: name, Kind: KindCard, Role: RoleRoot, Colour: colourOf(RoleRoot, i)}, Text: text})
	}
	p.Plan.Rows = List[PlanRow]{
		{Title: "Prepare", Does: "Name your project. Choose one passphrase for ritueel.", Needs: "No card yet."},
		{Title: "Root cards", Does: "Make two root cards and the two main keys.", Needs: fmt.Sprintf("You need two new cards. About %d touches, 10 minutes.", 2+softwareKeyTouches)},
	}
	switch j.sign {
	case placeCards:
		p.Have = append(p.Have, Have{Thing: Thing{Name: card, Kind: KindCard, Role: roleSign, Colour: colourOf(RoleDay, f.Book.days())},
			Text: "A day-to-day card that signs your releases."})
		p.Plan.Rows = append(p.Plan.Rows, PlanRow{Title: "Signing key", Does: "Make the signing key on a card of its own.",
			Needs: fmt.Sprintf("You need one new card, and %s. About %d touches, 5 minutes.", roots[0], signingTouches)})
		p.Plan.Minutes += 5
		p.Cards = &CardCount{Now: 3, Advised: 5}
	case signFile:
		p.NotBuilt = append(p.NotBuilt, signNoFile)
	default:
		p.Have = append(p.Have, Have{Thing: Thing{Name: "AWS account", Kind: kindCloud, Role: roleSign},
			Text: "An account of Amazon Web Services with three roles. The signing key is made in AWS KMS."})
		p.Plan.Rows = append(p.Plan.Rows, PlanRow{Title: "Signing key", Does: "Make the signing key in AWS KMS. " + signingPrice,
			Needs: fmt.Sprintf("You need the sign-in to AWS, and %s. 1 touch, about 10 minutes.", roots[0])})
		p.Plan.Minutes += 10
		p.NotBuilt = append(p.NotBuilt, cloudUntried)
	}
	p.Plan.Rows = append(p.Plan.Rows,
		PlanRow{Title: "Keyring file", Does: "Save the file that checks your releases.", Needs: "You publish it yourself. 2 minutes."},
		PlanRow{Title: "Put away", Does: "The two root cards go to two different places.", Needs: "You can also do this later."})
	// with one owner the new key would be theirs
	if owners := f.Book.Owners; len(owners) == 1 && j.has(f.Book, owners[0].Name, "") {
		p.Plan.CanStart, p.Plan.Why = false, oneProject
	}
	return p, nil
}

// Outline implements [Job].
func (j *softwareJob) Outline(f *Facts) Outline {
	j.roots, j.card = j.names(f)
	out := Outline{Title: "Make a GPG key for my software", Way: waySoftware, Place: placeCards,
		Parts: []string{"Prepare", "Root cards", "Keyring file", "Put away"}}
	keyring, away := 2, 3
	inCloud := j.sign == signCloud
	if j.card != "" || inCloud {
		out.Parts = []string{"Prepare", "Root cards", "Signing key", "Keyring file", "Put away"}
		keyring, away = 3, 4
	}
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	passphrase := Work{View: plain(StepPassphrase, 0, "Choose one passphrase", "paper and a pen"), Do: func(ctx context.Context, l *Leader) error { return l.ChoosePassphrase(ctx) }}
	places := Work{View: plain(StepEndPlaces, 0, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }}
	root := &rootJob{cards: j.roots} // the two root cards are readied and adopted as those of a certificate root

	add(Work{View: plain(StepProject, 0, "Name your project", "a name and a release address"),
		Done: func(f *Facts) bool { return f.Software != nil && f.Name != "" }, Do: j.project})
	add(passphrase)
	add(places)
	for i, name := range j.roots {
		add(root.readyCard(i, name))
	}
	made := f.hasSoftwareKeys()
	// what lives only in one try is asked again when the goal goes on
	if len(f.Sealed) == 0 && root.hasCard(f, j.roots[1]) {
		add(passphrase)
	}
	for i, name := range j.roots {
		add(root.adoptCard(i, name))
	}
	if !made && root.hasCard(f, j.roots[0]) {
		add(places)
	}
	keys := &TouchStep{Base: Base{Kind: "touch", Part: 1, Title: "Make the two main keys",
		Needs: fmt.Sprintf("%s and %s, about %d touches, 5 minutes", j.roots[0], j.roots[1], softwareKeyTouches)},
		Run: RunMainKeys, Cards: j.roots, Only: true, Touches: softwareKeyTouches,
		Sure: []string{"Two new main keys are made, one on each card.", "Each carries the name of the project and its release address for ever."}}
	add(Work{View: keys, Done: func(f *Facts) bool { return f.hasSoftwareKeys() }, Do: func(ctx context.Context, l *Leader) error {
		return l.Ceremony(ctx, Ceremony{Kind: next.MainKeys, Phase: PhaseRun, Name: l.Facts().Name, Only: true, Step: keys, EndNotices: l.noticeFolder})
	}})
	files := Work{View: &FilesStep{Base: Base{Kind: "files", Part: 1, Title: "Save the files that can end a key", Needs: "the second of your two places"}, Second: true},
		Do: func(ctx context.Context, l *Leader) error { return l.SaveNotices(ctx) }}
	if j.card != "" {
		// the bundle does not say that the files were copied, but the step after this one begins with a card file
		files.Done = func(f *Facts) bool { _, there := f.Cards[j.card]; return there }
	}
	if inCloud {
		// the step after this one writes the entry of the signing key
		files.Done = func(f *Facts) bool { return f.Software != nil && len(f.Software.KMS) > 0 }
	}
	add(files)
	if inCloud {
		out.Steps = append(out.Steps, j.signingSteps(2, j.roots)...)
	}
	if j.card != "" {
		add(j.signingCard(f))
		sign := &TouchStep{Base: Base{Kind: "touch", Part: 2, Title: "Make the signing key of " + j.card,
			Needs: fmt.Sprintf("%s and %s, about %d touches, 3 minutes", j.card, j.roots[0], signingTouches)},
			Run: RunSignKey, Card: j.card, Cards: []string{j.card, j.roots[0]}, Touches: signingTouches,
			Sure: []string{j.card + " makes one key to sign your releases.", "Your published main key on " + j.roots[0] + " signs for it."}}
		add(Work{View: sign, Done: func(f *Facts) bool { return f.Cards[j.card].Keys }, Do: func(ctx context.Context, l *Leader) error {
			return l.Ceremony(ctx, Ceremony{Kind: next.Subkeys, Card: j.card, Phase: PhaseRun, Name: l.Facts().Name, Step: sign})
		}})
	}
	if inCloud {
		add(workflowWork(keyring))
	} else {
		add(keyringWork(keyring))
	}
	add(Work{View: &AwayStep{Base: Base{Kind: "root-away", Part: away, Title: "Put the root cards away", Needs: "two different places"}, Cards: j.roots}, Do: root.putAway})
	return out
}

// signingCard readies the day-to-day card of the signing key.
func (j *softwareJob) signingCard(f *Facts) Work {
	colour := colourOf(RoleDay, 0)
	if k, ok := f.Book.card(f.Cards[j.card].Serial); ok && k.Colour != "" {
		colour = k.Colour
	}
	return Work{
		View: newCardStep(2, len(j.roots)+1, j.card, roleSign, colour, "a new card"),
		Done: func(f *Facts) bool { return f.Cards[j.card].Ready },
		Do: func(ctx context.Context, l *Leader) error {
			if err := l.open(ctx, l.Facts()); err != nil {
				return err
			}
			return l.NewCard(ctx, NewCard{Name: j.card, Role: RoleDay, Colour: colour, Want: func(serial openpgpapp.Serial) error {
				return wantSigningCard(l.s.dir, j.card, serial, l.Facts().Test)
			}})
		},
	}
}

// project asks the name and the release address of the project, and makes the bundle.
func (j *softwareJob) project(ctx context.Context, l *Leader) error {
	for {
		a, err := l.Form(ctx, Now{Phase: PhaseForm}, actProject)
		if err != nil {
			return err
		}
		test := !l.s.cfg.RealRootCards
		if why := projectProblem(a.name, a.address, test); why != "" {
			if err := l.Say(ctx, "Choose another name or address", why); err != nil {
				return err
			}
			continue
		}
		if l.s.dir == "" {
			// with one owner the key is theirs, and else it gets an owner of its own name
			owner := a.name
			if owners := l.Facts().Book.Owners; len(owners) == 1 {
				owner = owners[0].Name
			}
			if j.has(l.Facts().Book, owner, "") {
				if err := l.Say(ctx, "Choose another name", oneProject); err != nil {
					return err
				}
				continue
			}
			dir, err := l.s.cfg.Keeper.NewBundle(owner)
			if err != nil {
				return err
			}
			var days []string
			if j.card != "" {
				days = []string{j.card}
			}
			plan := Plan{Goal: softwareID, Owner: owner, Dir: dir, AgreedAt: l.s.cfg.Now(), Roots: j.roots, Days: days, Below: guide.Place(j.sign)}
			if err := l.s.cfg.Keeper.KeepPlan(plan); err != nil {
				return err
			}
			l.s.setDir(dir)
		}
		return startSoftwareBundle(l.s.dir, a.name, a.address, j.roots, test, l.s.cfg.Now())
	}
}

// projectProblem is why the name and the release address cannot be written into a key, "" when they can.
func projectProblem(name, address string, test bool) string {
	const rule = "The name has letters, digits, single spaces and hyphens, and is short. The address is one that mail can reach."
	if name == starterName || address == "release@example.org" {
		return "That is the example of an empty bundle. Type the name and the release address of your own project."
	}
	if _, err := openpgp.UserID(name, rootLabels[0], address, test); err != nil {
		return rule
	}
	if _, err := wanted.ParseSettings(wanted.SettingsPath, []byte(softwareSettings(name, address, test))); err != nil {
		return rule
	}
	return ""
}

// softwareSettings is the text of ritueel.yaml of a software key. aws-kms is listed so that a signing key there can be added
// later by hand.
func softwareSettings(name, address string, test bool) string {
	stores := "piv, openpgp-card, aws-kms"
	if test {
		stores += ", software"
	}
	return "version: 1\nname: " + quoted(name) + "\nrelease_address: " + quoted(address) + "\n" +
		"policy:\n  stores: [" + stores + "]\n  min_firmware: 5.7.4\n  pin_policy: [once, always]\n" +
		"  require_name_constraints: true\n  validity_months: 13\n"
}

// startSoftwareBundle makes the bundle of a software key on the two root cards of these names, or writes its files again while
// nothing was done in it. The settings are written last: until then the project has no name.
func startSoftwareBundle(dir, name, address string, cards []string, test bool, now time.Time) error {
	opt := bundle.StarterOptions{Template: bundle.TemplateSoftware, TestRoot: test, Now: now}
	starter, err := bundle.Starter(opt)
	if err != nil {
		return err
	}
	if !exists(dir) {
		if _, err := bundle.Create(dir, opt); err != nil {
			return err
		}
	}
	root := "version: 1\nkind: openpgp\n" + testLine(person{test: test}) + "keys:\n" +
		"  - {label: " + rootLabels[0] + ", role: published, card: " + cards[0] + ", replaces: none, user_ids: [" + quoted(address) + "]}\n" +
		"  - {label: " + rootLabels[1] + ", role: standby, card: " + cards[1] + ", user_ids: [" + quoted(address) + "]}\n"
	return change(dir, func(w *fsx.Writer) error {
		for _, f := range starter { // what a program that ended in the middle of Create did not write
			if f.Path == wanted.SettingsPath || exists(filepath.Join(dir, f.Path)) {
				continue
			}
			if err := put(w, dir, f.Path, string(f.Data)); err != nil {
				return err
			}
		}
		if err := put(w, dir, openpgpRootPath, root); err != nil {
			return err
		}
		return put(w, dir, wanted.SettingsPath, softwareSettings(name, address, test))
	})
}

// wantSigningCard enters the day-to-day card with one signing key.
func wantSigningCard(dir, name string, serial openpgpapp.Serial, test bool) error {
	kind := wanted.CardDayToDay
	if test {
		kind = wanted.CardRehearsal
	}
	return change(dir, func(w *fsx.Writer) error {
		if err := put(w, dir, cardPath(name), cardText(serial, kind, "openpgp")); err != nil {
			return err
		}
		text := "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: " + name + "\ntouch: on\n"
		return put(w, dir, "want/delegations/"+delegationOf(signing, name)+".yaml", text)
	})
}

// keyringWork is the step that saves the keyring file.
func keyringWork(part int) Work {
	return Work{View: &PlainStep{Base{Kind: StepKeyring, Part: part, Title: "Save the file that checks your releases", Needs: "a place for a file"}},
		Do: saveKeyring}
}

// keyringName is the name of the keyring file with the content data in the folder dir: the project and the first end of its
// keys. An earlier file is not written over: another content gets the next number.
func keyringName(f *Facts, dir string, data []byte) string {
	end := f.DayEnd
	if end.IsZero() {
		end = f.Software.End
	}
	stem := strings.ToLower(strings.ReplaceAll(f.Name, " ", "-")) + "-keyring-until-" + end.UTC().Format("2006-01-02")
	name := stem + ".gpg"
	for n := 2; n < 100; n++ {
		have, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) || err == nil && bytes.Equal(have, data) {
			break
		}
		name = stem + "-" + strconv.Itoa(n) + ".gpg"
	}
	return name
}

// saveKeyring writes the keyring file into a folder that the person can change, and shows the fingerprints to publish.
func saveKeyring(ctx context.Context, l *Leader) error {
	var at Spot
	if len(l.places) > 0 {
		at = l.places[0]
	} else {
		folders, err := l.s.cfg.Places.Folders()
		if err != nil || len(folders) == 0 {
			return errPlace
		}
		at = folders[0]
	}
	f := l.Facts()
	data, err := fromBundle(l.s.dir, f.Software.Ring)
	if err != nil {
		return err
	}
	prints := List[CertificatePrint]{}
	for _, name := range []string{f.Software.Published, f.Software.Standby} {
		prints = append(prints, CertificatePrint{Name: name, Text: spaced(f.Prints[name])})
	}
	for {
		file := keyringName(f, at.Path, data)
		now := Now{Phase: PhaseForm, Keyring: &KeyringNow{Project: f.Name, Address: f.Software.Address, SavedIn: at.Name, File: file, Prints: prints}}
		a, err := l.Form(ctx, now, actKeyringPlace, actKeyringSave)
		if err != nil {
			return err
		}
		if a.word == actKeyringPlace {
			c, err := l.choose(ctx, chooseKeyringPlace, 0, now, "")
			if err != nil {
				return err
			}
			if c != nil && l.still(c, true) {
				at = c.spot
			}
			continue
		}
		if err := copyFile(filepath.Join(at.Path, file), data); err != nil {
			if err := l.Say(ctx, "The file is not saved", "ritueel could not write "+file+" there. Look whether the folder is there and has free space, or choose another one."); err != nil {
				return err
			}
			continue
		}
		now.Phase = PhaseDone
		_, err = l.Form(ctx, now, actNext)
		return err
	}
}

// ending is what the goal leaves when its plan is ended now.
func (j *softwareJob) ending(f *Facts) ending {
	if !f.hasSoftwareKeys() {
		return ending{stays: []string{"No main key is made."}, later: "To make the key, start “Make a GPG key for my software” again."}
	}
	roots, card := j.names(f)
	e := ending{
		stays: []string{"The main keys of " + f.Name + " are made, and they stay."},
		later: fmt.Sprintf("This window does not offer this goal again. Put %s in two different places, and look that the files that can end a key are in both of your places. "+
			"The keyring file is in the folder of your keys: publish it yourself.", strings.Join(roots, " and ")),
	}
	if j.sign == signCloud {
		stays, later := signingEnding(f)
		e.stays = append(e.stays, stays)
		e.later += " " + later
	}
	if card != "" && !f.Cards[card].Keys {
		if due, err := dueNow(f); err == nil && due != next.Nothing {
			e.stays = append(e.stays, "The files of your keys still wait for a step. "+waitsFor+"does it.")
		}
	}
	return e
}

// abandon takes out the entry of the signing key when the plan is ended before AWS was asked for the key.
func (j *softwareJob) abandon(f *Facts) error {
	if j.sign != signCloud {
		return nil
	}
	return abandonSigning(f)
}

// madeCards are the cards that the plan sets up.
func (j *softwareJob) madeCards(f *Facts) []string {
	roots, card := j.names(f)
	out := slices.Clone(roots)
	if card != "" {
		out = append(out, card)
	}
	return out
}
