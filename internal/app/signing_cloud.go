package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is the signing key of a software key in AWS KMS: the goal "a GPG key for my software" makes it after the main
// keys, and "Add a signing key" makes it later. Both write the entry of signing_keys into ritueel.yaml, sign in with the
// admin role and run the ceremony of ritueel apply, with the published root card.

// StepSigningSettings is the step that asks where the signing key shall be made.
const StepSigningSettings = "aws-signing-settings"

// SigningNow is the state of that step: what the person typed before, and what is wrong with it.
type SigningNow struct {
	Account      string `json:"account"`
	Region       string `json:"region"`
	AdminRole    string `json:"adminRole"`
	SigningRole  string `json:"signingRole"`
	DeletionRole string `json:"deletionRole"`
	Problem      string `json:"problem,omitempty"`
}

// SigningEntry is an entry of signing_keys, with what the bundle says of its key.
type SigningEntry struct {
	wanted.SigningKey
	// ARN and Fingerprint are those of the key of the finished request, "" while there is none.
	ARN, Fingerprint string
	// Ended is true when the main key signed for it and then ended it.
	Ended bool
}

const (
	signingTitle = "Make the signing key in AWS KMS"
	// The price is that of docs/contributing/kms-run.md.
	signingPrice       = "AWS asks about USD 1 a month for the key. That was read on 2026-12-30."
	signingWaits       = "ritueel waits until AWS refuses the admin role. That can take up to 5 minutes."
	signingRealRefused = "This version makes test keys only, and these keys are not marked as test keys. Nothing was changed."
	signingWaitsFor    = "The files of your keys still wait for another step. ritueel apply does it. Then try again."
	signingRenewFirst  = "Your keys are due for renewal. Renew them first, with “Renew for a year” on the page of your key. Then try again."
	signingNoPlan      = "This goal keeps no saved plan. When ritueel is closed before the end, start “Add a signing key” again."
	noKeyWords         = "AWS refused to make the key, and no key was made. Look at the signing role and the other settings, correct them, " +
		"and try again."
	noKeyAtAll     = "AWS refused to make the key, and no key was made. "
	noKeyAsked     = "No key was made. This step stopped on your computer before it asked AWS for one. Look whether its disk has free space, and try again."
	signingPlanHas = "A signing key in AWS KMS needs this and the two root cards."
	workflowTitle  = "What your release workflow needs"
)

// signingPart is what a goal that makes a signing key in AWS KMS holds.
type signingPart struct {
	cloud cloudAccess
	// entered is true once the person gave the place of the key in this run.
	entered bool
	// note is what else the page before the yes says.
	note string
}

func (j *signingPart) access() *cloudAccess { return &j.cloud }

/* ---- what the bundle says ---- */

// signingEntries are the entries of signing_keys with what the bundle says of their keys.
func signingEntries(fsys fsx.FS, settings *wanted.Settings) []SigningEntry {
	var out []SigningEntry
	for _, k := range settings.SigningKeys() {
		e := SigningEntry{SigningKey: k}
		if arn, print, err := finishedKey(fsys, k.Name); err == nil {
			e.ARN, e.Fingerprint = arn, print
		}
		out = append(out, e)
	}
	return out
}

// finishedKey is the name and the fingerprint of the key of the finished request of an entry.
func finishedKey(fsys fsx.FS, name string) (arn, print string, err error) {
	dir := "requests/" + name + "/"
	raw, err := fsx.ReadFile(fsys, dir+name+"."+handoff.FileProof)
	if err != nil {
		return "", "", err
	}
	proof, err := handoff.ReadProof(raw)
	if err != nil {
		return "", "", err
	}
	var evidence struct {
		KeyARN string `json:"key_arn"`
	}
	if err := json.Unmarshal(proof.Evidence, &evidence); err != nil {
		return "", "", err
	}
	raw, err = fsx.ReadFile(fsys, dir+name+"."+handoff.FileSubkey)
	if err != nil {
		return "", "", err
	}
	packet, _, err := openpgp.SplitSubkeyFile(raw, 1)
	if err != nil {
		return "", "", err
	}
	sub, err := openpgp.ReadSubkey(packet)
	if err != nil {
		return "", "", err
	}
	return evidence.KeyARN, sub.Fingerprint(), nil
}

// boundSigning reports whether the main key ever signed for the key of the entry, also for one that is ended now: the
// engine binds none of that name again.
func (f *Facts) boundSigning(name string) bool {
	return f.Software != nil && slices.Contains(f.Software.Bound, name)
}

// pendingSigning is the entry whose key the next ceremony of the bundle binds, as the engine chooses it: one with a
// finished request first, and else the first by name.
func (f *Facts) pendingSigning() (entry SigningEntry, ok bool) {
	if f.Software == nil {
		return entry, false
	}
	for _, e := range f.Software.KMS {
		if f.boundSigning(e.Name) {
			continue
		}
		stands, best := e.ARN != "", entry.ARN != ""
		if !ok || stands && !best || stands == best && e.Name < entry.Name {
			entry, ok = e, true
		}
	}
	return entry, ok
}

// cloudSigning is the signing key in AWS KMS that the main key signed for, and that is not ended.
func (f *Facts) cloudSigning() (entry SigningEntry, ok bool) {
	return f.boundEntry(false)
}

// endedSigning is an entry whose signing key is ended, while no other one signs.
func (f *Facts) endedSigning() (entry SigningEntry, ok bool) {
	if _, signs := f.cloudSigning(); signs {
		return entry, false
	}
	return f.boundEntry(true)
}

func (f *Facts) boundEntry(ended bool) (entry SigningEntry, ok bool) {
	if f.Software == nil {
		return entry, false
	}
	i := slices.IndexFunc(f.Software.KMS, func(e SigningEntry) bool { return f.boundSigning(e.Name) && e.Ended == ended })
	if i < 0 {
		return entry, false
	}
	return f.Software.KMS[i], true
}

// askedSigning reports whether a run of this bundle asked AWS for a key with the name, whatever came of it. AWS keeps the
// name in the description of the key, so a second key with it could be taken for the first.
func (f *Facts) askedSigning(name string) bool {
	return f.Software != nil && slices.Contains(f.Software.Asked, name)
}

// endedWords say what a person does with the entry of an ended key that ritueel did not write.
func endedWords(name string) string {
	return "Your signing key " + name + " is ended. Take " + entryOutWords(name) + ", and then try again."
}

// entryOutWords say, after "take", how an entry goes out of ritueel.yaml: an empty list is refused there.
func entryOutWords(name string) string {
	return "the entry " + name + " out of signing_keys in ritueel.yaml in the folder of your keys, and the line signing_keys: too when it has no other entry"
}

/* ---- the entry in ritueel.yaml ---- */

// signingBlock is the block that ritueel writes at the end of ritueel.yaml.
func signingBlock(k wanted.SigningKey) string {
	return "signing_keys:\n  - name: " + k.Name + "\n    store: aws-kms\n    account: " + quoted(k.Account) + "\n    region: " + quoted(k.Region) +
		"\n    admin_role: " + quoted(k.AdminRole) + "\n    signing_role: " + quoted(k.SigningRole) + "\n    deletion_role: " + quoted(k.DeletionRole) + "\n"
}

// ownBlock is the text of ritueel.yaml without the block that ritueel wrote for the entry, and false when the block is not
// there as ritueel writes it: then somebody wrote it by hand, and it stays.
func ownBlock(dir string, k wanted.SigningKey) (string, bool) {
	raw, err := fromBundle(dir, wanted.SettingsPath)
	if err != nil {
		return "", false
	}
	return strings.CutSuffix(string(raw), signingBlock(k))
}

// writeSigningEntry writes the entry, in place of the one that ritueel wrote before. The text is read as the settings of the
// bundle before it is written, and why is the reason of a refusal.
func writeSigningEntry(dir string, before *wanted.SigningKey, k wanted.SigningKey) (why string, _ error) {
	var text string
	if before != nil {
		rest, ours := ownBlock(dir, *before)
		if !ours {
			return "The entry of the signing key in ritueel.yaml was written by hand. Change it there.", nil
		}
		text = rest
	} else {
		raw, err := fromBundle(dir, wanted.SettingsPath)
		if err != nil {
			return "", err
		}
		text = string(raw)
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
	}
	text += signingBlock(k)
	settings := cloudkms.SigningSettings{Account: k.Account, Region: k.Region, AdminRole: k.AdminRole, SigningRole: k.SigningRole, DeletionRole: k.DeletionRole}
	if _, err := wanted.ParseSettings(wanted.SettingsPath, []byte(text)); err != nil {
		var bad *wanted.Error
		if errors.As(err, &bad) {
			return "These settings are refused: " + bad.Msg + ".", nil
		}
		return "", err
	}
	if _, err := settings.Policy(); err != nil {
		return "These settings are refused: " + err.Error() + ".", nil
	}
	return "", change(dir, func(w *fsx.Writer) error { return put(w, dir, wanted.SettingsPath, text) })
}

// abandonSigning takes out the entry that ritueel wrote, while it has no finished key. A key that a run left is said from the
// history, which stays, and so does a stopped run, which needs no entry to be closed.
func abandonSigning(f *Facts) error {
	e, ok := f.pendingSigning()
	if !ok || e.ARN != "" || exists(f.Dir+"/requests/"+e.Name) {
		return nil
	}
	rest, ours := ownBlock(f.Dir, e.SigningKey)
	if !ours {
		return nil
	}
	return change(f.Dir, func(w *fsx.Writer) error { return put(w, f.Dir, wanted.SettingsPath, rest) })
}

// signingName is the name of a new signing key. No key of the bundle has it, no run asked AWS for a key with it, and no other
// bundle on this computer has it.
func signingName(f *Facts) string {
	stem := "release-" + f.now().UTC().Format("2006-01")
	name := stem
	taken := func() bool {
		return f.boundSigning(name) || f.askedSigning(name) || slices.Contains(f.Software.Taken, name) ||
			slices.ContainsFunc(f.Software.KMS, func(e SigningEntry) bool { return e.Name == name }) ||
			exists(f.Dir+"/want/delegations/"+name+".yaml") || exists(f.Dir+"/requests/"+name)
	}
	for n := 2; taken(); n++ {
		name = stem + "-" + strconv.Itoa(n)
	}
	return name
}

// signingRefused is why no signing key can be made in AWS KMS now, "" when it can. Each refusal of the plan stands in the
// steps too.
func signingRefused(f *Facts) string {
	if !f.Test && !f.realRootCards {
		return signingRealRefused
	}
	if f.Open != "" {
		return "" // the stopped run is closed first
	}
	_, pending := f.pendingSigning()
	switch due, err := dueNow(f); {
	case err != nil:
		return signingWaitsFor
	case due == next.Nothing || due == next.Subkeys && pending:
		return ""
	case due == next.Renewal:
		return signingRenewFirst
	}
	return signingWaitsFor
}

/* ---- the steps ---- */

// signingSteps are the three steps of the key: where it shall be made, the sign-in, and the ceremony.
func (j *signingPart) signingSteps(part int, roots []string) []Work {
	made := func(f *Facts) bool { _, ok := f.cloudSigning(); return ok }
	// without a finished key the settings are shown again in each run, so that a mistyped one can be corrected
	settings := Work{View: &PlainStep{Base{Kind: StepSigningSettings, Part: part, Title: "Say where your signing key lives", Needs: "an AWS account with three roles"}},
		Done: func(f *Facts) bool { e, ok := f.pendingSigning(); return made(f) || ok && (e.ARN != "" || j.entered) },
		Do:   j.askPlace}
	signIn := &CloudSignInStep{Base: Base{Kind: StepCloudSignIn, Part: part, Title: "Sign in to AWS", Needs: "a terminal on this computer"}}
	in := Work{View: signIn, Done: func(f *Facts) bool { return j.cloud.signedIn || made(f) },
		Do: func(ctx context.Context, l *Leader) error { return j.signIn(ctx, l, *signIn) }}
	card := "your published root card"
	if len(roots) > 0 {
		card = roots[0]
	}
	run := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: signingTitle, Needs: card + " and the sign-in to AWS, 1 touch"},
		Run: RunCloudKey, Card: card, Cards: []string{card}, Touches: 1, Local: true}
	make := Work{View: run, Done: made, Do: func(ctx context.Context, l *Leader) error { return j.makeKey(ctx, l, *run) }}
	return []Work{settings, in, make}
}

// RunCloudKey makes a signing key in AWS KMS, and has the published main key sign for it.
const RunCloudKey = "cloud-key"

// askPlace asks the account, the Region and the three roles, and writes the entry.
func (j *signingPart) askPlace(ctx context.Context, l *Leader) error {
	if err := j.refuse(ctx, l); err != nil {
		return err
	}
	// a stopped run is closed first: whether a key can be made now, and what the form begins with, follow from what it left
	if l.Facts().Open != "" {
		if err := l.settle(ctx, ""); err != nil {
			return err
		}
		if err := j.refuse(ctx, l); err != nil {
			return err
		}
	}
	f := l.Facts()
	if e, ok := f.pendingSigning(); ok && e.ARN != "" {
		return nil // the closed run left the finished key: nothing is asked for it
	} else if e, ended := f.endedSigning(); ended && !ok {
		if err := l.sayEnded(ctx, f, e); err != nil {
			return err
		}
	}
	shown := startOf(f).shown()
	for {
		now := shown
		a, err := l.Form(ctx, Now{Phase: PhaseForm, Signing: &now}, actSigningSettings)
		if err != nil {
			return err
		}
		s := a.signing
		shown = SigningNow{Account: s.Account, Region: s.Region, AdminRole: s.AdminRole, SigningRole: s.SigningRole, DeletionRole: s.DeletionRole}
		// ritueel.yaml is read again: a person can change it by hand while the form stands
		if err := l.s.look(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			shown.Problem = unreadWords(err)
			continue
		}
		f := l.Facts()
		if e, ok := f.pendingSigning(); ok && e.ARN != "" {
			return nil
		}
		at := startOf(f)
		k := wanted.SigningKey{Account: s.Account, Region: s.Region, AdminRole: s.AdminRole, SigningRole: s.SigningRole, DeletionRole: s.DeletionRole}
		if at.entry != nil && !at.asked {
			k.Name = at.entry.Name
			// an entry that is sent as it stands is used as it is, whoever wrote it
			if k == *at.entry {
				j.entered = true
				return nil
			}
		}
		if at.byHand {
			shown = at.shown()
			if shown.Problem == "" {
				shown.Problem = "The entry " + at.entry.Name + " in ritueel.yaml was written by hand, so ritueel does not change it. The form shows it as it is now. " +
					"Change it in ritueel.yaml, or continue with these settings."
			}
			continue
		}
		if k.Name == "" {
			k.Name = signingName(f)
		}
		old := at.entry
		if old == nil {
			old = at.replaced
		}
		why, err := writeSigningEntry(l.s.dir, old, k)
		if err != nil {
			return err
		}
		if why == "" {
			j.entered = true
			return nil
		}
		shown.Problem = why
	}
}

// signingStart is what the form of the settings begins with.
type signingStart struct {
	// entry is the entry of ritueel.yaml that has no finished key, and replaced that of an ended key, which goes out of it.
	entry, replaced *wanted.SigningKey
	// byHand is true for an entry that ritueel did not write, and asked when AWS was asked for a key with its name.
	byHand, asked bool
	// last is where the last run was to make its key.
	last *files.CloudSigningPlan
}

func startOf(f *Facts) (at signingStart) {
	if f.Software == nil {
		return at
	}
	at.last = f.Software.Last
	if e, ok := f.pendingSigning(); ok {
		_, ours := ownBlock(f.Dir, e.SigningKey)
		at.entry, at.byHand, at.asked = &e.SigningKey, !ours, f.askedSigning(e.Name)
	} else if e, ok := f.endedSigning(); ok {
		at.replaced = &e.SigningKey
	}
	return at
}

// shown are the values that the form shows first. An entry that was written by hand and cannot be used is said at once.
func (at signingStart) shown() SigningNow {
	k := at.entry
	if k == nil {
		k = at.replaced
	}
	switch {
	case k != nil:
		now := SigningNow{Account: k.Account, Region: k.Region, AdminRole: k.AdminRole, SigningRole: k.SigningRole, DeletionRole: k.DeletionRole}
		if at.byHand && at.asked {
			now.Problem = "ritueel asked AWS for a key with the name " + k.Name + " before, and two keys never get one name. The entry " + k.Name +
				" in ritueel.yaml was written by hand, so ritueel does not change it. Give it another name there, correct it when it is wrong, and then continue."
		}
		return now
	case at.last != nil:
		return SigningNow{Account: at.last.Account, Region: at.last.Region, AdminRole: at.last.AdminRole, SigningRole: at.last.SigningRole, DeletionRole: at.last.DeletionRole}
	}
	return SigningNow{}
}

// unreadWords say that the folder of the keys cannot be read while the form stands.
func unreadWords(err error) string {
	var bad *wanted.Error
	if errors.As(err, &bad) {
		return "ritueel cannot read the folder of your keys now. The reason: " + bad.Error() + ". Correct it, and then continue."
	}
	return "ritueel cannot read the folder of your keys now. Look whether somebody changed it, and then continue."
}

// sayEnded says that the signing key is ended, and what the new one does to its entry. An entry that ritueel did not write
// stays, and the goal stops with the words for it.
func (l *Leader) sayEnded(ctx context.Context, f *Facts, e SigningEntry) error {
	if _, ours := ownBlock(f.Dir, e.SigningKey); !ours {
		if err := l.Say(ctx, haltTitle, endedWords(e.Name)); err != nil {
			return err
		}
		return errHalt
	}
	// A record names this key as one that the main key signed for, so nothing here asks a person to delete it.
	return l.Say(ctx, "Your signing key "+e.Name+" is ended",
		"When you give the place of the new key, ritueel takes the entry of the ended one out of ritueel.yaml.",
		"The ended key stays in AWS KMS as "+e.ARN+", and AWS still asks money for it. Take the signing role away from the workflow that used it.")
}

// refuse stops the goal when no signing key can be made now.
func (j *signingPart) refuse(ctx context.Context, l *Leader) error {
	why := signingRefused(l.Facts())
	if why == "" {
		return nil
	}
	if err := l.Say(ctx, haltTitle, why); err != nil {
		return err
	}
	return errHalt
}

// signingOf are the settings of the key of an entry.
func signingOf(k wanted.SigningKey) cloudkms.SigningSettings {
	return cloudkms.SigningSettings{Account: k.Account, Region: k.Region, AdminRole: k.AdminRole, SigningRole: k.SigningRole, DeletionRole: k.DeletionRole}
}

// signIn is the step "Sign in to AWS" with the admin role of the signing key, which is the only one that ritueel needs.
func (j *signingPart) signIn(ctx context.Context, l *Leader, step CloudSignInStep) error {
	e, ok := l.Facts().pendingSigning()
	if !ok {
		return errOtherCeremony
	}
	step.Account, step.Region = e.Account, e.Region
	step.Roles = List[CloudRole]{{Key: cloudAdminKey, Name: "admin role", ARN: e.AdminRole, Does: "It makes the signing key and signs with it once. Then it signs no more."}}
	l.Change(&step)
	var found []CloudSession
	problem := ""
	for {
		now := Now{Phase: PhaseForm, Cloud: &CloudNow{Profiles: map[string]string{cloudAdminKey: j.cloud.admin}, Sessions: found, Problem: problem}}
		takes := []string{actCloudProfiles}
		if len(found) > 0 {
			takes = append(takes, actCloudYes, actCloudOther)
		}
		act, err := l.Form(ctx, now, takes...)
		if err != nil {
			return err
		}
		switch act.word {
		case actCloudYes:
			j.cloud.signedIn, j.entered = true, true
			return nil
		case actCloudOther:
			found, problem = nil, ""
			continue
		}
		j.cloud.admin = act.profiles[cloudAdminKey]
		l.Show(Now{Phase: PhaseWork})
		found, problem = l.askSigningSession(ctx, signingOf(e.SigningKey), j.cloud.admin)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if problem != "" {
			j.entered = false // after a stop the settings are shown again: the admin role can be the mistake
		}
	}
}

// askSigningSession asks whose session the profile gives. It makes nothing and signs nothing.
func (l *Leader) askSigningSession(ctx context.Context, s cloudkms.SigningSettings, profile string) ([]CloudSession, string) {
	const role = "admin role"
	if !profileName.MatchString(profile) {
		return nil, badProfile(role)
	}
	admin, err := l.s.cfg.Cloud.filled().SigningAdmin(ctx, s, profile)
	var who string
	if err == nil {
		who, err = admin.Session(ctx)
	}
	if err != nil {
		return nil, l.sessionProblem(err, profile, role, s.Account)
	}
	return []CloudSession{{Key: cloudAdminKey, Profile: profile, Who: who}}, ""
}

// makeKey runs the ceremony that makes the key and binds it.
func (j *signingPart) makeKey(ctx context.Context, l *Leader, step TouchStep) error {
	if err := j.refuse(ctx, l); err != nil {
		return err
	}
	// a stopped run is closed first: another step can be due by now
	if l.Facts().Open != "" {
		if err := l.settle(ctx, ""); err != nil {
			return err
		}
		if err := j.refuse(ctx, l); err != nil {
			return err
		}
	}
	f := l.Facts()
	if _, ok := f.pendingSigning(); !ok {
		return errOtherCeremony
	}
	published := f.Software.Published
	step.Card, step.Cards = published, []string{published}
	l.Change(&step)
	return l.Ceremony(ctx, Ceremony{Kind: next.Subkeys, Phase: PhaseRun, Name: f.Name, Step: &step, Cloud: true,
		Lay:       func() (func() error, error) { return func() error { return nil }, j.newName(ctx, l) },
		Words:     j.yesWords(published, func() []string { return l.Facts().secondKeyWords() }),
		SignedOut: func() { j.cloud.signedIn = false },
		NoKey:     func() { j.entered, j.cloud.signedIn = false, false }, // the goal goes back to the first step that is not done
		Refused: func(r *ceremony.RefusedError) []string {
			e, _ := l.Facts().pendingSigning()
			return boundRefused(e, r)
		}})
}

// newName gives the entry that ritueel wrote another name before a try, when a run asked AWS for a key with its name before.
// An entry that was written by hand is not changed: the form then asks the person for another name.
func (j *signingPart) newName(ctx context.Context, l *Leader) error {
	f := l.Facts()
	e, ok := f.pendingSigning()
	if !ok || e.ARN != "" || !f.askedSigning(e.Name) {
		return nil
	}
	if _, ours := ownBlock(f.Dir, e.SigningKey); !ours {
		j.entered = false
		return errOtherSteps
	}
	k := e.SigningKey
	k.Name = signingName(f)
	why, err := writeSigningEntry(f.Dir, &e.SigningKey, k)
	if err != nil {
		return err
	}
	if why != "" { // these settings were taken before
		j.entered = false
		return errOtherSteps
	}
	return l.s.look(ctx)
}

// yesWords puts the words of the page before the yes, from the plan that is run: the key, its place and its roles are those
// of that plan. When a stopped ceremony left the finished key, no key is made, and the words are those of ritueel apply,
// which ask whether the person stopped that ceremony. second gives the lines about the keys that earlier runs left, which are
// other ones after a stop.
func (j *signingPart) yesWords(published string, second func() []string) func(*ceremony.PlanOut, *TouchStep) {
	return func(plan *ceremony.PlanOut, step *TouchStep) {
		k := plan.CloudKey()
		if k == nil {
			return
		}
		signs := "Your published main key on " + published + " signs for it, with one touch. That signature cannot be taken back."
		if found := plan.FoundCloudKeyWords(); len(found) > 0 {
			step.Sure = append(slices.Clone(found), signs, ceremony.AcceptedCloudKeyLimit, signingPrice, cloudUntried)
		} else {
			step.Sure = append(second(),
				fmt.Sprintf("AWS KMS makes one key in the Region %s of the account %s. It stays in that Region.", k.Region, k.Account),
				"The admin role makes it and signs with it once. Then only the signing role signs with it: "+k.SigningRole+".",
				"The role "+k.DeletionRole+" may schedule its deletion.",
				signs,
				"The key is in an AWS account. Whoever controls that account can let another role sign with it.",
				signingPrice, signingWaits, cloudUntried)
		}
		if j.note != "" {
			step.Sure = append(step.Sure, j.note)
		}
	}
}

// boundRefused are the words for a finished key that the engine does not bind: its reason, and the ways out in this window.
// The key is not bound yet, so its request may be taken away; that of a bound key may not.
func boundRefused(e SigningEntry, r *ceremony.RefusedError) []string {
	if e.ARN == "" {
		return nil
	}
	return []string{
		"ritueel cannot bind the signing key " + e.ARN + ". The reason: " + r.Error(),
		"Your history does not say yet that your main key signed for this key. When somebody changed the key or its policy, change it back, and try again.",
		"Or take the folder requests/" + e.Name + " out of the folder of your keys, and try again: ritueel then makes another key, and names this one so " +
			"that you can delete it. Never take away the folder of a key that your main key signed for.",
	}
}

// signingWayOn is what is said after a stop of the ceremony that left a signing key, or may have: whether the next try goes
// on with it, and else which role deletes it and how. Nothing for a run that makes none.
func (l *Leader) signingWayOn(ctx context.Context, p *planned, ceremony string) ([]string, error) {
	if p.c.Plan().CloudKey() == nil {
		return nil, nil
	}
	if err := l.s.look(ctx); err != nil {
		return nil, err
	}
	f := l.Facts()
	if f.Software == nil {
		return nil, nil
	}
	i := slices.IndexFunc(f.Software.Left, func(k SigningLeftover) bool { return k.Ceremony == ceremony })
	if i < 0 {
		return nil, nil
	}
	switch k := f.Software.Left[i]; {
	case k.ARN == "":
		// the lines of the engine before this one say how the key is found, and which keys it is not
		return []string{"The next try makes another key, with another name.", "When you find a key with that description and all those tags, ritueel does not use it. " +
			deleteWords(k.Plan.DeletionRole) + " When there is none, nothing is left."}, nil
	case k.Stands:
		return []string{"The next try goes on with this key. When you do not want it, delete it. " + deleteWords(k.Plan.DeletionRole)}, nil
	default:
		return []string{"ritueel cannot use this key again: the next try makes a second one. " + deleteWords(k.Plan.DeletionRole)}, nil
	}
}

// sayNoKey says why a run made no signing key. Only some reasons can lie in the settings, and only these bring the settings
// back.
func (l *Leader) sayNoKey(ctx context.Context, err error) error {
	words, settings, known := noKeyReason(err)
	l.settings = settings
	if !known {
		l.s.cfg.Fault(&Unworded{err}) // the cause stands only there
	}
	return l.Say(ctx, haltTitle, words)
}

// noKeyReason are the words for a run in which AWS made no key. settings says that the settings of the key can be why, and
// known that the words name the reason.
func noKeyReason(err error) (words string, settings, known bool) {
	var call *cloudkms.CallError
	switch {
	case !errors.As(err, &call):
		if s := sentence(err); s != noWords {
			return "No key was made. " + s, false, true
		}
		return noKeyAsked, false, false
	case call.Call != "CreateKey":
		return "No key was made. " + sentence(err), false, true
	}
	switch call.Code {
	case "AccessDeniedException", "MalformedPolicyDocumentException", "ValidationException", "InvalidArnException":
		return noKeyWords + " AWS gave this reason: " + call.Code + ".", true, true
	case "LimitExceededException":
		return noKeyAtAll + "Your account is at a limit of AWS KMS: " + call.Code + ". Ask AWS for a higher limit, and try again.", false, true
	case "ThrottlingException":
		return noKeyAtAll + "AWS got too many calls at that moment: " + call.Code + ". Wait some minutes, and try again.", false, true
	}
	return noKeyAtAll + "AWS gave this reason: " + call.Code + ". Look it up under CreateKey in the documentation of AWS KMS, and try again.", false, true
}

// closeNoKey closes the run that just stopped without a key, while ritueel still knows that none was made: the history then
// says it, also after a restart. A person who says no to it is asked again before the next try.
func (l *Leader) closeNoKey(ctx context.Context) error {
	if !l.noKey {
		return nil
	}
	l.noKey = false
	open := l.Facts().Open
	if open == "" {
		return nil
	}
	err := l.close(ctx, l.s.dir, open)
	if look := l.s.look(ctx); look != nil {
		return look
	}
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err == nil || errors.Is(err, ceremony.ErrNotConfirmed) || errors.Is(err, question.ErrNo):
		return nil
	}
	return l.halt(ctx, err)
}

/* ---- after the key ---- */

// auditWords are the words of ritueel apply about the audit trail of the account, for a key that was made in this goal or
// before it.
func auditWords(e SigningEntry) string {
	return "Before the first release, look in the audit trail of the account for every Sign with the key " + e.ARN +
		", by any role or user. The trail can be some minutes late. Exactly one Sign is right: the one that the role " + e.AdminRole +
		" made in the ceremony that made the key. The trials beside it have DryRun and made no signature. When there is another one, or none, " +
		"do not use the key: revoke it with ritueel revoke --lost " + e.Fingerprint
}

// workflowWork is the step that saves the keyring file, which holds the new signing key now. It says first what the release
// workflow needs, and what to look for in the audit trail. A goal that goes on says it again.
func workflowWork(part int) Work {
	w := keyringWork(part)
	w.Do = func(ctx context.Context, l *Leader) error {
		e, ok := l.Facts().cloudSigning()
		if !ok {
			return errOtherCeremony
		}
		if err := l.Say(ctx, workflowTitle,
			"Key: "+e.ARN, "Region: "+e.Region, "Signing role: "+e.SigningRole,
			"Copy these three into the settings of your release workflow. The page of this key shows them too.",
			auditWords(e)); err != nil {
			return err
		}
		line := Left{Kind: leftWorkflow, Key: e.ARN, Region: e.Region, Role: e.SigningRole}
		if !slices.Contains(l.left, line) {
			l.left = append(l.left, line)
		}
		return saveKeyring(ctx, l)
	}
	return w
}

// leftWorkflow is the line of "Left to do" with what the release workflow needs.
const leftWorkflow = "release-workflow"

// signingEnding is what stays of the signing key when a plan is ended.
func signingEnding(f *Facts) (stays, later string) {
	if e, ok := f.cloudSigning(); ok {
		return "The signing key in AWS KMS is made, and your main key signed for it.",
			"Copy what your release workflow needs from the page of the key. " + auditWords(e)
	}
	if f.Software != nil && len(f.Software.Left) > 0 {
		var words []string
		for _, k := range f.Software.Left {
			words = append(words, k.words()...)
		}
		return strings.Join(words, " "), "“Add a signing key” is on the page of your key. " + signingPlanHas
	}
	if e, ok := f.endedSigning(); ok {
		return "Your signing key " + e.Name + " in AWS KMS is ended, and no other one is made.", "The page of your key has “Add a signing key”. " + signingPlanHas
	}
	return "No signing key in AWS KMS is made.", "The page of your key has “Add a signing key”. " + signingPlanHas
}
