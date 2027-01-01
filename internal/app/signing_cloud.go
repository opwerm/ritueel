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
	// Asked is true once a ceremony asked AWS for the key, so that a key may stand there. ARN and Fingerprint are those of
	// the finished key, "" while there is none.
	Asked            bool
	ARN, Fingerprint string
}

const (
	signingTitle = "Make the signing key in AWS KMS"
	// The price is that of docs/contributing/kms-run.md.
	signingPrice       = "AWS asks about USD 1 a month for the key. That was read on 2026-12-30."
	signingWaits       = "ritueel waits until AWS refuses the admin role. That can take up to 5 minutes."
	signingRealRefused = "This version makes test keys only, and these keys are not marked as test keys. Nothing was changed."
	signingWaitsFor    = "The files of your keys still wait for another step. ritueel apply does it. Then try again."
	signingPlanHas     = "A signing key in AWS KMS needs this and the two root cards."
	workflowTitle      = "What your release workflow needs"
)

// signingPart is what a goal that makes a signing key in AWS KMS holds.
type signingPart struct {
	cloud cloudAccess
	// entered is true once the person gave the place of the key in this run.
	entered bool
}

func (j *signingPart) access() *cloudAccess { return &j.cloud }

/* ---- what the bundle says ---- */

// signingEntries are the entries of signing_keys with what the bundle says of their keys.
func signingEntries(fsys fsx.FS, settings *wanted.Settings) []SigningEntry {
	var out []SigningEntry
	for _, k := range settings.SigningKeys() {
		e := SigningEntry{SigningKey: k, Asked: askedInHistory(fsys, k.Name)}
		if arn, print, err := finishedKey(fsys, k.Name); err == nil {
			e.Asked, e.ARN, e.Fingerprint = true, arn, print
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

// askedInHistory reports whether a ceremony of the bundle wrote that it asks AWS for the key of the entry.
func askedInHistory(fsys fsx.FS, name string) bool {
	ceremonies, err := fsx.ReadDir(fsys, "history")
	if err != nil {
		return false
	}
	for _, c := range ceremonies {
		dir := "history/" + c.Name() + "/"
		raw, err := fsx.ReadFile(fsys, dir+files.PlanFile)
		if err != nil {
			continue
		}
		plan, err := files.ReadPlan(raw)
		if err != nil || plan.CloudSigningKey == nil {
			continue
		}
		sub, ok := plan.CloudSigningSubkey()
		if lines, _, err := fsx.ReadJournal(fsys, dir+files.BirthsFile); ok && sub.Entry == name && err == nil && len(lines) > 0 {
			return true
		}
	}
	return false
}

// boundSigning reports whether the main key signed for the key of the entry.
func (f *Facts) boundSigning(name string) bool {
	return f.Software != nil && slices.ContainsFunc(f.Software.Signing, func(s SoftwareSigning) bool { return s.Name == name })
}

// pendingSigning is the entry whose key the main key did not sign for yet: one that AWS was asked for before any other.
func (f *Facts) pendingSigning() (entry SigningEntry, ok bool) {
	if f.Software == nil {
		return entry, false
	}
	for _, e := range f.Software.KMS {
		if !f.boundSigning(e.Name) && (!ok || e.Asked && !entry.Asked) {
			entry, ok = e, true
		}
	}
	return entry, ok
}

// cloudSigning is the signing key in AWS KMS that the main key signed for.
func (f *Facts) cloudSigning() (entry SigningEntry, ok bool) {
	if f.Software == nil {
		return entry, false
	}
	i := slices.IndexFunc(f.Software.KMS, func(e SigningEntry) bool { return f.boundSigning(e.Name) })
	if i < 0 {
		return entry, false
	}
	return f.Software.KMS[i], true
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

// abandonSigning takes out the entry that ritueel wrote, while AWS was never asked for its key.
func abandonSigning(f *Facts) error {
	e, ok := f.pendingSigning()
	if !ok || e.Asked || f.Open != "" {
		return nil
	}
	rest, ours := ownBlock(f.Dir, e.SigningKey)
	if !ours {
		return nil
	}
	return change(f.Dir, func(w *fsx.Writer) error { return put(w, f.Dir, wanted.SettingsPath, rest) })
}

// signingName is the name of a new signing key, which no key of the bundle has.
func signingName(f *Facts) string {
	stem := "release-" + f.now().UTC().Format("2006-01")
	name := stem
	for n := 2; f.boundSigning(name) || exists(f.Dir+"/want/delegations/"+name+".yaml") || exists(f.Dir+"/requests/"+name); n++ {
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
	if _, pending := f.pendingSigning(); pending || f.Open != "" {
		return "" // the entry is what waits, or the stopped run is closed first
	}
	if due, err := dueNow(f); err != nil || due != next.Nothing {
		return signingWaitsFor
	}
	return ""
}

/* ---- the steps ---- */

// signingSteps are the three steps of the key: where it shall be made, the sign-in, and the ceremony.
func (j *signingPart) signingSteps(part int, roots []string) []Work {
	made := func(f *Facts) bool { _, ok := f.cloudSigning(); return ok }
	settings := Work{View: &PlainStep{Base{Kind: StepSigningSettings, Part: part, Title: "Say where your signing key lives", Needs: "an AWS account with three roles"}},
		Done: func(f *Facts) bool { e, ok := f.pendingSigning(); return made(f) || ok && (e.Asked || j.entered) },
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
	f := l.Facts()
	var before *wanted.SigningKey
	typed := SigningNow{}
	if e, ok := f.pendingSigning(); ok {
		k := e.SigningKey
		before = &k
		typed = SigningNow{Account: k.Account, Region: k.Region, AdminRole: k.AdminRole, SigningRole: k.SigningRole, DeletionRole: k.DeletionRole}
	}
	for {
		shown := typed
		a, err := l.Form(ctx, Now{Phase: PhaseForm, Signing: &shown}, actSigningSettings)
		if err != nil {
			return err
		}
		s := a.signing
		typed = SigningNow{Account: s.Account, Region: s.Region, AdminRole: s.AdminRole, SigningRole: s.SigningRole, DeletionRole: s.DeletionRole}
		k := wanted.SigningKey{Account: s.Account, Region: s.Region, AdminRole: s.AdminRole, SigningRole: s.SigningRole, DeletionRole: s.DeletionRole}
		if before != nil {
			k.Name = before.Name
		} else {
			k.Name = signingName(l.Facts())
		}
		why, err := writeSigningEntry(l.s.dir, before, k)
		if err != nil {
			return err
		}
		if why == "" {
			j.entered = true
			return nil
		}
		typed.Problem = why
	}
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
			j.cloud.signedIn = true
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
	f := l.Facts()
	e, ok := f.pendingSigning()
	if !ok {
		return errOtherCeremony
	}
	published := f.Software.Published
	step.Card, step.Cards = published, []string{published}
	step.Sure = []string{
		fmt.Sprintf("AWS KMS makes one key in the Region %s of the account %s. It stays in that Region.", e.Region, e.Account),
		"The admin role makes it and signs with it once. Then only the signing role signs with it: " + e.SigningRole + ".",
		"The role " + e.DeletionRole + " may schedule its deletion.",
		"Your published main key on " + published + " signs for it, with one touch. That signature cannot be taken back.",
		"The key is in an AWS account. Whoever controls that account can let another role sign with it.",
		signingPrice, signingWaits, cloudUntried,
	}
	l.Change(&step)
	return l.Ceremony(ctx, Ceremony{Kind: next.Subkeys, Phase: PhaseRun, Name: f.Name, Step: &step, Cloud: true,
		Words:     boundKeyWords(published),
		SignedOut: func() { j.cloud.signedIn = false }})
}

// boundKeyWords puts the words of ritueel apply before the yes when a stopped ceremony left the finished key: no key is made
// then, and the person is asked whether they stopped that ceremony.
func boundKeyWords(published string) func(*ceremony.PlanOut, *TouchStep) {
	return func(plan *ceremony.PlanOut, step *TouchStep) {
		found := plan.FoundCloudKeyWords()
		if len(found) == 0 {
			return
		}
		found = append(found,
			"Your published main key on "+published+" signs for it, with one touch. That signature cannot be taken back.",
			ceremony.AcceptedCloudKeyLimit, signingPrice, cloudUntried)
		step.Sure = found
	}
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
	if e, ok := f.pendingSigning(); ok && e.Asked {
		words := "A key may be left in your AWS account " + e.Account + ", in " + e.Region + "."
		if e.ARN != "" {
			words = "A key is left in your AWS account: " + e.ARN + "."
		}
		return words, "The page of your key has “Add a signing key”, which goes on with it."
	}
	return "No signing key in AWS KMS is made.", "The page of your key has “Add a signing key”. " + signingPlanHas
}
