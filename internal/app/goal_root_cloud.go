package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "a certificate root" with its one root key in AWS KMS (record 0004). The engine is that of
// ritueel new and ritueel apply --admin-profile: the goal writes the folder of the keys, takes the sessions and runs the
// ceremony. The account and the roles stand in ritueel.yaml, and nothing else of AWS is kept.

type cloudRootGoal struct{}

const (
	cloudRootID = "first-root-cloud"
	placeCloud  = "cloud"
	cloudGuide  = "prepare-the-cloud-root"
	// kindCloud is the kind of a key in AWS KMS that the page draws.
	kindCloud    = "cloud"
	cloudKeyName = "Root key in AWS KMS"

	// StepCloudSettings is the step that takes the account, the Regions and the four roles.
	StepCloudSettings = "aws-settings"

	// cloudCost says what the keys cost. The prices are those of docs/contributing/kms-run.md.
	cloudCost = "AWS asks USD 1 a month for the key and USD 1 for its copy, until they are deleted (AWS prices, read 30 Dec 2026). A signature costs less than a cent."
	// cloudEnd says how a key in AWS ends.
	cloudEnd = "ritueel never deletes a key. Only the deletion role can: it schedules the deletion of the copy first and then of the key, and AWS waits 30 days."
	// cloudUntried is what the guide says of the real service.
	cloudUntried = "This was never run against the real AWS KMS."
)

// ID implements [Goal].
func (cloudRootGoal) ID() string { return cloudRootID }

// Listed says which goal of the list this is: the same as with a root on cards, whose place is another one.
func (cloudRootGoal) Listed() guide.GoalID { return guide.GoalMakeRoot }

// Read implements [Goal].
func (cloudRootGoal) Read(wish window.Message) (Job, error) {
	w, ok := readWant(wish)
	if !ok || w.Way != wayRoot || w.Place != placeCloud || w.CloudSign {
		return nil, nil
	}
	return &cloudRootJob{}, nil
}

// Resume implements [Goal].
func (cloudRootGoal) Resume(Plan) (Job, error) { return &cloudRootJob{}, nil }

// cloudRootJob is the goal with its answers.
type cloudRootJob struct {
	// name is that of the root, until the folder has it.
	name  string
	cloud cloudAccess
}

func (j *cloudRootJob) access() *cloudAccess { return &j.cloud }

// testWords is what this version takes for this goal, in place of [testOnly].
func (*cloudRootJob) testWords() string {
	return "This version makes a test root only: its keys are tagged as test keys in your account. A test key costs money like any other."
}

// Preview implements [Job].
func (j *cloudRootJob) Preview(*Facts) (any, error) {
	return Preview{
		Also: "Your root certificate is a file that you give to the machines that must trust it. The key stays in AWS KMS. " + cloudCost + " " + cloudEnd,
		Have: List[Have]{{Thing: Thing{Name: cloudKeyName, Kind: kindCloud, Role: RoleRoot, Colour: colourOf(RoleRoot, 0)},
			Text: "One root key in your AWS account, with a copy in a second Region. It never leaves the service."}},
		Plan: PlanView{Minutes: 20, CanStart: true, Who: "One person who may sign in to the admin role and the ceremony role.",
			Ready: "An AWS account that holds only these keys; four roles in it, made before; two places for files, for example two USB sticks.",
			Guide: &Link{Page: "guide", Slug: cloudGuide, Place: placeCloud},
			Rows: List[PlanRow]{
				{Title: "Prepare", Does: "Name your root. Say the account, the two Regions and the four roles.", Needs: "The roles are made before. The guide says how."},
				{Title: "Sign in", Does: "Sign in to AWS in a terminal. ritueel shows the account before anything is made.", Needs: "The admin role and the ceremony role."},
				{Title: "Root key", Does: "AWS makes the key, and you type the name of your root.", Needs: "Waits of AWS can take minutes."},
				{Title: "Root certificate", Does: "Take the file that a machine needs to trust your root.", Needs: "You give it out yourself. 2 minutes."},
			}},
	}, nil
}

// made reports whether the root of the folder is made.
func cloudMade(f *Facts) bool { return f.Root != nil && f.Root.Made }

// Outline implements [Job].
func (j *cloudRootJob) Outline(*Facts) Outline {
	out := Outline{Title: "Make my own certificate root", Way: wayRoot, Place: placeCloud, Parts: []string{"Prepare", "Root key", "Root certificate"}, Later: true}
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	add(Work{View: plain(StepRootName, 0, "Name your root", "a name for it"),
		Done: func(f *Facts) bool { return j.name != "" || f.Root != nil && f.Name != "" }, Do: j.askName})
	add(Work{View: plain(StepCloudSettings, 0, "Say the account and the roles", "the account, two Regions and four role ARNs"),
		Done: func(f *Facts) bool { return f.Root != nil && f.Root.Cloud }, Do: j.askSettings})
	add(signInWork(j, 0, func(l *Leader) string { return l.s.dir }, cloudMade, cloudAdminKey, cloudCeremonyKey))
	places := Work{View: plain(StepEndPlaces, 0, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }}
	add(places)
	add(Work{View: &CloudRunStep{Base: Base{Kind: StepCloudRun, Part: 1, Title: "Make the root key", Needs: "the sign-in to AWS"}, Run: RunCloudRoot},
		Done: cloudMade, Do: j.make})
	add(Work{View: &FilesStep{Base: Base{Kind: "files", Part: 1, Title: "Save the files that can end a key", Needs: "the second of your two places"}, Second: true},
		Do: func(ctx context.Context, l *Leader) error { return l.SaveNotices(ctx) }})
	certificate := &CertificateStep{Base: Base{Kind: "root-certificate", Part: 2, Title: "Take your root certificate", Needs: "a place for a file"},
		Colour: colourOf(RoleRoot, 0)}
	add(Work{View: certificate, Do: (&rootJob{}).saveCertificate})
	add(Work{View: &AwayStep{Base: Base{Kind: "root-away", Part: 2, Title: "Put the two places away", Needs: "two different places"}},
		Do: func(ctx context.Context, l *Leader) error {
			_, err := l.Form(ctx, Now{Phase: PhaseForm, Places: namesOf(l.places)}, actRootAway)
			return err
		}})
	return out
}

// askName asks the name of the root.
func (j *cloudRootJob) askName(ctx context.Context, l *Leader) error {
	for {
		a, err := l.Form(ctx, Now{Phase: PhaseForm}, actRootName)
		if err != nil {
			return err
		}
		if rootName.MatchString(a.name) && len(a.name) <= longestRootName && a.name != starterName {
			j.name = a.name
			return nil
		}
		if err := l.Say(ctx, "Choose another name", fmt.Sprintf("Use letters, digits, single spaces and hyphens, at most %d. The name %q is that of an empty bundle.", longestRootName, starterName)); err != nil {
			return err
		}
	}
}

// askSettings takes the account, the Regions and the roles, and makes the folder of the root.
func (j *cloudRootJob) askSettings(ctx context.Context, l *Leader) error {
	for {
		a, err := l.Form(ctx, Now{Phase: PhaseForm}, actCloudSettings)
		if err != nil {
			return err
		}
		s := a.settings
		if err := s.Check(); err != nil {
			words := strings.TrimPrefix(err.Error(), cloudkms.ErrSettings.Error()+": ")
			if err := l.Say(ctx, "Look at these values again", "ritueel cannot use them: "+words+"."); err != nil {
				return err
			}
			continue
		}
		if l.s.dir == "" {
			owner := j.name
			if owners := l.Facts().Book.Owners; len(owners) == 1 {
				owner = owners[0].Name
			}
			dir, err := l.s.cfg.Keeper.NewBundle(owner)
			if err != nil {
				return err
			}
			if err := l.s.cfg.Keeper.KeepPlan(Plan{Goal: cloudRootID, Owner: owner, Dir: dir, AgreedAt: l.s.cfg.Now()}); err != nil {
				return err
			}
			l.s.setDir(dir)
		}
		name := j.name
		if name == "" {
			name = l.Facts().Name
		}
		return startCloudRootBundle(l.s.dir, name, !l.s.cfg.RealRootCards, l.s.cfg.Now(), s)
	}
}

// startCloudRootBundle writes the folder of a certificate root with its key in AWS KMS.
func startCloudRootBundle(dir, name string, test bool, now time.Time, s cloudkms.Settings) error {
	settings := "version: 1\nname: " + quoted(name) + "\ncertificate_only: true\nroot_keys:\n  - {label: A, store: aws-kms}\n" +
		"policy:\n  stores: [piv, aws-kms]\n  min_firmware: 5.7.4\n  pin_policy: [once, always]\n" +
		"  require_name_constraints: true\n  validity_months: 13\n" +
		"aws_kms:\n  account: " + quoted(s.Account) + "\n  region: " + quoted(s.Region) + "\n  replica_region: " + quoted(s.ReplicaRegion) +
		"\n  admin_role: " + quoted(s.AdminRole) + "\n  ceremony_role: " + quoted(s.CeremonyRole) +
		"\n  break_glass_role: " + quoted(s.BreakGlassRole) + "\n  deletion_role: " + quoted(s.DeletionRole) + "\n"
	return startBundleWith(dir, bundle.StarterOptions{CertificateOnly: true, TestRoot: test, Now: now}, settings)
}

// cloudRootFacts are the lines of the page that makes the key.
func cloudRootFacts(s cloudkms.Settings) (facts []CloudFact, sure []string) {
	facts = []CloudFact{
		{Name: "What is made", Text: "One root key (ECC P-384) in " + s.Region + ", and a copy of it in " + s.ReplicaRegion + ". Your root certificate, signed by that key."},
		{Name: "Admin role", Text: s.AdminRole + " makes and reads the key. It may stop a scheduled deletion. It never signs."},
		{Name: "Ceremony role", Text: s.CeremonyRole + " is the only one that may sign with the key."},
		{Name: "Break-glass role", Text: s.BreakGlassRole + " is the only one that may copy the key to another Region later."},
		{Name: "Deletion role", Text: s.DeletionRole + " is the only one that may schedule the deletion."},
		{Name: "Cost", Text: cloudCost},
	}
	return facts, []string{"A new root key is made in your AWS account.", cloudEnd, cloudUntried}
}

// make runs the birth of the root.
func (j *cloudRootJob) make(ctx context.Context, l *Leader) error {
	s, err := cloudSettings(l.s.dir)
	if err != nil {
		return err
	}
	step := &CloudRunStep{Base: Base{Kind: StepCloudRun, Part: 1, Title: "Make the root key", Needs: "the sign-in to AWS"}, Run: RunCloudRoot,
		Account: s.Account, Region: s.Region, ReplicaRegion: s.ReplicaRegion}
	step.Facts, step.Sure = cloudRootFacts(s)
	l.Change(step)
	return l.Ceremony(ctx, Ceremony{Kind: next.CloudRoot, Phase: PhaseRun, Name: l.Facts().Name, EndNotices: l.noticeFolder,
		SignedOut: func() { j.cloud.signedIn = false }})
}

// ending implements [ender].
func (j *cloudRootJob) ending(f *Facts) ending {
	if cloudMade(f) {
		return ending{stays: []string{"Your certificate root is made: its key is in AWS KMS, and it costs money until it is deleted.", cloudEnd, needsRootCert},
			later: "This window does not offer this goal again. Your root certificate is in the folder of your keys. Look that the files that can end a key are in both of your places.",
			left:  []Left{installLeft(f.Name)}}
	}
	e := ending{stays: []string{"No root is made."}, later: "To make the root, start “Make my own certificate root” again."}
	e.stays = append(e.stays, keysOfStops(f)...)
	return e
}

// keysOfStops names the keys that the stops of the goal may have left in the account: those that a close named in its
// transcript, and those of a run that is still open.
func keysOfStops(f *Facts) []string {
	if f.Dir == "" {
		return nil
	}
	var lines []string
	closes, _ := filepath.Glob(filepath.Join(f.Dir, "history", "*-close-*", "transcript.txt")) // the pattern is right
	for _, file := range closes {
		if data, err := os.ReadFile(filepath.Clean(file)); err == nil {
			lines = append(lines, cloudKeyLines(strings.Split(string(data), "\n"))...)
		}
	}
	if f.Open != "" {
		lines = append(lines, keysLeft(context.Background(), f.env, f.Dir, f.Open)...)
	}
	said := map[string]bool{}
	lines = slices.DeleteFunc(lines, func(l string) bool {
		again := said[l]
		said[l] = true
		return again
	})
	if births, _ := filepath.Glob(filepath.Join(f.Dir, "history", "*", "births.jsonl")); len(lines) == 0 && len(births) > 0 {
		return []string{"A step that stopped may have left keys in your AWS account. The file transcript.txt in the folder history of your keys, in the folder whose name holds -close-, names them."}
	}
	return lines
}

// cloudFixedWords is what a person reads at a stop of the making of a root in AWS KMS: its settings are written once.
const cloudFixedWords = "If the account, a Region or a role is wrong, do not try again: each try can leave one more key that costs money. Stop, end this plan and begin again. ritueel writes these values once, and cannot change them."

// cloudFixedSignIn is the same at the sign-in, before any key.
const cloudFixedSignIn = " If the account or a role above is wrong, stop, end this plan and begin again: ritueel writes them once, and cannot change them."
