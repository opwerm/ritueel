package goalterm

import (
	"context"
	"slices"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
)

// This file is a certificate root with its key in AWS KMS at a terminal: the pages of its own steps and the words for
// "Same as". ritueel asks for no secret of AWS: the person signs in with the tools of AWS and names the profile.

const testOnlyCloud = "This version makes a test root only. Its key in AWS KMS costs money until it is deleted."

// placeIsCloud reports whether the goal is known to be about a key in AWS KMS.
func placeIsCloud(place guide.Place, g *app.GoalView) bool {
	if g != nil {
		return g.Place == string(guide.PlaceCloud)
	}
	return place == guide.PlaceCloud
}

// wishCloud is the wish for a certificate root with its key in AWS KMS.
func (w *walker) wishCloud(ctx context.Context) (string, app.Preview, error) {
	const want = `{"way":"root","place":"cloud","days":0,"old":false,"cloudSign":false}`
	p, err := w.preview(ctx, want)
	return want, p, err
}

// cloudForm does a step of its own of a root in AWS KMS, and reports false for any other step.
func (w *walker) cloudForm(ctx context.Context, step app.Step, now app.Now) (bool, error) {
	switch s := step.(type) {
	case *app.CloudSignInStep:
		return true, w.signInCloud(ctx, s, now.Cloud)
	case *app.AwayStep:
		if len(s.Cards) > 0 {
			return false, nil
		}
		if _, err := w.enter(ctx, "Put the USB sticks with your files away, in two different places. Press Enter when they are there, or type stop."); err != nil {
			return true, err
		}
		return true, w.send(ctx, map[string]any{"do": "root-away", "there": []string{}})
	}
	switch base(step).Kind {
	case app.StepCloudSettings:
		return true, w.cloudSettings(ctx)
	case app.StepSigningSettings:
		return true, w.signingSettings(ctx, now.Signing)
	}
	return false, nil
}

func (w *walker) cloudSettings(ctx context.Context) error {
	w.c.say("Type the account, the two Regions and the four roles in AWS. How they are prepared: %s", "https://ritueel.id/guides/prepare-the-cloud-root/")
	act := map[string]any{"do": "aws-settings"}
	for _, q := range []struct{ member, words string }{
		{"account", "the number of the account"}, {"region", "the Region of the key"}, {"replicaRegion", "the Region of the copy"},
		{"adminRole", "the ARN of the admin role"}, {"ceremonyRole", "the ARN of the ceremony role"},
		{"breakGlassRole", "the ARN of the break-glass role"}, {"deletionRole", "the ARN of the deletion role"},
	} {
		w.c.say("Type %s and press Enter, or type stop.", q.words)
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		act[q.member] = line
	}
	return w.send(ctx, act)
}

// signingSettings asks where the signing key of a software key shall be made.
func (w *walker) signingSettings(ctx context.Context, now *app.SigningNow) error {
	if now != nil && now.Problem != "" {
		w.c.say("%s", now.Problem)
	}
	w.c.say("Type the account, the Region and the three roles in AWS. Make the roles before you go on: https://ritueel.id/reference/bundle/")
	act := map[string]any{"do": "aws-signing-settings"}
	was := app.SigningNow{}
	if now != nil {
		was = *now
	}
	for _, q := range []struct{ member, words, was string }{
		{"account", "the number of the account", was.Account}, {"region", "the Region of the key", was.Region},
		{"adminRole", "the ARN of the admin role", was.AdminRole},
		{"signingRole", "the ARN of the signing role, which your release workflow takes", was.SigningRole},
		{"deletionRole", "the ARN of the deletion role", was.DeletionRole},
	} {
		if q.was == "" {
			w.c.say("Type %s and press Enter, or type stop.", q.words)
		} else {
			w.c.say("Type %s and press Enter, only press Enter to keep %s, or type stop.", q.words, q.was)
		}
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		if line == "" {
			line = q.was
		}
		act[q.member] = line
	}
	return w.send(ctx, act)
}

// signInCloud shows whose session each profile gives, or asks for the profiles.
func (w *walker) signInCloud(ctx context.Context, step *app.CloudSignInStep, now *app.CloudNow) error {
	if step.ReplicaRegion == "" {
		w.c.say("AWS account %s, Region %s.", step.Account, step.Region)
	} else {
		w.c.say("AWS account %s, Region %s, copy in %s.", step.Account, step.Region, step.ReplicaRegion)
	}
	if now != nil && len(now.Sessions) > 0 {
		for _, s := range now.Sessions {
			w.c.say("  The profile %s is signed in as %s", s.Profile, s.Who)
		}
		line, err := w.enter(ctx, "Press Enter to go on with these, or type other to name other profiles, or stop.", "other")
		if err != nil {
			return err
		}
		if line == "other" {
			return w.do(ctx, "aws-other")
		}
		return w.do(ctx, "aws-yes")
	}
	if now != nil && now.Problem != "" {
		w.c.say("%s", now.Problem)
	}
	w.c.say("Sign in to AWS in another terminal, for example with: aws sso login --profile NAME")
	act := map[string]any{"do": "aws-profiles"}
	for _, r := range step.Roles {
		w.c.say("The %s: %s. %s", r.Name, r.ARN, r.Does)
		w.c.say("Type the name of your profile for the %s and press Enter, or type stop.", r.Name)
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		act[r.Key] = line
	}
	return w.send(ctx, act)
}

// cloudSure says what the signature in AWS KMS is, before its plan is shown.
func (w *walker) cloudSure(step app.Step) {
	if touch, ok := step.(*app.TouchStep); ok && touch.Run == app.RunCloudKey {
		for _, line := range touch.Sure {
			w.c.say("  %s", line)
		}
		return
	}
	s, ok := step.(*app.CloudRunStep)
	if !ok {
		return
	}
	w.c.say("AWS account %s, Region %s, copy in %s.", s.Account, s.Region, s.ReplicaRegion)
	for _, f := range s.Facts {
		w.c.say("  %s: %s", f.Name, f.Text)
	}
	for _, line := range s.Sure {
		w.c.say("  %s", line)
	}
}

// cloudRan reports whether a run of the goal was one of a root in AWS KMS.
func cloudRan(runs []app.Ran) bool {
	return slices.ContainsFunc(runs, func(r app.Ran) bool { return r.CeremonyProfile != "" })
}

// cloudNotes are what a person has to know to use the commands of "Same as" for a root in AWS KMS.
func (w *walker) cloudNotes() []string {
	const signIn = "Sign in to AWS first: apply takes the session of each profile that you name."
	var notes []string
	switch {
	case w.way == waySign:
		notes = []string{"apply signs a request that lies in requests/ of that folder, with its limits in want/delegations/, and has no certificate yet. This goal wrote both. The request is signed now, so apply has nothing more to sign for it.", signIn}
	case slices.ContainsFunc(w.runs(), func(r app.Ran) bool { return r.Kind == next.CloudRoot }):
		notes = []string{
			"The commands sign what ritueel.yaml and want/ of that folder say, which this goal wrote. Run them in a bundle in which nothing was done yet. They make another key in your account, and each key costs money until it is deleted.",
			"The folder of --revocation-dir of the first run that uses it must be empty then. The second copy of the files that can end a key is a plain copy of that folder.",
			signIn,
		}
	default:
		notes = []string{"The commands renew what is due in that folder. Run them in a copy of the folder as it was before the goal.", signIn}
	}
	if w.resumed {
		notes = append(notes, startedBefore)
	}
	return notes
}
