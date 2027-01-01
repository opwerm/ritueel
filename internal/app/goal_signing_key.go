package app

import (
	"errors"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "Add a signing key", on the page of the key of a software project whose main keys are there. It
// keeps no plan file: the bundle holds the entry, the finished request and a stopped ceremony, so a person who starts it
// again goes on where it was.

type signingKeyGoal struct{}

const (
	signingKeyID = "signing-key"
	signingGoal  = "Add a signing key"
	// wantSigningKey is the wish of the button: its key is that of the project.
	wantSigningKey = "signing-key"
)

// ID implements [Goal].
func (signingKeyGoal) ID() string { return signingKeyID }

// Listed implements [lister]: it is the second half of the goal of a software key.
func (signingKeyGoal) Listed() guide.GoalID { return guide.GoalMakeSoftware }

// Read implements [Goal].
func (signingKeyGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantSigningKey {
		return nil, nil
	}
	owner, ok := strings.CutSuffix(w.Key, softwareKeyEnd)
	if !ok {
		return nil, nil
	}
	return &addKeyJob{owner: owner, signingPart: signingPart{note: signingNoPlan}}, nil
}

// Resume implements [Goal]. This goal writes no plan file.
func (signingKeyGoal) Resume(Plan) (Job, error) {
	return nil, errors.New("app: this goal keeps no plan file")
}

// addKeyJob is the goal for one project.
type addKeyJob struct {
	signingPart
	owner, dir string
	roots      []string
}

// find implements [keyJob].
func (j *addKeyJob) find(s sight) (*Facts, error) {
	i := slices.IndexFunc(s.bundles, func(f *Facts) bool { return f.hasSoftwareKeys() && s.owner(f.Dir) == j.owner })
	if i < 0 {
		return nil, window.ErrNotNow
	}
	f := s.bundles[i]
	j.dir, j.roots = f.Dir, []string{f.Software.Published, f.Software.Standby}
	return f, nil
}

func (j *addKeyJob) bundleDir() string { return j.dir }

// Preview implements [Job].
func (j *addKeyJob) Preview(f *Facts) (any, error) {
	p := ChangesPreview{
		Lead: "Make a signing key in AWS KMS for " + f.Name + ". Your release workflow then signs, and the key never leaves the service.",
		Warn: cloudUntried,
		Rows: List[ChangeRow]{
			{Title: "Say where", Does: "Type the AWS account, the Region and three roles: admin, signing and deletion. Make the roles before."},
			{Title: "Sign in", Does: "Sign in to AWS in a terminal, with the admin role."},
			{Title: "Make the key", Does: "AWS KMS makes it, and " + f.Software.Published + " signs for it with one touch, after you type the name of the project. " + signingPrice},
			{Title: "Keyring file", Does: "Save the new file, and publish it in place of the old one."},
		},
		Ready:    "An AWS account with the three roles, the sign-in to the admin role, and " + f.Software.Published + " with its PIN.",
		CanStart: true,
	}
	// A key that is there: this goal then only says what the release workflow needs, and saves the keyring file again. So a
	// program that ended after the ceremony leaves nothing that cannot be done.
	if e, ok := f.cloudSigning(); ok {
		p.Lead, p.Warn = "Your signing key "+e.Name+" is there. See what your release workflow needs, and save the keyring file again. Nothing is made.", ""
		p.Rows = List[ChangeRow]{
			{Title: "What the workflow needs", Does: "The name of the key, the Region and the signing role, to copy by hand."},
			{Title: "Keyring file", Does: "Save the file that holds the signing key."},
		}
		p.Ready = "A place for a file."
		return p, nil
	}
	if e, ok := f.endedSigning(); ok {
		if _, pending := f.pendingSigning(); !pending {
			if _, ours := ownBlock(f.Dir, e.SigningKey); !ours {
				return p.cannot(endedWords(e.Name)), nil
			}
			p.Lead = "Your signing key " + e.Name + " is ended. Make a new one in AWS KMS for " + f.Name +
				". ritueel takes the entry of the ended key out of ritueel.yaml."
		}
	}
	var before List[ChangeRow]
	if f.Open != "" {
		before = append(before, ChangeRow{Title: "A run was stopped", Does: "You close it first. The history of your keys then says that it stopped. Another step can be due after it."})
	}
	e, pending := f.pendingSigning()
	if pending && e.ARN != "" {
		p.Lead = "Your signing key " + e.ARN + " is made in AWS KMS, and your history does not say yet that your main key signed for it. It signs for it now, and no new key is made."
		p.Rows = List[ChangeRow]{
			{Title: "Sign in", Does: "Sign in to AWS in a terminal, with the admin role."},
			{Title: "Sign for the key", Does: "You say whether you stopped the run that made it. Then " + f.Software.Published +
				" signs for it with one touch, after you type the name of the project. " + signingPrice},
			{Title: "Keyring file", Does: "Save the new file, and publish it in place of the old one."},
		}
		p.Ready = "The sign-in to the admin role, and " + f.Software.Published + " with its PIN."
		if i := slices.IndexFunc(f.Software.Left, func(k SigningLeftover) bool { return k.ARN == e.ARN && !k.Stands }); i >= 0 {
			return p.cannot("The entry " + e.Name + " in ritueel.yaml was changed after its key " + e.ARN + " was made. Put this back in the entry: " +
				f.Software.Left[i].oldEntry(&e.SigningKey) + ". Then try again. Or take " + entryOutWords(e.Name) + ", and then try again: ritueel then makes another key, and " +
				"names this one so that you can delete it."), nil
		}
	} else {
		if pending {
			before = append(before, ChangeRow{Title: "An entry is there",
				Does: "ritueel.yaml has the entry " + e.Name + ", which has no finished key yet. You see its settings first, and can change them."})
		}
		for _, words := range f.secondKeyWords() {
			before = append(before, ChangeRow{Title: "An earlier run", Does: words})
		}
	}
	p.Rows = append(before, p.Rows...)
	if why := signingRefused(f); why != "" {
		return p.cannot(why), nil
	}
	return p, nil
}

// Outline implements [Job].
func (j *addKeyJob) Outline(f *Facts) Outline {
	out := Outline{Title: signingGoal, Way: waySoftware, Place: placeCards, Parts: []string{"Signing key", "Keyring file"}, Later: true}
	out.Steps = append(j.signingSteps(0, j.roots), workflowWork(1))
	return out
}

// ending is what the goal leaves when it is ended now.
func (j *addKeyJob) ending(f *Facts) ending {
	stays, later := signingEnding(f)
	return ending{stays: []string{stays}, later: later}
}

func (j *addKeyJob) abandon(f *Facts) error { return abandonSigning(f) }
