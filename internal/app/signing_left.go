package app

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file is what the app says of the keys in AWS KMS that a run asked for and that the main key did not sign for. The
// app saves nothing for it: the history and the requests of the bundle say it, so it is there after every end of the program.

// SigningLeftover is a key that a run asked AWS for and that no record binds.
type SigningLeftover struct {
	Ceremony, Name string
	Plan           files.CloudSigningPlan
	// ARN is "" when the journal has no name for the key, which may exist all the same.
	ARN string
	// Stands is true when the finished request of this key stands, so that the next run binds it and makes no other.
	Stands bool
}

const (
	leftSigningKey = "signing-key-left"
	// The words of a Left line: what can be done with the key.
	signingStands = "stands"
	signingUnused = "unused"
	// refusedReason is the reason of the close of a run in which AWS made no key. Such a run leaves nothing.
	refusedReason = "the run stopped: AWS refused to make the signing key"
)

// signingLeftovers are the keys that the history asked for and that are not bound. entries are those of ritueel.yaml, and
// bound the names that the main key signed for.
func signingLeftovers(fsys fsx.FS, bound []string, closed []personalstate.ClosedAttempt) []SigningLeftover {
	ceremonies, err := fsx.ReadDir(fsys, "history")
	if err != nil {
		return nil
	}
	var out []SigningLeftover
	for _, c := range ceremonies {
		dir := "history/" + c.Name() + "/"
		if _, err := fsx.ReadFile(fsys, dir+files.RecordFile); err == nil {
			continue // the run ended well
		}
		if slices.ContainsFunc(closed, func(a personalstate.ClosedAttempt) bool {
			return a.Ceremony == c.Name() && a.Reason == refusedReason
		}) {
			continue
		}
		raw, err := fsx.ReadFile(fsys, dir+files.PlanFile)
		if err != nil {
			continue
		}
		plan, err := files.ReadPlan(raw)
		if err != nil || plan.CloudSigningKey == nil || plan.CloudSigningKey.KeyARN != "" {
			continue // a plan that names its key makes none
		}
		sub, ok := plan.CloudSigningSubkey()
		lines, _, err := fsx.ReadJournal(fsys, dir+files.BirthsFile)
		if !ok || err != nil || len(lines) == 0 {
			continue
		}
		left := SigningLeftover{Ceremony: c.Name(), Name: sub.Entry, Plan: *plan.CloudSigningKey}
		for _, raw := range lines {
			if l, err := files.ReadBirthLine(raw); err == nil && l.Step != files.StepAsked {
				left.ARN = l.Place
			}
		}
		if arn, _, err := finishedKey(fsys, sub.Entry); err == nil && arn == left.ARN {
			if slices.Contains(bound, sub.Entry) {
				continue // a later run bound this key
			}
			left.Stands = true
		}
		out = append(out, left)
	}
	return out
}

// keyWords name the key, or say how to find one whose name did not come back.
func (k SigningLeftover) keyWords() string {
	if k.ARN != "" {
		return k.ARN
	}
	return fmt.Sprintf("a key whose name did not come back, in the account %s, Region %s, with the description “a signing key of ritueel: %s”",
		k.Plan.Account, k.Plan.Region, k.Name)
}

// deleteWords say which role deletes a key, and how.
func deleteWords(role string) string {
	return "Let the role " + role + " schedule its deletion, with a waiting period of 30 days: sign in with that role, and use the " +
		"AWS console under KMS in that Region, or aws kms schedule-key-deletion."
}

// words say of a key that is left what it is and what can be done with it.
func (k SigningLeftover) words() []string {
	const costs = "It costs money until it is deleted."
	if k.Stands {
		return []string{"A key is left in your AWS account: " + k.keyWords() + ". " + costs,
			"“Add a signing key” on the page of your key goes on with it. Or, when you do not want it: " + deleteWords(k.Plan.DeletionRole)}
	}
	first := "A key is left in your AWS account: "
	if k.ARN == "" {
		first = "A key may be left in your AWS account: "
	}
	return []string{first + strings.TrimSuffix(k.keyWords(), ".") + ". ritueel cannot use it. " + costs, deleteWords(k.Plan.DeletionRole)}
}

// unusedKeys are the keys that are left and that no run can go on with.
func (f *Facts) unusedKeys() (out []SigningLeftover) {
	if f.Software == nil {
		return nil
	}
	for _, k := range f.Software.Left {
		if !k.Stands {
			out = append(out, k)
		}
	}
	return out
}

// secondKeyWords are the lines that stand before a new key is made while an earlier one is left: never two keys silently.
func (f *Facts) secondKeyWords() (out []string) {
	for _, k := range f.unusedKeys() {
		out = append(out, "An earlier run left "+k.keyWords()+". This run does not use it and makes a second key. "+deleteWords(k.Plan.DeletionRole))
	}
	return out
}

// signingLeft are the lines of "Left to do" about keys that are left in AWS KMS. The caller holds the lock.
func (s *Sitting) signingLeft() (out []Left) {
	if s.lead != nil {
		return nil // a run says itself what it leaves
	}
	for _, f := range s.bundles {
		if f.Software == nil {
			continue
		}
		for _, k := range f.Software.Left {
			why := signingUnused
			if k.Stands {
				why = signingStands
			}
			out = append(out, Left{Kind: leftSigningKey, Key: k.ARN, Region: k.Plan.Region, Account: k.Plan.Account, Role: k.Plan.DeletionRole,
				Name: k.Name, Why: why})
		}
	}
	return out
}

// noteRefused keeps that AWS made no key in the run of the ceremony, until its close says it in the history.
func (s *Sitting) noteRefused(ceremony string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused == nil {
		s.refused = map[string]bool{}
	}
	s.refused[ceremony] = true
}

// closeReason is the reason that the close of the open ceremony keeps in the history.
func (s *Sitting) closeReason(open string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused[open] {
		return refusedReason
	}
	return "the run stopped"
}

// withoutRefused takes the runs in which AWS made no key out of the facts.
func (s *Sitting) withoutRefused(f *Facts) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.Software == nil {
		return
	}
	f.Software.Left = slices.DeleteFunc(f.Software.Left, func(k SigningLeftover) bool { return s.refused[k.Ceremony] })
}
