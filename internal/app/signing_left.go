package app

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what the app says of the keys in AWS KMS that a run asked for and that the main key did not sign for. The
// app saves nothing for it: the history and the requests of the bundle say it, so it is there after every end of the program.

// SigningLeftover is a key that a run asked AWS for and that no record binds.
type SigningLeftover struct {
	Ceremony, Name string
	Plan           files.CloudSigningPlan
	// ARN is "" when the journal has no name for the key, which may exist all the same. Created is then what tells it from
	// every other key: the time of its run, which the key has in a tag.
	ARN, Created string
	// Not are the keys in the same place that a main key signed for. This one is none of them.
	Not []string
	// Finished is true when the finished request of this key stands. Stands is true when its entry in ritueel.yaml stands as
	// it was too, so that the next run binds the key and makes no other.
	Finished, Stands bool
	// Beside is true when another signing key signs already: "Add a signing key" then goes on with no left key.
	Beside bool
}

const (
	leftSigningKey = "signing-key-left"
	// The words of a Left line: what can be done with the key. signingEntry is a finished key whose entry in ritueel.yaml is
	// gone or was changed: the next run goes on with it when the entry is put back. signingApply is one that stands beside
	// a key that signs already: only ritueel apply goes on with it.
	signingStands = "stands"
	signingUnused = "unused"
	signingEntry  = "entry"
	signingApply  = "apply"
	// refusedReason is the reason of the close of a run in which AWS made no key. Such a run leaves nothing.
	refusedReason = "the run stopped: no signing key was made in AWS KMS"
)

// signingHistory reads what the history says of the signing keys in AWS KMS: the names that AWS was asked for, the keys that
// the main key signed for, and those that are left. What cannot be read is an error: a name that is not known would be given
// twice, and a good key could be called left. Bound and KMS are read before.
func (sw *SoftwareFacts) signingHistory(fsys fsx.FS, closed []personalstate.ClosedAttempt) error {
	good, err := ceremony.BoundCloudKeys(fsys)
	if err != nil {
		return err
	}
	for _, name := range sw.Bound {
		if arn, _, err := finishedKey(fsys, name); err == nil && arn != "" && !slices.Contains(good, arn) {
			good = append(good, arn)
		}
	}
	sw.Good = good
	folders, err := fsx.ReadDir(fsys, "history")
	if err != nil {
		return err
	}
	for _, c := range folders {
		if fsx.HasTempPrefix(c.Name()) {
			continue
		}
		dir := "history/" + c.Name() + "/"
		raw, err := fsx.ReadFile(fsys, dir+files.PlanFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue // a close, or a run that wrote no plan
		}
		if err != nil {
			return err
		}
		plan, err := files.ReadPlan(raw)
		if err != nil {
			return err
		}
		sub, ok := plan.CloudSigningSubkey()
		if !ok || plan.CloudSigningKey.KeyARN != "" {
			continue // a plan that names its key makes none
		}
		sw.Last = plan.CloudSigningKey
		lines, cut, err := fsx.ReadJournal(fsys, dir+files.BirthsFile)
		if errors.Is(err, fs.ErrNotExist) || err == nil && len(lines)+len(cut) == 0 {
			continue // AWS was not asked
		}
		sw.Asked = append(sw.Asked, sub.Entry)
		if _, none := fsx.ReadFile(fsys, dir+files.RecordFile); none == nil || err == nil && len(lines) == 0 {
			continue // the run ended well, or it stopped while it wrote that it asks
		}
		if slices.ContainsFunc(closed, func(a personalstate.ClosedAttempt) bool {
			return a.Ceremony == c.Name() && a.Reason == refusedReason
		}) {
			continue
		}
		left := SigningLeftover{Ceremony: c.Name(), Name: sub.Entry, Plan: *plan.CloudSigningKey, Created: plan.CeremonyTime}
		for _, raw := range lines {
			if l, err := files.ReadBirthLine(raw); err == nil && l.Step != files.StepAsked {
				left.ARN = l.Place
			}
		}
		if left.ARN != "" && slices.Contains(good, left.ARN) {
			continue // a later run bound this key
		}
		if arn, _, err := finishedKey(fsys, sub.Entry); err == nil && left.ARN != "" && arn == left.ARN {
			left.Finished, left.Stands = true, sw.hasEntry(left)
		}
		left.isNot(good)
		sw.Left = append(sw.Left, left)
	}
	return nil
}

// hasEntry reports whether ritueel.yaml has the entry of the key as it was when the key was made: the engine binds no other.
func (sw *SoftwareFacts) hasEntry(k SigningLeftover) bool {
	return slices.ContainsFunc(sw.KMS, func(e SigningEntry) bool {
		return e.Name == k.Name && e.Account == k.Plan.Account && e.Region == k.Plan.Region && e.AdminRole == k.Plan.AdminRole &&
			e.SigningRole == k.Plan.SigningRole && e.DeletionRole == k.Plan.DeletionRole
	})
}

// oldEntry are the settings that the key was made with, as its plan has them and as ritueel.yaml writes them: those that differ
// from now, or all when now is nil.
func (k SigningLeftover) oldEntry(now *wanted.SigningKey) string {
	if now == nil {
		now = &wanted.SigningKey{}
	}
	var out []string
	for _, s := range []struct{ name, was, is string }{
		{"name", k.Name, now.Name},
		{"account", k.Plan.Account, now.Account},
		{"region", k.Plan.Region, now.Region},
		{"admin_role", k.Plan.AdminRole, now.AdminRole},
		{"signing_role", k.Plan.SigningRole, now.SigningRole},
		{"deletion_role", k.Plan.DeletionRole, now.DeletionRole},
	} {
		if s.was != s.is {
			out = append(out, s.name+": "+s.was)
		}
	}
	return strings.Join(out, ", ")
}

// isNot notes the good keys in the place of this one.
func (k *SigningLeftover) isNot(good []string) {
	for _, arn := range good {
		if strings.Contains(arn, ":kms:"+k.Plan.Region+":"+k.Plan.Account+":") && !slices.Contains(k.Not, arn) {
			k.Not = append(k.Not, arn)
		}
	}
}

// tellApart holds the signing keys of all bundles beside each other, since several owners can use one account: no key that a
// main key signed for is left, a key with no name is told from the good ones of all, and no name is given twice.
func tellApart(bundles []*Facts) {
	for _, f := range bundles {
		if f.Software == nil {
			continue
		}
		for _, of := range bundles {
			if of == f || of.Software == nil {
				continue
			}
			f.Software.Taken = append(append(f.Software.Taken, of.Software.Asked...), of.Software.Bound...)
			f.Software.Left = slices.DeleteFunc(f.Software.Left, func(k SigningLeftover) bool {
				return k.ARN != "" && slices.Contains(of.Software.Good, k.ARN)
			})
			for i := range f.Software.Left {
				f.Software.Left[i].isNot(of.Software.Good)
			}
		}
	}
}

// why is the word of the line for the key.
func (k SigningLeftover) why() string {
	switch {
	case k.Stands && k.Beside:
		return signingApply
	case k.Stands:
		return signingStands
	case k.Finished && !k.Beside:
		return signingEntry
	}
	return signingUnused
}

// place is where the key is.
func (k SigningLeftover) place() string {
	return "in the account " + k.Plan.Account + ", Region " + k.Plan.Region
}

// findWords say how a key whose name did not come back is found, and which keys it is not. Another key can have the same
// description, and the tag is that of one key.
func (k SigningLeftover) findWords() string {
	out := fmt.Sprintf("It has the description “a signing key of ritueel: %s” and the tag %s with the value %s.", k.Name, cloudkms.TagOpenPGPCreated, k.Created)
	if len(k.Not) > 0 {
		out += " It is not " + k.notWords() + ", which a main key signed for."
	}
	return out
}

func (k SigningLeftover) notWords() string { return strings.Join(k.Not, " or ") }

// deleteWords say which role deletes a key, and how.
func deleteWords(role string) string {
	return "Let the role " + role + " schedule its deletion, with a waiting period of 30 days: sign in with that role, and use the " +
		"AWS console under KMS in that Region, or aws kms schedule-key-deletion."
}

// foundWords say what to do with a key whose name did not come back, once it is found, and when it is not.
func (k SigningLeftover) foundWords() string {
	return "When you find a key with both, ritueel does not use it, and it costs money until it is deleted. " + deleteWords(k.Plan.DeletionRole) +
		" When no key has both, nothing is left."
}

// words say of a key that is left what it is and what can be done with it.
func (k SigningLeftover) words() []string {
	if k.ARN == "" {
		return []string{"A run may have left a key " + k.place() + ". Its name did not come back. " + k.findWords(), k.foundWords()}
	}
	first := "A run left a key in your AWS account: " + k.ARN + ". It costs money until it is deleted."
	unwanted := " When you do not want it, delete it. " + deleteWords(k.Plan.DeletionRole)
	switch k.why() {
	case signingStands:
		return []string{first, "“Add a signing key” on the page of your key goes on with it." + unwanted}
	case signingApply:
		return []string{first, "Another signing key signs already, so only ritueel apply goes on with this one." + unwanted}
	case signingEntry:
		return []string{first, "The entry " + k.Name + " of this key in ritueel.yaml is gone or was changed. Put it back as it was, and “Add a signing key” on the " +
			"page of your key goes on with this key. It had " + k.oldEntry(nil) + "." + unwanted}
	}
	return []string{first + " ritueel does not use it.", deleteWords(k.Plan.DeletionRole)}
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
		switch {
		case k.ARN == "":
			out = append(out, "An earlier run may have left a key "+k.place()+". Its name did not come back. "+k.findWords()+
				" This run does not use it, and makes a key with another name. "+k.foundWords())
		case k.Finished:
			out = append(out, "An earlier run left "+k.ARN+". The entry "+k.Name+" of this key in ritueel.yaml is gone or was changed, so this run does not use it "+
				"and makes a second key. To use the first one, stop here and put the entry back as it was: "+k.oldEntry(nil)+
				". When you do not want it, delete it. "+deleteWords(k.Plan.DeletionRole))
		default:
			out = append(out, "An earlier run left "+k.ARN+". This run does not use it and makes a second key. "+deleteWords(k.Plan.DeletionRole))
		}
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
			line := Left{Kind: leftSigningKey, Key: k.ARN, Region: k.Plan.Region, Account: k.Plan.Account, Role: k.Plan.DeletionRole, Name: k.Name, Why: k.why()}
			if k.ARN == "" {
				line.Created, line.Not = k.Created, k.notWords()
			}
			out = append(out, line)
		}
	}
	return out
}

// leftNow are the lines that the goals left, without what a release workflow needs of a key that is ended now. The caller
// holds the lock.
func (s *Sitting) leftNow() []Left {
	left := slices.DeleteFunc(slices.Clone(s.left), func(l Left) bool {
		return l.Kind == leftWorkflow && slices.ContainsFunc(s.bundles, func(f *Facts) bool {
			return f.Software != nil && slices.Contains(f.Software.EndedKeys, l.Key)
		})
	})
	// the end of a replaced pair is weeks away: the line comes from the bundle, so it is there until the old key is ended
	for _, f := range s.bundles {
		if line, ok := f.replacedLeft(); ok {
			left = append(left, line)
		}
	}
	return left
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

// closeReason is the reason that the close of the open ceremony keeps in the history, and whether AWS made no key in it.
func (s *Sitting) closeReason(open string) (reason string, noKey bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused[open] {
		return refusedReason, true
	}
	return "the run stopped", false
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
