package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
)

// What close does with a stopped birth of a cloud root. It names every key that the journal of births knows, with its
// replica, and says how to find one whose name never came back. It asks the service nothing and deletes nothing: the
// holder schedules the deletion with the deletion role (record 0004, rules 11 and 14).

// cloudKeyLeft is what the journal of births says of one key of the plan.
type cloudKeyLeft struct {
	purpose string
	// asked is true when the service was, or was about to be, asked for the key.
	asked bool
	// arn and replica are the names of the key and of its replica, "" for one that has no line.
	arn, replica string
	// digest is that of the public key, "" for a key that was not read back.
	digest string
}

// cloudLeft are the keys of the plan, as the journal of births knows them. A line for a key that the plan does not
// have is kept too, after them: every ARN of the journal is named.
func (f *closeFacts) cloudLeft() []cloudKeyLeft {
	var out []cloudKeyLeft
	for _, p := range f.plan.CloudBirth.Purposes {
		out = append(out, cloudKeyLeft{purpose: p})
	}
	for _, raw := range f.births {
		l, err := files.ReadBirthLine(raw)
		if err != nil {
			continue // every line was read before
		}
		at := -1
		for i := range out {
			if out[i].purpose == l.Purpose {
				at = i
			}
		}
		if at < 0 {
			out = append(out, cloudKeyLeft{purpose: l.Purpose})
			at = len(out) - 1
		}
		k := &out[at]
		k.asked = true
		switch l.Step {
		case files.StepMade:
			k.arn = l.Place
		case files.StepReplicated:
			k.replica = l.Place
		case "":
			k.digest = l.PublicKeySHA256
		}
	}
	return out
}

// cloudLines are the lines of close for a stopped birth of a cloud root.
func (f *closeFacts) cloudLines() []string {
	b, esc := f.plan.CloudBirth, jsonset.EscapeExact
	lines := []string{fmt.Sprintf("the attempt is of the birth of the root %s in the cloud key service: account %s, Region %s, with a replica in %s",
		esc(b.Label), esc(b.Account), esc(b.Region), esc(b.ReplicaRegion))}
	left := false
	for _, k := range f.cloudLeft() {
		what := "the key " + esc(k.purpose)
		if slices.Contains(b.Purposes, k.purpose) {
			what = "the " + companyKind(k.purpose)
		}
		switch {
		case !k.asked:
			lines = append(lines, what+": the journal does not say that the service was asked for it, so this run made none")
			continue
		case k.arn == "":
			lines = append(lines,
				what+": the service was asked for it and no name of a key is in the journal, so a key may exist that is named nowhere here",
				fmt.Sprintf("  look for it: in the account %s, Region %s, a multi-Region key with these tags: %s",
					esc(b.Account), esc(b.Region), strings.Join(f.cloudTags(k.purpose), ", ")))
		case k.replica == "":
			lines = append(lines, what+" was made: "+esc(k.arn),
				"  its replica may exist: "+esc(files.CloudReplicaARN(k.arn, b.ReplicaRegion)))
		default:
			lines = append(lines, what+" was made: "+esc(k.arn), "  its replica was made, or may have been: "+esc(k.replica))
		}
		if k.digest != "" {
			lines = append(lines, "  its public key was read back: SHA-256 "+k.digest)
		}
		left = true
	}
	if f.birthsCut {
		lines = append(lines, "the last line of the journal of births was cut and is not counted: it may have held the name of a key")
	}
	lines = append(lines, fmt.Sprintf("the journal of signatures lists %s", plural(int64(len(f.signs)), "signature", "signatures")))
	for _, l := range f.signs {
		lines = append(lines, "  "+string(l))
	}
	lines = append(lines, f.cloudFileLines()...)
	if left {
		lines = append(lines, "these keys are not a root: no record names them, nothing of this attempt is published, and this birth cannot be finished",
			"each key costs money until it is deleted. ritueel deletes no key and did not ask the service what stands now")
	}
	return lines
}

// cloudFileLines name the files that the stopped run left in the bundle, and those that may stand in the folder outside it.
func (f *closeFacts) cloudFileLines() []string {
	b, esc := f.plan.CloudBirth, jsonset.EscapeExact
	var lines []string
	if len(f.left.files) == 0 {
		lines = append(lines, "no finished file of the stopped run stands under roots/ or trust/")
	} else {
		lines = append(lines, "the closing record lists the files that the stopped run left under roots/ and trust/; they stay in the bundle, they are not trust, "+
			"and their certificates are not to be imported or published:")
		for _, a := range f.left.files {
			lines = append(lines, fmt.Sprintf("  %s, digest %s", esc(a.Path), a.SHA256))
		}
	}
	if len(f.signs) == 0 {
		return lines
	}
	if len(f.signs) < len(f.plan.Signatures) {
		none := "no revocation file and no removal authorisation"
		if b.CertificateOnly {
			none = "no removal authorisation"
		}
		return append(lines, "the run writes into the folder of --revocation-dir only after every signature, and the journal does not list every one: "+
			none+" of this run is there to be kept")
	}
	lines = append(lines, "the folder that the run was given with --revocation-dir may hold "+cloudOutsideWords(b)+" of these keys, "+
		"and temporary files whose names start with "+fsx.TempPrefix+"; it is outside the bundle, and this command did not look there",
		"they can have these names:")
	for _, k := range f.cloudLeft() {
		if k.purpose == port.PurposeX509Root {
			lines = append(lines, "  "+esc(k.digest)+".removal.jws")
		}
	}
	for _, reason := range b.Reasons {
		lines = append(lines, "  "+esc(f.cloudPrint())+"."+esc(reason)+".asc")
	}
	return append(lines, "never publish them; after the keys are deleted the files are worthless and may be thrown away")
}

// cloudPrint is the fingerprint of the OpenPGP primary that the journal of signatures names, or "".
func (f *closeFacts) cloudPrint() string {
	for _, raw := range f.signs {
		if l, err := files.ReadSignatureLine(raw); err == nil && !isX509Kind(l.Kind) {
			return l.Key
		}
	}
	return ""
}

// cloudTags are the tags that every key of this birth has, so that one without a known name can be found.
func (f *closeFacts) cloudTags(purpose string) []string {
	b := f.plan.CloudBirth
	tags := []string{"ritueel:root=" + jsonset.EscapeExact(b.Label), "ritueel:purpose=" + jsonset.EscapeExact(purpose)}
	if purpose == port.PurposeOpenPGPPrimary && f.plan.CeremonyTime != "" {
		tags = append(tags, "ritueel:openpgp-created="+f.plan.CeremonyTime)
	}
	if b.Test {
		tags = append(tags, "ritueel-test=true")
	}
	return tags
}

// cloudWayOn says what to do with the keys after the close.
func (f *closeFacts) cloudWayOn() []string {
	lines := []string{"the plan of this ceremony is never run again, and ritueel apply refuses it"}
	asked := false
	for _, k := range f.cloudLeft() {
		asked = asked || k.asked
	}
	if asked {
		lines = append(lines,
			"look at the audit trail of the account first, and see that no key named above signed anything",
			fmt.Sprintf("then schedule the deletion of each key named above with the role %s, the replica first, with a waiting period of 30 days; "+
				"the service deletes a key only after its replica is gone", jsonset.EscapeExact(f.plan.CloudBirth.DeletionRole)))
	}
	if slices.ContainsFunc(f.left.files, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, rootsDir+"/") }) {
		lines = append(lines, "the files under roots/ stay and nothing there is replaced")
	}
	return append(lines,
		"the next birth makes new keys: give the root a new label in root_keys of ritueel.yaml, and an empty folder for --revocation-dir",
		"do not delete or change anything in the bundle by hand")
}
