package ceremony

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudroot"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the birth of a company's root in the cloud key service: its typed value, the making and the reading of it, its words and
// the look at a saved one.

// cloudPlanDoc is the plan as a typed value: exactly the members that [MakeCloudRootPlan] writes and [ReadPlanOut] accepts, no others.
type cloudPlanDoc struct {
	Version          int64                  `json:"version"`
	Ceremony         string                 `json:"ceremony"`
	Command          string                 `json:"command"`
	MadeAt           string                 `json:"made_at"`
	Ritueel          *buildinfo.Program     `json:"ritueel"`
	CeremonyTime     string                 `json:"ceremony_time"`
	Wanted           []files.FileRef        `json:"wanted"`
	Applies          []Change               `json:"applies"`
	LeavesOut        []LeftOut              `json:"leaves_out,omitempty"`
	LastRecordSHA256 string                 `json:"last_record_sha256,omitempty"`
	TrustSequence    int64                  `json:"trust_sequence"`
	CloudBirth       *files.CloudBirthPlan  `json:"cloud_birth"`
	Births           []PlanBirth            `json:"births"`
	Signatures       []CompanyPlanSignature `json:"signatures"`
}

// BearsCloudRoot reports whether the plan is the birth of a company's root in the cloud key service: it holds the member cloud_birth.
func (p *PlanOut) BearsCloudRoot() bool { return p != nil && p.CloudBirth != nil }

// cloudBirths are the keys to be born, in the order of the run. The place is the account and the Region: a key has no name before it exists.
func cloudBirths(b *files.CloudBirthPlan) []PlanBirth {
	var out []PlanBirth
	for _, purpose := range b.Purposes {
		out = append(out, PlanBirth{Label: b.Label, Purpose: purpose, Store: files.StoreAWSKMS, Place: b.KeyPlace()})
	}
	return out
}

// cloudWrites are the files that the birth writes into the bundle, and those that go to a folder apart.
func cloudWrites(b *files.CloudBirthPlan, sequence int64) (writes, outside []string) {
	writes = append([]string{rootsDir + "/" + b.Label + "/" + files.RootJSONFile}, files.CloudAttestationPaths(b.Label, b.CertificateOnly)...)
	for _, name := range companySetNames(b.CertificateOnly) {
		writes = append(writes, fmt.Sprintf("%s/%d-*/%s", trustDir, sequence, name))
	}
	return writes, companyOutsideFiles([]string{b.Label}, b.CertificateOnly, sequence)
}

// MakeCloudRootPlan builds the plan of the birth of a root in the cloud key service from a Found that [Find] made with that change. It reads the
// clock once, draws the serial of the certificate from Env.Rand, asks the service nothing and writes nothing.
func MakeCloudRootPlan(f *Found, env Env) (*PlanOut, error) {
	if !f.BearsCloudRoot() || f.State == nil {
		return nil, errors.New("there is no root in the cloud key service to make, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	serial, err := pki.NewSerial(env.Rand)
	if err != nil {
		return nil, fmt.Errorf("a serial number for a root certificate cannot be drawn: %w", err)
	}
	b, err := canonjson.Marshal(cloudDoc(f, t, program, serial.Text(16)))
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	return ReadPlanOut(b)
}

// cloudDoc is the plan of the birth that f asks for, at the ceremony time t and with this certificate serial.
func cloudDoc(f *Found, t time.Time, program buildinfo.Program, serial string) *cloudPlanDoc {
	birth, sequence := *f.company.cloud, f.company.sequence
	// An end that is no time of a certificate stays empty, and the reader of the plan refuses it.
	if end, err := companyKeyEnd(t); err == nil {
		birth.Ends = timeText(end)
	}
	birth.CertificateSerial = serial
	birth.Writes, birth.OutsideFiles = cloudWrites(&birth, sequence)
	return &cloudPlanDoc{
		Version:          (&files.Plan{CloudBirth: &birth}).LowestVersion(),
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		Wanted:           wantedRefs(f.Wanted),
		Applies:          slices.Clone(f.Applies),
		LeavesOut:        slices.Clone(f.LeavesOut),
		LastRecordSHA256: f.State.End,
		TrustSequence:    sequence,
		CloudBirth:       &birth,
		Births:           cloudBirths(&birth),
		Signatures:       companySignaturesOf([]string{birth.Label}, birth.CertificateOnly, sequence, t),
	}
}

// readCloudDoc is the reading of the plan by [ReadPlanOut]. files.ReadPlan judged the outline of cloud_birth and applies already.
func readCloudDoc(own []byte) (*PlanOut, []byte, error) {
	var doc cloudPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of the birth of a root in the cloud key service: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges what files.ReadPlan leaves to this package and returns the PlanOut without the bytes and the digest.
func (d *cloudPlanDoc) check() (*PlanOut, error) {
	b := d.CloudBirth
	switch {
	case d.Ritueel == nil || b == nil:
		return nil, errors.New("a member is missing")
	case d.Version != (&files.Plan{CloudBirth: b}).LowestVersion() || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case d.TrustSequence < 1:
		return nil, errors.New("trust_sequence is below 1")
	case (d.TrustSequence > 1 || d.LastRecordSHA256 != "") && !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest, or is missing after trust_sequence 1")
	}
	t, err := planTime(d.CeremonyTime)
	if err != nil {
		return nil, err
	}
	if d.Ceremony != ceremonyName(t) {
		return nil, errors.New("ceremony is not the time of the ceremony and the command")
	}
	if err := checkProgram(*d.Ritueel); err != nil {
		return nil, fmt.Errorf("ritueel: %w", err)
	}
	if err := checkCloudWanted(d.Wanted, b.CertificateOnly); err != nil {
		return nil, err
	}
	if err := checkCloudSigned(b, t); err != nil {
		return nil, err
	}
	writes, outside := cloudWrites(b, d.TrustSequence)
	switch {
	case !slices.Equal(d.Signatures, companySignaturesOf([]string{b.Label}, b.CertificateOnly, d.TrustSequence, t)):
		return nil, errors.New("signatures are not the signatures of the birth of these keys, in their order")
	case !slices.Equal(d.Births, cloudBirths(b)):
		return nil, errors.New("births are not the keys of cloud_birth, in the order of the run")
	case !slices.Equal(b.Writes, writes):
		return nil, errors.New("cloud_birth.writes")
	case !slices.Equal(b.OutsideFiles, outside):
		return nil, errors.New("cloud_birth.outside_files")
	}
	if err := checkRequestsLeftOut(d.LeavesOut); err != nil {
		return nil, err
	}
	return &PlanOut{
		Name:              d.Ceremony,
		Time:              t,
		Program:           *d.Ritueel,
		Wanted:            slices.Clone(d.Wanted),
		Applies:           slices.Clone(d.Applies),
		LeavesOut:         slices.Clone(d.LeavesOut),
		Births:            slices.Clone(d.Births),
		CloudBirth:        b,
		CompanySignatures: slices.Clone(d.Signatures),
	}, nil
}

// checkCloudSigned judges what is shown of the signed texts, the end and the key policy: each is what this version makes of the other members.
func checkCloudSigned(b *files.CloudBirthPlan, t time.Time) error {
	end, err := companyKeyEnd(t)
	if err != nil || b.Ends != timeText(end) {
		return errors.New("cloud_birth.ends is not the end of a key born at the time of the ceremony")
	}
	certificateName, userID, err := companyTexts(b.CertificateOnly, b.Name, b.ReleaseAddress, b.Label, b.Test)
	if err != nil {
		return fmt.Errorf("cloud_birth: %w", err)
	}
	if b.CertificateName != certificateName || b.UserID != userID {
		return errors.New("cloud_birth: certificate_name and user_id are not those of the name, the address, the label and the test mark")
	}
	policy, err := cloudroot.Settings(b).Policy()
	if err != nil {
		return fmt.Errorf("cloud_birth: %w", err)
	}
	if files.Digest([]byte(policy)) != b.PolicySHA256 {
		return errors.New("cloud_birth.policy_sha256 is not the digest of the key policy of these roles that this version writes")
	}
	return nil
}

// checkCloudWanted judges the list of wanted files of a plan of a root in the cloud key service: ritueel.yaml and the root files, in path order.
func checkCloudWanted(list []files.FileRef, certificateOnly bool) error {
	roots := 2
	if certificateOnly {
		roots = 1
	}
	if len(list) != roots+1 || list[0].Path != wanted.SettingsPath {
		return errors.New("wanted is not ritueel.yaml and the root files, in path order")
	}
	for i, w := range list {
		if !files.IsDigest(w.SHA256) {
			return errors.New("wanted has a file without a digest")
		}
		if i == 0 {
			continue
		}
		name, ok := strings.CutPrefix(w.Path, wanted.RootsDir+"/")
		name, yaml := strings.CutSuffix(name, ".yaml")
		if !ok || !yaml || wanted.ValidName(name) != nil || w.Path <= list[i-1].Path {
			return errors.New("wanted is not ritueel.yaml and the root files, in path order")
		}
	}
	return nil
}

// checkCloudStale refuses a saved plan that is not what the bundle asks for now: the plan is made again at its own ceremony time and with its own
// serial, and every byte of it must be the same.
func checkCloudStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
	p, err := ReadPlanOut(plan.JSON)
	if err != nil {
		return fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	found, err := Find(ctx, FindInput{FS: fsys, Now: env.Now})
	if err != nil {
		return err
	}
	stale := refused(ReasonPlanStale, "the plan makes the company's root as the bundle asked when it was made, and a wanted file or the history has changed since")
	if !p.BearsCloudRoot() || !found.BearsCloudRoot() || found.State == nil {
		return stale
	}
	again, err := canonjson.Marshal(cloudDoc(found, p.Time, p.Program, p.CloudBirth.CertificateSerial))
	if err != nil {
		return fmt.Errorf("the plan cannot be written again: %w", err)
	}
	if string(again) != string(p.JSON) {
		return stale
	}
	return nil
}

// What the words of the plan of a cloud root say of its kind.
const (
	cloudTestNote = "THIS IS A TEST ROOT (TEST ONLY): its names, certificates and armoured files say so, and its keys have the tag of a test key, which nobody can add later"
	cloudRealNote = "THIS IS A REAL ROOT, without the test mark: it is made once"
	// cloudTrustNote says what a root in a cloud account rests on.
	cloudTrustNote = "whoever controls the account can take the use of these keys, and the provider holds them: keep the account for this root alone"
)

// cloudWords returns the plan of the birth in words, one string a line, printable ASCII. The words are Proposed.
func (p *PlanOut) cloudWords() []string {
	b, esc := p.CloudBirth, jsonset.EscapeExact
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("makes the company's root %s in the cloud key service (%s): %s, each with a replica", esc(b.Label), files.StoreAWSKMS,
			plural(int64(len(b.Purposes)), "key", "keys")),
	}
	if b.CertificateOnly {
		lines = append(lines, "a certificate root only (certificate_only in ritueel.yaml): no GPG release key is made, now or later")
	}
	if b.Test {
		lines = append(lines, cloudTestNote)
	} else {
		lines = append(lines, cloudRealNote,
			"a real root is made once: a second birth gives other keys and fingerprints, and every host must then take them anew")
	}
	signed := fmt.Sprintf("signed into the certificate and the key: the company's name %s and the release address %s", jsonset.Escape(b.Name), jsonset.Escape(b.ReleaseAddress))
	if b.CertificateOnly {
		signed = "signed into the certificate: the company's name " + jsonset.Escape(b.Name)
	}
	lines = append(lines, signed,
		"  certificate name: "+jsonset.Escape(b.CertificateName))
	if !b.CertificateOnly {
		lines = append(lines, "  user ID: "+jsonset.Escape(b.UserID))
	}
	lines = append(lines,
		fmt.Sprintf("  made at %s; it ends %s", timeText(p.Time), esc(b.Ends)),
		fmt.Sprintf("account %s, Region %s, replica in %s", esc(b.Account), esc(b.Region), esc(b.ReplicaRegion)),
		"these roles are in the key policy, and nobody else:",
		"  makes the keys and may change their policy: "+esc(b.AdminRole),
		"  signs, in a ceremony: "+esc(b.CeremonyRole),
		"  makes a new replica in an emergency: "+esc(b.BreakGlassRole),
		"  schedules the deletion of a key: "+esc(b.DeletionRole),
		"the key policy has the SHA-256 "+esc(b.PolicySHA256),
		cloudTrustNote,
		"have ready: a session of the admin role and one of the ceremony role, and an empty folder outside the bundle for --revocation-dir",
		"each key costs money from the moment it is made, also when this ceremony stops; ritueel deletes no key",
		fmt.Sprintf("signatures: %d; none can be fixed before the keys are born, so each is derived from a key made in this ceremony", len(p.CompanySignatures)))
	for _, s := range p.CompanySignatures {
		reason, of := "", " of "+esc(s.Subject)
		if s.Reason != "" {
			reason = " (" + esc(s.Reason) + ")"
		}
		if s.Subject == companyListSubject {
			of = " of the key"
		}
		lines = append(lines, fmt.Sprintf("  %d: %s%s%s by key %s", s.N, esc(s.Kind), of, reason, esc(s.Key)))
	}
	lines = append(lines, "a birth that stopped is never resumed: close it, and then plan the birth again under a new label",
		"writes into the bundle:")
	for _, w := range b.Writes {
		lines = append(lines, "  "+jsonset.Escape(w))
	}
	lines = append(lines, "writes these files to the folder outside the bundle, and to no other place:")
	for _, f := range b.OutsideFiles {
		lines = append(lines, "  "+jsonset.Escape(f))
	}
	lost := "  if they are lost and the account is lost too, you cannot revoke the key, nor take it out of the root list"
	if b.CertificateOnly {
		lost = "  if they are lost and the account is lost too, you cannot take the key out of the root list"
	}
	lines = append(lines, "  keep two copies, apart from the account; they cannot sign, and whoever has one can end a key", lost)
	return append(lines, p.leftAndWanted()...)
}
