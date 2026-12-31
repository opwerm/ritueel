package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudroot"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
)

// This file is the run of the birth of a company's root in the cloud key service. Up to the attempt it reads, looks at the two sessions and asks the
// person; from the attempt on it makes the keys, checks them, signs, and writes the files outside the bundle first, then the bundle and the record.
// cloud_stop.go holds the words of a stop.

// The steps of a stop that only a birth in the cloud key service has.
const (
	StepCloudKeys = "cloud-keys"
	StepCloudSign = "cloud-sign"
)

// CloudSessions gives the sessions in the cloud key service. Each function takes the settings that the plan was made from. It reads the credentials of
// the caller and gives back a client; ritueel keeps no credential.
type CloudSessions struct {
	// Admin gives a session of the admin role, which makes the keys, and Ceremony one of the ceremony role, which checks them and signs.
	Admin    func(ctx context.Context, s cloudkms.Settings) (cloudkms.Admin, error)
	Ceremony func(ctx context.Context, s cloudkms.Settings) (*cloudkms.Ceremony, error)
	// SigningAdmin gives a session of the admin role of a signing key below a main GPG key.
	SigningAdmin func(ctx context.Context, s cloudkms.SigningSettings) (cloudkms.SigningAdmin, error)
	// Pause waits between two tries of a check that did not run; nil is the clock.
	Pause func(ctx context.Context, d time.Duration) error
}

// CloudRootRunIn is what the birth of a root in the cloud key service takes from outside the bundle, beside the sessions of [Env.Cloud].
type CloudRootRunIn struct {
	// RevocationDir is the folder for the files that never go into the bundle. It is required, exists, and lies outside the bundle and its work tree.
	RevocationDir string
}

// cloudKeyBorn is a key that the run made, with what the files say of it.
type cloudKeyBorn struct {
	*cloudroot.Key
	spki []byte
	// pin is the SHA-256 of the public key, and name what the journal of signatures calls the key: its pin or its fingerprint.
	pin, name string
}

// cloudRun is one run of the birth: what it holds and what it knows it did.
type cloudRun struct {
	*run
	input   CloudRootRunIn
	birth   *files.CloudBirthPlan
	outside outsideFolder

	admin    cloudkms.Admin
	ceremony *cloudkms.Ceremony
	// births and lines are the lines that the two journals took.
	births, lines [][]byte
	keys          []cloudKeyBorn
	checkedAt     string
	// open is the key that is open for signatures, and current the signature that was asked for and has no line yet.
	open    *cloudkms.Key
	current *CompanySignature
	// signed are the digests of the signatures, by label, kind and reason.
	signed map[[3]string]string
	made   *CompanyMade
	bundle []CompanyFile
	roots  []RootInfo

	// attempt and record are notWritten, writeTried or written.
	attempt, record          int
	bundleTried, scriptTried bool
}

// keptJournal is a journal that keeps the lines that it took.
type keptJournal struct {
	Journal
	lines *[][]byte
}

func (j keptJournal) Append(line []byte) error {
	if err := j.Journal.Append(line); err != nil {
		return err
	}
	*j.lines = append(*j.lines, bytes.Clone(line))
	return nil
}

// runCloudRoot is apply of the plan of the birth of a root in the cloud key service. Every fault from the attempt on is a [*StoppedError].
func (r *run) runCloudRoot() (*Done, error) {
	s := &cloudRun{run: r, signed: map[[3]string]string{}}
	defer func() {
		s.closeKey()
		s.outside.close()
	}()
	if err := s.prepare(); err != nil {
		return nil, err
	}
	return s.attemptAndBear()
}

func (s *cloudRun) closeKey() {
	if s.open != nil {
		_ = s.open.Close()
		s.open = nil
	}
}

// cloudRefusal gives an error of a session, of a check or of the configuration of the caller the code that a program reads. Any other error stays.
func cloudRefusal(err error) error {
	var refusal *cloudkms.Refusal
	var address *cloudkms.AddressError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &address):
		return &BackendError{Reasons: []string{string(cloudkms.CodeAddress)}, Msg: address.Error()}
	case errors.Is(err, cloudkms.ErrNoCredentials):
		return &BackendError{Reasons: []string{string(cloudkms.CodeSession)}, Msg: causeText(err) + "; nothing was written"}
	case errors.As(err, &refusal) && refusal.Code == cloudkms.CodeSession:
		return &BackendError{Reasons: []string{string(refusal.Code)}, Msg: causeText(err) + "; nothing was written"}
	case errors.As(err, &refusal):
		return &RefusedError{Reasons: []string{string(refusal.Code)}, Msg: causeText(err) + "; nothing was written"}
	}
	return ownErr(err, "the cloud key service could not be asked: %s; nothing was written", causeText(err))
}

// prepare is the run up to the attempt. It makes no key.
func (s *cloudRun) prepare() error {
	if err := s.beginKind(kindCloudRoot); err != nil {
		return err
	}
	s.birth, s.input = s.plan.CloudBirth, s.in.CloudRoot
	if s.in.Env.Cloud.Admin == nil || s.in.Env.Cloud.Ceremony == nil {
		return ownf("the input of the run of a birth in the cloud key service is not whole; nothing was written")
	}
	if err := s.judge(); err != nil {
		return err
	}
	if s.in.Saved {
		if err := checkVersion(s.in.Env, s.plan); err != nil {
			return err
		}
	}
	// the creation time of the keys and every end come from the ceremony time, so the plan has an age
	if err := s.checkChangeClock(); err != nil {
		return err
	}
	folder, err := NewFolder(s.in.Writer, s.plan.Name)
	if err != nil {
		return err
	}
	s.folder = folder
	if s.in.Saved {
		if s.copies, err = folder.Adopt(s.plan.JSON); err != nil {
			return fmt.Errorf("the plan folder is not the folder that the plan describes, and nothing was written: %w", err)
		}
	} else {
		s.copies = slices.Clone(s.in.Wanted)
	}
	s.outside = outsideFolder{name: companyOutsideName, files: len(s.birth.OutsideFiles)}
	if err := s.outside.open(s.input.RevocationDir, s.in.BundleDir); err != nil {
		return err
	}
	if err := s.connect(); err != nil {
		return err
	}
	if err := s.show(); err != nil {
		return err
	}
	s.limitShown = false // the words of a birth hold no accepted limit
	if err := s.confirm(); err != nil {
		return err
	}
	now, err := s.in.Env.now()
	if err != nil {
		return err
	}
	s.confirmed = timeText(now)
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.checkChangeClock(); err != nil {
		return err
	}
	if err := s.judge(); err != nil {
		return err
	}
	// the person took time, and a session ends by the clock
	if err := s.sessions(); err != nil {
		return err
	}
	if err := s.writeFolder(); err != nil {
		return err
	}
	if err := s.takesBundle(); err != nil {
		return s.planned(err)
	}
	// the state once more, immediately before the attempt
	if err := s.judge(); err != nil {
		return s.planned(err)
	}
	return s.planned(s.outside.probe())
}

// connect takes the two sessions and looks at both, before a person confirms anything.
func (s *cloudRun) connect() error {
	settings := cloudroot.Settings(s.birth)
	var err error
	if s.admin, err = s.in.Env.Cloud.Admin(s.ctx, settings); err != nil {
		return cloudRefusal(err)
	}
	if s.ceremony, err = s.in.Env.Cloud.Ceremony(s.ctx, settings); err != nil {
		return cloudRefusal(err)
	}
	return s.sessions()
}

// sessions asks whose the two sessions are.
func (s *cloudRun) sessions() error {
	if _, err := s.admin.Session(s.ctx); err != nil {
		return cloudRefusal(err)
	}
	_, err := s.ceremony.Session(s.ctx)
	return cloudRefusal(err)
}

// judge judges the state of the bundle: the history holds, no attempt is open, the plan is what the bundle asks for now and the folder of a saved
// plan was not used.
func (s *cloudRun) judge() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	if err := refuseWhileOpenBundle(fsys, insp.State); err != nil {
		return err
	}
	if err := checkCloudStale(s.ctx, fsys, s.in.Env, s.plan); err != nil {
		return err
	}
	if s.in.Saved {
		if err := refuseUsedPlan(fsys, s.plan.Name); err != nil {
			return err
		}
	}
	s.recordsBefore = insp.State.Records
	return nil
}

// attemptAndBear is the run from the attempt on.
func (s *cloudRun) attemptAndBear() (*Done, error) {
	now, err := s.in.Env.now()
	if err == nil {
		err = s.ctx.Err()
	}
	if err != nil {
		return nil, s.stopCloud(StepAttempt, err)
	}
	s.started = timeText(now)
	trace, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, StartedAt: s.started})
	if err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt and made no key; look at the folder and at ritueel check history",
					jsonset.EscapeExact(s.plan.Name)),
			}
		}
		s.attempt = writeTried
		return nil, s.stopCloud(StepAttempt, err)
	}
	s.attempt = written
	if err := s.lookAgainSetup(); err != nil {
		return nil, s.stopCloud(StepLookAgain, err)
	}
	if err := s.makeKeys(trace); err != nil {
		return nil, s.stopCloud(StepCloudKeys, err)
	}
	if err := s.trial(); err != nil {
		return nil, s.stopCloud(StepCloudSign, err)
	}
	if err := s.sign(trace); err != nil {
		return nil, s.stopCloud(StepCloudSign, err)
	}
	// The revocations exist in memory only, so their files come before anything else can fail, and before a line is printed: a closed pipe ends the
	// process at a print.
	if err := s.outside.write(s.outsideFiles()); err != nil {
		return nil, s.stopCloud(StepRevocationFiles, err)
	}
	s.console.Err("wrote: %s, into the folder outside the bundle", cloudOutsideWords(s.birth))
	if err := s.closeJournals(); err != nil {
		return nil, s.stopCloud(StepJournals, err)
	}
	record, err := s.bundleFiles()
	if err == nil {
		err = s.writeBundle()
	}
	if err != nil {
		return nil, s.stopCloud(StepArtifacts, err)
	}
	// the digests go into the transcript, so the record holds them too
	s.printOutsideDigests()
	script, err := s.console.Transcript()
	if err == nil {
		err = s.ctx.Err()
	}
	if err == nil {
		s.scriptTried = true
		err = s.folder.WriteTranscript(script)
	}
	if err != nil {
		return nil, s.stopCloud(StepTranscript, err)
	}
	// No line is printed from here to the write of the record.
	if err := s.lookBeforeRecord(); err != nil {
		return nil, s.stopCloud(StepLookAgain, err)
	}
	rb, err := s.writeRecord(record)
	if err != nil {
		return nil, s.stopCloud(StepRecord, err)
	}
	done, err := s.checkBirth(rb)
	if err != nil {
		return nil, s.stopCloud(StepCheck, err)
	}
	return done, nil
}

// makeKeys makes the keys and their replicas, and lets the ceremony role check each of them.
func (s *cloudRun) makeKeys(trace Trace) error {
	made, err := cloudroot.Make(s.ctx, cloudroot.MakeIn{
		Plan: s.plan.Plan, Births: keptJournal{trace.Births(), &s.births}, Now: s.in.Env.Now, Admin: s.admin, Ceremony: s.ceremony,
		Say:   func(line string) { s.console.Err("%s", line) },
		Pause: s.in.Env.Cloud.Pause,
	})
	if err != nil {
		return err
	}
	for _, k := range made {
		spki, err := x509.MarshalPKIXPublicKey(k.Born.PublicKey)
		if err != nil {
			return ownErr(err, "the public key of the %s cannot be written", companyKind(k.Purpose))
		}
		born := cloudKeyBorn{Key: k, spki: spki, pin: digestHex(spki)}
		if born.name = born.pin; k.Purpose == port.PurposeOpenPGPPrimary {
			if born.name, err = openpgp.Fingerprint(k.Born.PublicKey, s.plan.Time); err != nil {
				return ownErr(err, "the fingerprint of the %s cannot be computed", companyKind(k.Purpose))
			}
			s.console.Err("the %s has the fingerprint %s", companyKind(k.Purpose), born.name)
		}
		s.keys = append(s.keys, born)
	}
	now, err := s.in.Env.now()
	if err != nil {
		return err
	}
	s.checkedAt = timeText(now)
	s.console.Err("every check of the ceremony role passed on each key and on its replica")
	return s.stands()
}

// stands is the look at the context and at the console before a signature.
func (s *cloudRun) stands() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if _, err := s.console.Transcript(); err != nil {
		return ownErr(err, "a line could not be shown")
	}
	return nil
}

// key is the key of a purpose that the run made, or nil.
func (s *cloudRun) key(purpose string) *cloudKeyBorn {
	for i := range s.keys {
		if s.keys[i].Purpose == purpose {
			return &s.keys[i]
		}
	}
	return nil
}

// sign makes the signatures of the plan. The checks of a key run again before each one.
func (s *cloudRun) sign(trace Trace) error {
	serial, ok := new(big.Int).SetString(s.birth.CertificateSerial, 16)
	if !ok {
		return ownf("the serial of the certificate of the plan is not a number")
	}
	attested := map[CompanyKey][]byte{}
	for _, k := range s.keys {
		attested[CompanyKey{s.birth.Label, k.Purpose}] = k.spki
	}
	// [MakeCompany] says only which key was not opened, so the reason is kept here for the words of the stop
	var unopened error
	made, err := MakeCompany(s.ctx, CompanyMakeIn{
		Name: s.birth.Name, Address: s.birth.ReleaseAddress, Test: s.birth.Test, CertificateOnly: s.birth.CertificateOnly, Time: s.plan.Time,
		Sequence: *s.plan.Plan.TrustSequence, LastRecordSHA256: s.plan.Plan.LastRecordSHA256,
		Labels: [2]string{s.birth.Label}, OneLabel: true, Serials: map[string]*big.Int{s.birth.Label: serial}, Attested: attested,
		Signer: func(ctx context.Context, key CompanyKey) (crypto.Signer, error) {
			signer, err := s.signer(ctx, key)
			unopened = err
			return signer, err
		},
		Before: func(x CompanySignature) error {
			if err := s.stands(); err != nil {
				return err
			}
			s.current = &x
			return nil
		},
		After: func(x CompanySignature, sha string) error { return s.signatureLine(trace, x, sha) },
	})
	s.closeKey()
	if unopened != nil {
		err = unopened
	}
	if err != nil {
		return err
	}
	s.made = made
	return nil
}

// signer is [CompanyMakeIn.Signer]: the key is opened with the report of its checks.
func (s *cloudRun) signer(ctx context.Context, key CompanyKey) (crypto.Signer, error) {
	k := s.key(key.Purpose)
	if k == nil || key.Label != s.birth.Label {
		return nil, ownf("there is no made key %s of the label %s", jsonset.EscapeExact(key.Purpose), jsonset.EscapeExact(key.Label))
	}
	s.closeKey()
	open, err := k.Open(ctx)
	if err != nil {
		return nil, ownErr(err, "the %s was not opened for its signatures: %s", companyKind(key.Purpose), causeText(err))
	}
	s.open = open
	return open, nil
}

// signatureLine writes the line of a signature that was made.
func (s *cloudRun) signatureLine(trace Trace, x CompanySignature, sha string) error {
	k := s.key(x.Purpose)
	at, err := s.in.Env.now()
	if err != nil {
		return err
	}
	if k == nil {
		return ownf("signature %d is of no made key", x.N)
	}
	raw, err := (&files.SignatureLine{At: timeText(at), N: int64(x.N), Kind: x.Kind, Key: k.name, SignatureSHA256: sha}).Canonical()
	if err == nil {
		err = keptJournal{trace.Signatures(), &s.lines}.Append(raw)
	}
	if err != nil {
		return ownErr(err, "the line of signature %d was not written: %v", x.N, err)
	}
	s.signed[[3]string{x.Label, x.Kind, x.Reason}] = sha
	s.current = nil
	s.console.Err("signed: %d of %d, %s", x.N, len(s.plan.CompanySignatures), jsonset.EscapeExact(x.Kind))
	return nil
}

// cloudOutsideWords names what the signatures of a birth give for the folder outside the bundle.
func cloudOutsideWords(b *files.CloudBirthPlan) string {
	if b.CertificateOnly {
		return "the removal authorisation"
	}
	return "the revocation files and the removal authorisation"
}

// outsideFiles are the files that stay outside the bundle, or none before the signatures are all made.
func (s *cloudRun) outsideFiles() []MainKeyFile {
	if s.made == nil {
		return nil
	}
	out := make([]MainKeyFile, len(s.made.Outside))
	for i, f := range s.made.Outside {
		out[i] = MainKeyFile(f)
	}
	return out
}

// closeJournals closes the two journals and holds what reads back to the lines that were written.
func (s *cloudRun) closeJournals() error {
	if err := s.stands(); err != nil {
		return err
	}
	if err := s.folder.End(); err != nil {
		return err
	}
	for _, j := range []struct {
		name string
		want [][]byte
	}{{files.BirthsFile, s.births}, {files.SignaturesFile, s.lines}} {
		lines, partial, err := fsx.ReadJournal(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+j.name)
		if err != nil {
			return err
		}
		if len(partial) != 0 || !slices.EqualFunc(lines, j.want, bytes.Equal) {
			return ownf("%s is not what was written", j.name)
		}
	}
	return nil
}

// cloudArtifacts is what the record says of the birth.
type cloudArtifacts struct {
	revocations []files.RevocationEntry
	cloud       *files.CloudRoot
	root        RootInfo
}

// bundleFiles puts together the files of the bundle, in path order, so that roots/ comes before trust/: what the signing made, the root.json and the
// evidence files. The signatures in the files are held to the journal.
func (s *cloudRun) bundleFiles() (cloudArtifacts, error) {
	out, bundle, err := s.describe(s.made, s.signed)
	if err != nil {
		return out, err
	}
	b := s.birth
	pins := map[string]string{b.Label: s.key(port.PurposeX509Root).pin}
	if err := checkMadeDigests(s.made, bundle, []string{b.Label}, []string{b.Label}, b.CertificateOnly, pins, s.signed); err != nil {
		return out, err
	}
	s.bundle = bundle
	return out, nil
}

// describe puts together the files of the bundle and what the record says of the birth, from the files of made and the digests of the signatures.
func (s *cloudRun) describe(made *CompanyMade, signed map[[3]string]string) (cloudArtifacts, []CompanyFile, error) {
	var out cloudArtifacts
	b, label := s.birth, s.birth.Label
	x, p := s.key(port.PurposeX509Root), s.key(port.PurposeOpenPGPPrimary)
	if x == nil || (p == nil) != b.CertificateOnly {
		return out, nil, ownf("the keys of the root are not whole")
	}
	removal := made.outsideData(x.pin + ".removal.jws")
	if removal == nil {
		return out, nil, ownf("there is no removal authorisation of the key %s", jsonset.EscapeExact(label))
	}
	root := &files.RootJSON{Label: label, Store: files.StoreAWSKMS, Test: b.Test, CreatedAt: timeText(s.plan.Time), X509SPKISHA256: x.pin,
		RemovalSHA256: digestHex(removal), CertificateOnly: b.CertificateOnly, StoreRef: &files.StoreRef{X509ARN: x.Born.KeyARN}}
	if p != nil {
		root.StoreRef.OpenPGPARN = p.Born.KeyARN
		root.OpenPGPFingerprint, root.OpenPGPCreated, root.Revocations = p.name, timeText(s.plan.Time), map[string]string{}
		for _, reason := range companyReasons {
			sha := signed[[3]string{label, kindPrimaryRevocation, reason}]
			root.Revocations[reason] = sha
			out.revocations = append(out.revocations, files.RevocationEntry{Label: label, Reason: reason, SHA256: sha})
		}
	}
	out.revocations = append(out.revocations, files.RevocationEntry{Label: label, Reason: files.ReasonRootRemoval, SHA256: digestHex(removal)})
	root.Version = root.LowestVersion()
	data, err := root.Canonical()
	if err != nil {
		return out, nil, ownErr(err, "the root.json of %s was not made", jsonset.EscapeExact(label))
	}
	out.root = RootInfo{Label: label, Store: files.StoreAWSKMS, Test: b.Test, X509SPKISHA256: x.pin, NotAfter: b.Ends, OpenPGPFingerprint: root.OpenPGPFingerprint}
	bundle := append(slices.Clone(made.Files), CompanyFile{Path: rootsDir + "/" + label + "/" + files.RootJSONFile, Data: data})
	var evidence []CompanyFile
	if evidence, out.cloud, err = cloudEvidence(label, s.keys, s.checkedAt); err != nil {
		return out, nil, err
	}
	bundle = append(bundle, evidence...)
	slices.SortFunc(bundle, func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) })
	return out, bundle, nil
}

// cloudEvidence are the evidence files of the keys, and what the record says of them. All of it comes from the reports of the checks, which the
// ceremony role read from the service.
func cloudEvidence(label string, keys []cloudKeyBorn, checkedAt string) ([]CompanyFile, *files.CloudRoot, error) {
	var out []CompanyFile
	cloud := &files.CloudRoot{RoleSession: keys[0].Report.Session}
	result := &files.CloudResult{Version: files.FormatVersion, Store: files.StoreAWSKMS, RoleSession: cloud.RoleSession, CheckedAt: checkedAt}
	for _, k := range keys {
		r := k.Report
		if r.Session != cloud.RoleSession {
			return nil, nil, ownf("the keys were checked by two sessions of the ceremony role")
		}
		about := &files.CloudKeyEvidence{KeyARN: r.KeyARN, Spec: r.Key.Spec, Usage: r.Key.Usage, Origin: r.Key.Origin, MultiRegion: r.Key.MultiRegion,
			State: r.Key.State, ReplicaARN: r.ReplicaARN, Tags: r.Tags, PublicKeySHA256: k.pin, PolicySHA256: r.PolicySHA256}
		data, err := about.Canonical()
		if err != nil {
			return nil, nil, ownErr(err, "the evidence file of the %s was not made", companyKind(k.Purpose))
		}
		out = append(out,
			CompanyFile{Path: files.CloudEvidencePath(label, k.Purpose, files.CloudKeyFile), Data: data},
			CompanyFile{Path: files.CloudEvidencePath(label, k.Purpose, files.CloudPolicyFile), Data: []byte(r.Policy)},
			CompanyFile{Path: files.CloudEvidencePath(label, k.Purpose, files.CloudReplicaPolicyFile), Data: []byte(r.ReplicaPolicy)})
		cloud.Keys = append(cloud.Keys, files.CloudRootKey{Purpose: k.Purpose, KeyARN: r.KeyARN, ReplicaARN: r.ReplicaARN,
			PolicySHA256: r.PolicySHA256, ReplicaPolicySHA256: r.ReplicaPolicySHA256})
		checks := files.CloudResultKey{Purpose: k.Purpose, KeyARN: r.KeyARN}
		for _, c := range r.Results {
			checks.Checks = append(checks.Checks, files.CloudResultCheck{Check: c.Check, Outcome: string(c.Outcome)})
		}
		result.Keys = append(result.Keys, checks)
	}
	data, err := result.Canonical()
	if err != nil {
		return nil, nil, ownErr(err, "result.json of the root was not made")
	}
	return append(out, CompanyFile{Path: files.CloudResultPath(label), Data: data}), cloud, nil
}

// writeBundle writes the files of the bundle and reads each one back.
func (s *cloudRun) writeBundle() error {
	s.console.Err("writes: the root.json and the evidence files of the root, and the trust set %s", s.made.SetDir)
	for _, f := range s.bundle {
		if err := s.stands(); err != nil {
			return err
		}
		s.bundleTried = true
		elems := strings.Split(f.Path, "/")
		for i := 1; i < len(elems); i++ {
			if err := s.ensureDir(strings.Join(elems[:i], "/")); err != nil {
				return err
			}
		}
		if err := s.in.Writer.WriteFile(f.Path, f.Data, fileMode); err != nil {
			return err
		}
		if err := s.verify(f.Path, f.Data); err != nil {
			return err
		}
	}
	return nil
}

// printOutsideDigests prints the SHA-256 of each file outside the bundle, as sha256sum prints it.
func (s *cloudRun) printOutsideDigests() {
	s.console.Err("the SHA-256 of each file in the folder outside the bundle, as sha256sum prints it:")
	for _, f := range s.made.Outside {
		s.console.Err("  %s  %s", digestHex(f.Data), f.Path)
	}
}

// writeRecord writes the ceremony record, last.
func (s *cloudRun) writeRecord(a cloudArtifacts) ([]byte, error) {
	now, err := s.in.Env.now()
	if err != nil {
		return nil, err
	}
	s.record = writeTried
	rb, err := s.folder.Record(s.recordIn(a, s.bundle, timeText(now)))
	if err != nil {
		return nil, err
	}
	s.record = written
	s.roots = []RootInfo{a.root}
	return rb, nil
}

// recordIn is what the record says of a birth that wrote the files of bundle.
func (s *cloudRun) recordIn(a cloudArtifacts, bundle []CompanyFile, finished string) RecordIn {
	var paths []string
	for _, f := range bundle {
		paths = append(paths, f.Path)
	}
	return RecordIn{
		Command:          files.CommandApply,
		Outcome:          files.OutcomeCompleted,
		PrevRecordSHA256: s.plan.Plan.LastRecordSHA256,
		StartedAt:        s.started,
		FinishedAt:       finished,
		Confirmation:     &files.Confirmation{By: s.in.Confirm.by(), At: s.confirmed},
		RanOn:            RanOnWorkstation,
		Artifacts:        paths,
		Revocations:      a.revocations,
		CloudRoot:        a.cloud,
	}
}

// checkBirth reads the record again and runs the check of the history, which must be clean, one record longer and end at the new record. Then it
// says what exists.
func (s *cloudRun) checkBirth(rb []byte) (*Done, error) {
	fsys := s.in.Writer.FS
	recPath := historyDir + "/" + s.plan.Name + "/" + files.RecordFile
	disk, err := fsx.ReadFile(fsys, recPath)
	if err != nil || !bytes.Equal(disk, rb) {
		return nil, ownErr(err, "record.json on disk is not what was written")
	}
	rec, err := files.ReadRecord(disk)
	if err != nil {
		return nil, ownErr(err, "the record is refused by its reader")
	}
	rep, err := history.Check(context.WithoutCancel(s.ctx), fsys)
	if err != nil {
		return nil, ownErr(err, "the history check could not run on the bundle that was written")
	}
	if !rep.Clean() || rep.Records != s.recordsBefore+1 || len(rep.Ends) != 1 || rep.Ends[0] != files.Digest(rb) {
		return nil, ownf("the ceremony wrote a bundle that its own check refuses: run ritueel check history")
	}
	done := &Done{
		Ceremony:      s.plan.Name,
		RecordPath:    recPath,
		RecordSHA256:  files.Digest(disk),
		Artifacts:     slices.Clone(rec.Artifacts),
		TrustSequence: rec.TrustSequence,
		TrustSet:      s.made.SetDir,
		End:           rep.Ends[0],
		Records:       rep.Records,
		EndLine:       rep.EndLine(),
		Roots:         s.roots,
		NextSteps: []NextStep{
			{Code: stepNextCommit, Text: keepBundleWords},
			{Code: "copy-revocations", Text: "make a second copy of " + cloudOutsideWords(s.birth) +
				" and compare the SHA-256 of both copies with the lines above (sha256sum)"},
		},
	}
	s.summary(done, rep)
	return done, nil
}

// summary says what exists now, what to do with the files outside the bundle and what comes next.
func (s *cloudRun) summary(done *Done, rep *history.Report) {
	esc := jsonset.EscapeExact
	for _, f := range rep.Notices() {
		s.console.Err("check history notice: %s", f.Line())
	}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	for _, r := range done.Roots {
		fingerprint := ""
		if r.OpenPGPFingerprint != "" {
			fingerprint = "fingerprint " + r.OpenPGPFingerprint + ", "
		}
		s.console.Err("root key %s: %spin %s; its certificate ends %s", esc(r.Label), fingerprint, r.X509SPKISHA256, r.NotAfter)
	}
	for _, k := range s.keys {
		s.console.Err("the %s: %s, replica %s", companyKind(k.Purpose), esc(k.Born.KeyARN), esc(k.Born.ReplicaARN))
	}
	s.console.Err("the trust set is %s; its root list expires %s; nothing was published", done.TrustSet, timeText(addMonthsClamped(s.plan.Time, listExpiryMonths)))
	s.printOutsideDigests()
	s.console.Err("make a second copy of the folder outside the bundle now, and keep the two copies apart, and apart from the account of the keys")
	s.console.Err("check both copies with sha256sum against these lines, which transcript.txt of this ceremony holds too")
	if !s.birth.CertificateOnly {
		s.console.Err("do not read them with gpg --import: that marks a key as revoked in your own keyring")
	}
	s.console.Err("whoever has these files cannot sign with them, but can end a key or remove it from the list")
	s.console.Err("end the sessions of the two roles now; look at the audit trail of the account: it shows %s with these keys",
		plural(int64(len(s.plan.CompanySignatures)), "signature", "signatures"))
	s.console.Err("next: %s", keepBundleWords)
	s.console.Out("%s", done.EndLine)
}
