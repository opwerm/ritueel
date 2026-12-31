package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the birth of a company's root on two root cards: its typed value, the making and the reading of it, the look at a saved
// one and the refusal to run it.

// companyListSubject is the subject of each signature of a company's root list, which is of no one label.
const companyListSubject = files.CompanyListSubject

// CompanyPlanSignature is one signature of the plan of a company's birth. Each covers a key that is born in the ceremony, so it is derived.
type CompanyPlanSignature struct {
	N       int64  `json:"n"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	// Key is the label of the key that signs.
	Key       string `json:"key"`
	Reason    string `json:"reason,omitempty"`
	NotBefore string `json:"not_before"`
	Derived   bool   `json:"derived"`
}

// companyPlanDoc is the plan as a typed value: exactly the members that [MakeCompanyPlan] writes and [ReadPlanOut] accepts, no others.
type companyPlanDoc struct {
	Version          int64                   `json:"version"`
	Ceremony         string                  `json:"ceremony"`
	Command          string                  `json:"command"`
	MadeAt           string                  `json:"made_at"`
	Ritueel          *buildinfo.Program      `json:"ritueel"`
	CeremonyTime     string                  `json:"ceremony_time"`
	Wanted           []files.FileRef         `json:"wanted"`
	Applies          []Change                `json:"applies"`
	LeavesOut        []LeftOut               `json:"leaves_out,omitempty"`
	LastRecordSHA256 string                  `json:"last_record_sha256,omitempty"`
	TrustSequence    int64                   `json:"trust_sequence"`
	CompanyBirth     *files.CompanyBirthPlan `json:"company_birth"`
	Births           []PlanBirth             `json:"births"`
	Signatures       []CompanyPlanSignature  `json:"signatures"`
	Touches          int64                   `json:"touches"`
}

// BearsCompanyBirth reports whether the plan is the birth of a company's root: it holds the member company_birth.
func (p *PlanOut) BearsCompanyBirth() bool { return p != nil && p.CompanyBirth != nil }

// companyLabels are the two labels of a birth that has two keys.
func companyLabels(b *files.CompanyBirthPlan) [2]string {
	return [2]string{b.Keys[0].Label, b.Keys[1].Label}
}

// companyBirths are the keys to be born, in the order of the run: those of the card of the second label first, since it is in the reader when
// both cards were proven.
func companyBirths(b *files.CompanyBirthPlan) []PlanBirth {
	var out []PlanBirth
	for _, k := range slices.Backward(b.Keys) {
		for _, s := range []struct{ purpose, slot string }{
			{purposeX509Root, k.Slots.X509Root},
			{port.PurposeOpenPGPPrimary, k.Slots.OpenPGPPrimary},
			{port.PurposeBackupRecovery, k.Slots.BackupRecovery},
		} {
			if s.slot != "" {
				out = append(out, PlanBirth{Label: k.Label, Purpose: s.purpose, Store: files.StorePIV, Place: k.Serial + "/" + s.slot})
			}
		}
	}
	return out
}

// companySignatures are the signatures of [PlanCompanySignatures] as a plan lists them, at the ceremony time t.
func companySignatures(b *files.CompanyBirthPlan, sequence int64, t time.Time) []CompanyPlanSignature {
	labels := companyLabels(b)
	return companySignaturesOf(labels[:], b.CertificateOnly, sequence, t)
}

// companySignaturesOf are the signatures of a birth of the keys of these labels, as a plan lists them.
func companySignaturesOf(labels []string, certificateOnly bool, sequence int64, t time.Time) []CompanyPlanSignature {
	var out []CompanyPlanSignature
	for _, s := range planCompanySignatures(labels, sequence, certificateOnly) {
		subject := s.Label
		if s.Kind == kindRootList {
			subject = companyListSubject
		}
		out = append(out, CompanyPlanSignature{N: int64(s.N), Kind: s.Kind, Subject: subject, Key: s.Label, Reason: s.Reason,
			NotBefore: timeText(t), Derived: true})
	}
	return out
}

// companyCardTouches is how often the person touches the card of the label: once for each step on the card and once for each signature.
func companyCardTouches(k files.CompanyKeyPlan, sigs []CompanyPlanSignature) (steps, signatures int) {
	for _, s := range sigs {
		if s.Key == k.Label {
			signatures++
		}
	}
	return len(k.CardSteps), signatures
}

func companyTouches(b *files.CompanyBirthPlan, sigs []CompanyPlanSignature) int64 {
	var n int
	for _, k := range b.Keys {
		steps, signatures := companyCardTouches(k, sigs)
		n += steps + signatures
	}
	return int64(n)
}

// companyWrites are the files that the birth writes into the bundle, and those that go to a folder apart.
func companyWrites(b *files.CompanyBirthPlan, sequence int64, taken bool) (writes, outside []string) {
	for i, k := range b.Keys {
		writes = append(writes, companyKeyWrites(k)...)
		if k.Slots.BackupRecovery != "" && i == 0 {
			writes = append(writes, b.SoftwarePairPath())
		}
	}
	for _, k := range b.Keys {
		writes = append(writes, files.NewSealedCardPaths(k.Card))
	}
	for _, name := range companySetNames(b.CertificateOnly) {
		writes = append(writes, fmt.Sprintf("%s/%d-*/%s", trustDir, sequence, name))
	}
	labels := companyLabels(b)
	outside = companyOutsideFiles(labels[:], b.CertificateOnly, sequence)
	// a pair that is taken over is the holder's file, which the run does not write
	if companyRecovery(b) && !taken {
		outside = append(outside, files.SoftwarePairFile)
	}
	return writes, outside
}

// companyOutsideFiles are the signed files of a birth that go to a folder apart: the removals and the revocations.
func companyOutsideFiles(labels []string, certificateOnly bool, sequence int64) []string {
	var outside []string
	for _, s := range planCompanySignatures(labels, sequence, certificateOnly) {
		if s.Kind == kindRootRemoval || s.Kind == kindPrimaryRevocation {
			outside = append(outside, s.File)
		}
	}
	return outside
}

// companyKeyWrites are the files under roots/ of a key that is born, but for the pair in software.
func companyKeyWrites(k files.CompanyKeyPlan) []string {
	dir := "roots/" + k.Label + "/"
	writes := []string{dir + files.RootJSONFile}
	for _, slot := range []string{k.Slots.X509Root, k.Slots.OpenPGPPrimary, k.Slots.BackupRecovery} {
		if slot != "" {
			writes = append(writes, dir+"attestation/slot-"+slot+".pem")
		}
	}
	writes = append(writes, dir+"attestation/card.pem", dir+"attestation/result.json")
	if k.Slots.BackupRecovery != "" {
		writes = append(writes, recoveryPath(k.Label), files.RecoveryPairPath(k.Label))
	}
	return writes
}

// MakeCompanyPlan builds the plan of the birth of a company's root from a Found that [Find] made with that change. It reads the clock once, draws the
// serials of the two certificates from Env.Rand, needs no key, opens no card and writes nothing.
func MakeCompanyPlan(f *Found, env Env) (*PlanOut, error) {
	if !f.BearsCompanyBirth() || f.State == nil || len(f.company.plan.Keys) != 2 {
		return nil, errors.New("there is no company root to make, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	serials, err := companySerials(env.Rand)
	if err != nil {
		return nil, err
	}
	b, err := canonjson.Marshal(companyDoc(f, t, program, serials))
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	out, err := ReadPlanOut(b)
	if err == nil {
		out.pairLabel = f.Settings.SoftwarePair()
	}
	return out, err
}

// plannedPairLabel is software_recovery_pair of the ritueel.yaml whose digest the plan has in wanted: the label of the
// pair that the birth takes over.
func plannedPairLabel(fsys fsx.FS, plan *PlanOut) (string, error) {
	at := slices.IndexFunc(plan.Wanted, func(w files.FileRef) bool { return w.Path == wanted.SettingsPath })
	stale := refused(ReasonPlanStale, "%s is not the file that the plan was made with", wanted.SettingsPath)
	if at < 0 {
		return "", stale
	}
	data, err := fsx.ReadFile(fsys, wanted.SettingsPath)
	if err != nil || files.Digest(data) != plan.Wanted[at].SHA256 {
		return "", stale
	}
	settings, err := wanted.ParseSettings(wanted.SettingsPath, data)
	if err != nil || settings.SoftwarePair() == "" {
		return "", stale
	}
	return settings.SoftwarePair(), nil
}

func companySerials(random io.Reader) ([2]string, error) {
	var out [2]string
	for i := range out {
		serial, err := pki.NewSerial(random)
		if err != nil {
			return out, fmt.Errorf("a serial number for a root certificate cannot be drawn: %w", err)
		}
		out[i] = serial.Text(16)
	}
	if out[0] == out[1] {
		return out, errors.New("the source of random numbers gave one serial number twice, so no plan is made")
	}
	return out, nil
}

// companyDoc is the plan of the birth that f asks for, at the ceremony time t and with these certificate serials.
func companyDoc(f *Found, t time.Time, program buildinfo.Program, serials [2]string) *companyPlanDoc {
	due := f.company
	birth := due.plan
	// An end that is no time of a certificate stays empty, and the reader of the plan refuses it.
	if end, err := companyKeyEnd(t); err == nil {
		birth.Ends = timeText(end)
	}
	birth.Keys = slices.Clone(due.plan.Keys)
	for i := range birth.Keys {
		birth.Keys[i].CertificateSerial = serials[i]
	}
	birth.Writes, birth.OutsideFiles = companyWrites(&birth, due.sequence, f.Settings.SoftwarePair() != "")
	sigs := companySignatures(&birth, due.sequence, t)
	return &companyPlanDoc{
		Version:          (&files.Plan{CompanyBirth: &birth}).LowestVersion(),
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		Wanted:           wantedRefs(f.Wanted),
		Applies:          slices.Clone(f.Applies),
		LeavesOut:        slices.Clone(f.LeavesOut),
		LastRecordSHA256: f.State.End,
		TrustSequence:    due.sequence,
		CompanyBirth:     &birth,
		Births:           companyBirths(&birth),
		Signatures:       sigs,
		Touches:          companyTouches(&birth, sigs),
	}
}

// readCompanyDoc is the reading of the plan by [ReadPlanOut]. files.ReadPlan judged the outline of company_birth and applies already.
func readCompanyDoc(own []byte) (*PlanOut, []byte, error) {
	var doc companyPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a company's birth: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges what files.ReadPlan leaves to this package and returns the PlanOut without the bytes and the digest.
func (d *companyPlanDoc) check() (*PlanOut, error) {
	b := d.CompanyBirth
	switch {
	case d.Version != (&files.Plan{CompanyBirth: b}).LowestVersion() || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || b == nil || len(b.Keys) != 2:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case d.TrustSequence < 1:
		return nil, errors.New("trust_sequence is below 1")
	case (d.TrustSequence > 1 || d.LastRecordSHA256 != "") && !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest, or is missing after trust_sequence 1")
	case b.Keys[0].Row != b.Keys[1].Row:
		return nil, errors.New("company_birth.keys are not in one row")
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
	if err := d.checkWanted(); err != nil {
		return nil, err
	}
	if err := checkCompanySigned("company_birth", b, t); err != nil {
		return nil, err
	}
	sigs := companySignatures(b, d.TrustSequence, t)
	// whether the pair is taken over is read from outside_files itself; the digest of ritueel.yaml binds the label
	writes, outside := companyWrites(b, d.TrustSequence, b.TakesSoftwarePair())
	switch {
	case !slices.Equal(d.Signatures, sigs):
		return nil, errors.New("signatures are not the signatures of the birth of these keys, in their order")
	case !slices.Equal(d.Births, companyBirths(b)):
		return nil, errors.New("births are not the keys of the two cards, in the order of the run")
	case d.Touches != companyTouches(b, sigs):
		return nil, errors.New("touches is not the number of the steps and signatures of the cards")
	case !slices.Equal(b.Writes, writes):
		return nil, errors.New("company_birth.writes")
	case !slices.Equal(b.OutsideFiles, outside):
		return nil, errors.New("company_birth.outside_files")
	}
	if err := checkCompanyLeftBehind("company_birth", b); err != nil {
		return nil, err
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
		CompanyBirth:      b,
		CompanySignatures: slices.Clone(d.Signatures),
		Touches:           d.Touches,
	}, nil
}

// checkCompanySigned judges what is shown of the signed texts and the end: each is what the signing makes of the name, the release address, the
// label, the test mark and the ceremony time. member is the member of the plan that b is, or was made from.
func checkCompanySigned(member string, b *files.CompanyBirthPlan, t time.Time) error {
	end, err := companyKeyEnd(t)
	if err != nil || b.Ends != timeText(end) {
		return fmt.Errorf("%s.ends is not the end of a key born at the time of the ceremony", member)
	}
	for _, k := range b.Keys {
		certificateName, userID, err := companyTexts(b.CertificateOnly, b.Name, b.ReleaseAddress, k.Label, b.Test)
		if err != nil {
			return fmt.Errorf("%s: %w", member, err)
		}
		if k.CertificateName != certificateName || k.UserID != userID {
			return fmt.Errorf("%s.keys: certificate_name and user_id are not those of the name, the address, the label and the test mark", member)
		}
	}
	return nil
}

// checkWanted judges the list of wanted files: ritueel.yaml, the two card files and two root files, in path order. A
// certificate root has one root file.
func (d *companyPlanDoc) checkWanted() error {
	var paths, roots []string
	for _, w := range d.Wanted {
		name, ok := strings.CutPrefix(w.Path, wanted.RootsDir+"/")
		name, yaml := strings.CutSuffix(name, ".yaml")
		if ok && yaml && wanted.ValidName(name) == nil {
			roots = append(roots, w.Path)
		}
		if !files.IsDigest(w.SHA256) {
			return errors.New("wanted has a file without a digest")
		}
		paths = append(paths, w.Path)
	}
	need := []string{wanted.SettingsPath}
	for _, k := range d.CompanyBirth.Keys {
		need = append(need, wanted.CardsDir+"/"+k.Card+".yaml")
	}
	need = append(need, roots...)
	slices.Sort(need)
	if d.CompanyBirth.CertificateOnly {
		if len(roots) != 1 || !slices.Equal(paths, need) {
			return errors.New("wanted is not ritueel.yaml, the two card files and the one root file, in path order")
		}
		return nil
	}
	if len(roots) != 2 || !slices.Equal(paths, need) {
		return errors.New("wanted is not ritueel.yaml, the two card files and the two root files, in path order")
	}
	return nil
}

// checkCompanyLeftBehind judges left_behind: keys of closed births on cards that the plan does not use, or in slots
// of another row than the plan takes on a card, each once. member is as in [checkCompanySigned].
func checkCompanyLeftBehind(member string, b *files.CompanyBirthPlan) error {
	label := func(s string) bool { return len(s) == 1 && s[0] >= 'A' && s[0] <= 'Z' }
	for i, l := range b.LeftBehind {
		same := func(o files.LeftBehindKey) bool { return o.Serial == l.Serial && o.Slot == l.Slot }
		if !label(l.Label) || fsx.CheckName(l.Ceremony) != nil || wanted.ValidName(l.Card) != nil ||
			l.Serial == "" || wanted.SerialKey(l.Serial) != l.Serial || len(l.Slot) != 2 || strings.Trim(l.Slot, "0123456789abcdef") != "" ||
			l.PublicKeySHA256 != "" && !hexDigest(l.PublicKeySHA256) || slices.ContainsFunc(b.LeftBehind[:i], same) ||
			slices.ContainsFunc(b.Keys, func(k files.CompanyKeyPlan) bool {
				return k.Serial == l.Serial && slices.Contains(files.RootCardSlots(k.Row), l.Slot)
			}) {
			return fmt.Errorf("%s.left_behind[%d]", member, i+1)
		}
	}
	return nil
}

// checkRequestsLeftOut judges leaves_out: one entry for each delegation request, in the order of the names.
func checkRequestsLeftOut(list []LeftOut) error {
	if len(list) > maxRequestNames {
		return errors.New("leaves_out is longer than a plan leaves out")
	}
	prev := ""
	for i, l := range list {
		name, ok := strings.CutPrefix(l.Object, "requests/")
		if !ok || fsx.CheckName(name) != nil || l.Reason != leftOutReason {
			return fmt.Errorf("leaves_out[%d] is not a request with the reason of a birth", i+1)
		}
		if i > 0 && name <= prev {
			return errors.New("leaves_out is not in the order of the names")
		}
		prev = name
	}
	return nil
}

// checkCompanyStale refuses a saved plan of a company's birth that is not what the bundle asks for now: the plan is made again at its own ceremony
// time and with its own serials, and every byte of it must be the same.
func checkCompanyStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
	p, err := ReadPlanOut(plan.JSON)
	if err != nil {
		return fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	found, err := Find(ctx, FindInput{FS: fsys, Now: env.Now})
	if err != nil {
		return err
	}
	stale := refused(ReasonPlanStale, "the plan makes the company's root as the bundle asked when it was made, and a wanted file, an answer with card secrets or the history has changed since")
	if !p.BearsCompanyBirth() || !found.BearsCompanyBirth() || found.State == nil {
		return stale
	}
	serials := [2]string{p.CompanyBirth.Keys[0].CertificateSerial, p.CompanyBirth.Keys[1].CertificateSerial}
	again, err := canonjson.Marshal(companyDoc(found, p.Time, p.Program, serials))
	if err != nil {
		return fmt.Errorf("the plan cannot be written again: %w", err)
	}
	if string(again) != string(p.JSON) {
		return stale
	}
	return nil
}

// RefuseCompanyBirth is apply of the birth of a company's root, which this version does not run. A saved plan that the bundle no longer asks for is
// refused as stale; every other one, and a direct apply (plan is nil), as not built. It reads the bundle, asks for nothing, opens no card and writes
// nothing.
func RefuseCompanyBirth(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
	if plan != nil {
		if err := checkCompanyStale(ctx, fsys, env, plan); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: the birth of a company's root on root cards; this version makes its plan (apply --plan-only) and does not run it; nothing was asked, no card was opened and nothing was written", ErrNotBuilt)
}
