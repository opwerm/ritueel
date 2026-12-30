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
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the ceremony that adds a root key to a company's root: its typed value, the making and the
// reading of it, and its words.

// companyAddDoc is the plan as a typed value: exactly the members that are written and read, no others.
type companyAddDoc struct {
	Version          int64                  `json:"version"`
	Ceremony         string                 `json:"ceremony"`
	Command          string                 `json:"command"`
	MadeAt           string                 `json:"made_at"`
	Ritueel          *buildinfo.Program     `json:"ritueel"`
	CeremonyTime     string                 `json:"ceremony_time"`
	Wanted           []files.FileRef        `json:"wanted"`
	Applies          []Change               `json:"applies"`
	LeavesOut        []LeftOut              `json:"leaves_out,omitempty"`
	LastRecordSHA256 string                 `json:"last_record_sha256"`
	RootReason       string                 `json:"root_reason,omitempty"`
	TrustSequence    int64                  `json:"trust_sequence"`
	CompanyAdd       *files.CompanyAddPlan  `json:"company_add"`
	Births           []PlanBirth            `json:"births"`
	Signatures       []CompanyPlanSignature `json:"signatures"`
	Touches          int64                  `json:"touches"`
}

// companyAdd is the member company_add of the plan, or nil.
func (p *PlanOut) companyAdd() *files.CompanyAddPlan {
	if p == nil || p.Plan == nil {
		return nil
	}
	return p.Plan.CompanyAdd
}

// AddsCompanyKey reports whether the plan adds a root key to a company's root.
func (p *PlanOut) AddsCompanyKey() bool { return p.companyAdd() != nil }

// CompanyBorn is what is born on the root cards of a company in the ceremony of the plan: at the birth of its root, or when a
// root key is added. It is nil for every other plan.
func (p *PlanOut) CompanyBorn() *files.CompanyBirthPlan {
	if a := p.companyAdd(); a != nil {
		return birthOfAdded(a)
	}
	if !p.BearsCompanyBirth() || len(p.CompanyBirth.Keys) != 2 {
		return nil
	}
	return p.CompanyBirth
}

// TakesSoftwarePair reports whether the ceremony of the plan takes over a pair in software that was made before. Only the
// birth of a company's root can: a company has its pair from then on, and the adding of a root key neither makes nor reads one.
func (p *PlanOut) TakesSoftwarePair() bool {
	return p.companyAdd() == nil && p.CompanyBorn() != nil && p.CompanyBorn().TakesSoftwarePair()
}

// companyAddLabels are the labels of the root keys that the company has.
func companyAddLabels(a *files.CompanyAddPlan) (old []string) {
	for _, s := range a.Signers {
		old = append(old, s.Label)
	}
	return old
}

// companyAddSignatures are the signatures of [PlanCompanyAddSignatures] of the plan a, with its writes in place: each old
// key whose CRL is among them signs its next one.
func companyAddSignatures(a *files.CompanyAddPlan, sequence int64) []CompanySignature {
	old, names := companyAddLabels(a), a.SetFiles()
	crls := slices.DeleteFunc(slices.Clone(old), func(l string) bool { return !slices.Contains(names, files.CRLFile(l)) })
	return PlanCompanyAddSignatures(a.CertificateOnly, old, a.Key.Label, a.VouchedBy, sequence, crls...)
}

// companyAddPlanSignatures are those signatures as the plan lists them, at the ceremony time t. A vouch is about the new
// key, the root list has its own subject as in every ceremony of a company, and every other signature is about the key
// that signs.
func companyAddPlanSignatures(a *files.CompanyAddPlan, sequence int64, t time.Time) (out []CompanyPlanSignature) {
	for _, s := range companyAddSignatures(a, sequence) {
		subject := s.Label
		switch s.Kind {
		case kindOpenPGPVouch, kindCrossCertificate:
			subject = a.Key.Label
		case kindRootList:
			subject = companyListSubject
		}
		out = append(out, CompanyPlanSignature{N: int64(s.N), Kind: s.Kind, Subject: subject, Key: s.Label, Reason: s.Reason,
			NotBefore: timeText(t), Derived: true})
	}
	return out
}

// companyAddWrites are the files that the ceremony writes into the bundle, with the CRLs and vouches extras in its trust
// set, and the names of those that go to a folder apart.
func companyAddWrites(a *files.CompanyAddPlan, sequence int64, extras []string) (writes, outside []string) {
	writes = append(companyKeyWrites(a.Key), files.NewSealedCardPaths(a.Key.Card))
	extras = slices.Sorted(slices.Values(extras))
	for _, name := range append(companySetNames(a.CertificateOnly), slices.Compact(extras)...) {
		writes = append(writes, fmt.Sprintf("%s/%d-*/%s", trustDir, sequence, name))
	}
	for _, s := range PlanCompanyAddSignatures(a.CertificateOnly, companyAddLabels(a), a.Key.Label, a.VouchedBy, sequence) {
		if s.Kind == kindRootRemoval || s.Kind == kindPrimaryRevocation {
			outside = append(outside, s.File)
		}
	}
	return writes, outside
}

// companyAddEnds are the ends of what is signed at the time t: of the new certificate and primary, of the vouches, and of
// the CRLs.
func companyAddEnds(t time.Time) (key, vouch, crl string, err error) {
	k, err1 := companyKeyEnd(t)
	v, err2 := pki.AddMonths(t, pki.CrossValidityMonths)
	c, err3 := pki.AddMonths(t, pki.CRLValidityMonths)
	if err := errors.Join(err1, err2, err3); err != nil {
		return "", "", "", ownErr(err, "an end of the new root key is outside the years 1 to 9999")
	}
	return timeText(k), timeText(v), timeText(c), nil
}

// makeCompanyAddDoc is the plan of what [findCompanyAdd] found, at the ceremony time t and with these serials: of the new
// root certificate and of its cross-certificate. It is held to everything that the signing refuses before the new key
// exists, so that no key is made for a ceremony that cannot end.
func makeCompanyAddDoc(f *Found, due *dueCompanyAdd, t time.Time, program buildinfo.Program, serials [2]string) (*companyAddDoc, error) {
	a := due.plan
	var err error
	if a.Ends, a.VouchEnds, a.CRLEnds, err = companyAddEnds(t); err != nil {
		return nil, err
	}
	a.Key.CertificateSerial, a.CrossSerial = serials[0], serials[1]
	in := due.addIn(t, f.State.End, plannedSerial(serials[0]), plannedSerial(serials[1]))
	if err := CheckCompanyAdd(in); err != nil {
		return nil, fmt.Errorf("the new root key %s cannot be planned, and nothing was written: %w", a.Key.Label, err)
	}
	old, err := in.previous(a.VouchedBy)
	if err != nil {
		return nil, err
	}
	kept, err := due.set.extras.carried(old, t)
	if err != nil {
		return nil, err
	}
	names := append(kept.names(), companyVouches(a.Key.Label, a.VouchedBy, a.CertificateOnly)...)
	for _, l := range in.crlLabels(old) {
		names = append(names, crlFileName(l))
	}
	a.Writes, a.OutsideFiles = companyAddWrites(&a, due.sequence, names)
	doc := &companyAddDoc{
		Version:          (&files.Plan{CompanyAdd: &a}).LowestVersion(),
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		Wanted:           wantedRefs(f.Wanted),
		Applies:          slices.Clone(f.Applies),
		LeavesOut:        slices.Clone(f.LeavesOut),
		LastRecordSHA256: f.State.End,
		RootReason:       due.reason,
		TrustSequence:    due.sequence,
		CompanyAdd:       &a,
		Births:           companyBirths(birthOfAdded(&a)),
		Signatures:       companyAddPlanSignatures(&a, due.sequence, t),
	}
	doc.Touches = companyAddTouches(&a, doc.Signatures)
	return doc, nil
}

// companyAddTouches is how often the person touches a card: once for each step on the new card and once for each signature.
func companyAddTouches(a *files.CompanyAddPlan, sigs []CompanyPlanSignature) int64 {
	return int64(len(a.Key.CardSteps) + len(sigs))
}

// MakeCompanyAddPlan builds the plan of the ceremony that adds a root key, from a Found that [Find] made with that change. It
// reads the clock once, draws the serials of the two certificates from Env.Rand, needs no key, opens no card and writes nothing.
func MakeCompanyAddPlan(f *Found, env Env) (*PlanOut, error) {
	if !f.AddsCompanyKey() || f.State == nil {
		return nil, errors.New("there is no root key to add, so there is no plan")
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
	doc, err := makeCompanyAddDoc(f, f.company.add, t, program, serials)
	if err != nil {
		return nil, err
	}
	b, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	p, err := ReadPlanOut(b)
	if err != nil {
		return nil, fmt.Errorf("the plan that was made is refused by its own reader, and nothing was written: %w", err)
	}
	return p, nil
}

// checkCompanyAddStale refuses a plan that is not what the bundle asks for now: the plan is made again at its own ceremony
// time and with its own serials, and every byte of it must be the same. It returns what the bundle asks for.
func checkCompanyAddStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) (*dueCompanyAdd, error) {
	p, err := ReadPlanOut(plan.JSON)
	if err != nil {
		return nil, fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	stale := refused(ReasonPlanStale, "the plan adds a root key as the bundle asked when it was made, and a wanted file, the answer with card secrets, a trust set or the history has changed since")
	a := p.companyAdd()
	if a == nil {
		return nil, stale
	}
	in := FindInput{FS: fsys, Now: env.Now}
	if p.Plan.RootReason != "" {
		i := slices.IndexFunc(a.Signers, func(k files.CompanyAddSigner) bool { return k.Label == a.VouchedBy })
		in.With, in.Reason = a.Signers[i].Card, p.Plan.RootReason
	}
	found, err := Find(ctx, in)
	var usage *UsageError
	if errors.As(err, &usage) {
		return nil, stale
	}
	if err != nil {
		return nil, err
	}
	if !found.AddsCompanyKey() {
		return nil, stale
	}
	due := found.company.add
	doc, err := makeCompanyAddDoc(found, due, p.Time, p.Program, [2]string{a.Key.CertificateSerial, a.CrossSerial})
	if err != nil {
		return nil, err
	}
	again, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	if string(again) != string(p.JSON) {
		return nil, stale
	}
	return due, nil
}

// readCompanyAddDoc is the reading of the plan for [ReadPlanOut]. files.ReadPlan judged the member company_add already, but for
// its left_behind.
func readCompanyAddDoc(own []byte) (*PlanOut, []byte, error) {
	var doc companyAddDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of adding a root key: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges what files.ReadPlan leaves to this package and returns the PlanOut without the bytes and the digest.
func (d *companyAddDoc) check() (*PlanOut, error) {
	a := d.CompanyAdd
	switch {
	case d.Version != (&files.Plan{CompanyAdd: a}).LowestVersion() || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || a == nil:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case d.TrustSequence < 2:
		return nil, errors.New("trust_sequence is below 2: a root key is added to a set that is there")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest")
	case !slices.Equal(d.Applies, []Change{{Change: files.ChangeAddCompanyKey, Object: a.Key.Label}}):
		return nil, errors.New("applies is not the one change of the new key")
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
	if d.RootReason != "" {
		if reason, err := CheckCloseReason(d.RootReason); err != nil || reason != d.RootReason {
			return nil, errors.New("root_reason is not a reason as it is recorded")
		}
	}
	if err := d.checkWanted(); err != nil {
		return nil, err
	}
	birth := birthOfAdded(a)
	if err := checkCompanySigned("company_add", birth, t); err != nil {
		return nil, err
	}
	_, vouch, crl, err := companyAddEnds(t)
	if err != nil || a.VouchEnds != vouch || a.CRLEnds != crl {
		return nil, errors.New("company_add.vouch_ends and company_add.crl_ends are not the ends of what is signed at the time of the ceremony")
	}
	extras := a.SetFiles()[len(companySetNames(a.CertificateOnly)):]
	if err := checkCompanyAddExtras(a, extras); err != nil {
		return nil, err
	}
	writes, outside := companyAddWrites(a, d.TrustSequence, extras)
	sigs := companyAddPlanSignatures(a, d.TrustSequence, t)
	switch {
	case !slices.Equal(d.Signatures, sigs):
		return nil, errors.New("signatures are not the signatures of adding this key, in their order")
	case !slices.Equal(d.Births, companyBirths(birth)):
		return nil, errors.New("births are not the keys of the new card, in the order of the run")
	case d.Touches != companyAddTouches(a, sigs):
		return nil, errors.New("touches is not the number of the steps on the new card and the signatures")
	case !slices.Equal(a.Writes, writes):
		return nil, errors.New("company_add.writes")
	case !slices.Equal(a.OutsideFiles, outside):
		return nil, errors.New("company_add.outside_files")
	}
	if err := checkCompanyLeftBehind("company_add", birth); err != nil {
		return nil, err
	}
	if err := checkCompanyLeavesOut(d.LeavesOut); err != nil {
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
		CompanySignatures: slices.Clone(d.Signatures),
		Touches:           d.Touches,
	}, nil
}

// checkCompanyAddExtras holds the CRLs and the vouches of the new set to the keys: beside those of this ceremony, each is of
// the keys that were there.
func checkCompanyAddExtras(a *files.CompanyAddPlan, extras []string) error {
	old, made := companyAddLabels(a), companyVouches(a.Key.Label, a.VouchedBy, a.CertificateOnly)
	for _, name := range extras {
		label, by, ok := files.VouchLabels(name)
		switch {
		case slices.Contains(made, name):
		case ok && slices.Contains(old, label) && slices.Contains(old, by) && slices.Contains(companyVouches(label, by, a.CertificateOnly), name):
		case !ok && slices.ContainsFunc(old, func(l string) bool { return files.CRLFile(l) == name }):
		default:
			return errors.New("company_add.writes has a CRL or a vouch that is not of the root keys of the company")
		}
	}
	return nil
}

// checkWanted judges the list of wanted files: ritueel.yaml, the card file of each key and two root files, in path order. A
// certificate root has one root file.
func (d *companyAddDoc) checkWanted() error {
	need := []string{wanted.SettingsPath, wanted.CardsDir + "/" + d.CompanyAdd.Key.Card + ".yaml"}
	for _, s := range d.CompanyAdd.Signers {
		need = append(need, wanted.CardsDir+"/"+s.Card+".yaml")
	}
	var paths []string
	roots := 0
	for _, w := range d.Wanted {
		name, ok := strings.CutPrefix(w.Path, wanted.RootsDir+"/")
		name, yaml := strings.CutSuffix(name, ".yaml")
		if ok && yaml && wanted.ValidName(name) == nil {
			need = append(need, w.Path)
			roots++
		}
		if !files.IsDigest(w.SHA256) {
			return errors.New("wanted has a file without a digest")
		}
		paths = append(paths, w.Path)
	}
	slices.Sort(need)
	count, words := 2, "the two root files"
	if d.CompanyAdd.CertificateOnly {
		count, words = 1, "the one root file"
	}
	if roots != count || !slices.Equal(paths, need) {
		return errors.New("wanted is not ritueel.yaml, the card file of each root key and " + words + ", in path order")
	}
	return nil
}

// companyAddWords are the words of the plan. The first line names the cards, since all of them are needed.
func (p *PlanOut) companyAddWords() []string {
	esc := jsonset.EscapeExact
	a := p.Plan.CompanyAdd
	k, by := a.Key, esc(a.VouchedBy)
	cards := map[string]string{k.Label: esc(k.Card)}
	var have []string
	for _, s := range a.Signers {
		cards[s.Label] = esc(s.Card)
		have = append(have, fmt.Sprintf("%s (key %s)", esc(s.Card), esc(s.Label)))
	}
	lines := []string{
		fmt.Sprintf("needs %d root cards, one after the other: %s and the new card %s", len(have)+1, strings.Join(have, ", "), esc(k.Card)),
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("adds the root key %s to the company's root, in row %d of the card %s; every key that is there stays as it is", esc(k.Label), k.Row, esc(k.Card)),
	}
	if a.Replaces != "" {
		lines = append(lines, fmt.Sprintf("the key %s is to replace the key %s, and you want that done by %s; this ceremony ends no key: both sign after it",
			esc(k.Label), esc(a.Replaces), esc(a.OverlapUntil)))
	}
	// what a certificate root signs, and what a person compares of its keys
	signed, compare := fmt.Sprintf("signed into the certificate and the key: the company's name %s and the release address %s", jsonset.Escape(a.Name), jsonset.Escape(a.ReleaseAddress)), "the fingerprints"
	lost := "you cannot revoke the new key, nor take it out of the root list without its own signature"
	if a.CertificateOnly {
		lines = append(lines, "a certificate root only (certificate_only in ritueel.yaml): no GPG release key is made")
		signed, compare = "signed into the certificate: the company's name "+jsonset.Escape(a.Name), "the SHA-256 of the public keys"
		lost = "you cannot take the new key out of the root list without its own signature"
	}
	if a.Test {
		lines = append(lines, companyTestNote)
	} else {
		lines = append(lines, "THIS IS A REAL ROOT KEY, without the test mark: make it on a real root card")
	}
	lines = append(lines, fmt.Sprintf("the key %s, on the card %s, vouches for the new key until %s", by, cards[a.VouchedBy], esc(a.VouchEnds)))
	if p.Plan.RootReason != "" {
		lines = append(lines, "that card is not the card of the year; the reason, which is recorded: "+jsonset.Escape(p.Plan.RootReason))
	}
	lines = append(lines,
		signed,
		"apply runs it at a terminal, with --revocation-dir",
		"have ready:")
	for _, s := range a.Signers {
		lines = append(lines, fmt.Sprintf("  the root card %s, serial %s, row %d, with its PIN", esc(s.Card), esc(s.CardSerial), s.Row))
	}
	lines = append(lines,
		fmt.Sprintf("  the new root card %s, serial %s, row %d, with its PIN", esc(k.Card), esc(k.Serial), k.Row),
		companySecretsLine(k))
	paper := ""
	if k.Slots.BackupRecovery != "" {
		paper = "then you write and type back its paper; "
		lines = append(lines,
			fmt.Sprintf("  two sheets of paper for the recovery key and a pen, and about %d minutes: you write the paper by hand, two copies, and type both back", paperMinutes),
			"  a place for each copy, apart from the other")
	}
	// A card that this bundle prepared has its secrets in a sealed file of the bundle: no answer and no hand-over.
	pass, after := "  a new passphrase for the sealed file of the new card, which is not the hand-over passphrase",
		"the factory PIN is never sent; the answer file is deleted by hand after the ceremony"
	if k.Sealed != nil {
		pass, after = "  a new passphrase for the new sealed file of the new card", "the factory PIN is never sent"
	}
	lines = append(lines, pass,
		"  an empty folder outside the bundle for --revocation-dir",
		after,
		"the root keys that the company has:")
	for _, s := range a.Signers {
		lines = append(lines, fmt.Sprintf("  key %s: the SHA-256 of its X.509 public key is %s", esc(s.Label), esc(s.X509)))
		if !a.CertificateOnly {
			lines = append(lines, "    and the fingerprint of its OpenPGP primary is "+esc(s.OpenPGP))
		}
	}
	lines = append(lines, companyCardWords(k, timeText(p.Time), a.Ends)...)

	lines = append(lines, "the order of the cards, with one card reader:")
	n := 0
	step := func(card, what string) {
		n++
		first := "swap to"
		if n == 1 {
			first = "put in"
		}
		lines = append(lines, fmt.Sprintf("  %d. %s %s: %s", n, first, card, what))
	}
	for _, s := range a.Signers {
		step(esc(s.Card), "its PIN is checked, and nothing is changed")
	}
	var turns []CompanyPlanSignature
	for i, s := range p.CompanySignatures {
		if i == 0 || p.CompanySignatures[i-1].Key != s.Key {
			turns = append(turns, s)
		}
	}
	for i, s := range turns {
		switch {
		case i == 0:
			step(cards[s.Key], "it is proven; "+paper+"its sealed file is written; its keys are born, you compare "+compare+", and it signs its own papers")
		case s.Kind == kindOpenPGPVouch || s.Kind == kindCrossCertificate:
			step(cards[s.Key], "it vouches for the new key")
		default:
			step(cards[s.Key], "it signs the root list")
		}
	}
	lines = append(lines, "  with every card plugged in there is no swap",
		fmt.Sprintf("signatures: %d; none can be fixed before the new key is born, so each is derived", len(p.CompanySignatures)))
	for _, s := range p.CompanySignatures {
		reason := ""
		if s.Reason != "" {
			reason = " (" + esc(s.Reason) + ")"
		}
		of := " of " + esc(s.Subject)
		if s.Subject == companyListSubject {
			of = ""
		}
		lines = append(lines, fmt.Sprintf("  %d: %s%s%s by key %s", s.N, esc(s.Kind), of, reason, esc(s.Key)))
	}
	most := ""
	if k.HalfBorn != nil {
		// a delete of a slot that turns out to be empty takes no touch
		most = "at most "
	}
	lines = append(lines, fmt.Sprintf("touches: %s%d; a card blinks while it waits for your touch", most, p.Touches),
		fmt.Sprintf("  %d of them to set up the keys on the new card (%s)", len(k.CardSteps), jsonset.Escape(strings.Join(k.CardSteps, ", "))),
		"a ceremony that stopped is never resumed: close it, and plan the new key again with another label; the keys that are there sign as before")
	lines = append(lines, companyHalfBornWords(k)...)
	for _, l := range a.LeftBehind {
		lines = append(lines, fmt.Sprintf("not deleted: the key %s that the stopped ceremony history/%s may have left on the card %s, serial %s, slot %s",
			esc(l.Label), esc(l.Ceremony), esc(l.Card), esc(l.Serial), esc(l.Slot)),
			"  this ceremony makes no key there; do not reset that card: it may hold other root keys")
	}
	lines = append(lines, "writes into the bundle:")
	for _, w := range a.Writes {
		lines = append(lines, "  "+jsonset.Escape(w))
	}
	lines = append(lines, "writes these files to the folder outside the bundle, and to no other place:")
	for _, f := range a.OutsideFiles {
		lines = append(lines, "  "+jsonset.Escape(f))
	}
	lines = append(lines,
		"  keep two copies, apart from the cards; they cannot sign, and whoever has one can end the new key",
		"  if they are lost and the new card or its PIN is lost too, "+lost)
	return append(lines, p.leftAndWanted()...)
}
