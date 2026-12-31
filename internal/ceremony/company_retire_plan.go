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
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the ceremony that ends a root key of a company: its typed value, the making and the reading of
// it, and its words.

// companyRetireDoc is the plan as a typed value: exactly the members that are written and read, no others.
type companyRetireDoc struct {
	Version          int64                    `json:"version"`
	Ceremony         string                   `json:"ceremony"`
	Command          string                   `json:"command"`
	MadeAt           string                   `json:"made_at"`
	Ritueel          *buildinfo.Program       `json:"ritueel"`
	CeremonyTime     string                   `json:"ceremony_time"`
	Wanted           []files.FileRef          `json:"wanted"`
	Applies          []Change                 `json:"applies"`
	LeavesOut        []LeftOut                `json:"leaves_out,omitempty"`
	LastRecordSHA256 string                   `json:"last_record_sha256"`
	TrustSequence    int64                    `json:"trust_sequence"`
	CompanyRetire    *files.CompanyRetirePlan `json:"company_retire"`
	Signatures       []CompanyPlanSignature   `json:"signatures"`
	Touches          int64                    `json:"touches"`
}

// RetiresCompanyKey reports whether the plan ends a root key of a company.
func (p *PlanOut) RetiresCompanyKey() bool {
	return p != nil && p.Plan != nil && p.Plan.CompanyRetire != nil
}

// companyRetireSignatures are the signatures of the plan r as the plan lists them, at the ceremony time t.
func companyRetireSignatures(r *files.CompanyRetirePlan, sequence int64, t time.Time) (out []CompanyPlanSignature) {
	var active []string
	for _, s := range r.Signers {
		active = append(active, s.Label)
	}
	for _, s := range PlanCompanyRetireSignatures(active, r.CRLLabels(), r.Label, sequence) {
		subject := s.Label
		if s.Kind == kindRootList {
			subject = companyListSubject
		}
		out = append(out, CompanyPlanSignature{N: int64(s.N), Kind: s.Kind, Subject: subject, Key: s.Label, NotBefore: timeText(t), Derived: true})
	}
	return out
}

// companyRetireWrites are the files of the next trust set, with the CRLs and the vouches extras.
func companyRetireWrites(certificateOnly bool, sequence int64, extras []string) (writes []string) {
	for _, name := range append(companySetNames(certificateOnly), slices.Sorted(slices.Values(extras))...) {
		writes = append(writes, fmt.Sprintf("%s/%d-*/%s", trustDir, sequence, name))
	}
	return writes
}

// companyRetireEnds are the ends of the root list, and of the CRLs, that are signed at the time t.
func companyRetireEnds(t time.Time, crls bool) (list, crl string, err error) {
	list = timeText(addMonthsClamped(t, listExpiryMonths))
	if !crls {
		return list, "", nil
	}
	end, err := pki.AddMonths(t, pki.CRLValidityMonths)
	if err != nil {
		return "", "", ownErr(err, "the end of a CRL is outside the years 1 to 9999")
	}
	return list, timeText(end), nil
}

// carriedNow are the things that depended on the key at the time of in, each with the key that carries it now. It is asked
// only when nothing holds the key.
func carriedNow(in CompanyRetireIn) (out []files.CompanyCarried, err error) {
	set, err := readCompanySet(in)
	if err != nil {
		return nil, err
	}
	for _, n := range set.needs(in) {
		x := files.CompanyCarried{Object: n.Object, Type: n.Kind, By: n.By, CertificateSerial: n.Serial, Until: timeText(n.Until)}
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out, nil
}

// makeCompanyRetireDoc is the plan of what [findCompanyRetire] found, at the ceremony time t. It is held to everything that
// the signing refuses before a card is asked, so also to every rule about what depends on the key.
func makeCompanyRetireDoc(f *Found, due *dueCompanyRetire, t time.Time, program buildinfo.Program) (*companyRetireDoc, error) {
	r := due.plan
	in, err := due.retireIn(t, f.State.End)
	if err != nil {
		return nil, err
	}
	signs, err := CheckCompanyRetire(in)
	if err != nil {
		return nil, fmt.Errorf("the end of the root key %s cannot be planned, and nothing was written: %w", r.Label, err)
	}
	r.RevokedCertificates = in.revokedNow()
	if r.Carried, err = carriedNow(in); err != nil {
		return nil, err
	}
	set, err := readCompanySet(in)
	if err != nil {
		return nil, err
	}
	stay, err := set.stay(in)
	if err != nil {
		return nil, err
	}
	names := stay.names()
	for _, s := range signs {
		if s.Kind == kindCRL {
			names = append(names, crlFileName(s.Label))
		}
	}
	r.Writes = companyRetireWrites(r.CertificateOnly, due.sequence, names)
	if r.ListEnds, r.CRLEnds, err = companyRetireEnds(t, len(r.CRLLabels()) > 0); err != nil {
		return nil, err
	}
	doc := &companyRetireDoc{
		Version:          (&files.Plan{CompanyRetire: &r}).LowestVersion(),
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
		CompanyRetire:    &r,
		Signatures:       companyRetireSignatures(&r, due.sequence, t),
	}
	doc.Touches = int64(len(doc.Signatures))
	return doc, nil
}

// MakeCompanyRetirePlan builds the plan of the ceremony that ends a root key, from a Found that [Find] made with that change.
// It reads the clock once, opens no card and writes nothing.
func MakeCompanyRetirePlan(f *Found, env Env) (*PlanOut, error) {
	if !f.RetiresCompanyKey() || f.State == nil {
		return nil, errors.New("there is no root key to end, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	doc, err := makeCompanyRetireDoc(f, f.company.retire, t, program)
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

// checkCompanyRetireStale refuses a plan that is not what the bundle asks for now: the plan is made again at its own
// ceremony time, and every byte of it must be the same. Find judges the key with the clock of now, so a key that something
// holds since the plan was made does not end by it. It returns what the bundle asks for.
func checkCompanyRetireStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) (*dueCompanyRetire, error) {
	p, err := ReadPlanOut(plan.JSON)
	if err != nil {
		return nil, fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	stale := refused(ReasonPlanStale, "the plan ends a root key as the bundle asked when it was made, and a wanted file, a certificate, a trust set or the history has changed since: run apply again to see what holds the key now")
	if !p.RetiresCompanyKey() {
		return nil, stale
	}
	found, err := Find(ctx, FindInput{FS: fsys, Now: env.Now})
	if err != nil {
		return nil, err
	}
	if !found.RetiresCompanyKey() || found.company.retire.Label != p.Plan.CompanyRetire.Label {
		return nil, stale
	}
	due := found.company.retire
	doc, err := makeCompanyRetireDoc(found, due, p.Time, p.Program)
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

// readCompanyRetireDoc is the reading of the plan for [ReadPlanOut]. files.ReadPlan judged the member company_retire already.
func readCompanyRetireDoc(own []byte) (*PlanOut, []byte, error) {
	var doc companyRetireDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of the end of a root key: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges what files.ReadPlan leaves to this package and returns the PlanOut without the bytes and the digest.
func (d *companyRetireDoc) check() (*PlanOut, error) {
	r := d.CompanyRetire
	switch {
	case d.Version != (&files.Plan{CompanyRetire: r}).LowestVersion() || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || r == nil:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case d.TrustSequence < 2:
		return nil, errors.New("trust_sequence is below 2: a root key ends after a set that is there")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest")
	case !slices.Equal(d.Applies, []Change{{Change: files.ChangeRetireCompanyKey, Object: r.Label}}):
		return nil, errors.New("applies is not the one change of the key that ends")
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
	list, crl, err := companyRetireEnds(t, len(r.CRLLabels()) > 0)
	if err != nil {
		return nil, err
	}
	sigs := companyRetireSignatures(r, d.TrustSequence, t)
	switch {
	case r.ListEnds != list || r.CRLEnds != crl:
		return nil, errors.New("company_retire.list_ends and company_retire.crl_ends are not the ends of what is signed at the time of the ceremony")
	case !slices.Equal(r.NotSeen, []string{keyend.UnseenMachineTrust}):
		return nil, errors.New("company_retire.not_seen is not the list of what this version cannot check")
	case !slices.Equal(d.Signatures, sigs):
		return nil, errors.New("signatures are not the signatures of the end of this key, in their order")
	case d.Touches != int64(len(sigs)):
		return nil, errors.New("touches is not one for each signature")
	case !slices.Equal(r.Writes, companyRetireWrites(r.CertificateOnly, d.TrustSequence, r.SetFiles()[len(companySetNames(r.CertificateOnly)):])):
		return nil, errors.New("company_retire.writes")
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
		CompanySignatures: slices.Clone(d.Signatures),
		Touches:           d.Touches,
	}, nil
}

// checkWanted judges the list of wanted files: ritueel.yaml, the card file of each key that signs, the root files and the
// delegations, in path order. A certificate root has one root file, and every other root has two.
func (d *companyRetireDoc) checkWanted() error {
	need := []string{wanted.SettingsPath}
	for _, s := range d.CompanyRetire.Signers {
		need = append(need, wanted.CardsDir+"/"+s.Card+".yaml")
	}
	var paths []string
	roots := 0
	for _, w := range d.Wanted {
		if !files.IsDigest(w.SHA256) {
			return errors.New("wanted has a file without a digest")
		}
		paths = append(paths, w.Path)
		for _, dir := range []string{wanted.RootsDir, wanted.DelegationsDir} {
			name, ok := strings.CutPrefix(w.Path, dir+"/")
			name, yaml := strings.CutSuffix(name, ".yaml")
			if !ok || !yaml || wanted.ValidName(name) != nil {
				continue
			}
			need = append(need, w.Path)
			if dir == wanted.RootsDir {
				roots++
			}
		}
	}
	slices.Sort(need)
	count := 2
	if d.CompanyRetire.CertificateOnly {
		count = 1
	}
	if roots != count || !slices.Equal(paths, need) {
		return errors.New("wanted is not ritueel.yaml, the card file of each root key, the root files and the delegations, in path order")
	}
	return nil
}

// companyRetireWords are the words of the plan. The first line names the cards, since all of them are needed.
func (p *PlanOut) companyRetireWords() []string {
	esc := jsonset.EscapeExact
	r := p.Plan.CompanyRetire
	cards, stay := map[string]string{}, []string{}
	var all []string
	for _, s := range r.Signers {
		cards[s.Label] = esc(s.Card)
		all = append(all, fmt.Sprintf("%s (key %s)", esc(s.Card), esc(s.Label)))
		if s.Label != r.Label {
			stay = append(stay, esc(s.Label))
		}
	}
	label, crls := esc(r.Label), r.CRLLabels()
	lines := []string{
		fmt.Sprintf("needs %d root cards, one after the other: %s", len(all), strings.Join(all, ", ")),
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("ENDS THE ROOT KEY %s of the company's root, for ever: the key leaves the root list, and its label never returns", label),
		fmt.Sprintf("the root keys that stay: %s; each stays as it is", strings.Join(stay, " and ")),
	}
	if r.ReplacedBy != "" {
		lines = append(lines, fmt.Sprintf("the key %s was made to replace it, until %s", esc(r.ReplacedBy), esc(r.OverlapUntil)))
	} else {
		lines = append(lines, "no other key takes its place: the company has one root key less after this")
	}
	if r.RetireOn != "" {
		lines = append(lines, fmt.Sprintf("you wrote %s as the day of its end; the reason, which is recorded: %s", esc(r.RetireOn), jsonset.Escape(r.RetireReason)))
	}
	if r.Test {
		lines = append(lines, "this is a TEST root (TEST ONLY)")
	}
	if r.CertificateOnly {
		lines = append(lines, "this root is a certificate root only: it has no GPG release key")
	}
	if len(r.Carried) == 0 {
		lines = append(lines, "nothing that this bundle knows of depends on this key")
	}
	for _, x := range r.Carried {
		lines = append(lines, fmt.Sprintf("%s (%s) goes on without it: the key %s carries it until %s, with the certificate of serial %s",
			esc(x.Object), esc(x.Type), esc(x.By), esc(x.Until), esc(x.CertificateSerial)))
	}
	for _, x := range r.RevokedCertificates {
		lines = append(lines, fmt.Sprintf("the CRL of the key %s REVOKES the cross-certificate for %s of serial %s, which is valid until %s, with the reason cessationOfOperation: nobody trusts an ended key through another one",
			esc(x.By), label, esc(x.CertificateSerial), esc(x.Until)))
	}
	lines = append(lines, "CHECK BEFORE YOU SAY YES, because no program can:")
	for _, code := range r.NotSeen {
		text, _ := keyend.UnseenText(code, label) // the reader of the plan refused a code that this version does not know
		lines = append(lines, "  "+text)
	}
	lines = append(lines, "every root key signs the new list, the one that ends too, so that each host that holds the old list takes the new one:")
	for i, s := range r.Signers {
		pin := fmt.Sprintf("  %d. the root card %s, serial %s, row %d, with its PIN", i+1, esc(s.Card), esc(s.CardSerial), s.Row)
		if slices.Contains(crls, s.Label) {
			pin += ": it signs its next revocation list too"
		}
		lines = append(lines, pin, fmt.Sprintf("     key %s: the SHA-256 of its X.509 public key is %s", esc(s.Label), esc(s.X509)))
		if !r.CertificateOnly {
			lines = append(lines, "     and the fingerprint of its OpenPGP primary is "+esc(s.OpenPGP))
		}
	}
	lines = append(lines,
		"the key is not revoked, and no removal authorisation is used: it ends in good order, and what it signed before is not called false",
		"nothing on a card changes: the old key is still on its card after this, and signs nothing for the company; keep that card, or destroy it by the rules of your company",
		fmt.Sprintf("writes the trust set %s/%d-*/ and no other file beside the ceremony folder; the new root list ends %s", trustDir, *p.Plan.TrustSequence, esc(r.ListEnds)))
	for _, w := range r.Writes {
		lines = append(lines, "  "+jsonset.Escape(w))
	}
	lines = append(lines, fmt.Sprintf("signatures: %d, each with one touch; the PIN of each card is asked once", len(p.CompanySignatures)))
	for _, s := range p.CompanySignatures {
		lines = append(lines, fmt.Sprintf("  %d: %s by key %s, on the card %s", s.N, esc(s.Kind), esc(s.Key), cards[s.Key]))
	}
	return append(lines, p.leftAndWanted()...)
}

// publishRetired says what to publish, and to whom. dir is the new trust set.
func publishRetired(dir string, r *files.CompanyRetirePlan) string {
	names := []string{trustset.CABundleFile + " (the CA bundle)", trustset.RootListFile + " and " + trustset.RootListJWSFile + " (the root list)"}
	if !r.CertificateOnly {
		names = append(names, trustset.KeyringFile+" (the OpenPGP keys)")
	}
	if extras := r.SetFiles()[len(companySetNames(r.CertificateOnly)):]; len(extras) > 0 {
		names = append(names, "the revocation lists and the vouches of the same set, "+strings.Join(extras, ", "))
	}
	return fmt.Sprintf("publish from %s: %s, to every host and user that trusts the company root; a host that holds the old list takes the new one with ritueel verify root-list, "+
		"and trusts the key %s until then", dir, strings.Join(names, "; "), jsonset.EscapeExact(r.Label))
}
