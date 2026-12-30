package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudroot"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find for a company whose root_keys asks for a root in the cloud key service (record 0004). Such a root has one label, no
// card and no request: everything that the plan needs is in ritueel.yaml and the root files.

// BearsCloudRoot reports whether the plan that this Found makes is the birth of a company's root in the cloud key service.
func (f *Found) BearsCloudRoot() bool {
	return f != nil && f.company != nil && f.company.cloud != nil && !f.company.made && len(f.Applies) > 0
}

// refuseOtherStore refuses wanted files that ask for a root in another store than the one that the history made.
func refuseOtherStore(past companyPast, cloud bool) error {
	store := ""
	switch {
	case past.cloud != nil && !cloud:
		store = "in the cloud key service"
	case past.made != nil && cloud:
		store = "on two root cards"
	default:
		return nil
	}
	return fmt.Errorf("%w: the root of this company was made %s, in the ceremony history/%s, and root_keys of ritueel.yaml asks for another: "+
		"put root_keys back to what the birth was made from; nothing was written", ErrNotFirst, store, jsonset.EscapeExact(past.madeIn))
}

// findCloudRoot is [findCompanyBirth] for a root in the cloud key service with this label.
func findCloudRoot(in FindInput, s *wanted.Settings, rf rootFiles, cardFiles []*wanted.Card, st *history.State, label string) (*Found, error) {
	fsys := in.FS
	if err := wanted.CheckCompanyBirth(s, rf.roots, cardFiles); err != nil {
		return nil, companyFileRefused(err)
	}
	past, err := readCompanyPast(fsys, st)
	if err != nil {
		return nil, err
	}
	if err := refuseOtherStore(past, true); err != nil {
		return nil, err
	}
	if past.cloud != nil {
		return findCompanyNext(companyWanted{in: in, s: s, rf: rf, cards: cardFiles, st: st, past: past})
	}
	if in.With != "" || in.Reason != "" {
		return nil, &UsageError{Msg: noCompanyRenewalWith}
	}
	if err := checkCompanyFolders(fsys, past, []string{label}); err != nil {
		return nil, err
	}
	sequence, err := nextCompanySequence(fsys, past)
	if err != nil {
		return nil, err
	}
	if sequence > 1 && st.End == "" {
		return nil, refused(ReasonSetStands, "%s/ holds a folder with a number and the history holds no record: move that empty folder out of the bundle", trustDir)
	}

	birth, err := cloudroot.Plan(s, label, rf.roots[0].Test)
	if err != nil {
		return nil, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: err.Error()})
	}
	birth.Name, birth.ReleaseAddress = s.Name, s.ReleaseAddress
	birth.Reasons = slices.Clone(birth.RevocationReasons())
	if birth.CertificateName, birth.UserID, err = companyTexts(birth.CertificateOnly, s.Name, s.ReleaseAddress, label, birth.Test); err != nil {
		return nil, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: err.Error()})
	}

	found := &Found{Settings: s, State: st, company: &dueCompany{sequence: sequence, cloud: birth}}
	requests, err := requestNames(fsys)
	if err != nil {
		return nil, err
	}
	for _, name := range requests {
		found.LeavesOut = append(found.LeavesOut, LeftOut{Object: "requests/" + name, Reason: leftOutReason})
	}
	found.Wanted = cloudWanted(s, rf)
	found.Applies = []Change{{Change: files.ChangeMakeCloudKey, Object: label}}
	return found, nil
}

// cloudWanted are the wanted files of every plan of a root in the cloud key service, in path order.
func cloudWanted(s *wanted.Settings, rf rootFiles) []wanted.File {
	out := []wanted.File{s.File}
	for _, r := range rf.roots {
		out = append(out, r.File)
	}
	slices.SortFunc(out, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// closedCloudBirth keeps the label of a closed birth: its files under roots/ are never replaced, so the next birth takes another label when there are
// any. The keys that it left stand in the account of the holder, who ends them; no later birth of ritueel touches them.
func closedCloudBirth(_ fsx.FS, past *companyPast, _ *files.Record, p *files.Plan) error {
	past.labels = append(past.labels, p.CloudBirth.Label)
	return nil
}

// sameCloud reports whether the wanted files still ask for the root that the plan made: the same name, release address, test mark, label, account and
// Regions. A role may be another one: the policy of the key says who may do what, and a ceremony shows a changed one.
func sameCloud(made *files.CloudBirthPlan, s *wanted.Settings, test bool) bool {
	label, ok := s.CloudRoot()
	return ok && s.KMS != nil && made.Label == label && made.CertificateOnly == s.CertificateOnly() && made.Name == s.Name &&
		made.ReleaseAddress == s.ReleaseAddress && made.Test == test &&
		made.Account == s.KMS.Account && made.Region == s.KMS.Region && made.ReplicaRegion == s.KMS.ReplicaRegion
}
