package ceremony

import (
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the table of the ceremonies of a company's root. The package comment says how a new kind is added.

// companyCeremony is one kind of ceremony of a company's root. A member that may be nil says so.
type companyCeremony struct {
	// kind is the kind of its plan, for [Run].
	kind planKind
	// planned reports whether a plan that [ReadPlanOut] read is of this kind, and is the same for a plan of the history.
	// At most one kind says yes.
	planned func(p *PlanOut) bool
	is      func(p *files.Plan) bool
	// completed takes a completed ceremony of this kind into what the history holds. It is false when the ceremony does
	// not fit there: the bundle is refused then.
	completed func(past *companyPast, c companyCompleted) bool
	// signs is true when the attempt names the root that signs. An attempt that says otherwise is not of this kind.
	signs bool
	// closed takes what a stopped ceremony of this kind may have left beside its trust set. It is nil for a kind that
	// leaves nothing else.
	closed func(fsys fsx.FS, past *companyPast, rec *files.Record, p *files.Plan) error
	// due is Find for a company whose root is made: what this kind has to do now, or nil when that is nothing. It is nil
	// for a birth, on cards or in the cloud, which makes the root.
	due func(w companyWanted) (*Found, error)
	// run is apply of its plan.
	run func(r *run) (*Done, error)
}

// companyCompleted is one completed ceremony of the history: its folder, its place at in the chain, its record and its
// plan.
type companyCompleted struct {
	folder string
	at     int
	rec    *files.Record
	plan   *files.Plan
}

// companyWanted is what Find judges a company from: the wanted files, the history, and what the ceremonies of the root
// left.
type companyWanted struct {
	in    FindInput
	s     *wanted.Settings
	rf    rootFiles
	cards []*wanted.Card
	st    *history.State
	past  companyPast
}

// companyCeremonies is the table. Once the root is made, the first kind with something to do is the next ceremony. The
// renewal is last: it also answers when nothing is due, and it refuses wanted files that ask for another root than the one
// that was made. So a new root key comes after all other work, and the end of one after that: both kinds leave the turn
// to a renewal that is due. The table is a function, because what a kind runs reads the table too.
func companyCeremonies() []companyCeremony {
	return []companyCeremony{
		{
			kind:    kindCompany,
			planned: (*PlanOut).BearsCompanyBirth,
			is:      func(p *files.Plan) bool { return p.CompanyBirth != nil },
			completed: func(past *companyPast, c companyCompleted) bool {
				if past.made != nil || past.cloud != nil {
					return false
				}
				past.made, past.madeIn, past.handled = c.plan.CompanyBirth, c.folder, c.folder
				for _, k := range past.made.Keys {
					past.used[k.Label] = c.at
				}
				return true
			},
			closed: func(fsys fsx.FS, past *companyPast, rec *files.Record, p *files.Plan) error {
				return keepClosedKeys(fsys, past, rec, p.CompanyBirth.Keys)
			},
			run: (*run).runCompanyBirth,
		},
		{
			kind:    kindCloudRoot,
			planned: (*PlanOut).BearsCloudRoot,
			is:      func(p *files.Plan) bool { return p.CloudBirth != nil },
			completed: func(past *companyPast, c companyCompleted) bool {
				if past.made != nil || past.cloud != nil || c.rec.CloudRoot == nil {
					return false
				}
				past.cloud, past.madeIn, past.cloudKeys = c.plan.CloudBirth, c.folder, c.rec.CloudRoot.Keys
				past.used[past.cloud.Label] = c.at
				return true
			},
			closed: closedCloudBirth,
			run:    (*run).runCloudRoot,
		},
		{
			kind:    kindCompanyIntermediate,
			planned: (*PlanOut).SignsIntermediate,
			is:      func(p *files.Plan) bool { return p.Intermediate != nil },
			completed: func(past *companyPast, c companyCompleted) bool {
				if !signedByCompanyRoot(past, c) {
					return false
				}
				signed, ok := pastIntermediates(c.rec, c.plan)
				past.signed = append(past.signed, signed...)
				return ok
			},
			signs: true,
			due:   findCompanyIntermediate,
			run:   (*run).runCompanyIntermediate,
		},
		{
			kind:      kindCompanyAdd,
			planned:   (*PlanOut).AddsCompanyKey,
			is:        func(p *files.Plan) bool { return p.CompanyAdd != nil },
			completed: addedToCompany,
			closed: func(fsys fsx.FS, past *companyPast, rec *files.Record, p *files.Plan) error {
				if past.made == nil {
					return fmt.Errorf("%w: the bundle has a closed adding of a root key before any root was made; nothing was written", ErrNotFirst)
				}
				return keepClosedKeys(fsys, past, rec, []files.CompanyKeyPlan{p.CompanyAdd.Key})
			},
			// it has nothing to do while a renewal is due: a change of the root keys runs alone (record 0007, rule 9)
			due: findCompanyAdd,
			run: (*run).runCompanyAdd,
		},
		{
			// it runs alone as well, and only when nothing depends on the key any more (record 0007, rules 8 and 9)
			kind:      kindCompanyRetire,
			planned:   (*PlanOut).RetiresCompanyKey,
			is:        func(p *files.Plan) bool { return p.CompanyRetire != nil },
			completed: retiredFromCompany,
			due:       findCompanyRetire,
			run:       (*run).runCompanyRetire,
		},
		{
			kind:    kindCompanyRenewal,
			planned: (*PlanOut).RenewsCompany,
			is: func(p *files.Plan) bool {
				return p.Renewal != nil && p.Intermediate == nil && slices.ContainsFunc(p.Renewal.Items, func(i files.RenewalItem) bool { return i.Object == files.RenewRootList })
			},
			completed: signedByCompanyRoot,
			signs:     true,
			due:       findCompanyRenewal,
			run:       (*run).runCompanyRenewal,
		},
	}
}

// companyCeremonyOf is the kind that the test takes, or nil when there is none.
func companyCeremonyOf(takes func(k companyCeremony) bool) *companyCeremony {
	kinds := companyCeremonies()
	if i := slices.IndexFunc(kinds, takes); i >= 0 {
		return &kinds[i]
	}
	return nil
}

// companyCeremonyOfPlan is the kind of a plan of the history, or nil: also when there is no plan.
func companyCeremonyOfPlan(p *files.Plan) *companyCeremony {
	return companyCeremonyOf(func(k companyCeremony) bool { return p != nil && k.is(p) })
}

// signedByCompanyRoot is the member completed of a kind that signs with a key that the birth made: the record names that
// key as its root, and the card of the year is told by it (record 0007, rule 16).
func signedByCompanyRoot(past *companyPast, c companyCompleted) bool {
	if past.made == nil && past.cloud == nil || c.rec.Root == nil {
		return false
	}
	if _, known := past.used[c.rec.Root.Label]; !known {
		return false
	}
	if (past.cloud != nil) != (c.rec.CloudRoot != nil) {
		return false
	}
	if c.rec.CloudRoot != nil {
		past.cloudKeys = c.rec.CloudRoot.Keys
	}
	past.used[c.rec.Root.Label] = c.at
	return true
}

// addedToCompany is the member completed of the ceremony that adds a root key. Every key that was active signed the root
// list in it, and the new key did, so it counts for all of them (record 0007, rule 16).
func addedToCompany(past *companyPast, c companyCompleted) bool {
	a := c.plan.CompanyAdd
	if past.made == nil || slices.ContainsFunc(past.keys(), func(k files.CompanyKeyPlan) bool { return k.Label == a.Key.Label }) ||
		len(a.Signers) != len(past.active()) {
		return false
	}
	for _, s := range a.Signers {
		if !past.isActive(s.Label) {
			return false
		}
	}
	past.added, past.handled = append(past.added, a), c.folder
	for _, k := range past.active() {
		past.used[k.Label] = c.at
	}
	return true
}

// keepClosedKeys keeps the labels of the keys that a closed ceremony was to make, and what it may have left of them on
// the cards.
func keepClosedKeys(fsys fsx.FS, past *companyPast, rec *files.Record, keys []files.CompanyKeyPlan) error {
	left, err := companyLeftBy(fsys, rec, keys, past.halfBorn)
	if err != nil {
		return err
	}
	past.halfBorn = left
	for _, k := range keys {
		past.labels = append(past.labels, k.Label)
	}
	return nil
}

// findCompanyNext is Find for a company whose root is made: the first kind of the table that has something to do.
func findCompanyNext(w companyWanted) (*Found, error) {
	for _, k := range companyCeremonies() {
		if k.due == nil {
			continue
		}
		if found, err := k.due(w); found != nil || err != nil {
			// a ceremony that is no renewal of the root would drop --allow-missing without a word
			if err == nil && len(w.in.WithoutRequest) != 0 && (found.company == nil || found.company.renewal == nil) {
				return nil, &UsageError{Msg: noCompanyRenewalWithout}
			}
			if err != nil {
				return found, err
			}
			notes, err := lossNotes(w)
			if err != nil {
				return nil, err
			}
			found.Notes = append(found.Notes, notes...)
			return found, nil
		}
	}
	return nil, errors.New("no ceremony of a company's root says what is next; nothing was written")
}

// runCompanyBirth is apply of the birth of a company's root. A caller that has nobody to ask is refused.
func (r *run) runCompanyBirth() (*Done, error) {
	in := r.in
	if in.Writer == nil || in.Writer.FS == nil {
		return nil, errors.New("ceremony: there is no bundle to read")
	}
	if !isNilValue(in.Company.Prompts) {
		return r.runCompany()
	}
	return nil, RefuseCompanyBirth(r.ctx, in.Writer.FS, in.Env, in.Plan)
}
