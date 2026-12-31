package history

import (
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// companyCeremony is one kind of ceremony of a company's root, as this check judges it. A member that may be nil says so.
type companyCeremony struct {
	// name is the ceremony with its article, for the text of a finding: "a company's birth".
	name string
	// record reports whether the record is that of a completed apply of this kind. At most one kind says yes.
	record func(rec *files.Record) bool
	// makes reports whether the root.json is of a key that this kind makes, which its record lists. In the record of every
	// other kind such a file is a finding. It is nil for a kind that makes no key.
	makes func(r *files.RootJSON) bool
	// judge holds the completed record to its plan, its journals and its files. What the chain of records decides waits
	// for held.
	judge func(ck *checker, folder string, rec *files.Record) error
	// held judges the completed ceremonies that judge kept, once the chain of records and every trust set are known. It is
	// nil for a kind that needs no such look.
	held func(ck *checker) error
	// plan reports whether the plan is that of this kind. At most one kind says yes.
	plan func(p *files.Plan) bool
	// attempt says what is wrong between an attempt and its plan, or "". It is nil only for a plan with the member
	// renewal: the attempt of every renewal is held to the root of its plan already.
	attempt func(a *files.Attempt, p *files.Plan) string
	// newKeys are the keys that the plan makes on cards, whose sealed files the record lists. It is nil for a kind that
	// makes no key on a card and writes no sealed file.
	newKeys func(p *files.Plan) []files.CompanyKeyPlan
	// setFiles are the names of the files that the run of the plan writes in its trust set. It is nil for a kind that
	// writes the files of every set of a company, without the keyring for a certificate root, and no other.
	setFiles func(p *files.Plan) []string
}

// companyCeremonies is the table of the ceremonies of a company's root. The package comment of internal/ceremony says
// how a new kind is added. It is a function, because what judges a kind reads the table too.
func companyCeremonies() []companyCeremony {
	return []companyCeremony{
		{
			name:   "a company's birth",
			record: companyBirthRecord,
			makes:  (*files.RootJSON).CompanyOnCard,
			judge:  (*checker).judgeCompanyBirth,
			plan:   func(p *files.Plan) bool { return p.CompanyBirth != nil },
			attempt: func(a *files.Attempt, p *files.Plan) string {
				if files.CheckBirthAttempt(a, p) != nil {
					return "its attempt names a root, and a birth of a company's root uses none"
				}
				return ""
			},
			newKeys: func(p *files.Plan) []files.CompanyKeyPlan { return p.CompanyBirth.Keys },
		},
		{
			name:   "the birth of a root in the cloud key service",
			record: cloudBirthRecord,
			makes:  (*files.RootJSON).CompanyInCloud,
			judge:  (*checker).judgeCloudBirth,
			plan:   func(p *files.Plan) bool { return p.CloudBirth != nil },
			attempt: func(a *files.Attempt, p *files.Plan) string {
				if files.CheckBirthAttempt(a, p) != nil {
					return "its attempt names a root, and the birth of a root in the cloud key service uses none"
				}
				return ""
			},
		},
		{
			name:   "the adding of a root key",
			record: companyAddRecord,
			makes:  (*files.RootJSON).CompanyOnCard,
			judge:  (*checker).judgeCompanyAdd,
			held:   (*checker).companyAdditionsHeld,
			plan:   func(p *files.Plan) bool { return p.CompanyAdd != nil },
			attempt: func(a *files.Attempt, p *files.Plan) string {
				if files.CheckBirthAttempt(a, p) != nil {
					return "its attempt names a root, and several keys sign when a root key is added"
				}
				return ""
			},
			newKeys:  func(p *files.Plan) []files.CompanyKeyPlan { return []files.CompanyKeyPlan{p.CompanyAdd.Key} },
			setFiles: func(p *files.Plan) []string { return p.CompanyAdd.SetFiles() },
		},
		{
			// the renewal of the key that signs, with an intermediate: both are judged in companyrenewal.go, and held judges
			// the ceremonies of both kinds, so it stands at the renewal alone
			name:     "a ceremony that signs an intermediate",
			record:   signsIntermediate,
			judge:    (*checker).noteCompanyRenewal,
			plan:     func(p *files.Plan) bool { return p.Intermediate != nil },
			setFiles: func(p *files.Plan) []string { return p.Renewal.SetFiles() },
		},
		{
			name:   "a renewal of a company's root",
			record: func(rec *files.Record) bool { return renewsRootList(rec) && !signsIntermediate(rec) },
			judge:  (*checker).noteCompanyRenewal,
			held:   (*checker).companyRenewalsHeld,
			plan: func(p *files.Plan) bool {
				return p.Renewal != nil && p.Intermediate == nil && slices.ContainsFunc(p.Renewal.Items, func(i files.RenewalItem) bool { return i.Object == files.RenewRootList })
			},
			setFiles: func(p *files.Plan) []string { return p.Renewal.SetFiles() },
		},
		{
			name:   "the end of a root key",
			record: companyRetireRecord,
			judge:  (*checker).judgeCompanyRetire,
			held:   (*checker).companyRetirementsHeld,
			plan:   func(p *files.Plan) bool { return p.CompanyRetire != nil },
			attempt: func(a *files.Attempt, _ *files.Plan) string {
				if a.Root != "" {
					return "its attempt names a root, and every root key signs the end of one"
				}
				return ""
			},
			setFiles: func(p *files.Plan) []string { return p.CompanyRetire.SetFiles() },
		},
	}
}

// companyCeremonyOfRecord is the kind of the completed record, or nil when it is of no ceremony of a company's root.
func companyCeremonyOfRecord(rec *files.Record) *companyCeremony {
	kinds := companyCeremonies()
	if i := slices.IndexFunc(kinds, func(k companyCeremony) bool { return k.record(rec) }); i >= 0 {
		return &kinds[i]
	}
	return nil
}

// companyCeremonyOfPlan is the kind of the plan, or nil when it is of no ceremony of a company's root.
func companyCeremonyOfPlan(p *files.Plan) *companyCeremony {
	kinds := companyCeremonies()
	if i := slices.IndexFunc(kinds, func(k companyCeremony) bool { return k.plan(p) }); i >= 0 {
		return &kinds[i]
	}
	return nil
}

// attemptDiffers says what is wrong between an attempt and a plan of this kind, or "".
func (k *companyCeremony) attemptDiffers(a *files.Attempt, p *files.Plan) string {
	if k.attempt == nil {
		return ""
	}
	return k.attempt(a, p)
}

// companyKeysOf are the keys that the plan makes on cards, or nil.
func (k *companyCeremony) companyKeysOf(p *files.Plan) []files.CompanyKeyPlan {
	if k.newKeys == nil {
		return nil
	}
	return k.newKeys(p)
}

// setFilesOf are the names of the files that the run of the plan writes in its trust set.
func (k *companyCeremony) setFilesOf(p *files.Plan) []string {
	if k.setFiles == nil {
		return companySetFiles(p.CompanyBirth != nil && p.CompanyBirth.CertificateOnly || p.CloudBirth != nil && p.CloudBirth.CertificateOnly)
	}
	return k.setFiles(p)
}

// renewsRootList reports whether rec is the record of a renewal of a company's root: it renews the root list.
func renewsRootList(rec *files.Record) bool {
	changes, err := rec.Changes()
	return err == nil && slices.ContainsFunc(changes, func(c files.AppliedChange) bool { return c.Change == files.ChangeRenew }) &&
		slices.ContainsFunc(changes, func(c files.AppliedChange) bool { return c.Object == files.RenewRootList })
}

// signsIntermediate reports whether rec is the record of a ceremony that signed an intermediate.
func signsIntermediate(rec *files.Record) bool {
	changes, err := rec.Changes()
	return err == nil && slices.ContainsFunc(changes, func(c files.AppliedChange) bool { return c.Change == files.ChangeSignIntermediate })
}

// companyCeremoniesHeld judges, for each kind that needs it, the completed ceremonies against the chain of records.
func (ck *checker) companyCeremoniesHeld() error {
	for _, k := range companyCeremonies() {
		if k.held == nil {
			continue
		}
		if err := k.held(ck); err != nil {
			return err
		}
	}
	return nil
}
