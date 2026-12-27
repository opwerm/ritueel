package ceremony

import (
	"context"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// CompanyPrep is the start of a company's birth, for the tests.
type CompanyPrep struct{ s *companyPrep }

// NewCompanyPrep makes the start of the birth of the plan, on the bundle that w writes.
func NewCompanyPrep(ctx context.Context, w *fsx.Writer, console *Console, plan *PlanOut, in CompanyPrepIn) (*CompanyPrep, error) {
	s, err := newCompanyPrep(&run{ctx: ctx, in: RunIn{Writer: w}, console: console, plan: plan}, in)
	if err != nil {
		return nil, err
	}
	return &CompanyPrep{s}, nil
}

// OpenAnswers, Prepare, Seal and Release are the steps of the run.
func (p *CompanyPrep) OpenAnswers() error                     { return p.s.openAnswers() }
func (p *CompanyPrep) Prepare(i int) error                    { return p.s.prepareCard(i) }
func (p *CompanyPrep) Seal() ([]files.FileRef, string, error) { return p.s.sealCards() }
func (p *CompanyPrep) Release()                               { p.s.release() }

// Bring is the search of the card of the key i, before the attempt, or after it.
func (p *CompanyPrep) Bring(i int, after bool) error {
	nothing := companyPrepNothing
	if after {
		nothing = ""
	}
	_, err := p.s.bringCard(p.s.ctx, i, nothing)
	return err
}

// CompanyPUKRefusal is the error of a PUK that was not proven.
var CompanyPUKRefusal = companyPUKRefusal

// Misnamed are the sealed files whose bytes on the disk are not those that were sealed.
func (p *CompanyPrep) Misnamed() (out []files.FileRef) {
	for _, f := range p.s.sealed {
		if f.misnamed {
			out = append(out, f.ref)
		}
	}
	return out
}

// Stands are the sealed files that stand or may stand, and whether each is known to be written.
func (p *CompanyPrep) Stands() map[files.FileRef]bool {
	out := map[files.FileRef]bool{}
	for _, f := range p.s.sealed {
		out[f.ref] = f.file == written
	}
	return out
}

// Secrets are the slices of every secret that the start holds now.
func (p *CompanyPrep) Secrets() (out [][]byte) {
	for i := range p.s.answers {
		if a := p.s.answers[i]; a != nil {
			for _, x := range a.Secrets {
				out = append(out, x.Value())
			}
		}
		out = append(out, p.s.handOver[i], p.s.passphrases[i])
		if x := p.s.proofs[i]; x != nil {
			out = append(out, x.managementKey, x.pin)
		}
	}
	return out
}

// Snapshot is the number of slots of the snapshot of the card of the key i, 0 when it is not proven.
func (p *CompanyPrep) Snapshot(i int) int {
	if x := p.s.proofs[i]; x != nil {
		return len(x.state.Slots)
	}
	return 0
}
