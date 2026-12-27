package ceremony

import (
	"context"
	"errors"
	"io"

	"ritueel.id/ritueel/internal/fsx"
)

// NewFileTrace is the trace of a ceremony folder on two journals.
func NewFileTrace(births, sigs *fsx.Journal) Trace { return newFileTrace(births, sigs) }

type ckNoStream struct{}

func (ckNoStream) Write([]byte) (int, error) { return 0, errors.New("test") }

// BreakConsole gives the start a console that cannot show a line, and shows one.
func (p *CompanyPrep) BreakConsole() {
	p.s.console = NewConsole(ckNoStream{}, io.Discard)
	p.s.console.Err("test")
}

// Unsealed says that the sealed file i was not written, or that the disk holds other bytes.
func (p *CompanyPrep) Unsealed(i int, misnamed bool) {
	if misnamed {
		p.s.sealed[i].misnamed = true
	} else {
		p.s.sealed[i].file = writeTried
	}
}

// SetBirth gives the start the opener of the cards of the births.
func (p *CompanyPrep) SetBirth(open func(ctx context.Context, serial uint32, row int, purpose string) (CompanyBirthCard, error)) {
	p.s.input.Birth = open
}

// ConfirmDeletes and MakeKeys are the steps of the run around the attempt.
func (p *CompanyPrep) ConfirmDeletes(named [][]byte, digests map[string]bool, prompt deletePrompt) (*CompanyDoomed, error) {
	return p.s.confirmCompanyDeletes(named, digests, prompt)
}

func (p *CompanyPrep) MakeKeys(in CompanyKeysIn) (*CompanyKeysMade, error) {
	return p.s.makeCompanyKeys(in)
}
