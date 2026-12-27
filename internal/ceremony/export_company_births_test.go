package ceremony

import "context"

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
