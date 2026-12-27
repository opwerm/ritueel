package ceremony

import (
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
)

// SetCompanyLeftBy gives what a closed birth may have left on the cards, which no code reads yet, and returns what puts it back.
func SetCompanyLeftBy(left func(closes *files.Closes) []personalstate.HalfBornSlot) func() {
	old := companyLeftBy
	companyLeftBy = func(_ fsx.FS, closes *files.Closes) ([]personalstate.HalfBornSlot, error) { return left(closes), nil }
	return func() { companyLeftBy = old }
}
