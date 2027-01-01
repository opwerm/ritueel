package ceremony

import (
	"context"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// CheckRootSlots looks at one root card and refuses when the row that a company's birth would write is not empty, with the words of the birth
// itself. It sends no secret and changes nothing. A program that prepares a birth asks it before it writes anything for that birth. row and open
// are those of [PINCheckIn].
func CheckRootSlots(ctx context.Context, card, serial string, row int, open func(ctx context.Context, serial uint32, row int) (PINCheckCard, error)) error {
	name := jsonset.EscapeExact(card)
	n, err := openpgpapp.ParseSerial(serial)
	if err != nil {
		return ownErr(err, "the serial number of the card %s is not one of a card; %s", name, companyPrepNothing)
	}
	if open == nil {
		open = defaultPINCheckCard
	}
	var c PINCheckCard
	if err := guardCard(func() (e error) { c, e = open(ctx, uint32(n), row); return e }); err != nil {
		return rootCardRefusal(name, serial, err, companyPrepNothing)
	}
	if isNilValue(c) {
		return ownf("the root card %s was not opened; %s", name, companyPrepNothing)
	}
	defer func() { _ = guardCard(c.Close) }()
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = c.Look(ctx); return e }); err != nil {
		return rootCardRefusal(name, serial, err, companyPrepNothing)
	}
	// the card of the check of a PIN opens with a factory PUK too, and a birth takes no such card
	if st.PUK.Factory != rootcard.No || st.ManagementKeyFactory != rootcard.No {
		return rootCardRefusal(name, serial, rootcard.ErrFactory, companyPrepNothing)
	}
	return checkCompanySlots(files.CompanyKeyPlan{Card: card, Serial: serial, Row: int64(row)}, st)
}
