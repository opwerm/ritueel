package ceremony

import (
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/rootcard"
)

// This file is the rule of a card that ritueel takes for root keys: it holds nothing (record 0003, rules 3 and 10). The
// adoption asks it before the PUK and the management key change, and the app before the card gets its PIN.

// Why a card is not one that ritueel takes for root keys.
var (
	// ErrCardHoldsKeys is a card with a key or a certificate in a slot.
	ErrCardHoldsKeys = errors.New("ceremony: the card holds a key or a certificate")
	// ErrCardUnseen is a card that does not say for a slot whether it holds a key, and shows nothing in any other.
	ErrCardUnseen = errors.New("ceremony: it is not known whether the card is empty")
)

// notEmptyError is the error of a card that is not empty, or that does not say. slots are those that are why.
type notEmptyError struct {
	cause error
	slots []string
}

func (e *notEmptyError) Error() string { return e.cause.Error() + ": " + slotNames(e.slots) }

func (e *notEmptyError) Unwrap() error { return e.cause }

// slotNames is "slot 9a", or "slots 9a, 9c".
func slotNames(slots []string) string {
	if len(slots) == 1 {
		return "slot " + slots[0]
	}
	return "slots " + strings.Join(slots, ", ")
}

// RootCardEmpty is nil when every slot of the card says that it holds no key and shows no certificate. Else it is an
// error that is [ErrCardHoldsKeys], or [ErrCardUnseen] when no slot shows anything and one does not say.
func RootCardEmpty(st rootcard.State) error {
	var held, unseen []string
	for _, s := range st.AllSlots() {
		switch {
		case s.Key == rootcard.Yes || s.Certificate != rootcard.NoCertificate:
			held = append(held, s.Slot)
		case s.Key != rootcard.No:
			unseen = append(unseen, s.Slot)
		}
	}
	switch {
	case len(held) > 0:
		return &notEmptyError{cause: ErrCardHoldsKeys, slots: held}
	case len(unseen) > 0:
		return &notEmptyError{cause: ErrCardUnseen, slots: unseen}
	}
	return nil
}

// cardNotEmpty is the refusal of an adoption of a card for which [RootCardEmpty] gave err: a [*RefusedError] with
// [ReasonSlotOccupied] that is still err.
type cardNotEmpty struct {
	refusal *RefusedError
	err     error
}

func (e *cardNotEmpty) Error() string { return e.refusal.Error() }

func (e *cardNotEmpty) Unwrap() []error { return []error{e.refusal, e.err} }

func refuseNotEmpty(name string, err error) error {
	var why *notEmptyError
	if !errors.As(err, &why) {
		return err
	}
	words := fmt.Sprintf("the root card %s holds a key or a certificate in %s, which another program may use; "+
		"nothing was changed on the card: ritueel takes a card for root keys only when it is empty, so use another card",
		name, slotNames(why.slots))
	if errors.Is(err, ErrCardUnseen) {
		words = fmt.Sprintf("ritueel could not see whether this card is empty: the root card %s does not say for %s; "+
			"nothing was changed on the card", name, slotNames(why.slots))
	}
	var refusal *RefusedError
	errors.As(refused(ReasonSlotOccupied, "%s", words), &refusal)
	return &cardNotEmpty{refusal: refusal, err: err}
}
