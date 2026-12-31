package next

import (
	"context"

	"ritueel.id/ritueel/internal/ceremony"
)

// Revocation is the ceremony that ends the keys of a lost day-to-day card. No wanted file asks for it, so [Bundle.Next] never
// finds it: the person names the card. It writes nothing. The plan of [Ceremony.MakePlan] is for showing it: the run makes its
// own, at the time of the run, and the person confirms that one.
func (b *Bundle) Revocation(_ context.Context, in ceremony.RevokeCardIn) (*Ceremony, error) {
	return &Ceremony{b: b, kind: CardRevocation, revoke: &in, onRootCard: true}, nil
}

// NamedKeys is [Bundle.Revocation] for day-to-day keys that the person named one by one, to add or to end. Who signs is
// known once there is a plan.
func (b *Bundle) NamedKeys(_ context.Context, named ceremony.NamedKeys) (*Ceremony, error) {
	return &Ceremony{b: b, kind: CardRevocation, named: &named}, nil
}
