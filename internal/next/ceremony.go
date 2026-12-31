package next

import (
	"context"
	"errors"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/wanted"
)

// Ceremony is the next ceremony of a bundle, as [Bundle.Next] found it.
type Ceremony struct {
	b    *Bundle
	kind Kind
	// saved is true for a saved plan; found is nil then.
	saved bool
	found *ceremony.Found
	// plan is the plan, once there is one, and used are the wanted files that a new one was made from.
	plan *ceremony.PlanOut
	used []wanted.File
	// onRootCard is true when the published key on a root card signs, and cardMakes when a day-to-day card makes keys.
	onRootCard, cardMakes bool
	// revoke is set by [Bundle.Revocation]; found is nil then.
	revoke *ceremony.RevokeCardIn
	// named is set by [Bundle.NamedKeys]; found is nil then too.
	named *ceremony.NamedKeys
}

// Kind is which ceremony it is.
func (c *Ceremony) Kind() Kind { return c.kind }

// Found is what was found beside the kind, such as what waits and why; nil for a saved plan.
func (c *Ceremony) Found() *ceremony.Found { return c.found }

// Plan is the plan: that of a saved ceremony at once, any other after [Ceremony.MakePlan], and nil before it.
func (c *Ceremony) Plan() *ceremony.PlanOut { return c.plan }

// InCloud reports whether the keys of the ceremony are in the cloud key service: it takes a session there, and no card, no
// PIN and no passphrase.
func (c *Ceremony) InCloud() bool {
	return c.kind == CloudRoot || c.found.SignsInCloud() || c.plan.SignsInCloud()
}

// BindsCloudKey reports whether the ceremony binds a signing key in the cloud key service below the key on a root card: it takes a session of the admin
// role of that key, beside the root card and its PIN.
func (c *Ceremony) BindsCloudKey() bool { return c.found.BindsCloudKey() || c.plan.CloudKey() != nil }

// MakesCloudKey reports whether that key is made in the ceremony. When it is not, a stopped ceremony made it, and the plan reads it from the service.
func (c *Ceremony) MakesCloudKey() bool { return c.found.MakesCloudKey() || c.plan.MakesCloudKey() }

// CardMakesKeys reports whether a day-to-day card makes keys in the ceremony.
func (c *Ceremony) CardMakesKeys() bool { return c.cardMakes }

// OnRootCard reports whether the published key on a root card signs, so that no key file is opened. It is for a bundle
// that holds an adopted key.
func (c *Ceremony) OnRootCard() bool { return c.onRootCard }

// HoldsKey reports whether the bundle holds an adopted key that the ceremony changes, or would change if there were
// something to do.
func (c *Ceremony) HoldsKey() bool {
	return c.changesKey() || c.found.Adopted()
}

// NoEarlierKey reports whether the bundle is known to be of a person who had no key before (record 0027), so that no word
// about an adopted key fits. A saved plan says it only when it is of a birth of main keys.
func (c *Ceremony) NoEarlierKey() bool {
	return c.found.NoEarlierKey() || c.plan.BearsMainKeys() && c.plan.MainKeyBirth.NoEarlierKey
}

// changesKey reports whether the kind is a change of the main key of a person's bundle.
func (c *Ceremony) changesKey() bool {
	switch c.kind {
	case Subkeys, EncryptionKey, Renewal, CardRevocation:
		return true
	}
	return false
}

// NeedsKeyDir reports, before there is a plan, whether the ceremony needs a key directory. The birth of main keys is
// the one that only its plan tells it for: this says no, and [Ceremony.Needs] says it. A bundle with nothing to do needs
// the folder when its ceremonies do. A person who had no key before has no key file, so no ceremony of theirs needs one.
func (c *Ceremony) NeedsKeyDir() bool {
	switch c.kind {
	case TestRoot, KeyAdoption:
		return true
	case Subkeys, EncryptionKey, Renewal, CardRevocation:
		return !c.onRootCard
	case Nothing:
		return !c.onRootCard && !c.found.CompanyRootMade() && !c.found.NoEarlierKey()
	}
	return false
}

// CheckKeyDir judges the key directory without a key and without a passphrase: a new one must be empty of keys, and the
// one of an adopted key must hold its key file. It returns nil for a ceremony that opens no key file.
func (c *Ceremony) CheckKeyDir(keyDir string) error {
	switch c.kind {
	case TestRoot:
		return ceremony.CheckKeyDir(keyDir, c.b.dir)
	case KeyAdoption:
		return ceremony.CheckAdoptionKeyDir(keyDir, c.b.dir)
	case MainKeys, Subkeys, EncryptionKey, Renewal, CardRevocation:
		if label := c.keyFileLabel(); label != "" {
			// a change opens the key file that stands there, and makes none
			err := ceremony.CheckChangeKeyDir(keyDir, c.b.dir, label)
			var refusal *ceremony.BackendError
			if advice := c.found.KeyFileAdvice(); advice != "" && errors.As(err, &refusal) {
				return &ceremony.BackendError{Reasons: refusal.Reasons, Msg: refusal.Msg + ". " + advice}
			}
			return err
		}
	}
	return nil
}

// keyFileLabel is the label of the adopted key whose key file the ceremony opens, or "".
func (c *Ceremony) keyFileLabel() string {
	switch {
	case c.plan.BearsMainKeys():
		if c.plan.MainKeyBirth.Adopted == nil {
			return ""
		}
		return c.plan.MainKeyBirth.Adopted.Label
	case c.onRootCard:
		return ""
	case c.found != nil:
		return c.found.Key.Label
	case c.plan.Binds():
		return c.plan.Bindings.Label
	case c.plan.MakesEncryptionKey():
		return c.plan.EncryptionKey.Label
	case c.plan.Renews():
		return c.plan.Plan.Root.Label
	}
	return ""
}

// CardRequests are the requests for card secrets that a company's birth waits for; empty for every other kind.
func (c *Ceremony) CardRequests() []ceremony.CardSecretsAsk { return c.found.CardSecretsAsks() }

// WriteCardRequests writes the requests of [Ceremony.CardRequests] into the bundle.
func (c *Ceremony) WriteCardRequests() error {
	return ceremony.WriteCardSecretsRequests(c.b.w, c.CardRequests())
}

// PlanInputs are what a plan is made from beside the bundle.
type PlanInputs struct {
	// Env is the clock and the program. Nobody is asked anything for a plan.
	Env ceremony.Env
	// Export is the exported secret key file of an adoption, whole. The plan reads its public facts only. The caller
	// clears it.
	Export []byte
	// Change is what judges the keys that other key stores hand over.
	Change ceremony.ChangeInputs
}

// MakePlan makes the plan. A saved ceremony has one, and keeps it.
func (c *Ceremony) MakePlan(ctx context.Context, in PlanInputs) error {
	if c.saved {
		return nil
	}
	if c.revoke != nil {
		plan, err := ceremony.PlanCardRevocation(ctx, c.b.w.FS, *c.revoke, in.Env)
		if err != nil {
			return err
		}
		c.plan = plan
		return nil
	}
	if c.named != nil {
		plan, err := ceremony.PlanNamedKeys(ctx, c.b.w.FS, *c.named, in.Env)
		if err != nil {
			return err
		}
		c.plan, c.onRootCard = plan, plan.SubkeyChanges.RootCard != nil
		return nil
	}
	plan, err := c.makePlan(ctx, in)
	if err != nil {
		return err
	}
	c.plan, c.used = plan, c.found.Wanted
	if c.kind == Renewal {
		c.used = c.found.RenewalWanted()
	}
	return nil
}

func (c *Ceremony) makePlan(ctx context.Context, in PlanInputs) (*ceremony.PlanOut, error) {
	switch c.kind {
	case TestRoot:
		return ceremony.MakePlan(c.found, in.Env)
	case KeyAdoption:
		return ceremony.MakeAdoptionPlan(c.found, in.Export, in.Env)
	case Subkeys:
		return ceremony.MakeBindingPlan(ctx, c.found, in.Change, in.Env)
	case EncryptionKey:
		return ceremony.MakeEncryptionPlan(c.found, in.Env)
	case Renewal:
		return ceremony.MakeRenewalPlan(c.found, in.Env)
	case CardSetup:
		return ceremony.MakeSetupPlan(c.found, in.Env)
	case EncryptionLoad:
		return ceremony.MakeLoadPlan(c.found, in.Env)
	case RootCardAdoption:
		return ceremony.MakeRootCardPlan(c.found, in.Env)
	case CardAnswer:
		return ceremony.MakeCardAnswerPlan(c.found, in.Env)
	case MainKeys:
		return ceremony.MakeMainKeyPlan(c.found, in.Env)
	}
	if k := c.kind.company(); k != nil {
		return k.plan(ctx, c.found, in)
	}
	return nil, errors.New("there is no ceremony to make a plan for; nothing was written")
}

// errNoPlan is the fault of a caller that writes or runs a ceremony before its plan is made.
var errNoPlan = errors.New("there is no plan yet; nothing was written")

// WritePlan writes the plan folder of a new plan, history/<ceremony>, and no more: a later [Bundle.Next] takes it as a
// saved plan. An error that wraps fs.ErrExist is a plan that was made in the same second; the folder that stands there is
// left as it is.
func (c *Ceremony) WritePlan() error {
	if c.plan == nil {
		return errNoPlan
	}
	if c.saved {
		return errors.New("the plan is saved already; nothing was written")
	}
	folder, err := ceremony.NewFolder(c.b.w, c.plan.Name)
	if err != nil {
		return err
	}
	return folder.WritePlan(c.plan.JSON, c.used)
}
