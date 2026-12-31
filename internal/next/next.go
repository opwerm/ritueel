package next

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// Kind is which ceremony is next.
type Kind int

// The kinds. A bundle has one next ceremony at a time.
const (
	// Nothing is a bundle in which everything that is wanted was applied, or waits for something else.
	Nothing Kind = iota + 1
	// CardRequests is no ceremony yet: a company's birth waits for the secrets of its root cards, or a new root key for
	// those of its card, and the requests for them are written with [Ceremony.WriteCardRequests].
	CardRequests
	// TestRoot is the first apply of a software test root.
	TestRoot
	// KeyAdoption is the adoption of the person's own OpenPGP key.
	KeyAdoption
	// Subkeys binds subkeys under the main key, some of which a day-to-day card may make.
	Subkeys
	// EncryptionKey makes an encryption key and its backup.
	EncryptionKey
	// Renewal gives a later end to what ends soon under a person's published key.
	Renewal
	// CardRevocation is a saved plan of the revocation of a card, or of the addition and the end of named day-to-day keys. Such
	// a plan is not run here: [Ceremony.Run] refuses it.
	CardRevocation
	// CardSetup sets up a day-to-day card.
	CardSetup
	// EncryptionLoad loads the encryption key onto a day-to-day card.
	EncryptionLoad
	// RootCardAdoption takes a root card into the bundle.
	RootCardAdoption
	// CardAnswer answers another bundle's request for the secrets of a root card.
	CardAnswer
	// MainKeys makes a person's main keys on root cards.
	MainKeys
	// CompanyBirth makes a company's root on two root cards.
	CompanyBirth
	// CloudRoot makes a company's root in the cloud key service.
	CloudRoot
	// CompanyRenewal renews a company's root, on a root card or in the cloud key service: see [Ceremony.InCloud].
	CompanyRenewal
	// CompanyIntermediate signs the intermediate of a service with a company's root, from the request of the service.
	CompanyIntermediate
	// CompanyAdd makes one root key more, beside those that a company's root has.
	CompanyAdd
	// CompanyRetire ends a root key of a company's root that another one replaced.
	CompanyRetire
)

// Bundle is a bundle folder that this program holds alone. One is for one ceremony and for one goroutine.
type Bundle struct {
	w   *fsx.Writer
	dir string
}

// Open opens the bundle folder dir and takes its lock, as [OpenToWrite] does. Everything that is judged and written goes
// through the one folder that it opened. dir is also the path that a key directory is held against: it must not lie in
// the bundle.
func Open(dir string) (*Bundle, error) {
	w, err := OpenToWrite(dir)
	if err != nil {
		return nil, err
	}
	return &Bundle{w: w, dir: dir}, nil
}

// Close lets go of the bundle. It returns the fault that stopped the writing, if one did.
func (b *Bundle) Close() error { return b.w.Close() }

// AlwaysNeedsKeyDir reports whether every ceremony of the bundle needs a key directory, before anything else is judged:
// a folder that is no bundle, or a bundle that is not personal and has no root cards. A ritueel.yaml that cannot be read
// or is refused is an error.
func (b *Bundle) AlwaysNeedsKeyDir() (bool, error) {
	settings, err := wanted.LoadSettings(b.w.FS)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("a wanted file is refused, and nothing was written: %w", err)
	}
	// root_keys, and the root file of a key for software: the keys are born on cards
	return !settings.Personal && len(settings.RootKeys()) == 0 && !wanted.IsSoftware(b.w.FS), nil
}

// Options are what a person chooses beside the wanted files.
type Options struct {
	// SavedPlan is the path of a saved plan in the bundle, history/<ceremony>/plan.json. It is empty when the next
	// ceremony is found from the wanted files; With and Reason are not read beside it.
	SavedPlan string
	// With is the name of the card file of a root card, and Reason why it signs in place of the card of the year (see
	// [ceremony.FindInput]).
	With, Reason string
	// WithoutRequest names the delegations that a renewal goes on without (see [ceremony.FindInput]).
	WithoutRequest []string
}

// Next says which ceremony is next at the time of the clock now. It writes nothing.
func (b *Bundle) Next(ctx context.Context, now func() time.Time, o Options) (*Ceremony, error) {
	c := &Ceremony{b: b}
	if o.SavedPlan != "" {
		plan, err := ceremony.ReadSavedPlan(b.w.FS, o.SavedPlan)
		if err != nil {
			return nil, err
		}
		c.saved, c.plan, c.kind = true, plan, kindOfPlan(plan)
		c.onRootCard, c.cardMakes = plan.SignsOnRootCard(), plan.MakesKeys()
		return c, nil
	}
	found, err := ceremony.Find(ctx, ceremony.FindInput{FS: b.w.FS, Now: now, With: o.With, Reason: o.Reason, WithoutRequest: o.WithoutRequest})
	if err != nil {
		return nil, err
	}
	c.found, c.kind = found, kindOfFound(found)
	c.onRootCard, c.cardMakes = found.UnderPublished(), found.MakesKeys()
	return c, nil
}

// kindOfFound is the kind of what Find found.
func kindOfFound(f *ceremony.Found) Kind {
	if len(f.CardSecretsAsks()) > 0 {
		return CardRequests
	}
	if k := companyCeremonyOf(func(k companyCeremony) bool { return k.found(f) }); k != nil {
		return k.kind
	}
	switch {
	case f.BearsMainKeys():
		return MainKeys
	case f.AnswersCardSecrets():
		return CardAnswer
	case f.AdoptsCard():
		return RootCardAdoption
	case f.LoadsCard():
		return EncryptionLoad
	case f.SetsUp():
		return CardSetup
	case f.Adopts():
		return KeyAdoption
	case f.Nothing():
		return Nothing
	case f.Renews():
		return Renewal
	case f.MakesEncryptionKey():
		return EncryptionKey
	case f.Adopted():
		return Subkeys
	}
	return TestRoot
}

// kindOfPlan is the kind of a saved plan.
func kindOfPlan(p *ceremony.PlanOut) Kind {
	if k := companyCeremonyOf(func(k companyCeremony) bool { return k.planned(p) }); k != nil {
		return k.kind
	}
	switch {
	case p.BearsMainKeys():
		return MainKeys
	case p.AnswersCardSecrets():
		return CardAnswer
	case p.AdoptsCard():
		return RootCardAdoption
	case p.Loads():
		return EncryptionLoad
	case p.SetsUp():
		return CardSetup
	case p.Adopts():
		return KeyAdoption
	case p.Renews():
		return Renewal
	case p.MakesEncryptionKey():
		return EncryptionKey
	case p.ChangesSubkeys():
		return CardRevocation
	case p.Binds():
		return Subkeys
	}
	return TestRoot
}
