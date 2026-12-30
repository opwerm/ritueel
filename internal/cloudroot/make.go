package cloudroot

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/keystore/port"
)

// How often a check that did not run is tried again, and how long the run waits in between. The service may show a new
// policy to one role later than to another. A check that refused is never tried again.
const (
	checkTries = 10
	checkPause = 3 * time.Second
)

// Journal takes the lines of the journal of births. A line is on the disk when Append returns nil. Package ceremony has
// one for an open attempt, and imports this package.
type Journal interface{ Append(line []byte) error }

// MakeIn is what [Make] needs. Every member but Say and Pause is required.
type MakeIn struct {
	// Plan is the plan that the person confirmed, with the member cloud_birth.
	Plan *files.Plan
	// Births is the journal of births of the open attempt of the plan.
	Births Journal
	// Now is the clock of the lines of the journal.
	Now func() time.Time
	// Admin makes the keys, and Ceremony checks them. Their settings are those of the plan.
	Admin    cloudkms.Admin
	Ceremony *cloudkms.Ceremony
	// Say prints a line for a person. It is called only after the journal has what the line says.
	Say func(line string)
	// Pause waits between two tries of a check. nil is the clock.
	Pause func(context.Context, time.Duration) error
}

// Key is a key of the root that was made, read back and checked by the ceremony role.
type Key struct {
	// Purpose is x509-root or openpgp-primary.
	Purpose string
	Born    cloudkms.Born
	// Report is what the nine checks found.
	Report *cloudkms.Report

	ceremony *cloudkms.Ceremony
}

// Open returns the key that signs. The nine checks run again before every signature. ctx ends every signature of it.
func (k *Key) Open(ctx context.Context) (*cloudkms.Key, error) { return k.ceremony.Open(ctx, k.Report) }

// The steps of a [StopError].
const (
	StepSession = "looking at the sessions"
	StepMake    = "making the keys"
	StepJournal = "writing the journal of births"
	StepCheck   = "checking the keys"
)

// StopError says where the making of the keys stopped and what it left. Nothing was signed.
type StopError struct {
	Step string
	// Left are the ARNs of all keys and replicas of this run that were made, or may have been.
	Left []string
	// Unknown is true when one more key may exist whose name is not known.
	Unknown bool
	Cause   error
}

func (e *StopError) Error() string {
	s := "the birth of the cloud root stopped (" + e.Step + "): " + e.Cause.Error() + "; nothing was signed"
	if len(e.Left) > 0 {
		s += "; these keys were made, or may have been, and are no root: " + strings.Join(e.Left, ", ")
	}
	if e.Unknown {
		s += "; one more key may exist whose name did not come back"
	}
	if len(e.Left) > 0 || e.Unknown {
		s += "; ritueel close names them again and says what to do with them"
	}
	return s
}

func (e *StopError) Unwrap() error { return e.Cause }

// Make makes every key of the plan with its replica, and then lets the ceremony role run the nine checks on each. It
// returns the keys in the order of the plan, and none after an error. Every error is a *[StopError].
func Make(ctx context.Context, in MakeIn) ([]*Key, error) {
	m := &maker{MakeIn: in}
	if step, err := m.begin(ctx); err != nil {
		return nil, m.stop(step, err)
	}
	for _, purpose := range m.plan.Purposes {
		if step, err := m.bear(ctx, purpose); err != nil {
			return nil, m.stop(step, err)
		}
	}
	for _, k := range m.keys {
		if err := m.check(ctx, k); err != nil {
			return nil, m.stop(StepCheck, err)
		}
	}
	return m.keys, nil
}

type maker struct {
	MakeIn
	plan    *files.CloudBirthPlan
	created time.Time
	keys    []*Key
	left    []string
	unknown bool
	journal error // why the journal did not take a line
}

func (m *maker) stop(step string, err error) error {
	return &StopError{Step: step, Left: m.left, Unknown: m.unknown, Cause: err}
}

// begin holds the sessions to the plan. It makes no key: a wrong or an expired session must cost none.
func (m *maker) begin(ctx context.Context) (string, error) {
	if ctx == nil || m.Plan == nil || m.Plan.CloudBirth == nil || m.Births == nil || m.Now == nil || m.Ceremony == nil {
		return StepSession, errors.New("the input is not whole")
	}
	m.plan = m.Plan.CloudBirth
	if m.Pause == nil {
		m.Pause = sleep
	}
	var err error
	if m.created, err = time.Parse(time.RFC3339, m.Plan.CeremonyTime); err != nil {
		return StepSession, errors.New("the plan has no ceremony time, which is the creation time of an OpenPGP key")
	}
	want := Settings(m.plan)
	if m.Admin.Settings != want || m.Ceremony.Settings != want {
		return StepSession, errors.New("the two sessions are not for the account, the Regions and the roles of the plan")
	}
	policy, err := want.Policy()
	if err != nil {
		return StepSession, err
	}
	if files.Digest([]byte(policy)) != m.plan.PolicySHA256 {
		return StepSession, errors.New("the key policy of this version is not the one that the plan was confirmed with; make a new plan")
	}
	_, err = m.Ceremony.Session(ctx)
	return StepSession, err
}

// tags are the tags of the key of a purpose.
func (m *maker) tags(purpose string) cloudkms.Tags {
	t := cloudkms.Tags{Root: m.plan.Label, Purpose: purpose, Test: m.plan.Test}
	if purpose == port.PurposeOpenPGPPrimary {
		t.OpenPGPCreated = m.created
	}
	return t
}

// bear makes the key of one purpose and its replica, with each line of the journal at its moment.
func (m *maker) bear(ctx context.Context, purpose string) (step string, err error) {
	names := []string{files.StepMade, files.StepReplicated}
	born, err := m.Admin.Birth(ctx, cloudkms.Making{
		Tags: m.tags(purpose),
		Asks: func() error { return m.line(purpose, files.StepAsked, m.plan.KeyPlace(), "") },
		Made: func(arn string) error {
			// kept first: when the journal does not take the name, the error is the only place that has it
			m.left = append(m.left, arn)
			if len(names) == 0 {
				return errors.New("a third name of a key")
			}
			next := names[0]
			names = names[1:]
			return m.line(purpose, next, arn, "")
		},
	})
	if m.journal != nil {
		return StepJournal, m.journal
	}
	if err != nil {
		var stopped *cloudkms.BirthError
		if errors.As(err, &stopped) {
			m.unknown = m.unknown || stopped.Unknown
			err = fmt.Errorf("%s of the %s: %w", stopped.Step, purpose, stopped.Cause)
		}
		return StepMake, err
	}
	spki, err := x509.MarshalPKIXPublicKey(born.PublicKey)
	if err != nil {
		return StepMake, errors.New("the public key cannot be written")
	}
	if err := m.line(purpose, "", born.KeyARN, files.Digest(spki)); err != nil {
		return StepJournal, err
	}
	m.keys = append(m.keys, &Key{Purpose: purpose, Born: *born, ceremony: m.Ceremony})
	return "", nil
}

// line writes one line of the journal, and then prints what it says.
func (m *maker) line(purpose, step, place, digest string) error {
	raw, err := (&files.BirthLine{At: m.Now().UTC().Format(time.RFC3339), Label: m.plan.Label, Purpose: purpose, Store: files.StoreAWSKMS,
		Place: place, PublicKeySHA256: digest, Step: step}).Canonical()
	if err == nil {
		err = m.Births.Append(raw)
	}
	if err != nil {
		m.journal = err
		return err
	}
	if m.Say == nil {
		return nil
	}
	switch step {
	case files.StepMade:
		m.Say("made: the key " + purpose + " of the root " + m.plan.Label + ": " + place)
	case files.StepReplicated:
		m.Say("made, or asked for: its replica " + place)
	case "":
		m.Say("read back: the key " + purpose + ", public key SHA-256 " + digest)
	}
	return nil
}

// check runs the nine checks on a key with the session of the ceremony role. Only a check that did not run is tried
// again.
func (m *maker) check(ctx context.Context, k *Key) error {
	want := cloudkms.Want{KeyARN: k.Born.KeyARN, PublicKey: k.Born.PublicKey, Tags: m.tags(k.Purpose),
		PolicySHA256: k.Born.PolicySHA256, ReplicaPolicySHA256: k.Born.ReplicaPolicySHA256}
	for try := 1; ; try++ {
		rep, err := m.Ceremony.Check(ctx, want)
		if err != nil {
			return err
		}
		err = rep.Err()
		if err == nil && rep.Changed() {
			err = cloudkms.ErrPolicyChanged // nobody may write the policy of a key that is minutes old
		}
		if err == nil {
			k.Report = rep
			return nil
		}
		var notRun *cloudkms.NotRunError
		if !errors.As(err, &notRun) || try == checkTries {
			return fmt.Errorf("the key %s: %w", k.Purpose, err)
		}
		if err := m.Pause(ctx, checkPause); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
