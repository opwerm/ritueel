package cloudkms

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// The waiting period of a deletion in days: 30 (record 0004, rule 14), and the shortest that AWS allows.
const (
	waitDays    = 30
	waitDaysMin = 7
)

// ErrNoTestKey marks a key that is not a test key, so that ritueel does not delete it (record 0004, rule 11).
var ErrNoTestKey = errors.New("cloudkms: the key is not a test key: ritueel deletes no other key")

// Deletion is a session of the deletion role. The clients are of two Regions: Key of Settings.Region and Replica of
// Settings.ReplicaRegion.
type Deletion struct {
	Key, Replica DeletionAPI
	Identity     IdentityAPI
	// WaitDays is the waiting period, 7 to 30. Zero is 30 (record 0004, rule 14). Only the script of a test run sets
	// it: no command of ritueel may.
	WaitDays int
}

// days is the waiting period, and false for one that AWS does not take.
func (d Deletion) days() (int32, bool) {
	if d.WaitDays == 0 {
		return waitDays, true
	}
	return int32(min(max(d.WaitDays, 0), waitDays)), d.WaitDays >= waitDaysMin && d.WaitDays <= waitDays
}

// Ended is a test key, or its replica, that waits for its deletion.
type Ended struct {
	KeyARN string
	// State is the state that the service showed at the end: PendingDeletion, or PendingReplicaDeletion for a primary
	// key whose replica is not gone yet.
	State string
}

// EndTestKey ends a test key by the ARN of its primary. It gives the key and its replica back to the account, by a
// policy that names the account root, reads both policies back, schedules the deletion of both, the replica first,
// each with the waiting period of d, and reads both states. The deletion role may read nothing (record 0004, rule 14),
// so it needs the admin role too. A key that does not have the tag ritueel-test=true on every part is refused before
// any change.
//
// It can be called again after any stop: what is done already is not done twice, and the rest is finished. After an
// error the list holds the parts that are known to wait.
//
// AWS deletes a primary key only after its last replica is gone: until then the primary waits as
// PendingReplicaDeletion, and its own waiting period starts after that. So a key with a replica is gone after twice
// the waiting period at the earliest.
func (a Admin) EndTestKey(ctx context.Context, d Deletion, arn string) ([]Ended, error) {
	if ctx == nil || a.Key == nil || a.Replica == nil || a.Identity == nil || d.Key == nil || d.Replica == nil || d.Identity == nil {
		return nil, errors.New("cloudkms: the end of a test key needs a context and the clients of both roles")
	}
	days, ok := d.days()
	if !ok {
		return nil, errors.New("cloudkms: the waiting period of a deletion is 7 to 30 days")
	}
	open, err := a.Settings.openPolicy()
	if err != nil {
		return nil, err
	}
	if _, wrong := a.Settings.keyARN(arn, a.Settings.Region); wrong != "" {
		return nil, &Refusal{Check: "1", Code: CodeAccount, Detail: wrong}
	}
	if _, err := session(ctx, a.Identity, a.Settings.AdminRole, a.Settings.Account); err != nil {
		return nil, sessionRefusal(err, "the credentials are not a session of the admin role")
	}
	if _, err := session(ctx, d.Identity, a.Settings.DeletionRole, a.Settings.Account); err != nil {
		return nil, sessionRefusal(err, "the credentials are not a session of the deletion role")
	}
	parts, err := a.testKey(ctx, d, arn)
	if err != nil {
		return nil, err
	}

	stopped := func(step string, p testPart, err error) error {
		return fmt.Errorf("cloudkms: the end of the test key stopped (%s of %s), call it again to finish: %w", step, p.arn, err)
	}
	for _, p := range parts {
		now, err := readPolicy(ctx, p.admin, p.arn, policyDefault)
		if err != nil {
			return nil, stopped("reading the key policy", p, err)
		}
		if samePolicy(now, open) {
			continue
		}
		if err := a.setPolicy(ctx, p.admin, p.arn, open); err != nil {
			return nil, stopped("giving the key back to the account", p, err)
		}
	}
	var done []Ended
	for _, p := range parts {
		if !p.waits {
			// The policy that allows this may show late. A denied call did nothing.
			if err := a.whileDenied(ctx, func(ctx context.Context) error { return schedule(ctx, p.deletion, p.arn, days) }); err != nil {
				return done, stopped("scheduling the deletion", p, err)
			}
		}
		var state types.KeyState
		if err := a.until(ctx, p.admin, p.arn, func(ctx context.Context, api ReadAPI, arn string) (bool, error) {
			m, err := describe(ctx, api, arn)
			if err != nil {
				return false, err
			}
			state = m.KeyState
			return waitsForDeletion(state), nil
		}); err != nil {
			return done, stopped("reading the state", p, err)
		}
		done = append(done, Ended{KeyARN: p.arn, State: string(state)})
	}
	return done, nil
}

// testPart is a test key or its replica, with the clients of its Region.
type testPart struct {
	arn      string
	admin    AdminAPI
	deletion DeletionAPI
	waits    bool // it waits for its deletion already
}

// testKey reads the key and its replica, and returns both, the replica first, when each has the tag of a test key. A
// key with a replica in another Region than the declared one is refused, because its tags cannot be read here.
func (a Admin) testKey(ctx context.Context, d Deletion, arn string) ([]testPart, error) {
	m, err := describe(ctx, a.Key, arn)
	if err != nil {
		return nil, err
	}
	var parts []testPart
	if c := m.MultiRegionConfiguration; c != nil {
		name, _ := a.Settings.keyARN(arn, a.Settings.Region) // EndTestKey refused every other ARN
		name.Region = a.Settings.ReplicaRegion
		if c.MultiRegionKeyType != types.MultiRegionKeyTypePrimary || len(c.ReplicaKeys) > 1 ||
			(len(c.ReplicaKeys) == 1 && text(c.ReplicaKeys[0].Arn) != name.String()) {
			return nil, ErrNoTestKey
		}
		if len(c.ReplicaKeys) == 1 {
			parts = append(parts, testPart{arn: name.String(), admin: a.Replica, deletion: d.Replica})
		}
	}
	parts = append(parts, testPart{arn: arn, admin: a.Key, deletion: d.Key})
	for i, p := range parts {
		m, err := describe(ctx, p.admin, p.arn)
		if err != nil {
			return nil, err
		}
		tags, err := readTags(ctx, p.admin, p.arn)
		if err != nil {
			return nil, err
		}
		if text(m.Arn) != p.arn || tags[TagTest] != testValue {
			return nil, ErrNoTestKey
		}
		parts[i].waits = waitsForDeletion(m.KeyState)
	}
	return parts, nil
}

func waitsForDeletion(s types.KeyState) bool {
	return s == types.KeyStatePendingDeletion || s == types.KeyStatePendingReplicaDeletion
}

func schedule(ctx context.Context, api DeletionAPI, arn string, days int32) error {
	_, err := answered(ctx, "ScheduleKeyDeletion", func(ctx context.Context) (*kms.ScheduleKeyDeletionOutput, error) {
		return api.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{KeyId: &arn, PendingWindowInDays: &days})
	})
	return err
}
