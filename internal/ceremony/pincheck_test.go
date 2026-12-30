package ceremony_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard"
)

// saysNothing is a root card that does not say how many tries its PIN has. The model of the driver always says it.
type saysNothing struct{ t *testing.T }

func (saysNothing) Look(context.Context) (rootcard.State, error) {
	return rootcard.State{Serial: 101, PIN: rootcard.Secret{Factory: rootcard.No, TriesLeft: -1}}, nil
}

func (c saysNothing) CheckPIN(context.Context, []byte) error {
	c.t.Error("a PIN was sent")
	return nil
}

func (saysNothing) Close() error { return nil }

func TestNoPINForACardThatDoesNotSayItsTries(t *testing.T) {
	left, err := ceremony.CheckRootPIN(context.Background(), ceremony.PINCheckIn{Card: "root-a", Serial: "101", Row: 2,
		Open: func(context.Context, uint32, int) (ceremony.PINCheckCard, error) { return saysNothing{t}, nil },
		Ask: func(context.Context, []string, int) ([]byte, error) {
			t.Error("the person was asked")
			return nil, nil
		}})
	var refusal *ceremony.BackendError
	if left != -1 || !errors.As(err, &refusal) || !slices.Equal(refusal.Reasons, []string{ceremony.ReasonPINTriesLow}) {
		t.Fatal(left, err)
	}
}
