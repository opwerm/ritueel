package ceremony

import "context"

// MainKeyInsideForTest is a birth between its last signature and the making of its files.
type MainKeyInsideForTest struct{ m *mainMaker }

// MainKeyResultForTest runs the steps of [MakeMainKeys], lets change see and alter what was signed, and makes the
// files. The error is that of a step, unwrapped.
func MainKeyResultForTest(ctx context.Context, in MainKeyMakeIn, change func(MainKeyInsideForTest)) error {
	m := &mainMaker{in: in, made: &MainKeyMade{}}
	defer m.close()
	if err := m.run(ctx); err != nil {
		return err
	}
	change(MainKeyInsideForTest{m})
	m.made = &MainKeyMade{Keys: m.made.Keys}
	return m.result()
}

// Revokes asks whether the first revocation of the key number by revokes the key number of.
func (x MainKeyInsideForTest) Revokes(of, by int) error {
	for _, s := range x.m.signed {
		if s.at.Kind == kindPrimaryRevocation && s.at.Subject == x.m.keys[by].plan.Label {
			return revokes(x.m.keys[of], s.pkt, x.m.in.Plan.Time)
		}
	}
	return nil
}

// Reason writes another reason over the one that the signature n of the plan was made for.
func (x MainKeyInsideForTest) Reason(n int, word string) { x.m.signed[n-1].at.Reason = word }

// Drop leaves the certification of the signature n of the plan out of the files.
func (x MainKeyInsideForTest) Drop(n int) { x.m.signed[n-1].certification = nil }
