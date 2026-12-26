package ceremony

import (
	"context"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/pki"
)

// OneKeyPlanForTest makes of the plan of a birth of two keys the plan of a later birth of one standby, D on a third
// card, that the published key of the first birth certifies. Find does not make such a plan yet. edit changes the
// member main_key_birth before the signatures and writes are derived from it. The birth is after later than the first.
func OneKeyPlanForTest(two *PlanOut, fingerprint string, after time.Duration, edit func(*files.MainKeyBirthPlan)) (*PlanOut, error) {
	p := *two
	first, b := two.MainKeyBirth.Keys[0], *two.MainKeyBirth
	d := two.MainKeyBirth.Keys[1]
	p.Time = two.Time.Add(after)
	end, err := pki.AddMonths(p.Time, mainKeyMonths)
	if err != nil {
		return nil, err
	}
	d.Label, d.Card, d.Serial = "D", "root-c", "303"
	d.SealedFile.Path = files.SealedCardPath("root-c", d.SealedFile.SHA256)
	d.Created, d.Expires = timeText(p.Time), timeText(end)
	adopted := *b.Adopted
	b.Adopted, b.Keys, b.OverlapUntil = &adopted, []files.MainKeyPlan{d}, ""
	b.Certifier = &files.MainKeyCertifier{Label: first.Label, Fingerprint: fingerprint, Card: first.Card, Serial: first.Serial,
		Row: first.Row, Slot: first.Slot}
	if edit != nil {
		edit(&b)
	}
	sequence := *two.Plan.TrustSequence + 1
	p.Plan = &files.Plan{TrustSequence: &sequence}
	if p.MainKeySignatures, err = mainKeySignatures(&b, p.Time); err != nil {
		return nil, err
	}
	b.Writes, b.RevocationFiles = mainKeyWrites(&b, sequence)
	p.MainKeyBirth, p.Touches = &b, mainKeyTouches(&b, p.MainKeySignatures)
	return &p, nil
}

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

// Remove forgets the signature n of the plan, so that no file is made of it.
func (x MainKeyInsideForTest) Remove(n int) { x.m.signed = slices.Delete(x.m.signed, n-1, n) }

// Cert puts cert in the place of what the new key signed.
func (x MainKeyInsideForTest) Cert(cert []byte) { x.m.keys[0].cert = cert }

// JudgeOne makes the files of a birth of one key, lets change alter those of the new key in the set, and judges them
// as the run does. The first argument of change holds the files by their path in the set, the second the certificate as
// its primary signed it.
func (x MainKeyInsideForTest) JudgeOne(change func(set map[string][]byte, own []byte)) error {
	m := x.m
	m.made = &MainKeyMade{Keys: m.made.Keys}
	if err := m.result(); err != nil {
		return err
	}
	b, inSet := m.birth, map[string][]byte{}
	for _, f := range m.made.Files {
		if name, ok := strings.CutPrefix(f.Path, m.made.SetDir+"/"); ok {
			inSet[name] = f.Data
		}
	}
	defer x.Cert(m.keys[0].cert) // the files are made once more afterwards
	change(inSet, m.keys[0].cert)
	vouches := map[string][]byte{}
	for name, data := range inSet {
		if v, ok := strings.CutPrefix(name, personalset.VouchesDir+"/"); ok {
			vouches[v] = data
		}
	}
	keys := map[string]*openpgp.ForeignKey{b.Certifier.Label: m.certifier, b.Adopted.Label: m.adopted}
	return judgeBornKey(m.keys[0], inSet, vouches, b.VouchPairs(), keys)
}
