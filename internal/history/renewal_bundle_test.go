//go:build linux || darwin

package history_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// rnAt is the time of the first renewal of a test bundle, a year after its births.
var rnAt = severaltest.Born.AddDate(1, 0, 0)

var rnCard = severaltest.Card{Name: "day", Serial: "7000001"}

// rnWorld is a bundle whose published key has a subkey that authenticates, one that signs and an encryption subkey.
type rnWorld struct {
	b               *severaltest.Bundle
	auth, sign, enc severaltest.RenewedItem
}

func rnBorn(t *testing.T) rnWorld {
	t.Helper()
	b := rvBorn(t)
	enc := b.Make("B", 1, severaltest.Born.Add(time.Hour))
	auth := b.BindCard("B", "authenticate", "ssh", rnCard, false, severaltest.Born.Add(2*time.Hour))
	sign := b.BindCard("B", "sign", "work", rnCard, true, severaltest.Born.Add(3*time.Hour))
	return rnWorld{b: b,
		auth: severaltest.RenewedItem{Object: "delegations/ssh", Key: auth},
		sign: severaltest.RenewedItem{Object: "delegations/work", Key: sign},
		enc:  severaltest.RenewedItem{Object: "openpgp/encryption", Key: enc.Fingerprint},
	}
}

func (w rnWorld) all() severaltest.Renewal {
	return severaltest.Renewal{By: "B", At: rnAt, Subkeys: []severaltest.RenewedItem{w.auth, w.sign, w.enc}, Standbys: []string{"C"}}
}

func rnClean(t *testing.T, b *severaltest.Bundle, when string) {
	t.Helper()
	if got := rvFindings(t, b); got != "" {
		t.Fatalf("%s: %s", when, got)
	}
}

func TestARenewalOfAPersonsKeysIsJudgedClean(t *testing.T) {
	w := rnBorn(t)
	rnClean(t, w.b, "before the renewal")
	w.b.Renew(w.all())
	rnClean(t, w.b, "a renewal of the three subkeys and the certification")

	next := w.all()
	next.At = rnAt.AddDate(1, 0, 0)
	next.Self = true
	w.b.Renew(next)
	rnClean(t, w.b, "a second renewal, with the key itself")

	w.b.Renew(severaltest.Renewal{By: "C", At: next.At.Add(time.Hour), Self: true})
	rnClean(t, w.b, "a standby on its own card")

	w.b.ApplyNothing()
	rnClean(t, w.b, "a ceremony after a renewal")
	w.b.RevokeKey("B", openpgp.Compromised)
	rnClean(t, w.b, "a takeover after a renewal")
}

func TestARenewalOfASetOfOneKeyIsJudgedClean(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	sign := b.BindCard("A", "sign", "work", rnCard, false, severaltest.Adopted.Add(time.Hour))
	b.Renew(severaltest.Renewal{By: "A", At: rnAt, Subkeys: []severaltest.RenewedItem{{Object: "delegations/work", Key: sign}}})
	rnClean(t, b, "a renewal before the births")
}

func TestAClosedRenewalLeavesNothing(t *testing.T) {
	for name, noSet := range map[string]bool{"with its set written": false, "with no set": true} {
		t.Run(name, func(t *testing.T) {
			w := rnBorn(t)
			r := w.all()
			r.Stopped, r.NoSet = !noSet, noSet
			w.b.Renew(r)
			rnClean(t, w.b, "the closed renewal")
			again := w.all()
			again.At = rnAt.Add(time.Hour)
			w.b.Renew(again)
			rnClean(t, w.b, "the renewal after it")
		})
	}
}

// rnApplies keeps the changes of a plan in step with its items.
func rnApplies(p *files.Plan) {
	p.Applies = nil
	last := ""
	for _, i := range p.Renewal.Items {
		if i.Object != last {
			p.Applies = append(p.Applies, map[string]any{"change": files.ChangeRenew, "object": i.Object})
			last = i.Object
		}
	}
}

// rnDrop leaves the items of the object out of the plan.
func rnDrop(object string) func(*files.Plan) {
	return func(p *files.Plan) {
		var keep []files.RenewalItem
		for _, i := range p.Renewal.Items {
			if i.Object != object {
				keep = append(keep, i)
			}
		}
		p.Renewal.Items = keep
		rnApplies(p)
	}
}

// Each rule of a renewal, broken alone.
func TestARenewalThatBreaksARuleIsAFinding(t *testing.T) {
	later := rnAt.AddDate(1, 0, 0)
	for name, c := range map[string]struct {
		spoil func(w rnWorld, r *severaltest.Renewal)
		want  string
	}{
		"a signature is missing": {func(w rnWorld, r *severaltest.Renewal) {
			r.Subkeys = []severaltest.RenewedItem{w.auth, w.enc}
			r.Plan = func(p *files.Plan) {
				p.Renewal.Items = append(p.Renewal.Items, files.RenewalItem{Object: w.sign.Object, Key: w.sign.Key,
					EndsBefore: "2027-04-01T13:00:00Z", Ends: "2028-04-01T10:00:00Z"})
				rnApplies(p)
			}
		}, "does not add exactly one binding"},
		"a signature stands beside the items": {func(w rnWorld, r *severaltest.Renewal) {
			r.Plan = rnDrop(w.sign.Object)
		}, "a signature that no item of its plan names"},
		"the record holds one signature less than the set": {func(_ rnWorld, r *severaltest.Renewal) {
			r.Unlisted = true
		}, "are not the signatures of the record"},
		"the journal is not that of the plan": {func(_ rnWorld, r *severaltest.Renewal) {
			r.Record = func(rec *files.Record) { rec.Signatures = rec.Signatures[1:] }
		}, "do not hold the signatures of its plan"},
		"the certificate of another key changed": {func(_ rnWorld, r *severaltest.Renewal) {
			r.After = func(b *severaltest.Bundle) { b.CertifyAgain("A", "C", rnAt) }
		}, "the certificate of another key"},
		"another key got a subkey": {func(_ rnWorld, r *severaltest.Renewal) {
			r.After = func(b *severaltest.Bundle) { b.AddSubkey("C", rnAt) }
		}, "differs from the one before by more than added signatures"},
		"a revoked subkey": {func(w rnWorld, r *severaltest.Renewal) {
			r.From = w.b.Certificate("B")
			w.b.Revoke("B", severaltest.Born.Add(24*time.Hour), w.sign.Key)
			r.Subkeys, r.Standbys = []severaltest.RenewedItem{w.sign}, nil
		}, "it renews a revoked subkey"},
		"a subkey of a lost card": {func(w rnWorld, r *severaltest.Renewal) {
			w.b.Revoke("B", severaltest.Born.Add(24*time.Hour), w.auth.Key)
			r.Subkeys = []severaltest.RenewedItem{w.sign}
		}, "it renews a subkey of a lost card"},
		"a delegation that no record made": {func(w rnWorld, r *severaltest.Renewal) {
			r.Subkeys = []severaltest.RenewedItem{{Object: "delegations/other", Key: w.sign.Key}}
		}, "no earlier record bound the subkey"},
		"an encryption key renewed as a delegation": {func(w rnWorld, r *severaltest.Renewal) {
			r.Subkeys = []severaltest.RenewedItem{{Object: w.sign.Object, Key: w.enc.Key}}
		}, "does not sign or authenticate"},
		"a shorter end": {func(w rnWorld, r *severaltest.Renewal) {
			before := w.b.Certificate("B")
			w.b.Renew(w.all())
			// signed from the certificate before the first renewal, so the end is before the end that the first one gave
			r.From, r.At, r.Ends = before, rnAt.Add(time.Hour), rnAt.AddDate(0, 12, 0)
			r.Subkeys, r.Standbys = []severaltest.RenewedItem{w.sign}, nil
		}, "ends_before is not the end of the subkey"},
		"another previous set": {func(w rnWorld, r *severaltest.Renewal) {
			older := w.b.Set()
			w.b.ApplyNothing()
			r.Plan = func(p *files.Plan) { p.Renewal.PreviousSet = older }
		}, "previous_set is not the trust set before"},
		"a root.json among the files": {func(_ rnWorld, r *severaltest.Renewal) {
			r.Extra = map[string][]byte{"roots/D/root.json": []byte("{}\n")}
		}, "the record lists a root.json and a vouch file"},
		"a sealed file among the files": {func(_ rnWorld, r *severaltest.Renewal) {
			data := []byte("a backup that no renewal makes\n")
			r.Extra = map[string][]byte{files.EncryptionKeyPath(strings.Repeat("ab", 20), files.Digest(data)): data}
		}, "no root.json, no sealed file and no new key"},
		// the set itself is refused: its certificate holds a certification that its vouch file does not hold
		"a vouch file not renewed": {func(_ rnWorld, r *severaltest.Renewal) {
			r.KeepVouch = true
		}, "holds a certification of another key that no vouch file of the set holds"},
		"a standby that is not in the set": {func(_ rnWorld, r *severaltest.Renewal) {
			r.Plan = func(p *files.Plan) {
				p.Renewal.Items[len(p.Renewal.Items)-1].Key = strings.Repeat("ab", 20)
			}
		}, "a key that is not in the trust set"},
		"another end than the plan says": {func(_ rnWorld, r *severaltest.Renewal) {
			r.Plan = func(p *files.Plan) { p.Renewal.Items[0].Ends = later.AddDate(2, 0, 0).Format(time.RFC3339) }
		}, "does not give the subkey the end of the plan"},
		"a root that is not the plan's": {func(w rnWorld, r *severaltest.Renewal) {
			r.Record = func(rec *files.Record) {
				root := *rec.Root
				root.Label, root.OpenPGP = "C", w.b.Fingerprint("C")
				rec.Root = &root
			}
		}, "its root is not the key that its plan names"},
		"a plan of another end of the history": {func(_ rnWorld, r *severaltest.Renewal) {
			r.Plan = func(p *files.Plan) { p.LastRecordSHA256 = files.Digest([]byte("other")) }
		}, "against another end of the history"},
	} {
		t.Run(name, func(t *testing.T) {
			w := rnBorn(t)
			r := w.all()
			c.spoil(w, &r)
			w.b.Renew(r)
			got := rvFindings(t, w.b)
			if got == "" || !strings.Contains(got, c.want) {
				raw, _ := json.Marshal(got)
				t.Errorf("want a finding with %q, got %s", c.want, raw)
			}
		})
	}
}

// A key file renews a brought-along key only, before there is a published key on a card: with no touch and with no
// certification of a standby.
func TestARecordOfARenewalByAKeyFileThatDoesNotHaveItsShapeIsAFinding(t *testing.T) {
	// before the births, a set of one key
	one := func(spoil func(*files.Plan)) string {
		b := severaltest.New(t)
		b.Adopt()
		sign := b.BindCard("A", "sign", "work", rnCard, false, severaltest.Adopted.Add(time.Hour))
		b.Renew(severaltest.Renewal{By: "A", At: rnAt, Subkeys: []severaltest.RenewedItem{{Object: "delegations/work", Key: sign}}, Plan: spoil})
		return rvFindings(t, b)
	}
	if got := one(nil); got != "" {
		t.Fatalf("a true record: %s", got)
	}
	if got := one(func(p *files.Plan) { p.Touches = 1 }); !strings.Contains(got, "a key file is asked for no touch") {
		t.Errorf("a touch: %s", got)
	}
	got := one(func(p *files.Plan) {
		p.Renewal.Items = append(p.Renewal.Items, files.RenewalItem{Object: "vouches/vouch-C-by-A.openpgp.pgp", Key: strings.Repeat("ab", 20),
			EndsBefore: "2027-04-01T13:00:00Z", Ends: "2028-04-01T10:00:00Z"})
		rnApplies(p)
	})
	if !strings.Contains(got, "a key file certifies no standby") {
		t.Errorf("a certification: %s", got)
	}

	// after the births the published key is on a card
	w := rnBorn(t)
	w.b.Renew(severaltest.Renewal{By: "A", At: rnAt, Self: true})
	if got := rvFindings(t, w.b); !strings.Contains(got, "with no published key on a card yet") {
		t.Errorf("after the births: %s", got)
	}
}

// A run on the card of a standby signs the self-signatures of that standby and nothing else: a set that it names beside
// that is not that of the published key.
func TestAStandbyRenewsItsOwnSelfSignaturesOnly(t *testing.T) {
	w := rnBorn(t)
	w.b.Renew(severaltest.Renewal{By: "C", At: rnAt, Self: true, Stopped: true})
	rnClean(t, w.b, "a closed run on a standby's own card")
	w.b.Renew(severaltest.Renewal{By: "C", At: rnAt.Add(time.Hour), Self: true, Plan: func(p *files.Plan) {
		p.Renewal.Items = append(p.Renewal.Items, files.RenewalItem{Object: w.sign.Object, Key: w.sign.Key,
			EndsBefore: "2027-04-01T13:00:00Z", Ends: "2028-04-01T10:00:00Z"})
		rnApplies(p)
	}})
	if got := rvFindings(t, w.b); !strings.Contains(got, "is not that of the published key of the set") {
		t.Errorf("findings %s", got)
	}
}
