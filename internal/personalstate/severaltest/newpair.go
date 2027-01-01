package severaltest

import (
	"maps"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
)

// Until is the day the overlap of a new pair ends, when [Pair.Until] gives none.
const Until = "2026-08-31"

// Pair is a birth of two main keys that replace the published key.
type Pair struct {
	// First is the label of the new published key, Second that of its standby, and By that of the key that certifies both.
	First, Second, By string
	// Until is the member overlap_until of the record, [Until] when it is "".
	Until string
	// Without leaves out the certification of the second key by By, as the birth of one standby behind First does.
	Without bool
	// Stopped is a birth that stopped after it wrote its trust set, and its closing record.
	Stopped bool
	// Edit, when it is set, changes the record of the birth before it is written: what a forger writes.
	Edit func(*files.Record)
}

// NewPair writes the ceremony of the birth of a new pair.
func (b *Bundle) NewPair(p Pair) {
	b.t.Helper()
	before, vouches := slices.Clone(b.labels), maps.Clone(b.vouches)
	pair := []string{p.First, p.Second}
	for _, label := range pair {
		b.keys[label] = b.newKey(label)
	}
	b.labels = append(b.labels, pair...)
	b.vouchedBy[p.First], b.vouchedBy[p.Second] = p.By, p.First
	b.certifyAt(p.By, p.First, Reborn)
	if !p.Without {
		b.certifyAt(p.By, p.Second, Reborn)
	}
	b.certifyAt(p.First, p.Second, Reborn)
	b.publish()
	extra := map[string][]byte{}
	var revocations []files.RevocationEntry
	var changes []any
	for _, label := range pair {
		revocations = append(revocations, b.rootFile(label, Reborn, extra)...)
		changes = append(changes, map[string]any{"change": files.ChangeMakeMainKey, "object": "openpgp/" + label})
	}
	until := p.Until
	if until == "" {
		until = Until
	}
	r := run{extra: extra, stopped: p.Stopped}
	if p.Stopped {
		k := &files.MainKeyBirthPlan{
			Certifier:    &files.MainKeyCertifier{Label: p.By, Fingerprint: b.Fingerprint(p.By)},
			OverlapUntil: until, Reasons: []string{}, Writes: []string{}, RevocationFiles: []string{},
		}
		for i, label := range pair {
			k.Keys = append(k.Keys, files.MainKeyPlan{Label: label, Card: "root-" + label, Serial: Serial + []string{"1", "2"}[i], Slot: "83",
				Created: Reborn.Format(time.RFC3339), UserIDs: []string{UserID}, CardSteps: files.StepsOfMainKey(false)})
		}
		r.plan = func(d *files.Plan) {
			d.Applies, d.MainKeyBirth = changes, k
			d.Version = d.LowestVersion()
		}
	} else {
		r.tweak = func(rec *files.Record) {
			rec.Revocations, rec.Applied, rec.OverlapUntil = revocations, changes, until
			rec.Confirmation = &files.Confirmation{By: files.ConfirmedTyped, At: Reborn.Format(time.RFC3339)}
			if p.Edit != nil {
				p.Edit(rec)
			}
			rec.Version = rec.LowestVersion()
		}
	}
	b.run(r)
	if p.Stopped {
		b.labels, b.vouches = before, vouches
		for _, label := range pair {
			delete(b.vouchedBy, label)
		}
		b.publish()
	}
}

// pairOf is the label of the key of a new pair that takes the place of the key with the label, "" for none.
func (b *Bundle) pairOf(label string) string {
	for _, l := range b.labels {
		if b.vouchedBy[l] == label && slices.ContainsFunc(b.labels, func(s string) bool {
			return b.vouchedBy[s] == l && b.vouches[personalset.VouchName(s, label)] != nil
		}) {
			return l
		}
	}
	return ""
}
