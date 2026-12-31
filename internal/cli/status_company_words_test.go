//go:build linux

package cli

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/status"
)

// Each finding of a company's bundle says the one command that helps.
func TestTheFindingsOfACompanyNameTheCommand(t *testing.T) {
	from := time.Date(2027, 8, 27, 10, 0, 0, 0, time.UTC)
	state := func(due bool) *ceremony.CompanyState {
		return &ceremony.CompanyState{Made: true, Year: "A", YearCard: "root-a", Due: due, RenewalFrom: from,
			Keys: []ceremony.CompanyStateKey{{Label: "A", Card: "root-a"}, {Label: "B", Card: "root-b"}}}
	}
	days := 20
	f := func(name, key string) status.Finding {
		return status.Finding{Name: name, Key: key, ExpiresAt: "2029-11-27T10:00:00Z", DaysLeft: &days}
	}
	kind := func(name, object string) status.Finding {
		out := f(name, "B")
		out.Kind, out.Object = status.KindRootOverlap, object
		return out
	}
	overlap := kind(status.NameRootOverlap, "roots/B")
	needs := []keyend.Obstacle{{Code: keyend.StillNeeded, Kind: keyend.NeedIntermediate, Object: "delegations/mesh", Why: "Mesh waits.", Do: "Bring a request."},
		{Code: keyend.RootAbsent, Why: "C cannot sign.", Do: "Renew C."}}
	end := func(over bool, holds ...keyend.Obstacle) []ceremony.CompanyKeyEnd {
		return []ceremony.CompanyKeyEnd{{Label: "B", ReplacedBy: "C", Day: time.Date(2029, 11, 27, 0, 0, 0, 0, time.UTC), Over: over, Obstacles: holds}}
	}
	for _, x := range []struct {
		finding status.Finding
		open    bool
		ends    []ceremony.CompanyKeyEnd
		want    []string
	}{
		{overlap, false, end(false), []string{"the root key B still signs beside C, which replaces it, until 2029-11-27, 20 days left", "ritueel apply ends it"}},
		{overlap, false, end(true), []string{"the root key B still signs beside C", "its day is over: 2029-11-27", "ritueel apply ends it", "the card of every active root key"}},
		{overlap, true, end(true), []string{"its day is over", "close the open attempt first with ritueel close"}},
		{overlap, false, end(true, needs...), []string{"does not end while something holds it", "root-absent: C cannot sign. Renew C.", "still-needed says what depends on it"}},
		{overlap, false, end(false, needs...), []string{"until 2029-11-27, 20 days left; it does not end after it while something holds it; root-absent: C cannot sign. Renew C.", "still-needed says what depends on it"}},
		{overlap, false, end(false, needs[0]), []string{"it does not end after it while something holds it; still-needed says what depends on it"}},
		{kind(status.NameStillNeeded, "delegations/mesh"), false, end(true, needs...), []string{"the root key B does not end on its day while this is so: Mesh waits. Bring a request."}},
		{overlap, false, []ceremony.CompanyKeyEnd{{Label: "B", Moved: true, Reason: "one card is enough"}}, []string{"the root key B still signs, until "}},
	} {
		got := companyFindingWords(x.finding, &status.Company{State: state(false), Open: x.open, Ends: x.ends})
		for _, w := range x.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in %q", x.finding.Name, w, got)
			}
		}
		if strings.Contains(got, "ritueel apply ends it") && (x.open || len(x.ends[0].Obstacles) > 0) {
			t.Errorf("an end that cannot come is promised: %q", got)
		}
	}
	for _, x := range []struct {
		finding   status.Finding
		due, open bool
		want      []string
	}{
		{status.Finding{Kind: status.KindAttempt, Name: "20270101T000000Z-apply"}, true, true, []string{"ritueel close 20270101T000000Z-apply"}},
		{f(status.NameRootListEnds, ""), true, false, []string{"the root list ends on 2029-11-27T10:00:00Z, 20 days left", "a host refuses it from then on", "ritueel apply --plan-only"}},
		{f(status.NameRootListEnded, ""), true, false, []string{"a host refuses it until it has a new list", "ritueel apply --plan-only"}},
		{f(status.NameRootListEnds, ""), true, true, []string{"close the open attempt first with ritueel close"}},
		{f(status.NameRootListEnds, "A"), true, false, []string{"the root list and the CRL of the root key A end on 2029-11-27T10:00:00Z", "one renewal makes both again: ritueel apply --plan-only"}},
		{f(status.NameRootListEnded, "A"), true, false, []string{"the root list and the CRL of the root key A ended on ", "one renewal makes both again"}},
		{f(status.NameCRLEnds, "A"), false, false, []string{"the CRL of the root key A (card root-a) ends on ", "a client that checks CRLs refuses it from then on", "ritueel apply --plan-only shows the renewal from 2027-08-27T10:00:00Z"}},
		{f(status.NameCRLEnded, "B"), true, false, []string{"the CRL of the root key B (card root-b) ended on ", "only when this card signs: ritueel apply --plan-only --with root-b --reason TEXT"}},
		{f(status.NameRootCertificateEnds, "A"), false, false, []string{"the certificate of the root key A (card root-a) ends on ", "ritueel apply --plan-only shows the renewal from 2027-08-27T10:00:00Z"}},
		{f(status.NameRootCertificateEnded, "A"), true, false, []string{"(card root-a) ended on ", "a host that checks its dates refuses what it certified", "ritueel apply --plan-only shows what"}},
		{f(status.NameRootPrimaryEnds, "B"), true, false, []string{"the OpenPGP primary of the root key B (card root-b) ends on ", "only when this card signs: ritueel apply --plan-only --with root-b --reason TEXT"}},
		{f(status.NameRootPrimaryEnded, "B"), false, false, []string{"treats the key as expired", "--with root-b --reason TEXT, from 2027-08-27T10:00:00Z"}},
		{f(status.NameClockBeforeCeremony, ""), false, false, []string{"set the clock"}},
		{status.Finding{Kind: status.KindRootSet, Name: status.NameRootSet, Key: "B"}, false, false, []string{"the root key B is revoked", "losing the card root-a ends this root", "write a key with a new label in its place in root_keys of ritueel.yaml, and ritueel apply adds it"}},
	} {
		got := companyFindingWords(x.finding, &status.Company{State: state(x.due), Open: x.open})
		for _, w := range x.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s %s: no %q in %q", x.finding.Name, x.finding.Key, w, got)
			}
		}
	}
	// the words of a finding of every bundle are not written twice
	if got := companyFindingWords(status.Finding{Kind: status.KindHistory, Name: status.NameOrder}, &status.Company{State: state(false)}); got != "" {
		t.Errorf("%q", got)
	}
}
