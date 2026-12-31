//go:build linux

package cli

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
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
	overlap := func(level status.Level) status.Finding {
		out := f(status.NameRootOverlap, "B")
		out.Level, out.Kind = level, status.KindRootOverlap
		return out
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
		{overlap(status.Notice), false, false, []string{"the root key B still signs beside C, which replaces it, until 2029-11-27T10:00:00Z, 20 days left"}},
		{overlap(status.Alert), false, false, []string{"the root key B still signs beside C", "their overlap ended on 2029-11-27T10:00:00Z", "cannot end a root key of a company in good order yet"}},
	} {
		got := companyFindingWords(x.finding, &status.Company{State: state(x.due), Open: x.open, Overlap: &status.CompanyOverlap{Old: "B", New: "C"}})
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
