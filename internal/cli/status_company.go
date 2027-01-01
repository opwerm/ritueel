package cli

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/status"
)

// The words and members of status for a company's bundle. Every word that came from the bundle is escaped.

// companyRoots is the member roots of a company's root that is made: its two keys.
func companyRoots(c *status.Company) []RootRef {
	var out []RootRef
	store := files.StorePIV
	if c.State.Cloud {
		store = files.StoreAWSKMS
	}
	for _, k := range c.State.Keys {
		out = append(out, RootRef{Label: k.Label, Store: store, Test: c.State.Test, X509SPKISHA256: k.Pin,
			OpenPGPFingerprint: k.Fingerprint, NotAfter: k.CertificateEnd.UTC().Format(time.RFC3339)})
	}
	return out
}

// signedIn says when a ceremony ran, by the time that starts the name of its folder.
func signedIn(folder string) string {
	name := "history/" + jsonset.EscapeExact(folder)
	stamp, _, _ := strings.Cut(folder, "-")
	at, err := time.Parse("20060102T150405Z", stamp)
	if err != nil {
		return "in the ceremony " + name
	}
	return "on " + at.Format(time.RFC3339) + ", in the ceremony " + name
}

// writeCompany writes the facts of a company's root that is made; before the birth the information lines say all.
func writeCompany(b *strings.Builder, company *status.Company) {
	if company == nil || !company.State.Made {
		return
	}
	c := company.State
	test := ""
	if c.Test {
		test = ", a TEST root (TEST ONLY): never rely on it and never publish it"
	}
	fmt.Fprintf(b, "company %s%s\n", jsonset.Escape(c.Name), test)
	if c.CertificateOnly {
		b.WriteString("a certificate root only: it has no GPG release key\n")
	}
	for _, k := range c.Keys {
		where := "on the card " + jsonset.EscapeExact(k.Card)
		if c.Cloud {
			where = "in AWS KMS"
		}
		if c.CertificateOnly {
			fmt.Fprintf(b, "root key %s, %s: X.509 pin %s\n", jsonset.EscapeExact(k.Label), where, k.Pin)
			fmt.Fprintf(b, "  certificate ends %s\n", k.CertificateEnd.UTC().Format(time.RFC3339))
		} else {
			fmt.Fprintf(b, "root key %s, %s: X.509 pin %s, OpenPGP fingerprint %s\n",
				jsonset.EscapeExact(k.Label), where, k.Pin, k.Fingerprint)
			fmt.Fprintf(b, "  certificate ends %s, OpenPGP primary ends %s\n", k.CertificateEnd.UTC().Format(time.RFC3339), k.PrimaryEnd.UTC().Format(time.RFC3339))
		}
		if !k.CRLEnd.IsZero() {
			fmt.Fprintf(b, "  CRL ends %s\n", k.CRLEnd.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(b, "  it signed last %s\n", signedIn(k.SignedIn))
	}
	for _, k := range c.Revoked {
		primary := ""
		if k.Fingerprint != "" { // a key of a certificate root has no OpenPGP half
			primary = ", OpenPGP fingerprint " + k.Fingerprint
		}
		fmt.Fprintf(b, "revoked root key %s, on the card %s: X.509 pin %s%s\n",
			jsonset.EscapeExact(k.Label), jsonset.EscapeExact(k.Card), k.Pin, primary)
		fmt.Fprintf(b, "  revoked as %s %s\n", k.Reason, signedIn(k.Ceremony))
	}
	for _, k := range c.Retired {
		instead := ""
		if k.ReplacedBy != "" {
			instead = ", and " + jsonset.EscapeExact(k.ReplacedBy) + " is in its place"
		}
		fmt.Fprintf(b, "ended root key %s, on the card %s%s: it ended in good order %s\n",
			jsonset.EscapeExact(k.Label), jsonset.EscapeExact(k.Card), instead, signedIn(k.Ceremony))
	}
	fmt.Fprintf(b, "root list: sequence %d, trust set %s, ends %s\n", c.Sequence, jsonset.EscapeExact(c.SetDir), c.ListEnd.UTC().Format(time.RFC3339))
	if c.Cloud {
		b.WriteString("the bundle says where the keys are; status asks AWS KMS nothing\n")
	} else {
		other := "the other card may sign with ritueel apply --with CARD --reason TEXT"
		switch n := len(c.Keys); {
		case n < 2:
			other = "it is the only root card that can sign"
		case n > 2:
			other = "another root card may sign with ritueel apply --with CARD --reason TEXT"
		}
		fmt.Fprintf(b, "card of the year: %s (key %s); %s\n", jsonset.EscapeExact(c.YearCard), jsonset.EscapeExact(c.Year), other)
	}
	if !c.Due {
		fmt.Fprintf(b, "the next renewal is due from %s\n", c.RenewalFrom.UTC().Format(time.RFC3339))
	}
}

// closedCompanySetWords are the words of the trust set of a stopped ceremony of a company's root.
func closedCompanySetWords(set string) string {
	return "files of a trust set that the closing record lists stand in trust/" + jsonset.EscapeExact(set) + " and are not in use: publish none of them"
}

// onlyRevoked reports whether only a root key that signs no more signed the intermediate of the finding, which it may have
// ended since.
func onlyRevoked(f status.Finding, company *status.Company) bool {
	return f.Name == status.NameIntermediateRootRevoked || slices.ContainsFunc(company.Intermediates, func(i ceremony.CompanyIntermediate) bool {
		return i.RevokedOnly && jsonset.EscapeExact("delegations/"+i.Delegation) == f.Object
	})
}

// intermediateWords says a finding of the intermediate of a service, with what renews it. on is its end. gone is
// [onlyRevoked]: then the words say the other way out too.
func intermediateWords(f status.Finding, on string, open, gone bool) string {
	service := strings.TrimPrefix(f.Object, "delegations/")
	next := "bring a new request of the service for the same key into a new folder under requests/ and run ritueel apply --plan-only"
	if open {
		next = "close the open attempt first with ritueel close, then " + next
	}
	if gone {
		next += "; " + ceremony.TakeOutWords(service)
	}
	switch f.Name {
	case status.NameIntermediateRootRevoked:
		return "only a root key that is revoked or ended signed the intermediate of the service " + service + ", which ends on " + on +
			": a host that takes the new root list refuses it; " + next
	case status.NameIntermediateEnded:
		return "the intermediate of the service " + service + " ended on " + on + ": a program that checks dates refuses what it signed; " + next
	}
	return "the intermediate of the service " + service + " ends on " + on + "; " + next
}

// keyEndOf is the end of the root key that the finding is about, or nil.
func keyEndOf(f status.Finding, company *status.Company) *ceremony.CompanyKeyEnd {
	for i, k := range company.Ends {
		if jsonset.EscapeExact(k.Label) == f.Key {
			return &company.Ends[i]
		}
	}
	return nil
}

// overlapWords says a root key that is to end on a day, or that still signs after it.
func overlapWords(f status.Finding, company *status.Company) string {
	k := keyEndOf(f, company)
	if k == nil {
		return ""
	}
	day := k.Day.UTC().Format(time.DateOnly) + daysWords(f)
	says := "the root key " + f.Key + " still signs"
	if k.ReplacedBy != "" {
		says += " beside " + jsonset.EscapeExact(k.ReplacedBy) + ", which replaces it"
	}
	if !k.Over {
		if says += ", until " + day; len(k.Obstacles) > 0 {
			return says + "; it does not end after it while something holds it" + heldWords(k)
		}
		return says + "; once that day is over in UTC, ritueel apply ends it, and the card of every active root key signs"
	}
	says += ", and its day is over: " + day
	if company.Open {
		return says + "; close the open attempt first with ritueel close, then run ritueel apply"
	}
	if len(k.Obstacles) == 0 {
		return says + "; ritueel apply ends it, after a request, a new root key and a renewal that are due, and the card of every active root key signs"
	}
	return says + "; it does not end while something holds it" + heldWords(k)
}

// heldWords say what holds the end of the key. What depends on it has a finding of its own.
func heldWords(k *ceremony.CompanyKeyEnd) (held string) {
	needed := false
	for _, o := range k.Obstacles {
		if o.Code == status.NameStillNeeded {
			needed = true
			continue
		}
		held += "; " + o.Code + ": " + jsonset.Escape(o.Why) + " " + o.Do
	}
	if needed {
		held += "; still-needed says what depends on it"
	}
	return held
}

// stillNeededWords says one thing that depends on a root key alone, and what to do.
func stillNeededWords(f status.Finding, company *status.Company) string {
	k := keyEndOf(f, company)
	if k == nil {
		return ""
	}
	var says []string
	for _, o := range k.Obstacles {
		if o.Code == status.NameStillNeeded && jsonset.EscapeExact(o.Object) == f.Object {
			says = append(says, jsonset.Escape(o.Why)+" "+o.Do)
		}
	}
	return "the root key " + f.Key + " does not end on its day while this is so: " + strings.Join(says, " ")
}

// companyFindingWords says a finding of a company's bundle in fixed words, with the command that helps; "" for a finding
// whose words are those of every bundle.
func companyFindingWords(f status.Finding, company *status.Company) string {
	if f.Kind == status.KindAttempt {
		return "an attempt was started and no record settles it; it may mean a signature that was made and never recorded; close it with ritueel close " + f.Name
	}
	c := company.State
	next := "ritueel apply --plan-only shows what the renewal takes"
	if company.Open {
		next = "close the open attempt first with ritueel close, then run ritueel apply"
	}
	on := f.ExpiresAt + daysWords(f)
	if f.Kind == status.KindIntermediate {
		return intermediateWords(f, on, company.Open, onlyRevoked(f, company))
	}
	switch f.Name {
	case status.NameClockBeforeCeremony:
		return "the clock of this machine is before the root list was signed, so no date can be judged; set the clock"
	case status.NameRootSet:
		return "the root key " + f.Key + " is revoked and no key is in its place, so this company has one root key: losing the card " +
			jsonset.EscapeExact(c.YearCard) + " ends this root; write a key with a new label in its place in root_keys of ritueel.yaml, and ritueel apply adds it"
	case status.NameRootOverlap:
		return overlapWords(f, company)
	case status.NameStillNeeded:
		return stillNeededWords(f, company)
	case status.NameRootListEnds:
		if f.Key != "" {
			return "the root list and the CRL of the root key " + f.Key + " end on " + on +
				", and a host that reads them refuses them from then on; one renewal makes both again: " + next
		}
		return "the root list ends on " + on + ", and a host refuses it from then on; " + next
	case status.NameRootListEnded:
		if f.Key != "" {
			return "the root list and the CRL of the root key " + f.Key + " ended on " + on +
				": a host that reads them refuses them until it has new ones; one renewal makes both again: " + next
		}
		return "the root list ended on " + on + ": a host refuses it until it has a new list; " + next
	case status.NameCRLEnds, status.NameCRLEnded:
		return crlWords(f, company, on)
	}
	what, effect := "", ""
	ended := false
	switch f.Name {
	case status.NameRootCertificateEnds:
		what = "the certificate"
	case status.NameRootCertificateEnded:
		what, effect, ended = "the certificate", ": a host that checks its dates refuses what it certified", true
	case status.NameRootPrimaryEnds:
		what = "the OpenPGP primary"
	case status.NameRootPrimaryEnded:
		what, effect, ended = "the OpenPGP primary", ": an OpenPGP program treats the key as expired until it has the new one", true
	default:
		return ""
	}
	place, next := rootKeyNext(f.Key, company, next)
	verb := " ends on "
	if ended {
		verb = " ended on "
	}
	return what + " of the root key " + f.Key + place + verb + on + effect + "; " + next
}

// rootKeyNext says where the root key of the label is, and what renews what it signed. next is what every finding of the
// company says. apply renews what the card that signs holds, so the other card's ends wait for a renewal that it signs.
func rootKeyNext(label string, company *status.Company, next string) (place, then string) {
	c := company.State
	card := ""
	for _, k := range c.Keys {
		if jsonset.EscapeExact(k.Label) == label {
			card = k.Card
		}
	}
	switch {
	case company.Open:
	case label != jsonset.EscapeExact(c.Year):
		next = "a renewal renews it only when this card signs: ritueel apply --plan-only --with " + jsonset.EscapeExact(card) + " --reason TEXT"
		if !c.Due {
			next += ", from " + c.RenewalFrom.UTC().Format(time.RFC3339)
		}
	case !c.Due:
		next = "ritueel apply --plan-only shows the renewal from " + c.RenewalFrom.UTC().Format(time.RFC3339)
	}
	if c.Cloud {
		return " (in AWS KMS)", next
	}
	return " (card " + jsonset.EscapeExact(card) + ")", next
}

// crlWords says a finding of the CRL of a root key. on is its next update.
func crlWords(f status.Finding, company *status.Company, on string) string {
	next := "ritueel apply --plan-only shows what the renewal takes"
	if company.Open {
		next = "close the open attempt first with ritueel close, then run ritueel apply"
	}
	place, next := rootKeyNext(f.Key, company, next)
	if f.Name == status.NameCRLEnded {
		return "the CRL of the root key " + f.Key + place + " ended on " + on + ": a client that checks CRLs refuses it until it has a new one; " + next
	}
	return "the CRL of the root key " + f.Key + place + " ends on " + on + ", and a client that checks CRLs refuses it from then on; " + next
}

// companyInfoWords says an information line of a company's bundle; "" for every other line.
func companyInfoWords(i status.Info) string {
	switch i.Code {
	case status.InfoRequestMissing:
		name := strings.TrimPrefix(i.Object, "delegations/")
		return ceremony.MissingRequestWords(name) + "; ritueel apply stops until it is there, or until --allow-missing " + name + " says to go on"
	case status.InfoIntermediateNotWanted:
		return "a root key is revoked as compromised, and the service " + strings.TrimPrefix(i.Object, "delegations/") + ", which you no longer want, still has a certificate of the root key " +
			i.By + " that is valid until " + i.At + ": a host with the new root list accepts it until then, and this version cannot revoke it"
	case status.InfoCompanyRootNotMade:
		return "no root of this company is made yet; ritueel apply --plan-only shows the birth on the two root cards, and refuses while an attempt is open"
	case status.InfoCompanyCloudNotMade:
		return "no root of this company is made yet; ritueel apply --plan-only shows the birth in AWS KMS, and refuses while an attempt is open"
	case status.InfoCompanyCardSecrets:
		return "no root of this company is made yet: the birth waits for the secrets of the root cards; ritueel apply writes the requests and says what to do"
	case status.InfoCompanyNotJudged:
		return "no root of this company is made yet, and status does not judge why apply plans no birth now: ritueel apply --plan-only says it"
	case status.InfoCompanyHalfBorn:
		return fmt.Sprintf("stopped births may have left a key in %d slots of the root cards; ritueel apply says what it does with them", i.Count)
	case status.InfoRootKeyNotMade:
		return "the root key " + strings.TrimPrefix(i.Object, "roots/") + " that ritueel.yaml asks for is not made yet; ritueel apply --plan-only shows what comes first"
	}
	return ""
}
