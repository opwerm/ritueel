package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is rule 19 of record 0007 for an intermediate: an outside requester sends a request, and the renewal plan stops
// when one is missing, unless the holder allows it by name, and that is recorded.

// ReasonRequestMissing is a renewal that stops because the request of an intermediate that is due is missing.
const ReasonRequestMissing = "request-missing"

// MissingRequestWords says that the request of an intermediate that is due is missing, and what to ask of the service. The
// renewal that stops and status say it with these words.
func MissingRequestWords(delegation string) string {
	return "no new request for the intermediate of the service " + jsonset.EscapeExact(delegation) + " stands in requests/, and it is due for renewal: " +
		askNewRequest
}

// askNewRequest is what a person does to get a new certificate over the same key.
const askNewRequest = "ask the service for a new request for the same key, and put it into a new folder under requests/ (a key that can be copied and is older than three years: a new key under a new service name)"

// Missing reports whether the intermediate is due at the time at and has no new request: from four months before its end
// (record 0007, rule 18). One that has ended, or that only a revoked root key signed, is not due for a renewal, and stops
// nothing.
func (i CompanyIntermediate) Missing(at time.Time) bool {
	return i.NoRequest && !i.RevokedOnly && i.End.After(at) && companyRenewalDue(i.End, at)
}

// markRequests sets NoRequest of each intermediate: no folder under requests/ that no ceremony signed is for its delegation.
func markRequests(fsys fsx.FS, list []CompanyIntermediate, signed []pastIntermediate) error {
	requests, err := requestNames(fsys)
	if err != nil {
		return err
	}
	var delegations []*wanted.Delegation
	for _, i := range list {
		delegations = append(delegations, &wanted.Delegation{Name: i.Delegation})
	}
	pending, _ := pendingRequests(fsys, delegations, requests, signed)
	for n := range list {
		list[n].NoRequest = len(pending[list[n].Delegation]) == 0
	}
	return nil
}

// wantedIntermediatesOf are the intermediates of the delegations that are wanted still, with what requests stand for them.
func wantedIntermediatesOf(fsys fsx.FS, signed []pastIntermediate, active func(label string) bool) ([]CompanyIntermediate, error) {
	list := slices.DeleteFunc(companyIntermediates(signed, active), func(i CompanyIntermediate) bool {
		_, err := fsx.ReadFile(fsys, wanted.DelegationsDir+"/"+i.Delegation+".yaml")
		return errors.Is(err, fs.ErrNotExist)
	})
	return list, markRequests(fsys, list, signed)
}

// checkMissing stops the renewal at the time t when the request of an intermediate is missing and --allow-missing does not
// name it. A name that it gives and that is not missing is refused too.
func (r *dueCompanyRenewal) checkMissing(t time.Time) error {
	var missing []string
	for _, i := range r.intermediates {
		if i.Missing(t) {
			missing = append(missing, i.Delegation)
		}
	}
	for _, name := range r.without {
		if !slices.Contains(missing, name) {
			return &UsageError{Msg: fmt.Sprintf("--allow-missing names a service whose intermediate is due and has no new request, and %s is not one: leave it out",
				jsonset.EscapeExact(name))}
		}
	}
	var words, flags []string
	for _, name := range missing {
		if !slices.Contains(r.without, name) {
			words = append(words, MissingRequestWords(name))
			flags = append(flags, "--allow-missing "+jsonset.EscapeExact(name))
		}
	}
	if len(words) == 0 {
		return nil
	}
	return refused(ReasonRequestMissing, "%s; to go on without it, run apply with %s: the plan names each, and the record holds them",
		strings.Join(words, "; "), strings.Join(flags, " "))
}
