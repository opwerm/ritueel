package ceremony

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file finds the intermediate that a company's root signs next, and holds its request to the hand-off contract.
//
// [askedIntermediate] is where a request comes from, and [signableIntermediate] is what the plan, the run and the record take
// of it. A request of another kind (record 0024) is one more way to make the second: nothing after it reads the proof or the
// limits of the delegation again.

// ReasonAnswerStands is a request beside which a ceremony that stopped left a file of an answer.
const ReasonAnswerStands = "answer-stands"

// The reasons that the plan gives in leaves_out.
const (
	intermediateLeftNoRequest    = "no request with the name of this delegation stands in requests/, so there is nothing to sign"
	intermediateLeftSigned       = "an earlier ceremony signed the intermediate of this delegation; its renewal is built by a later version of ritueel"
	intermediateLeftNext         = "one ceremony signs one intermediate: run apply again after it"
	intermediateLeftType         = "no ceremony of this version signs a delegation of this type in a company bundle"
	intermediateLeftNoDelegation = "no wanted delegation has the name of this request"
)

// intermediateReasons are all the reasons above: a plan has no other.
var intermediateReasons = []string{intermediateLeftNoRequest, intermediateLeftSigned, intermediateLeftNext, intermediateLeftType, intermediateLeftNoDelegation}

// askedIntermediate is the delegation that the next ceremony signs an intermediate for, with its request as it was read.
type askedIntermediate struct {
	delegation *wanted.Delegation
	request    *handoff.Request
	// signed are the requests that earlier ceremonies signed: a key is signed once.
	signed []files.RecordRequest
}

// signableIntermediate is a request that passed every check, at one ceremony time.
type signableIntermediate struct {
	stem string
	// request is the file <stem>.csr.pem as it was checked, and inputs both files of the request.
	request []byte
	inputs  []files.FileRef
	store   string
	key     string
	subject string
	// the limits that the certificate gets
	uriHosts, dnsNames, ipRanges []string
	recorded                     files.RecordRequest
}

// SignsIntermediate reports whether this apply signs an intermediate.
func (f *Found) SignsIntermediate() bool {
	return f != nil && f.company != nil && f.company.renewal != nil && f.company.renewal.asked != nil
}

// findCompanyIntermediate is Find for a company whose root is made and that has a request for an intermediate. It is nil when
// there is none, when the wanted files ask for another company, and when the key that would sign, or the root list, has ended:
// the renewal, which is next in the table, says what to do then.
func findCompanyIntermediate(w companyWanted) (*Found, error) {
	fsys, made := w.in.FS, w.past.made
	if fsys == nil || w.s == nil {
		return nil, nil // the renewal says what is missing
	}
	delegations, err := wanted.ListDelegations(fsys, w.s)
	if err != nil {
		return nil, companyFileRefused(err)
	}
	requests, err := requestNames(fsys)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(delegations, func(a, b *wanted.Delegation) int { return strings.Compare(a.Name, b.Name) })
	var next *wanted.Delegation
	var left []LeftOut
	for _, d := range delegations {
		leave := func(reason string) {
			left = append(left, LeftOut{Object: leftOutDelegationPrefix + d.Name, Reason: reason})
		}
		switch {
		case d.Type != wanted.TypeX509Intermediate:
			leave(intermediateLeftType)
		case slices.ContainsFunc(w.past.signed, func(q files.RecordRequest) bool { return q.Stem == d.Name }):
			leave(intermediateLeftSigned)
		case !slices.Contains(requests, d.Name):
			leave(intermediateLeftNoRequest)
		case next != nil:
			leave(intermediateLeftNext)
		default:
			next = d
		}
	}
	if next == nil {
		return nil, nil
	}
	for _, name := range requests {
		if !slices.ContainsFunc(delegations, func(d *wanted.Delegation) bool { return d.Name == name }) {
			left = append(left, LeftOut{Object: "requests/" + name, Reason: intermediateLeftNoDelegation})
		}
	}
	if !sameCompany(fsys, made, w.s, w.rf.roots[0].Test, w.cards) {
		return nil, nil
	}
	turn, err := companyTurnOf(w)
	if err != nil {
		return nil, err
	}
	found, err := turn.sign()
	if err != nil {
		return nil, err
	}
	r := found.company.renewal
	if first, what := firstEnd(r.certEnd, r.primaryEnd, r.listEnd, r.card); !first.After(r.at) {
		found, err := findCompanyRenewal(w.in, w.s, w.rf, w.cards, w.st, w.past)
		if found != nil {
			found.Notes = append(found.Notes, fmt.Sprintf("the request %s waits: %s has ended, and a root that has ended signs no intermediate; run apply again after this renewal",
				jsonset.EscapeExact(next.Name), what))
		}
		return found, err
	}
	if w.s.Policy.ValidityMonths != pki.IntermediateValidityMonths {
		return nil, r.renewalWaits(next.Name, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: fmt.Sprintf(
			"policy.validity_months is %d, and an intermediate is signed for %d months: write %d", w.s.Policy.ValidityMonths, pki.IntermediateValidityMonths, pki.IntermediateValidityMonths)}))
	}
	if err := noAnswerStands(fsys, next.Name); err != nil {
		return nil, r.renewalWaits(next.Name, err)
	}
	request, err := loadBindRequest(fsys, next.Name)
	if err != nil {
		return nil, r.renewalWaits(next.Name, err)
	}
	r.asked = &askedIntermediate{delegation: next, request: request, signed: w.past.signed}
	found.Wanted = append(found.Wanted, next.File)
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	found.Applies = append([]Change{{Change: files.ChangeSignIntermediate, Object: leftOutDelegationPrefix + next.Name}}, found.Applies...)
	found.LeavesOut = left
	if turn.due() {
		found.Notes = []string{fmt.Sprintf("renewal: the renewal of the company's root is due too, since %s ends on %s: this ceremony renews the key that signs", r.firstWhat, timeText(r.first))}
	}
	return found, nil
}

// renewalWaits adds to the refusal err of the request stem that the renewal of the root is due too, when it is. A refused
// request stops the whole ceremony, and the renewal is never run in its place without a word: the person takes the request
// out, or repairs it. The reason codes and what err wraps stay.
func (r *dueCompanyRenewal) renewalWaits(stem string, err error) error {
	if err == nil || !companyRenewalDue(r.first, r.at) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	words := fmt.Sprintf("; the renewal of the company's root is due too, by %s, when %s ends, and this refusal stops it: to renew without this request, "+
		"take the folder %s out of the bundle and run apply again", timeText(r.first), r.firstWhat, jsonset.EscapeExact("requests/"+stem))
	var refusal *RefusedError
	if errors.As(err, &refusal) {
		return &RefusedError{Reasons: refusal.Reasons, Msg: err.Error() + words}
	}
	return fmt.Errorf("%w%s", err, words)
}

// noAnswerStands refuses a request whose folder holds an answer that no completed ceremony lists: a ceremony that stopped left
// it, its trust set is not trust, and a ceremony replaces no file.
func noAnswerStands(fsys fsx.FS, stem string) error {
	ents, err := fsx.ReadDir(fsys, "requests/"+stem)
	if err != nil {
		return fmt.Errorf("the folder requests/%s cannot be listed, and nothing was written: %w", jsonset.EscapeExact(stem), err)
	}
	for _, path := range files.AnswerPaths(stem) {
		if name := path[strings.LastIndex(path, "/")+1:]; slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return strings.EqualFold(e.Name(), name) }) {
			return refused(ReasonAnswerStands, "%s stands, and no completed ceremony signed this request: a ceremony that stopped left it, it is no answer, and nothing is ever replaced; "+
				"take it out of the bundle and run apply again; nothing was written", jsonset.EscapeExact(path))
		}
	}
	return nil
}

// judge holds the request to the nine checks of the hand-off contract at the time t, for the roots of the company, and to what
// the history says of its key.
func (a *askedIntermediate) judge(ctx context.Context, s *wanted.Settings, roots []pki.RootRef, in ChangeInputs, t time.Time) (*signableIntermediate, error) {
	d, stem := a.delegation, a.request.Stem
	name := jsonset.EscapeExact("requests/" + stem)
	policy := handoff.Policy{MinFirmware: s.Policy.MinFirmware, ValidityMonths: s.Policy.ValidityMonths}
	for _, store := range s.Policy.Stores {
		policy.Stores = append(policy.Stores, handoff.Store(store))
	}
	for _, p := range s.Policy.PINPolicy {
		policy.PINPolicies = append(policy.PINPolicies, handoff.PINPolicy(p))
	}
	checker, err := handoff.New(handoff.Config{
		Policy: policy,
		Delegation: &handoff.Delegation{Name: d.Name, Type: handoff.Type(d.Type), Root: d.Root, PermittedURIHosts: slices.Clone(d.PermittedURIHosts),
			PermittedDNSNames: slices.Clone(d.PermittedDNSNames), PermittedIPRanges: slices.Clone(d.PermittedIPRanges), KMSReadRoles: maps.Clone(d.KMSReadRoles)},
		Roots:    roots,
		Evidence: in.Evidence,
		Now:      func() time.Time { return t },
	})
	if err != nil {
		return nil, fmt.Errorf("the request %s cannot be checked, and nothing was written: %w", name, err)
	}
	verdict, err := checker.Check(ctx, a.request)
	switch {
	case errors.Is(err, handoff.ErrNoVerifier):
		return nil, fmt.Errorf("%w: the request %s is for a key in a store whose evidence this version does not check, so it is not signed; nothing was written", ErrNotBuilt, name)
	case err != nil:
		return nil, fmt.Errorf("the request %s could not be checked, and nothing was written: %w", name, err)
	case verdict.Refused():
		return nil, &RefusedError{Reasons: []string{ReasonRequestRefused, string(verdict.Code)},
			Msg: fmt.Sprintf("the request %s is refused (%s): %s; nothing was written", name, verdict.Code, verdict.Detail)}
	case !verdict.Accepted() || verdict.Evidence == nil:
		return nil, fmt.Errorf("the request %s passed no whole set of checks, and nothing was written", name)
	}
	proof, err := handoff.ReadProof(a.request.Files[handoff.FileProof])
	if err != nil {
		return nil, ownErr(err, "the proof of a request that was accepted cannot be read again; nothing was written")
	}
	csrFile := bytes.Clone(a.request.Files[handoff.FileCSR])
	csr, err := pki.ParseRequestFile(csrFile)
	if err != nil {
		return nil, ownErr(err, "a request that was accepted cannot be read again; nothing was written")
	}
	key, err := pki.SPKISHA256(csr.PublicKey())
	if err != nil {
		return nil, ownErr(err, "the key of a request that was accepted cannot be read; nothing was written")
	}
	if i := slices.IndexFunc(a.signed, func(q files.RecordRequest) bool { return q.Key == key }); i >= 0 {
		return nil, refused(ReasonRequestRefused, "the request %s is for a key that this root signed already, for %s: a key is signed once under one name; make the request with a new key; nothing was written",
			name, jsonset.EscapeExact("requests/"+a.signed[i].Stem))
	}
	var subject pkix.RDNSequence
	if rest, err := asn1.Unmarshal(csr.Subject(), &subject); err != nil || len(rest) != 0 {
		return nil, ownErr(err, "the subject of a request that was accepted cannot be read again; nothing was written")
	}
	limits := csr.NameConstraints()
	out := &signableIntermediate{stem: stem, request: csrFile, store: string(proof.Store), key: key, subject: subject.String(),
		uriHosts: slices.Clone(limits.PermittedURI), dnsNames: slices.Clone(limits.PermittedDNS), ipRanges: prefixTexts(limits.PermittedIP)}
	for _, suffix := range []string{handoff.FileCSR, handoff.FileProof} {
		out.inputs = append(out.inputs, files.FileRef{Path: requestPath(stem, suffix), SHA256: files.Digest(a.request.Files[suffix])})
	}
	p := s.Policy
	out.recorded = files.RecordRequest{
		Stem: stem, Type: files.RequestTypeX509Intermediate, RequestSHA256: out.inputs[0].SHA256, ProofSHA256: out.inputs[1].SHA256,
		Store: out.store, Key: key, Evidence: recordedEvidence(verdict.Evidence),
		Policy: &files.RequestPolicy{
			Policy: files.PolicyCopy{Stores: slices.Clone(p.Stores), MinFirmware: p.MinFirmware, PINPolicy: slices.Clone(p.PINPolicy),
				RequireNameConstraints: p.RequireNameConstraints, ValidityMonths: int64(p.ValidityMonths)},
			Delegation: files.DelegationCopy{Type: d.Type, Root: d.Root, KMSReadRoles: maps.Clone(d.KMSReadRoles),
				PermittedURIHosts: slices.Clone(d.PermittedURIHosts), PermittedDNSNames: slices.Clone(d.PermittedDNSNames), PermittedIPRanges: prefixTexts(d.PermittedIPRanges)},
		},
		Outcome: files.RequestIssued,
	}
	return out, nil
}

func prefixTexts(list []netip.Prefix) []string {
	var out []string
	for _, p := range list {
		out = append(out, p.String())
	}
	return out
}
