package ceremony

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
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
// of it. A plain request (record 0024, intermediate_plain.go) is one more way to make the second: nothing after it reads the
// proof or the limits of the delegation again.

// ReasonAnswerStands is a request beside which a ceremony that stopped left a file of an answer.
const ReasonAnswerStands = "answer-stands"

// The reasons that the plan gives in leaves_out.
const (
	intermediateLeftNoRequest    = "no request with the name of this delegation stands in requests/, so there is nothing to sign"
	intermediateLeftSigned       = "an earlier ceremony signed the intermediate of this delegation, and no new request to renew it stands in requests/"
	intermediateLeftNext         = "one ceremony signs one intermediate: run apply again after it"
	intermediateLeftType         = "no ceremony of this version signs a delegation of this type in a company bundle"
	intermediateLeftNoDelegation = "no wanted delegation has the name of this request"
)

// intermediateReasons are all the reasons above: a plan has no other.
var intermediateReasons = []string{intermediateLeftNoRequest, intermediateLeftSigned, intermediateLeftNext, intermediateLeftType, intermediateLeftNoDelegation}

// askedIntermediate is the delegation that the next ceremony signs an intermediate for, with its request as it was read.
type askedIntermediate struct {
	delegation *wanted.Delegation
	// stem is the name of the folder of the request: the name of the delegation, and another one for a renewal.
	stem string
	// request is a request with its proof, and nil when plain is true: then plainFile is the file of a request that has none
	// (intermediate_plain.go).
	request   *handoff.Request
	plain     bool
	plainFile []byte
	// signed are the intermediates that earlier ceremonies signed: a key is signed under one delegation only.
	signed []pastIntermediate
	// before is the subject, as DER, of the request that was signed last for this key, or nil when none was.
	before []byte
}

// signableIntermediate is a request that passed every check, at one ceremony time.
type signableIntermediate struct {
	stem, delegation string
	// request is the file <stem>.csr.pem as it was checked, and inputs all files of the request.
	request []byte
	inputs  []files.FileRef
	// store is the store that the proof says. plain is nil for a request with a proof, and a plain one has no store.
	store   string
	plain   *plainIntermediate
	key     string
	subject string
	// the limits that the certificate gets
	uriHosts, dnsNames, ipRanges []string
	excludesEveryIP              bool
	recorded                     files.RecordRequest
	// nameBefore is the subject of the request that was signed last for this key, when it is another name than that of this
	// one. It is for the words of the plan only.
	nameBefore string
}

// requestSubject is the subject, as DER, of the request in the file data, which is PEM or DER, or nil when it does not read.
func requestSubject(data []byte) []byte {
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	csr, err := x509.ParseCertificateRequest(data)
	if err != nil {
		return nil
	}
	return csr.RawSubject
}

// subjectBefore is the subject of the request that was signed last for the key of the request in requests/<stem>/, or nil.
func subjectBefore(fsys fsx.FS, stem string, signed []pastIntermediate) []byte {
	key := requestKey(fsys, stem)
	var last *pastIntermediate
	for i, q := range signed {
		if key != "" && q.Key == key && (last == nil || q.at.After(last.at)) {
			last = &signed[i]
		}
	}
	if last == nil {
		return nil
	}
	data, err := fsx.ReadFileMax(fsys, requestPath(last.Stem, handoff.FileCSR), handoff.MaxFileSize)
	if err != nil || files.Digest(data) != last.RequestSHA256 {
		return nil
	}
	return requestSubject(data)
}

// nameIsNew sets nameBefore when the subject before is another name, as the hand-off contract compares names.
func (s *signableIntermediate) nameIsNew(before []byte) {
	now := requestSubject(s.request)
	if before == nil || now == nil {
		return
	}
	if same, err := pki.SameName(before, now); err != nil || same {
		return
	}
	s.nameBefore, _ = subjectText(before)
}

// SignsIntermediate reports whether this apply signs an intermediate.
func (f *Found) SignsIntermediate() bool {
	return f != nil && f.company != nil && f.company.renewal != nil && f.company.renewal.asked != nil
}

// findCompanyIntermediate is Find for a company whose root is made and that has a request for an intermediate. It is nil when
// there is none, when the wanted files ask for another company, and when the key that would sign, or the root list, has ended:
// the renewal, which is later in the table, says what to do then.
func findCompanyIntermediate(w companyWanted) (*Found, error) {
	fsys := w.in.FS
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
	pending, unknown := pendingRequests(fsys, delegations, requests, w.past.signed)
	var next *wanted.Delegation
	var stem string
	var left []LeftOut
	for _, d := range delegations {
		leave := func(reason string) {
			left = append(left, LeftOut{Object: leftOutDelegationPrefix + d.Name, Reason: reason})
		}
		stems := pending[d.Name]
		switch {
		case d.Type != wanted.TypeX509Intermediate:
			leave(intermediateLeftType)
		case len(stems) == 0 && slices.ContainsFunc(w.past.signed, func(q pastIntermediate) bool { return q.DelegationName() == d.Name }):
			leave(intermediateLeftSigned)
		case len(stems) == 0:
			leave(intermediateLeftNoRequest)
		case next != nil:
			leave(intermediateLeftNext)
		default:
			next, stem = d, stems[0]
			for _, more := range stems[1:] {
				left = append(left, LeftOut{Object: "requests/" + more, Reason: intermediateLeftNext})
			}
		}
	}
	if next == nil {
		return nil, nil
	}
	for _, name := range unknown {
		left = append(left, LeftOut{Object: "requests/" + name, Reason: intermediateLeftNoDelegation})
	}
	added, same := w.asksForMade()
	if !same {
		return nil, nil
	}
	turn, err := companyTurnOf(w)
	if err != nil {
		return nil, err
	}
	found, err := turn.sign(true)
	if err != nil {
		return nil, err
	}
	r := found.company.renewal
	if first, what := firstEnd(r.certEnd, r.primaryEnd, r.listEnd, w.past.whose(r.label, r.card)); !first.After(r.at) {
		found, err := findCompanyRenewal(w)
		if found != nil {
			found.Notes = append(found.Notes, fmt.Sprintf("the request %s waits: %s has ended, and a root that has ended signs no intermediate; run apply again after this renewal",
				jsonset.EscapeExact(stem), what))
		}
		return found, err
	}
	if w.s.Policy.ValidityMonths != pki.IntermediateValidityMonths {
		return nil, r.renewalWaits(stem, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: fmt.Sprintf(
			"policy.validity_months is %d, and an intermediate is signed for %d months: write %d", w.s.Policy.ValidityMonths, pki.IntermediateValidityMonths, pki.IntermediateValidityMonths)}))
	}
	if err := noAnswerStands(fsys, stem); err != nil {
		return nil, r.renewalWaits(stem, err)
	}
	asked := &askedIntermediate{delegation: next, stem: stem, signed: w.past.signed}
	if err := asked.load(fsys); err != nil {
		return nil, r.renewalWaits(stem, err)
	}
	asked.before = subjectBefore(fsys, stem, asked.signed)
	r.asked = asked
	found.Wanted = append(found.Wanted, next.File)
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	found.Applies = append([]Change{{Change: files.ChangeSignIntermediate, Object: leftOutDelegationPrefix + next.Name}}, found.Applies...)
	found.LeavesOut = left
	if turn.due() {
		found.Notes = []string{fmt.Sprintf("renewal: the renewal of the company's root is due too, since %s ends on %s: this ceremony renews the key that signs", r.firstWhat, timeText(r.first))}
	}
	first := "the request " + jsonset.EscapeExact(next.Name)
	found.Notes = append(append(found.Notes, newRootKeyWaits(added, first)...), turn.endNotes(first)...)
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
				"take it out of the bundle and run apply again", jsonset.EscapeExact(path))
		}
	}
	return nil
}

// judge holds the request to the nine checks of the hand-off contract at the time t, for the roots of the company, and to what
// the history says of its key. A plain request is held to the rules of record 0024.
func (a *askedIntermediate) judge(ctx context.Context, s *wanted.Settings, roots []pki.RootRef, in ChangeInputs, t time.Time) (*signableIntermediate, error) {
	if a.plain {
		return a.judgePlain(s, t)
	}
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
			Msg: fmt.Sprintf("the request %s is refused (%s): %s", name, verdict.Code, verdict.Detail)}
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
	if _, err := a.signedBefore(key, string(proof.Store) == files.StoreSoftware, t); err != nil {
		return nil, err
	}
	if err := purposesFit(d, csr.Extensions()); err != nil {
		return nil, refused(ReasonRequestRefused, "the request %s is refused: %s", name, errText(err))
	}
	subject, err := subjectText(csr.Subject())
	if err != nil {
		return nil, err
	}
	limits := csr.NameConstraints()
	out := &signableIntermediate{stem: stem, delegation: d.Name, request: csrFile, store: string(proof.Store), key: key, subject: subject,
		uriHosts: slices.Clone(limits.PermittedURI), dnsNames: slices.Clone(limits.PermittedDNS), ipRanges: prefixTexts(limits.PermittedIP),
		excludesEveryIP: limits.ExcludesAllIP}
	for _, suffix := range []string{handoff.FileCSR, handoff.FileProof} {
		out.inputs = append(out.inputs, files.FileRef{Path: requestPath(stem, suffix), SHA256: files.Digest(a.request.Files[suffix])})
	}
	out.recorded = files.RecordRequest{
		Stem: stem, Type: files.RequestTypeX509Intermediate, RequestSHA256: out.inputs[0].SHA256, ProofSHA256: out.inputs[1].SHA256,
		Store: out.store, Key: key, Evidence: recordedEvidence(verdict.Evidence), Policy: appliedPolicy(s, d), Outcome: files.RequestIssued,
		Delegation: a.recordedDelegation(),
	}
	return out, nil
}

// recordedDelegation is the member delegation of the request in the record: only a renewal has it, whose folder has another
// name than its delegation.
func (a *askedIntermediate) recordedDelegation() *string {
	if a.stem == a.delegation.Name {
		return nil
	}
	name := a.delegation.Name
	return &name
}

// appliedPolicy is the copy of the policy and of the delegation that a record keeps with a request.
func appliedPolicy(s *wanted.Settings, d *wanted.Delegation) *files.RequestPolicy {
	p := s.Policy
	return &files.RequestPolicy{
		Policy: files.PolicyCopy{Stores: slices.Clone(p.Stores), MinFirmware: p.MinFirmware, PINPolicy: slices.Clone(p.PINPolicy),
			RequireNameConstraints: p.RequireNameConstraints, ValidityMonths: int64(p.ValidityMonths)},
		Delegation: files.DelegationCopy{Type: d.Type, Root: d.Root, KMSReadRoles: maps.Clone(d.KMSReadRoles),
			PermittedURIHosts: slices.Clone(d.PermittedURIHosts), PermittedDNSNames: slices.Clone(d.PermittedDNSNames), PermittedIPRanges: prefixTexts(d.PermittedIPRanges),
			PlainRequest: d.PlainRequest, CertificatesFor: d.CertificatesFor},
	}
}

// subjectText is the subject of a request as the plan shows it.
func subjectText(der []byte) (string, error) {
	var subject pkix.RDNSequence
	if rest, err := asn1.Unmarshal(der, &subject); err != nil || len(rest) != 0 {
		return "", ownErr(err, "the subject of a request that was accepted cannot be read again; nothing was written")
	}
	return subject.String(), nil
}

func prefixTexts(list []netip.Prefix) []string {
	var out []string
	for _, p := range list {
		out = append(out, p.String())
	}
	return out
}
