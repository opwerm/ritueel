package ceremony

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
)

// This file is what the plan of a ceremony that signs an intermediate has beside the renewal of the key that signs
// (company_renew_plan.go).

// plannedIntermediate is a request that passed every check, with the serial of its certificate.
type plannedIntermediate struct {
	*signableIntermediate
	serial *big.Int
}

// input is the intermediate as [RenewCompany] takes it, or nil.
func (p *plannedIntermediate) input() *CompanyIntermediateIn {
	if p == nil {
		return nil
	}
	in := &CompanyIntermediateIn{Stem: p.stem, Request: p.request, Serial: p.serial}
	if p.plain != nil {
		in.Plain = &p.plain.PlainIntermediateIn
	}
	return in
}

// SignsIntermediate reports whether the plan signs an intermediate.
func (p *PlanOut) SignsIntermediate() bool {
	return p != nil && p.Plan != nil && p.Plan.Intermediate != nil
}

// MakeCompanyIntermediatePlan builds the plan of a ceremony that signs an intermediate from a Found that [Find] made with one.
// It holds the request to all the checks of the hand-off contract, with the verifiers of in, reads the clock once, draws the two
// serials from Env.Rand, opens no card and writes nothing. For a root in the cloud key service it reads the keys as
// [MakeCompanyRenewalPlan] does.
func MakeCompanyIntermediatePlan(ctx context.Context, f *Found, in ChangeInputs, env Env) (*PlanOut, error) {
	if ctx == nil {
		return nil, errors.New("ceremony: there is no context")
	}
	if !f.SignsIntermediate() || f.State == nil {
		return nil, errors.New("there is no request for an intermediate, so there is no plan")
	}
	return planCompanyRenewal(ctx, f, env, func(t time.Time) (*signableIntermediate, error) { return f.company.renewal.judgeAsked(ctx, f, in, t) })
}

// judgeAsked holds the request to its checks at the time t, for the roots of the newest trust set.
func (r *dueCompanyRenewal) judgeAsked(ctx context.Context, f *Found, in ChangeInputs, t time.Time) (*signableIntermediate, error) {
	old, err := readCompanyOld(r.input())
	if err != nil {
		return nil, fmt.Errorf("the newest trust set cannot be read, and nothing was written: %w", err)
	}
	roots, err := companyRootRefs(old)
	if err != nil {
		return nil, err
	}
	signable, err := r.asked.judge(ctx, f.Settings, roots, in, t)
	return signable, r.renewalWaits(r.asked.delegation.Name, err)
}

// planIntermediateAgain is the intermediate of the plan p, judged again as the bundle holds its request now.
func planIntermediateAgain(ctx context.Context, f *Found, p *PlanOut, in ChangeInputs) (*plannedIntermediate, error) {
	serial, ok := new(big.Int).SetString(p.Plan.Intermediate.CertificateSerial, 16)
	if !ok {
		return nil, errors.New("the plan names no serial of the certificate of its intermediate; nothing was written")
	}
	signable, err := f.company.renewal.judgeAsked(ctx, f, in, p.Time)
	if err != nil {
		return nil, err
	}
	return &plannedIntermediate{signableIntermediate: signable, serial: serial}, nil
}

// planExtras adds the bytes and the ends of the signatures that a renewal has only sometimes, by kind, and the members of the
// plan that describe the intermediate.
func (in CompanyRenewIn) planExtras(old *companyOld, doc *companyRenewalDoc, sign *plannedIntermediate, f *Found, signed map[string][]byte, ends map[string]string) error {
	if err := in.checkCRLs(old); err != nil {
		return err
	}
	if slices.ContainsFunc(in.signatures(), func(s CompanySignature) bool { return s.Kind == kindCRL }) {
		p, err := in.crlParams(old)
		if err != nil {
			return err
		}
		if signed[kindCRL], err = pki.CRLTBS(p); err != nil {
			return refused(ReasonRenewalRefused, "the CRL of the key %s cannot be planned: %s", in.Label, errText(err))
		}
		end, err := pki.AddMonths(in.Time, pki.CRLValidityMonths)
		if err != nil {
			return ownErr(err, "the end of the CRL cannot be computed")
		}
		ends[kindCRL] = timeText(end)
	}
	if sign == nil {
		return nil
	}
	making, err := in.issuing(old)
	if err != nil {
		return err
	}
	if signed[kindIntermediate], err = making.tbs(); err != nil {
		return refused(ReasonRequestRefused, "the certificate of the request requests/%s cannot be planned: %s", jsonset.EscapeExact(sign.stem), errText(err))
	}
	end, err := pki.AddMonths(in.Time, pki.IntermediateValidityMonths)
	if err != nil {
		return ownErr(err, "the end of the certificate of the intermediate cannot be computed")
	}
	ends[kindIntermediate] = timeText(end)
	doc.LeavesOut, doc.Inputs = slices.Clone(f.LeavesOut), slices.Clone(sign.inputs)
	doc.Intermediate = &files.IntermediatePlan{
		Stem: sign.stem, Store: sign.store, Key: sign.key, Subject: sign.subject,
		PermittedURIHosts: sign.uriHosts, PermittedDNSNames: sign.dnsNames, PermittedIPRanges: sign.ipRanges, ExcludesEveryIP: sign.excludesEveryIP,
		CertificateSerial: sign.serial.Text(16), ValidUntil: timeText(end), Writes: in.Intermediate.answerPaths(),
	}
	if plain := sign.plain; plain != nil {
		x := doc.Intermediate
		x.Plain, x.SubjectKeyID, x.CertificatesFor, x.Asked = true, plain.keyID, plain.purposes, plain.asked
	}
	return nil
}

// crlLabelsOf are the labels of the CRLs among the files that a plan writes into the trust set set, in the order of the labels.
func crlLabelsOf(writes []string, set string) []string {
	var labels []string
	for _, w := range writes {
		l, crl := strings.CutPrefix(w, set+"crl-")
		if l, pem := strings.CutSuffix(l, ".pem"); crl && pem && isRootLabel(l) {
			labels = append(labels, l)
		}
	}
	slices.Sort(labels)
	return slices.Compact(labels)
}

// checkIntermediate judges the members of the plan that only a ceremony with an intermediate has, and returns the ends of the
// signatures that a renewal has only sometimes, by kind. files.ReadPlan judged the member intermediate and the inputs.
func (d *companyRenewalDoc) checkIntermediate(t time.Time) (map[string]string, error) {
	crlEnd, err := pki.AddMonths(t, pki.CRLValidityMonths)
	if err != nil {
		return nil, errors.New("the end of the CRL is outside the years 1 to 9999")
	}
	ends := map[string]string{kindCRL: timeText(crlEnd)}
	in := d.Intermediate
	if in == nil {
		if len(d.Inputs) != 0 || len(d.LeavesOut) != 0 {
			return nil, errors.New("a renewal alone has no inputs and leaves nothing out")
		}
		return ends, nil
	}
	end, err := pki.AddMonths(t, pki.IntermediateValidityMonths)
	if err != nil {
		return nil, errors.New("the end of the intermediate is outside the years 1 to 9999")
	}
	ends[kindIntermediate] = timeText(end)
	switch {
	case !handoff.ValidStem(in.Stem):
		return nil, errors.New("intermediate.stem is not the name of a request")
	case in.ValidUntil != timeText(end):
		return nil, errors.New("intermediate.valid_until is not 13 months after the ceremony")
	case in.CertificateSerial == d.Renewal.CertificateSerial:
		return nil, errors.New("the two certificates of the plan have one serial")
	case len(in.PermittedURIHosts)+len(in.PermittedDNSNames) == 0:
		return nil, errors.New("intermediate has no limits")
	}
	// The delegation that is signed, and the folder of its request, are not left out. A renewal has two names for them.
	signs := ""
	if len(d.Applies) > 0 {
		signs = d.Applies[0].Object
	}
	for i, l := range d.LeavesOut {
		name, known := strings.CutPrefix(l.Object, leftOutDelegationPrefix)
		if !known {
			name, known = strings.CutPrefix(l.Object, "requests/")
		}
		if !known || l.Object == signs || l.Object == "requests/"+in.Stem || strings.Contains(name, "/") || fsx.CheckName(name) != nil || !slices.Contains(intermediateReasons, l.Reason) || slices.Contains(d.LeavesOut[:i], l) {
			return nil, fmt.Errorf("leaves_out[%d] is not a delegation or a request with its reason", i+1)
		}
	}
	return ends, nil
}

// intermediateWords are the lines of the plan about its intermediate.
func (p *PlanOut) intermediateWords() []string {
	in := p.Plan.Intermediate
	if in == nil {
		return nil
	}
	esc := jsonset.EscapeExact
	// A limit holds only for its own kind of name (RFC 5280, section 4.2.1.10): with no limit of a kind, every name of it is
	// allowed. Only for IP addresses a certificate can say that none is.
	list := func(names []string, empty string) string {
		if len(names) == 0 {
			return empty
		}
		shown := make([]string, len(names))
		for i, n := range names {
			shown[i] = esc(n)
		}
		return strings.Join(shown, ", ")
	}
	service := p.Plan.IntermediateDelegation()
	lines := []string{
		fmt.Sprintf("the intermediate is for the service %s, from the request requests/%s; the key that signs renews itself in the same ceremony", esc(service), esc(in.Stem)),
		"the subject of the intermediate: " + jsonset.Escape(in.Subject),
	}
	if service != in.Stem {
		lines = append(lines, "this renews an intermediate that an earlier ceremony signed for this service, over the same key. "+
			"The certificate of before stays valid until its own end: a renewal revokes nothing")
	}
	if in.Plain {
		lines = append(lines, plainKeyWords(in)...)
	} else {
		lines = append(lines, "its key: SHA-256 "+esc(in.Key)+", in the store "+esc(in.Store),
			"compare that fingerprint with the one that the service shows")
	}
	const every = "every one, because no limit is set for them"
	addresses := every
	if in.ExcludesEveryIP {
		addresses = "none"
	}
	if len(in.PermittedIPRanges) > 0 {
		addresses = strings.Join(spelled(in.PermittedIPRanges), ", ")
	}
	lines = append(lines,
		"DNS names that it may sign for: "+list(in.PermittedDNSNames, every),
		"hosts of URIs that it may sign for: "+list(in.PermittedURIHosts, every),
		"IP ranges that it may sign for: "+addresses,
		"it ends "+esc(in.ValidUntil),
	)
	if in.Plain {
		return append(lines, plainLimitWords(in)...)
	}
	if in.Store == files.StoreSoftware {
		lines = append(lines, "THE KEY OF THIS SERVICE IS IN A FILE: whoever copies the file can sign for these names")
	}
	return lines
}

// spelled gives each range of the plan with its first and its last address, so that a person sees how wide it is. A text
// that is no range is only escaped.
func spelled(ranges []string) []string {
	out := make([]string, len(ranges))
	for i, s := range ranges {
		out[i] = jsonset.EscapeExact(s)
		p, ok := pki.ParseIPRange(s)
		if !ok {
			continue
		}
		last := p.Addr().AsSlice()
		for bit := p.Bits(); bit < 8*len(last); bit++ {
			last[bit/8] |= 0x80 >> (bit % 8)
		}
		if a, ok := netip.AddrFromSlice(last); ok && a != p.Addr() {
			out[i] = s + " (" + p.Addr().String() + " to " + a.String() + ")"
		} else {
			out[i] = s + " (one address)"
		}
	}
	return out
}

// crlWords is the line of the plan about the CRL of the key that signs.
func (p *PlanOut) crlWords() []string {
	for _, s := range p.CompanyRenewal {
		if s.Kind == kindCRL && p.inCRL > 0 {
			return []string{fmt.Sprintf("the CRL of the key %s: it still revokes the cross-certificates of revoked root keys that have not ended, %d in all, the next one is due before %s",
				jsonset.EscapeExact(s.Subject), p.inCRL, jsonset.EscapeExact(s.NotAfter))}
		}
		if s.Kind == kindCRL {
			return []string{fmt.Sprintf("the CRL of the key %s: no certificate is revoked in it, the next one is due before %s", jsonset.EscapeExact(s.Subject), jsonset.EscapeExact(s.NotAfter))}
		}
	}
	return nil
}
