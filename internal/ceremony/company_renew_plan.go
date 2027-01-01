package ceremony

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the yearly renewal of a company's root: its typed value, the making and the reading of it,
// and the look at a saved one.

// CompanyRenewalSignature is one signature of the plan of a renewal of a company's root: the digest tbs_sha256 is
// SHA-256 of the exact bytes that the signature hashes, fixed before the card is asked.
type CompanyRenewalSignature struct {
	N       int64  `json:"n"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	// Key is the pin of the X.509 key or the fingerprint of the OpenPGP primary that signs.
	Key       string `json:"key"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	TBSSHA256 string `json:"tbs_sha256"`
}

// companyRenewalDoc is the plan as a typed value: exactly the members that [MakeCompanyRenewalPlan] writes and
// [ReadPlanOut] accepts. The touches are absent for a root in the cloud key service, which has no card.
type companyRenewalDoc struct {
	Version          int64                     `json:"version"`
	Ceremony         string                    `json:"ceremony"`
	Command          string                    `json:"command"`
	MadeAt           string                    `json:"made_at"`
	Ritueel          *buildinfo.Program        `json:"ritueel"`
	CeremonyTime     string                    `json:"ceremony_time"`
	Wanted           []files.FileRef           `json:"wanted"`
	Applies          []Change                  `json:"applies"`
	LastRecordSHA256 string                    `json:"last_record_sha256"`
	Root             *files.PlanRoot           `json:"root"`
	RootReason       string                    `json:"root_reason,omitempty"`
	Renewal          *files.RenewalPlan        `json:"renewal"`
	Signatures       []CompanyRenewalSignature `json:"signatures"`
	Touches          int64                     `json:"touches,omitempty"`
	TrustSequence    int64                     `json:"trust_sequence"`
	// The three that follow are only in the plan of a ceremony that signs an intermediate too.
	LeavesOut    []LeftOut               `json:"leaves_out,omitempty"`
	Inputs       []files.FileRef         `json:"inputs,omitempty"`
	Intermediate *files.IntermediatePlan `json:"intermediate,omitempty"`
	// WithoutRequests are the delegations that --allow-missing names (record 0007, rule 19).
	WithoutRequests []string `json:"without_requests,omitempty"`
}

// renewsCompanyKey reports whether a key of a company's root renews itself in the plan, alone or beside an intermediate.
func (p *PlanOut) renewsCompanyKey() bool {
	return p != nil && p.Plan != nil && p.Plan.Renewal != nil && p.Plan.Renewal.CertificateSerial != ""
}

// RenewsCompany reports whether the plan is the renewal of a company's root and signs no intermediate beside it.
func (p *PlanOut) RenewsCompany() bool { return p.renewsCompanyKey() && !p.SignsIntermediate() }

// companyRenewalPlanned is a plan with the bytes that its signatures hash, by kind, and what it was made from.
type companyRenewalPlanned struct {
	doc *companyRenewalDoc
	// digests are SHA-384 of the bytes of each signature: what a card is asked to sign.
	digests map[string][]byte
	// sign is the intermediate of the plan, or nil.
	sign *plannedIntermediate
	// due is what [Find] found, in the look at a saved or a made plan.
	due *dueCompanyRenewal
}

// makeCompanyRenewal is the plan of the renewal that f found, at the ceremony time t and with this certificate serial. cross is the
// serial of the cross-certificate, which only a renewal that vouches again uses, and sign the intermediate that the key signs in
// the same ceremony, or nil. cloud says where the keys of a root in the cloud key service are, and is nil for a root on cards.
func makeCompanyRenewal(f *Found, t time.Time, program buildinfo.Program, serial, cross *big.Int, sign *plannedIntermediate, cloud *files.CloudRenewal) (*companyRenewalPlanned, error) {
	r := f.company.renewal
	if err := r.checkMissing(t); err != nil {
		return nil, err
	}
	sequence := f.company.sequence
	end, err := companyKeyEnd(t)
	if err != nil {
		return nil, err
	}
	renew := r.renewIn(t, sequence, f.State.End, serial, cross, sign)
	old, err := readCompanyOld(renew)
	if err != nil {
		return nil, fmt.Errorf("the newest trust set cannot be read for a renewal, and nothing was written: %w", err)
	}
	before, err := x509.ParseCertificate(old.certs[old.at])
	if err != nil {
		return nil, ownErr(err, "the certificate of %s does not parse", r.label)
	}
	pub, ok := before.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, ownf("the certificate of %s does not hold an ECDSA key", r.label)
	}
	_, uid, err := companyTexts(r.certificateOnly, r.name, r.address, r.label, r.test)
	if err != nil {
		return nil, ownErr(err, "the name, the label or the release address is refused")
	}
	if !end.After(r.certEnd) || !end.After(r.primaryEnd) {
		what := "the certificate and the primary"
		if r.certificateOnly {
			what = "the certificate"
		}
		whose := "card " + jsonset.EscapeExact(r.card)
		if cloud != nil {
			whose = "root key " + jsonset.EscapeExact(r.label)
		}
		return nil, refused(ReasonRenewalRefused, "a renewal at %s would not give %s of the %s a later end: check the clock of this machine",
			timeText(t), what, whose)
	}
	var self []byte
	if !r.certificateOnly {
		primary := old.primaries[old.at]
		self, err = openpgp.PrimarySelfSignedBytes(primary.PublicKey(), openpgp.PrimaryParams{CreationTime: primary.Created(), CeremonyTime: t, ExpiresAt: end, UserID: uid})
		if err != nil {
			return nil, refused(ReasonRenewalRefused, "the self-signature of the renewal cannot be planned: %s", errText(err))
		}
	}
	tbs, err := pki.RootTBS(pki.RootParams{Name: r.name, Label: r.label, Test: r.test, CeremonyTime: t, Key: pub, Serial: serial})
	if err != nil {
		return nil, ownErr(err, "the root certificate of the renewal cannot be planned")
	}
	// the next list holds keys, not certificates, so it is the list of the run
	roots, certs, primaries := old.draftInput()
	draft, err := trustset.NewDraft(trustset.Input{Sequence: sequence, LastRecordSHA256: f.State.End, SignedAt: t, Roots: roots,
		Certificates: certs, OpenPGPCertificates: primaries, Previous: r.list, Earlier: r.earlier, DeadNumbers: r.dead})
	if err != nil {
		return nil, refused(ReasonRenewalRefused, "the next root list cannot be made from this history: %s", errText(err))
	}
	input, err := draft.SigningInput(before)
	if err != nil {
		return nil, ownErr(err, "the signing input of the root list cannot be made")
	}
	list, err := rootlist.ParseList(draft.ListJSON())
	if err != nil {
		return nil, ownErr(err, "the next root list cannot be read")
	}

	signed, err := renew.signedBytes(old)
	if err != nil {
		return nil, refused(ReasonRenewalRefused, "what the renewal signs beside the certificate and the root list cannot be planned: %s", errText(err))
	}
	extras, err := renew.carriedExtras(old)
	if err != nil {
		return nil, refused(ReasonRenewalRefused, "the vouches and the CRLs of the newest trust set cannot be carried on: %s", errText(err))
	}
	ends, err := companyRenewalEnds(t, list.ExpiresAt)
	if err != nil {
		return nil, err
	}

	items := []files.RenewalItem{{Object: "roots/" + r.label, Key: r.pin, EndsBefore: timeText(r.certEnd), Ends: timeText(end)}}
	if !r.certificateOnly {
		items = append(items, files.RenewalItem{Object: "roots/" + r.label, Key: r.fingerprint, EndsBefore: timeText(r.primaryEnd), Ends: timeText(end)})
	}
	items = append(items, files.RenewalItem{Object: files.RenewRootList, Key: r.pin, EndsBefore: timeText(r.listEnd), Ends: timeText(list.ExpiresAt)})
	renewal := &files.RenewalPlan{CertificateOnly: r.certificateOnly, PreviousSet: r.setDir, CertificateSerial: serial.Text(16),
		Card: r.card, CardSerial: r.serial, Row: r.row, Items: items, Cloud: cloud, VouchesFor: renew.VouchFor}
	if renew.VouchFor != "" {
		renewal.CrossSerial = cross.Text(16)
	}
	names := append(extras.names(), renew.signedExtras()...)
	slices.Sort(names)
	for _, name := range append(companySetNames(r.certificateOnly), slices.Compact(names)...) {
		renewal.Writes = append(renewal.Writes, fmt.Sprintf("%s/%d-*/%s", trustDir, sequence, name))
	}
	store := files.StorePIV
	if cloud != nil {
		store = files.StoreAWSKMS
	}
	doc := &companyRenewalDoc{
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		Wanted:           wantedRefs(f.Wanted),
		Applies:          slices.Clone(f.Applies),
		LastRecordSHA256: f.State.End,
		Root: &files.PlanRoot{Label: r.label, Store: store, X509: r.pin, OpenPGP: r.fingerprint,
			Test: r.test},
		RootReason:    r.reason,
		Renewal:       renewal,
		TrustSequence: sequence,
	}
	out := &companyRenewalPlanned{doc: doc, digests: map[string][]byte{}, sign: sign}
	signed[kindPrimarySelf], signed[kindRootCertificate], signed[kindRootList] = self, tbs, input
	if err := renew.planIntermediate(old, doc, sign, f, signed, ends); err != nil {
		return nil, err
	}
	doc.WithoutRequests = slices.Clone(r.without)
	doc.Version = (&files.Plan{Renewal: doc.Renewal, Intermediate: doc.Intermediate, WithoutRequests: doc.WithoutRequests}).LowestVersion()
	for _, s := range renew.signatures() {
		key := r.pin
		if s.Purpose == port.PurposeOpenPGPPrimary {
			key = r.fingerprint
		}
		sum := sha256.Sum256(signed[s.Kind])
		doc.Signatures = append(doc.Signatures, CompanyRenewalSignature{N: int64(s.N), Kind: s.Kind, Subject: companyRenewalSubject(s, renew.VouchFor, renew.stem()), Key: key,
			NotBefore: timeText(t), NotAfter: ends[s.Kind], TBSSHA256: hex.EncodeToString(sum[:])})
		long := sha512.Sum384(signed[s.Kind])
		out.digests[s.Kind] = long[:]
	}
	doc.Touches = companyRenewalTouches(renewal, len(doc.Signatures))
	return out, nil
}

// companyRenewalTouches is the number of touches of a renewal with this many signatures: one for each on a card, and none in the cloud key service.
func companyRenewalTouches(r *files.RenewalPlan, signatures int) int64 {
	if r.Cloud != nil {
		return 0
	}
	return int64(signatures)
}

// companyRenewalSubject is what a signature of a renewal is about: the added key of a vouch, the request of an intermediate, the
// root list, and else the key that renews.
func companyRenewalSubject(s CompanySignature, vouchFor, stem string) string {
	switch s.Kind {
	case kindOpenPGPVouch, kindCrossCertificate:
		return vouchFor
	case kindIntermediate:
		return stem
	case kindRootList:
		return companyListSubject
	}
	return s.Label
}

// companyRenewalEnds are the ends that the signatures of a renewal at the time t give, by their kind, with that of the root list.
func companyRenewalEnds(t, list time.Time) (map[string]string, error) {
	end, err1 := companyKeyEnd(t)
	vouch, err2 := pki.AddMonths(t, pki.CrossValidityMonths)
	crl, err3 := pki.AddMonths(t, pki.CRLValidityMonths)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, ownErr(err, "an end of the renewal is outside the years 1 to 9999")
	}
	return map[string]string{kindPrimarySelf: timeText(end), kindOpenPGPVouch: timeText(vouch), kindRootCertificate: timeText(end),
		kindCrossCertificate: timeText(vouch), kindCRL: timeText(crl), kindRootList: timeText(list)}, nil
}

// MakeCompanyRenewalPlan builds the plan of the renewal of a company's root from a Found that [Find] made with one due.
// It reads the clock once, draws the serial of the new certificate from Env.Rand, opens no card and writes nothing. For a
// root in the cloud key service it takes a session of the ceremony role from Env.Cloud and reads the keys with it, because
// the plan names their policies; it signs nothing.
func MakeCompanyRenewalPlan(ctx context.Context, f *Found, env Env) (*PlanOut, error) {
	if !f.RenewsCompany() || f.State == nil {
		return nil, errors.New("there is no renewal of a company's root due, so there is no plan")
	}
	return planCompanyRenewal(ctx, f, env, nil)
}

// planCompanyRenewal is the plan of a renewal, and of the intermediate that judge gives for the ceremony time when it is not
// nil.
func planCompanyRenewal(ctx context.Context, f *Found, env Env, judge func(t time.Time) (*signableIntermediate, error)) (*PlanOut, error) {
	var cloud *files.CloudRenewal
	if r := f.company.renewal; r.cloud != nil {
		reports, _, err := r.readCloudKeys(ctx, env.Cloud)
		if err == nil {
			cloud, err = r.cloud.renewal(cloudPoliciesNow(reports))
		}
		if err != nil {
			return nil, err
		}
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	serial, err := pki.NewSerial(env.Rand)
	if err != nil {
		return nil, fmt.Errorf("a serial number for the root certificate cannot be drawn: %w", err)
	}
	var sign *plannedIntermediate
	if judge != nil {
		sign = &plannedIntermediate{}
		if sign.signableIntermediate, err = judge(t); err != nil {
			return nil, err
		}
		if sign.serial, err = pki.NewSerial(env.Rand); err != nil {
			return nil, fmt.Errorf("a serial number for the certificate of the intermediate cannot be drawn: %w", err)
		}
	}
	var cross *big.Int
	if f.company.renewal.vouchesFor(t) != "" {
		if cross, err = pki.NewSerial(env.Rand); err != nil {
			return nil, fmt.Errorf("a serial number for the cross-certificate cannot be drawn: %w", err)
		}
	}
	p, err := makeCompanyRenewal(f, t, program, serial, cross, sign, cloud)
	if err != nil {
		return nil, err
	}
	b, err := canonjson.Marshal(p.doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	out, err := ReadPlanOut(b)
	if err != nil {
		return nil, err
	}
	r := f.company.renewal
	out.otherCards = slices.Clone(r.others)
	if sign != nil {
		out.nameBefore = sign.nameBefore
	}
	list, err := rootlist.ParseList(r.list)
	if err != nil {
		return nil, ownErr(err, "the newest root list cannot be read")
	}
	out.roots, out.inCRL, out.endDay = len(list.Roots), len(currentEntries(r.entries[r.label], t)), r.endDay
	return out, nil
}

// checkCompanyRenewalStale refuses a plan of a renewal that is not what the bundle asks for now: the plan is made again
// at its own ceremony time, with its own serial and with the card and the reason that it names, and every byte of it
// must be the same. The request of an intermediate is held to all its checks again, with the verifiers of change. It
// returns what the signatures of the plan hash.
func checkCompanyRenewalStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut, change ChangeInputs) (*companyRenewalPlanned, error) {
	p, err := ReadPlanOut(plan.JSON)
	if err != nil {
		return nil, fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	stale := refused(ReasonPlanStale, "the plan renews the company's root as the bundle asked when it was made, and a wanted file, a trust set or the history has changed since")
	if p.SignsIntermediate() {
		stale = refused(ReasonPlanStale, "the plan signs the intermediate that the bundle asked for when it was made, and its request, a wanted file, a trust set or the history has changed since")
	}
	if !p.renewsCompanyKey() {
		return nil, stale
	}
	in := FindInput{FS: fsys, Now: env.Now}
	// The card of a request is not always the card of the year, so the card is named also when the plan has no reason.
	if p.Plan.RootReason != "" || p.SignsIntermediate() && p.Plan.Renewal.Cloud == nil {
		in.With, in.Reason = p.Plan.Renewal.Card, p.Plan.RootReason
	}
	in.WithoutRequest = p.Plan.WithoutRequests
	found, err := Find(ctx, in)
	var usage *UsageError
	if errors.As(err, &usage) {
		return nil, stale
	}
	if err != nil {
		return nil, err
	}
	serial, ok := new(big.Int).SetString(p.Plan.Renewal.CertificateSerial, 16)
	if found.RenewsCompany() != p.RenewsCompany() || found.SignsIntermediate() != p.SignsIntermediate() || found.State == nil || !ok ||
		found.company.renewal.vouchesFor(p.Time) != p.Plan.Renewal.VouchesFor {
		return nil, stale
	}
	due, cloud := found.company.renewal, p.Plan.Renewal.Cloud
	if (due.cloud != nil) != (cloud != nil) {
		return nil, stale
	}
	if cloud != nil {
		// with the policies that the plan names: the run holds the service to them before anything is written
		if cloud, err = due.cloud.renewal(policiesOf(cloud)); err != nil {
			return nil, stale
		}
	}
	cross, _ := new(big.Int).SetString(p.Plan.Renewal.CrossSerial, 16) // the reader holds it to a serial where the plan vouches
	var sign *plannedIntermediate
	if p.SignsIntermediate() {
		if sign, err = planIntermediateAgain(ctx, found, p, change); err != nil {
			return nil, err
		}
	}
	again, err := makeCompanyRenewal(found, p.Time, p.Program, serial, cross, sign, cloud)
	if errors.As(err, &usage) {
		return nil, stale // a request that the plan goes on without is there now, or is not due
	}
	if err != nil {
		return nil, err
	}
	b, err := canonjson.Marshal(again.doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	if string(b) != string(p.JSON) {
		return nil, stale
	}
	again.due = due
	return again, nil
}

// readCompanyRenewalDoc is the reading of the plan by [ReadPlanOut]. files.ReadPlan judged the member renewal against
// applies.
func readCompanyRenewalDoc(own []byte) (*PlanOut, []byte, error) {
	var doc companyRenewalDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a renewal of a company's root: it has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a renewal of a company's root: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges the typed plan against its shape and returns the PlanOut without the bytes and the digest.
func (d *companyRenewalDoc) check() (*PlanOut, error) {
	r := d.Renewal
	stem, store := "", files.StorePIV
	if d.Intermediate != nil {
		stem = d.Intermediate.Stem
	}
	if r != nil && r.Cloud != nil {
		store = files.StoreAWSKMS
	}
	switch {
	case d.Version != (&files.Plan{Renewal: r, Intermediate: d.Intermediate, WithoutRequests: d.WithoutRequests}).LowestVersion() || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || d.Root == nil || r == nil:
		return nil, errors.New("a member is missing")
	case r.CertificateOnly && d.Root.OpenPGP != "":
		return nil, errors.New("root has an OpenPGP primary, and the renewal is of a certificate root")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest")
	case d.TrustSequence < 2:
		return nil, errors.New("trust_sequence")
	case !isRootLabel(d.Root.Label) || d.Root.Store != store || !files.IsDigest(d.Root.X509) || !r.CertificateOnly && !isLowerHex(d.Root.OpenPGP, wanted.FingerprintLen) || d.Root.Copyable:
		return nil, errors.New("root is not the two keys of a label on a card or in the cloud key service")
	case r.Cloud != nil && d.RootReason != "":
		return nil, errors.New("root_reason is of a second card, and the root is in the cloud key service")
	}
	t, err := planTime(d.CeremonyTime)
	if err != nil {
		return nil, err
	}
	if d.Ceremony != ceremonyName(t) {
		return nil, errors.New("ceremony is not the time of the ceremony and the command")
	}
	if err := checkProgram(*d.Ritueel); err != nil {
		return nil, fmt.Errorf("ritueel: %w", err)
	}
	end, err := companyKeyEnd(t)
	if err != nil {
		return nil, errors.New("the new end is outside the years 1 to 9999")
	}
	set := fmt.Sprintf("%s/%d-*/", trustDir, d.TrustSequence)
	// the reader of the member holds the vouches to stand together with the CRL of the key
	crl := slices.Contains(r.Writes, set+crlFileName(d.Root.Label))
	want := companyRenewalSignatures(d.Root.Label, d.TrustSequence, r.CertificateOnly, stem, r.VouchesFor, crl)
	type item struct{ object, key, ends string }
	items, count := []item{{"roots/" + d.Root.Label, d.Root.X509, timeText(end)}}, "a renewal of a certificate root has two"
	if !r.CertificateOnly {
		items, count = append(items, item{"roots/" + d.Root.Label, d.Root.OpenPGP, timeText(end)}), "a renewal has three"
	}
	switch {
	case len(r.Items) != len(items)+1 || len(d.Signatures) != len(want) || d.Touches != companyRenewalTouches(r, len(want)):
		return nil, errors.New(count + " items, a signature for each and for its CRL, its vouches and its intermediate, and one touch for each signature on a card")
	case stem != "" && !crl:
		return nil, errors.New("a root that signs an intermediate signs its CRL too")
	}
	listEnds := r.Items[len(items)].Ends
	for i, x := range append(items, item{files.RenewRootList, d.Root.X509, listEnds}) {
		if r.Items[i].Object != x.object || r.Items[i].Key != x.key || r.Items[i].Ends != x.ends {
			return nil, fmt.Errorf("renewal.items[%d] is not the item of a renewal of this root", i+1)
		}
	}
	ends, err := companyRenewalEnds(t, end)
	if err != nil {
		return nil, errors.New("an end is outside the years 1 to 9999")
	}
	ends[kindRootList] = listEnds
	if err := d.checkIntermediate(t, ends); err != nil {
		return nil, err
	}
	for i, s := range d.Signatures {
		key := d.Root.X509
		if want[i].Purpose == port.PurposeOpenPGPPrimary {
			key = d.Root.OpenPGP
		}
		if s.N != int64(i)+1 || s.Kind != want[i].Kind || s.Key != key || s.Subject != companyRenewalSubject(want[i], r.VouchesFor, stem) ||
			s.NotBefore != timeText(t) || s.NotAfter != ends[s.Kind] || !files.IsDigest(s.TBSSHA256) {
			return nil, fmt.Errorf("signatures[%d] is not the signature of a renewal at its place", i+1)
		}
	}
	extras := r.SetFiles()[len(companySetNames(r.CertificateOnly)):]
	slices.Sort(extras)
	var writes []string
	for _, name := range append(companySetNames(r.CertificateOnly), extras...) {
		writes = append(writes, set+name)
	}
	if !slices.Equal(r.Writes, writes) {
		if r.CertificateOnly {
			return nil, errors.New("renewal.writes is not the three files of the next trust set of a certificate root, and the CRLs of its keys after them")
		}
		return nil, errors.New("renewal.writes is not the four files of the next trust set, and the CRLs and the vouches of its keys after them, in the order of their names")
	}
	rootName := ""
	for i, w := range d.Wanted {
		if i > 0 && w.Path <= d.Wanted[i-1].Path {
			return nil, errors.New("wanted is not in the order of the paths")
		}
		if name, ok := strings.CutPrefix(w.Path, wanted.RootsDir+"/"); ok {
			rootName = strings.TrimSuffix(name, ".yaml")
		}
	}
	if wanted.ValidName(rootName) != nil {
		return nil, errors.New("wanted holds no root file")
	}
	return &PlanOut{
		Name:           d.Ceremony,
		Time:           t,
		Program:        *d.Ritueel,
		Wanted:         slices.Clone(d.Wanted),
		Applies:        slices.Clone(d.Applies),
		LeavesOut:      slices.Clone(d.LeavesOut),
		CompanyRenewal: slices.Clone(d.Signatures),
		Touches:        d.Touches,
	}, nil
}

// companyRenewalWords are the words of the plan.
func (p *PlanOut) companyRenewalWords() []string {
	esc := jsonset.EscapeExact
	r, root := p.Plan.Renewal, p.Plan.Root
	test := ""
	if root.Test {
		test = ", TEST ONLY"
	}
	does := "renews the company's root"
	if p.SignsIntermediate() {
		does = "signs an intermediate under the company's root"
	}
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("%s with the key %s%s, on the root card %s, serial %s, row %d", does, esc(root.Label), test, esc(r.Card), esc(r.CardSerial), r.Row),
	}
	leave, copied := "the other root card is not needed: leave it where it is kept", "the other root is copied byte for byte from "
	if p.roots > 2 || r.VouchesFor != "" {
		leave, copied = "no other root card is needed: leave each where it is kept", "every other root is copied byte for byte from "
	}
	if p.roots != 1 {
		lines = append(lines, leave)
	}
	if r.Cloud != nil {
		lines = append(lines[:1], fmt.Sprintf("%s with the key %s%s", does, esc(root.Label), test))
		lines = append(lines, cloudRenewalWords(r.Cloud)...)
	}
	if p.Plan.RootReason != "" {
		lines = append(lines, "this card is not the card of the year; the reason, which is recorded: "+jsonset.Escape(p.Plan.RootReason))
	} else if len(p.otherCards) > 0 {
		names := make([]string, len(p.otherCards))
		for i, c := range p.otherCards {
			names[i] = esc(c)
		}
		with := names[0]
		if len(names) > 1 {
			with = "CARD"
		}
		lines = append(lines, fmt.Sprintf("the root card %s can sign in its place: ritueel apply --with %s --reason TEXT, and the reason is recorded", strings.Join(names, " or "), with))
	}
	lines = append(lines, p.intermediateWords()...)
	if in := p.Plan.Intermediate; in != nil && p.endDay != "" {
		lines = append(lines, fmt.Sprintf("THIS KEEPS THE ROOT KEY %s, whose end day is %s: it does not end before %s, when the new certificate ends, unless another root key signs over the same key before that",
			esc(root.Label), esc(p.endDay), esc(in.ValidUntil)))
	}
	for _, name := range p.Plan.WithoutRequests {
		lines = append(lines, fmt.Sprintf("goes on without a new request for the intermediate of %s: nothing is signed for it, its certificate ends on its own day, and the record holds this", esc(name)))
	}
	what := []string{"the certificate of the root", "its OpenPGP primary", "the root list"}
	if r.CertificateOnly {
		lines = append(lines, "this root is a certificate root only: it has no GPG release key, so none is renewed")
		what = []string{"the certificate of the root", "the root list"}
	}
	for i, item := range r.Items {
		lines = append(lines, fmt.Sprintf("new end of %s: %s, now %s", what[i%len(what)], esc(item.Ends), esc(item.EndsBefore)))
	}
	for _, s := range p.CompanyRenewal {
		if s.Kind == kindOpenPGPVouch {
			lines = append(lines, fmt.Sprintf("vouches again for the added key %s, until %s: compare the fingerprints that apply shows with your paper before you say yes",
				esc(r.VouchesFor), esc(s.NotAfter)))
		}
	}
	lines = append(lines, p.crlWords()...)
	also := ""
	if in := p.Plan.Intermediate; in != nil {
		for _, path := range in.Writes {
			also += ", " + esc(path)
		}
	}
	if r.Cloud != nil {
		lines = append(lines, fmt.Sprintf("writes the trust set %s/%d-*/%s and no other file beside the ceremony folder; no key is made and nothing in the account changes", trustDir, *p.Plan.TrustSequence, also),
			fmt.Sprintf("signatures: %d, each by the service; every check of the key runs again right before each", len(p.CompanyRenewal)))
	} else {
		lines = append(lines, fmt.Sprintf("writes the trust set %s/%d-*/%s and no other file beside the ceremony folder; no key is made and nothing on a card changes", trustDir, *p.Plan.TrustSequence, also))
		if p.roots != 1 {
			lines = append(lines, copied+esc(r.PreviousSet))
		}
		lines = append(lines, fmt.Sprintf("signatures: %d, each with one touch, and the PIN of the card is asked once", len(p.CompanyRenewal)))
	}
	for _, s := range p.CompanyRenewal {
		lines = append(lines, fmt.Sprintf("signature %d: %s of %s, signs the bytes with the digest %s", s.N, esc(s.Kind), esc(s.Subject), esc(s.TBSSHA256)))
	}
	for _, l := range p.LeavesOut {
		lines = append(lines, fmt.Sprintf("leaves out %s: %s", esc(l.Object), esc(l.Reason)))
	}
	for _, w := range p.Wanted {
		lines = append(lines, fmt.Sprintf("wanted file %s, digest %s", esc(w.Path), esc(prefixOf(w.SHA256))))
	}
	for _, f := range p.Plan.Inputs {
		lines = append(lines, fmt.Sprintf("request file %s, digest %s", esc(f.Path), esc(prefixOf(f.SHA256))))
	}
	return append(lines, "plan digest: "+esc(p.SHA256))
}
