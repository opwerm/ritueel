package ceremony

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of a renewal of a person's keys: its typed value, the making and the reading of it.

// renewalPlanDoc is the plan of a renewal as a typed value: exactly the members that [MakeRenewalPlan] writes and
// [ReadPlanOut] accepts.
type renewalPlanDoc struct {
	Version          int64              `json:"version"`
	Ceremony         string             `json:"ceremony"`
	Command          string             `json:"command"`
	MadeAt           string             `json:"made_at"`
	Ritueel          *buildinfo.Program `json:"ritueel"`
	CeremonyTime     string             `json:"ceremony_time"`
	Wanted           []files.FileRef    `json:"wanted"`
	Applies          []Change           `json:"applies"`
	LeavesOut        []LeftOut          `json:"leaves_out,omitempty"`
	LastRecordSHA256 string             `json:"last_record_sha256"`
	Root             *files.PlanRoot    `json:"root"`
	Renewal          *files.RenewalPlan `json:"renewal"`
	Signatures       []BindSignature    `json:"signatures"`
	Touches          int64              `json:"touches"`
	BaseSequence     int64              `json:"base_sequence"`
	TrustSequence    int64              `json:"trust_sequence"`
}

// Renews reports whether the plan is the plan of a renewal.
func (p *PlanOut) Renews() bool {
	return p != nil && p.Plan != nil && p.Plan.Renewal != nil && !p.renewsCompanyKey()
}

// renewsByFile reports whether the plan is the plan of a renewal that the key file of the adopted key signs.
func (p *PlanOut) renewsByFile() bool { return p.Renews() && p.Plan.Root.Store == storeSoftware }

// The objects of the items of a renewal that are not a subkey: the published key itself and a vouch file.
const (
	renewalRootPrefix  = "roots/"
	renewalVouchPrefix = "vouches/"
)

// renewalPlanned is the plan of a renewal with what its signatures are made from.
type renewalPlanned struct {
	out *PlanOut
	// key is the published key as its certificate reads, and signer the root card that holds it.
	key    *openpgp.ForeignKey
	signer *files.RootSigner
	// ends is the new end of every renewed subkey.
	ends time.Time
	// extend are the new self-signatures of the published key, nil when the key lasts long enough.
	extend         *extensionPlan
	certifications []renewalCertification
	wanted         []wanted.File
	// own is the certificate that the root card is opened with, without the certifications of others.
	own []byte
}

// renewalCertification is the certification of a standby that is signed again: the standby, the name of its vouch file
// and the plan of the signatures.
type renewalCertification struct {
	standby     *renewalStandby
	fingerprint string
	name        string
	plan        *openpgp.CertificationPlan
}

// RenewalWanted are the wanted files of the plan of the renewal that [MakeRenewalPlan] made last from this Found.
func (f *Found) RenewalWanted() []wanted.File { return f.renewalWanted }

// renewalKey reads the published key to sign with at the time t: it refuses a revoked one and a clock that is not
// after the newest signature of the key or of its certification of the standby.
func renewalKey(f *Found, t time.Time) (*openpgp.ForeignKey, error) {
	fk, err := signingKeyAt(f.Key, f.renewal.own, files.Digest(f.renewal.own), t)
	if err != nil {
		return nil, err
	}
	if !t.After(f.renewal.newest) {
		return nil, refused(ReasonTimeBeforeKey, "the ceremony time %s is not after the newest certification of the standby (%s): check the clock of this machine", timeText(t), timeText(f.renewal.newest))
	}
	return fk, nil
}

// renewalRefused turns an error of the planning of the signatures into a refusal.
func renewalRefused(err error) error {
	code := ReasonRenewalRefused
	if errors.Is(err, openpgp.ErrAdoptionLimit) {
		code = ReasonRenewalTooLarge
	}
	return refused(code, "the renewal cannot be planned: %s", errText(err))
}

// MakeRenewalPlan builds the plan of a renewal from a Found that [Find] made with a renewal due. It reads the clock
// once, needs no key, opens no card and writes nothing. The sizes of the certificates and of the vouch file are
// checked here, before anybody is asked for a touch.
func MakeRenewalPlan(f *Found, env Env) (*PlanOut, error) {
	p, err := planRenewalSignatures(f, env)
	if err != nil {
		return nil, err
	}
	f.renewalWanted = p.wanted
	return p.out, nil
}

// planRenewalSignatures is [MakeRenewalPlan] with what the run signs from.
func planRenewalSignatures(f *Found, env Env) (*renewalPlanned, error) {
	if !f.RenewalDue() || f.State == nil || f.Facts == nil || f.Key == nil {
		return nil, errors.New("there is no renewal due, so there is no plan")
	}
	r := f.renewal
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	var fk *openpgp.ForeignKey
	var things, left []renewalThing
	signer := f.rootSigner()
	if r.visit != nil { // the standby's own card signs its key, and nothing else
		if fk, left, err = r.visitAt(t); err != nil {
			return nil, err
		}
		signer = r.visit.signer
	} else {
		if fk, err = renewalKey(f, t); err != nil {
			return nil, err
		}
		if things, left, err = r.at4(t); err != nil {
			return nil, err
		}
		if len(things) == 0 {
			return nil, errors.New("there is no renewal due at this time, so there is no plan")
		}
	}
	ends, err := pki.AddMonths(t, pki.IntermediateValidityMonths)
	if err != nil {
		return nil, fmt.Errorf("the new end cannot be computed: %w", err)
	}
	if signer == nil && !r.byFile {
		return nil, errors.New("the published key is on no root card that this version knows, so no plan is made; nothing was written")
	}
	sequence := f.Facts.NextSequence()
	doc := &renewalPlanDoc{
		Version:          files.FormatVersion,
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		LastRecordSHA256: f.State.End,
		Root:             planRootWant(r.label, r.fingerprint, f.Key.Test, signer),
		Renewal:          &files.RenewalPlan{PreviousSet: r.setDir},
		BaseSequence:     f.Facts.TrustSequence,
		TrustSequence:    sequence,
	}
	add := func(item files.RenewalItem) {
		if n := len(doc.Applies); n == 0 || doc.Applies[n-1].Object != item.Object {
			doc.Applies = append(doc.Applies, Change{Change: files.ChangeRenew, Object: item.Object})
		}
		doc.Renewal.Items = append(doc.Renewal.Items, item)
	}

	// the key itself first, when a new binding would end after it or it has ended (record 0008, rule 30)
	keyEnd := fk.SigningBasis().ExpiryEarliest
	subkeys := slices.ContainsFunc(things, func(x renewalThing) bool { return x.standby == nil && !x.self })
	// the end of the key itself is due like the others
	selfDue := slices.ContainsFunc(things, func(x renewalThing) bool { return x.self })
	var extension *openpgp.AdoptionPlan
	var extensionParams openpgp.AdoptionParams
	var extendedEnd time.Time
	planned := &renewalPlanned{key: fk, signer: signer, ends: ends, own: r.own}
	// a software key may have no subkey for years, and its certification of the standby is what it signs then
	outlives := (subkeys || SoftwareKey(f.Key)) && ends.After(keyEnd)
	extends := r.visit != nil || !keyEnd.IsZero() && (selfDue || outlives || !keyEnd.After(t))
	if r.byFile { // the end that the root file asks for, or the shortest that is long enough, as for a new subkey
		x, err := planExtension(f.Key, fk, f.Root, f.wantedEnd, ends, t)
		if err != nil {
			return nil, err
		}
		if extends = x != nil; extends {
			extendedEnd, extensionParams = x.end, x.params
		}
	} else if extends {
		if extendedEnd, err = pki.AddMonths(t, mainKeyMonths); err != nil {
			return nil, fmt.Errorf("the new end of the key cannot be computed: %w", err)
		}
		if extensionParams, err = mainKeyExtension(f.Key, fk, t, extendedEnd); err != nil {
			return nil, renewalRefused(err)
		}
	}
	if extends {
		if extension, err = openpgp.PlanAdoption(fk, extensionParams); err != nil {
			return nil, renewalRefused(err)
		}
		add(files.RenewalItem{Object: "roots/" + r.label, Key: r.fingerprint, EndsBefore: timeText(keyEnd), Ends: timeText(extendedEnd)})
		userIDs := 0
		for _, p := range extension.Signatures {
			subject, kind := r.label, files.KindPrimarySelfSignature
			switch p.Kind {
			case openpgp.PlannedSelfSignature:
				userIDs++
				subject = userIDWord(r.label, userIDs)
			case openpgp.PlannedDirectKey:
			default:
				return nil, ownf("the extension of the key plans a signature of another kind than an extension has; nothing was written")
			}
			doc.Signatures = append(doc.Signatures, BindSignature{
				Kind: kind, Subject: subject, Key: r.fingerprint, SigType: int64(p.Type), NotBefore: timeText(t),
				NotAfter: timeText(extendedEnd), TBSSHA256: hex.EncodeToString(p.TBSSHA256[:]), Content: contentOf(p, nil),
			})
		}
	}

	var fingerprints []string
	for _, x := range things {
		if x.standby == nil && !x.self {
			fingerprints = append(fingerprints, x.key)
		}
	}
	digests, err := openpgp.PlanRenewal(fk, r.full, extension, t, ends, fingerprints)
	if err != nil {
		return nil, renewalRefused(err)
	}
	wantedFiles := slices.Clone(r.wanted)
	for _, x := range things {
		if x.standby != nil || x.self {
			continue
		}
		add(files.RenewalItem{Object: x.object, Key: x.key, EndsBefore: timeText(x.end), Ends: timeText(ends)})
		doc.Signatures = append(doc.Signatures, BindSignature{
			Kind: files.KindSubkeyBinding, Subject: x.object, Key: r.fingerprint, SigType: sigTypeSubkeyBinding,
			NotBefore: timeText(t), NotAfter: timeText(ends), TBSSHA256: hex.EncodeToString(digests[0][:]),
		})
		digests = digests[1:]
		if x.file != nil && !slices.ContainsFunc(wantedFiles, func(w wanted.File) bool { return w.Path == x.file.Path }) {
			wantedFiles = append(wantedFiles, *x.file)
		}
	}
	for _, x := range things {
		s := x.standby
		if s == nil {
			continue
		}
		target, err := readOwnCertificate(s.own)
		if err != nil {
			return nil, ownErr(err, "the certificate of the standby cannot be read again; nothing was written")
		}
		plan, err := openpgp.PlanRenewedCertification(fk, target, openpgp.CertificationParams{CeremonyTime: t, UserIDs: s.userIDs}, extendedEnd)
		if err != nil {
			return nil, renewalRefused(err)
		}
		if err := plan.Fits(s.full, s.vouch); err != nil {
			return nil, renewalRefused(err)
		}
		certifications := plan.Certifications()
		planned.certifications = append(planned.certifications, renewalCertification{standby: s, fingerprint: x.key, name: strings.TrimPrefix(x.object, renewalVouchPrefix), plan: plan})
		add(files.RenewalItem{Object: x.object, Key: x.key, EndsBefore: timeText(x.end), Ends: timeText(certifications[0].Expires)})
		for i, c := range certifications {
			doc.Signatures = append(doc.Signatures, BindSignature{
				Kind: kindOpenPGPVouch, Subject: userIDWord(s.label, i+1), Key: r.fingerprint, SigType: sigTypeVouch,
				NotBefore: timeText(t), NotAfter: timeText(c.Expires), TBSSHA256: hex.EncodeToString(c.TBSSHA256[:]),
			})
		}
	}
	for i := range doc.Signatures {
		doc.Signatures[i].N = int64(i) + 1
	}
	if !r.byFile { // a key file asks for no touch
		doc.Touches = int64(len(doc.Signatures))
	}
	set := fmt.Sprintf("%s/%d-*/", trustDir, sequence)
	for _, name := range r.setFiles {
		doc.Renewal.Writes = append(doc.Renewal.Writes, set+name)
	}
	for _, x := range left {
		doc.LeavesOut = append(doc.LeavesOut, LeftOut{Object: x.object, Reason: x.code + ": " + x.why})
	}
	slices.SortFunc(wantedFiles, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	doc.Wanted = wantedRefs(wantedFiles)
	raw, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	if planned.out, err = ReadPlanOut(raw); err != nil {
		return nil, err
	}
	planned.out.ofPublished = r.visit == nil && !r.byFile
	if extension != nil {
		planned.extend = &extensionPlan{params: extensionParams, planned: extension.Signatures, sigs: slices.Clone(doc.Signatures[:len(extension.Signatures)])}
	}
	planned.wanted = wantedFiles
	return planned, nil
}

// readRenewalDoc is the reading of the plan of a renewal by [ReadPlanOut]. files.ReadPlan judged the member renewal
// against applies.
func readRenewalDoc(own []byte) (*PlanOut, []byte, error) {
	var doc renewalPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a renewal: it has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a renewal: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// byFile reports whether the root of the plan is a key file, as [planRootWant] writes the adopted key.
func (d *renewalPlanDoc) byFile() bool {
	return *d.Root == *planRootWant(d.Root.Label, d.Root.OpenPGP, d.Root.Test, nil)
}

// check judges the typed plan against its shape and returns the PlanOut without the bytes and the digest.
func (d *renewalPlanDoc) check() (*PlanOut, error) {
	r := d.Renewal
	switch {
	case d.Version != files.FormatVersion || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || d.Root == nil || r == nil:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest")
	case d.BaseSequence < firstTrustSequence || d.TrustSequence <= d.BaseSequence:
		return nil, errors.New("base_sequence or trust_sequence")
	case !isRootLabel(d.Root.Label) || !isLowerHex(d.Root.OpenPGP, wanted.FingerprintLen) ||
		*d.Root != *planRootWant(d.Root.Label, d.Root.OpenPGP, d.Root.Test, &files.RootSigner{}) && !d.byFile():
		return nil, errors.New("root is not a key on a root card, and not a key file")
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
	if err := d.checkSignatures(t); err != nil {
		return nil, err
	}
	set := fmt.Sprintf("%s/%d-*/", trustDir, d.TrustSequence)
	for _, w := range r.Writes {
		if !strings.HasPrefix(w, set) {
			return nil, errors.New("writes holds a file outside the next trust set")
		}
	}
	for i, l := range d.LeavesOut {
		if l.Object == "" || l.Reason == "" {
			return nil, fmt.Errorf("leaves_out[%d] has no object or no reason", i+1)
		}
	}
	return &PlanOut{
		Name:           d.Ceremony,
		Time:           t,
		Program:        *d.Ritueel,
		RootName:       rootName,
		Wanted:         slices.Clone(d.Wanted),
		Applies:        slices.Clone(d.Applies),
		LeavesOut:      slices.Clone(d.LeavesOut),
		BindSignatures: slices.Clone(d.Signatures),
	}, nil
}

// checkSignatures holds the signatures to the items, in their order: the self-signatures of the key itself, one binding
// for each subkey and the certifications of the standby, each dated at the ceremony time, with the new end of its item
// and with the digest of what it signs. A key file is asked for no touch and certifies no standby, and its new end is a day
// as [planExtension] sets it.
func (d *renewalPlanDoc) checkSignatures(t time.Time) error {
	touches := int64(len(d.Signatures))
	if d.byFile() {
		touches = 0
	}
	if d.Touches != touches {
		return errors.New("touches is not one for each signature of a root card")
	}
	binding, err := pki.AddMonths(t, pki.IntermediateValidityMonths)
	if err != nil {
		return errors.New("the new end is outside the years 1 to 9999")
	}
	self, err := pki.AddMonths(t, mainKeyMonths)
	if err != nil {
		return errors.New("the new end is outside the years 1 to 9999")
	}
	at := 0
	for _, item := range d.Renewal.Items {
		kind, ends, sigType := files.KindSubkeyBinding, timeText(binding), []int64{sigTypeSubkeyBinding}
		switch {
		case strings.HasPrefix(item.Object, "roots/"):
			if item.Object != "roots/"+d.Root.Label || item.Key != d.Root.OpenPGP {
				return errors.New("an item renews another key than the root")
			}
			kind, ends, sigType = files.KindPrimarySelfSignature, timeText(self), []int64{sigTypeCertification, sigTypeDirectKey}
			if d.byFile() {
				end, err := planTime(item.Ends)
				if err != nil || !end.Equal(end.Truncate(24*time.Hour)) || end.Before(binding) || end.After(self) {
					return fmt.Errorf("the new end of the key is not 00:00 UTC of a day from the end of the subkeys to %d months after the ceremony", mainKeyMonths)
				}
				ends = item.Ends
			}
		case strings.HasPrefix(item.Object, "vouches/"):
			if d.byFile() {
				return errors.New("an item renews a certification that a key file does not make")
			}
			kind, sigType = kindOpenPGPVouch, []int64{sigTypeVouch}
		}
		if item.Ends != ends {
			return fmt.Errorf("an item does not end as long after the ceremony as its kind does")
		}
		n := 0
		for ; at < len(d.Signatures) && d.Signatures[at].Kind == kind && (n == 0 || kind != files.KindSubkeyBinding); at, n = at+1, n+1 {
			s := d.Signatures[at]
			if s.N != int64(at)+1 || s.Key != d.Root.OpenPGP || !slices.Contains(sigType, s.SigType) || s.Subject == "" || s.Derived ||
				s.NotBefore != timeText(t) || s.NotAfter != ends || !files.IsDigest(s.TBSSHA256) || (s.Content != nil) != (kind == files.KindPrimarySelfSignature) {
				return fmt.Errorf("signatures[%d] is not the signature of its item", at+1)
			}
		}
		if n == 0 {
			return errors.New("an item has no signature at its place")
		}
	}
	if at != len(d.Signatures) {
		return errors.New("a signature is of no item")
	}
	return nil
}
