package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is the make step of a renewal (docs/reference/ceremony-record.md, "A renewal"). The run is the run of a
// change that the published key signs ([run.runChange]): the root card signs, in the order of the plan, the new
// self-signatures of the key when it needs them, one new binding for each subkey and the new certification of the
// standby. Each signature is in the journal before the next one is asked for. After the last one the new certificates
// and the vouch file are read again and held to the plan, before any of them is written.

// renewalAgain is [run.planAgain] for a renewal: the plan is made again from the bundle at the ceremony time of the
// plan, and its bytes must be those of the plan.
func (r *run) renewalAgain() (*changeOp, error) {
	in := FindInput{FS: r.in.Writer.FS, Now: r.in.Env.Now}
	if r.plan.renewsStandby() { // the plan of a visit names the card among its wanted files
		in.With = cardFileName(r.plan.Wanted)
	}
	f, err := Find(r.ctx, in)
	if err != nil {
		return nil, err
	}
	if !f.ShowsRenewal() {
		return nil, refused(ReasonWantedChanged, "the bundle no longer asks for the renewal that the plan describes")
	}
	t, program := r.plan.Time, r.plan.Program
	planned, err := planRenewalSignatures(f, Env{
		Now:  func() time.Time { return t },
		Self: func() (buildinfo.Program, error) { return program, nil },
	})
	if err != nil {
		return nil, err
	}
	if err := sameWanted(planned.wanted, r.copies); err != nil {
		return nil, err
	}
	if !bytes.Equal(planned.out.JSON, r.plan.JSON) || planned.out.SHA256 != r.plan.SHA256 {
		return nil, refused(ReasonPlanDiffers, "the plan is not the plan that this program makes from the bundle at the ceremony time of the plan; make the plan again")
	}
	op := &changeOp{plan: planned.out, key: planned.key, found: f, renewal: planned}
	op.make = func(ctx context.Context, m *changeMaker) ([]byte, error) { return r.renew(ctx, m, planned) }
	return op, nil
}

// renewalTouch says what the signature of the plan that comes next is, for the line that asks for its touch. standby is
// set in the visit of the standby's card.
func renewalTouch(s BindSignature, standby bool) string {
	what := "the subkey of " + s.Subject
	switch s.Kind {
	case files.KindPrimarySelfSignature:
		what = "your key itself (" + s.Subject + ")"
		if standby {
			what = "your standby key itself (" + s.Subject + ")"
		}
	case kindOpenPGPVouch:
		what = "your certification of the standby (" + s.Subject + ")"
	}
	return fmt.Sprintf("the renewal of %s, new end %s: the bytes of digest %s of the plan", what, s.NotAfter, prefixOf(s.TBSSHA256))
}

// announceRenewal has the root card expect the next signature of the plan, which the line of its touch then names.
func (r *run) announceRenewal(m *changeMaker) error {
	if m.plan.renewsByFile() {
		return nil // no card: nobody is asked for a touch
	}
	i := len(m.made)
	if m.touch == nil || i >= len(m.plan.BindSignatures) {
		return ownf("the signature %d is not one that the root card can be asked for", i+1)
	}
	return m.touch(renewalTouch(m.plan.BindSignatures[i], m.plan.renewsStandby()))
}

// renew signs what the plan of a renewal lists and returns the certificate of the key that signs in the next trust set,
// which it leaves in m.set when a root card signed.
func (r *run) renew(ctx context.Context, m *changeMaker, p *renewalPlanned) ([]byte, error) {
	k := m.plan.changeKey()
	var ext *openpgp.Extension
	if p.extend != nil {
		x := *p.extend
		x.announce = func() error { return r.announceRenewal(m) }
		var err error
		if ext, err = x.sign(ctx, m); err != nil {
			return nil, err
		}
	}
	bindings, err := r.renewBindings(ctx, m, p, ext)
	if err != nil {
		return nil, err
	}
	certified := make([][]*openpgp.Certification, len(p.certifications))
	for i, c := range p.certifications {
		if certified[i], err = r.renewCertification(ctx, m, c); err != nil {
			return nil, err
		}
	}

	m.merging = true
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.plan.renewsByFile() { // the set under a key file is the certificate and its armoured form
		cert, err := openpgp.MergeRenewal(m.old, ext, bindings...)
		if err != nil {
			return nil, ownErr(err, "the new signatures were not added to the certificate of the adopted key")
		}
		name := k.fingerprint + personalset.CertificateExt
		if err := checkRenewedFiles(map[string][]byte{name: m.old}, map[string][]byte{name: cert}, m.plan, m.made); err != nil {
			return nil, err
		}
		return cert, nil
	}
	in, err := r.newestRootSet()
	if err != nil {
		return nil, err
	}
	published := in.Files[k.fingerprint+personalset.CertificateExt]
	if !bytes.Equal(published, m.old) {
		return nil, ownf("the certificate of the newest trust set is not the certificate of the key")
	}
	if ext != nil || len(bindings) > 0 {
		if published, err = openpgp.MergeRenewal(published, ext, bindings...); err != nil {
			return nil, ownErr(err, "the new signatures were not added to the certificate of the published key")
		}
	}
	certs := map[string][]byte{k.fingerprint: published}
	vouches := map[string][]byte{}
	for i, c := range p.certifications {
		cert, err := openpgp.MergeCertifications(in.Files[c.fingerprint+personalset.CertificateExt], certified[i]...)
		if err != nil {
			return nil, ownErr(err, "the new certifications were not added to the certificate of the standby")
		}
		certs[c.fingerprint] = cert
		file, err := renewedVouchFile(c, p.key, certified[i])
		if err != nil {
			return nil, err
		}
		vouches[c.name] = file
	}
	set, err := renewedMainSet(in, certs, vouches)
	if err != nil {
		return nil, ownErr(err, "the next trust set was not made: %s", causeText(err))
	}
	if err := checkRenewalSet(in.Files, set, m.plan, m.made); err != nil {
		return nil, err
	}
	m.set = set
	return rootCertificate(set, k.fingerprint)
}

// renewBindings signs the new binding of each subkey of the plan, in the order of its items.
func (r *run) renewBindings(ctx context.Context, m *changeMaker, p *renewalPlanned, ext *openpgp.Extension) ([]*openpgp.RenewedBinding, error) {
	ents, err := pgp.ReadKeyRing(bytes.NewReader(m.old))
	if err != nil || len(ents) != 1 {
		return nil, ownErr(err, "the second library does not read the published key")
	}
	subkeys := map[string]*packet.PublicKey{}
	for _, s := range ents[0].Subkeys {
		subkeys[hex.EncodeToString(s.PublicKey.Fingerprint)] = s.PublicKey
	}
	var out []*openpgp.RenewedBinding
	for _, item := range m.plan.Plan.Renewal.Items {
		if strings.HasPrefix(item.Object, renewalRootPrefix) || strings.HasPrefix(item.Object, renewalVouchPrefix) {
			continue
		}
		s, err := m.next(ctx, files.KindSubkeyBinding, item.Object)
		if err != nil {
			return nil, err
		}
		if err := r.announceRenewal(m); err != nil {
			return nil, err
		}
		binding, err := openpgp.RenewBinding(nil, m.issuer, p.key, openpgp.RenewBindingParams{CeremonyTime: m.plan.Time, Subkey: item.Key, Ends: p.ends, Extension: ext})
		if err != nil {
			return nil, ownErr(err, "the binding %d was not made", s.n)
		}
		if fmt.Sprintf("%x", binding.PlannedDigest()) != s.tbs || binding.Fingerprint() != item.Key {
			return nil, ownf("the binding %d is not the one that the plan lists: the digest of what it signs, or the subkey, differs", s.n)
		}
		if err := renewedVerifies(m.primary, subkeys[item.Key], binding.Signature(), m.plan.Time); err != nil {
			return nil, ownErr(err, "the binding %d does not verify", s.n)
		}
		if err := m.count(s, binding.Signature()); err != nil {
			return nil, err
		}
		out = append(out, binding)
	}
	return out, nil
}

// renewedVerifies has the second library verify a renewed binding of a subkey that the certificate has.
func renewedVerifies(primary, sub *packet.PublicKey, signature []byte, at time.Time) error {
	if sub == nil {
		return ownf("the library reads no such subkey in the certificate")
	}
	r := bytes.NewReader(signature)
	first, err := packet.Read(r)
	if err != nil {
		return ownErr(err, "the signature packet does not read")
	}
	sig, ok := first.(*packet.Signature)
	if !ok || r.Len() != 0 {
		return ownf("what was made is not one signature")
	}
	if err := primary.VerifyKeySignature(sub, sig); err != nil {
		return ownErr(err, "the library refuses it")
	}
	if sig.SigType != packet.SigTypeSubkeyBinding || sig.Hash != crypto.SHA384 || !sig.CreationTime.Equal(at) || !bytes.Equal(sig.IssuerFingerprint, primary.Fingerprint) {
		return ownf("its type, hash, time or issuer is not what the plan says")
	}
	return nil
}

// renewCertification signs the certification of a standby again, one signature for each of its certified user IDs.
func (r *run) renewCertification(ctx context.Context, m *changeMaker, c renewalCertification) ([]*openpgp.Certification, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := r.announceRenewal(m); err != nil {
		return nil, err
	}
	planned := len(c.plan.Certifications())
	certs, err := openpgp.CertifyEach(nil, m.issuer, c.plan, func(i int, made *openpgp.Certification) error {
		s, err := m.next(ctx, kindOpenPGPVouch, userIDWord(c.standby.label, i+1))
		if err != nil {
			return err
		}
		signed := made.SignedSHA256()
		if hex.EncodeToString(signed[:]) != s.tbs {
			return ownf("the certification %d is not the one that the plan lists: the digest of what it signs differs", s.n)
		}
		if err := m.count(s, made.Signature()); err != nil {
			return err
		}
		if i+1 < planned {
			return r.announceRenewal(m)
		}
		return nil
	})
	if err != nil {
		return nil, ownErr(err, "the standby key was not certified again")
	}
	return certs, nil
}

// renewedVouchFile is the vouch file of the standby with what it held and the new certifications.
func renewedVouchFile(c renewalCertification, issuer *openpgp.ForeignKey, made []*openpgp.Certification) ([]byte, error) {
	target, err := readOwnCertificate(c.standby.own)
	if err != nil {
		return nil, ownErr(err, "the certificate of the standby cannot be read again")
	}
	held, err := openpgp.ReadStoredCertificationFile(c.standby.vouch, issuer, target)
	if err != nil {
		return nil, ownErr(err, "the vouch file of the standby cannot be read again")
	}
	file, err := openpgp.CertificationFile(append(held, made...)...)
	if err != nil {
		return nil, ownErr(err, "the new vouch file was not made")
	}
	return file, nil
}

// renewedMainSet is the next trust set of a renewal: the present one with the given certificates, by fingerprint, their
// armoured forms and the given vouch files in place of the old ones. The present set and the new one are judged as
// [NextMainSet] judges them.
func renewedMainSet(in MainSetIn, certs, vouches map[string][]byte) (*MainSet, error) {
	present := in.Files
	judged, err := judgeMainSet(in.Dir, present, in.Sequence, in.Listed, in.Keys)
	if err != nil {
		return nil, noMainSet("the present set does not pass the rules of a set with several keys: %w", err)
	}
	if in.Published != judged.Published || in.Next != max(in.Sequence, in.Closed)+1 {
		return nil, noMainSet("the published key or the trust number is not that of the present set")
	}
	next := maps.Clone(present)
	for _, fp := range slices.Sorted(maps.Keys(certs)) {
		old, ok := present[fp+personalset.CertificateExt]
		if !ok {
			return nil, noMainSet("the set holds no certificate of a key that is renewed")
		}
		if err := openpgp.CertExtends(old, certs[fp]); err != nil {
			return nil, noMainSet("%w", err)
		}
		if bytes.Equal(old, certs[fp]) {
			continue
		}
		armoured, err := openpgp.ArmourPublicKey(certs[fp])
		if err != nil {
			return nil, noMainSet("the armoured form of a certificate was not made: %w", err)
		}
		if err := armourReadsBack(armoured, certs[fp]); err != nil {
			return nil, noMainSet("%w", err)
		}
		next[fp+personalset.CertificateExt] = certs[fp]
		next[fp+personalset.ArmouredExt] = armoured
	}
	for _, name := range slices.Sorted(maps.Keys(vouches)) {
		path := personalset.VouchesDir + "/" + name
		if _, ok := present[path]; !ok {
			return nil, noMainSet("the set holds no vouch file of that name")
		}
		next[path] = vouches[name]
	}
	if _, ok := next[personalset.KeyringFile]; ok {
		if next[personalset.KeyringFile], err = keyringOf(next, in.Keys); err != nil {
			return nil, err
		}
	}
	listed := map[string]string{}
	for name, data := range next {
		listed[name] = digestHex(data)
	}
	published := listed[judged.Published+personalset.CertificateExt]
	name, err := trustset.SetName(in.Next, published)
	if err != nil {
		return nil, noMainSet("the set has no name that a trust set can have: %w", err)
	}
	out := &MainSet{Dir: trustDir + "/" + name, CertificateSHA256: published, Published: judged.Published}
	if _, err := judgeMainSet(out.Dir, next, in.Next, listed, in.Keys); err != nil {
		return nil, noMainSet("the new set does not pass the rules of a set with several keys: %w", err)
	}
	for _, file := range slices.Sorted(maps.Keys(next)) {
		out.Files = append(out.Files, MainSetFile{Path: out.Dir + "/" + file, SHA256: listed[file], Data: next[file]})
	}
	return out, nil
}

// checkRenewalSet reads the certificates and the vouch files of the new set again and holds them to the plan and to the
// signatures that were counted: every old packet stands, each signature that was counted is added once and nothing
// else, and what was renewed ends as the plan says. The history check judges the same once more before the set is
// written ([run.writeRootSet]).
func checkRenewalSet(present map[string][]byte, set *MainSet, p *PlanOut, made []MadeAdoptSignature) error {
	next := map[string][]byte{}
	for _, f := range set.Files {
		next[strings.TrimPrefix(f.Path, set.Dir+"/")] = f.Data
	}
	return checkRenewedFiles(present, next, p, made)
}

// checkRenewedFiles is [checkRenewalSet] for the files of a set by their names in it.
func checkRenewedFiles(present, next map[string][]byte, p *PlanOut, made []MadeAdoptSignature) error {
	if !slices.Equal(slices.Sorted(maps.Keys(present)), slices.Sorted(maps.Keys(next))) {
		return ownf("the new trust set does not hold the files of the one before it")
	}
	counted := map[string]bool{}
	for _, s := range made {
		counted[s.SignatureSHA256] = true
	}
	placed := map[string]openpgp.PlacedSignature{}
	for _, name := range slices.Sorted(maps.Keys(present)) {
		if !strings.HasSuffix(name, personalset.CertificateExt) || strings.HasPrefix(name, personalset.VouchesDir+"/") {
			continue
		}
		added, err := openpgp.AddedSignatures(present[name], next[name])
		if err != nil {
			return ownErr(err, "a new certificate differs from the old one by more than added signatures")
		}
		for _, a := range added {
			sum := hex.EncodeToString(a.SHA256[:])
			if _, twice := placed[sum]; twice || !counted[sum] {
				return ownf("a new certificate holds a signature that the plan does not name")
			}
			placed[sum] = a
		}
	}
	if len(placed) != len(made) || len(made) != len(p.BindSignatures) {
		return ownf("not every signature of the plan is in a new certificate")
	}
	published := next[p.Plan.Root.OpenPGP+personalset.CertificateExt]
	own, _, err := openpgp.SplitCertifications(published)
	if err != nil {
		return ownErr(err, "the new certificate does not split")
	}
	key, err := readOwnCertificate(own)
	if err != nil {
		return ownErr(err, "the new certificate of the published key does not read")
	}
	for _, item := range p.Plan.Renewal.Items {
		ok := false
		switch {
		case strings.HasPrefix(item.Object, renewalRootPrefix):
			ok = timeText(key.SigningBasis().ExpiryEarliest) == item.Ends
		case strings.HasPrefix(item.Object, renewalVouchPrefix):
			n := 0
			ok = true
			for _, a := range placed {
				if a.UserID != "" && a.Type == sigTypeVouch {
					n++
					ok = ok && timeText(a.Expires) == item.Ends
				}
			}
			file := next[item.Object]
			ok = ok && n > 0 && !bytes.Equal(file, present[item.Object])
		default:
			ok = slices.ContainsFunc(key.Subkeys, func(s openpgp.ForeignSubkey) bool {
				return s.Fingerprint == item.Key && s.Bound && !s.Revoked && timeText(s.Expires) == item.Ends
			})
		}
		if !ok {
			return ownf("what the new trust set holds of %s does not end as the plan says", item.Object)
		}
	}
	return nil
}

// renewalSummary are the lines after the record that say what was renewed.
func (r *run) renewalSummary() {
	for _, item := range r.plan.Plan.Renewal.Items {
		r.console.Err("renewed %s: ended or would end %s, now ends %s", item.Object, item.EndsBefore, item.Ends)
	}
	r.console.Err("no key was made and nothing on a card changed; the other changes of the wanted files, when there are any, come with the next ritueel apply")
}
