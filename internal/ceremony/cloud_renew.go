package ceremony

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudroot"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what the yearly renewal of a root in the cloud key service has of its own (record 0004, rule 7). The dates, the signatures and the trust
// set are those of every renewal of a company's root. Its keys are read with a session of the ceremony role: for the plan, which names the digest of
// each key policy, and again by the run. A key policy that is another one than the last ceremony recorded is in the plan with both digests, so the
// person who confirms the plan confirms the change.

// dueCloud is where the keys of a renewal are.
type dueCloud struct {
	// place is what the wanted files say of the account, the Regions and the roles now. A role may be another one than at the birth.
	place *files.CloudBirthPlan
	// recorded are the keys as the last completed ceremony recorded them.
	recorded []files.CloudRootKey
}

// SignsInCloud reports whether a company's root in the cloud key service signs in this apply: its renewal, alone or beside an intermediate. The plan
// needs a session of the ceremony role.
func (f *Found) SignsInCloud() bool {
	return f != nil && f.company != nil && f.company.renewal != nil && f.company.renewal.cloud != nil
}

// SignsInCloud reports whether the plan is one that a company's root in the cloud key service signs: its renewal, alone or beside an intermediate.
func (p *PlanOut) SignsInCloud() bool { return p.renewsCompanyKey() && p.Plan.Renewal.Cloud != nil }

// root is the plan of the birth of the root that is made, or nil. For a root in the cloud key service it holds the names and the one label, which is
// all that the trust set is read with.
func (p companyPast) root() *files.CompanyBirthPlan {
	if b := p.cloud; b != nil {
		return &files.CompanyBirthPlan{CertificateOnly: b.CertificateOnly, Name: b.Name, ReleaseAddress: b.ReleaseAddress, Test: b.Test, Ends: b.Ends,
			Keys: []files.CompanyKeyPlan{{Label: b.Label}}}
	}
	return p.made
}

// whose names the holder of a key in the words of an end.
func (p companyPast) whose(label, card string) string {
	if p.cloud != nil {
		return "root key " + label
	}
	return "card " + card
}

// cloudRenewal is the end of [findCompanyRenewal] for a root in the cloud key service.
func (c *companyTurn) cloudRenewal() (*Found, error) {
	past, r, due := c.past, c.r, c.due()
	if _, same := c.asksForMade(); !same {
		msg := "the root of this company is made, in the ceremony history/" + jsonset.EscapeExact(past.madeIn) +
			", and the wanted files ask for another: a renewal changes no name, address, test mark, label, account or Region, and no other ceremony of a company's root is built"
		if due {
			msg += "; a renewal is due: put ritueel.yaml and the root files back to what the birth was made from, and run apply again"
		}
		return nil, fmt.Errorf("%w: %s; nothing was written", ErrNotFirst, msg)
	}
	if !due {
		if _, err := c.cloudPlace(); err != nil {
			return nil, err
		}
		if len(c.in.WithoutRequest) != 0 {
			return nil, &UsageError{Msg: noCompanyRenewalWithout}
		}
		found := &Found{Settings: c.s, State: c.st, company: &dueCompany{made: true, cloud: past.cloud}}
		found.Notes = []string{fmt.Sprintf("the root of this company is made, in the ceremony history/%s: check the records with ritueel check history; "+
			"the next renewal is due from %s, %d months before %s ends on %s", jsonset.EscapeExact(past.madeIn),
			timeText(mustMonths(r.first, -renewalDueMonths)), renewalDueMonths, r.firstWhat, timeText(r.first))}
		return found, nil
	}
	found, err := c.sign(false)
	if err != nil {
		return nil, err
	}
	found.Notes = r.dueNotes()
	return found, nil
}

// cloudPlace is what the wanted files say of the account, the Regions and the roles now. The root has one key, so nobody chooses who signs.
func (c *companyTurn) cloudPlace() (*files.CloudBirthPlan, error) {
	if c.in.With != "" || c.in.Reason != "" {
		return nil, &UsageError{Msg: "--with and --reason name another root card than the card of the year, and the root of this company is in the cloud key service: leave them out"}
	}
	place, err := cloudroot.Plan(c.s, c.past.cloud.Label, c.past.cloud.Test)
	if err != nil {
		return nil, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: err.Error()})
	}
	return place, nil
}

// signInCloud is [companyTurn.sign] for a root in the cloud key service: where its key is, and what its renewal applies.
func (c *companyTurn) signInCloud() (*Found, error) {
	place, err := c.cloudPlace()
	if err != nil {
		return nil, err
	}
	r, ends := c.r, c.ends
	r.label, r.cloud = r.year, &dueCloud{place: place, recorded: c.past.cloudKeys}
	r.pin, r.fingerprint, r.certEnd, r.primaryEnd, r.listEnd = ends.pin, ends.fingerprint, ends.cert, ends.primary, ends.list
	found := &Found{Settings: c.s, State: c.st, company: &dueCompany{made: true, cloud: c.past.cloud, renewal: r}}
	if found.company.sequence, err = nextCompanySequence(c.in.FS, c.past); err != nil {
		return nil, err
	}
	found.Wanted = cloudWanted(c.s, c.rf)
	found.Applies = []Change{{Change: files.ChangeRenew, Object: "roots/" + r.label}, {Change: files.ChangeRenew, Object: files.RenewRootList}}
	return found, nil
}

// renewal is the member cloud of the plan, for keys whose policies have these digests now, in the order of the keys. Both earlier digests stand in it
// when one of the two policies of a key is another one than was recorded.
func (d *dueCloud) renewal(now []cloudPolicies) (*files.CloudRenewal, error) {
	if len(now) != len(d.recorded) {
		return nil, ownf("the keys of the root are not those that the last ceremony recorded")
	}
	p := d.place
	out := &files.CloudRenewal{Account: p.Account, Region: p.Region, ReplicaRegion: p.ReplicaRegion,
		AdminRole: p.AdminRole, CeremonyRole: p.CeremonyRole, BreakGlassRole: p.BreakGlassRole, DeletionRole: p.DeletionRole}
	for i, k := range d.recorded {
		key := files.CloudRootKey{Purpose: k.Purpose, KeyARN: k.KeyARN, ReplicaARN: k.ReplicaARN, PolicySHA256: now[i].key, ReplicaPolicySHA256: now[i].replica}
		if key.PolicySHA256 != k.PolicySHA256 || key.ReplicaPolicySHA256 != k.ReplicaPolicySHA256 {
			key.PolicyBefore, key.ReplicaPolicyBefore = k.PolicySHA256, k.ReplicaPolicySHA256
		}
		out.Keys = append(out.Keys, key)
	}
	return out, nil
}

// cloudPolicies are the digests of the policy of a key and of its replica.
type cloudPolicies struct{ key, replica string }

// policiesOf are the digests that the plan names, in the order of its keys.
func policiesOf(r *files.CloudRenewal) []cloudPolicies {
	var out []cloudPolicies
	for _, k := range r.Keys {
		out = append(out, cloudPolicies{k.PolicySHA256, k.ReplicaPolicySHA256})
	}
	return out
}

// rootKeysOf are the public keys of the label in the newest trust set as SPKI, by purpose, and the creation time of its OpenPGP primary, which a
// certificate root does not have.
func (r *dueCompanyRenewal) rootKeysOf() (spki map[string][]byte, created time.Time, err error) {
	old, err := readCompanyOld(r.oldInput(r.label))
	if err != nil {
		return nil, created, fmt.Errorf("the newest trust set cannot be read for a renewal, and nothing was written: %w", err)
	}
	cert, err := x509.ParseCertificate(old.certs[old.at])
	if err != nil {
		return nil, created, ownErr(err, "the certificate of %s does not parse", jsonset.EscapeExact(r.label))
	}
	spki = map[string][]byte{port.PurposeX509Root: cert.RawSubjectPublicKeyInfo}
	if r.certificateOnly {
		return spki, created, nil
	}
	primary, err := x509.MarshalPKIXPublicKey(old.primaries[old.at].PublicKey())
	if err != nil {
		return nil, created, ownErr(err, "the public key of the primary of %s does not read", jsonset.EscapeExact(r.label))
	}
	spki[port.PurposeOpenPGPPrimary] = primary
	return spki, old.primaries[old.at].Created(), nil
}

// readCloudKeys takes a session of the ceremony role and runs every check on each key of the root and on its replica. It signs nothing. A key whose
// policy changed is no refusal here: the report says it.
func (r *dueCompanyRenewal) readCloudKeys(ctx context.Context, sessions CloudSessions) ([]*cloudkms.Report, *cloudkms.Ceremony, error) {
	if sessions.Ceremony == nil {
		return nil, nil, ownf("the renewal of a root in the cloud key service needs a session of the ceremony role; nothing was written")
	}
	spki, created, err := r.rootKeysOf()
	if err != nil {
		return nil, nil, err
	}
	c, err := sessions.Ceremony(ctx, cloudroot.Settings(r.cloud.place))
	if err != nil {
		return nil, nil, cloudRefusal(err)
	}
	var out []*cloudkms.Report
	for _, k := range r.cloud.recorded {
		pub, err := x509.ParsePKIXPublicKey(spki[k.Purpose])
		key, ok := pub.(*ecdsa.PublicKey)
		if err != nil || !ok {
			return nil, nil, ownErr(err, "the newest trust set holds no key for the purpose %s", jsonset.EscapeExact(k.Purpose))
		}
		tags := cloudkms.Tags{Root: r.label, Purpose: k.Purpose, Test: r.test}
		if k.Purpose == port.PurposeOpenPGPPrimary {
			tags.OpenPGPCreated = created
		}
		rep, err := c.Check(ctx, cloudkms.Want{KeyARN: k.KeyARN, PublicKey: key, Tags: tags, PolicySHA256: k.PolicySHA256, ReplicaPolicySHA256: k.ReplicaPolicySHA256})
		if err == nil {
			err = rep.Err()
		}
		if err != nil {
			return nil, nil, cloudRefusal(ownErr(err, "the %s: %s", companyKind(k.Purpose), causeText(err)))
		}
		if rep.ReplicaARN != k.ReplicaARN {
			return nil, nil, ownf("the replica of the %s is not the one that the last ceremony recorded; nothing was written", companyKind(k.Purpose))
		}
		out = append(out, rep)
	}
	return out, c, nil
}

// cloudPoliciesNow are the digests of the reports.
func cloudPoliciesNow(reports []*cloudkms.Report) []cloudPolicies {
	var out []cloudPolicies
	for _, rep := range reports {
		out = append(out, cloudPolicies{rep.PolicySHA256, rep.ReplicaPolicySHA256})
	}
	return out
}

// proveCloud holds the keys of the service to the plan that the person confirmed: every check passes, and each policy has the digest that the plan names.
// It signs nothing.
func (s *companyRenewRun) proveCloud() error {
	reports, c, err := s.due.readCloudKeys(s.ctx, s.in.Env.Cloud)
	if err != nil {
		return err
	}
	keys := s.plan.Plan.Renewal.Cloud.Keys
	s.cloud = map[string]*cloudkms.Report{}
	for i, rep := range reports {
		k := keys[i]
		if rep.PolicySHA256 != k.PolicySHA256 || rep.ReplicaPolicySHA256 != k.ReplicaPolicySHA256 {
			return refused(ReasonPlanStale, "the key policy of the %s, or that of its replica, is another one than the plan names, so it changed since the plan was made: "+
				"look at the audit trail of the account, and make a new plan, which shows it", companyKind(k.Purpose))
		}
		if rep.Changed() {
			// the person confirmed the plan, which names both digests
			if err := rep.Confirm(k.PolicySHA256, k.ReplicaPolicySHA256); err != nil {
				return cloudRefusal(err)
			}
		}
		s.cloud[k.Purpose] = rep
	}
	s.ceremony = c
	return nil
}

// cloudSigner opens the key of a purpose. The checks of the key run again before each signature, and a policy that is no longer the confirmed one stops
// them.
func (s *companyRenewRun) cloudSigner(ctx context.Context, purpose string) (crypto.Signer, error) {
	rep := s.cloud[purpose]
	if rep == nil {
		return nil, ownf("the %s was not checked", companyKind(purpose))
	}
	s.closeCard()
	open, err := s.ceremony.Open(ctx, rep)
	if err != nil {
		return nil, ownErr(err, "the %s was not opened for its signature: %s", companyKind(purpose), causeText(err))
	}
	s.openKey = open
	return open, nil
}

// cloudRecord is what the record says of the keys: the plan's, and whose session read them.
func (s *companyRenewRun) cloudRecord() (*files.CloudRoot, error) {
	r := s.plan.Plan.Renewal.Cloud
	if r == nil {
		return nil, nil
	}
	out := &files.CloudRoot{Keys: r.Keys}
	for _, k := range r.Keys {
		session := s.cloud[k.Purpose].Session
		if out.RoleSession != "" && out.RoleSession != session {
			return nil, ownf("the keys were read by two sessions of the ceremony role")
		}
		out.RoleSession = session
	}
	return out, nil
}

// cloudRenewalWords say where the keys of the renewal are and which key policy is another one than before.
func cloudRenewalWords(r *files.CloudRenewal) []string {
	esc := jsonset.EscapeExact
	lines := []string{fmt.Sprintf("the keys are in the cloud key service: account %s, Region %s, with a replica in %s", esc(r.Account), esc(r.Region), esc(r.ReplicaRegion)),
		fmt.Sprintf("they are read and used with a session of the role %s", esc(r.CeremonyRole))}
	changed := false
	for _, k := range r.Keys {
		lines = append(lines, fmt.Sprintf("the %s: %s", companyKind(k.Purpose), esc(k.KeyARN)))
		if !k.Changed() {
			continue
		}
		changed = true
		lines = append(lines, "THE KEY POLICY OF THIS KEY CHANGED since the last ceremony:",
			fmt.Sprintf("  the key: digest %s, recorded %s", esc(k.PolicySHA256), esc(k.PolicyBefore)),
			fmt.Sprintf("  its replica: digest %s, recorded %s", esc(k.ReplicaPolicySHA256), esc(k.ReplicaPolicyBefore)))
	}
	if changed {
		return append(lines, "a key policy says who can sign as this root. Confirm this plan only when you know who changed it and why, and read the policy in the account first; "+
			"confirming the plan confirms the change, and the record names both digests")
	}
	return append(lines, "the key policy of each key and of its replica is the one that the last ceremony recorded")
}
