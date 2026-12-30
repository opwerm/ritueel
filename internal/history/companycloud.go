package history

import (
	"bytes"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
)

// The birth of a company's root in the cloud key service (record 0004). The record is held to its plan, to the journal
// of births, to the root.json, to the evidence files and to the trust set. Nothing here asks the service: the check
// says that the files agree with each other, not what stands in the account today.

// cloudBirthRecord reports whether rec is the record of the birth of a root in the cloud key service.
func cloudBirthRecord(rec *files.Record) bool {
	_, ok := files.CloudKeyLabel(rec.Applied)
	return ok
}

// judgeCloudBirth judges the record of a completed birth of a root in the cloud key service.
func (ck *checker) judgeCloudBirth(folder string, rec *files.Record) error {
	bad := ck.badRecord(folder)
	label, _ := files.CloudKeyLabel(rec.Applied)
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case err != nil:
		return err
	case why != "":
		bad("%s", why)
		return nil
	case p == nil:
		return nil // the finding of the listed plan says it
	case p.CloudBirth == nil || p.CloudBirth.Label != label:
		bad("its plan is not the plan of the birth of this label in the cloud key service")
		return nil
	case *p.TrustSequence != rec.TrustSequence:
		bad("its trust_sequence is not that of its plan")
	}
	b, cloud := p.CloudBirth, rec.CloudRoot // the reader of records holds a birth to the member
	if !files.SessionOfRole(cloud.RoleSession, b.CeremonyRole) {
		bad("its cloud_root names a session of another role than the ceremony role of the plan")
	}

	data, err := ck.listedArtifact(rec, "roots/"+label+"/"+files.RootJSONFile)
	if err != nil || data == nil {
		return err
	}
	r, rerr := files.ReadRootJSON(data)
	switch {
	case rerr != nil:
		bad("the root.json of %s cannot be read: %s", label, rerr)
		return nil
	case r.Label != label || !r.CompanyInCloud():
		bad("the root.json of %s is not that of a company's key of this label in the cloud key service", label)
		return nil
	case r.CertificateOnly != b.CertificateOnly || rec.CertificateOnly != b.CertificateOnly:
		bad("the root.json of %s, the record and the plan do not agree whether this is a certificate root, which has no OpenPGP primary", label)
		return nil
	case r.Test != b.Test:
		bad("the root.json of %s and the plan do not agree whether this is a test root", label)
	}
	ck.noteCompanyKey(label, companyKey{pin: r.X509SPKISHA256, print: r.OpenPGPFingerprint, inCloud: true}, bad)

	roots := []*files.RootJSON{r}
	ck.companyRevocations(rec, roots, bad)
	ck.companySignatures(rec, roots, bad)
	if err := ck.cloudKeys(folder, b, rec, r, bad); err != nil {
		return err
	}
	return ck.companySet(rec, roots, bad)
}

// cloudRenewalDiffers says what is wrong between the record and the plan of a renewal in what they say of the keys in the
// cloud key service, or "". The reader of plans holds a plan to the store of its root, and the reader of records a record.
func cloudRenewalDiffers(rec *files.Record, p *files.Plan) string {
	cloud := p.Renewal.Cloud
	switch {
	case cloud == nil && rec.CloudRoot == nil:
		return ""
	case cloud == nil || rec.CloudRoot == nil || !slices.Equal(rec.CloudRoot.Keys, cloud.Keys):
		return "its cloud_root does not hold the keys of its plan, with the digests of the key policies that the person confirmed"
	case !files.SessionOfRole(rec.CloudRoot.RoleSession, cloud.CeremonyRole):
		return "its cloud_root names a session of another role than the ceremony role of the plan"
	}
	return ""
}

// cloudKeysBefore holds the keys of a renewal to those of the last ceremony before it on the chain of records that signed
// with them: the same keys and replicas, and the digests of the policies before exactly where a policy is another one.
func (ck *checker) cloudKeysBefore(n *companyRenewal, place int) string {
	var before []files.CloudRootKey
	last := -1
	for _, u := range ck.companyUses {
		if at, ok := ck.afterRecord(u.prev); ok && at < place && at > last && u.cloud != nil && slices.Contains(u.labels, n.label) {
			before, last = u.cloud, at
		}
	}
	if len(before) != len(n.cloud.Keys) {
		return "no ceremony before it recorded the keys of its root in the cloud key service"
	}
	for i, k := range n.cloud.Keys {
		was := before[i]
		if k.KeyARN != was.KeyARN || k.ReplicaARN != was.ReplicaARN {
			return "its cloud_root names another key or replica of the purpose " + k.Purpose + " than the ceremony before it"
		}
		changed := k.PolicySHA256 != was.PolicySHA256 || k.ReplicaPolicySHA256 != was.ReplicaPolicySHA256
		if changed != k.Changed() || changed && (k.PolicyBefore != was.PolicySHA256 || k.ReplicaPolicyBefore != was.ReplicaPolicySHA256) {
			return "its cloud_root does not say how the key policy of the purpose " + k.Purpose + " differs from the one that the ceremony before it recorded"
		}
	}
	return ""
}

// listedArtifact is the bytes of the artifact at the path, or nil when the record does not list it or the file is not the
// listed one, which its own finding says.
func (ck *checker) listedArtifact(rec *files.Record, path string) ([]byte, error) {
	i := slices.IndexFunc(rec.Artifacts, func(a files.FileRef) bool { return a.Path == path })
	if i < 0 {
		return nil, nil
	}
	return ck.listedBytes(rec.Artifacts[i])
}

// cloudKeys holds what each file says of the keys to the journal of births, which was written while they were made.
func (ck *checker) cloudKeys(folder string, b *files.CloudBirthPlan, rec *files.Record, r *files.RootJSON, bad func(string, ...any)) error {
	data, err := ck.listedBytes(files.FileRef{Path: "history/" + folder + "/" + files.BirthsFile, SHA256: rec.BirthsSHA256})
	if err != nil || data == nil {
		return err
	}
	born, berr := files.ReadCloudBirths(b, bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")))
	if berr != nil {
		bad("its journal of births is not that of its plan: %s", berr)
		return nil
	}
	for i, k := range born { // the reader of records holds cloud_root to the same purposes, in the same order
		said := rec.CloudRoot.Keys[i]
		if said.KeyARN != k.KeyARN || said.ReplicaARN != k.ReplicaARN {
			bad("its cloud_root names another key or replica of the purpose %s than the journal of births", k.Purpose)
		}
		if r.CloudKeyARN(k.Purpose) != k.KeyARN {
			bad("the root.json of %s names another key of the purpose %s than the journal of births", b.Label, k.Purpose)
		}
		if k.Purpose == port.PurposeX509Root && r.X509SPKISHA256 != k.PublicKeySHA256 {
			bad("the journal of births has not the X.509 key that the root.json of %s pins", b.Label)
		}
		if err := ck.cloudEvidence(b.Label, rec, k, said, bad); err != nil {
			return err
		}
	}
	data, err = ck.listedArtifact(rec, files.CloudResultPath(b.Label))
	if err != nil || data == nil {
		return err
	}
	result, rerr := files.ReadCloudResult(data)
	switch {
	case rerr != nil:
		bad("the result.json of %s cannot be read: %s", b.Label, rerr)
	case result.RoleSession != rec.CloudRoot.RoleSession:
		bad("the result.json of %s names another session than its cloud_root", b.Label)
	case !slices.EqualFunc(result.Keys, born, func(x files.CloudResultKey, k files.CloudBorn) bool {
		return x.Purpose == k.Purpose && x.KeyARN == k.KeyARN
	}):
		bad("the result.json of %s is not of the keys of the journal of births", b.Label)
	}
	return nil
}

// cloudEvidence holds the evidence files of one key to the journal of births and to the digests of the record.
func (ck *checker) cloudEvidence(label string, rec *files.Record, k files.CloudBorn, said files.CloudRootKey, bad func(string, ...any)) error {
	for _, f := range []struct{ name, digest string }{
		{files.CloudPolicyFile, said.PolicySHA256}, {files.CloudReplicaPolicyFile, said.ReplicaPolicySHA256},
	} {
		data, err := ck.listedArtifact(rec, files.CloudEvidencePath(label, k.Purpose, f.name))
		if err != nil {
			return err
		}
		if data != nil && files.Digest(data) != f.digest {
			bad("%s%s of %s has not the digest that its cloud_root gives the key policy", k.Purpose, f.name, label)
		}
	}
	data, err := ck.listedArtifact(rec, files.CloudEvidencePath(label, k.Purpose, files.CloudKeyFile))
	if err != nil || data == nil {
		return err
	}
	e, rerr := files.ReadCloudKeyEvidence(data)
	switch {
	case rerr != nil:
		bad("%s%s of %s cannot be read: %s", k.Purpose, files.CloudKeyFile, label, rerr)
	case e.KeyARN != k.KeyARN || e.ReplicaARN != k.ReplicaARN || e.PublicKeySHA256 != k.PublicKeySHA256:
		bad("%s%s of %s is not of the key that the journal of births names", k.Purpose, files.CloudKeyFile, label)
	case e.PolicySHA256 != said.PolicySHA256:
		bad("%s%s of %s has another digest of the key policy than its cloud_root", k.Purpose, files.CloudKeyFile, label)
	}
	return nil
}
