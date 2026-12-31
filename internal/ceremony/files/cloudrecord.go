package files

import (
	"bytes"
	"regexp"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/keystore/port"
)

// What a ceremony with a company's root in the cloud key service leaves: the member cloud_root of its record, the
// root.json of the root and the evidence files beside it (record 0004; docs/reference/kms-root.md, "Evidence files").

// CloudRoot is the member cloud_root of a ceremony record: what the ceremony read of the keys that it signed with, right
// before it signed. It holds no credential. It is a member of version 2.
type CloudRoot struct {
	// RoleSession is the ARN of the session of the ceremony role: the role and the name of the session.
	RoleSession string `json:"role_session"`
	// Keys are the keys of the root, in the order in which they are made.
	Keys []CloudRootKey `json:"keys"`
}

// CloudRootKey is one key of a [CloudRoot].
type CloudRootKey struct {
	Purpose    string `json:"purpose"`
	KeyARN     string `json:"key_arn"`
	ReplicaARN string `json:"replica_arn"`
	// PolicySHA256 and ReplicaPolicySHA256 are the digests of the two key policies as the service returned them.
	PolicySHA256        string `json:"policy_sha256"`
	ReplicaPolicySHA256 string `json:"replica_policy_sha256"`
	// PolicyBefore and ReplicaPolicyBefore are the digests that the last ceremony recorded, both and only when one of the
	// two policies is another one now. The person confirmed the change with the plan.
	PolicyBefore        string `json:"policy_before_sha256,omitempty"`
	ReplicaPolicyBefore string `json:"replica_policy_before_sha256,omitempty"`
}

// Changed reports whether a policy of the key is another one than the last ceremony recorded.
func (k CloudRootKey) Changed() bool { return k.PolicyBefore != "" }

// ARNPlace are the account and the Region in the ARN of a multi-Region key, or two empty texts for another text.
func ARNPlace(arn string) (account, region string) {
	if !cloudKeyARN.MatchString(arn) {
		return "", ""
	}
	parts := strings.Split(arn, ":")
	return parts[4], parts[3]
}

var cloudSession = regexp.MustCompile(`^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role/[\w+=,.@-]{1,64}/[\w+=,.@-]{2,64}$`)

// SessionOfRole reports whether the ARN of a session is of the role with this ARN: the same partition, account and name. The
// ARN of a session leaves out the path of the role.
func SessionOfRole(session, role string) bool {
	s, r := strings.Split(session, ":"), strings.Split(role, ":")
	if !cloudSession.MatchString(session) || !cloudRole.MatchString(role) || len(s) != 6 || len(r) != 6 {
		return false
	}
	name := r[5][strings.LastIndex(r[5], "/")+1:]
	return s[1] == r[1] && s[4] == r[4] && strings.Split(s[5], "/")[1] == name
}

// cloudRootMember checks the member cloud_root of a record.
func (c checker) cloudRootMember(m *CloudRoot, certificateOnly bool) error {
	const at = "cloud_root."
	if !cloudSession.MatchString(m.RoleSession) {
		return formatError(c.what, at+"role_session", "is not the ARN of the session of a role")
	}
	return c.cloudKeys(at, m.Keys, certificateOnly)
}

// cloudKeys checks the keys of a record, or of the plan of a renewal.
func (c checker) cloudKeys(at string, keys []CloudRootKey, certificateOnly bool) error {
	purposes := CloudPurposes(certificateOnly)
	if !slices.EqualFunc(keys, purposes, func(k CloudRootKey, p string) bool { return k.Purpose == p }) {
		return formatError(c.what, at+"keys", "are not the keys %s, in this order", strings.Join(purposes, " and "))
	}
	for i, k := range keys {
		_, region := ARNPlace(k.ReplicaARN)
		switch {
		case !cloudKeyARN.MatchString(k.KeyARN):
			return formatError(c.what, at+"keys.key_arn", "is not the ARN of a multi-Region key")
		case region == "" || k.ReplicaARN == k.KeyARN || CloudReplicaARN(k.KeyARN, region) != k.ReplicaARN:
			return formatError(c.what, at+"keys.replica_arn", "is not the ARN of the replica of the key in another Region")
		case i > 0 && k.KeyARN == keys[0].KeyARN:
			return formatError(c.what, at+"keys.key_arn", "names one key twice")
		case (k.PolicyBefore == "") != (k.ReplicaPolicyBefore == ""):
			return formatError(c.what, at+"keys.policy_before_sha256", "and replica_policy_before_sha256 stand together")
		case k.Changed() && k.PolicyBefore == k.PolicySHA256 && k.ReplicaPolicyBefore == k.ReplicaPolicySHA256:
			return formatError(c.what, at+"keys.policy_before_sha256", "is there, and neither policy changed")
		}
		for _, err := range []error{
			c.digest(at+"keys.policy_sha256", k.PolicySHA256, true),
			c.digest(at+"keys.replica_policy_sha256", k.ReplicaPolicySHA256, true),
			c.digest(at+"keys.policy_before_sha256", k.PolicyBefore, false),
			c.digest(at+"keys.replica_policy_before_sha256", k.ReplicaPolicyBefore, false),
		} {
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// CloudKeyLabel reads a list that is exactly the change of the birth of a cloud root and returns its label.
func CloudKeyLabel(changes []any) (label string, ok bool) {
	label, ok = oneChange(changes, ChangeMakeCloudKey)
	return label, ok && (checker{}).label("applies", label) == nil
}

// cloudRecord holds a record with the member cloud_root, or with the change of the birth of a cloud root, to its form.
func (c checker) cloudRecord(data []byte, r *Record) error {
	birth := holdsChange(r.Applied, ChangeMakeCloudKey)
	renewal := !birth && holdsChange(r.Applied, ChangeRenew) && r.Root != nil && r.Root.Store == StoreAWSKMS
	if !birth && !renewal && r.CloudRoot == nil {
		return nil
	}
	if r.Command != CommandApply || r.Outcome != OutcomeCompleted {
		return formatError(c.what, "cloud_root", "is only in the record of an apply that was completed")
	}
	if renewal {
		return c.cloudRenewalRecord(data, r)
	}
	if !birth {
		return formatError(c.what, "cloud_root", "is only in the record of a ceremony that made or used a root in the cloud key service")
	}
	label, ok := CloudKeyLabel(r.Applied)
	switch {
	case !ok:
		return formatError(c.what, "applied", "the birth of a cloud root is the change %s of one label and no other", ChangeMakeCloudKey)
	case r.CloudRoot == nil:
		return c.missing("cloud_root")
	}
	if err := c.cloudRootMember(r.CloudRoot, r.CertificateOnly); err != nil {
		return err
	}
	if slices.ContainsFunc(r.CloudRoot.Keys, CloudRootKey.Changed) {
		return formatError(c.what, "cloud_root.keys.policy_before_sha256", "is absent in the record of a birth: no ceremony comes before it")
	}
	want := append([]string{"roots/" + label + "/" + RootJSONFile}, CloudAttestationPaths(label, r.CertificateOnly)...)
	var roots []string
	for _, a := range r.Artifacts {
		if strings.HasPrefix(a.Path, "roots/") {
			roots = append(roots, a.Path)
		}
	}
	slices.Sort(want)
	slices.Sort(roots)
	switch {
	case !slices.Equal(roots, want):
		return formatError(c.what, "artifacts", "the birth of a cloud root lists the root.json and the evidence files of its label and no other file under roots/")
	case r.TrustSequence < 1:
		return c.missing("trust_sequence")
	case r.BirthsSHA256 == "":
		return c.missing("births_sha256")
	case r.SignaturesSHA256 == "":
		return c.missing("signatures_sha256")
	case !companySetListed(r):
		return formatError(c.what, "artifacts", "lists the files of one trust set, of the number that trust_sequence says, and no other file under trust/")
	case !companyRevoked(r, []string{label}):
		return formatError(c.what, "revocations", "are not the removal authorisation of the label and, unless it is a certificate root, its two revocations")
	}
	if err := c.refuseMembers(data, "is absent in the record of the birth of a cloud root",
		"root", "root_reason", "requests", "card_adoption", "card_secrets_answer", "overlap_until"); err != nil {
		return err
	}
	return c.recordForm(data, r)
}

// cloudRenewalRecord holds the record of the renewal of a root in the cloud key service: it names the keys, with the
// digests of their policies, and lists the files of one trust set, with the CRL of its key when it has one. A ceremony that
// signed an intermediate has that CRL, and lists the files of its answer too, two or the certificate alone for a plain request,
// which [checker.intermediateRecord] judged. No other file is there. A root without an OpenPGP primary is a certificate root.
func (c checker) cloudRenewalRecord(data []byte, r *Record) error {
	if r.CloudRoot == nil {
		return c.missing("cloud_root")
	}
	certificateOnly := r.Root.OpenPGP == ""
	if err := c.cloudRootMember(r.CloudRoot, certificateOnly); err != nil {
		return err
	}
	set, crl := CompanySetFiles(certificateOnly), CRLFile(r.Root.Label)
	hasCRL := slices.ContainsFunc(r.Artifacts, func(a FileRef) bool { return strings.HasPrefix(a.Path, "trust/") && strings.HasSuffix(a.Path, "/"+crl) })
	if hasCRL {
		set = append(set, crl)
	}
	others, absent := 0, []string{"root_reason"}
	if name, _, signs := signedDelegation(r.Applied); signs {
		if !hasCRL {
			return formatError(c.what, "artifacts", "hold no CRL of the key that signed an intermediate")
		}
		others = len(answerPathsOf(name, len(r.Requests) == 1 && r.Requests[0].Plain))
	} else {
		absent = append(absent, "requests")
	}
	if !listsSet(r, set) || len(r.Artifacts) != len(set)+others {
		return formatError(c.what, "artifacts", "of the renewal of a cloud root are the files of its trust set and those of the answer that it signed, and no other")
	}
	if err := c.refuseMembers(data, "is absent in the record of the renewal of a cloud root", absent...); err != nil {
		return err
	}
	return c.recordForm(data, r)
}

// recordForm holds a record to the one form that ritueel writes, so a member that is empty is not taken for one that is
// absent.
func (c checker) recordForm(data []byte, r *Record) error {
	again, err := r.Canonical()
	if err != nil {
		return err
	}
	if !bytes.Equal(again, data) {
		return formatError(c.what, "file", "is not in the canonical form that ritueel writes")
	}
	return nil
}

// CompanyInCloud reports whether the root.json is of a company's root in the cloud key service.
func (r *RootJSON) CompanyInCloud() bool {
	return r != nil && r.Store == StoreAWSKMS && r.StoreRef != nil && !r.Born()
}

// CloudKeyARN is the ARN of the key of a purpose, or empty.
func (r *RootJSON) CloudKeyARN(purpose string) string {
	switch {
	case !r.CompanyInCloud():
		return ""
	case purpose == port.PurposeX509Root:
		return r.StoreRef.X509ARN
	case purpose == port.PurposeOpenPGPPrimary:
		return r.StoreRef.OpenPGPARN
	}
	return ""
}

// validateCompanyInCloud holds a company's root in the cloud key service to its one shape: an X.509 key with its removal
// authorisation and, unless it is a certificate root, an OpenPGP primary, each with the ARN of its key.
func (r *RootJSON) validateCompanyInCloud(c checker) error {
	ref := r.StoreRef
	switch {
	case r.CertificateOnly && r.OpenPGPFingerprint != "":
		return formatError(c.what, certificateOnlyMember, "is absent for a key that has an OpenPGP primary")
	case r.X509SPKISHA256 == "":
		return c.missing("x509_spki_sha256")
	case r.OpenPGPFingerprint == "" && !r.CertificateOnly:
		return c.missing("openpgp_fingerprint")
	case r.RemovalSHA256 == "":
		return c.missing("removal_sha256")
	case r.Adopted:
		return formatError(c.what, "adopted", "is absent for a root in the cloud key service: ritueel made its keys")
	case ref.Serial != "":
		return formatError(c.what, "store_ref.serial", whyNoCard)
	case ref.Row != 0:
		return formatError(c.what, "store_ref.row", whyNoCard)
	case !cloudKeyARN.MatchString(ref.X509ARN):
		return formatError(c.what, "store_ref.x509_arn", "is not the ARN of a multi-Region key")
	case r.CertificateOnly && ref.OpenPGPARN != "":
		return formatError(c.what, "store_ref.openpgp_arn", "is absent for a certificate root")
	case r.CertificateOnly:
		return nil
	case !cloudKeyARN.MatchString(ref.OpenPGPARN):
		return formatError(c.what, "store_ref.openpgp_arn", "is not the ARN of a multi-Region key")
	case ref.OpenPGPARN == ref.X509ARN:
		return formatError(c.what, "store_ref.openpgp_arn", "is the ARN of the X.509 key")
	}
	xa, xr := ARNPlace(ref.X509ARN)
	if oa, or := ARNPlace(ref.OpenPGPARN); oa != xa || or != xr {
		return formatError(c.what, "store_ref.openpgp_arn", "is not in the account and the Region of the X.509 key")
	}
	return nil
}

const whyNoCard = "is absent for a key that lives in the cloud key service"

// The names of the evidence files of one key: what stands after the purpose.
const (
	CloudPolicyFile        = ".policy.json"
	CloudReplicaPolicyFile = ".replica-policy.json"
	CloudKeyFile           = ".key.json"
)

// CloudEvidencePath is the evidence file of one key of a cloud root: name is one of the three names above.
func CloudEvidencePath(label, purpose, name string) string {
	return "roots/" + label + "/attestation/" + purpose + name
}

// CloudResultPath is the file that says which checks ran on the keys of a cloud root before its birth signed.
func CloudResultPath(label string) string { return "roots/" + label + "/attestation/result.json" }

// CloudAttestationPaths are the paths of the evidence files of a cloud root.
func CloudAttestationPaths(label string, certificateOnly bool) []string {
	var out []string
	for _, purpose := range CloudPurposes(certificateOnly) {
		for _, name := range []string{CloudKeyFile, CloudPolicyFile, CloudReplicaPolicyFile} {
			out = append(out, CloudEvidencePath(label, purpose, name))
		}
	}
	return append(out, CloudResultPath(label))
}
