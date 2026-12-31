package history

import (
	"bytes"
	"crypto/x509"
	"maps"
	"path"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// cloudSigningRecord holds the record of a ceremony that bound a signing key in the cloud key service to its plan and to its journal of births
// (record 0032). The reader of records holds the member to the evidence of the request. Nothing here asks the service: the check says that the files
// agree with each other, not what stands in the account today.
//
// digest is that of the record. Whether the ceremony that made a standing key was closed before is judged later, when the chain is known
// ([checker.standingKeysMade]).
func (ck *checker) cloudSigningRecord(folder, digest string, rec *files.Record) error {
	said := rec.CloudSigningKey
	if said == nil {
		return nil
	}
	bad := ck.badRecord(folder)
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case err != nil:
		return err
	case why != "":
		bad("%s", why)
		return nil
	case p == nil:
		return nil // the finding of the listed plan says it
	case p.CloudSigningKey == nil:
		bad("its plan is not the plan of a ceremony that binds a signing key in the cloud key service")
		return nil
	}
	plan := p.CloudSigningKey
	if !files.SessionOfRole(said.RoleSession, plan.AdminRole) {
		bad("its cloud_signing_key names a session of another role than the admin role of the plan")
	}
	public, _ := rec.Requests[0].Evidence["public_key_sha256"].(string) // the reader of records says that there is one request
	if err := ck.cloudSigningSubkey(p, rec, public, bad); err != nil {
		return err
	}
	if plan.KeyARN != "" {
		if plan.KeyARN != said.KeyARN {
			bad("its cloud_signing_key is not the key of its plan, which an earlier ceremony made")
		}
		if rec.BirthsSHA256 != "" && rec.BirthsSHA256 != files.Digest(nil) { // the journal of births stands empty
			bad("it bound a signing key that an earlier ceremony made, and its journal of births is not empty")
		}
		sub, _ := p.CloudSigningSubkey() // a plan without one names no entry, and no ceremony made a key for that
		ck.standingKeys = append(ck.standingKeys, standingKeyNote{folder: folder, digest: digest, sub: sub, place: *plan, arn: said.KeyARN, public: public})
		return nil
	}
	if rec.Root == nil || rec.BirthsSHA256 == "" {
		bad("it bound a new signing key in the cloud key service and names no root or no journal of births")
		return nil
	}
	data, err := ck.listedBytes(files.FileRef{Path: "history/" + folder + "/" + files.BirthsFile, SHA256: rec.BirthsSHA256})
	if err != nil || data == nil {
		return err
	}
	born, berr := files.ReadCloudSigningBirth(plan, rec.Root.Label, journalLines(data))
	switch {
	case berr != nil:
		bad("its journal of births is not that of its plan: %s", berr)
	case born.KeyARN != said.KeyARN:
		bad("its cloud_signing_key names another key than the journal of births")
	case born.PublicKeySHA256 != public:
		bad("the public key in its journal of births is not that of the evidence of its request")
	}
	return nil
}

// journalLines are the lines of a journal that ended whole.
func journalLines(data []byte) [][]byte {
	return bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
}

// cloudSigningSubkey holds the public key in the evidence of the request, and the creation time in the plan, to the subkey of the request in the
// certificate that the record lists.
func (ck *checker) cloudSigningSubkey(p *files.Plan, rec *files.Record, public string, bad func(string, ...any)) error {
	if rec.Root == nil {
		return nil // no plan of this kind is without a root, and its reader says so
	}
	for _, a := range rec.Artifacts {
		if _, ok := trustSetOf(a.Path); !ok || path.Base(a.Path) != rec.Root.OpenPGP+personalset.CertificateExt {
			continue
		}
		cert, err := ck.listedBytes(a)
		if err != nil || cert == nil {
			return err
		}
		sub, ok := openpgp.SubkeyIn(cert, rec.Requests[0].Key)
		if !ok {
			bad("the certificate %s does not hold the subkey of its signing key", a.Path)
			return nil
		}
		der, err := x509.MarshalPKIXPublicKey(sub.PublicKey())
		if err != nil {
			return err
		}
		if files.Digest(der) != public {
			bad("the public key in the evidence of its signing key is not that of the subkey in the certificate %s", a.Path)
		}
		if planned, ok := p.CloudSigningSubkey(); !ok || planned.Created != sub.Created().UTC().Format(time.RFC3339) {
			bad("the creation time of its signing key in its plan is not that of the subkey in the certificate %s", a.Path)
		}
		return nil
	}
	bad("it bound a signing key in the cloud key service and lists no certificate of its root")
	return nil
}

// standingKeyNote is a record that bound a signing key which an earlier ceremony made: the subkey and the place of its plan, the name of the key and the
// digest of its public key.
type standingKeyNote struct {
	folder, digest string
	sub            files.CloudSigningSubkey
	place          files.CloudSigningPlan
	arn, public    string
}

// standingKeysMade holds each of those records to the ceremony that made its key. The chain says which record is before another: a folder has the name that
// its writer gave it. A record that is not on the chain has a finding of its own, and nothing is before it.
func (ck *checker) standingKeysMade() error {
	for _, n := range ck.standingKeys {
		if !ck.onChain[n.digest] {
			continue
		}
		made, err := ck.cloudSigningOrigin(n)
		if err != nil {
			return err
		}
		if !made {
			ck.badRecord(n.folder)("no closed ceremony before it made the signing key %s for the same entry, account, Region and roles, so where the key comes from is not known", n.arn)
		}
	}
	return nil
}

// closedBefore reports whether a record that stands before the record with this digest in the chain closed the ceremony.
func (ck *checker) closedBefore(ceremony, digest string) bool {
	return slices.ContainsFunc(ck.closedBy[ceremony], func(by string) bool { return ck.onChain[by] && ck.depth[by] < ck.depth[digest] })
}

// cloudSigningOrigin reports whether a ceremony that an earlier record closed made the key that this record bound: for the same entry, at the creation
// time of the subkey, with this name and this public key in its journal of births, and with the account, the Region and the roles of this plan.
func (ck *checker) cloudSigningOrigin(n standingKeyNote) (bool, error) {
	for _, c := range slices.Sorted(maps.Keys(ck.closedAttempts)) {
		if !ck.closedBefore(c, n.digest) {
			continue
		}
		cp, err := ck.planOfClosed(c, ck.closedAttempts[c])
		if err != nil {
			return false, err
		}
		if cp.cloudSigning == nil {
			continue
		}
		// that this file is the one of the close is the finding of the closing record
		births, st, err := ck.rd.read("history/" + c + "/" + files.BirthsFile)
		if err != nil {
			return false, err
		}
		if st.kind != standOK {
			continue
		}
		origin, ok := files.CloudSigningOriginOf(cp.cloudSigning, journalLines(births))
		if !ok || !origin.Made(n.sub.Entry, n.sub.Created, n.arn, n.public) {
			continue
		}
		if what, _ := origin.Differs(&n.place); what == "" {
			return true, nil
		}
	}
	return false, nil
}
