package files

// A certificate root without a GPG release key (record 0019, rules 1 to 3): each of its two keys has an X.509 key and no
// OpenPGP primary. The plan of its birth, its ceremony record, its root.json, the plan of its renewal, the plan and the
// record of a key that is added to it, and the record of a revoked key say so with the member certificate_only, which is
// true or absent. A file that has no GPG half and does not say so is refused: what is missing never makes a certificate
// root.
//
// The member is not known in version 1, so a file that holds it is of version 2.

// certificateOnlyMember is the name of the member.
const certificateOnlyMember = "certificate_only"

// whyCertificateOnly is the fault of a member that says false.
const whyCertificateOnly = "is true or absent"

// certificateBirth holds the plan of a certificate root to what it leaves out: the members of the GPG release key. The
// slots, the rules and the steps of its keys are held by companyKey.
func (c checker) certificateBirth(b *CompanyBirthPlan) error {
	return c.certificateHalf("company_birth", "keys", b.ReleaseAddress, b.Reasons, b.Keys...)
}

// certificateHalf is [checker.certificateBirth] for the member at of a plan, with the keys in its member in.
func (c checker) certificateHalf(at, in, address string, reasons []string, keys ...CompanyKeyPlan) error {
	const why = "is absent in the plan of a certificate root: it is of a GPG release key"
	switch {
	case address != "":
		return formatError(c.what, at+".release_address", why)
	case reasons != nil:
		return formatError(c.what, at+".reasons", why)
	}
	for _, k := range keys {
		if k.UserID != "" {
			return formatError(c.what, at+"."+in+".user_id", why)
		}
	}
	return nil
}

// RevocationReasons are the reasons of the revocations of the OpenPGP primary of each label of a company's birth: none for a
// certificate root.
func (b *CompanyBirthPlan) RevocationReasons() []string {
	if b.CertificateOnly {
		return nil
	}
	return companyReasons
}
