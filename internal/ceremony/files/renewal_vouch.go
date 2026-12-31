package files

import (
	"path"
	"slices"
	"strings"
)

// A renewal of a company's root during an overlap (record 0007, rule 7): the key that renews also vouches again for the
// key that was added, with a new cross-certificate, a new certification and its next CRL. A certificate root has no
// certification of a primary among them. The plan says so with vouches_for, the label of the added key, and cross_serial,
// the serial of the new cross-certificate.

// renewalVouch holds the two members of a plan with renewal that vouch again.
func (c checker) renewalVouch(data []byte, p *Plan) error {
	r := p.Renewal
	bad := func(member, format string, args ...any) error {
		return formatError(c.what, "renewal."+member, format, args...)
	}
	if r.VouchesFor == "" {
		for _, name := range []string{"vouches_for", "cross_serial"} {
			if holdsMember(data, "renewal", name) {
				return bad(name, "stands only in a renewal that vouches for an added key, together with the other of vouches_for and cross_serial")
			}
		}
		return nil
	}
	if err := c.label("renewal.vouches_for", r.VouchesFor); err != nil {
		return err
	}
	switch {
	case r.CertificateSerial == "":
		return bad("vouches_for", "stands only in the renewal of a company's root")
	case r.VouchesFor == p.Root.Label:
		return bad("vouches_for", "is the key that renews: a key does not vouch for itself")
	case !certificateSerial(r.CrossSerial) || r.CrossSerial == r.CertificateSerial:
		return bad("cross_serial", "is not a serial of 1 to 40 lower-case hexadecimal digits without leading zeros, other than that of the new root certificate")
	}
	names := r.SetFiles()
	vouches, count := CompanyVouches(r.VouchesFor, p.Root.Label, r.CertificateOnly), "two vouches"
	if r.CertificateOnly {
		count = "cross-certificate"
	}
	for _, name := range append(vouches, CRLFile(p.Root.Label)) {
		if !slices.Contains(names, name) {
			return bad("writes", "does not have the %s and the CRL of the key that renews", count)
		}
	}
	return nil
}

// SetFiles are the names of the files that the run of a renewal of a company's root writes in its trust set: those of
// every set, and the CRLs and the vouches that the plan writes, which not every set has.
func (r *RenewalPlan) SetFiles() []string {
	return append(CompanySetFiles(r.CertificateOnly), setExtras(r.Writes)...)
}

// setExtras are the names, below the folder of a trust set, of the CRLs and the vouches among the paths of a bundle, each
// once: the files that not every trust set of a company has.
func setExtras(paths []string) (names []string) {
	for _, p := range paths {
		in, ok := strings.CutPrefix(p, "trust/")
		_, name, sub := strings.Cut(in, "/")
		if ok && sub && (IsVouchName(name) || IsCRLName(name)) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// SetExtras are the names of the CRLs and the vouches of the trust set that the record lists, in the order of the record.
func (r *Record) SetExtras() []string {
	var paths []string
	for _, a := range r.Artifacts {
		paths = append(paths, a.Path)
	}
	return setExtras(paths)
}

// VouchLabels reads name, below the folder of a trust set of a company, as that of a vouch of one of its root keys for
// another: one of the first two that [CompanyVouchFiles] gives for the key label that the key by vouches for.
func VouchLabels(name string) (label, by string, ok bool) {
	for _, form := range [][2]string{{"openpgp-", ".pgp"}, {"x509-", ".pem"}} {
		pair, start := strings.CutPrefix(name, renewVouchPrefix+form[0])
		pair, end := strings.CutSuffix(pair, form[1])
		label, by, two := strings.Cut(pair, "-by-")
		if start && end && two && label != by && isLabel(label) && isLabel(by) {
			return label, by, true
		}
	}
	return "", "", false
}

// IsVouchName reports whether name is that of a vouch in a trust set: see [VouchLabels].
func IsVouchName(name string) bool {
	_, _, ok := VouchLabels(name)
	return ok
}

// IsCRLName reports whether name is that of the CRL of a root key in a trust set.
func IsCRLName(name string) bool {
	label, ok := strings.CutPrefix(name, "crl-")
	return ok && path.Ext(label) == ".pem" && isLabel(strings.TrimSuffix(label, ".pem"))
}

func isLabel(s string) bool { return (checker{}).label("label", s) == nil }
