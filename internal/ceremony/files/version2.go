package files

import (
	"bytes"

	"ritueel.id/ritueel/internal/strictjson"
)

// The one rule of version 2 (record 0033, rules 4 and 5) for a plan, a ceremony record and a root.json. Each is written in
// the lowest version that can hold what it says. A member that version 0.2.0 does not know makes it version 2, and a file in
// a higher version than it needs is refused, so each file has one form. A new member is added to the function of its file
// here, and nowhere else.

// LowestVersion is the lowest version that can hold the plan, and the only one that it is written in.
func (p *Plan) LowestVersion() int64 {
	if p.CloudBirth != nil || p.CompanyBirth != nil && p.CompanyBirth.CertificateOnly || p.Renewal != nil && p.Renewal.CertificateOnly ||
		p.Intermediate != nil || holdsChange(p.Applies, ChangeSignIntermediate) || p.MainKeyBirth != nil && p.MainKeyBirth.NoEarlierKey {
		return ExtendedVersion
	}
	return FormatVersion
}

// holdsExtended reports whether the record holds a member, or a change, that version 1 does not know.
func (r *Record) holdsExtended() bool {
	return r.CertificateOnly || r.NoEarlierKey || r.RevokesCompanyKey() || holdsChange(r.Applied, ChangeSignIntermediate)
}

// LowestVersion is the lowest version that can hold the record, and the only one that it is written in.
func (r *Record) LowestVersion() int64 {
	if r.holdsExtended() {
		return ExtendedVersion
	}
	if r.Confirmation != nil {
		return RecordVersion(r.Confirmation.By)
	}
	return FormatVersion
}

// LowestVersion is the lowest version that can hold the root.json, and the only one that it is written in.
func (r *RootJSON) LowestVersion() int64 {
	if r.CertificateOnly || r.NoEarlierKey {
		return ExtendedVersion
	}
	return FormatVersion
}

// planVersion holds a plan to the version that it is written in.
func (c checker) planVersion(data []byte, p *Plan) error {
	if p.LowestVersion() == FormatVersion {
		for _, at := range []string{"company_birth", "renewal"} {
			if holdsMember(data, at, certificateOnlyMember) {
				return formatError(c.what, at+"."+certificateOnlyMember, whyCertificateOnly)
			}
		}
		if holdsMember(data, "main_key_birth", noEarlierKeyMember) {
			return formatError(c.what, "main_key_birth."+noEarlierKeyMember, "is true or absent")
		}
	}
	return c.version(p.Version, p.LowestVersion())
}

// planForm holds a plan of version 2 to the one form that ritueel writes, so a member that is empty or false is refused
// there and not taken for one that is absent. It comes after the checks of the members, which name what is wrong.
func (c checker) planForm(data []byte, p *Plan) error {
	if p.Version == FormatVersion {
		return nil
	}
	again, err := p.Canonical()
	if err != nil {
		return err
	}
	if !bytes.Equal(again, data) {
		return formatError(c.what, "file", "is not in the canonical form that ritueel writes")
	}
	return nil
}

// version refuses a file that is of another version than the lowest that can hold it.
func (c checker) version(got, lowest int64) error {
	switch {
	case got < lowest:
		return formatError(c.what, "version", "is %d, and the file holds a member of version %d", got, lowest)
	case got > lowest:
		return formatError(c.what, "version", "is %d, and version %d can hold this file: it is written in the lowest version that can", got, lowest)
	}
	return nil
}

// holdsMember reports whether the object that is the member at of the file has a member of the name, whatever it says.
func holdsMember(data []byte, at, name string) bool {
	root, err := strictjson.Parse(data, strictjson.DefaultMaxBytes)
	if err != nil {
		return false
	}
	for _, m := range root.Members {
		if m.Name != at || m.Value.Kind != strictjson.Object {
			continue
		}
		for _, in := range m.Value.Members {
			if in.Name == name {
				return true
			}
		}
	}
	return false
}
