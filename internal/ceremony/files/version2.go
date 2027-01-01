package files

import (
	"bytes"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/strictjson"
)

// The one rule of version 2 (record 0033, rules 4 and 5) for a plan, a ceremony record and a root.json. Each is written in
// the lowest version that can hold what it says. A member that version 0.2.0 does not know makes it version 2. So does the
// birth of a new pair of main keys, and the plan by which the key that the pair replaces revokes the keys of a lost card on
// its own root card: neither has a new member, and that version would not read them. A file in a higher version than it
// needs is refused, so each file has one form. A new member is added to the function of its file here, and nowhere else.

// LowestVersion is the lowest version that can hold the plan, and the only one that it is written in.
func (p *Plan) LowestVersion() int64 {
	if p.CloudBirth != nil || p.CompanyAdd != nil || p.CompanyRetire != nil || p.Intermediate != nil || holdsChange(p.Applies, ChangeSignIntermediate) ||
		p.CompanyBirth != nil && p.CompanyBirth.CertificateOnly ||
		p.Renewal != nil && (p.Renewal.CertificateOnly || p.Renewal.Cloud != nil || p.Renewal.VouchesFor != "") ||
		p.MainKeyBirth != nil && (p.MainKeyBirth.NoEarlierKey || p.MainKeyBirth.ForSoftware || p.MainKeyBirth.NewPair()) || len(p.WithoutRequests) != 0 ||
		p.SubkeyChanges != nil || p.CardRevocation.byReplacedKey() || holdsChange(p.Applies, ChangeAddSubkey) || p.CloudSigningKey != nil {
		return ExtendedVersion
	}
	return FormatVersion
}

// holdsExtended reports whether the record holds a member, a change, or a birth of a new pair, that version 1 does not know.
func (r *Record) holdsExtended() bool {
	return r.CertificateOnly || r.NoEarlierKey || r.BearsNewPair() || r.ForSoftware || r.CloudRoot != nil || r.RevokesCompanyKey() || holdsChange(r.Applied, ChangeSignIntermediate) ||
		holdsChange(r.Applied, ChangeAddCompanyKey) || holdsChange(r.Applied, ChangeRetireCompanyKey) || len(r.WithoutRequests) != 0 || holdsChange(r.Applied, ChangeAddSubkey) ||
		r.CloudSigningKey != nil ||
		slices.ContainsFunc(r.Requests, func(q RecordRequest) bool {
			return q.Plain || q.NotRun != nil || q.Policy != nil && (q.Policy.Delegation.PlainRequest || q.Policy.Delegation.CertificatesFor != "")
		})
}

// requestForms holds the entries of "requests" to the one form that ritueel writes: a member of version 2 says something or is
// absent, and the entry of a plain request has no member that a proof would give, not even an empty one (record 0033, rule 3).
// It reads the file and not the record, in which an empty member and an absent one are the same.
func (c checker) requestForms(data []byte) error {
	root, err := strictjson.Parse(data, strictjson.DefaultMaxBytes)
	if err != nil {
		return err
	}
	for i, entry := range memberOf(root, "requests").Elems {
		bad := func(member, why string) error {
			return formatError(c.what, fmt.Sprintf("requests[%d].%s", i, member), "%s", why)
		}
		plain := memberOf(&entry, "plain")
		if plain.Kind == strictjson.Bool && !plain.Bool {
			return bad("plain", "is true or absent")
		}
		if plain.Kind == 0 && memberOf(&entry, "not_run").Kind != 0 {
			return bad("not_run", whyPlainOnly)
		}
		for _, name := range []string{"proof_sha256", "store", "evidence"} {
			if plain.Kind != 0 && memberOf(&entry, name).Kind != 0 {
				return bad(name, whyNoProof)
			}
		}
		delegation := memberOf(memberOf(&entry, "policy"), "delegation")
		if v := memberOf(delegation, "plain_request"); v.Kind == strictjson.Bool && !v.Bool {
			return bad("policy.delegation.plain_request", "is true or absent")
		}
		if v := memberOf(delegation, "certificates_for"); v.Kind == strictjson.String && v.Str == "" {
			return bad("policy.delegation.certificates_for", "is an empty text: leave the member out, or give it a value")
		}
	}
	return nil
}

// memberOf is the member of the name in an object, or a value of no kind.
func memberOf(v *strictjson.Value, name string) *strictjson.Value {
	for i := range v.Members {
		if v.Members[i].Name == name {
			return &v.Members[i].Value
		}
	}
	return &strictjson.Value{}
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
	if r.CertificateOnly || r.NoEarlierKey || r.ForSoftware || r.CompanyInCloud() || r.Added() {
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
		for _, name := range []string{noEarlierKeyMember, forSoftwareMember} {
			if holdsMember(data, "main_key_birth", name) {
				return formatError(c.what, "main_key_birth."+name, "is true or absent")
			}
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
