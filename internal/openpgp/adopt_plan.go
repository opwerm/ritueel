package openpgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/pki"
)

// This file is the plan of the signatures of an adoption (record 0008, rule 5): what the primary of an
// adopted key signs when a person takes it into ritueel, which is the same list for the plan that a person
// confirms and for the run. The planning needs no signer and no secret. It reads the snapshot of the key,
// which the reader fills out of the signatures that counted and no caller can edit, and the parameters, and it
// refuses here everything that the signing would refuse, so that a plan that is made is a plan that the run
// can sign and merge: it also holds the merged certificate to the limits of the reader that reads it back (see
// [ErrAdoptionLimit]). For each signature it gives the kind, the subject, the type, and the SHA-256 of the exact bytes
// that the signature hashes, which the signing step hashes with SHA-384.

// adoptionMonths is the most months after the ceremony that the end of an adopted key may be (record 0008,
// rule 5: "replaced within three years").
const adoptionMonths = 36

// userIDGone is the reason of the revocation of a user ID that is retired (record 0008, rule 16).
var userIDGone = Reason{Code: 32, Text: "no longer valid"}

// NewIdentity is a user ID to add to an adopted key: the name and the address that the person gave. The
// text of the user ID is "name <address>", in printable ASCII and the letters of a name (see [checkPersonUserID]).
type NewIdentity struct {
	Name    string
	Address string
}

// Text is the user ID that the identity makes. It is not checked here: the planning checks it.
func (n NewIdentity) Text() string { return n.Name + " <" + n.Address + ">" }

// check holds the identity to the rule for a new user ID: the characters of [checkPersonUserID] with no space at either end, a
// name with no angle bracket (so that the text splits one way only) and an address of the one shape.
func (n NewIdentity) check() error {
	if n.Name == "" || strings.ContainsAny(n.Name, "<>") || n.Name[0] == ' ' || n.Name[len(n.Name)-1] == ' ' {
		return fail(ErrParams, "the name of a new user ID is empty, holds an angle bracket or has a space at either end")
	}
	if err := checkAddress(n.Address); err != nil {
		return err
	}
	return checkPersonUserID(n.Text())
}

// AdoptionParams are the parameters of an adoption: one ceremony, at one moment, from one snapshot.
type AdoptionParams struct {
	// CeremonyTime is the creation time of every signature, in whole seconds. It must be after the newest
	// signature that counts in the key, and not before the key was made.
	CeremonyTime time.Time
	// ExpiresAt is the new end of the key, after CeremonyTime and at most 36 months after it. The key
	// expiration time of every signature is counted from the creation of the primary.
	ExpiresAt time.Time
	// Adding are the new user IDs, in the order of their signatures.
	Adding []NewIdentity
	// Retiring are the exact texts of live user IDs of the key that get a revocation and no new
	// self-signature. Every other live user ID is kept and signed again: nothing is skipped without a word.
	Retiring []string
	// PrimaryUserID is the exact text of the user ID that gets the primary flag: a kept live user ID or the
	// text of one of Adding. It is a choice of the person; it is never taken from the snapshot.
	PrimaryUserID string
	// ResignWeak are the exact texts of the live user IDs whose source signature is made with SHA-1 and
	// that the person confirmed: what such a signature says (flags, end, preferences) is taken over into a
	// new one. A kept user ID of that kind that is not listed is refused, and so is a name that is not one.
	ResignWeak []string
	// TemplateUserID is the exact text of the kept live user ID that the flags and the preferences of each NEW
	// user ID are taken from. It is needed only when Adding is not empty. When it is empty it is PrimaryUserID,
	// and only if that is a user ID that the key has and keeps; there is no other fall-back. A template that is
	// revoked, is in Retiring or is not a live user ID of the key is refused, and so is one whose source
	// signature is made with SHA-1 and that is not in ResignWeak. It is refused when nothing is added.
	TemplateUserID string
	// ResignWeakDirect is the same confirmation for the direct-key signature, whose flags and preferences come
	// from the direct-key signature that the key has, made with SHA-1. It is refused when the key has no
	// direct-key signature or its direct-key signature is not weak, as a name in ResignWeak is refused that
	// is not weak. A ceremony sets it from the basis (DirectHave and DirectWeak),
	// after the person confirmed that signature, and never as a blanket yes.
	ResignWeakDirect bool
	// Release is true for the primary of a release key ([NewPrimary]), which is signed again in the one form that
	// [ReadKeyring] reads, that of [ExtendPrimary]: its one user ID gets no primary flag, so PrimaryUserID is empty.
	// A key of another form is refused, and so is every other change beside it.
	Release bool
	// Reasons are the reasons of the key revocations to make ahead, in the order in which they are planned.
	Reasons []Reason
}

// PlannedKind is the kind of a planned signature.
type PlannedKind uint8

// The kinds of a planned signature.
const (
	// PlannedSelfSignature is a positive certification (type 0x13) of a user ID by the primary.
	PlannedSelfSignature PlannedKind = iota + 1
	// PlannedDirectKey is the direct-key signature (type 0x1F).
	PlannedDirectKey
	// PlannedUserIDRevocation is the revocation of a user ID (type 0x30).
	PlannedUserIDRevocation
	// PlannedKeyRevocation is a revocation of the primary key (type 0x20) with its reason.
	PlannedKeyRevocation
	// PlannedSubkeyRevocation is the revocation of a subkey (type 0x28) with its reason.
	PlannedSubkeyRevocation
)

// String names the kind in the words of a plan.
func (k PlannedKind) String() string {
	switch k {
	case PlannedSelfSignature:
		return "self-signature"
	case PlannedDirectKey:
		return "direct-key"
	case PlannedUserIDRevocation:
		return "user-id-revocation"
	case PlannedKeyRevocation:
		return "key-revocation"
	case PlannedSubkeyRevocation:
		return "subkey-revocation"
	}
	return "unknown"
}

// PlannedSignature is one signature of a plan.
type PlannedSignature struct {
	Kind PlannedKind
	// Subject is the exact text of the user ID for a self-signature and a user ID revocation, the
	// fingerprint (40 lower-case hexadecimal digits) of the subkey for a subkey revocation, and empty for the
	// key.
	Subject string
	// Index is the place of the user ID in the snapshot (the user IDs by their text bytes) for a user ID that
	// the key has, and -1 for a new user ID and for a signature of the key.
	Index int
	// NewUserID is true for the self-signature of a user ID that the key does not have yet.
	NewUserID bool
	// Type is the signature type: 0x13, 0x1F, 0x30, 0x20 or 0x28.
	Type byte
	// Primary is true for the self-signature that carries the primary user ID flag.
	Primary bool
	// Reason is the reason of a revocation, and HasReason says that there is one.
	Reason    Reason
	HasReason bool
	// Created is the creation time of the signature, in UTC.
	Created time.Time
	// What a self-signature or a direct-key signature says, as it is signed (they are made from one value, so
	// that what a person is shown is what is written). End is the end of the key that it sets, in UTC: a revocation sets no end, and its End is the zero time. KeyFlags is the
	// first octet of the key flags and FlagsWritten says that the subpacket is written: exactly when the source
	// had it, with the octet as read, also when it is 0. FlagsTruncated is true when the source had more than
	// one octet and the others are lost. Prefs are the carried preference subpackets in the order written, and
	// Dropped the types of the hashed subpackets of the source that are not carried as they are. SourceWeak
	// says that the source signature is made with SHA-1 and SourceTied that it was chosen by the bytes of the
	// packets. TemplateUserID is, for a new user ID, the exact text of the user ID that the flags and the
	// preferences were taken from. All are zero for a revocation.
	End            time.Time
	KeyFlags       byte
	FlagsWritten   bool
	FlagsTruncated bool
	Prefs          []ForeignBasisPref
	Dropped        []uint8
	SourceWeak     bool
	SourceTied     bool
	TemplateUserID string
	// TBSSHA256 is the SHA-256 of the exact bytes that the signature hashes: the key and the user ID (or
	// subkey) that it covers, then the version 4 fields with the hashed area, then the trailer
	// (RFC 9580, section 5.2.4). The signing step hashes the same bytes with SHA-384.
	TBSSHA256 [sha256.Size]byte
}

// clone is a copy of the planned signature that shares no slice with it.
func (p PlannedSignature) clone() PlannedSignature {
	p.Dropped = bytes.Clone(p.Dropped)
	p.Prefs = slices.Clone(p.Prefs)
	for i := range p.Prefs {
		p.Prefs[i].Data = bytes.Clone(p.Prefs[i].Data)
	}
	return p
}

// AdoptionPlan is the ordered list of the signatures of an adoption, and what is left alone.
type AdoptionPlan struct {
	// Signatures are in this order: the signatures again of the kept live user IDs in the order of the
	// snapshot, the new user IDs in the order given, the direct-key signature, the revocations of the retired
	// user IDs in the order of the snapshot, then the key revocations in the order of the reasons.
	Signatures []PlannedSignature
	// UserAttributes is the number of user attributes (photographs) that stay as they are: none is signed
	// again.
	UserAttributes int
	// End is the end of the key that every self-signature and the direct-key signature of the plan set, in UTC; a
	// revocation sets no end.
	End time.Time

	steps []plannedSig
	algo  byte // the public key algorithm of the primary
}

// plannedSig is a planned signature with what the signing step needs: the specification of the signature
// and the bytes that it hashes.
type plannedSig struct {
	PlannedSignature
	spec sigSpec
	tbs  []byte
	life uint32
	// text is the user ID packet to write with a new user ID.
	text []byte
	// sub is the body of the subkey packet of a subkey revocation.
	sub []byte
}

// PlanAdoption plans the signatures of an adoption of the key k from the parameters, with no signer. It
// refuses with an [ErrParams] every parameter that the signing would refuse (see [ExtendAdopted]); the text
// of an error names a user ID by its place in the snapshot or in the list of parameters and holds none of
// its bytes. It returns no plan with an error.
func PlanAdoption(k *ForeignKey, p AdoptionParams) (*AdoptionPlan, error) {
	if k == nil {
		return nil, fail(ErrParams, "there is no key")
	}
	return planAdoption(&k.snap, p)
}

// snapUsable refuses a snapshot that nothing filled or whose primary is revoked.
func snapUsable(s *fkSnapshot) error {
	if len(s.packet) == 0 {
		return fail(ErrParams, "there is no key: it was not made by ReadForeignKey or ReadForeignCertificate")
	}
	if s.revoked {
		return fail(ErrParams, "the primary key is revoked")
	}
	return nil
}

// checkSigTime holds the time of a new signature: whole seconds, not before the key was made, and strictly
// after the newest signature that counts, so that a signature dated in the future that the file held does not
// outrank the new one.
func checkSigTime(s *fkSnapshot, t time.Time) error {
	if err := checkTime("the ceremony time", t); err != nil {
		return err
	}
	if t.Before(s.created) {
		return fail(ErrParams, "the ceremony time is before the creation time of the key")
	}
	if !t.After(s.newest) {
		return fail(ErrParams, "the ceremony time is not after the newest signature that counts in the key")
	}
	return nil
}

// profileReason tells whether r is one of the four reasons of the profile, with its word.
func profileReason(r Reason) bool {
	return r == Compromised || r == Superseded || r == Retired || r == NoReason
}

// spec makers: each writes the hashed area in the order of the profile and the unhashed area with the issuer
// key ID alone.

func issuerSubpackets(s *fkSnapshot) (fp, id subpacket) {
	return subpacket{typ: spIssuerFingerprint, data: append([]byte{4}, s.fp...)},
		subpacket{typ: spIssuerKeyID, data: bytes.Clone(s.fp[12:])}
}

// sigContent is what a self-signature or a direct-key signature says. The specification of the signature and
// what the plan shows of it are both made from it, so that they cannot differ.
type sigContent struct {
	flags        byte
	flagsWritten bool
	flagsLong    bool
	primary      bool
	life         uint32
	end          time.Time
	prefs        []subpacket
	dropped      []byte
	weak, tied   bool
	from         string
}

// userContent is the content of a signature that takes its flags, preferences and marks from the source of
// the user ID u, which is signed again, or serves as the template of a new one.
func userContent(u snapUserID, primary bool, life uint32, end time.Time) sigContent {
	return sigContent{
		flags: u.flags, flagsWritten: u.flagsPresent, flagsLong: u.flagsLong, primary: primary, life: life, end: end,
		prefs: u.prefs, dropped: u.dropped, weak: u.weak, tied: u.tied,
	}
}

// show writes what the content says into a planned signature.
func (c sigContent) show(ps *PlannedSignature) {
	ps.End, ps.KeyFlags, ps.FlagsWritten, ps.FlagsTruncated, ps.Primary = c.end, c.flags, c.flagsWritten, c.flagsLong, c.primary
	ps.Prefs, ps.Dropped = basisPrefs(c.prefs), bytes.Clone(c.dropped)
	ps.SourceWeak, ps.SourceTied, ps.TemplateUserID = c.weak, c.tied, c.from
}

// certifySpec is the specification of a self-signature or a direct-key signature: the creation time (2), the
// key flags (27, one octet as read, written exactly when the source had the subpacket, also when the octet is
// 0), the primary flag (25, only when primary), the key expiration time (9, critical), the carried
// preferences of the source, and the issuer fingerprint (33).
func certifySpec(s *fkSnapshot, typ byte, t time.Time, c sigContent, data [][]byte) sigSpec {
	fp, id := issuerSubpackets(s)
	h := []subpacket{{typ: spCreationTime, data: u32(unixU32(t))}}
	if c.flagsWritten {
		h = append(h, subpacket{typ: spKeyFlags, data: []byte{c.flags}})
	}
	if c.primary {
		h = append(h, subpacket{typ: spPrimaryUserID, data: []byte{1}})
	}
	h = append(h, subpacket{typ: spKeyExpiration, critical: true, data: u32(c.life)})
	for _, c := range c.prefs {
		h = append(h, subpacket{typ: c.typ, data: bytes.Clone(c.data)})
	}
	h = append(h, fp)
	return sigSpec{sigType: typ, hashed: h, unhashed: []subpacket{id}, data: data}
}

// revokeSpec is the specification of a revocation: the creation time (2), the reason (29) and the issuer
// fingerprint (33).
func revokeSpec(s *fkSnapshot, typ byte, t time.Time, r Reason, data [][]byte) sigSpec {
	fp, id := issuerSubpackets(s)
	return sigSpec{
		sigType: typ,
		hashed: []subpacket{
			{typ: spCreationTime, data: u32(unixU32(t))},
			{typ: spRevocationReason, data: append([]byte{r.Code}, r.Text...)},
			fp,
		},
		unhashed: []subpacket{id},
		data:     data,
	}
}

// userIDData is what a signature on a user ID covers before its own fields: the key, then 0xB4, the length
// and the text.
func userIDData(s *fkSnapshot, text []byte) [][]byte {
	n := len(text)
	return [][]byte{hashPrefix(s.body), {0xB4, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, text}
}

// sigTBS is what a signature with this specification hashes, in order: its data, the version 4 fields with
// the hashed area, and the trailer (RFC 9580, section 5.2.4). It is the same sequence that the signing step
// writes to the hash. algo is the public key algorithm of the primary.
func sigTBS(spec sigSpec, algo byte) ([]byte, error) {
	hashed := encodeArea(spec.hashed)
	if len(hashed) > 0xFFFF || len(encodeArea(spec.unhashed)) > 0xFFFF {
		return nil, fail(ErrParams, "a subpacket area is longer than 65535 bytes")
	}
	fields := []byte{4, spec.sigType, algo, hashSHA384, byte(len(hashed) >> 8), byte(len(hashed))}
	fields = append(fields, hashed...)
	trailer := []byte{4, 0xFF, 0, 0, 0, 0}
	trailer[2], trailer[3], trailer[4], trailer[5] = byte(len(fields)>>24), byte(len(fields)>>16), byte(len(fields)>>8), byte(len(fields))
	var out []byte
	for _, d := range spec.data {
		out = append(out, d...)
	}
	out = append(out, fields...)
	return append(out, trailer...), nil
}

// tbsOfPacket is what the signature whose body is given hashed, read from the packet and not from its
// specification: the data that it covers first, the fields up to the end of the hashed area, and the trailer.
func tbsOfPacket(data [][]byte, body []byte) ([]byte, error) {
	a, err := splitSig(body)
	if err != nil {
		return nil, fail(ErrSignature, "the signature fields are damaged")
	}
	n := len(a.fields)
	var out []byte
	for _, d := range data {
		out = append(out, d...)
	}
	out = append(out, a.fields...)
	return append(out, 4, 0xFF, byte(n>>24), byte(n>>16), byte(n>>8), byte(n)), nil
}

// finishPlan fills the digest of a planned signature from its specification.
func finishPlan(s *fkSnapshot, ps plannedSig) (plannedSig, error) {
	tbs, err := sigTBS(ps.spec, s.body[5])
	if err != nil {
		return plannedSig{}, err
	}
	ps.tbs = tbs
	ps.TBSSHA256 = sha256.Sum256(tbs)
	return ps, nil
}

// planAdoption is the planning, on the snapshot. [ExtendAdopted] calls it with the snapshot of its issuer.
func planAdoption(s *fkSnapshot, p AdoptionParams) (*AdoptionPlan, error) {
	if err := snapUsable(s); err != nil {
		return nil, err
	}
	if err := checkSigTime(s, p.CeremonyTime); err != nil {
		return nil, err
	}
	life, err := lifetime("the end of the key", s.created, p.ExpiresAt, p.CeremonyTime)
	if err != nil {
		return nil, err
	}
	// The same month rule as the wanted files: the same day, or the last day of a shorter month, so that
	// 29 February and 36 months is 28 February.
	limit, err := pki.AddMonths(p.CeremonyTime, adoptionMonths)
	if err != nil {
		return nil, fail(ErrParams, "the ceremony time does not take %d months: %v", adoptionMonths, err)
	}
	if p.ExpiresAt.After(limit) {
		return nil, fail(ErrParams, "the end of the key is more than %d months after the ceremony time", adoptionMonths)
	}
	at := make(map[string]int, len(s.users))
	for i, u := range s.users {
		at[string(u.text)] = i
	}
	retiring, err := namedLive(s, at, p.Retiring, "Retiring", false)
	if err != nil {
		return nil, err
	}
	weakOK, err := namedLive(s, at, p.ResignWeak, "ResignWeak", true)
	if err != nil {
		return nil, err
	}
	kept := keptIndexes(s, retiring)
	if len(s.users)+len(p.Adding) > MaxForeignUserIDs {
		return nil, fail(ErrParams, "the key would have more than MaxForeignUserIDs (%d) user IDs", MaxForeignUserIDs)
	}
	added := make(map[string]bool, len(p.Adding))
	for j, n := range p.Adding {
		text := n.Text()
		if err := n.check(); err != nil {
			return nil, fail(ErrParams, "Adding[%d] is refused: %v", j, err)
		}
		if _, have := at[text]; have || added[text] {
			return nil, fail(ErrParams, "Adding[%d] is a user ID that the key has, retired or not, or that is given twice", j)
		}
		added[text] = true
	}
	for _, i := range kept {
		u := s.users[i]
		if err := checkExistingUserID(u.text); err != nil {
			return nil, fail(ErrParams, "live user ID %d of the snapshot cannot be signed again and is not in Retiring: %v", i, err)
		}
		if u.weak && !weakOK[i] {
			return nil, fail(ErrParams, "live user ID %d of the snapshot is held by a SHA-1 signature and is not in ResignWeak", i)
		}
	}
	if len(kept)+len(p.Adding) == 0 {
		return nil, fail(ErrParams, "no user ID would stay live")
	}
	primary, newPrimary := -1, -1
	switch i, have := at[p.PrimaryUserID]; {
	case p.Release:
		if err := checkRelease(s, p); err != nil {
			return nil, err
		}
	case have && !s.users[i].revoked && !retiring[i]:
		primary = i
	case !have && added[p.PrimaryUserID]:
		for j, n := range p.Adding {
			if n.Text() == p.PrimaryUserID {
				newPrimary = j
			}
		}
	default:
		return nil, fail(ErrParams, "PrimaryUserID is neither a kept live user ID of the key nor one of Adding")
	}
	for j, r := range p.Reasons {
		if !profileReason(r) {
			return nil, fail(ErrParams, "Reasons[%d] is not one of the four reasons of the profile", j)
		}
		for _, o := range p.Reasons[:j] {
			if o == r {
				return nil, fail(ErrParams, "Reasons[%d] repeats an earlier reason", j)
			}
		}
	}
	switch {
	case p.ResignWeakDirect && (!s.direct.have || !s.direct.weak):
		return nil, fail(ErrParams, "ResignWeakDirect is set and the key has no direct-key signature made with SHA-1")
	case s.direct.have && s.direct.weak && !p.ResignWeakDirect:
		return nil, fail(ErrParams, "the direct-key signature that gives the flags and the preferences is made with SHA-1 and ResignWeakDirect is not set")
	}
	tpl, err := resolveTemplate(s, at, p, primary >= 0, retiring, weakOK)
	if err != nil {
		return nil, err
	}

	plan := &AdoptionPlan{UserAttributes: s.attrs, End: p.ExpiresAt.UTC(), algo: s.body[5]}
	add := func(ps plannedSig, c *sigContent) error {
		if c != nil {
			c.show(&ps.PlannedSignature)
		}
		ps.Created = p.CeremonyTime.UTC()
		ps, err := finishPlan(s, ps)
		if err != nil {
			return err
		}
		plan.steps = append(plan.steps, ps)
		plan.Signatures = append(plan.Signatures, ps.PlannedSignature)
		return nil
	}
	for _, i := range kept {
		u := s.users[i]
		c := userContent(u, i == primary, life, plan.End)
		ps := plannedSig{
			PlannedSignature: PlannedSignature{Kind: PlannedSelfSignature, Subject: string(u.text), Index: i, Type: sigPositiveCertification},
			spec:             certifySpec(s, sigPositiveCertification, p.CeremonyTime, c, userIDData(s, u.text)),
			life:             life,
		}
		if err := add(ps, &c); err != nil {
			return nil, err
		}
	}
	for j, n := range p.Adding {
		text := []byte(n.Text())
		c := userContent(s.users[tpl], j == newPrimary, life, plan.End)
		c.from = string(s.users[tpl].text)
		ps := plannedSig{
			PlannedSignature: PlannedSignature{Kind: PlannedSelfSignature, Subject: string(text), Index: -1, NewUserID: true, Type: sigPositiveCertification},
			spec:             certifySpec(s, sigPositiveCertification, p.CeremonyTime, c, userIDData(s, text)),
			life:             life, text: text,
		}
		if err := add(ps, &c); err != nil {
			return nil, err
		}
	}
	// A key that has a direct-key signature gets a new one, with the flags and the preferences of ITS OWN
	// source and the new end. A key that has none gets none: an adoption keeps the key as it is, and whether a
	// direct-key signature changes how other programs read the flags and the end of a key that has none is not
	// measured.
	if d := s.direct; d.have {
		c := sigContent{
			flags: d.flags, flagsWritten: d.flagsPresent, flagsLong: d.flagsLong, life: life, end: plan.End,
			prefs: d.prefs, dropped: d.dropped, weak: d.weak, tied: d.tied,
		}
		ps := plannedSig{
			PlannedSignature: PlannedSignature{Kind: PlannedDirectKey, Index: -1, Type: sigDirectKey},
			spec:             certifySpec(s, sigDirectKey, p.CeremonyTime, c, [][]byte{hashPrefix(s.body)}),
			life:             life,
		}
		if err := add(ps, &c); err != nil {
			return nil, err
		}
	}
	for i := range s.users {
		if !retiring[i] {
			continue
		}
		ps := plannedSig{
			PlannedSignature: PlannedSignature{Kind: PlannedUserIDRevocation, Subject: string(s.users[i].text), Index: i, Type: sigCertRevocation, Reason: userIDGone, HasReason: true},
			spec:             revokeSpec(s, sigCertRevocation, p.CeremonyTime, userIDGone, userIDData(s, s.users[i].text)),
		}
		if err := add(ps, nil); err != nil {
			return nil, err
		}
	}
	if err := checkMergedLimits(s, plan.steps); err != nil {
		return nil, err
	}
	for _, r := range p.Reasons {
		ps, err := planKeyRevocation(s, p.CeremonyTime, r)
		if err != nil {
			return nil, err
		}
		plan.steps = append(plan.steps, ps)
		plan.Signatures = append(plan.Signatures, ps.PlannedSignature)
	}
	return plan, nil
}

// checkRelease holds the key of an extension with [AdoptionParams.Release] to what [NewPrimary] makes: one user ID in the
// shape of [UserID], whose newest self-signature says certify only and nothing more, and no direct-key signature. What is
// signed from such a source is what [ExtendPrimary] signs.
func checkRelease(s *fkSnapshot, p AdoptionParams) error {
	if len(p.Adding)+len(p.Retiring)+len(p.ResignWeak)+len(p.Reasons) != 0 || p.PrimaryUserID != "" || p.TemplateUserID != "" || p.ResignWeakDirect {
		return fail(ErrParams, "Release is set, and the extension of a release key changes nothing else")
	}
	if len(s.users) != 1 || s.attrs != 0 || s.direct.have {
		return fail(ErrParams, "Release is set, and the key has not exactly one user ID and nothing beside it")
	}
	u := s.users[0]
	if checkUserID(string(u.text)) != nil || u.revoked || u.primary || !u.flagsPresent || u.flagsLong || u.flags != flagCertify || len(u.prefs) != 0 {
		return fail(ErrParams, "Release is set, and the newest self-signature of the key is not that of a release key")
	}
	return nil
}

// ErrAdoptionLimit marks an adoption, or a new subkey of an adopted key, whose merged certificate would pass a
// limit of the reader that reads the certificate back ([ReadForeignCertificate]): the subkeys, the signatures of
// one component, the packets, the bytes, the signatures that the primary answers for or the verifications that
// they cost. The text names the limit. It is refused before anything is signed. It is also an [ErrParams].
var ErrAdoptionLimit error = &kindError{"openpgp: the adopted certificate would pass a limit of the reader", ErrParams}

// sigPacketBound is the most bytes of the packet of a signature with this specification: the header, the fixed
// fields, both areas as they are, the hash tag and the largest values that the algorithm of the key gives (an
// RSA or ECDSA number can be shorter by a few bytes, never longer).
func sigPacketBound(spec sigSpec, algo byte) int {
	values := 0
	switch algo {
	case algoRSA:
		values = 2 + rsaPrimaryBits/8
	case algoEdDSA:
		values = 2 * (2 + 32)
	default:
		values = 2 * (2 + 48)
	}
	body := 6 + len(encodeArea(spec.hashed)) + 2 + len(encodeArea(spec.unhashed)) + 2 + values
	return len(header(tagSignature, body)) + body
}

// checkMergedLimits holds the certificate that the merge will write to the limits of the reader that reads it
// back, from the counts that the snapshot holds and the planned packets, so that a plan that is made can be
// merged after it is signed. The signatures of each component (the key, each user ID), the user IDs, the packets
// and the bytes of the certificate, the signatures that the primary answers for and the public-key verifications
// that they cost are checked, and so is the hashing budget, MaxForeignHashedBytes: a user attribute of the largest
// size is hashed again for each signature that it has, so the charge of the certificate as it stands (the
// snapshot holds it) plus two passes over the bytes of each planned signature must stay within it.
func checkMergedLimits(s *fkSnapshot, steps []plannedSig) error {
	added := make([]int, len(s.users))
	keyAdded, sigsAdded, packets, size := 0, 0, 0, 0
	var hashed int64
	for _, st := range steps {
		if st.Kind == PlannedKeyRevocation || st.Kind == PlannedSubkeyRevocation {
			continue
		}
		sigsAdded++
		packets++
		// the reader hashes what the signature covers twice, and len(tbs) is the data, the fields and the trailer
		hashed += 2 * int64(len(st.tbs))
		size += sigPacketBound(st.spec, s.body[5])
		switch {
		case st.Kind == PlannedDirectKey:
			keyAdded++
		case st.NewUserID:
			packets++
			size += len(header(tagUserID, len(st.text))) + len(st.text)
		default:
			added[st.Index]++
		}
	}
	if s.keySigs+keyAdded > MaxForeignSignatures {
		return fail(ErrAdoptionLimit, "the key would have more than MaxForeignSignatures (%d) signatures of its own", MaxForeignSignatures)
	}
	for i, u := range s.users {
		if u.sigs+added[i] > MaxForeignSignatures {
			return fail(ErrAdoptionLimit, "user ID %d of the snapshot would have more than MaxForeignSignatures (%d) signatures", i, MaxForeignSignatures)
		}
	}
	return checkGrowth(s, certGrowth{packets: packets, size: size, sigs: sigsAdded, verifs: sigsAdded, hashed: hashed})
}

// certGrowth is what a merge adds to a certificate, in the measures that the reader limits: the packets, their
// bytes, the signatures of the primary among them, the public-key verifications that these cost and the bytes
// that the verifications hash.
type certGrowth struct {
	packets, size, sigs, verifs int
	hashed                      int64
}

// checkGrowth holds the certificate of the snapshot with the growth to the limits of the reader that are of the
// whole certificate. The limits of one component are the caller's.
func checkGrowth(s *fkSnapshot, g certGrowth) error {
	// Every packet of the certificate that is not a key, a user ID, a user attribute or a subkey is a signature.
	// A subkey signature costs at most four verifications (a binding, its strict pass and a back-signature), the
	// others one.
	old, onSubkeys := s.packets-1-len(s.users)-s.attrs-len(s.subkeys), 0
	for _, k := range s.subkeys {
		onSubkeys += k.sigs
	}
	total, verifs := old+g.sigs, old+3*onSubkeys+g.verifs
	switch {
	case s.packets+g.packets > MaxForeignPackets:
		return fail(ErrAdoptionLimit, "the certificate would have more than MaxForeignPackets (%d) packets", MaxForeignPackets)
	case s.size+g.size > MaxForeignKeyBytes:
		return fail(ErrAdoptionLimit, "the certificate would be longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	case total > MaxForeignClaimedSignatures:
		return fail(ErrAdoptionLimit, "the certificate would hold more than MaxForeignClaimedSignatures (%d) signatures that the primary answers for", MaxForeignClaimedSignatures)
	case s.hashed+g.hashed > MaxForeignHashedBytes:
		return fail(ErrAdoptionLimit, "the signature checks of the certificate would hash more than MaxForeignHashedBytes (%d bytes)", int64(MaxForeignHashedBytes))
	case verifs > MaxForeignVerifications:
		return fail(ErrAdoptionLimit, "the certificate would cost more than MaxForeignVerifications (%d) public-key verifications", MaxForeignVerifications)
	}
	return nil
}

// resolveTemplate finds the user ID that the flags and the preferences of the new user IDs are taken from, and
// returns its place in the snapshot (-1 when nothing is added). The person names it; when the name is empty it
// is the primary user ID, if the key has that and keeps it. There is no other fall-back: no user ID is chosen
// that the person did not see.
func resolveTemplate(s *fkSnapshot, at map[string]int, p AdoptionParams, primaryExists bool, retiring, weakOK map[int]bool) (int, error) {
	if len(p.Adding) == 0 {
		if p.TemplateUserID != "" {
			return -1, fail(ErrParams, "TemplateUserID is given and no user ID is added")
		}
		return -1, nil
	}
	text := p.TemplateUserID
	if text == "" && primaryExists {
		text = p.PrimaryUserID
	}
	if text == "" {
		return -1, fail(ErrParams, "a user ID is added and there is no TemplateUserID: the primary user ID is new, so the user ID that the flags and the preferences are taken from must be named")
	}
	i, ok := at[text]
	switch {
	case !ok:
		return -1, fail(ErrParams, "TemplateUserID is not a user ID of the key")
	case s.users[i].revoked:
		return -1, fail(ErrParams, "TemplateUserID (user ID %d of the snapshot) is revoked", i)
	case retiring[i]:
		return -1, fail(ErrParams, "TemplateUserID (user ID %d of the snapshot) is in Retiring", i)
	case s.users[i].weak && !weakOK[i]:
		return -1, fail(ErrParams, "TemplateUserID (user ID %d of the snapshot) is held by a SHA-1 signature and is not in ResignWeak", i)
	}
	return i, nil
}

// keptIndexes are the live user IDs of the snapshot that are not retiring, in the order of the snapshot.
func keptIndexes(s *fkSnapshot, retiring map[int]bool) []int {
	var out []int
	for i, u := range s.users {
		if !u.revoked && !retiring[i] {
			out = append(out, i)
		}
	}
	return out
}

// namedLive finds the live user IDs of the snapshot that a list of exact texts names, by their places. A text
// that is not a live user ID of the key, a text that is given twice and, when weakOnly, a user ID whose source
// is not made with SHA-1 are refused; the text of the refusal names the place in the list.
func namedLive(s *fkSnapshot, at map[string]int, texts []string, list string, weakOnly bool) (map[int]bool, error) {
	out := make(map[int]bool, len(texts))
	for j, t := range texts {
		i, ok := at[t]
		switch {
		case !ok || s.users[i].revoked:
			return nil, fail(ErrParams, "%s[%d] is not a live user ID of the key", list, j)
		case out[i]:
			return nil, fail(ErrParams, "%s[%d] is named twice", list, j)
		case weakOnly && !s.users[i].weak:
			return nil, fail(ErrParams, "%s[%d] is a user ID whose source signature is not made with SHA-1", list, j)
		}
		out[i] = true
	}
	return out, nil
}

// PlanKeyRevocation plans one key revocation (type 0x20) of the adopted key k at t with the reason r, with no
// signer: the same signature that [RevokeAdoptedKey] makes. The time is held as for every new signature.
func PlanKeyRevocation(k *ForeignKey, t time.Time, r Reason) (PlannedSignature, error) {
	if k == nil {
		return PlannedSignature{}, fail(ErrParams, "there is no key")
	}
	ps, err := planKeyRevocation(&k.snap, t, r)
	return ps.PlannedSignature, err
}

func planKeyRevocation(s *fkSnapshot, t time.Time, r Reason) (plannedSig, error) {
	if err := snapUsable(s); err != nil {
		return plannedSig{}, err
	}
	if !profileReason(r) {
		return plannedSig{}, fail(ErrParams, "the reason for revocation is not one of the four of the profile")
	}
	if err := checkSigTime(s, t); err != nil {
		return plannedSig{}, err
	}
	ps := plannedSig{
		PlannedSignature: PlannedSignature{Kind: PlannedKeyRevocation, Index: -1, Type: sigKeyRevocation, Reason: r, HasReason: true},
		spec:             revokeSpec(s, sigKeyRevocation, t, r, [][]byte{hashPrefix(s.body)}),
	}
	ps.Created = t.UTC()
	return finishPlan(s, ps)
}

// PlanSubkeyRevocation plans the revocation (type 0x28) of the subkey of k with the fingerprint fp (40
// lower-case hexadecimal digits) at t, with no signer: the same signature that [RevokeAdoptedSubkey] makes.
// The subkey must be in the certificate and not revoked.
func PlanSubkeyRevocation(k *ForeignKey, t time.Time, fp string, r Reason) (PlannedSignature, error) {
	if k == nil {
		return PlannedSignature{}, fail(ErrParams, "there is no key")
	}
	ps, err := planSubkeyRevocation(&k.snap, t, fp, r)
	return ps.PlannedSignature, err
}

func planSubkeyRevocation(s *fkSnapshot, t time.Time, fp string, r Reason) (plannedSig, error) {
	if err := snapUsable(s); err != nil {
		return plannedSig{}, err
	}
	if !profileReason(r) {
		return plannedSig{}, fail(ErrParams, "the reason for revocation is not one of the four of the profile")
	}
	if err := checkSigTime(s, t); err != nil {
		return plannedSig{}, err
	}
	for _, sub := range s.subkeys {
		if hex.EncodeToString(sub.fp) != fp {
			continue
		}
		if sub.revoked {
			return plannedSig{}, fail(ErrParams, "the subkey is revoked already")
		}
		ps := plannedSig{
			PlannedSignature: PlannedSignature{Kind: PlannedSubkeyRevocation, Subject: fp, Index: -1, Type: sigSubkeyRevoke, Reason: r, HasReason: true},
			spec:             revokeSpec(s, sigSubkeyRevoke, t, r, [][]byte{hashPrefix(s.body), hashPrefix(sub.body)}),
			sub:              bytes.Clone(sub.body),
		}
		ps.Created = t.UTC()
		return finishPlan(s, ps)
	}
	return plannedSig{}, fail(ErrParams, "the subkey is not in the certificate")
}
