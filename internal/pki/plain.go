package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"ritueel.id/ritueel/internal/jsonset"
)

// Plain requests: record 0024 and the part "Plain requests" of docs/reference/hand-off-contract.md.
//
// A plain request is a PKCS #10 request with no proof file beside it. The program that wrote it cannot state the limits
// of the certificate in the contract's way, so the person states them ([PlainLimits]), and they alone decide what goes
// into the certificate. From the request come the subject and the public key and nothing else. What else it asks for is
// read, held to a form that can be shown, and shown ([PlainRequest.Asks]); it is never copied.
//
// Nothing here knows whether a proof file is beside the request: that is handoff.LoadPlainRequest, which refuses to hand
// over the bytes when one is. `apply` calls this file for a delegation that allows a plain request (internal/ceremony).

// PlainSpanMonths is how long ritueel signs for one key that came in a plain request: 36 calendar months from the first
// certificate for that key (record 0024, rule 11, and record 0002, rule 15). The key is treated as one that can be
// copied.
const PlainSpanMonths = 36

// The most that a plain request may ask for. The request is hostile input and what it asks for is shown to a person, so
// a list that nobody can read is refused and not cut.
const (
	maxAskedExtensions = 32
	maxAskedNames      = 100
	maxAskedOctets     = 16 * 1024
)

// oidChallengePassword is the challenge password attribute (RFC 2985, section 5.4.1).
var oidChallengePassword = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}

// oidSubjectAltName is the subject alternative name extension (RFC 5280, section 4.2.1.6).
var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// PlainLimits are the limits that the person sets for the certificate of a plain request (record 0024, rule 3): the
// names that the service may sign for, and servers, clients or both.
//
// A limit holds only for its own kind of name (RFC 5280, section 4.2.1.10). A list with URI hosts and no DNS name would
// leave every DNS name open, so at least one DNS name is required. A list with DNS names and no URI host leaves URI names
// open, and e-mail names are always open: the page says so.
type PlainLimits struct {
	// DNS are the DNS names: each name permits itself and every name below it. At least one, each a [ValidDNSName].
	DNS []string
	// URI are the URI hosts, each a [ValidURIHost]. It may be empty.
	URI []string
	// IP are the address ranges, each in the one form of [ParseIPRange]. When it is empty, the certificate excludes
	// every IPv4 and IPv6 address.
	IP []netip.Prefix
	// Servers and Clients say what the certificates below may be used for. At least one is true.
	Servers, Clients bool
}

// check refuses limits that are not complete or not in their one form. The fault is the caller's: [ErrParams].
func (l PlainLimits) check() error {
	if len(l.DNS) == 0 {
		return fail(ErrParams, "the limits have no DNS name: without one the certificate could sign for every DNS name")
	}
	if !l.Servers && !l.Clients {
		return fail(ErrParams, "the limits name neither servers nor clients")
	}
	for i, n := range l.DNS {
		if !ValidDNSName(n) {
			return fail(ErrParams, "a DNS name of the limits is not a host name in lower case")
		}
		if slices.Contains(l.DNS[:i], n) {
			return fail(ErrParams, "a DNS name stands twice in the limits")
		}
	}
	for i, n := range l.URI {
		if !ValidURIHost(n) {
			return fail(ErrParams, "a URI host of the limits is not a host name in lower case, with or without a period before it")
		}
		if slices.Contains(l.URI[:i], n) {
			return fail(ErrParams, "a URI host stands twice in the limits")
		}
	}
	for i, p := range l.IP {
		if _, ok := ParseIPRange(p.String()); !ok {
			return fail(ErrParams, "an address range of the limits is not an IPv4 or IPv6 range with no bit set beyond its length")
		}
		if slices.Contains(l.IP[:i], p) {
			return fail(ErrParams, "an address range stands twice in the limits")
		}
	}
	return nil
}

// purposes are the key purposes of the limits, servers first.
func (l PlainLimits) purposes() []asn1.ObjectIdentifier {
	var out []asn1.ObjectIdentifier
	if l.Servers {
		out = append(out, oidServerAuth)
	}
	if l.Clients {
		out = append(out, oidClientAuth)
	}
	return out
}

// values writes the limits as the extension values of the certificate: the key usage keyCertSign and cRLSign, the name
// constraints with the names in the order of the limits (DNS names, URI hosts, ranges), and the extended key usage. The
// limits have been checked.
func (l PlainLimits) values() (requested, error) {
	var permitted [][]byte
	for _, n := range l.DNS {
		permitted = append(permitted, shortSeq(short(0x80|generalNameDNS, []byte(n))))
	}
	for _, n := range l.URI {
		permitted = append(permitted, shortSeq(short(0x80|generalNameURI, []byte(n))))
	}
	for _, p := range l.IP {
		mask := net.CIDRMask(p.Bits(), p.Addr().BitLen())
		permitted = append(permitted, shortSeq(short(0x80|generalNameIP, p.Addr().AsSlice(), mask)))
	}
	list, err := tlv(0xa0, permitted...) // permittedSubtrees [0]
	if err != nil {
		return requested{}, failWith(ErrParams, "the limits are too long to write", err)
	}
	parts := [][]byte{list}
	if len(l.IP) == 0 {
		parts = append(parts, short(0xa1, allIPv4, allIPv6)) // excludedSubtrees [1]
	}
	constraints, err := seq(parts...)
	if err != nil {
		return requested{}, failWith(ErrParams, "the limits are too long to write", err)
	}
	var purposes [][]byte
	for _, o := range l.purposes() {
		purposes = append(purposes, oid(o))
	}
	return requested{
		keyUsage:        keyUsageValue(usageKeyCertSign, usageCRLSign),
		nameConstraints: constraints,
		extKeyUsage:     shortSeq(purposes...),
	}, nil
}

// PlainAsk is one extension that a plain request asks for. It is for showing: nothing of it goes into the certificate.
type PlainAsk struct {
	// ID is the object identifier of the extension.
	ID asn1.ObjectIdentifier
	// Critical is the critical flag that the request gives it.
	Critical bool
	// Value is the DER of the value, a copy.
	Value []byte
	// Texts are what the value says, one text for each part, such as "ca", "path-length=3", "certificate-sign",
	// "server-auth", "dns:ca.example.org" and "permits-dns:example.org". Every text is printable ASCII, whatever the
	// request holds (jsonset.EscapeExact). An extension that this package does not know has no text: a screen shows
	// its object identifier and says that it is not known.
	Texts []string
}

// PlainRequest is a plain request that [ParsePlainRequest] has read. The fields are private, and a method returns copies.
type PlainRequest struct {
	req         *Request
	asks        []PlainAsk
	purposes    []asn1.ObjectIdentifier // nil when the request asks for none
	constraints *NameConstraints        // nil when the request has none
}

// ParsePlainRequest reads a plain request from its DER. Its form is the contract's ([ParseRequest]) with one difference:
// the request may have no attribute, and what its extensions ask for is not held to the profile, because it is not issued.
// The size, the version, the key (ECDSA on P-384), the signature (ecdsa-with-SHA384, by that key) and the subject have the
// same rules, by the same code. Refused besides:
//
//   - a challenge password, which is a secret, and every other attribute than one extension request;
//   - an extension that stands twice;
//   - a request that says it is not for a CA: basic constraints without cA TRUE, or a key usage without keyCertSign;
//   - basic constraints, a key usage, an extended key usage, a subject alternative name or name constraints that cannot
//     be read, because a person could not be shown what they ask for;
//   - more than 32 extensions, 100 alternative names or 16 KiB of extension values.
//
// An error wraps [ErrRequest] and [CheckOf] says the check, as for ParseRequest. Whether the request holds limits other than
// the person's is [PlainRequest.CheckLimits], which [PlainTBS] calls.
func ParsePlainRequest(der []byte) (*PlainRequest, error) {
	s, err := readSignedWith(der, readPlainAttributes)
	if err != nil {
		return nil, err
	}
	if s.nameErr != nil {
		return nil, s.nameErr
	}
	if err := checkNameText("the subject of the request", s.name, ErrRequest); err != nil {
		return nil, err
	}
	r := &PlainRequest{req: &Request{der: s.der, subject: s.subject, spki: s.spki, point: s.point, key: s.key, name: s.name, exts: s.exts}}
	if err := r.readAsks(); err != nil {
		return nil, err
	}
	return r, nil
}

// ParsePlainRequestFile reads a plain request from the content of a file, PEM or DER. A file whose first octet is 0x30,
// which starts a DER sequence and no PEM file, is DER; every other file is held to the rule of [ParseRequestFile]: one
// PEM block and nothing else. A file longer than [MaxRequestSize] is refused before it is read.
func ParsePlainRequestFile(file []byte) (*PlainRequest, error) {
	if len(file) > 0 && file[0] == tagSequence {
		return ParsePlainRequest(file)
	}
	der, err := readRequestFile(file)
	if err != nil {
		return nil, err
	}
	return ParsePlainRequest(der)
}

// readPlainAttributes reads the attributes of a plain request: none at all, or the one extension request of the contract.
// A challenge password is refused in words of its own, wherever it stands, and its value is never in an error.
func readPlainAttributes(attributes asn1.RawValue) ([]pkix.Extension, error) {
	if attributes.Class == asn1.ClassContextSpecific && attributes.Tag == 0 && attributes.IsCompound {
		if len(attributes.Bytes) == 0 {
			return nil, nil
		}
		for _, attr := range elementsOf(attributes.Bytes) {
			var typ asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(attr.Bytes, &typ); err == nil && typ.Equal(oidChallengePassword) {
				return nil, failRequest(CheckMalformed, "the request holds a challenge password: it is a secret, and a request is kept for ever")
			}
		}
	}
	return readAttributes(attributes)
}

// readAsks reads what the extensions of the request ask for.
func (r *PlainRequest) readAsks() error {
	exts := r.req.exts
	if len(exts) > maxAskedExtensions {
		return failRequest(CheckPolicy, "the request asks for more than %d extensions", maxAskedExtensions)
	}
	octets := 0
	seen := map[string]bool{}
	for _, e := range exts {
		if octets += len(e.Value); octets > maxAskedOctets {
			return failRequest(CheckPolicy, "the extensions of the request hold more than %d octets", maxAskedOctets)
		}
		id := e.Id.String()
		if seen[id] {
			return failRequest(CheckPolicy, "the request has the extension %s twice", id)
		}
		seen[id] = true
		var texts []string
		var err error
		switch {
		case e.Id.Equal(oidBasicConstraints):
			texts, err = readAskedCA(e.Value)
		case e.Id.Equal(oidKeyUsage):
			texts, err = readAskedKeyUsage(e.Value)
		case e.Id.Equal(oidExtKeyUsage):
			r.purposes, texts, err = readAskedPurposes(e.Value)
		case e.Id.Equal(oidSubjectAltName):
			texts, err = readAskedNames(e.Value)
		case e.Id.Equal(oidNameConstraints):
			var nc NameConstraints
			if nc, err = readNameConstraints(e.Value); err == nil {
				r.constraints = &nc
				texts = constraintTexts(nc)
			}
		}
		if err != nil {
			return err
		}
		r.asks = append(r.asks, PlainAsk{ID: e.Id, Critical: e.Critical, Value: e.Value, Texts: texts})
	}
	return nil
}

// readAskedCA reads basic constraints (RFC 5280, section 4.2.1.9): cA must be TRUE, and a path length is shown. The
// certificate has the path length 0 whatever the request asks for.
func readAskedCA(value []byte) ([]string, error) {
	content, err := readOne(value, asn1.TagSequence)
	parts := elementsOf(content)
	if err != nil || (len(content) > 0 && parts == nil) || len(parts) > 2 {
		return nil, failRequest(CheckPolicy, "the basic constraints of the request cannot be read (RFC 5280, 4.2.1.9)")
	}
	if len(parts) == 0 || !bytes.Equal(parts[0].FullBytes, []byte{tagBoolean, 0x01, 0xff}) {
		return nil, failRequest(CheckPolicy, "the request says that it is not for a CA: its basic constraints do not have cA TRUE")
	}
	if len(parts) == 1 {
		return []string{"ca"}, nil
	}
	var length int64
	if _, err := asn1.Unmarshal(parts[1].FullBytes, &length); err != nil || length < 0 {
		return nil, failRequest(CheckPolicy, "the basic constraints of the request cannot be read (RFC 5280, 4.2.1.9)")
	}
	return []string{"ca", "path-length=" + strconv.FormatInt(length, 10)}, nil
}

// askedUsages are the names of the nine bits of a key usage (RFC 5280, section 4.2.1.3), as they are shown.
var askedUsages = [...]string{
	"digital-signature", "content-commitment", "key-encipherment", "data-encipherment", "key-agreement",
	"certificate-sign", "crl-sign", "encipher-only", "decipher-only",
}

// readAskedKeyUsage reads a key usage. Without keyCertSign it says that the key signs no certificate, which is a request
// that is not for a CA (RFC 5280, section 4.2.1.3).
func readAskedKeyUsage(value []byte) ([]string, error) {
	var bits asn1.BitString
	if rest, err := asn1.Unmarshal(value, &bits); err != nil || len(rest) != 0 {
		return nil, failRequest(CheckPolicy, "the key usage of the request cannot be read (RFC 5280, 4.2.1.3)")
	}
	var texts []string
	for i := range bits.BitLength {
		if bits.At(i) == 0 {
			continue
		}
		if i >= len(askedUsages) {
			return nil, failRequest(CheckPolicy, "the key usage of the request has a bit that RFC 5280, section 4.2.1.3 does not name")
		}
		texts = append(texts, askedUsages[i])
	}
	if bits.At(usageKeyCertSign) == 0 {
		return nil, failRequest(CheckPolicy, "the request says that it is not for a CA: its key usage does not have keyCertSign")
	}
	return texts, nil
}

// readAskedPurposes reads an extended key usage: the purposes, and their texts. A purpose other than the two that ritueel
// knows is shown by its object identifier; CheckLimits refuses it.
func readAskedPurposes(value []byte) ([]asn1.ObjectIdentifier, []string, error) {
	var oids []asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(value, &oids); err != nil || len(rest) != 0 || len(oids) == 0 {
		return nil, nil, failRequest(CheckPolicy, "the extended key usage of the request cannot be read (RFC 5280, 4.2.1.12)")
	}
	texts := make([]string, len(oids))
	for i, o := range oids {
		switch {
		case o.Equal(oidServerAuth):
			texts[i] = "server-auth"
		case o.Equal(oidClientAuth):
			texts[i] = "client-auth"
		default:
			texts[i] = o.String()
		}
	}
	return oids, texts, nil
}

// readAskedNames reads a subject alternative name: the names of the service itself, which are shown and left out.
func readAskedNames(value []byte) ([]string, error) {
	content, err := readOne(value, asn1.TagSequence)
	names := elementsOf(content)
	if err != nil || len(names) == 0 {
		return nil, failRequest(CheckPolicy, "the alternative names of the request cannot be read (RFC 5280, 4.2.1.6)")
	}
	if len(names) > maxAskedNames {
		return nil, failRequest(CheckPolicy, "the request has more than %d alternative names", maxAskedNames)
	}
	texts := make([]string, len(names))
	for i, n := range names {
		if !generalNameTag(n) {
			return nil, failRequest(CheckPolicy, "the alternative names of the request cannot be read (RFC 5280, 4.2.1.6)")
		}
		switch n.Tag {
		case 1:
			texts[i] = "email:" + jsonset.EscapeExact(string(n.Bytes))
		case generalNameDNS:
			texts[i] = "dns:" + jsonset.EscapeExact(string(n.Bytes))
		case generalNameURI:
			texts[i] = "uri:" + jsonset.EscapeExact(string(n.Bytes))
		case generalNameIP:
			addr, ok := netip.AddrFromSlice(n.Bytes)
			if !ok {
				return nil, failRequest(CheckPolicy, "the alternative names of the request cannot be read (RFC 5280, 4.2.1.6)")
			}
			texts[i] = "ip:" + addr.String()
		default:
			texts[i] = "other-name-form:" + strconv.Itoa(n.Tag)
		}
	}
	return texts, nil
}

// constraintTexts are the texts of name constraints that have been read, so every name is a host name.
func constraintTexts(nc NameConstraints) []string {
	var texts []string
	for _, n := range nc.PermittedDNS {
		texts = append(texts, "permits-dns:"+n)
	}
	for _, n := range nc.PermittedURI {
		texts = append(texts, "permits-uri:"+n)
	}
	for _, p := range nc.PermittedIP {
		texts = append(texts, "permits-ip:"+p.String())
	}
	if nc.ExcludesAllIP {
		texts = append(texts, "excludes-every-ip")
	}
	return texts
}

// DER returns a copy of the request as it was read.
func (r *PlainRequest) DER() []byte {
	if r == nil {
		return nil
	}
	return r.req.DER()
}

// Subject returns a copy of the DER of the subject, which goes into the certificate byte for byte.
func (r *PlainRequest) Subject() []byte {
	if r == nil {
		return nil
	}
	return r.req.Subject()
}

// SubjectName returns the subject read, as [Request.SubjectName] does.
func (r *PlainRequest) SubjectName() [][]NameAttribute {
	if r == nil {
		return nil
	}
	return r.req.SubjectName()
}

// PublicKey returns a copy of the public key of the request, which signed it. Nothing says where the private key lives.
func (r *PlainRequest) PublicKey() *ecdsa.PublicKey {
	if r == nil {
		return nil
	}
	return r.req.PublicKey()
}

// Asks returns a copy of what the request asks for beside its subject and its key, in its order. None of it is issued. It
// is empty for a request with no extension.
func (r *PlainRequest) Asks() []PlainAsk {
	if r == nil {
		return nil
	}
	out := make([]PlainAsk, len(r.asks))
	for i, a := range r.asks {
		out[i] = PlainAsk{ID: slices.Clone(a.ID), Critical: a.Critical, Value: slices.Clone(a.Value), Texts: slices.Clone(a.Texts)}
	}
	return out
}

// CheckLimits refuses a request that itself holds limits other than the person set (record 0024, rule 6). A request that
// holds none passes. An extended key usage must name the same purposes, and name constraints must permit the same DNS
// names, URI hosts and ranges; the order and the critical flag do not count, and nothing may be missing or added. Whether
// the request excludes every IP address does not count either: ritueel writes that exclusion when the limits have no range,
// so the certificate is never wider than the request. Limits that are not complete are an [ErrParams].
func (r *PlainRequest) CheckLimits(l PlainLimits) error {
	if r == nil {
		return fail(ErrParams, "no request")
	}
	if err := l.check(); err != nil {
		return err
	}
	if r.purposes != nil && !sameSet(r.purposes, l.purposes(), asn1.ObjectIdentifier.Equal) {
		return failRequest(CheckPolicy, "the request asks for other key purposes than the limits of the person")
	}
	if nc := r.constraints; nc != nil {
		text := func(a, b string) bool { return a == b }
		if !sameSet(nc.PermittedDNS, l.DNS, text) || !sameSet(nc.PermittedURI, l.URI, text) ||
			!sameSet(nc.PermittedIP, l.IP, func(a, b netip.Prefix) bool { return a == b }) {
			return failRequest(CheckPolicy, "the request holds other name constraints than the limits of the person")
		}
	}
	return nil
}

// sameSet tells whether asked holds each element of set once and nothing else, in any order. set has no element twice.
func sameSet[T any](asked, set []T, equal func(a, b T) bool) bool {
	if len(asked) != len(set) {
		return false
	}
	for _, want := range set {
		if !slices.ContainsFunc(asked, func(have T) bool { return equal(have, want) }) {
			return false
		}
	}
	return true
}

// PlainParams are the parameters of the certificate for a plain request.
type PlainParams struct {
	// IntermediateParams are the request (its DER), the issuing root, the roots of the bundle, the time of the ceremony
	// and the serial, with the rules that they have for a request with a proof.
	IntermediateParams
	// Limits are the limits that the person set. They alone decide the extensions of the certificate.
	Limits PlainLimits
	// FirstSigned is the time of the first certificate that ritueel signed for this key: the CeremonyTime itself for the
	// first one, and the time in the history of the bundle for a later one. The package cannot know the history, so the
	// member is required, and the zero time is an [ErrParams].
	FirstSigned time.Time
}

// copyPlain copies the parameters that are read more than once.
func copyPlain(p PlainParams) (PlainParams, error) {
	var err error
	if p.IntermediateParams, err = copyIntermediate(p.IntermediateParams); err != nil {
		return p, err
	}
	p.Limits.DNS = slices.Clone(p.Limits.DNS)
	p.Limits.URI = slices.Clone(p.Limits.URI)
	p.Limits.IP = slices.Clone(p.Limits.IP)
	return p, nil
}

// PlainTBS returns the DER TBSCertificate for a plain request, or an error. It has the profile of [IntermediateTBS]: the
// same extensions in the same order, 13 months, no further intermediate below it. The subject and the public key are the
// request's, byte for byte. Everything else comes from the parameters and never from the request: the key usage is
// keyCertSign and cRLSign, and the name constraints and the extended key usage are the limits.
//
// The request is refused as [ParsePlainRequest] and [PlainRequest.CheckLimits] say, and as IntermediateTBS says for the key
// and the name of a root of the bundle. A request for a key whose first certificate is more than [PlainSpanMonths] months
// old is refused too, with the check [CheckPolicy]. A parameter that is wrong is an [ErrParams].
//
// Before it is returned, the body is read again with the standard library and compared with the limits member by member,
// by the function that [CheckPlainCertificate] uses for the finished certificate.
func PlainTBS(p PlainParams) ([]byte, error) {
	p, err := copyPlain(p)
	if err != nil {
		return nil, err
	}
	body, _, err := buildPlain(p)
	return body, err
}

// buildPlain is PlainTBS on parameters that are copies. It also returns the request read.
func buildPlain(p PlainParams) ([]byte, *PlainRequest, error) {
	if err := p.Limits.check(); err != nil {
		return nil, nil, err
	}
	if err := checkTime("the ceremony time", p.CeremonyTime); err != nil {
		return nil, nil, err
	}
	if err := checkTime("the time of the first certificate for this key", p.FirstSigned); err != nil {
		return nil, nil, err
	}
	if p.FirstSigned.After(p.CeremonyTime) {
		return nil, nil, fail(ErrParams, "the time of the first certificate for this key is after the ceremony time")
	}
	last, err := AddMonths(p.FirstSigned, PlainSpanMonths)
	if err != nil {
		return nil, nil, fail(ErrParams, "the last day of signing for this key is not a date that a certificate holds (the years 1 to 9999)")
	}
	values, err := p.Limits.values()
	if err != nil {
		return nil, nil, err
	}
	var plain *PlainRequest
	body, err := buildIntermediate(p.IntermediateParams, func(der []byte) (*Request, error) {
		r, err := ParsePlainRequest(der)
		if err != nil {
			return nil, err
		}
		if err := r.CheckLimits(p.Limits); err != nil {
			return nil, err
		}
		if p.CeremonyTime.After(last) {
			return nil, failRequest(CheckPolicy, "the first certificate for the key of the request is more than %d months old: make a new key", PlainSpanMonths)
		}
		plain = r
		// What the builder writes: the subject and the key of the request, and the extensions of the limits.
		issue := *r.req
		issue.asked = values
		return &issue, nil
	})
	if err != nil {
		return nil, nil, err
	}
	cert, err := parseBody(body)
	if err == nil {
		err = plainMembers(cert, p, plain)
	}
	if err != nil {
		return nil, nil, failWith(ErrRequest, "the body is not what the limits and the request give (a fault of this package)", err)
	}
	return body, plain, nil
}

// SignPlain signs the body tbs of a plain request through s and returns the signature. It is [SignIntermediate] for
// [PlainParams]: it builds the body again from the parameters, and the signer is used only when the two are the same
// bytes and its key is the key of the issuer. Every refusal comes before the key is used.
func SignPlain(rnd io.Reader, s crypto.Signer, p PlainParams, tbs []byte) ([]byte, error) {
	p, err := copyPlain(p)
	if err != nil {
		return nil, err
	}
	if tbs, err = copyBytes(tbs); err != nil {
		return nil, err
	}
	own, _, err := buildPlain(p)
	if err != nil {
		return nil, err
	}
	key, err := p384(p.IssuerKey)
	if err != nil {
		return nil, err
	}
	return signBody(rnd, s, key, own, tbs)
}

// AssemblePlain puts the signature to the body as [Assemble] does, and returns the certificate only when
// [CheckPlainCertificate] accepts it for these parameters.
func AssemblePlain(p PlainParams, tbs, signature []byte) ([]byte, error) {
	p, err := copyPlain(p)
	if err != nil {
		return nil, err
	}
	cert, err := Assemble(tbs, signature, p.IssuerKey)
	if err != nil {
		return nil, err
	}
	if err := CheckPlainCertificate(cert, p); err != nil {
		return nil, err
	}
	return cert, nil
}

// CheckPlainCertificate tells whether cert, the DER of a finished certificate, is the one that these parameters give. It
// has the standard library read the certificate and compares each member with the limits, the request and the issuer: the
// version, the algorithm, the serial, the issuer, the subject, the key, the two dates, the list of the extensions with
// their critical flags, the CA mark and the path length, the key usage, every permitted and excluded name of every kind,
// the purposes and the two key identifiers. Then it compares the body with the body that [PlainTBS] writes, and verifies
// the signature with the key of the issuer. So a fault in the writer and a certificate from another place are both found.
//
// A certificate that differs gives an [ErrSignature] whose text names the member. Parameters that no certificate can come
// from give the error of PlainTBS.
func CheckPlainCertificate(cert []byte, p PlainParams) error {
	p, err := copyPlain(p)
	if err != nil {
		return err
	}
	if cert, err = copyBytes(cert); err != nil {
		return err
	}
	body, req, err := buildPlain(p)
	if err != nil {
		return err
	}
	parsed, err := x509.ParseCertificate(cert)
	if err != nil {
		return failWith(ErrSignature, "the certificate does not parse", err)
	}
	if err := plainMembers(parsed, p, req); err != nil {
		return failWith(ErrSignature, "the certificate is not what the limits and the request give", err)
	}
	if !bytes.Equal(parsed.RawTBSCertificate, body) {
		return fail(ErrSignature, "the body of the certificate is not the body that the limits and the request give")
	}
	issuer, err := p384(p.IssuerKey)
	if err != nil {
		return err
	}
	if err := checkSignatureForm(parsed.Signature); err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(issuer, TBSDigest(parsed.RawTBSCertificate), parsed.Signature) {
		return fail(ErrSignature, "the signature of the certificate does not verify with the key of the issuer")
	}
	return nil
}

// plainMembers compares a certificate, as the standard library reads it, with the parameters and the request, member by
// member. It uses nothing of the writer but the constants of the profile. The error says which member differs.
func plainMembers(c *x509.Certificate, p PlainParams, req *PlainRequest) error {
	_, issuerPoint, err := spki(p.IssuerKey)
	if err != nil {
		return err
	}
	notAfter, err := AddMonths(p.CeremonyTime, IntermediateValidityMonths)
	if err != nil {
		return err
	}
	l := p.Limits
	for _, m := range []struct {
		name string
		same bool
	}{
		{"the version", c.Version == 3},
		{"the signature algorithm", c.SignatureAlgorithm == x509.ECDSAWithSHA384},
		{"the serial", c.SerialNumber != nil && c.SerialNumber.Cmp(p.Serial) == 0},
		{"the issuer", bytes.Equal(c.RawIssuer, p.IssuerSubject)},
		{"the subject", bytes.Equal(c.RawSubject, req.req.subject)},
		{"the public key", bytes.Equal(c.RawSubjectPublicKeyInfo, req.req.spki)},
		{"the start of the validity", c.NotBefore.Equal(p.CeremonyTime)},
		{"the end of the validity", c.NotAfter.Equal(notAfter)},
		{"the list of extensions", plainExtensions(c.Extensions)},
		{"the CA mark", c.BasicConstraintsValid && c.IsCA},
		{"the path length", c.MaxPathLen == 0 && c.MaxPathLenZero},
		{"the key usage", c.KeyUsage == x509.KeyUsageCertSign|x509.KeyUsageCRLSign},
		{"the permitted DNS names", slices.Equal(c.PermittedDNSDomains, l.DNS)},
		{"the permitted URI hosts", slices.Equal(c.PermittedURIDomains, l.URI)},
		{"the permitted address ranges", sameRanges(c.PermittedIPRanges, l.IP)},
		{"the excluded address ranges", sameRanges(c.ExcludedIPRanges, l.excluded())},
		{"a name constraint of another kind", len(c.PermittedEmailAddresses) == 0 && len(c.ExcludedEmailAddresses) == 0 &&
			len(c.ExcludedDNSDomains) == 0 && len(c.ExcludedURIDomains) == 0},
		{"the key purposes", slices.Equal(c.ExtKeyUsage, l.usages()) && len(c.UnknownExtKeyUsage) == 0},
		{"the subject key identifier", bytes.Equal(c.SubjectKeyId, keyIdentifier(req.req.point))},
		{"the authority key identifier", bytes.Equal(c.AuthorityKeyId, keyIdentifier(issuerPoint))},
		{"a critical extension that the standard library does not read", len(c.UnhandledCriticalExtensions) == 0},
	} {
		if !m.same {
			return errors.New(m.name + " is not the one that was set")
		}
	}
	return nil
}

// plainExtensions tells whether the extensions are the six of the profile, each once, in its order and with its critical
// flags. So there is no alternative name, no policy and no address for a revocation list.
func plainExtensions(exts []pkix.Extension) bool {
	want := []struct {
		id       asn1.ObjectIdentifier
		critical bool
	}{
		{oidBasicConstraints, true}, {oidKeyUsage, true}, {oidNameConstraints, true},
		{oidExtKeyUsage, false}, {oidSubjectKeyID, false}, {oidAuthorityKeyID, false},
	}
	if len(exts) != len(want) {
		return false
	}
	for i, w := range want {
		if !exts[i].Id.Equal(w.id) || exts[i].Critical != w.critical {
			return false
		}
	}
	return true
}

// excluded are the ranges that the certificate excludes: every address, when the limits have no range, and none otherwise.
func (l PlainLimits) excluded() []netip.Prefix {
	if len(l.IP) > 0 {
		return nil
	}
	return []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
}

// usages are the purposes of the limits as the standard library names them.
func (l PlainLimits) usages() []x509.ExtKeyUsage {
	var out []x509.ExtKeyUsage
	if l.Servers {
		out = append(out, x509.ExtKeyUsageServerAuth)
	}
	if l.Clients {
		out = append(out, x509.ExtKeyUsageClientAuth)
	}
	return out
}

// sameRanges compares ranges as the standard library reads them from a certificate with ranges of the limits, in order.
func sameRanges(have []*net.IPNet, want []netip.Prefix) bool {
	return slices.EqualFunc(have, want, func(n *net.IPNet, w netip.Prefix) bool {
		addr, ok := netip.AddrFromSlice(n.IP)
		ones, size := n.Mask.Size()
		return ok && size == addr.BitLen() && netip.PrefixFrom(addr, ones) == w
	})
}
