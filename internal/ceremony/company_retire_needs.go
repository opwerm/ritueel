package ceremony

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file reads what depends on one root key of a company (docs/reference/transitions.md, "Retiring a root key"). It
// decides nothing: internal/keyend does. What it cannot read or does not know is given on as not known, and holds the key.

// CompanyDeclared is a delegation that the wanted files declare: its name and its type.
type CompanyDeclared struct{ Name, Type string }

// CompanyAnswer is a certificate that a completed ceremony gave as the answer to a request.
type CompanyAnswer struct {
	// Delegation is the name of the delegation that the request was for, and Path the path of the file.
	Delegation, Path string
	// Certificate is the file: one certificate in PEM.
	Certificate []byte
}

// companySet is the newest trust set, seen from the key that ends.
type companySet struct {
	*companyOld
	// roots are the certificates of the active keys and crls their CRLs, by label.
	roots map[string]*x509.Certificate
	crls  map[string]*pki.CRL
	// strange are the names of the files that this program does not know or cannot read.
	strange []string
}

// readCompanySet reads the files of the newest trust set, by their name in it.
func readCompanySet(in CompanyRetireIn) (*companySet, error) {
	old, err := readCompanyOld(CompanyRenewIn{Name: in.Name, Address: in.Address, Test: in.Test, CertificateOnly: in.CertificateOnly, Label: in.Label,
		PreviousList: in.Previous[trustset.RootListFile], PreviousCABundle: in.Previous[trustset.CABundleFile],
		PreviousKeyring: in.Previous[trustset.KeyringFile]})
	if err != nil {
		return nil, err
	}
	if len(in.Previous[trustset.RootListJWSFile]) == 0 {
		return nil, ownf("the previous trust set has no %s", trustset.RootListJWSFile)
	}
	s := &companySet{companyOld: old, roots: map[string]*x509.Certificate{}, crls: map[string]*pki.CRL{}}
	for i, r := range old.list.Roots {
		if s.roots[r.Label], err = x509.ParseCertificate(old.certs[i]); err != nil {
			return nil, ownErr(err, "the previous certificate of %s does not parse", r.Label)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(in.Previous)) {
		if !slices.Contains(companySetNames(in.CertificateOnly), name) && !s.readMore(name, in.Previous[name]) {
			s.strange = append(s.strange, name)
		}
	}
	return s, nil
}

// readMore takes a file beside those of every set: a CRL or a vouch of active keys. It is false for any other.
func (s *companySet) readMore(name string, data []byte) bool {
	for by, root := range s.roots {
		if name == crlFileName(by) {
			crl, err := pki.ReadCRL(data, root.Raw)
			if err != nil {
				return false
			}
			s.crls[by] = crl
			return true
		}
	}
	label, by, ok := files.VouchLabels(name)
	target, root := s.roots[label], s.roots[by]
	if !ok || target == nil || root == nil || len(data) == 0 {
		return false
	}
	if _, cross, _ := companyVouchNames(label, by); name != cross {
		return !s.certificateOnly()
	}
	_, err := pki.ReadCross(data, root.Raw, target.Raw)
	return err == nil
}

// issued is one certificate of an answer that is not revoked and has not ended.
type issued struct {
	answer CompanyAnswer
	by     string
	cert   *x509.Certificate
}

// needs lists what depends on the key: each declared delegation, each certificate of this key that still counts, also one
// that no wanted file declares any more, and each file of the trust set that this program does not know.
func (s *companySet) needs(in CompanyRetireIn) []keyend.Need {
	var out []keyend.Need
	for _, name := range s.strange {
		out = append(out, keyend.Need{Kind: keyend.NeedTrustFile, Object: name, Unknown: "this version cannot read this file of the trust set"})
	}
	var live []issued
	for _, a := range in.Answers {
		i, why := s.issuer(a, in.Time)
		switch {
		case why != "":
			out = append(out, keyend.Need{Kind: keyend.NeedIntermediate, Object: a.Path, Unknown: why,
				Do: "Run ritueel check history, and repair this file from a backup of the bundle."})
		case i != nil:
			live = append(live, *i)
		}
	}
	declared := map[string]bool{}
	for _, d := range in.Declared {
		switch d.Type {
		case keyend.NeedIntermediate:
			declared[d.Name] = true
			if !slices.ContainsFunc(live, func(i issued) bool { return i.answer.Delegation == d.Name && i.by == in.Label }) {
				out = append(out, s.need(d.Name, nil, live, in))
			}
		case keyend.NeedSubkey, keyend.NeedSSH:
			out = append(out, keyend.Need{Kind: d.Type, Object: delegationObject(d.Name), Unknown: "this version cannot see which root keys carry it",
				Do: "Keep this root key until a version of ritueel can judge this delegation."})
		default:
			out = append(out, keyend.Need{Kind: d.Type, Object: delegationObject(d.Name)})
		}
	}
	// What another key must carry on is a key of a delegation, however many certificates it has.
	own := slices.DeleteFunc(slices.Clone(live), func(i issued) bool { return i.by != in.Label })
	last := func(of []issued) (end time.Time) {
		for _, i := range of {
			if i.cert.NotAfter.After(end) {
				end = i.cert.NotAfter
			}
		}
		return end
	}
	for at, i := range own {
		same := func(o issued) bool {
			return o.answer.Delegation == i.answer.Delegation && bytes.Equal(o.cert.RawSubjectPublicKeyInfo, i.cert.RawSubjectPublicKeyInfo)
		}
		if slices.ContainsFunc(own[:at], same) {
			continue
		}
		all := slices.DeleteFunc(slices.Clone(own), func(o issued) bool { return !same(o) })
		n := s.need(i.answer.Delegation, i.cert, live, in)
		n.Given, n.GivenUntil = len(all), last(all)
		if name := i.answer.Delegation; !declared[name] {
			ofName := slices.DeleteFunc(slices.Clone(own), func(o issued) bool { return o.answer.Delegation != name })
			n.Do = fmt.Sprintf("No wanted file asks for it any more. Write %s/%s.yaml again first, then bring a new request over the same key and let another active root key sign it. Or wait until %s, when the last certificate for it ends.",
				wanted.DelegationsDir, name, last(ofName).UTC().Format(time.DateOnly))
		}
		out = append(out, n)
	}
	return out
}

func delegationObject(name string) string { return "delegations/" + name }

// issuer reads the certificate of an answer. It is nil when the certificate counts no more, or is of no active root key.
// why says that it cannot be read, or names an active key that did not sign it.
func (s *companySet) issuer(a CompanyAnswer, now time.Time) (i *issued, why string) {
	block, rest := pem.Decode(a.Certificate)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "it is not one certificate"
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, "it is not one certificate"
	}
	for _, label := range slices.Sorted(maps.Keys(s.roots)) {
		root := s.roots[label]
		if !bytes.Equal(cert.RawIssuer, root.RawSubject) {
			continue
		}
		switch {
		case cert.CheckSignatureFrom(root) != nil:
			return nil, "it names the root key " + label + ", which did not sign it"
		case !cert.NotAfter.After(now) || s.revoked(label, cert.SerialNumber):
			return nil, ""
		}
		return &issued{answer: a, by: label, cert: cert}, ""
	}
	return nil, ""
}

func (s *companySet) revoked(label string, serial *big.Int) bool {
	crl := s.crls[label]
	return crl != nil && slices.ContainsFunc(crl.Entries, func(e pki.CRLEntry) bool { return e.Serial.Cmp(serial) == 0 })
}

// need says which other key carries the delegation the longest: over the key of cert, or over any key when cert is nil,
// for a delegation that the key which ends never signed.
func (s *companySet) need(name string, cert *x509.Certificate, live []issued, in CompanyRetireIn) keyend.Need {
	n := keyend.Need{Kind: keyend.NeedIntermediate, Object: delegationObject(name)}
	for _, i := range live {
		same := i.answer.Delegation == name
		if cert != nil {
			same = bytes.Equal(i.cert.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo)
		}
		if same && i.by != in.Label && i.cert.NotAfter.After(n.Until) {
			n.By, n.Until, n.Serial = i.by, i.cert.NotAfter, i.cert.SerialNumber.Text(16)
		}
	}
	return n
}

// JudgeCompanyRetire answers whether the key of the label may end at the ceremony time, with every reason that holds it.
// It asks no key. [RetireCompanyKey] asks it again, so no caller goes around it. An error means that the newest trust set
// cannot be read at all, and is never a yes.
func JudgeCompanyRetire(in CompanyRetireIn) (keyend.Answer, error) {
	s, err := readCompanySet(in)
	if err != nil {
		return keyend.Answer{}, err
	}
	return s.judge(in)
}

func (s *companySet) judge(in CompanyRetireIn) (keyend.Answer, error) {
	q := keyend.Question{Key: in.Label, ReplacedBy: in.ReplacedBy, Until: in.OverlapUntil, RetireOn: in.RetireOn, Reason: in.Reason,
		Needs: s.needs(in), NeedsRead: in.NeedsRead, CertificateRoot: true, Now: in.Time}
	for i, r := range s.list.Roots {
		why, err := s.silent(i, r, in.Time)
		if err != nil {
			return keyend.Answer{}, err
		}
		q.Active = append(q.Active, keyend.Key{Label: r.Label, Signs: why == "", Why: why})
	}
	return keyend.Judge(q), nil
}

// silent says why the key at the place i cannot sign the next root list, or "".
func (s *companySet) silent(i int, r rootlist.Root, now time.Time) (string, error) {
	switch {
	case !now.Before(s.list.ExpiresAt):
		return "the root list has ended", nil
	case !now.Before(s.roots[r.Label].NotAfter):
		return "its certificate has ended", nil
	case s.certificateOnly():
		return "", nil
	}
	end, err := primaryEnd(s.keys[i], s.primaries[i].Created())
	if err != nil || now.Before(end) {
		return "", err
	}
	return "its OpenPGP primary has ended", nil
}

// CompanyRetireRefused is the error of a root key that may not end now. Its text names every reason and what to do.
type CompanyRetireRefused struct {
	Label  string
	Answer keyend.Answer
}

func (e *CompanyRetireRefused) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "root key %s does not end now", e.Label)
	for _, o := range e.Answer.Obstacles {
		// The name of a file is bytes of the bundle.
		fmt.Fprintf(&b, "\n  %s: %s %s", o.Code, jsonset.Escape(o.Why), o.Do)
	}
	return b.String()
}
