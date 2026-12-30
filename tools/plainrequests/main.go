// Command plainrequests writes the manifest of testdata/hand-off/plain/real: what each real request holds, member by
// member. record.sh makes the requests with the real programs and then calls it. Nothing else calls it.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type manifest struct {
	About string     `json:"about"`
	Cases []caseInfo `json:"cases"`
}

type caseInfo struct {
	ID      string  `json:"id"`
	Request string  `json:"request"`
	Program string  `json:"program"`
	Version string  `json:"version"`
	Day     string  `json:"day"`
	MadeBy  string  `json:"made_by"`
	Limits  limits  `json:"limits"`
	Expect  string  `json:"expect"`
	Reason  string  `json:"reason,omitempty"`
	Members members `json:"members"`
}

type limits struct {
	DNS     []string `json:"dns"`
	URI     []string `json:"uri"`
	IP      []string `json:"ip"`
	Servers bool     `json:"servers"`
	Clients bool     `json:"clients"`
}

// members is all that a PKCS #10 request holds (RFC 2986, section 4).
type members struct {
	FinalLineEnd bool        `json:"final_line_end"`
	Version      int         `json:"version"`
	Subject      []attribute `json:"subject"`
	Key          string      `json:"key"`
	Signature    string      `json:"signature"`
	// Attributes are the identifiers of the attributes of the request, in their order.
	Attributes []string    `json:"attributes"`
	Extensions []extension `json:"extensions"`
}

type attribute struct {
	Type   string `json:"type"`
	String string `json:"string"`
	Value  string `json:"value"`
}

type extension struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Critical bool   `json:"critical"`
	// Value is the DER of the value, in hexadecimal.
	Value string `json:"value"`
}

var names = map[string]string{
	"2.5.29.15": "key usage", "2.5.29.17": "subject alternative name", "2.5.29.19": "basic constraints",
	"2.5.29.30": "name constraints", "2.5.29.37": "extended key usage", "2.5.29.14": "subject key identifier",
}

var stringTypes = map[int]string{asn1.TagUTF8String: "UTF8String", asn1.TagPrintableString: "PrintableString", asn1.TagIA5String: "IA5String"}

// describe reads a request file of one PEM block. Its signature must be right.
func describe(file []byte) (members, error) {
	block, rest := pem.Decode(file)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) != 0 || !bytes.HasPrefix(file, []byte("-----BEGIN ")) {
		return members{}, errors.New("not a file of one certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return members{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return members{}, err
	}
	m := members{
		FinalLineEnd: bytes.HasSuffix(file, []byte("\n")),
		Version:      csr.Version,
		Signature:    csr.SignatureAlgorithm.String(),
		Attributes:   []string{},
		Extensions:   []extension{},
		Subject:      []attribute{},
	}
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		m.Key = "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		m.Key = fmt.Sprintf("RSA %d", k.N.BitLen())
	default:
		m.Key = csr.PublicKeyAlgorithm.String()
	}
	var sets []asn1.RawValue
	if _, err := asn1.Unmarshal(csr.RawSubject, &sets); err != nil {
		return members{}, err
	}
	for _, set := range sets {
		var a struct {
			Type  asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		if _, err := asn1.Unmarshal(set.Bytes, &a); err != nil {
			return members{}, err
		}
		kind, known := stringTypes[a.Value.Tag]
		if !known {
			kind = fmt.Sprintf("tag %d", a.Value.Tag)
		}
		m.Subject = append(m.Subject, attribute{Type: a.Type.String(), String: kind, Value: string(a.Value.Bytes)})
	}
	var info struct {
		Version    int
		Subject    asn1.RawValue
		Key        asn1.RawValue
		Attributes asn1.RawValue `asn1:"optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(csr.RawTBSCertificateRequest, &info); err != nil {
		return members{}, err
	}
	for left := info.Attributes.Bytes; len(left) > 0; {
		var a struct {
			Type   asn1.ObjectIdentifier
			Values asn1.RawValue
		}
		if left, err = asn1.Unmarshal(left, &a); err != nil {
			return members{}, err
		}
		m.Attributes = append(m.Attributes, a.Type.String())
	}
	for _, e := range csr.Extensions {
		m.Extensions = append(m.Extensions, extension{ID: e.Id.String(), Name: names[e.Id.String()], Critical: e.Critical, Value: hex.EncodeToString(e.Value)})
	}
	return m, nil
}

// The limits that a person would set for each case, and what ritueel then does (record 0024, rules 3 to 7).
func example(servers, clients bool) limits {
	return limits{DNS: []string{"example.org"}, URI: []string{}, IP: []string{}, Servers: servers, Clients: clients}
}

var table = []struct {
	id, program, reason string
	limits              limits
}{
	{"openbao-guide", "OpenBao", "", example(true, false)},
	{"openbao-basic-constraints", "OpenBao", "", example(true, false)},
	{"openbao-names", "OpenBao", "", example(true, false)},
	{"openbao-default-type", "OpenBao", "key-type", example(true, false)},
	{"cert-manager-p384", "cert-manager", "", example(true, false)},
	{"cert-manager-usages", "cert-manager", "", example(true, true)},
	{"cert-manager-names", "cert-manager", "", example(true, false)},
	{"cert-manager-name-constraints", "cert-manager", "", example(true, false)},
	{"cert-manager-default-key", "cert-manager", "key-type", example(true, false)},
}

// write reads made/<id>.made-by and made/<id>.version of each case, and the request beside the manifest.
func write(dir, made, day string) error {
	m := manifest{About: "Plain requests as the real programs made them (tools/plainrequests/record.sh). Public material; every private key stayed in a program that was thrown away."}
	line := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(made, name))
		return strings.TrimSpace(string(b)), err
	}
	for _, t := range table {
		request := t.id + ".csr.pem"
		file, err := os.ReadFile(filepath.Join(dir, request))
		if err != nil {
			return err
		}
		got, err := describe(file)
		if err != nil {
			return fmt.Errorf("%s: %w", request, err)
		}
		c := caseInfo{ID: t.id, Request: request, Program: t.program, Day: day, Limits: t.limits, Expect: "signed", Reason: t.reason, Members: got}
		if t.reason != "" {
			c.Expect = "refused"
		}
		if c.MadeBy, err = line(t.id + ".made-by"); err != nil {
			return err
		}
		if c.Version, err = line(t.id + ".version"); err != nil {
			return err
		}
		m.Cases = append(m.Cases, c)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), out.Bytes(), 0o644)
}

func main() {
	dir := flag.String("dir", "", "the folder of the requests")
	made := flag.String("made", "", "the folder that says how each request was made")
	day := flag.String("day", "", "the day of the run")
	flag.Parse()
	if err := write(*dir, *made, *day); err != nil {
		fmt.Fprintln(os.Stderr, "plainrequests:", err)
		os.Exit(1)
	}
}
