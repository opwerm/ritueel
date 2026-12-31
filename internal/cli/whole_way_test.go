//go:build linux

package cli

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTheWholeWayOfAnIntermediate is the middle of a run with the real programs (tools/plainrequests/whole.sh): it signs the plain requests
// that another program made, with a company's root on two simulated root cards and test keys, and leaves the answers for that program to install.
// It does nothing unless the script names the folder.
//
// The folder holds requests/NAME.csr.pem. The test writes answers/NAME.cert.pem, root.pem and ritueel.log beside it.
func TestTheWholeWayOfAnIntermediate(t *testing.T) {
	dir := os.Getenv("RITUEEL_WHOLE_WAY")
	if dir == "" {
		t.Skip("only tools/plainrequests/whole.sh runs this")
	}
	found, err := filepath.Glob(filepath.Join(dir, "requests", "*.csr.pem"))
	if err != nil || len(found) == 0 {
		t.Fatalf("no request in %s: %v", dir, err)
	}
	read := func(path string) []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(path string, data []byte) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	k := coNew(t)
	path, digest := k.plan()
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	// The other program uses the clock of this computer, so the root signs at that time.
	if now := time.Now().UTC(); now.After(k.m.k.c.now) {
		k.m.k.c.now = now.Add(-time.Minute)
	}

	log := &strings.Builder{}
	sign := func(name string) string {
		saved, sum := k.plan()
		// The two roots sign in turns, and each simulated card has its own PIN. The plan says which card signs.
		words := read(filepath.Join(k.dir, filepath.FromSlash(saved)))
		pin := rcaPIN
		if strings.Contains(string(words), `"card": "root-b"`) || strings.Contains(string(words), `"card":"root-b"`) {
			pin = mkbPIN
		}
		r := k.do(crTerm(pin), "apply", saved, "--confirm", sum)
		log.WriteString("== " + name + ": ritueel apply\n" + r.stderr + r.stdout)
		write(filepath.Join(dir, "ritueel.log"), []byte(log.String()))
		if r.code != ExitOK {
			t.Fatalf("%s: (%d, %q, %q)", name, int(r.code), r.stdout, r.stderr)
		}
		write(filepath.Join(dir, "answers", name+".cert.pem"), read(filepath.Join(k.dir, "requests", name, name+".cert.pem")))
		k.m.k.c.now = k.m.k.c.now.Add(time.Second)
		return r.stderr + r.stdout
	}
	trust := func() {
		roots, err := filepath.Glob(filepath.Join(k.dir, "trust", "*", "*.pem"))
		if err != nil || len(roots) == 0 {
			t.Fatalf("no certificate in the trust sets: %v", err)
		}
		log.WriteString("== files of the trust sets\n")
		for _, p := range roots {
			rel, _ := filepath.Rel(k.dir, p)
			log.WriteString(rel + "\n")
			write(filepath.Join(dir, "trust", strings.ReplaceAll(rel, "/", "_")), read(p))
		}
	}
	for _, request := range found {
		name := strings.TrimSuffix(filepath.Base(request), ".csr.pem")
		write(filepath.Join(k.dir, "requests", name, name+".csr.pem"), read(request))
		coEdit(t, k.dir, "want/delegations/"+name+".yaml", "", "version: 1\ntype: x509-intermediate\nroot: x509\nplain_request: true\n"+
			"certificates_for: servers\npermitted_dns_names: [example.org]\npermitted_ip_ranges: [192.0.2.0/24]\n")
		sign(name)
	}
	trust()

	// The programs install these answers. Then the script brings a new request over the same key as NAME in requests-renewal, and says so.
	write(filepath.Join(dir, "answered"), nil)
	for end := time.Now().Add(15 * time.Minute); ; time.Sleep(time.Second) {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil || time.Now().After(end) {
			t.Fatal("the script did not bring the requests of the renewals")
		}
		if _, err := os.Stat(filepath.Join(dir, "renewals.ready")); err == nil {
			break
		}
	}
	renewals, err := filepath.Glob(filepath.Join(dir, "requests-renewal", "*.csr.pem"))
	if err != nil || len(renewals) == 0 {
		t.Fatalf("no request of a renewal: %v", err)
	}
	if now := time.Now().UTC(); now.After(k.m.k.c.now) {
		k.m.k.c.now = now.Add(-time.Minute)
	}
	for _, request := range renewals {
		name := strings.TrimSuffix(filepath.Base(request), ".csr.pem") + "-renewed"
		write(filepath.Join(k.dir, "requests", name, name+".csr.pem"), read(request))
		if said := sign(name); !strings.Contains(said, "this renews an intermediate") {
			t.Fatalf("%s is not signed as a renewal:\n%s", name, said)
		}
	}
	trust()
	h := k.do(nil, "check", "history")
	log.WriteString("== ritueel check history\n" + h.stdout + h.stderr)
	write(filepath.Join(dir, "ritueel.log"), []byte(log.String()))
	if h.code != ExitOK {
		t.Fatalf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// TestTheLeavesOfTheWholeWay is the check with Go of the certificates for addresses that the real programs made below the intermediates:
// PREFIX-NAME.chain.pem holds the certificate and its intermediate, PREFIX-NAME.root.pem the root. Those of the prefix inside are for an
// address inside the range of the intermediate and are accepted, those of the prefix outside are refused for that address.
func TestTheLeavesOfTheWholeWay(t *testing.T) {
	dir := os.Getenv("RITUEEL_WHOLE_WAY_LEAVES")
	if dir == "" {
		t.Skip("only tools/plainrequests/whole.sh runs this")
	}
	chains, err := filepath.Glob(filepath.Join(dir, "*.chain.pem"))
	if err != nil || len(chains) == 0 {
		t.Fatalf("no certificate in %s: %v", dir, err)
	}
	certs := func(path string) []*x509.Certificate {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var out []*x509.Certificate
		for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, c)
		}
		return out
	}
	for _, chain := range chains {
		name := strings.TrimSuffix(filepath.Base(chain), ".chain.pem")
		of := certs(chain)
		opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), DNSName: "192.0.2.7"}
		outside := strings.HasPrefix(name, "outside-")
		if outside {
			opts.DNSName = "198.51.100.7"
		}
		for _, c := range certs(filepath.Join(dir, name+".root.pem")) {
			opts.Roots.AddCert(c)
		}
		for _, c := range of[1:] {
			opts.Intermediates.AddCert(c)
		}
		_, err := of[0].Verify(opts)
		var invalid x509.CertificateInvalidError
		switch {
		case outside && (!errors.As(err, &invalid) || invalid.Reason != x509.CANotAuthorizedForThisName):
			t.Errorf("%s: Go does not refuse the address: %v", name, err)
		case !outside && err != nil:
			t.Errorf("%s: %v", name, err)
		default:
			t.Logf("%s, address %s: %v", name, opts.DNSName, err)
		}
	}
}
