package wanted_test

import (
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

// The two members of a delegation for a request without a proof: docs/reference/bundle.md, "A delegation file".

const plainDelegation = "version: 1\ntype: x509-intermediate\nroot: acme-tls\npermitted_dns_names: [example.org]\nplain_request: true\ncertificates_for: servers\n"

func TestADelegationSaysThatAPlainRequestIsTaken(t *testing.T) {
	for _, purposes := range []string{wanted.ForServers, wanted.ForClients, wanted.ForBoth} {
		d := mustDelegation(t, "example", replaceOnce(t, plainDelegation, "certificates_for: servers", "certificates_for: "+purposes))
		if !d.PlainRequest || d.CertificatesFor != purposes {
			t.Errorf("%s: %+v", purposes, d)
		}
	}
	// false says what an absent member says
	for _, text := range []string{goodX509Delegation, goodX509Delegation + "plain_request: false\n"} {
		if d := mustDelegation(t, "example", text); d.PlainRequest || d.CertificatesFor != "" {
			t.Errorf("%+v", d)
		}
	}
}

func TestADelegationForAPlainRequestIsHeldToItsRules(t *testing.T) {
	without := func(line string) string { return replaceOnce(t, plainDelegation, line, "") }
	for name, c := range map[string]struct {
		text  string
		words []string
	}{
		"no purposes":             {without("certificates_for: servers\n"), []string{"certificates_for", "plain_request"}},
		"purposes alone":          {without("plain_request: true\n"), []string{"certificates_for", "plain_request: true"}},
		"purposes with a proof":   {replaceOnce(t, plainDelegation, "plain_request: true", "plain_request: false"), []string{"certificates_for", "plain_request: true"}},
		"no DNS name":             {replaceOnce(t, plainDelegation, "permitted_dns_names", "permitted_uri_hosts"), []string{"permitted_dns_names", "plain_request"}},
		"an empty list of names":  {replaceOnce(t, plainDelegation, "[example.org]", "[]") + "permitted_uri_hosts: [example.org]\n", []string{"permitted_dns_names", "plain_request"}},
		"another purpose":         {replaceOnce(t, plainDelegation, "for: servers", "for: mail"), []string{"certificates_for"}},
		"a purpose in capitals":   {replaceOnce(t, plainDelegation, "for: servers", "for: Servers"), []string{"certificates_for"}},
		"a list of purposes":      {replaceOnce(t, plainDelegation, "for: servers", "for: [servers, clients]"), []string{"certificates_for"}},
		"no truth value":          {replaceOnce(t, plainDelegation, "plain_request: true", "plain_request: yes"), []string{"plain_request", "true or false"}},
		"a truth value in quotes": {replaceOnce(t, plainDelegation, "plain_request: true", `plain_request: "true"`), []string{"plain_request", "true or false"}},
	} {
		t.Run(name, func(t *testing.T) { _ = refuseDelegation(t, c.text, -1, c.words...) })
	}
}

// An OpenPGP subkey and an SSH CA key always need their proof (record 0024, rule 2).
func TestOnlyAnIntermediateTakesAPlainRequest(t *testing.T) {
	for name, text := range map[string]string{"openpgp": goodOpenPGPDelegation, "ssh": goodSSHDelegation} {
		for _, line := range []string{"plain_request: true", "plain_request: false", "certificates_for: both"} {
			t.Run(name+" "+line, func(t *testing.T) {
				_ = refuseDelegation(t, text+line+"\n", -1, "is not a member of a delegation of the type")
			})
		}
	}
}
