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

// With a plain request the ranges are the limits that the person sets, so they have one written form (pki.CheckIPRanges). A
// delegation for requests with a proof lists what a request may name, and stays as 0.2.0 reads it.
func TestTheRangesOfAPlainRequestHaveOneForm(t *testing.T) {
	ranges := func(list string) string { return plainDelegation + "permitted_ip_ranges: " + list + "\n" }
	d := mustDelegation(t, "example", ranges(`[192.0.2.0/24, "2001:db8::/32"]`))
	if len(d.PermittedIPRanges) != 2 {
		t.Errorf("%v", d.PermittedIPRanges)
	}
	for name, c := range map[string]struct {
		list  string
		words []string
	}{
		"every IPv4 address": {`[0.0.0.0/0]`, []string{"permitted_ip_ranges entry 1", "every address"}},
		"every IPv6 address": {`[192.0.2.0/24, "::/0"]`, []string{"permitted_ip_ranges entry 2", "every address"}},
		"out of order":       {`["2001:db8::/32", 192.0.2.0/24]`, []string{"permitted_ip_ranges entry 2", "out of order"}},
		"inside another":     {`[192.0.2.0/24, 192.0.2.128/25]`, []string{"permitted_ip_ranges entry 2", "inside another"}},
		"too many": {"[10.0.0.0/16, 10.1.0.0/16, 10.2.0.0/16, 10.3.0.0/16, 10.4.0.0/16, 10.5.0.0/16, 10.6.0.0/16, 10.7.0.0/16, 10.8.0.0/16, " +
			"10.9.0.0/16, 10.10.0.0/16, 10.11.0.0/16, 10.12.0.0/16, 10.13.0.0/16, 10.14.0.0/16, 10.15.0.0/16, 10.16.0.0/16]", []string{"permitted_ip_ranges", "more than 16"}},
	} {
		t.Run(name, func(t *testing.T) { _ = refuseDelegation(t, ranges(c.list), -1, c.words...) })
	}
	proof := "version: 1\ntype: x509-intermediate\nroot: acme-tls\npermitted_dns_names: [example.org]\n"
	mustDelegation(t, "example", proof+`permitted_ip_ranges: ["2001:db8::/32", 192.0.2.128/25, 192.0.2.0/24]`+"\n")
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
