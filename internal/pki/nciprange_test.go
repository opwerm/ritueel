package pki_test

import (
	"encoding/pem"
	"net"
	"net/netip"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/testrepo"
)

// The permitted IP ranges of a request: the form of a range in a delegation file and in a request, the
// shapes a request may have, and what an intermediate that permits one family does to the other.

func TestParseIPRangeReadsOnlyTheOneForm(t *testing.T) {
	for _, s := range []string{"192.0.2.0/24", "0.0.0.0/0", "192.0.2.1/32", "2001:db8::/32", "::/0", "2001:db8::1/128"} {
		p, ok := pki.ParseIPRange(s)
		if !ok || p.String() != s {
			t.Errorf("ParseIPRange(%q) = %v, %v; want it read", s, p, ok)
		}
	}
	for _, s := range []string{
		"", "192.0.2.0", "2001:db8::", "192.0.2.1/24", "2001:db8::1/32", "192.0.2.0/33", "2001:db8::/129",
		"192.0.2.0/024", "192.0.2.0/+24", "192.000.2.0/24", " 192.0.2.0/24", "192.0.2.0/24 ",
		"2001:DB8::/32", "2001:0db8::/32", "2001:db8:0:0::/64", "::ffff:192.0.2.0/120", "::ffff:c000:200/120",
		"fe80::%eth0/64", "192.0.2.0/255.255.255.0", "example.org",
	} {
		if p, ok := pki.ParseIPRange(s); ok {
			t.Errorf("ParseIPRange(%q) = %v, want it refused", s, p)
		}
	}
}

// iPAddress is the DER of the base of an IP subtree: the address and then the mask.
func iPAddress(addr, mask net.IP) []byte {
	if v4 := addr.To4(); v4 != nil && len(mask) == net.IPv4len {
		addr = v4
	}
	return tlv(0x87, append(slices.Clone([]byte(addr)), mask...))
}

func TestTheShapesOfARequestWithPermittedIPRanges(t *testing.T) {
	v4 := iPAddress(net.ParseIP("192.0.2.0"), net.IP(net.CIDRMask(24, 32)))
	v6 := iPAddress(net.ParseIP("2001:db8::"), net.IP(net.CIDRMask(32, 128)))
	all4 := tlv(0x87, make([]byte, 8))
	all6 := tlv(0x87, make([]byte, 32))
	name := ncSub(dns("example.org"))
	uri := ncSub(tlv(0x86, []byte("example.org")))
	for _, tc := range []struct {
		name     string
		value    []byte
		want     []string // nil: refused
		excluded bool
	}{
		{"a DNS name and two ranges", ncValue([][]byte{name, ncSub(v4), ncSub(v6)}, nil), []string{"192.0.2.0/24", "2001:db8::/32"}, false},
		{"a range first, then a URI host", ncValue([][]byte{ncSub(v6), uri}, nil), []string{"2001:db8::/32"}, false},
		{"the whole of one family", ncValue([][]byte{name, ncSub(all4)}, nil), []string{"0.0.0.0/0"}, false},
		{"no range and both exclusions", ncValue([][]byte{name}, [][]byte{ncSub(all4), ncSub(all6)}), []string{}, true},
		{"no range and no exclusion", ncValue([][]byte{name}, nil), []string{}, false},
		{"ranges and no name", ncValue([][]byte{ncSub(v4), ncSub(v6)}, nil), nil, false},
		{"a range and both exclusions", ncValue([][]byte{name, ncSub(v4)}, [][]byte{ncSub(all4), ncSub(all6)}), nil, false},
		{"a range and the other family excluded", ncValue([][]byte{name, ncSub(v4)}, [][]byte{ncSub(all6)}), nil, false},
		{"a range and an excluded name", ncValue([][]byte{name, ncSub(v4)}, [][]byte{ncSub(dns("a.example.org"))}), nil, false},
		{"an address with no mask", ncValue([][]byte{name, ncSub(tlv(0x87, []byte{192, 0, 2, 0}))}, nil), nil, false},
		{"nine octets", ncValue([][]byte{name, ncSub(tlv(0x87, make([]byte, 9)))}, nil), nil, false},
		{"an empty address", ncValue([][]byte{name, ncSub(tlv(0x87))}, nil), nil, false},
		{"a mask with a gap", ncValue([][]byte{name, ncSub(tlv(0x87, []byte{192, 0, 2, 0, 255, 0, 255, 0}))}, nil), nil, false},
		// Over the zero address nothing but the mask's own rule can refuse it: read loosely it is 0.0.0.0/0.
		{"a mask with a gap over the zero address", ncValue([][]byte{name, ncSub(tlv(0x87, []byte{0, 0, 0, 0, 255, 0, 255, 0}))}, nil), nil, false},
		{"host bits", ncValue([][]byte{name, ncSub(tlv(0x87, []byte{192, 0, 2, 1, 255, 255, 255, 0}))}, nil), nil, false},
		{"IPv4 as IPv6", ncValue([][]byte{name, ncSub(iPAddress(net.ParseIP("::ffff:192.0.2.0").To16(), net.IP(net.CIDRMask(120, 128))))}, nil), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := pki.ParseRequest(ncRequest(t, tc.value).DER())
			if tc.want == nil {
				if err == nil || pki.CheckOf(err) != pki.CheckPolicy {
					t.Fatalf("err = %v, want a refusal of the policy check", err)
				}
				_ = kindOf(t, err) // records the text for zz_refusals_test.go
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			nc := req.NameConstraints()
			got := []string{}
			for _, p := range nc.PermittedIP {
				got = append(got, p.String())
			}
			if !slices.Equal(got, tc.want) || nc.ExcludesAllIP != tc.excluded {
				t.Errorf("PermittedIP = %v, ExcludesAllIP = %v; want %v, %v", got, nc.ExcludesAllIP, tc.want, tc.excluded)
			}
			if len(nc.PermittedIP) > 0 {
				nc.PermittedIP[0] = netip.Prefix{}
				if again := req.NameConstraints(); !again.PermittedIP[0].IsValid() {
					t.Error("the ranges of the view changed with a copy")
				}
			}
		})
	}
}

// The vector x509-ip-permitted-v4-only permits one IPv4 range and no IPv6 range. iPAddress is one name
// form, so both verifiers refuse every IPv6 address below such an intermediate (RFC 5280, 4.2.1.10),
// and every IPv4 address outside the range.
func TestPermittingOnlyIPv4ShutsOutIPv6(t *testing.T) {
	block, _ := pem.Decode(testrepo.Read(t, "testdata", "hand-off", "v1", "requests", "x509-ip-permitted-v4-only.csr.pem"))
	if block == nil {
		t.Fatal("the vector is not a PEM file")
	}
	req, err := pki.ParseRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var value []byte
	for _, e := range req.Extensions() {
		if e.Id.Equal(oidNameConstraints) {
			value = e.Value
		}
	}
	root := buildRoot(t, nil)
	for _, tc := range []struct {
		name, ip string
		ok       bool
	}{
		{"an IPv4 address inside the range", "192.0.2.7", true},
		{"an IPv4 address outside it", "198.51.100.7", false},
		{"an IPv6 address", "2001:db8::7", false},
		{"the IPv6 loopback address", "::1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := leafBelow(t, root, value, []string{"example.org"}, nil, net.ParseIP(tc.ip))
			if v.goOK != tc.ok || v.sslOK != tc.ok {
				t.Errorf("Go says %v and OpenSSL says %v, want %v", v.goOK, v.sslOK, tc.ok)
			}
		})
	}
}
