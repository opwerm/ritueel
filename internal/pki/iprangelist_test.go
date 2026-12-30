package pki_test

import (
	"net/netip"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/pki"
)

// A list of ranges that a person sets has one written form (record 0024, rule 4): each range as pki.ParseIPRange reads it,
// IPv4 before IPv6 and the lowest address first, no range twice or inside another, none that is every address, and at most
// pki.MaxIPRanges of them.
func TestTheOneFormOfAListOfRanges(t *testing.T) {
	list := func(s ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, one := range s {
			out = append(out, netip.MustParsePrefix(one))
		}
		return out
	}
	most := make([]string, pki.MaxIPRanges)
	for i := range most {
		most[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String()
	}
	for name, ranges := range map[string][]netip.Prefix{
		"none":                  nil,
		"one":                   list("192.0.2.0/24"),
		"one address":           list("192.0.2.7/32", "2001:db8::7/128"),
		"both families":         list("10.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"),
		"neighbours":            list("192.0.2.0/25", "192.0.2.128/25"),
		"half of each family":   list("0.0.0.0/1", "::/1"),
		"as many as there is":   list(most...),
		"IPv6 before and after": list("fd00::/8", "fe80::/10"),
	} {
		if at, err := pki.CheckIPRanges(ranges); err != nil {
			t.Errorf("%s: entry %d: %v", name, at, err)
		}
	}
	for name, c := range map[string]struct {
		ranges []netip.Prefix
		at     int
		words  string
	}{
		"every IPv4 address":    {list("0.0.0.0/0"), 0, "every address"},
		"every IPv6 address":    {list("192.0.2.0/24", "::/0"), 1, "every address"},
		"the zero range":        {[]netip.Prefix{{}}, 0, "written form"},
		"host bits":             {list("192.0.2.1/24"), 0, "written form"},
		"IPv4 written as IPv6":  {list("::ffff:192.0.2.0/120"), 0, "written form"},
		"twice":                 {list("192.0.2.0/24", "192.0.2.0/24"), 1, "inside another"},
		"inside an earlier one": {list("192.0.2.0/24", "192.0.2.128/25"), 1, "inside another"},
		"around an earlier one": {list("10.1.0.0/16", "10.0.0.0/8"), 1, "inside another"},
		"the higher first":      {list("198.51.100.0/24", "192.0.2.0/24"), 1, "out of order"},
		"IPv6 first":            {list("2001:db8::/32", "192.0.2.0/24"), 1, "out of order"},
		"one too many":          {list(append(most, "192.0.2.0/24")...), -1, "more than 16"},
	} {
		at, err := pki.CheckIPRanges(c.ranges)
		if err == nil || at != c.at || !strings.Contains(err.Error(), c.words) {
			t.Errorf("%s: entry %d: %v", name, at, err)
		}
	}
}
