package pki

import (
	"errors"
	"net/netip"
	"strconv"
)

// MaxIPRanges is the most ranges that a person can set for one intermediate. A home or a company network needs a few, and
// a person has to read each of them before the yes.
const MaxIPRanges = 16

// CheckIPRanges holds the ranges that a person sets (record 0024, rule 4) to their one written form, so that one set of
// addresses is written in one way: at most [MaxIPRanges], each as [ParseIPRange] reads it, none that is every address of a
// family, IPv4 before IPv6 and the lowest address first, and none twice or inside another. The index is that of the range
// that is refused, and -1 for the list as a whole. The error holds no range.
//
// It is not the rule for the ranges of a request with a proof: that request states its own, and the hand-off contract holds
// each of them to an entry of the delegation.
func CheckIPRanges(list []netip.Prefix) (int, error) {
	if len(list) > MaxIPRanges {
		return -1, errors.New("holds more than " + strconv.Itoa(MaxIPRanges) + " ranges")
	}
	for i, p := range list {
		if _, ok := ParseIPRange(p.String()); !ok {
			return i, errors.New("is not an IPv4 or IPv6 range in its one written form")
		}
		if p.Bits() == 0 {
			return i, errors.New("is every address of its family: write the ranges that are meant, such as 192.0.2.0/24")
		}
		// Two ranges in this form overlap only when one holds the other.
		for _, before := range list[:i] {
			if before.Overlaps(p) {
				return i, errors.New("holds an earlier range or lies inside another: write the wider one alone")
			}
		}
		if i > 0 && p.Addr().Compare(list[i-1].Addr()) < 0 {
			return i, errors.New("is out of order: IPv4 before IPv6, and the lowest address first")
		}
	}
	return 0, nil
}
