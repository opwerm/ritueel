package ceremony_test

import (
	"slices"
	"strings"
	"testing"
)

// A person lists ranges of addresses for an intermediate (record 0024, rule 4): the plan shows them, and the certificate, the
// plan in the history and the record hold them.
func TestCp1ARootSignsAPlainRequestWithRangesOfAddresses(t *testing.T) {
	w := cp1Born(t)
	w.edit(ciWant, "plain_request: true\n", "plain_request: true\npermitted_ip_ranges: [192.0.2.0/24, \"2001:db8::7/128\"]\n")
	plan, found, err := w.try(w.now)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24", "2001:db8::7/128"}
	if in := plan.Plan.Intermediate; !slices.Equal(in.PermittedIPRanges, want) || in.ExcludesEveryIP {
		t.Errorf("%+v", in)
	}
	words := strings.Join(plan.Words(), "\n")
	const line = "IP ranges that it may sign for: 192.0.2.0/24 (192.0.2.0 to 192.0.2.255), 2001:db8::7/128 (one address)"
	if !strings.Contains(words, line) {
		t.Errorf("the words lack %q:\n%s", line, words)
	}
	done, err := w.runPlan(plan, found, w.now, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.clean(2)
	cert := w.cert()
	var got []string
	for _, r := range cert.PermittedIPRanges {
		got = append(got, r.String())
	}
	if !slices.Equal(got, want) || len(cert.ExcludedIPRanges) != 0 || !cert.PermittedDNSDomainsCritical {
		t.Errorf("the certificate: %v, excluded %v", got, cert.ExcludedIPRanges)
	}
	if d := w.record(done.Ceremony).Requests[0].Policy.Delegation; !slices.Equal(d.PermittedIPRanges, want) {
		t.Errorf("the record: %v", d.PermittedIPRanges)
	}
}

// Ranges that are not in their one form stop the run before any plan, and nothing is written.
func TestCp1RangesInAnotherFormAreRefused(t *testing.T) {
	for name, list := range map[string]string{
		"every address": "[0.0.0.0/0]",
		"out of order":  "[\"2001:db8::/32\", 192.0.2.0/24]",
		"inside":        "[192.0.2.0/24, 192.0.2.7/32]",
	} {
		t.Run(name, func(t *testing.T) {
			w := cp1Born(t)
			w.edit(ciWant, "plain_request: true\n", "plain_request: true\npermitted_ip_ranges: "+list+"\n")
			before := w.all()
			if _, _, err := w.try(w.now); err == nil || !strings.Contains(err.Error(), "permitted_ip_ranges") {
				t.Errorf("%v %v", err, ciReasons(err))
			}
			if !slices.Equal(before, w.all()) {
				t.Error("a refusal wrote a file")
			}
		})
	}
}
