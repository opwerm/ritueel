package cli

import (
	"strings"
	"testing"
)

// check request names the permitted IP ranges of a request, so that the person who reads the run sees
// them: in an accepted run and in one that was not judged in full. A refusal names the range that is
// not listed, and a request with no range has no such line.
func TestCheckRequestNamesThePermittedIPRanges(t *testing.T) {
	m := crqManifestOf(t)
	now := m.clock(t)
	const line = "permitted IP ranges of the request: 192.0.2.0/24, 2001:db8::/32\n"

	dir, stem := crqBundleOf(t, "x509-ip-permitted")
	ok := crqRun(t, now, "check", "request", stem, "--delegation", crqDelegation, "--dir", dir)
	if ok.code != ExitOK || !strings.HasPrefix(ok.stdout, line+"check 1: ") {
		t.Errorf("accepted: exit code %d, standard output %q", int(ok.code), ok.stdout)
	}
	open := crqRun(t, now, "check", "request", stem, "--dir", dir)
	if open.code != ExitFailure || !strings.HasPrefix(open.stdout, line+"check 1: ") {
		t.Errorf("with no delegation: exit code %d, standard output %q", int(open.code), open.stdout)
	}

	dir, stem = crqBundleOf(t, "x509-ip-permitted-narrower")
	no := crqRun(t, now, "check", "request", stem, "--delegation", crqDelegation, "--dir", dir)
	if no.code != ExitRefused || !strings.Contains(no.stderr, "a permitted IP range is not an entry of the delegation: 192.0.2.0/25") {
		t.Errorf("refused: exit code %d, standard error %q", int(no.code), no.stderr)
	}

	dir, stem = crqBundleOf(t, "x509-software-valid")
	none := crqRun(t, now, "check", "request", stem, "--delegation", crqDelegation, "--dir", dir)
	if none.code != ExitOK || strings.Contains(none.stdout, "IP range") {
		t.Errorf("no range: exit code %d, standard output %q", int(none.code), none.stdout)
	}
}
