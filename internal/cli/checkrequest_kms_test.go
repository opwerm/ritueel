package cli

import (
	"context"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/handoff/evidence/kms"
	"ritueel.id/ritueel/internal/handoff/evidence/kms/kmsreplay"
)

// noReader fails a test that opens a reader of cloud keys.
type noReader struct{ t testing.TB }

func (n noReader) Open(context.Context, string) (kms.API, error) {
	n.t.Error("a run with no cloud key opened the reader of cloud keys")
	return nil, context.Canceled
}

// answering is a reader whose every call gets the same error of the service.
type answering struct{ err *kms.APIError }

func (a answering) Open(context.Context, string) (kms.API, error) { return nil, a.err }

// The reader is the one way to the network and to the AWS configuration (package cloudkms loads them at the first
// call of an opened reader). A card key and a software key never open it.
func TestCheckRequestOfAKeyThatIsNotInTheCloudOpensNoReader(t *testing.T) {
	m := crqManifestOf(t)
	for _, id := range []string{"x509-piv-valid", "x509-software-valid"} {
		c := m.byID(t, id)
		r := crqRunReading(t, m.clock(t), noReader{t}, "check", "request", c.stem(t), "--delegation", crqDelegation, "--dir", crqBundle(t, m, c))
		if r.code != ExitOK && r.code != ExitRefused {
			t.Errorf("%s: exit code %d\n%s%s", id, int(r.code), r.stdout, r.stderr)
		}
	}
}

// The role of a read is the one that the delegation names for the account of the key, and a key of the certifier's
// own account is read with no role.
func TestCheckRequestReadsACloudKeyWithTheRoleOfTheDelegation(t *testing.T) {
	m := crqManifestOf(t)
	for id, direct := range map[string]bool{"x509-kms-valid": true, "x509-kms-cross-account": false} {
		c := m.byID(t, id)
		replay, ok := crqKeyReader(t, c).(*kmsreplay.Replay)
		if !ok {
			t.Fatalf("%s has no stub", id)
		}
		r := crqRunReading(t, m.clock(t), replay, "check", "request", c.stem(t), "--delegation", crqDelegation, "--dir", crqBundle(t, m, c))
		if r.code != ExitOK || !strings.HasSuffix(r.stdout, "request "+c.stem(t)+": accepted\n") {
			t.Fatalf("%s: exit code %d\n%s%s", id, int(r.code), r.stdout, r.stderr)
		}
		calls := replay.Calls()
		if len(calls) != 4 || (calls[0] == "open:-") != direct || (!direct && !strings.HasPrefix(calls[0], "open:arn:")) ||
			!slices.Equal(calls[1:], []string{"DescribeKey", "GetPublicKey", "GetKeyPolicy:default"}) {
			t.Errorf("%s: the calls were %q", id, calls)
		}
	}
}

// A key that the service refuses is a refused request, and the message says what the person can do. A fault that is
// no fact about the key decides nothing.
func TestCheckRequestSaysWhatToDoWhenTheCloudKeyCannotBeRead(t *testing.T) {
	m := crqManifestOf(t)
	c := m.byID(t, "x509-kms-valid")
	dir := crqBundle(t, m, c)
	for _, tc := range []struct {
		err  kms.APIError
		code ExitCode
		want []string
	}{
		{kms.APIError{Code: "AccessDeniedException", Advice: "ask for the permission"}, ExitRefused, []string{"refused: proof-invalid", "the key cannot be read; ask for the permission"}},
		{kms.APIError{Code: "NotFoundException", Advice: "the key is gone"}, ExitRefused, []string{"proof-invalid", "the key is gone"}},
		{kms.APIError{Code: "ExpiredTokenException", Advice: "sign in again"}, ExitFailure, []string{"undecided", "the service answered ExpiredTokenException; sign in again"}},
		{kms.APIError{Advice: "check the network"}, ExitFailure, []string{"undecided", "Open; check the network"}},
	} {
		r := crqRunReading(t, m.clock(t), answering{&tc.err}, "check", "request", c.stem(t), "--delegation", crqDelegation, "--dir", dir)
		if r.code != tc.code {
			t.Errorf("%+v: exit code %d, want %d\n%s%s", tc.err, int(r.code), int(tc.code), r.stdout, r.stderr)
		}
		for _, w := range tc.want {
			if !strings.Contains(r.stderr, w) {
				t.Errorf("%+v: standard error %q does not hold %q", tc.err, r.stderr, w)
			}
		}
	}
}
